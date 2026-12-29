import { matchChatKeys, readPrivateChatKeys, UnsafeChatKeys } from "./registry_keys.js";
// src/messenger/index.js — public messenger API
// ──────────────────────────────────────────────────────────────────────
// Combines sealed messages + mailbox client + contacts.
// UI imports from here only.

import bs58 from "bs58";
import { withInbox, inboxSignal } from "./contacts.js";
import { relayAudience } from "./auth.js";
import { scheduledReader } from "./scheduled_poll.js";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

import {
    sealMessage, openMessage, derivePairSharedSecret,
    sealMessageV4, openMessageV4, parseWireV4,
    SEALED_MSG_OVERHEAD, PROTOCOL_VERSION, PROTOCOL_VERSION_V4,
    MAX_MESSAGE_BYTES,
} from "./sealed.js";
import { dropFrame, pollBatch, ackFrames, health, setEndpoint, getEndpoint, resetEndpoint, ENDPOINT_PRESETS } from "./mailbox.js";
import {
    listContacts, findContact, addContact, removeContact,
    setContactKeys, listMessages, appendMessage, clearHistory,
    deleteMessageAt, renameContact,
    updateMessageById, listQueuedMessages,
    getUnreadCount, setUnread, incrementUnread, markRead,
    getLastSeen, setLastSeen, totalUnreadCount,
    clearAllMessengerData,
    fetchContactKeysFromRegistry,
    fetchContactMldsaPub,
    contactFingerprint, contactFingerprintRaw,
    setStorageKey, clearStorageKey as lockStorage, warmupCache,
    getRatchetStateJson, saveRatchetStateJson, clearRatchetState,
    isDrEnabled, setDrEnabled,
} from "./contacts.js";
import {
    initState as drInitState,
    ratchetEncryptStep, ratchetDecryptStep,
    serializeState as drSerialize, deserializeState as drDeserialize,
} from "./ratchet.js";
import { createPowPrecomputer } from "./pow_precompute.js";

// Module-scoped PoW pre-computer. Started lazily on first sendMessage.
let _powPre = null;
export function clearStorageKey() {
    _powPre?.stop();
    _powPre = null;
    lockStorage();
}
function _getPowPre() {
    if (_powPre) return _powPre;
    _powPre = createPowPrecomputer();
    _powPre.start();
    return _powPre;
}
/** Caller (Messenger.js) hints which recipient is "active" so we pre-fill
 *  tickets for them. Pass [] to stop pre-computing. */
export function setActivePrecomputeRecipients(ridList) {
    _getPowPre().setActiveRecipients(ridList);
}
export function powPrecomputeStatus() {
    return _powPre ? _powPre.status() : {};
}

function _mldsaPubBytesFromContact(c) {
    if (!c?.mldsa_pub_hex) return null;
    const s = c.mldsa_pub_hex;
    if (typeof s !== "string" || s.length !== 3904 || !/^[0-9a-f]+$/i.test(s)) return null;
    const out = Uint8Array.from(s.match(/../g), byte => parseInt(byte, 16));
    return out;
}

const STRICT_PQ_KEY = "logos.messenger.strict_pq.v1";
/** Get current strict-PQ flag. When true, openMessage REJECTS messages from
 *  senders whose mldsa_pub is unknown (no fallback to Ed25519-only verify). */
export function isStrictPq() {
    try { const value = localStorage.getItem(STRICT_PQ_KEY); return value !== "0"; } catch { return true; }
}
export function setStrictPq(on) {
    try {
        if (on) localStorage.setItem(STRICT_PQ_KEY, "1");
        else localStorage.setItem(STRICT_PQ_KEY, "0");
    } catch {}
}

// ─── Public API re-exports ───────────────────────────────────────────
export {
    listContacts, findContact, addContact, removeContact, setContactKeys,
    listMessages, appendMessage, clearHistory, fetchContactKeysFromRegistry,
    fetchContactMldsaPub,
    deleteMessageAt, renameContact,
    updateMessageById, listQueuedMessages,
    getUnreadCount, setUnread, incrementUnread, markRead,
    getLastSeen, setLastSeen, totalUnreadCount,
    clearAllMessengerData,
    contactFingerprint, contactFingerprintRaw,
    setStorageKey, warmupCache,
    health, setEndpoint, getEndpoint, resetEndpoint, ENDPOINT_PRESETS,
    SEALED_MSG_OVERHEAD, PROTOCOL_VERSION, PROTOCOL_VERSION_V4, MAX_MESSAGE_BYTES,
    isDrEnabled, setDrEnabled, clearRatchetState,
};
export { isStrictPq as _isStrictPq, setStrictPq as _setStrictPq };
export { createMessengerWs } from "./ws_client.js";

// ─── High-level send/receive helpers ─────────────────────────────────

/**
 * Send a plaintext message to a contact.
 *
 * @param {Object} session       — wallet session (with .secrets)
 * @param {Object} contact       — entry from listContacts() (must have x25519_pub + mlkem_pub set)
 * @param {string} plaintext     — UTF-8 text
 * @returns {Promise<{ok: boolean, error?: string}>}
 */
export async function sendMessage(session, contact, plaintext, chain = null) {
    if (!session?.secrets) throw new Error("locked: no session");
    if (!contact?.rid) throw new Error("contact rid required");

    // Auto-fetch keys from chain if missing — silent.
    if ((!contact.x25519_pub || !contact.mlkem_pub) && chain) {
        try {
            const keys = await fetchContactKeysFromRegistry(chain, contact.rid);
            if (keys && keys.x25519_pub && keys.mlkem_pub) {
                setContactKeys(contact.rid, keys);
                contact = { ...contact, ...keys };
            }
        } catch (error) { if (error instanceof UnsafeChatKeys) throw error; }
    }

    const owner = bs58.encode(session.secrets.ed25519Pub);
    const entry = {id:bytesToHex(crypto.getRandomValues(new Uint8Array(16))),dir:"out",text:plaintext,
        ts:Date.now(),status:"queued",wireVersion:isDrEnabled() ? 4 : 3};
    await withInbox(owner, store => store.save(contact.rid,entry));
    if (!contact.x25519_pub || !contact.mlkem_pub) {
        return {ok:true,queued:true,reason:"awaiting_recipient_keys",id:entry.id};
    }
    return _encryptAndDrop(session, contact, plaintext, entry.id, chain);
}

/**
 * Internal: do the actual seal + network drop. Stores message entry on either
 * success or failure. On a transient network/PoW error the message is left
 * in "queued" state so flushOutbox() will retry it.
 */
// ─── Worker-backed send (keeps UI responsive) ─────────────────────────
// We lazily spin up a single worker per page and reuse it.
let _worker = null;
let _nextReqId = 1;
const _pending = new Map();   // reqId → {resolve, reject}

function _getWorker() {
    if (_worker) return _worker;
    if (typeof Worker === "undefined") return null;   // node fallback path
    try {
        _worker = new Worker(new URL("./sender.worker.js", import.meta.url), { type: "module" });
        _worker.onmessage = (e) => {
            const m = e.data;
            if (m?.type !== "result") return;
            const p = _pending.get(m.reqId);
            if (!p) return;
            _pending.delete(m.reqId);
            if (m.ok) p.resolve(m.value);
            else p.reject(new Error(m.error || "worker error"));
        };
        _worker.onerror = (err) => {
            for (const [, p] of _pending) p.reject(new Error("worker crashed: " + err.message));
            _pending.clear();
            _worker = null;   // allow respawn
        };
    } catch {
        _worker = null;
    }
    return _worker;
}

function workerRequest(worker, type, payload) {
    const reqId = _nextReqId++;
    return new Promise((resolve,reject) => {
        _pending.set(reqId, {resolve,reject});
        try { worker.postMessage({reqId,type,payload}); }
        catch (error) { _pending.delete(reqId); reject(error); }
    });
}

async function _encryptAndDrop(session, contact, plaintext, id, chain) {
    const owner = bs58.encode(session.secrets.ed25519Pub);
    const recipient = bs58.decode(contact.rid);
    const worker = _getWorker();
    try {
        const [own, peer] = await Promise.all([readPrivateChatKeys(chain, owner), readPrivateChatKeys(chain, contact.rid)]);
        matchChatKeys(own, bs58.encode(session.secrets.x25519ScanPub), bs58.encode(session.secrets.mlKemPk));
        matchChatKeys(peer, contact.x25519_pub, contact.mlkem_pub);
        const verifiedFor = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([owner,contact.rid,peer.x25519_pub,peer.mlkem_pub]))));
        const prepared = await withInbox(owner, async store => {
            const entry = (await store.history(contact.rid)).find(msg => msg.id === id);
            if (!entry || entry.status !== "queued") return null;
            if (entry.transportFrame) {
                if (entry.verifiedFor !== verifiedFor) {
                    throw new UnsafeChatKeys("Ключи старого конверта не подтверждены. Проверьте контакт перед новой отправкой.");
                }
                return entry.transportFrame;
            }
            const pub = {x25519_pub:bs58.decode(contact.x25519_pub),mlkem_pub:bs58.decode(contact.mlkem_pub)};
            const text = new TextEncoder().encode(plaintext);
            const version = entry.wireVersion ?? (isDrEnabled() ? 4 : 3);
            let wire, nextRatchet;
            if (version === 4) {
                await store.refreshRatchet(contact.rid);
                const cached = getRatchetStateJson(contact.rid);
                const state = cached ? drDeserialize(cached) : drInitState(session.secrets.x25519ScanSecret,
                    session.secrets.x25519ScanPub, pub.x25519_pub);
                wire = await sealMessageV4(session.secrets,session.secrets.ed25519Pub,pub.mlkem_pub,text,ratchetEncryptStep(state));
                nextRatchet = drSerialize(state);
            } else if (version === 3) {
                wire = worker ? await workerRequest(worker,"seal",{secrets:session.secrets,
                    senderRid:session.secrets.ed25519Pub,recipientPub:pub,plaintext:text})
                    : await sealMessage(session.secrets,session.secrets.ed25519Pub,pub,text);
            } else {
                throw new Error("Unsupported queued message version");
            }
            const encoded = btoa(String.fromCharCode(...wire));
            await store.save(contact.rid,{...entry,transportFrame:encoded,wireVersion:version,verifiedFor},nextRatchet);
            return encoded;
        });
        if (!prepared) return {ok:true,id};
        const wire = Uint8Array.from(atob(prepared),char => char.charCodeAt(0));
        const ticket = _powPre?.takeTicket(recipient);
        const server = worker ? await workerRequest(worker,"drop",{recipient,wire,ticket,endpoint:getEndpoint()})
            : await dropFrame(recipient,wire,ticket ? {ticket} : {});
        if (server?.ok !== true) throw new Error("Delivery service did not confirm acceptance");
        await withInbox(owner, async store => {
            const entry = (await store.history(contact.rid)).find(msg => msg.id === id);
            if (!entry || entry.status !== "queued") return;
            const { transportFrame, ...sent } = entry;
            await store.save(contact.rid,{...sent,status:"sent"});
        });
        return {ok:true,server,id};
    } catch (error) {
        if (error instanceof UnsafeChatKeys) {
            await withInbox(owner, async store => {
                const entry = (await store.history(contact.rid)).find(msg => msg.id === id);
                if (entry?.status === "queued") await store.save(contact.rid, {...entry,status:"failed",error:error.message});
            });
            return {ok:false,queued:false,id,error:error.message};
        }
        return {ok:false,queued:true,id,error:error.message};
    }
}

/**
 * Drain the outbox: for every queued message across all contacts, attempt to
 * fetch recipient keys (if missing) and re-send. Called from poll loop on
 * each tick. Safe to call frequently — idempotent.
 *
 * @returns {Promise<{tried: number, sent: number, still_queued: number}>}
 */
// Max retries before giving up on a queued message and marking it failed.
const MAX_QUEUE_RETRIES = 20;
// MED-2: process up to N queued msgs per poll tick (was 1). With Worker doing
// crypto off-main, draining a backlog of 10-20 queued msgs now takes one or
// two poll cycles instead of a minute.
const FLUSH_PER_TICK = 5;

export async function flushOutbox(session, chain = null) {
    if (!session?.secrets) return { tried: 0, sent: 0, still_queued: 0 };
    const queued = listQueuedMessages();
    if (queued.length === 0) return { tried: 0, sent: 0, still_queued: 0 };

    const slice = queued.slice(0, FLUSH_PER_TICK);
    let tried = 0;
    let sent = 0;

    for (const { contact, msg } of slice) {
        tried += 1;
        let fresh = findContact(contact.rid) || contact;
        if ((!fresh.x25519_pub || !fresh.mlkem_pub) && chain) {
            try {
                const keys = await fetchContactKeysFromRegistry(chain, fresh.rid);
                if (keys && keys.x25519_pub && keys.mlkem_pub) {
                    setContactKeys(fresh.rid, keys);
                    fresh = { ...fresh, ...keys };
                }
            } catch (error) {
                if (error instanceof UnsafeChatKeys) {
                    updateMessageById(fresh.rid, msg.id, {status:"failed", error:error.message});
                    continue;
                }
            }
        }
        if (!fresh.x25519_pub || !fresh.mlkem_pub) {
            const retries = (msg.retries ?? 0) + 1;
            if (retries >= MAX_QUEUE_RETRIES) {
                updateMessageById(fresh.rid, msg.id, { status: "failed", retries });
            } else {
                updateMessageById(fresh.rid, msg.id, { retries });
            }
            continue;
        }

        const res = await _encryptAndDrop(session, fresh, msg.text, msg.id, chain);
        if (res.ok) {
            sent += 1;
            continue;
        }
        if (res.queued === false) continue;
        const retries = (msg.retries ?? 0) + 1;
        if (retries >= MAX_QUEUE_RETRIES) {
            updateMessageById(fresh.rid, msg.id, { status: "failed", retries });
        } else {
            updateMessageById(fresh.rid, msg.id, { retries });
        }
    }

    return { tried, sent, still_queued: listQueuedMessages().length };
}

// A service owns one reader between ticks. A standalone poll competes
// for the same mailbox and releases it after its receipt has settled.
export function createPollReader(session, chain, {flush = false, onOwned} = {}) {
    const secrets = session?.secrets;
    if (!secrets || session.locked) throw new Error("locked: no session");
    const owner = bs58.encode(secrets.ed25519Pub);
    const endpoint = getEndpoint();
    const audience = relayAudience(endpoint);
    const signal = inboxSignal(owner);
    const active = () => !session.locked && session.secrets === secrets && getEndpoint() === endpoint;
    const refresh = () => withInbox(owner, store => store.refreshConversations());
    async function checkReadKeys() {
        if (chain?.requireFreshChatKeys !== true) return;
        const keys = await readPrivateChatKeys(chain, owner);
        matchChatKeys(keys, bs58.encode(secrets.x25519ScanPub), bs58.encode(secrets.mlKemPk));
    }
    const reader = scheduledReader({owner, audience, signal, active, refresh}, async current => {
        await checkReadKeys();
        if (!current()) return {skipped:true};
        onOwned?.();
        const result = await pollInbox(session, chain, endpoint, current, checkReadKeys);
        if (!current()) return {skipped:true};
        if (!flush) return result;
        return {...result, outbox:await flushOutbox(session, chain)};
    });
    return {...reader, signal, endpoint};
}

export async function pollAndDecrypt(session, chain = null) {
    const reader = createPollReader(session, chain);
    try { return await reader.tick(); }
    finally { await reader.stop(); }
}

async function pollInbox(session, chain, pollEndpoint, current, checkReadKeys) {
    let decoded = 0;
    let failed = 0;
    const ackList = [];

    let frames;
    try {
        frames = await pollBatch(session.secrets, pollEndpoint, current);
    } catch (e) {
        return { decoded: 0, failed: 0, error: e?.message };
    }

    if (!current()) return {skipped:true};
    // The operator may have published a new generation during the poll.
    if (frames.length) await checkReadKeys();
    // Resolve missing sender keys only when a real envelope needs them.
    if (chain && frames.some(frame => frame.payload && !frame.cover)) {
        for (const c of listContacts()) {
            if (!current()) return {skipped:true};
            const needScan = !c.x25519_pub || !c.mlkem_pub;
            const needPq   = !c.mldsa_pub_hex;
            if (needScan) {
                try {
                    const keys = await fetchContactKeysFromRegistry(chain, c.rid);
                    if (current() && keys && keys.x25519_pub && keys.mlkem_pub) {
                        setContactKeys(c.rid, keys);
                    }
                } catch { /* ignore — retry next poll */ }
            } else if (needPq) {
                try {
                    const mldsa = await fetchContactMldsaPub(c.rid);
                    if (current() && mldsa) setContactKeys(c.rid, { mldsa_pub_hex: mldsa });
                } catch { /* ignore */ }
            }
        }
    }

    for (const f of frames) {
        if (!current()) return {skipped:true};
        const result = await receiveFrame(session, f, "poll", current);
        if (result.decoded) decoded++;
        if (result.decoded || result.duplicate) {
            ackList.push({ id: f.id, epoch: f.epoch, token: f.token });
        } else if (f.payload) {
            failed++;
        }
    }

    if (current() && ackList.length > 0) {
        try { await ackFrames(session.secrets, ackList, pollEndpoint); }
        catch { return { decoded, failed, ackPending: true }; } // wait for fresh delivery tokens
    }
    return { decoded, failed };
}

/**
 * Decrypt a single frame trying each contact as candidate sender.
 * Used by both pollAndDecrypt (HTTP poll) and the WebSocket onFrame handler.
 * Returns { opened: { contact, plaintext } | null, duplicate?: bool }. Pure —
 * does NOT append/increment/ack. Caller is responsible for state mutation.
 */
// Yield to event loop periodically while iterating contacts. With 100+ contacts
// the O(N) ML-KEM decap loop would block UI for ~100ms per frame; we yield
// every N to keep the UI responsive (typing, scrolling).
async function _yieldEvery(i, n = 8) {
    if (i > 0 && i % n === 0) await new Promise((r) => setTimeout(r, 0));
}

async function _processFrame(session, f, inbox) {
    if (!f?.payload) return { opened: null };
    try {
        const wireVer = f.payload[0];
        const contacts = listContacts();
        const strict = isStrictPq();
        let opened = null;

        if (wireVer === PROTOCOL_VERSION_V4) {
            // v4 Double-Ratchet path: try each candidate with per-contact state.
            // Mutates state ONLY if decrypt succeeds.
            let parsed;
            try { parsed = parseWireV4(f.payload); }
            catch { return { opened: null }; }
            let i = 0;
            for (const c of contacts) {
                await _yieldEvery(i++);
                if (!c.x25519_pub) continue;
                const mldsaPubBytes = _mldsaPubBytesFromContact(c);
                if ((strict || c.mldsa_pub_hex != null) && !mldsaPubBytes) continue;
                const peerXPub = bs58.decode(c.x25519_pub);
                let state;
                await inbox.refreshRatchet(c.rid);
                const cached = getRatchetStateJson(c.rid);
                try {
                    state = cached ? drDeserialize(cached) : drInitState(
                        session.secrets.x25519ScanSecret,
                        session.secrets.x25519ScanPub,
                        peerXPub,
                    );
                } catch { continue; }
                const stateClone = JSON.parse(JSON.stringify(state));
                let mk;
                try { mk = ratchetDecryptStep(stateClone, parsed.header); }
                catch { continue; }
                let r;
                try {
                    r = await openMessageV4(
                        mk, parsed.header, parsed.kemCt, parsed.nonce, parsed.ctTag,
                        session.secrets.mlKemSk, mldsaPubBytes,
                    );
                } catch { continue; }
                const senderRidB58 = bs58.encode(r.senderRid);
                if (senderRidB58 === c.rid && r.sigOk && (!strict || r.pqSigOk === true)) {
                    opened = { contact: c, plaintext: r.plaintext, nextRatchet: drSerialize(stateClone) };
                    break;
                }
            }
        } else {
            // v2/v3 path (existing): pair-DH per candidate, try each.
            let i = 0;
            for (const c of contacts) {
                await _yieldEvery(i++);
                if (!c.x25519_pub) continue;
                const mldsaPubBytes = _mldsaPubBytesFromContact(c);
                if ((strict || c.mldsa_pub_hex != null) && !mldsaPubBytes) continue;
                try {
                    const candidateXPub = bs58.decode(c.x25519_pub);
                    const result = await openMessage(
                        {
                            x25519ScanSecret: session.secrets.x25519ScanSecret,
                            mlKemSk: session.secrets.mlKemSk,
                        },
                        candidateXPub,
                        f.payload,
                        mldsaPubBytes,
                    );
                    const senderRidB58 = bs58.encode(result.senderRid);
                    if (senderRidB58 === c.rid && result.sigOk && (!strict || result.pqSigOk === true)) {
                        opened = { contact: c, plaintext: result.plaintext };
                        break;
                    }
                } catch { /* try next contact */ }
            }
        }
        return { opened };
    } catch {
        return { opened: null };
    }
}

/**
 * Process a single frame received via WebSocket push and persist + ack.
 * Used by ws_client.js onFrame callback.
 *
 * @param {Object} session
 * @param {Object} f                  — { id, epoch, token, payload: Uint8Array }
 * @param {Function} ackFn            — (id, epoch, token) → void  (ws.ack)
 * @returns {Promise<{decoded:boolean}>}
 */
export async function ingestPushedFrame(session, f, ackFn, current) {
    const result = await receiveFrame(session, f, "ws", current);
    if (result.decoded || result.duplicate) {
        try { await ackFn(f.id, f.epoch, f.token); } catch { /* retry on redelivery */ }
    }
    return result;
}

async function receiveFrame(session, frame, source, current = () => true) {
    if (!session?.secrets || !frame?.payload?.length) return { decoded: false };
    const owner = bs58.encode(session.secrets.ed25519Pub);
    const digest = bytesToHex(sha256(frame.payload));
    try {
        return await withInbox(owner, async inbox => {
            if (!current()) return { decoded:false };
            if (await inbox.seen(digest)) return { decoded: false, duplicate: true };
            const { opened } = await _processFrame(session, frame, inbox);
            if (!opened || !current()) return { decoded: false };
            const rid = opened.contact.rid;
            await inbox.save(rid, {id:digest,dir:"in",text:new TextDecoder().decode(opened.plaintext),
                ts:Date.now(),status:"delivered"}, opened.nextRatchet, digest);
            incrementUnread(rid);
            _emitUpdate({ rid, source });
            return { decoded: true };
        });
    } catch (error) {
        return { decoded: false, error: error.message };
    }
}

// ─── UI refresh notification ──────────────────────────────────────────
// Pushed frames arrive via WS in a background service — Messenger.js doesn't
// poll its own state machine on every push. Fire a CustomEvent that the chat
// UI subscribes to, so a new incoming message appears immediately without
// the user navigating away+back.
function _emitUpdate(detail) {
    try {
        if (typeof window !== "undefined" && window.dispatchEvent) {
            window.dispatchEvent(new CustomEvent("logos:messenger:update", { detail }));
        }
    } catch {}
}

/**
 * Auto-publish my pubkeys (x25519, mlkem, mldsa) to chain registry so
 * other users can find them. Idempotent.
 */
export async function publishMyKeys(session, chain) {
    if (!session?.secrets) throw new Error("locked");
    // We rely on existing registryPublish/stealth identity flow.
    // For v564 MVP: skipped (assume keys already published via stealth flow in
    // existing wallet UI under /receive). Address book entries can be filled
    // via /registry/get/{rid} when adding a contact.
    return { ok: true, skipped: "use existing stealth publish flow" };
}
