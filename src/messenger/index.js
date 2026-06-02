// src/messenger/index.js — public messenger API
// ──────────────────────────────────────────────────────────────────────
// Combines sealed messages + mailbox client + contacts.
// UI imports from here only.

import bs58 from "bs58";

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
    setStorageKey, clearStorageKey, warmupCache,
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
    if (typeof s !== "string" || s.length !== 1952 * 2) return null;
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
        const v = parseInt(s.substr(i * 2, 2), 16);
        if (Number.isNaN(v)) return null;
        out[i] = v;
    }
    return out;
}

const STRICT_PQ_KEY = "logos.messenger.strict_pq.v1";
/** Get current strict-PQ flag. When true, openMessage REJECTS messages from
 *  senders whose mldsa_pub is unknown (no fallback to Ed25519-only verify). */
export function isStrictPq() {
    try { return localStorage.getItem(STRICT_PQ_KEY) === "1"; } catch { return false; }
}
export function setStrictPq(on) {
    try {
        if (on) localStorage.setItem(STRICT_PQ_KEY, "1");
        else localStorage.removeItem(STRICT_PQ_KEY);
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
    setStorageKey, clearStorageKey, warmupCache,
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
        } catch { /* fall through to queue */ }
    }

    // Asynchronous-messenger contract: ALWAYS accept the message. If we can't
    // deliver right now (no keys / network), enqueue locally — flushOutbox()
    // will retry on every poll, including across browser sessions.
    if (!contact.x25519_pub || !contact.mlkem_pub) {
        const entry = appendMessage(contact.rid, {
            dir: "out", text: plaintext, ts: Date.now(),
            status: "queued",
        });
        return { ok: true, queued: true, reason: "awaiting_recipient_keys", id: entry.id };
    }

    return await _encryptAndDrop(session, contact, plaintext);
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
            if (m.ok) p.resolve({ ok: true, server: m.server });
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

async function _sealAndDropViaWorker(secrets, senderRid, recipientPub, recipientRidRaw, plaintext) {
    // Try to grab a pre-computed PoW ticket — saves 200ms-5s on send.
    let powTicket = null;
    try {
        const pre = _getPowPre();
        powTicket = pre.takeTicket(recipientRidRaw);
    } catch {}

    const w = _getWorker();
    if (!w) {
        const text = new TextEncoder().encode(plaintext);
        const wire = await sealMessage(secrets, senderRid, recipientPub, text);
        const server = await dropFrame(recipientRidRaw, wire, powTicket ? { ticket: powTicket } : {});
        return { ok: true, server };
    }
    const reqId = _nextReqId++;
    return new Promise((resolve, reject) => {
        _pending.set(reqId, { resolve, reject });
        const text = new TextEncoder().encode(plaintext);
        w.postMessage({
            type: "send", reqId,
            payload: { secrets, senderRid, recipientPub, recipientRidRaw, plaintext: text, powTicket },
        });
    });
}

async function _encryptAndDrop(session, contact, plaintext, existingId = null) {
    const senderRid = session.secrets.ed25519Pub;
    const otherRidRaw = bs58.decode(contact.rid);
    const recipientPub = {
        x25519_pub: bs58.decode(contact.x25519_pub),
        mlkem_pub: bs58.decode(contact.mlkem_pub),
    };

    // Double-Ratchet path (v4 wire) when globally enabled. Builds/loads per-contact
    // state and produces wire v4 inline (Worker path is for v3 only — DR state
    // must round-trip back to main thread for save).
    if (isDrEnabled()) {
        try {
            let state;
            const cached = getRatchetStateJson(contact.rid);
            if (cached) {
                state = drDeserialize(cached);
            } else {
                state = drInitState(
                    session.secrets.x25519ScanSecret,
                    session.secrets.x25519ScanPub,
                    recipientPub.x25519_pub,
                );
            }
            const step = ratchetEncryptStep(state);
            const text = new TextEncoder().encode(plaintext);
            const wire = await sealMessageV4(
                session.secrets, senderRid, recipientPub.mlkem_pub, text, step,
            );
            const server = await dropFrame(otherRidRaw, wire);
            saveRatchetStateJson(contact.rid, drSerialize(state));
            if (existingId) {
                updateMessageById(contact.rid, existingId, { status: "sent" });
            } else {
                appendMessage(contact.rid, {
                    dir: "out", text: plaintext, ts: Date.now(), status: "sent",
                });
            }
            return { ok: true, server };
        } catch (e) {
            // DR failure → fall through to v3 path so we don't lose the message.
            if (existingId) updateMessageById(contact.rid, existingId, { status: "queued" });
            else appendMessage(contact.rid, { dir: "out", text: plaintext, ts: Date.now(), status: "queued" });
            return { ok: false, queued: true, error: e?.message ?? String(e) };
        }
    }

    try {
        const res = await _sealAndDropViaWorker(
            session.secrets, senderRid, recipientPub, otherRidRaw, plaintext,
        );
        if (existingId) {
            updateMessageById(contact.rid, existingId, { status: "sent" });
        } else {
            appendMessage(contact.rid, {
                dir: "out", text: plaintext, ts: Date.now(), status: "sent",
            });
        }
        return { ok: true, server: res.server };
    } catch (e) {
        if (existingId) {
            updateMessageById(contact.rid, existingId, { status: "queued" });
        } else {
            appendMessage(contact.rid, {
                dir: "out", text: plaintext, ts: Date.now(), status: "queued",
            });
        }
        return { ok: false, queued: true, error: e?.message ?? String(e) };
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
            } catch { /* try again next tick */ }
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

        const res = await _encryptAndDrop(session, fresh, msg.text, msg.id);
        if (res.ok) {
            sent += 1;
            continue;
        }
        const retries = (msg.retries ?? 0) + 1;
        if (retries >= MAX_QUEUE_RETRIES) {
            updateMessageById(fresh.rid, msg.id, { status: "failed", retries });
        } else {
            updateMessageById(fresh.rid, msg.id, { retries });
        }
    }

    return { tried, sent, still_queued: queued.length - sent };
}

/**
 * Poll own mailbox once and process new messages.
 *
 * @param {Object} session    — wallet session
 * @returns {Promise<{decoded: number, failed: number}>}
 */
export async function pollAndDecrypt(session, chain = null) {
    if (!session?.secrets) throw new Error("locked: no session");
    const myRid = session.secrets.ed25519Pub;

    // Opportunistic: refresh keys for any contact missing them. One try per poll.
    // Cheap RPC call — silently fills in keys as soon as recipient publishes.
    // Also refreshes mldsa_pub_hex (CRIT-3 workaround via messenger backend).
    if (chain) {
        for (const c of listContacts()) {
            const needScan = !c.x25519_pub || !c.mlkem_pub;
            const needPq   = !c.mldsa_pub_hex;
            if (needScan) {
                try {
                    const keys = await fetchContactKeysFromRegistry(chain, c.rid);
                    if (keys && keys.x25519_pub && keys.mlkem_pub) {
                        setContactKeys(c.rid, keys);
                    }
                } catch { /* ignore — retry next poll */ }
            } else if (needPq) {
                try {
                    const mldsa = await fetchContactMldsaPub(c.rid);
                    if (mldsa) setContactKeys(c.rid, { mldsa_pub_hex: mldsa });
                } catch { /* ignore */ }
            }
        }
    }

    let decoded = 0;
    let failed = 0;
    const ackList = [];

    let frames;
    try {
        frames = await pollBatch(myRid);
    } catch (e) {
        return { decoded: 0, failed: 0, error: e?.message };
    }

    for (const f of frames) {
        // v580.1 — server no longer emits `cover:true` (CF could distinguish).
        // We treat EVERY frame as potentially real, attempt decrypt; failed
        // decrypts are silently dropped + acked (so server can clean junk).
        if (!f.payload) continue;
        const r = await _processFrame(session, f);
        if (r.opened) {
            _markSeen(f.id);
            const text = new TextDecoder().decode(r.opened.plaintext);
            appendMessage(r.opened.contact.rid, {
                dir: "in", text, ts: Date.now(), status: "delivered",
            });
            incrementUnread(r.opened.contact.rid);
            _emitUpdate({ rid: r.opened.contact.rid, source: "poll" });
            decoded += 1;
        } else if (r.duplicate) {
            // Already processed via WS — skip, no double-append.
        } else {
            failed += 1;
        }
        // Always ack — for decrypted frames clears them properly; for un-decodable
        // (cover OR DoS junk), random-token ack is a server no-op (id won't match).
        ackList.push({ id: f.id, epoch: f.epoch, token: f.token });
    }

    if (ackList.length > 0) {
        try { await ackFrames(myRid, ackList); } catch { /* ignore */ }
    }
    return { decoded, failed };
}

// In-memory dedupe of recently-seen frame IDs. WS push + poll fallback can
// race for the same frame (server sends via WS, but if our ack hasn't reached
// server yet, the next poll_batch will return it again). Without this, the
// frame would be appendMessage'd twice → duplicate in UI.
const _seenFrameIds = new Set();
const _SEEN_MAX = 5000;
function _markSeen(id) {
    if (!id) return;
    _seenFrameIds.add(id);
    if (_seenFrameIds.size > _SEEN_MAX) {
        // Trim oldest 20% — JS Set preserves insertion order.
        const drop = Math.floor(_SEEN_MAX * 0.2);
        let i = 0;
        for (const k of _seenFrameIds) {
            if (i++ >= drop) break;
            _seenFrameIds.delete(k);
        }
    }
}
function _alreadySeen(id) {
    return id && _seenFrameIds.has(id);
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

export async function _processFrame(session, f) {
    if (!f?.payload) return { opened: null };
    if (_alreadySeen(f.id)) return { opened: null, duplicate: true };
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
                if (strict && !mldsaPubBytes) continue;
                const peerXPub = bs58.decode(c.x25519_pub);
                let state;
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
                if (senderRidB58 === c.rid && r.sigOk) {
                    saveRatchetStateJson(c.rid, drSerialize(stateClone));
                    opened = { contact: c, plaintext: r.plaintext };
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
                if (strict && !mldsaPubBytes) continue;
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
                    if (senderRidB58 === c.rid && result.sigOk) {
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
export async function ingestPushedFrame(session, f, ackFn) {
    if (!session?.secrets) return { decoded: false };
    const r = await _processFrame(session, f);
    if (r.opened) {
        _markSeen(f.id);   // commit dedupe ONLY after successful decrypt
        const text = new TextDecoder().decode(r.opened.plaintext);
        appendMessage(r.opened.contact.rid, {
            dir: "in", text, ts: Date.now(), status: "delivered",
        });
        incrementUnread(r.opened.contact.rid);
        _emitUpdate({ rid: r.opened.contact.rid, source: "ws" });
    }
    try { ackFn(f.id, f.epoch, f.token); } catch {}
    return { decoded: !!r.opened, duplicate: !!r.duplicate };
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
