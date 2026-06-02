// src/messenger/contacts.js — Address Book (localStorage CRUD)
// ──────────────────────────────────────────────────────────────────────
// Contacts are: { rid_b58, nickname, x25519_pub_b58?, mlkem_pub_b58? }
//
// rid_b58 is the wallet address (same as on-chain) — primary key.
// nickname is user-set, displayed in UI.
// x25519_pub_b58 + mlkem_pub_b58 — recipient's hybrid encryption keys.
//   These are fetched from chain registry (/registry/get/{rid}) or shared OOB.
//
// Stored in localStorage under key `logos.messenger.contacts.v1`.

const STORAGE_KEY = "logos.messenger.contacts.v1";

// ─── Encrypted localStorage layer ─────────────────────────────────────
// All messenger localStorage writes go through this. Key is derived from
// BIP39 seed on session unlock; if not set, falls back to plaintext (for
// pre-v567 compat). Encrypted format: "ENC1:" + base64(nonce || ct+tag).
import { blake3 as _blake3 } from "@noble/hashes/blake3";
import _bs58 from "bs58";

let _storageKey = null;   // CryptoKey | null

/** Called from session unlock — derives AES key from ed25519Seed. */
export async function setStorageKey(ed25519Seed) {
    if (!(ed25519Seed instanceof Uint8Array) || ed25519Seed.length !== 32) {
        return; // ignore — leave key unset, fall back to plain
    }
    const domain = new TextEncoder().encode("LOGOS:MSG:STORAGE:v1");
    const concatBytes = new Uint8Array(domain.length + ed25519Seed.length);
    concatBytes.set(domain, 0);
    concatBytes.set(ed25519Seed, domain.length);
    const rawKey = _blake3(concatBytes, { dkLen: 32 });
    _storageKey = await crypto.subtle.importKey(
        "raw", rawKey,
        { name: "AES-GCM", length: 256 },
        false, ["encrypt", "decrypt"],
    );
}

export function clearStorageKey() {
    _storageKey = null;
}

const ENC_PREFIX = "ENC1:";

async function encryptForStorage(plaintextStr) {
    if (!_storageKey) return plaintextStr;   // fall back to plain
    const data = new TextEncoder().encode(plaintextStr);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce }, _storageKey, data,
    );
    const combined = new Uint8Array(12 + ct.byteLength);
    combined.set(nonce, 0);
    combined.set(new Uint8Array(ct), 12);
    let bin = "";
    for (let i = 0; i < combined.length; i++) bin += String.fromCharCode(combined[i]);
    return ENC_PREFIX + btoa(bin);
}

async function decryptFromStorage(blob) {
    if (!blob) return null;
    if (!blob.startsWith(ENC_PREFIX)) {
        // Plain (pre-v567 data) — return as-is
        return blob;
    }
    if (!_storageKey) return null;   // can't decrypt without key
    try {
        const bin = atob(blob.slice(ENC_PREFIX.length));
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        const nonce = u8.slice(0, 12);
        const ct = u8.slice(12);
        const pt = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce }, _storageKey, ct,
        );
        return new TextDecoder().decode(pt);
    } catch {
        return null;
    }
}

// ─── Synchronous wrappers (most code uses these) ─────────────────────
// localStorage is sync; our encryption is async. We use a small in-memory
// cache to allow synchronous reads after one async warm-up at session start.
const _cache = new Map();   // storage_key → decrypted_value (string)
let _cacheLoaded = false;

// HIGH-4 FIX: serialized async write queue so two rapid _write() calls don't
// race and leave localStorage with the older blob.
let _writeChain = Promise.resolve();
// Per-key sequence — if a newer write arrives, older write's setItem is dropped.
const _writeSeq = new Map();

export async function warmupCache() {
    _cache.clear();
    for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (!k || !k.startsWith("logos.messenger.")) continue;
        const raw = localStorage.getItem(k);
        const dec = await decryptFromStorage(raw);
        _cache.set(k, dec);
    }
    _cacheLoaded = true;
    // HIGH-5 FIX: migrate any pre-v580 plaintext entries to encrypted form
    // now that we have a storage key.
    if (_storageKey) await _migratePlainToEncrypted();
}

async function _migratePlainToEncrypted() {
    if (!_storageKey) return;
    const plainKeys = [];
    for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (!k || !k.startsWith("logos.messenger.")) continue;
        const raw = localStorage.getItem(k);
        if (raw && !raw.startsWith(ENC_PREFIX)) plainKeys.push(k);
    }
    for (const k of plainKeys) {
        const raw = localStorage.getItem(k);
        if (raw && !raw.startsWith(ENC_PREFIX)) {
            try {
                const enc = await encryptForStorage(raw);
                if (enc && enc.startsWith(ENC_PREFIX)) {
                    localStorage.setItem(k, enc);
                }
            } catch {}
        }
    }
}

function _read(key) {
    if (_cacheLoaded && _cache.has(key)) return _cache.get(key);
    const raw = localStorage.getItem(key);
    if (!raw) return null;
    if (!raw.startsWith(ENC_PREFIX)) return raw;  // plain
    // encrypted but cache not warmed — return null to force user to warmup
    return null;
}

function _write(key, value) {
    // Write-through: update cache synchronously so subsequent _read sees fresh data.
    _cache.set(key, value);
    const myTicket = (_writeSeq.get(key) ?? 0) + 1;
    _writeSeq.set(key, myTicket);
    // Serialize via a global chain — ensures encrypt+setItem order is FIFO,
    // and a newer ticket for the same key invalidates older setItem.
    _writeChain = _writeChain.then(async () => {
        try {
            const encoded = await encryptForStorage(value);
            // If a newer _write for the same key was issued, skip — stale.
            if (_writeSeq.get(key) === myTicket) {
                localStorage.setItem(key, encoded);
            }
        } catch {}
    });
}

function _delete(key) {
    _cache.delete(key);
    _writeSeq.set(key, (_writeSeq.get(key) ?? 0) + 1);   // invalidate any pending write
    localStorage.removeItem(key);
}

/** @returns {Array<{rid: string, nickname: string, x25519_pub?: string, mlkem_pub?: string, mldsa_pub?: string, added_at: number}>} */
export function listContacts() {
    try {
        const raw = _read(STORAGE_KEY);
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

export function findContact(rid) {
    const all = listContacts();
    return all.find((c) => c.rid === rid) ?? null;
}

export function addContact(rid, nickname, opts = {}) {
    if (typeof rid !== "string" || rid.length === 0) {
        throw new TypeError("rid must be non-empty string");
    }
    if (typeof nickname !== "string" || nickname.length === 0) {
        throw new TypeError("nickname must be non-empty string");
    }
    const all = listContacts();
    const existing = all.findIndex((c) => c.rid === rid);
    const entry = {
        rid,
        nickname,
        x25519_pub: opts.x25519_pub ?? null,
        mlkem_pub: opts.mlkem_pub ?? null,
        mldsa_pub: opts.mldsa_pub ?? null,
        added_at: Date.now(),
    };
    if (existing >= 0) {
        all[existing] = { ...all[existing], ...entry };
    } else {
        all.push(entry);
    }
    _write(STORAGE_KEY, JSON.stringify(all));
    return entry;
}

export function removeContact(rid) {
    const all = listContacts().filter((c) => c.rid !== rid);
    _write(STORAGE_KEY, JSON.stringify(all));
}

export function setContactKeys(rid, keys) {
    const all = listContacts();
    const idx = all.findIndex((c) => c.rid === rid);
    if (idx < 0) throw new Error("contact not found: " + rid);
    all[idx] = { ...all[idx], ...keys };
    _write(STORAGE_KEY, JSON.stringify(all));
    return all[idx];
}

// ─── Conversation history (per contact) ──────────────────────────────
// Stored as localStorage `logos.messenger.conv.v1.<rid_b58>` → JSON array of
// { dir: "in"|"out", text: string, ts: number, status: "sent"|"delivered"|"failed" }

function convKey(rid) {
    return `logos.messenger.conv.v1.${rid}`;
}

export function listMessages(rid, opts = {}) {
    try {
        const raw = _read(convKey(rid));
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) return [];
        // Migration: ensure every message has an id. Pre-v570 messages were
        // stored without one, which broke updateMessageById and trapped them
        // forever in "queued" status. Re-emit storage if any get patched.
        let dirty = false;
        for (const m of parsed) {
            if (!m.id) { m.id = genMsgId(); dirty = true; }
        }
        if (dirty) _write(convKey(rid), JSON.stringify(parsed));
        const limit = opts.limit ?? 200;
        return parsed.slice(-limit);
    } catch {
        return [];
    }
}

function genMsgId() {
    // 96-bit random + ms timestamp — collision-safe for one user's history.
    const rand = crypto.getRandomValues(new Uint8Array(12));
    let hex = "";
    for (let i = 0; i < rand.length; i++) {
        hex += rand[i].toString(16).padStart(2, "0");
    }
    return `${Date.now().toString(36)}-${hex}`;
}

export function appendMessage(rid, msg) {
    const all = listMessages(rid, { limit: 10000 });
    const entry = {
        id: msg.id ?? genMsgId(),
        dir: msg.dir,
        text: msg.text,
        ts: msg.ts ?? Date.now(),
        status: msg.status ?? "sent",
    };
    all.push(entry);
    // Cap stored history at 1000 per contact
    const trimmed = all.slice(-1000);
    _write(convKey(rid), JSON.stringify(trimmed));
    return entry;
}

/** Patch fields on a stored message by id. Returns true if found. */
export function updateMessageById(rid, id, patch) {
    const all = listMessages(rid, { limit: 10000 });
    const idx = all.findIndex((m) => m.id === id);
    if (idx < 0) return false;
    all[idx] = { ...all[idx], ...patch };
    _write(convKey(rid), JSON.stringify(all));
    return true;
}

// ─── Double-Ratchet state per contact (PFS + PCS) ──────────────────
function ratchetKey(rid) { return `logos.messenger.dr.v1.${rid}`; }

/** Returns serialized DR state JSON string for contact, or null if not initialized. */
export function getRatchetStateJson(rid) {
    try { return _read(ratchetKey(rid)); } catch { return null; }
}

/** Save DR state (caller provides serialized JSON string). */
export function saveRatchetStateJson(rid, jsonStr) {
    if (typeof jsonStr !== "string") return;
    _write(ratchetKey(rid), jsonStr);
}

/** Drop DR state — used by panic / unfriend. */
export function clearRatchetState(rid) {
    _delete(ratchetKey(rid));
}

/**
 * Walk every contact's history, return outbound messages still queued
 * (status === "queued"). Used by flushOutbox to drain pending sends.
 */
export function listQueuedMessages() {
    const out = [];
    for (const c of listContacts()) {
        const msgs = listMessages(c.rid, { limit: 10000 });
        for (const m of msgs) {
            if (m.dir === "out" && m.status === "queued") {
                out.push({ contact: c, msg: m });
            }
        }
    }
    // Send oldest-first.
    out.sort((a, b) => (a.msg.ts ?? 0) - (b.msg.ts ?? 0));
    return out;
}

export function clearHistory(rid) {
    _delete(convKey(rid));
    setUnread(rid, 0);
    setLastSeen(rid, Date.now());
}

/** Delete a single message at given index (chronological order). */
export function deleteMessageAt(rid, index) {
    const all = listMessages(rid, { limit: 10000 });
    if (index < 0 || index >= all.length) return false;
    all.splice(index, 1);
    _write(convKey(rid), JSON.stringify(all));
    return true;
}

/** Rename existing contact. */
export function renameContact(rid, newNickname) {
    if (typeof newNickname !== "string" || newNickname.trim().length === 0) {
        throw new TypeError("nickname must be non-empty");
    }
    const all = listContacts();
    const idx = all.findIndex((c) => c.rid === rid);
    if (idx < 0) throw new Error("contact not found");
    all[idx] = { ...all[idx], nickname: newNickname.trim() };
    _write(STORAGE_KEY, JSON.stringify(all));
    return all[idx];
}

// ─── Unread / read-marker tracking ────────────────────────────────────
function unreadKey(rid) { return `logos.messenger.unread.v1.${rid}`; }
function lastSeenKey(rid) { return `logos.messenger.lastseen.v1.${rid}`; }

export function getUnreadCount(rid) {
    try {
        return parseInt(_read(unreadKey(rid)) ?? "0", 10) || 0;
    } catch { return 0; }
}
export function setUnread(rid, n) {
    _write(unreadKey(rid), String(Math.max(0, n | 0)));
}
export function incrementUnread(rid) {
    setUnread(rid, getUnreadCount(rid) + 1);
}
export function markRead(rid) {
    setUnread(rid, 0);
    setLastSeen(rid, Date.now());
}
export function getLastSeen(rid) {
    try {
        return parseInt(_read(lastSeenKey(rid)) ?? "0", 10) || 0;
    } catch { return 0; }
}
export function setLastSeen(rid, ts) {
    _write(lastSeenKey(rid), String(ts | 0));
}

export function totalUnreadCount() {
    let total = 0;
    for (const c of listContacts()) total += getUnreadCount(c.rid);
    return total;
}

// ─── Panic button: clear ALL messenger data ──────────────────────────
/**
 * Wipe every messenger trace from localStorage.
 * Does NOT touch the wallet keystore (BIP39 seed stays encrypted).
 * Returns number of keys removed.
 */
export function clearAllMessengerData() {
    const prefixes = [
        "logos.messenger.",
    ];
    const toRemove = [];
    for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && prefixes.some((p) => k.startsWith(p))) {
            toRemove.push(k);
        }
    }
    for (const k of toRemove) localStorage.removeItem(k);
    _writeSeq.clear();
    _cache.clear();
    return toRemove.length;
}

// Global DR enable/disable. Default OFF in v582 (compatibility with v580/v581 peers).
// When ON, sendMessage uses wire v4 with Double Ratchet. Receive ALWAYS supports v4.
const DR_ENABLED_KEY = "logos.messenger.dr_enabled.v1";
export function isDrEnabled() {
    try { return localStorage.getItem(DR_ENABLED_KEY) === "1"; } catch { return false; }
}
export function setDrEnabled(on) {
    try {
        if (on) localStorage.setItem(DR_ENABLED_KEY, "1");
        else localStorage.removeItem(DR_ENABLED_KEY);
    } catch {}
}

// ─── Bundle fetch helper (queries chain registry) ──────────────────
/**
 * Fetch a contact's encryption keys from the blockchain registry
 * (`GET /registry/get/{rid}`). Returns null if not registered.
 *
 * Expected registry value (already used by stealth in v562):
 *   { x25519_scan_pub: "<base58>", mlkem_scan_pub: "<base58>", ... }
 */
/**
 * Derive a short fingerprint string from a contact's encryption keys.
 * Display this in UI; users compare OOB (voice/in-person) to detect MITM.
 *
 * Format: 6 groups of 4 hex chars, "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"
 * Source: blake3(domain || x25519_pub || mlkem_pub)[:12]
 *
 * @param {Object} contact  — with x25519_pub + mlkem_pub (base58)
 * @returns {string|null}
 */
export function contactFingerprint(contact) {
    if (!contact?.x25519_pub || !contact?.mlkem_pub) return null;
    try {
        // bs58 not imported here — defer to caller, or use a tiny inline decoder
        // For minimal-dep approach, expose only that this needs the decoded bytes
        // Caller passes already-decoded Uint8Arrays via contactFingerprintRaw.
        return contactFingerprintRaw(
            _b58_decode(contact.x25519_pub),
            _b58_decode(contact.mlkem_pub),
        );
    } catch {
        return null;
    }
}

/** Same as contactFingerprint but takes raw bytes (avoids bs58 dep here). */
export function contactFingerprintRaw(x25519Pub, mlkemPub) {
    const domain = new TextEncoder().encode("LOGOS:MSG:FP:v1");
    const buf = new Uint8Array(domain.length + x25519Pub.length + mlkemPub.length);
    buf.set(domain, 0);
    buf.set(x25519Pub, domain.length);
    buf.set(mlkemPub, domain.length + x25519Pub.length);
    const hash = _blake3(buf, { dkLen: 12 });
    const hex = Array.from(hash).map((b) => b.toString(16).padStart(2, "0")).join("");
    // 24 hex → 6 groups of 4
    return hex.match(/.{1,4}/g).join("-").toUpperCase();
}

// Tiny base58 decoder (Bitcoin alphabet) to avoid importing bs58 in this module
const _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function _b58_decode(s) {
    let n = 0n;
    for (const c of s) {
        const i = _B58_ALPHABET.indexOf(c);
        if (i < 0) throw new Error("bad base58 char");
        n = n * 58n + BigInt(i);
    }
    let pad = 0;
    for (const c of s) { if (c === "1") pad++; else break; }
    const hex = n.toString(16);
    const bytes = (hex.length % 2 === 0 ? hex : "0" + hex);
    const out = new Uint8Array(pad + bytes.length / 2);
    for (let i = 0; i < bytes.length; i += 2) {
        out[pad + i / 2] = parseInt(bytes.substr(i, 2), 16);
    }
    return out;
}

export async function fetchContactKeysFromRegistry(chain, rid_b58) {
    try {
        const r = await chain.registryGet(rid_b58);
        if (!r) return null;
        // The chain serializes Vec<u8> fields as HEX strings (bytes_as_hex serde
        // adapter), and the field names follow the Rust struct: scan_pub_x25519,
        // scan_pub_mlkem. The chain may return either the flat identity object
        // OR a wrapper { identity: {...} } — handle both.
        const id = r.identity ?? r;
        const x_hex = id.scan_pub_x25519;
        const k_hex = id.scan_pub_mlkem;
        if (!x_hex || !k_hex) return null;
        const out = {
            x25519_pub: bs58encodeHex(x_hex),
            mlkem_pub: bs58encodeHex(k_hex),
            mldsa_pub: id.mldsa_pub ?? null,
        };
        // CRIT-3 workaround: chain registry doesn't carry mldsa_pub. Fetch from
        // messenger backend (/messenger-api/identity/{rid}) + verify Ed25519 binding.
        try {
            const mldsa = await fetchContactMldsaPub(rid_b58);
            if (mldsa) out.mldsa_pub_hex = mldsa;
        } catch {}
        return out;
    } catch {
        return null;
    }
}

const MLDSA_PUB_DOMAIN_STR = "LOGOS:MSG:MLDSA_PUB_BINDING:v1";
const MLDSA_PUB_HEX_LEN = 1952 * 2;
const ED25519_PUB_LEN = 32;

/**
 * Fetch mldsa_pub for `rid_b58` from messenger backend and verify the
 * Ed25519 binding signature locally. Returns hex string on success, null
 * otherwise.
 */
export async function fetchContactMldsaPub(rid_b58) {
    let endpoint;
    try {
        // Reuse mailbox API_BASE so onion / clearnet switch is honoured.
        const { getEndpoint } = await import("./mailbox.js");
        endpoint = getEndpoint();
    } catch {
        endpoint = "/messenger-api";
    }
    // POST /identity/lookup with rid in BODY — avoids URL log leak on UK.
    // Falls back to legacy GET if backend doesn't have the new endpoint yet.
    const url = `${endpoint}/identity/lookup`;
    let r;
    try {
        r = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: _padBodyJson({ rid: rid_b58 }),
            signal: AbortSignal.timeout(8_000),
        });
    } catch {
        return null;
    }
    if (r.status === 404 || r.status === 405) {
        // Backend pre-v580.1: fall back to GET. New deployments won't hit this.
        try {
            r = await fetch(`${endpoint}/identity/${encodeURIComponent(rid_b58)}`,
                { signal: AbortSignal.timeout(8_000) });
        } catch { return null; }
    }
    if (!r.ok) return null;
    let body;
    try { body = await r.json(); } catch { return null; }
    if (!body || typeof body.mldsa_pub_hex !== "string"
        || typeof body.sig_ed25519_hex !== "string") return null;
    if (body.mldsa_pub_hex.length !== MLDSA_PUB_HEX_LEN) return null;

    // Verify Ed25519 sig over (DOMAIN || ed25519_pub || mldsa_pub).
    try {
        const ed25519 = (await import("@noble/curves/ed25519")).ed25519;
        const ridBytes = _bs58.decode(rid_b58);
        if (!(ridBytes instanceof Uint8Array) || ridBytes.length !== ED25519_PUB_LEN) return null;
        const mldsaBytes = hexToBytes(body.mldsa_pub_hex);
        const sigBytes = hexToBytes(body.sig_ed25519_hex);
        if (!mldsaBytes || !sigBytes || sigBytes.length !== 64) return null;
        const domain = new TextEncoder().encode(MLDSA_PUB_DOMAIN_STR);
        const msg = new Uint8Array(domain.length + ridBytes.length + mldsaBytes.length);
        msg.set(domain, 0);
        msg.set(ridBytes, domain.length);
        msg.set(mldsaBytes, domain.length + ridBytes.length);
        const ok = ed25519.verify(sigBytes, msg, ridBytes);
        if (!ok) return null;
        return body.mldsa_pub_hex;
    } catch {
        return null;
    }
}

function hexToBytes(s) {
    if (typeof s !== "string" || s.length % 2 !== 0) return null;
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
        const v = parseInt(s.substr(i * 2, 2), 16);
        if (Number.isNaN(v)) return null;
        out[i] = v;
    }
    return out;
}

// Identity lookup also needs constant-size body padding so MITM cannot
// distinguish identity-lookup from drop_frame by size.
const _PAD_TARGET = 11264;
function _padBodyJson(obj) {
    const wrapped = { ...obj, _p: "" };
    const baseLen = JSON.stringify(wrapped).length;
    const padLen = _PAD_TARGET - baseLen;
    if (padLen <= 0) return JSON.stringify(obj);
    const buf = new Uint8Array(Math.ceil(padLen * 0.75));
    crypto.getRandomValues(buf);
    const ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let pad = "";
    for (let i = 0; i < buf.length; i++) pad += ALPH[buf[i] & 63];
    wrapped._p = pad.slice(0, padLen);
    return JSON.stringify(wrapped);
}

function bs58encodeHex(hex) {
    if (typeof hex !== "string") return null;
    if (hex.length % 2 !== 0) return null;
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
        if (Number.isNaN(bytes[i])) return null;
    }
    return _bs58.encode(bytes);
}
