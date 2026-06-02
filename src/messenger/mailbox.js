// src/messenger/mailbox.js — mailbox HTTP client
// ──────────────────────────────────────────────────────────────────────
// Wraps the LOGOS Messenger server (`api_strict.py`) endpoints:
//   POST /drop_frame   — submit one sealed message
//   POST /poll_batch   — fetch waiting messages
//   POST /ack          — acknowledge received messages
//
// Includes PoW solving client-side (server enforces ≥22 bit).

import { sha256 } from "@noble/hashes/sha256";

// PoW bits — снижено с 22 до 20 в v585 (16× быстрее, ~250ms вместо 4s).
// Balance gate ≥10K LGN всё равно делает spam экономически невыгодным.
const POW_DEFAULT_BITS = 20;
// Same-origin reverse proxy. nginx on FR forwards /messenger-api/ → UK:8443.
// User can override via setEndpoint() if accessing via Tor onion or
// msg.logosblockchain.com DNS-only subdomain.
const ENDPOINT_STORAGE_KEY = "logos.messenger.endpoint.v1";

const FALLBACK_API_BASE = MSG_DIRECT_URL;

let API_BASE = (() => {
    try {
        const saved = localStorage.getItem(ENDPOINT_STORAGE_KEY);
        if (saved && saved.length > 0) return saved.replace(/\/+$/, "");
    } catch {}
    return "/messenger-api";
})();

// Auto-fallback: if user selected onion but isn't on Tor Browser, fetch will
// hang on every request (DNS won't resolve .onion). We auto-detect by tracking
// consecutive failures and switch to msg.* (medium privacy, but works).
let _onionFailCount = 0;
const _ONION_FAIL_THRESHOLD = 3;

function _isOnionEndpoint(url) {
    return typeof url === "string" && /\.onion(\/|$)/.test(url);
}

function _maybeAutoFallback() {
    if (!_isOnionEndpoint(API_BASE)) return;
    if (_onionFailCount < _ONION_FAIL_THRESHOLD) return;
    // Auto-switch to msg.* — same privacy class as DNS-only, definitely works.
    try {
        console.warn(`[messenger] onion endpoint failed ${_onionFailCount}× — auto-fallback to ${FALLBACK_API_BASE}`);
        API_BASE = FALLBACK_API_BASE;
        localStorage.setItem(ENDPOINT_STORAGE_KEY, API_BASE);
        _onionFailCount = 0;
        if (typeof window !== "undefined" && window.dispatchEvent) {
            window.dispatchEvent(new CustomEvent("logos:messenger:endpoint-fallback", {
                detail: { reason: "onion_unreachable", from: "onion", to: FALLBACK_API_BASE },
            }));
        }
    } catch {}
}

export function setEndpoint(url) {
    API_BASE = (url || "").replace(/\/+$/, "") || "/messenger-api";
    _onionFailCount = 0;
    try { localStorage.setItem(ENDPOINT_STORAGE_KEY, API_BASE); } catch {}
}

/** Reset endpoint to same-origin default. */
export function resetEndpoint() {
    API_BASE = "/messenger-api";
    try { localStorage.removeItem(ENDPOINT_STORAGE_KEY); } catch {}
}

import { MSG_DIRECT_URL, MSG_ONION_URL, MSG_SAME_ORIGIN_PATH } from "../config.js";

/** Known privacy-preferred endpoints (for UI suggestions). */
export const ENDPOINT_PRESETS = {
    "default":  { url: MSG_SAME_ORIGIN_PATH, label: "Same-origin (через CF)", privacy: "low" },
    "msg":      { url: MSG_DIRECT_URL,       label: "msg.* (DNS-only, без CF)", privacy: "medium" },
    "onion":    { url: MSG_ONION_URL,        label: "Tor onion (макс анонимность)", privacy: "high" },
};

export function getEndpoint() {
    return API_BASE;
}

// ─── helpers ─────────────────────────────────────────────────────────

function u64be(v) {
    const out = new Uint8Array(8);
    let x = BigInt(v) & ((1n << 64n) - 1n);
    for (let i = 7; i >= 0; i--) {
        out[i] = Number(x & 0xffn);
        x >>= 8n;
    }
    return out;
}

function lzbits(d) {
    let n = 0;
    for (let i = 0; i < d.length; i++) {
        const b = d[i];
        if (b === 0) { n += 8; continue; }
        let m = b;
        let k = 0;
        while (m !== 0) { m >>= 1; k++; }
        return n + (8 - k);
    }
    return n;
}

function concatU8(...parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

function toB64(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
}

function toB64Url(u8) {
    return toB64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

/**
 * Solve PoW: find ctr such that
 *   leading_zero_bits(sha256(rid || u64(seq) || u64(ctr) || u64(epoch))) >= bits
 *
 * Cooperative: yields to the event loop every 50K attempts so the UI thread
 * stays responsive. Returns a Promise.
 */
export async function solvePow(rid, seq, epoch, bits = POW_DEFAULT_BITS) {
    const seqBE = u64be(seq);
    const epochBE = u64be(epoch);
    let ctr = 0n;
    // Yield to UI every 200K iterations — browsers throttle setTimeout(0) to
    // ≥4ms, so frequent yields waste real time. 200K iters ≈ 80ms work
    // between yields, which keeps the main thread responsive without burning
    // ~150ms per yield × N yields.
    let yieldEvery = 200000n;

    while (true) {
        const ctrBE = u64be(ctr);
        const preimage = concatU8(rid, seqBE, ctrBE, epochBE);
        const digest = sha256(preimage);
        if (lzbits(digest) >= bits) {
            return Number(ctr);
        }
        ctr += 1n;
        if (ctr % yieldEvery === 0n) {
            await new Promise((r) => setTimeout(r, 0));
        }
        if (ctr > 100_000_000n) {
            throw new Error("PoW too hard — bits=" + bits);
        }
    }
}

// ─── API calls ───────────────────────────────────────────────────────

// CRIT-METADATA FIX: pad EVERY request body to FIXED_REQUEST_BYTES so a
// TLS-terminator (CF / FR-proxy / MITM) cannot tell `/drop_frame` from
// `/poll_batch` from `/ack` from `/identity/lookup` by request size alone.
// Server ignores unknown `_p` field (pydantic Extra=ignore default).
const FIXED_REQUEST_BYTES = 11264;

function _padBody(bodyObj) {
    const obj = { ...bodyObj, _p: "" };
    const baseStr = JSON.stringify(obj);
    let padLen = FIXED_REQUEST_BYTES - baseStr.length;
    if (padLen <= 0) {
        // Body is already at-or-over the target — leave as-is (drop_frame with
        // wire v3 + JSON overhead lands right around the target; large payloads
        // legitimately exceed and are OK).
        return JSON.stringify(bodyObj);
    }
    // Fill _p with base64url random — fits cleanly inside JSON string field.
    const padBytes = new Uint8Array(Math.ceil(padLen * 0.75));
    crypto.getRandomValues(padBytes);
    let pad = "";
    for (let i = 0; i < padBytes.length; i++) {
        // Base64url alphabet using crypto random bits
        pad += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[padBytes[i] & 63];
    }
    pad = pad.slice(0, padLen);
    obj._p = pad;
    return JSON.stringify(obj);
}

async function postJson(path, body) {
    let r;
    try {
        r = await fetch(API_BASE + path, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: _padBody(body),
            // Shorter timeout for onion (browser DNS won't resolve quickly).
            signal: AbortSignal.timeout(_isOnionEndpoint(API_BASE) ? 8_000 : 15_000),
        });
        // Reset onion fail counter on success.
        if (_isOnionEndpoint(API_BASE)) _onionFailCount = 0;
    } catch (e) {
        if (_isOnionEndpoint(API_BASE)) {
            _onionFailCount += 1;
            _maybeAutoFallback();
        }
        throw e;
    }
    if (!r.ok) {
        const errBody = await r.text().catch(() => "");
        throw new Error(`HTTP ${r.status} for ${path}${errBody ? ": " + errBody.slice(0, 200) : ""}`);
    }
    return await r.json();
}

/**
 * Drop a sealed message into recipient's mailbox.
 *
 * @param {Uint8Array} recipientRid    — recipient (raw 32 bytes)
 * @param {Uint8Array} payloadBytes    — sealed message wire bytes
 * @param {Object} opts                — { bits?: number }
 */
export async function dropFrame(recipientRid, payloadBytes, opts = {}) {
    let bits, seq, ctr, epoch;
    // FAST PATH: pre-computed PoW ticket supplied by caller — skip solve.
    if (opts.ticket && typeof opts.ticket === "object") {
        const t = opts.ticket;
        bits = t.bits ?? POW_DEFAULT_BITS;
        seq = t.seq;
        ctr = t.ctr;
        epoch = t.epoch;
    } else {
        bits = opts.bits ?? POW_DEFAULT_BITS;
        // seq: 53-bit cryptographic random
        const seqRand = new Uint8Array(7);
        crypto.getRandomValues(seqRand);
        let s = 0;
        for (let i = 0; i < seqRand.length; i++) s = s * 256 + seqRand[i];
        seq = s % 9007199254740881;
        epoch = Math.floor(Date.now() / 1000 / 30);
        ctr = await solvePow(recipientRid, seq, epoch, bits);
    }

    const body = {
        rid: toB64Url(recipientRid),
        payload: toB64(payloadBytes),
        seq, ctr, bits, epoch,
    };
    return await postJson("/drop_frame", body);
}

/**
 * Poll mailbox for incoming frames.
 *
 * @param {Uint8Array} myRid    — own RID (raw 32 bytes)
 * @returns {Array<{id, payload, token, epoch, cover}>}
 */
export async function pollBatch(myRid) {
    const body = { rid: toB64Url(myRid) };
    const r = await postJson("/poll_batch", body);
    const frames = (r.frames ?? []).map((f) => ({
        id: f.id,
        epoch: f.epoch,
        cover: !!f.cover,
        token: f.token,
        payload: f.cover ? null : fromB64(f.payload),
    }));
    return frames;
}

/**
 * Acknowledge received frames.
 *
 * @param {Uint8Array} myRid     — own RID
 * @param {Array<{id, epoch, token}>} acks
 */
export async function ackFrames(myRid, acks) {
    const body = {
        rid: toB64Url(myRid),
        acks: acks.map((a) => ({ id: a.id, epoch: a.epoch, token: a.token })),
    };
    return await postJson("/ack", body);
}

/** Sanity check — pings the server. */
export async function health() {
    const r = await fetch(API_BASE + "/healthz");
    return r.ok;
}
