import { signMailboxAction } from "./auth.js";
// src/messenger/mailbox.js — mailbox HTTP client
// ──────────────────────────────────────────────────────────────────────
// Wraps the LOGOS Messenger server (`api_strict.py`) endpoints:
//   POST /drop_frame   — submit one sealed message
//   POST /v2/poll      — signed request for waiting messages
//   POST /v2/ack       — acknowledge the signed list of references
//
// The default client challenge is 20 bits.

import { WIRE_TARGET_BYTES } from "./sealed.js";
import { padJson } from "./padding.js";
import { solvePow, POW_DEFAULT_BITS, randomSequence } from "./pow.js";
export { solvePow } from "./pow.js";

// Expected work is 2^20 SHA-256 evaluations.


// Same-origin reverse proxy. nginx on FR forwards /messenger-api/ → UK:8443.
// User can override via setEndpoint() if accessing via Tor onion or
// msg.logosblockchain.com DNS-only subdomain.
const ENDPOINT_STORAGE_KEY = "logos.messenger.endpoint.v1";



let API_BASE = (() => {
    try {
        const saved = localStorage.getItem(ENDPOINT_STORAGE_KEY);
        if (saved && saved.length > 0) return saved.replace(/\/+$/, "");
    } catch {}
    return "/messenger-api";
})();

function _isOnionEndpoint(url) {
    return typeof url === "string" && /\.onion(\/|$)/.test(url);
}

export function setEndpoint(url) {
    API_BASE = (url || "").replace(/\/+$/, "") || "/messenger-api";

    try { localStorage.setItem(ENDPOINT_STORAGE_KEY, API_BASE); } catch {}
    if (typeof window !== "undefined") window.dispatchEvent(new Event("logos:messenger:endpoint-change"));
}

/** Reset endpoint to same-origin default. */
export function resetEndpoint() {
    API_BASE = "/messenger-api";
    try { localStorage.removeItem(ENDPOINT_STORAGE_KEY); } catch {}
    if (typeof window !== "undefined") window.dispatchEvent(new Event("logos:messenger:endpoint-change"));
}

import { MSG_DIRECT_URL, MSG_ONION_URL, MSG_SAME_ORIGIN_PATH } from "../config.js";

/** Known privacy-preferred endpoints (for UI suggestions). */
export const ENDPOINT_PRESETS = {
    "default":  { url: MSG_SAME_ORIGIN_PATH, label: "Same-origin (через CF)", privacy: "low" },
    ...(MSG_DIRECT_URL !== MSG_ONION_URL && MSG_DIRECT_URL !== MSG_SAME_ORIGIN_PATH
        ? { msg: { url: MSG_DIRECT_URL, label: "Отдельный HTTPS-сервер", privacy: "HTTPS" } } : {}),
    ...(/^https?:\/\/[a-z2-7]{56}\.onion(?::\d+)?(?:\/|$)/i.test(MSG_ONION_URL)
        ? { onion: { url: MSG_ONION_URL, label: "Tor onion", privacy: "Tor" } } : {}),
};

export function getEndpoint() {
    let endpoint = API_BASE;
    try { endpoint = localStorage.getItem(ENDPOINT_STORAGE_KEY) || MSG_SAME_ORIGIN_PATH; } catch {}
    if (endpoint.startsWith("ENC1:")) throw new Error("Unlock the wallet to restore its messenger endpoint");
    return endpoint;

}

// ─── helpers ─────────────────────────────────────────────────────────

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

// ─── API calls ───────────────────────────────────────────────────────

// padJson pads requests that fit its budget. Larger requests pass through.
// The relay still sees the route and timing. This creates no continuous cover.
async function postJson(path, body, endpoint = getEndpoint()) {
    const r = await fetch(endpoint + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: padJson(body),
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(_isOnionEndpoint(endpoint) ? 8_000 : 15_000),
    });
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
        seq = randomSequence();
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

const natural = value => Number.isSafeInteger(value) && value >= 0;
const bounded = value => typeof value === "string" && value.length > 0 && value.length <= 512;
function referenceKey(frame) {
    if (!(natural(frame?.id) || bounded(frame?.id)) || !natural(frame.epoch) || !bounded(frame.token))
        throw Error("Invalid mailbox reference");
    return JSON.stringify([frame.id, frame.epoch]);
}

/**
 * Poll mailbox for incoming frames.
 *
 * @param {object} secrets — unlocked hybrid mailbox identity
 * @returns {Array<{id, payload, token, epoch, cover}>}
 */
export async function pollBatch(secrets, endpoint = getEndpoint(), current = () => true) {
    const r = await postJson("/v2/poll", signMailboxAction(secrets,"poll",endpoint), endpoint);
    if (!Array.isArray(r?.frames) || r.frames.length > (r.slots === "fixed4-v1" ? 4 : 32))
        throw Error("Invalid mailbox batch");
    // One authenticated, non-destructive response on a successful empty
    // fixed-slot poll. No timer, no fake message, no empty ACK, no retry loop.
    if (current() && r.slots === "fixed4-v1" && r.frames.length === 0) {
        const idle = await postJson("/v2/pad", signMailboxAction(secrets,"pad",endpoint), endpoint);
        if (idle?.ok !== true || idle?.acknowledged !== 0) throw Error("Mailbox idle receipt refused");
    }
    // A reference must identify exactly one delivery within this poll.
    // Redelivery across polls may rotate tokens. The encrypted inbox dedupes
    // on payload so distinct references for the same ciphertext still get ACKs.
    const seen = new Map(), frames = [];
    for (const f of r.frames) {
        if (f?.cover === true) continue;
        const key = referenceKey(f);
        if ((f.cover !== undefined && f.cover !== false) || typeof f.payload !== "string" ||
            !f.payload.length || f.payload.length > 4 * Math.ceil(WIRE_TARGET_BYTES / 3))
            throw Error("Invalid mailbox frame");
        const old = seen.get(key);
        if (old) {
            if (old.token !== f.token || old.payload !== f.payload) throw Error("Conflicting mailbox reference");
            continue;
        }
        seen.set(key, f);
        frames.push({id:f.id, epoch:f.epoch, cover:false, token:f.token, payload:fromB64(f.payload)});
    }
    return frames;
}

/**
 * Acknowledge received frames.
 *
 * @param {object} secrets — unlocked hybrid mailbox identity
 * @param {Array<{id, epoch, token}>} acks
 */
export async function ackFrames(secrets, acks, endpoint = getEndpoint()) {
    if (!Array.isArray(acks) || !acks.length || acks.length > 32 ||
        new Set(acks.map(referenceKey)).size !== acks.length) throw Error("Invalid mailbox ACK");
    const refs = acks.map(a => [a.id,a.epoch,a.token]);
    const receipt = await postJson("/v2/ack", signMailboxAction(secrets,"ack",endpoint,refs),endpoint);
    if (receipt?.ok !== true || receipt.acknowledged !== refs.length) throw Error("Unconfirmed mailbox ACK");
    return receipt;
}

/** Sanity check — pings the server. */
export async function health() {
    const r = await fetch(getEndpoint() + "/healthz", { redirect: "error", referrerPolicy: "no-referrer" });
    return r.ok;
}

/** A legacy relay requires the original minimum unless it publishes the zero policy. */
export async function requiresMailboxBalance() {
    const response = await fetch(getEndpoint() + "/healthz", {
        cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) throw new Error("Relay unavailable");
    const info = await response.json();
    return !(info.ok === true && info.protocol === 2 && info.minimum_balance_micro === 0);
}
