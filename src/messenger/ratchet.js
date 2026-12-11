// src/messenger/ratchet.js — Signal-style Double Ratchet for Logos messenger
// ──────────────────────────────────────────────────────────────────────
// Consumed chain keys are replaced at each step. Recovery after a state leak
// depends on later fresh DH inputs and on which long-term secrets were exposed.
//
// State per contact is persisted (encrypted) in localStorage by
// contacts.js. This module is pure and stateless — caller passes state in,
// gets new state + key out.
//
// Wire shape (carried separately in src/messenger/sealed.js v4 envelope):
//   header = [dhs_pub (32B) | pn (u32 BE) | ns (u32 BE)]
//
// KDFs:
//   KDF_RK(rk, dh_out) = HKDF-Extract-then-Expand with BLAKE3 (libsodium-style)
//     blake3.keyed(rk, "LOGOS:DR:RK:v1" || dh_out)   → 64 bytes → split (rk', ck)
//   KDF_CK(ck) = (blake3.keyed(ck, "MSG"), blake3.keyed(ck, "NEXT"))   → (mk, ck')
//
// Bootstrap:
//   Initial RK = blake3("LOGOS:DR:INIT:v1" || pair_ss)
//     where pair_ss = X25519(my.scan_sk, peer.scan_pub)  — symmetric
//   Initial DHs = (my scan_sk, my scan_pub)  for the recipient-of-first-msg
//   First sender generates fresh DHs immediately and runs sending-DH-ratchet.
//
// Skipped message keys: held in a bounded LRU per chain. We accept ≤ MAX_SKIP
// out-of-order messages per chain; beyond that, dropped (DoS limit).

import { x25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";

const DOMAIN_INIT = new TextEncoder().encode("LOGOS:DR:INIT:v1");
const DOMAIN_RK   = new TextEncoder().encode("LOGOS:DR:RK:v1");
const TAG_MSG     = new TextEncoder().encode("MSG");
const TAG_NEXT    = new TextEncoder().encode("NEXT");

export const RATCHET_VERSION = 1;
const MAX_SKIP = 200;             // bounded skipped-keys cache per direction
const MK_CACHE_MAX = 1000;        // global LRU per contact

function concat(...parts) {
    let n = 0; for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
}

function hex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
}

function unhex(s) {
    if (typeof s !== "string" || !/^(?:[0-9a-f]{2})+$/i.test(s)) throw new Error("bad hex");
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
        const v = parseInt(s.substr(i * 2, 2), 16);
        if (Number.isNaN(v)) throw new Error("bad hex");
        out[i] = v;
    }
    return out;
}

// ─── Pair-DH bootstrap ──────────────────────────────────────────────
function pairSharedSecret(myScanSk, peerScanPub) {
    return x25519.getSharedSecret(myScanSk, peerScanPub);
}

function initialRootKey(pair_ss) {
    return blake3(concat(DOMAIN_INIT, pair_ss), { dkLen: 32 });
}

// KDF_RK: blake3-keyed with rk over (DOMAIN || dh_out) → 64 bytes → split
function kdfRk(rk, dh_out) {
    const out = blake3(concat(DOMAIN_RK, dh_out), { dkLen: 64, key: rk });
    return { rk: out.slice(0, 32), ck: out.slice(32, 64) };
}

// KDF_CK: blake3-keyed twice for next-ck and message-key
function kdfCk(ck) {
    const mk    = blake3(TAG_MSG,  { dkLen: 32, key: ck });
    const ck_n  = blake3(TAG_NEXT, { dkLen: 32, key: ck });
    return { mk, ck: ck_n };
}

// ─── State factory ────────────────────────────────────────────────────
/**
 * Create initial state for a fresh contact. Both peers compute the same
 * initial root key (via pair_ss). Sender then runs sending-DH-ratchet on
 * its first send; receiver runs receiving-DH-ratchet on its first recv.
 */
export function initState(myScanSk, myScanPub, peerScanPub) {
    const pair_ss = pairSharedSecret(myScanSk, peerScanPub);
    const rk = initialRootKey(pair_ss);
    return {
        version: RATCHET_VERSION,
        rk: hex(rk),
        // Bootstrap DHs = my scan key pair. We rotate on first DH ratchet step.
        dhs_priv: hex(myScanSk),
        dhs_pub:  hex(myScanPub),
        // Bootstrap DHr = peer's scan pub. Sender's first wire will carry the
        // sender's own fresh DH; receiver does DH ratchet against that.
        dhr_pub:  hex(peerScanPub),
        // Chain keys — null until first send/recv triggers DH ratchet.
        cks: null,
        ckr: null,
        ns: 0,         // # msgs sent in current sending chain
        nr: 0,         // # msgs received in current receiving chain
        pn: 0,         // length of previous sending chain (advertised in header)
        skipped: {},   // map { "dhpub_hex|n" -> mk_hex }
    };
}

// ─── Skipped keys helpers ─────────────────────────────────────────────
function skipKey(dhPubHex, n) { return `${dhPubHex}|${n}`; }

function storeSkipped(state, dhPubHex, n, mk_u8) {
    const k = skipKey(dhPubHex, n);
    state.skipped[k] = hex(mk_u8);
    // GC if oversize
    const keys = Object.keys(state.skipped);
    if (keys.length > MK_CACHE_MAX) {
        // Drop oldest insertion order — JS object key order is insertion
        for (let i = 0; i < keys.length - MK_CACHE_MAX; i++) {
            delete state.skipped[keys[i]];
        }
    }
}

function takeSkipped(state, dhPubHex, n) {
    const k = skipKey(dhPubHex, n);
    const hexMk = state.skipped[k];
    if (!hexMk) return null;
    delete state.skipped[k];
    return unhex(hexMk);
}

// ─── Encrypt (sending side) ───────────────────────────────────────────
/**
 * Advance the sending chain and return a fresh message key + header to put on the wire.
 * Mutates `state` (caller must persist).
 *
 * @returns {{ mk: Uint8Array, header: { dhs_pub: Uint8Array, pn: number, ns: number } }}
 */
export function ratchetEncryptStep(state) {
    requireRatchetCounter(state.ns);
    requireRatchetCounter(state.pn);
    if (state.cks !== null && state.ns === 0xffffffff) {
        throw new RangeError("ratchet: sending chain exhausted; a fresh peer DH step is required");
    }
    if (state.cks === null) {
        // First send in this direction — run sending DH ratchet.
        _sendingDhRatchet(state);
    }
    const ck = unhex(state.cks);
    const { mk, ck: ck_next } = kdfCk(ck);
    state.cks = hex(ck_next);
    const header = {
        dhs_pub: unhex(state.dhs_pub),
        pn: state.pn,
        ns: state.ns,
    };
    state.ns += 1;
    return { mk, header };
}

function _sendingDhRatchet(state) {
    // Generate fresh DH key pair, mix with current DHr.
    const newSk = x25519.utils.randomPrivateKey();
    const newPub = x25519.getPublicKey(newSk);
    const dh_out = x25519.getSharedSecret(newSk, unhex(state.dhr_pub));
    const next = kdfRk(unhex(state.rk), dh_out);
    state.rk = hex(next.rk);
    state.cks = hex(next.ck);
    // Roll Ns into Pn (we're starting a new sending chain).
    state.pn = state.ns;
    state.ns = 0;
    state.dhs_priv = hex(newSk);
    state.dhs_pub  = hex(newPub);
    // Wipe ckr — next receive must run receiving DH ratchet.
    // (Actually leave ckr alone — it can keep delivering messages from the
    //  peer's previous chain. New receiving chain only starts when peer's DH
    //  changes again.)
}

// ─── Decrypt (receiving side) ─────────────────────────────────────────
/**
 * Given an incoming header, return the message key to use for AEAD-open.
 * Handles DH ratchet step + out-of-order skip up to MAX_SKIP per chain.
 * Mutates `state`.
 *
 * @returns {Uint8Array} mk (32 bytes)
 */
export function ratchetDecryptStep(state, header) {
    if (!(header.dhs_pub instanceof Uint8Array) || header.dhs_pub.length !== 32) {
        throw new TypeError("header.dhs_pub must be Uint8Array(32)");
    }
    requireRatchetCounter(header.ns);
    requireRatchetCounter(header.pn);
    const inDhPubHex = hex(header.dhs_pub);

    // 1. Try the skipped-keys cache first (handles out-of-order delivery).
    const skipped = takeSkipped(state, inDhPubHex, header.ns);
    if (skipped) return skipped;

    // 2. If header.dhs_pub differs from current state.dhr_pub, run a receiving
    //    DH ratchet. This rolls the receiving chain.
    const newChain = inDhPubHex !== state.dhr_pub;
    if (!newChain && header.ns < state.nr) {
        throw new Error("ratchet: message key already consumed or discarded");
    }
    if (newChain && header.ns > MAX_SKIP) {
        throw new Error("ratchet: too many skipped keys");
    }
    if (newChain) {
        _skipKeysUntil(state, state.dhr_pub, header.pn);
        _receivingDhRatchet(state, header.dhs_pub);
    }

    // 3. Skip up to header.ns in the current receiving chain.
    _skipKeysUntil(state, inDhPubHex, header.ns);

    // 4. Advance to message key.
    if (state.ckr === null) {
        throw new Error("ratchet: ckr is null (init bug)");
    }
    const ck = unhex(state.ckr);
    const { mk, ck: ck_next } = kdfCk(ck);
    state.ckr = hex(ck_next);
    state.nr = header.ns + 1;
    return mk;
}

function _skipKeysUntil(state, dhPubHex, until) {
    if (state.ckr === null) return;
    if (until - state.nr > MAX_SKIP) {
        throw new Error("ratchet: too many skipped keys");
    }
    while (state.nr < until) {
        const ck = unhex(state.ckr);
        const { mk, ck: ck_next } = kdfCk(ck);
        state.ckr = hex(ck_next);
        storeSkipped(state, dhPubHex, state.nr, mk);
        state.nr += 1;
    }
}

function _receivingDhRatchet(state, newDhrPub) {
    state.dhr_pub = hex(newDhrPub);
    const myPriv = unhex(state.dhs_priv);
    const dh_out_recv = x25519.getSharedSecret(myPriv, newDhrPub);
    const next1 = kdfRk(unhex(state.rk), dh_out_recv);
    state.rk = hex(next1.rk);
    state.ckr = hex(next1.ck);
    state.nr = 0;
    // Generate new sending DH so our next send rotates too.
    const newSk = x25519.utils.randomPrivateKey();
    const newPub = x25519.getPublicKey(newSk);
    const dh_out_send = x25519.getSharedSecret(newSk, newDhrPub);
    const next2 = kdfRk(unhex(state.rk), dh_out_send);
    state.rk = hex(next2.rk);
    state.cks = hex(next2.ck);
    state.pn = state.ns;
    state.ns = 0;
    state.dhs_priv = hex(newSk);
    state.dhs_pub  = hex(newPub);
}

export function requireRatchetCounter(value) {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw new RangeError("ratchet: invalid message counter");
    }
    return value;
}

// ─── (De)serialization helpers ───────────────────────────────────────
export function serializeState(state) {
    return JSON.stringify(state);
}
export function deserializeState(json) {
    const s = JSON.parse(json);
    if (s.version !== RATCHET_VERSION) {
        throw new Error(`ratchet state version mismatch: ${s.version} != ${RATCHET_VERSION}`);
    }
    return s;
}
