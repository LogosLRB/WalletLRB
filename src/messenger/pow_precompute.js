// src/messenger/pow_precompute.js — background PoW ticket cache
// ──────────────────────────────────────────────────────────────────────
// PoW takes 200ms-5s on the main thread. Doing it ON SEND blocks the UI
// for that whole time and makes "send" feel slow. Solution: while the
// user is composing (active chat open), pre-compute 2-3 PoW tickets in
// the background. When user presses Send, we use a ready ticket → instant.
//
// Ticket = { rid: Uint8Array, seq: number, ctr: number, bits: number, epoch: number }
//   seq    = 53-bit random (same as mailbox.dropFrame)
//   epoch  = floor(Date.now()/1000/30) at compute time
//   bits   = POW_DEFAULT_BITS
//   ctr    = solved counter such that lzbits(sha256(rid||seq||ctr||epoch)) >= bits
//
// Tickets expire when epoch advances + EPOCH_DRIFT (server allows ±2 epochs
// = ±60s). We auto-prune stale ones.

import { sha256 } from "@noble/hashes/sha256";

const EPOCH_SECONDS = 30;
const EPOCH_DRIFT = 2;
const POW_BITS = 20;
const POOL_SIZE_PER_RID = 3;
const YIELD_EVERY = 200_000n;

function _u64be(v) {
    const out = new Uint8Array(8);
    let x = BigInt(v) & ((1n << 64n) - 1n);
    for (let i = 7; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
}
function _lzbits(d) {
    let n = 0;
    for (let i = 0; i < d.length; i++) {
        const b = d[i];
        if (b === 0) { n += 8; continue; }
        let m = b, k = 0;
        while (m !== 0) { m >>= 1; k++; }
        return n + (8 - k);
    }
    return n;
}
function _concat(...parts) {
    let n = 0; for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
}
function _genSeq() {
    const buf = new Uint8Array(7);
    crypto.getRandomValues(buf);
    let n = 0;
    for (let i = 0; i < buf.length; i++) n = n * 256 + buf[i];
    return n % 9007199254740881;
}
function _nowEpoch() {
    return Math.floor(Date.now() / 1000 / EPOCH_SECONDS);
}

async function _solvePow(rid, seq, epoch, bits = POW_BITS) {
    const seqBE = _u64be(seq);
    const epochBE = _u64be(epoch);
    let ctr = 0n;
    while (true) {
        const preimage = _concat(rid, seqBE, _u64be(ctr), epochBE);
        if (_lzbits(sha256(preimage)) >= bits) return Number(ctr);
        ctr += 1n;
        if (ctr % YIELD_EVERY === 0n) await new Promise((r) => setTimeout(r, 0));
        if (ctr > 100_000_000n) throw new Error("pow too hard");
    }
}

// ─── Public API ──────────────────────────────────────────────────────
//
// const pre = createPowPrecomputer();
// pre.setActiveRecipients([rid_u8_1, rid_u8_2]);   // start filling tickets
// const ticket = pre.takeTicket(rid_u8);            // null if not ready
// pre.stop();

export function createPowPrecomputer() {
    /** Map<rid_hex, Array<ticket>> */
    const pool = new Map();
    /** Set<rid_hex> currently being filled */
    const filling = new Set();
    let stopped = false;
    let activeRids = [];

    function _ridHex(rid) {
        let s = "";
        for (let i = 0; i < rid.length; i++) s += rid[i].toString(16).padStart(2, "0");
        return s;
    }

    function _pruneStale() {
        const minEpoch = _nowEpoch() - EPOCH_DRIFT;
        for (const [hex, tickets] of pool.entries()) {
            const live = tickets.filter((t) => t.epoch >= minEpoch);
            if (live.length !== tickets.length) {
                if (live.length === 0) pool.delete(hex);
                else pool.set(hex, live);
            }
        }
    }

    async function _fillOne(rid) {
        const hex = _ridHex(rid);
        if (filling.has(hex)) return;
        filling.add(hex);
        try {
            const tickets = pool.get(hex) || [];
            while (!stopped && tickets.length < POOL_SIZE_PER_RID) {
                const seq = _genSeq();
                const epoch = _nowEpoch();
                let ctr;
                try {
                    ctr = await _solvePow(rid, seq, epoch, POW_BITS);
                } catch { break; }
                if (stopped) break;
                tickets.push({ rid, seq, ctr, bits: POW_BITS, epoch });
                pool.set(hex, tickets);
                // Yield to UI between tickets so we don't hog CPU.
                await new Promise((r) => setTimeout(r, 50));
            }
        } finally {
            filling.delete(hex);
        }
    }

    async function _fillLoop() {
        while (!stopped) {
            _pruneStale();
            for (const rid of activeRids) {
                if (stopped) return;
                const hex = _ridHex(rid);
                const cur = pool.get(hex) || [];
                if (cur.length < POOL_SIZE_PER_RID) {
                    await _fillOne(rid);
                }
            }
            await new Promise((r) => setTimeout(r, 1000));
        }
    }

    /** Caller declares which recipient RIDs are "active" (chat open).
     *  We'll pre-compute tickets only for those. */
    function setActiveRecipients(ridList) {
        activeRids = Array.isArray(ridList) ? ridList.filter((r) => r instanceof Uint8Array && r.length === 32) : [];
    }

    /** Returns a fresh ticket for `rid` (consumes from pool), or null if none. */
    function takeTicket(rid) {
        _pruneStale();
        const hex = _ridHex(rid);
        const tickets = pool.get(hex);
        if (!tickets || tickets.length === 0) return null;
        const t = tickets.shift();
        // Kick off background refill — don't await.
        Promise.resolve().then(() => _fillOne(rid));
        return t;
    }

    function start() {
        if (stopped) return;
        Promise.resolve().then(_fillLoop);
    }
    function stop() {
        stopped = true;
        pool.clear();
        activeRids = [];
    }
    function status() {
        const obj = {};
        for (const [hex, tickets] of pool.entries()) {
            obj[hex.slice(0, 16)] = tickets.length;
        }
        return obj;
    }
    return { start, stop, setActiveRecipients, takeTicket, status };
}
