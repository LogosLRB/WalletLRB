// Fixed four-member LOGOS Testnet21 only. Neither endpoint responses nor a
// certificate may choose the release pin. No key material or node access is
// needed to verify a downloaded receipt. This does not replay account state.
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { PQ_PK_BYTES, PQ_SIG_BYTES } from "./crypto/constants.js";
import { canonicalForSigning, computeTxId } from "./canonical.js";
import { committedPaymentRid, isCommittedPaymentRid } from "./tx.js";

const utf8 = new TextEncoder();
const hash = text => blake3(utf8.encode(text));
const id = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const natural = value => Number.isSafeInteger(value) && value >= 0;
const check = ok => { if (!ok) throw new Error("Invalid Testnet21 certificate"); };
const encode = value => JSON.stringify(value);
function bytes(v, size) {
    check(Array.isArray(v) && v.length === size);
    for (const n of v) check(natural(n) && n <= 255);
    return Uint8Array.from(v);
}
function hex(v, size) {
    check(typeof v === "string" && v.length === size * 2 && /^[a-f0-9]+$/.test(v));
    return hexToBytes(v);
}
function wire(text, max) {
    check(typeof text === "string" && text.length <= max);
    const v = JSON.parse(text);
    // The Rust round hashes use ordered serde_json. Reject any data loss on
    // parsing, duplicate fields, alternate encodings and rounded integers.
    check(encode(v) === text);
    return v;
}
function dual(message, ed, pq, classical, postQuantum) {
    const point = ed25519.ExtendedPoint;
    for (const encoded of [ed, classical.subarray(0, 32)]) {
        const p = point.fromHex(encoded, false);
        check(!p.isSmallOrder() && p.isTorsionFree());
    }
    check(ed25519.verify(classical, message, ed, { zip215: false }));
    check(verifyPq(postQuantum, message, pq));
}

function verify(record, expected) {
    const { txid, domain, chain, height } = expected;
    check(id(txid) && id(domain) && typeof chain === "string" &&
        /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain) && natural(height) && height > 0);
    check(record.txid === txid && record.height === height);
    const { format, genesis, value, votes } = record.proof;
    check(format === "round21-v1" && Array.isArray(votes) && votes.length >= 3 && votes.length <= 4);
    const profile = wire(genesis, 192 * 1024);
    check(bytesToHex(hash(genesis)) === domain && Array.isArray(profile) && profile.length === 10);
    const [tag, rule, allocation, members, feed, payer, online, count, batch, target] = profile;
    check(tag === "LOGOS/TESTNET21/GENESIS/v1" && rule === "4/3+dual-from-1" &&
        allocation.chain_id === chain && online === true && count === 0 && target === 0 &&
        natural(batch) && batch >= 1 && batch <= 16 && isCommittedPaymentRid(payer) &&
        Array.isArray(members) && members.length === 4 && allocation.validators.length === 4 &&
        feed.treasury == null && feed.sources.length === 4);
    const committee = members.map(({ed, ml}, i) => {
        const classical = bytes(ed, 32);
        const pq = bytes(ml, PQ_PK_BYTES);
        check(bytesToHex(classical) === allocation.validators[i].pubkey_hex);
        return { classical, pq };
    });
    for (const key of ["classical", "pq"]) check(new Set(committee.map(m => bytesToHex(m[key]))).size === 4);
    const proposal = wire(value, 512 * 1024);
    const b = proposal.block;
    check(b.height === height && id(b.block_hash) && typeof b.prev_hash === "string" &&
        (height === 1 || id(b.prev_hash)) && proposal.treasury == null &&
        Array.isArray(b.txs) && b.txs.length > 0 && b.txs.length <= batch &&
        natural(b.timestamp_ms) && record.timestamp_ms === b.timestamp_ms);
    const matches = b.txs.filter(t => t.id === txid);
    check(matches.length === 1);
    const tx = matches[0];
    check(tx.network_domain === domain && tx.from === record.from && tx.to === record.to &&
        tx.amount === record.amount && tx.nonce === record.nonce && tx.from !== tx.to &&
        isCommittedPaymentRid(tx.to) && tx.bundle_verified === false &&
        natural(tx.amount) && tx.amount > 0 && natural(tx.nonce) && tx.nonce > 0 &&
        (tx.fee === 0 || tx.fee === 783) && tx.stealth_meta == null && tx.payload == null);
    const ed = bytes(tx.public_key, 32);
    const pq = hex(tx.pq_public_key, PQ_PK_BYTES);
    const body = { ...tx, pq_public_key: pq };
    check(committedPaymentRid(ed, pq) === tx.from && computeTxId(body) === txid);
    dual(canonicalForSigning(body), ed, pq, bytes(tx.signature, 64), hex(tx.pq_signature, PQ_SIG_BYTES));
    const epoch = Math.floor(height / 233);
    const context = Array.from(hash(encode(["LOGOS/LAB12/ROUND", Array.from(hexToBytes(domain)),
        members, feed, epoch, height, b.prev_hash])));
    const digest = Array.from(hash(value));
    const seen = new Set();
    const round = votes[0].round;
    check(natural(round));
    for (const v of votes) {
        check(natural(v.voter) && v.voter < 4 && !seen.has(v.voter) && v.round === round &&
            v.step === "Precommit" && encode(v.value) === encode(digest));
        seen.add(v.voter);
        const { classical, pq } = committee[v.voter];
        const message = utf8.encode(encode([context, round, "Precommit", digest, v.voter]));
        dual(message, classical, pq, bytes(v.sig.ed, 64), bytes(v.sig.ml, PQ_SIG_BYTES));
    }
    return { verified: true, height, txid, round, block: b.block_hash, voters: [...seen],
        from: tx.from, to: tx.to, amount: tx.amount, nonce: tx.nonce };
}

export function verifyFinality(record, expected) {
    try { return verify(record, expected); }
    catch { return { verified: false }; }
}

// All three values are supplied by the release build. Browser and explorer
// use the identical verifier; a configured or user-selected RPC cannot re-pin.
export function checkReleaseReceipt(record, txid, height, domain) {
    if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1" ||
        domain !== import.meta.env.VITE_BOUND_PAYMENT_DOMAIN) return { verified: false };
    return verifyFinality(record, { txid, height, domain, chain: import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID });
}

export function checkLedgerReceipt(record, txid, height) {
    return checkReleaseReceipt(record, txid, height, import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN);
}
