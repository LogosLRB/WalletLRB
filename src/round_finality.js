// Four-seat LOGOS Testnet21 only. Neither endpoint responses nor a
// certificate may choose the release pin. No key material or node access is
// needed to verify a downloaded receipt. This does not replay account state.
import { registrationMessage, campaign, micro } from "./grant_message.js";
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
// A point's subgroup is a property of its complete encoding. Remember
// only committee public keys, never signature decisions or account keys.
// Each R, verification equation and ML-DSA signature is checked on every use.
const committeePoints = new Set();
function checkPoint(encoded, committee) {
    const key = committee ? bytesToHex(encoded) : null;
    if (committee && committeePoints.has(key)) return;
    const p = ed25519.ExtendedPoint.fromHex(encoded, false);
    check(!p.isSmallOrder() && p.isTorsionFree());
    if (committee) {
        if (committeePoints.size >= 8) committeePoints.clear();
        committeePoints.add(key);
    }
}
function dual(message, ed, pq, classical, postQuantum, committee = false) {
    checkPoint(ed, committee);
    checkPoint(classical.subarray(0, 32), false);
    check(ed25519.verify(classical, message, ed, { zip215: false }));
    check(verifyPq(postQuantum, message, pq));
}

// The activation height and plan digest come from the trusted release. Only
// a signed change of one seat is supported. Never learn a pin from the RPC.
function seatPolicy(raw, trusted, height, domain, members, committee, feed) {
    if (trusted == null) {
        check(raw === undefined);
        return null;
    }
    const { activation, pin } = trusted;
    check(id(pin) && natural(activation) && activation > 0 && activation % 233 === 0);
    if (raw === undefined && height < activation) return null;
    const { plan, outgoing, incoming } = wire(raw, 256 * 1024);
    const tag = "LOGOS/TESTNET25/SEAT/v1";
    check(bytesToHex(hash(encode([tag, plan]))) === pin &&
        plan.domain === domain && plan.activation === activation &&
        natural(plan.anchor) && plan.anchor > 0 && plan.anchor < activation &&
        id(plan.block) && natural(plan.slot) && plan.slot < 4);
    const { ed, ml } = plan.incoming;
    const next = { classical:bytes(ed, 32), pq:bytes(ml, PQ_PK_BYTES) };
    for (const other of [...members, ...feed.sources.map(s => s.id)]) {
        check(encode(ed) !== encode(other.ed) && encode(ml) !== encode(other.ml));
    }
    const after = committee.slice();
    after[plan.slot] = next;
    for (const [phase, approvals, group] of [["outgoing",outgoing,committee],["incoming",incoming,after]]) {
        check(Array.isArray(approvals) && approvals.length >= 3 && approvals.length <= 4);
        const seen = new Set();
        for (const { voter, sig } of approvals) {
            check(natural(voter) && voter < 4 && !seen.has(voter));
            seen.add(voter);
            const { classical, pq } = group[voter];
            dual(utf8.encode(encode([tag, pin, phase, voter])), classical, pq,
                bytes(sig.ed, 64), bytes(sig.ml, PQ_SIG_BYTES));
        }
        check(seen.has(plan.slot));
    }
    if (height < activation) return null;
    members[plan.slot] = { ed, ml };
    committee[plan.slot] = next;
    return pin;
}

function verifySignedFields(tx, txid, domain, record) {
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
}

// Verifies sender authorization only. No claim about inclusion or finality.
export function checkPaymentSignatures(tx) {
    try {
        const domain = import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN;
        check(import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && id(domain) && id(tx.id));
        verifySignedFields(tx, tx.id, domain, tx);
        return true;
    } catch { return false; }
}

// LRB50 candidate: a shielded round carries only public operation data (no amounts beyond pub_in/pub_out).
const OP50 = "anchor,cm,enc,fee,nf,proof,pub_in,pub_out,recipient";
function shieldedOps50(list) {
    check(Array.isArray(list) && list.length >= 1 && list.length <= 2);
    return list.map(op => {
        const keys = Object.keys(op).sort();
        check(keys.join() === OP50 || keys.join() === OP50.replace(",recipient", ""));
        check(id(op.anchor) && Array.isArray(op.nf) && op.nf.length === 2 && op.nf.every(id) &&
            Array.isArray(op.cm) && op.cm.length === 2 && op.cm.every(id) && op.fee === 783 &&
            natural(op.pub_in) && natural(op.pub_out) && !(op.pub_in > 0 && op.pub_out > 0) &&
            (op.pub_out > 0) === (op.recipient !== undefined) &&
            (op.recipient === undefined || isCommittedPaymentRid(op.recipient)) &&
            Array.isArray(op.enc) && op.enc.length === 2 && op.enc.every(e => typeof e === "string" && e.length === 1640) &&
            typeof op.proof === "string" && op.proof.length <= 240000);
        return Object.freeze({ kind: op.pub_in > 0 ? "shield" : op.pub_out > 0 ? "unshield" : "transfer",
            nf: op.nf, cm: op.cm, pub_in: op.pub_in, pub_out: op.pub_out, fee: op.fee, recipient: op.recipient ?? null });
    });
}

function verify(record, expected, registration = false) {
    const shielded = registration === "shielded50";
    if (shielded) registration = false;
    const { txid, domain, chain, height } = expected;
    check((registration ? isCommittedPaymentRid(expected.rid) : shielded ? txid === undefined : id(txid)) && id(domain) && typeof chain === "string" &&
        /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain) && natural(height) && height > 0);
    check((registration || shielded ? record.txid === undefined : record.txid === txid) && record.height === height);
    const { format, genesis, value, votes } = record.proof;
    check(format === (registration ? "registration33-v1" : shielded ? "shielded50-v1" : "round21-v1") && Array.isArray(votes) && votes.length >= 3 && votes.length <= 4);
    if (registration || shielded) {
        const fields = (item, names) => Object.keys(item).sort().join() === names;
        check(fields(record, "height,proof") && fields(record.proof, "format,genesis,value,votes"));
        for (const vote of votes) check(fields(vote, "round,sig,step,value,voter") && fields(vote.sig, "ed,ml"));
    }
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
    const plan = seatPolicy(record.proof.handoff, expected.seat, height, domain, members, committee, feed);
    const proposal = wire(value, 512 * 1024);
    const b = proposal.block;
    check(b.height === height && id(b.block_hash) && typeof b.prev_hash === "string" &&
        (height === 1 || id(b.prev_hash)) && proposal.treasury == null &&
        Array.isArray(b.txs) && (registration || shielded ? b.txs.length === 0 : b.txs.length > 0) && b.txs.length <= batch &&
        natural(b.timestamp_ms) && (registration || shielded || record.timestamp_ms === b.timestamp_ms));
    let tx, ops;
    if (shielded) {
        check(proposal.registration === undefined && !plan &&
            Object.keys(proposal).sort().join() === "block,observations,shielded");
        ops = shieldedOps50(proposal.shielded);
    } else if (registration) {
        const g = proposal.registration;
        check(g && Object.keys(g).sort().join() === "campaign,domain,ed,ml,pq,rid,sig" &&
            g.domain === domain && g.campaign === campaign && g.rid === expected.rid && !plan);
        const ed = hex(g.ed, 32);
        const ml = hex(g.ml, PQ_PK_BYTES);
        check(committedPaymentRid(ed, ml) === g.rid);
        dual(registrationMessage(domain, g.rid), ed, ml, hex(g.sig, 64), hex(g.pq, PQ_SIG_BYTES));
    } else {
        check(proposal.registration === undefined && proposal.shielded === undefined);
        const matches = b.txs.filter(t => t.id === txid);
        check(matches.length === 1);
        tx = matches[0];
        verifySignedFields(tx, txid, domain, record);
    }
    const epoch = Math.floor(height / 233);
    const contextBody = [plan ? "LOGOS/TESTNET25/ROUNDS/v1" : "LOGOS/LAB12/ROUND",
        Array.from(hexToBytes(domain)), members, feed, epoch, height, b.prev_hash];
    if (plan) contextBody.push(plan);
    const context = Array.from(hash(encode(contextBody)));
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
        dual(message, classical, pq, bytes(v.sig.ed, 64), bytes(v.sig.ml, PQ_SIG_BYTES), true);
    }
    if (registration) return { verified: true, height, rid: expected.rid, micro,
        round, block: b.block_hash, voters: [...seen] };
    if (shielded) return { verified: true, height, round, block: b.block_hash, voters: [...seen], shielded: Object.freeze(ops) };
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
    const pin = import.meta.env.VITE_LOGOS_SEAT25_PIN;
    const at = import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
    const seat = pin === undefined && at === undefined ? null : { pin, activation: Number(at) };
    return verifyFinality(record, { txid, height, domain, chain: import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID, seat });
}

export function checkLedgerReceipt(record, txid, height) {
    return checkReleaseReceipt(record, txid, height, import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN);
}

export function verifyRegistration33(record, expected) {
    try { return verify(record, expected, true); }
    catch { return { verified: false }; }
}

export function checkRegistrationReceipt(record, height) {
    try {
        check(import.meta.env?.VITE_LOGOS_TESTNET21 === "1");
        const rid = wire(record.proof.value, 512 * 1024).registration.rid;
        return verifyRegistration33(record, { rid, height, domain: import.meta.env.VITE_BOUND_PAYMENT_DOMAIN,
            chain: import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID });
    } catch { return { verified: false }; }
}

/** LRB50 candidate: quorum certificate of a shielded round (public operation fields only). */
export function verifyShielded50(record, expected) {
    try { return verify(record, { ...expected, txid: undefined }, "shielded50"); }
    catch { return { verified: false }; }
}
