// Four-seat LOGOS Testnet21 only. Neither endpoint responses nor a
// certificate may choose the release pin. No key material or node access is
// needed to verify a downloaded receipt. This does not replay account state.
import { V1, supportedFormat, isRoundGenesis, roundRules, MAX_ROUND_BYTES } from "./shielded_format.js";
import { shieldedWire } from "./shielded_wire.js";
import { registrationMessage, campaign, micro } from "./grant_message.js";
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { PQ_PK_BYTES, PQ_SIG_BYTES } from "./crypto/constants.js";
import { canonicalForSigning, computeTxId } from "./canonical.js";
import { committedPaymentRid, isCommittedPaymentRid, isBoundPaymentRid, matchesPaymentSender, ridFromEd25519Pub } from "./tx.js";
import { oncePrefix } from "./address51.js";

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
    check(typeof text === "string" && text.length <= max && utf8.encode(text).length <= max);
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

// The authenticated genesis supplies the activation heights. The node still
// enforces prior credits across blocks and all other account state rules.
function checkPaymentBatch(txs, domain, height, protocol) {
    const credits = new Set();
    for (const tx of txs) {
        const sender = tx.from.startsWith(oncePrefix);
        const recipient = tx.to.startsWith(oncePrefix);
        if (protocol?.private_mode_from != null && height >= protocol.private_mode_from) check(sender);
        if (!sender && !recipient) continue;
        if (protocol) {
            const start = protocol.one_use_address_from;
            check(natural(start) && start > 0 && height >= start);
        }
        check(tx.network_domain === domain && isBoundPaymentRid(tx.from, domain) && isBoundPaymentRid(tx.to, domain));
        if (recipient) {
            check(!credits.has(tx.to));
            credits.add(tx.to);
        }
    }
}

function verifySignedFields(tx, txid, domain, record) {
    check(tx.network_domain === domain && tx.from === record.from && tx.to === record.to &&
        tx.amount === record.amount && tx.nonce === record.nonce && tx.from !== tx.to &&
        isBoundPaymentRid(tx.to, domain) && tx.bundle_verified === false &&
        natural(tx.amount) && tx.amount > 0 && natural(tx.nonce) && tx.nonce > 0 &&
        (tx.fee === 0 || tx.fee === 783) && tx.stealth_meta == null && tx.payload == null);
    const ed = bytes(tx.public_key, 32);
    const pq = hex(tx.pq_public_key, PQ_PK_BYTES);
    const body = { ...tx, pq_public_key: pq };
    check(matchesPaymentSender(tx.from, ed, pq, domain) && computeTxId(body) === txid);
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

// Certificates authenticate inclusion. Check the same operation encoding as
// submission, then expose only the public summary. The node verifies the STARK.
function shieldedOps50(list, format, rules) {
    check(Array.isArray(list) && list.length >= 1 && list.length <= 2);
    const seen = new Set();
    return list.map(item => {
        const op = shieldedWire(item);
        check((op.format ?? V1) === format &&
            (format === rules.format || (rules.grace && format === V1 && op.pub_in > 0)));
        for (const nf of op.nf) {
            check(!seen.has(nf));
            seen.add(nf);
        }
        return Object.freeze({ kind: op.pub_in > 0 ? "shield" : op.pub_out > 0 ? "unshield" : "transfer",
            nf: op.nf, cm: op.cm, pub_in: op.pub_in, pub_out: op.pub_out, fee: op.fee, recipient: op.recipient ?? null });
    });
}

function fields(item, names) {
    const keys = names.split(",");
    return item && typeof item === "object" && !Array.isArray(item) &&
        Object.keys(item).length === keys.length && keys.every(k => Object.hasOwn(item, k));
}

function quorum({value, votes}, b, domain, members, committee, feed, plan = null) {
    check(Array.isArray(votes) && votes.length >= 3 && votes.length <= 4);
    const height = b.height;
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
        check(fields(v, "round,sig,step,value,voter") && fields(v.sig, "ed,ml"));
        check(natural(v.voter) && v.voter < 4 && !seen.has(v.voter) && v.round === round &&
            v.step === "Precommit" && encode(v.value) === encode(digest));
        seen.add(v.voter);
        const { classical, pq } = committee[v.voter];
        const message = utf8.encode(encode([context, round, "Precommit", digest, v.voter]));
        dual(message, classical, pq, bytes(v.sig.ed, 64), bytes(v.sig.ml, PQ_SIG_BYTES), true);
    }
    return { round, voters: [...seen] };
}

// Mirrors Rounds::check_validator_rotation. The service transaction has no
// payment domain. The precommit context binds its inclusion to this network.
function rotation(proposal, committee, feed) {
    const {block:b} = proposal;
    check(fields(proposal, "block,observations") && Array.isArray(proposal.observations) &&
        Array.isArray(b.txs) && b.txs.length === 1);
    const t = b.txs[0];
    check(fields(t, "amount,bundle_verified,fee,from,id,nonce,payload,pq_public_key,pq_signature,public_key,signature,to") &&
        fields(t.payload, "kind,pq_pubkey") && t.payload.kind === "AddPqPubkey" &&
        t.from === t.to && natural(t.nonce) && t.nonce > 0 && t.amount === 0 && t.fee === 0 &&
        t.bundle_verified === false && id(t.id));
    const ed = bytes(t.public_key, 32);
    const seat = committee.findIndex(m => bytesToHex(m.classical) === bytesToHex(ed));
    check(seat >= 0 && t.from === ridFromEd25519Pub(ed));
    const {pq} = committee[seat];
    const next = hex(t.payload.pq_pubkey, PQ_PK_BYTES);
    const encoded = encode([...next]);
    check(t.pq_public_key === bytesToHex(pq) && computeTxId(t) === t.id &&
        !committee.some(m => bytesToHex(m.pq) === t.payload.pq_pubkey) &&
        !feed.sources.some(s => encode(s.id.ml) === encoded));
    dual(canonicalForSigning(t), ed, pq, bytes(t.signature, 64), hex(t.pq_signature, PQ_SIG_BYTES));
    return {seat, next};
}

// Never accept a key list supplied by the relay. Each prior QC authenticates
// the exact replacement under the committee *before* that height.
function replayRotations(history, profile, committee, domain, block) {
    if (history === undefined) return;
    check(Array.isArray(history) && history.length > 0 && utf8.encode(encode(history)).length <= MAX_ROUND_BYTES);
    const [,,,members,feed] = profile;
    let previous;
    for (const entry of history) {
        check(fields(entry, "value,votes"));
        const proposal = wire(entry.value, MAX_ROUND_BYTES);
        const b = proposal.block;
        check(natural(b.height) && b.height > (previous?.height ?? 0) && b.height < block.height &&
            id(b.block_hash) && typeof b.prev_hash === "string" && (b.height === 1 || id(b.prev_hash)) &&
            utf8.encode(entry.value).length <= roundRules(profile, b.height).bytes);
        if (previous?.height === b.height - 1) check(previous.block_hash === b.prev_hash);
        const {seat, next} = rotation(proposal, committee, feed);
        quorum(entry, b, domain, members, committee, feed);
        members[seat].ml = [...next];
        committee[seat].pq = next;
        previous = b;
    }
    if (previous.height === block.height - 1) check(previous.block_hash === block.prev_hash);
}

// Also used by the legacy author-only path, which has no rotation evidence.
export function genesisCommittee(genesis, {domain, chain, height}) {
    check(id(domain) && typeof chain === "string" && /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain) &&
        natural(height) && height > 0);
    const profile = wire(genesis, 192 * 1024);
    check(bytesToHex(hash(genesis)) === domain && Array.isArray(profile) && profile.length === 10);
    const rules = roundRules(profile, height);
    const [, rule, allocation, members, feed, payer, online, count, , target] = profile;
    check(isRoundGenesis(profile) && rule === "4/3+dual-from-1" &&
        allocation.chain_id === chain && online === true && count === 0 && target === 0 &&
        isCommittedPaymentRid(payer) &&
        Array.isArray(members) && members.length === 4 && allocation.validators.length === 4 &&
        feed.treasury == null && feed.sources.length === 4);
    const committee = members.map(({ed, ml}, i) => {
        const classical = bytes(ed, 32);
        const pq = bytes(ml, PQ_PK_BYTES);
        check(bytesToHex(classical) === allocation.validators[i].pubkey_hex);
        return { classical, pq };
    });
    for (const key of ["classical", "pq"]) check(new Set(committee.map(m => bytesToHex(m[key]))).size === 4);
    return {profile, committee, rules};
}

function verify(record, expected, mode = "payment") {
    const {txid, domain, height} = expected;
    const {format, genesis, value, rotations} = record.proof;
    const full = mode === "round";
    const registration = format === "registration33-v1";
    const shielded = supportedFormat(format);
    const empty = format === "round49-empty-v1";
    check(record.height === height);
    if (full) check(registration || shielded || empty || format === "round21-v1");
    else if (mode === "registration") check(registration && isCommittedPaymentRid(expected.rid));
    else if (mode === "shielded") check(shielded);
    else check(format === "round21-v1" && id(txid) && record.txid === txid);
    if (registration || shielded || empty) {
        check(fields(record, "height,proof") && fields(record.proof, rotations === undefined ?
            "format,genesis,value,votes" : "format,genesis,rotations,value,votes"));
    }
    const {profile, committee, rules} = genesisCommittee(genesis, expected);
    const [,,,members,feed] = profile;
    const proposal = wire(value, rules.bytes);
    const b = proposal.block;
    check(b.height === height && id(b.block_hash) && typeof b.prev_hash === "string" &&
        (height === 1 || id(b.prev_hash)) && proposal.treasury == null &&
        Array.isArray(b.txs) && (registration || shielded || empty ? b.txs.length === 0 : b.txs.length > 0) &&
        b.txs.length <= rules.batch && natural(b.timestamp_ms) &&
        (mode !== "payment" || record.timestamp_ms === b.timestamp_ms));
    if (full) check(Array.isArray(proposal.observations));
    if (rotations !== undefined) check(expected.seat == null && record.proof.handoff === undefined);
    replayRotations(rotations, profile, committee, domain, b);
    const plan = seatPolicy(record.proof.handoff, expected.seat, height, domain, members, committee, feed);
    let tx, ops, change;
    if (shielded) {
        check(!plan && fields(proposal, "block,observations,shielded"));
        ops = shieldedOps50(proposal.shielded, format, rules);
    } else if (registration) {
        const g = proposal.registration;
        check(g && fields(g, "campaign,domain,ed,ml,pq,rid,sig") &&
            g.domain === domain && g.campaign === campaign && (full || g.rid === expected.rid) && !plan);
        const ed = hex(g.ed, 32);
        const ml = hex(g.ml, PQ_PK_BYTES);
        check(committedPaymentRid(ed, ml) === g.rid);
        dual(registrationMessage(domain, g.rid), ed, ml, hex(g.sig, 64), hex(g.pq, PQ_SIG_BYTES));
    } else if (empty) {
        check(fields(proposal, "block,observations") && !plan);
    } else if (b.txs.some(t => t.payload !== undefined)) {
        check(full && expected.seat == null);
        change = rotation(proposal, committee, feed);
    } else {
        check(proposal.registration === undefined && proposal.shielded === undefined);
        checkPaymentBatch(b.txs, domain, height, profile[2].protocol);
        if (full) {
            for (const item of b.txs) verifySignedFields(item, item.id, domain, item);
        } else {
            const matches = b.txs.filter(t => t.id === txid);
            check(matches.length === 1);
            tx = matches[0];
            verifySignedFields(tx, txid, domain, record);
        }
    }
    const {round, voters} = quorum(record.proof, b, domain, members, committee, feed, plan);
    const result = {verified:true, height, round, block:b.block_hash, voters};
    if (full) {
        const kind = registration ? "registration" : shielded ? "shielded" : empty ? "empty" :
            change ? "rotation" : "payment";
        const current = bytesToHex(hash(encode(members)));
        if (expected.floor?.height === height - 1 && expected.floor.nextCommittee !== undefined)
            check(expected.floor.nextCommittee === current);
        if (change) members[change.seat].ml = [...change.next];
        return {...result, kind, committee, nextCommittee:change ? bytesToHex(hash(encode(members))) : current};
    }
    if (registration) return {...result, rid:expected.rid, micro};
    if (shielded) return {...result, format, shielded:Object.freeze(ops)};
    return {...result, txid, from:tx.from, to:tx.to, amount:tx.amount, nonce:tx.nonce};
}

// Internal to blockOrigin. Check the entire populated or empty round once
// and use this same pre-round committee for the proposer signature.
export function verifyRoundCertificate(record, expected) {
    return verify(record, expected, "round");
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
    try { return verify(record, expected, "registration"); }
    catch { return { verified: false }; }
}

export function checkRegistrationReceipt(record, height) {
    try {
        check(import.meta.env?.VITE_LOGOS_TESTNET21 === "1");
        const rid = wire(record.proof.value, MAX_ROUND_BYTES).registration.rid;
        return verifyRegistration33(record, { rid, height, domain: import.meta.env.VITE_BOUND_PAYMENT_DOMAIN,
            chain: import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID });
    } catch { return { verified: false }; }
}

/** LRB50 candidate: quorum certificate of a shielded round (public operation fields only). */
export function verifyShielded50(record, expected) {
    try { return verify(record, expected, "shielded"); }
    catch { return { verified: false }; }
}
