// Browser module for the fixed four-member Testnet D. Build alongside src/blockOrigin.js.
// Neither network identity nor a previous checkpoint is derived from an RPC.
import { blake3 } from "@noble/hashes/blake3";
import { hexToBytes } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { checkBlockOrigin } from "./blockOrigin.js";
export { checkBlockOrigin, checkLedgerReceipt, checkRegistrationReceipt } from "./blockOrigin.js";

const utf8 = new TextEncoder();
const encode = value => JSON.stringify(value);
const digest = text => Array.from(blake3(utf8.encode(text)));
const id = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const nat = n => Number.isSafeInteger(n) && n >= 0;
const check = ok => { if (!ok) throw Error("Invalid round certificate"); };
const denied = () => ({verified:false});
function fields(obj, names) {
    check(obj && typeof obj === "object" && !Array.isArray(obj) &&
        Object.keys(obj).length === names.length && names.every(k => Object.hasOwn(obj,k)));
}
function parse(text, max) {
    check(typeof text === "string" && text.length <= max && utf8.encode(text).length <= max);
    const value = JSON.parse(text);
    check(encode(value) === text);
    return value;
}
function bytes(values, count) {
    check(Array.isArray(values) && values.length === count);
    for (const n of values) check(nat(n) && n < 256);
    return Uint8Array.from(values);
}
function profile(height) {
    const chain = import.meta.env?.VITE_BOUND_PAYMENT_CHAIN_ID;
    const domain = import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN;
    check(import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && id(domain) &&
        typeof chain === "string" && /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain));
    // The v49 round route does not carry a seat-change certificate.
    const pin = import.meta.env.VITE_LOGOS_SEAT25_PIN, activation = import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
    if (pin !== undefined || activation !== undefined) {
        const at = Number(activation);
        check(id(pin) && nat(at) && String(at) === activation && at % 233 === 0 && at > height);
    }
    return {chain,domain};
}

// Rust lrb_core/src/round12.rs::context_at, check_members and verify_member.
// The author-only result must never be treated as a quorum on its own.
// checkBlockOrigin already validated the genesis hash, committee, proposer,
// both proposer signatures and both block digests. Verify the empty QC here.
function emptyQuorum(proof, block, domain) {
    const [,,,members,feed] = parse(proof.genesis,192*1024);
    const context = digest(encode(["LOGOS/LAB12/ROUND",Array.from(hexToBytes(domain)),
        members,feed,Math.floor(block.height/233),block.height,block.prev_hash]));
    const value = digest(proof.value);
    const seen = new Set();
    const round = proof.votes[0].round;
    check(nat(round));
    for (const v of proof.votes) {
        check(nat(v.voter) && v.voter < 4 && !seen.has(v.voter) &&
            v.round === round && v.step === "Precommit" && encode(v.value) === encode(value));
        seen.add(v.voter);
        const key = members[v.voter];
        const msg = utf8.encode(encode([context,round,"Precommit",value,v.voter]));
        const sig = bytes(v.sig.ed,64);
        const r = ed25519.ExtendedPoint.fromHex(sig.subarray(0,32),false);
        check(!r.isSmallOrder() && r.isTorsionFree());
        check(ed25519.verify(sig,msg,bytes(key.ed,32),{zip215:false}));
        check(verifyPq(bytes(v.sig.ml,3309),msg,bytes(key.ml,1952)));
    }
}

// Explicit height is required. Optional floor is a local, previously trusted
// checkpoint, not a hint. In that mode only its immediate successor is allowed.
export function checkRound49(record, height, floor) {
    try {
        check(nat(height) && height > 0);
        const {chain,domain} = profile(height);
        fields(record,["height","proof"]);
        check(record.height === height);
        const {proof} = record;
        fields(proof,["format","genesis","value","votes"]);
        check(Array.isArray(proof.votes) && proof.votes.length >= 3 && proof.votes.length <= 4);
        for (const vote of proof.votes) {
            fields(vote,["round","step","value","voter","sig"]);
            fields(vote.sig,["ed","ml"]);
        }
        const value = parse(proof.value,512*1024);
        const empty = proof.format === "round49-empty-v1";
        const grant = proof.format === "registration33-v1";
        const shielded = proof.format === "shielded50-v1";
        check(empty || grant || shielded || proof.format === "round21-v1");
        fields(value,grant ? ["registration","block","observations"] : shielded ? ["shielded","block","observations"] : ["block","observations"]);
        const b = value.block;
        check(b.height === height && Array.isArray(value.observations) && Array.isArray(b.txs));
        check((empty || grant || shielded) ? b.txs.length === 0 : b.txs.length > 0);
        if (floor !== undefined) {
            check(floor.domain === domain && floor.chain === chain && nat(floor.height) &&
                floor.height > 0 && floor.height + 1 === height && id(floor.block) && floor.block === b.prev_hash);
            if (floor.timestamp_ms !== undefined) check(nat(floor.timestamp_ms) && floor.timestamp_ms <= b.timestamp_ms);
        }
        const author = checkBlockOrigin({genesis:proof.genesis, block:b, certificate:empty ? null : record},
            {domain,chain,height,floor});
        check(author.proposerDual === true && author.block === b.block_hash && author.height === height);
        if (empty) {
            check(author.mode === "author-only" && author.payments === 0);
            emptyQuorum(proof,b,domain);
        } else {
            check(author.mode === "quorum" && author.certifiedInclusion === true &&
                author.quorum === proof.votes.length && author.operation === (grant ? "registration" : shielded ? "shielded" : "payment"));
        }
        const checkpoint = Object.freeze({chain,domain,height,block:b.block_hash,timestamp_ms:b.timestamp_ms});
        return Object.freeze({verified:true,certifiedRound:true,proposerDual:true,quorum:proof.votes.length,
            round:proof.votes[0].round,operation:empty ? "empty" : author.operation,payments:b.txs.length,
            block:b.block_hash,height,previous:b.prev_hash,seat:author.seat,checkpoint,
            linked:floor !== undefined,stateVerified:false,freshnessVerified:false});
    } catch { return denied(); }
}

// A missing, repeated, unordered or disconnected certificate rejects the entire
// range. Do not advance a saved checkpoint until this result is verified.
export function checkRoundRange49(records, floor) {
    try {
        check(floor && nat(floor.height) && Array.isArray(records) && records.length > 0 && records.length <= 32);
        const results = [];
        let checkpoint = floor;
        for (const record of records) {
            const r = checkRound49(record,checkpoint.height + 1,checkpoint);
            check(r.verified && r.linked);
            checkpoint = r.checkpoint;
            results.push(r);
        }
        return Object.freeze({verified:true,linked:true,first:results[0].height,last:checkpoint.height,
            count:results.length,rounds:Object.freeze(results),checkpoint,stateVerified:false,freshnessVerified:false});
    } catch { return denied(); }
}
