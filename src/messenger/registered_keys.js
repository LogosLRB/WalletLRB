// Laboratory Testnet D directory. Pins and finality receipts come from the
// operator, never from a mailbox request. Keys are indexed by the public
// messenger owner only after verification of the committed account and QC.
import bs58 from "bs58";
import { bytesToHex,hexToBytes } from "@noble/hashes/utils";
import { blake3 } from "@noble/hashes/blake3";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyML } from "../crypto/ml_dsa.js";
import { ED25519_SIG_BYTES, PQ_SIG_BYTES, KEM_PK_BYTES, X25519_PK_BYTES } from "../crypto/constants.js";
import { verifyRegistration33 } from "../round_finality.js";
import { limit } from "../grant_message.js";

function check(ok) {
    if (!ok) throw Error("Registered mailbox binding refused");
}

// The existing client already signs the entire audience, including pathname.
// Both the signed request and the storage namespace therefore bind the pins.
export function registeredAudience(origin, chain, domain) {
    const url = new URL(origin);
    check(url.protocol === "https:" && url.origin === origin &&
        typeof chain === "string" && /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain) &&
        typeof domain === "string" && /^[0-9a-f]{64}$/.test(domain));
    return origin + "/messenger-api/" + chain + "/" + domain;
}

export function registeredDirectory({chain,domain,entries}) {
    check(Array.isArray(entries) && entries.length > 0 && entries.length <= limit);
    const directory = new Map(), heights = new Set();
    for (const {owner,rid,height,record} of entries) {
        check(typeof owner === "string" && !directory.has(owner) && !heights.has(height));
        // Read a single snapshot. Never let a mutable caller change the keys
        // between finality verification and extraction from the signed value.
        const certificate = structuredClone(record);
        const result = verifyRegistration33(certificate,{chain,domain,rid,height});
        check(result.verified && result.rid === rid && result.height === height);
        // verifyRegistration33 recomputes committedPaymentRid(ed,ml), checks
        // both applicant signatures and verifies the dual precommit quorum.
        const grant = JSON.parse(certificate.proof.value).registration;
        const ed = hexToBytes(grant.ed), pq = hexToBytes(grant.ml);
        check(bs58.encode(ed) === owner);
        const proposal = bytesToHex(blake3(new TextEncoder().encode(certificate.proof.value)));
        directory.set(owner, {ed,pq,chain,domain,owner,rid,height,block:result.block,proposal});
        heights.add(height);
    }
    return owner => {
        const keys = directory.get(owner);
        if (!keys) return undefined;
        return {...keys,ed:keys.ed.slice(),pq:keys.pq.slice()};
    };
}

const tag = "LOGOS/MESSENGER/SCAN-KEYS/v1";
const integer = n => Number.isSafeInteger(n) && n>=0;
const hex = (s,n)=>typeof s==="string" && s.length===2*n && /^[0-9a-f]+$/.test(s);
function requireBinding(ok) {
    if (!ok) throw Error("Scan key binding refused");
}

export function scanMessage(account,keys) {
    requireBinding(integer(keys.generation) && keys.generation>0 &&
        integer(keys.validFrom) && integer(keys.expires) && keys.validFrom<keys.expires &&
        hex(keys.x,X25519_PK_BYTES) && hex(keys.kem,KEM_PK_BYTES));
    // The pinned registration supplies the network, account and certified
    // proposal digest. No field supplied by the relay can override them.
    return new TextEncoder().encode(JSON.stringify([tag,account.chain,account.domain,
        account.owner,account.rid,account.height,account.block,account.proposal,
        keys.generation,keys.validFrom,keys.expires,"X25519",keys.x,"ML-KEM-768",keys.kem]));
}

export function scanDigest(account,record) {
    requireBinding(record && Object.keys(record).sort().join()===
        "ed,expires,generation,kem,ml,validFrom,x" && hex(record.ed,ED25519_SIG_BYTES) &&
        hex(record.ml,PQ_SIG_BYTES));
    const data = scanMessage(account,record);
    requireBinding(ed25519.verify(hexToBytes(record.ed),data,account.ed,{zip215:false}) &&
        verifyML(hexToBytes(record.ml),data,account.pq));
    return bytesToHex(blake3(data));
}

// The generation and digest must come from an independent approval.
export function checkedScanKeys(account, record, pin, time) {
    requireBinding(integer(time) && pin && record && pin.generation === record.generation &&
        record.validFrom <= time && time < record.expires);
    requireBinding(pin.digest === scanDigest(account, record));
    return Object.freeze({version:2, mode:"Stealth", scan_pub_x25519:record.x,
        scan_pub_mlkem:record.kem, generation:record.generation});
}
