// Testnet D. One public, signed payment, not a balance, account view or block.
// Reuses the wallet's hybrid envelope profile with disjoint framing and KDF
// context. No wallet secret, RPC, signer or persistent storage is used here.
import { hkdf } from "@noble/hashes/hkdf";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import * as x from "./crypto/x25519.js";
import * as kem from "./crypto/ml_kem.js";
import * as aead from "./crypto/aes_gcm.js";
import { checkLedgerReceipt, checkPaymentSignatures } from "./round_finality.js";

const enc = new TextEncoder();
const tag = enc.encode("LOGOS/TESTNET/D/AUDIT48/v1/one-signed-order\0");
const label = enc.encode("LOGOS/TESTNET/D/AUDIT48/v1/X25519+ML-KEM-768/AES-256-GCM\0");
const request = "lrb48q1.", response = "lrb48r1.";
const reqSize = 32 + 32 + 1184, headerSize = 32 + 1088 + 12, size = 16384;
const check = ok => { if (!ok) throw Error("Invalid audit file"); };
function domain() {
    const d = import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN;
    check(import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && typeof d === "string" && /^[0-9a-f]{64}$/.test(d));
    return d;
}
function decode(s, prefix, length) {
    check(typeof s === "string" && s.length === prefix.length + length * 2 && s.startsWith(prefix));
    const b = hexToBytes(s.slice(prefix.length));
    check(prefix + bytesToHex(b) === s);
    return b;
}
function reader(s) {
    const b = decode(s, request, reqSize);
    check(bytesToHex(b.subarray(0,32)) === domain());
    return b;
}
export function auditCode(s) {
    return bytesToHex(sha256(concatBytes(tag, reader(s)))).slice(0,32);
}
export function auditSession() {
    const d = domain(), a = x.keygen(), b = kem.keygen();
    return { file: request + bytesToHex(concatBytes(hexToBytes(d), a.publicKey, b.publicKey)),
        dh: a.secretKey, dk: b.secretKey, closed: false, busy: false };
}
export function closeAudit(session) {
    if (!session) return;
    session.closed = true;
    session.dh.fill(0);
    session.dk.fill(0);
}
async function messageKey(dh, ss, ad) {
    check(dh.some(n => n !== 0));
    const pair = concatBytes(ss, dh);
    let key;
    try {
        key = hkdf(sha512, pair, sha256(ad), label, 32);
        return await aead.importKey(key);
    } finally { pair.fill(0); key?.fill(0); }
}
// Closed allowlist. Neither index metadata nor the rest of the block travels.
function select(t) {
    const {id, from, to, amount, fee, nonce, network_domain, public_key, pq_public_key,
        signature, pq_signature} = t;
    return {id, from, to, amount, fee, nonce, network_domain, public_key, pq_public_key,
        signature, pq_signature, bundle_verified:false};
}
export function singleOrder(record, row, owner) {
    const v = checkLedgerReceipt(record, row.txid, row.height);
    check(v.verified && (owner === v.from || owner === v.to) && v.from === row.from &&
        v.to === row.to && row.amount === v.amount && row.nonce === v.nonce);
    const tx = select(JSON.parse(record.proof.value).block.txs.find(t => t.id === v.txid));
    check(checkPaymentSignatures(tx));
    return tx;
}
export async function encryptOrder(record, row, owner, file, confirmedCode) {
    const raw = reader(file);
    check(auditCode(file) === confirmedCode);
    const order = singleOrder(record, row, owner);
    const msg = enc.encode(JSON.stringify(order));
    const buf = new Uint8Array(size);
    const ephemeral = x.keygen();
    let dh, ss;
    try {
        check(msg.length <= size - 2);
        new DataView(buf.buffer).setUint16(0, msg.length);
        buf.set(msg, 2);
        dh = x.sharedSecret(ephemeral.secretKey, raw.slice(32,64));
        const result = kem.encapsulate(raw.slice(64));
        ss = result.sharedSecret;
        const nonce = aead.generateNonce();
        const header = concatBytes(ephemeral.publicKey, result.cipherText, nonce);
        const ad = concatBytes(tag, raw, header);
        const ct = await aead.seal(await messageKey(dh,ss,ad), nonce, buf, ad);
        check(ct.length === size + 16);
        return response + bytesToHex(concatBytes(header, ct));
    } finally {
        ephemeral.secretKey.fill(0); dh?.fill(0); ss?.fill(0); msg.fill(0); buf.fill(0);
    }
}
export async function readOrder(session, file) {
    check(session && !session.closed && !session.busy);
    const raw = reader(session.file);
    const b = decode(file, response, headerSize + size + 16);
    const ad = concatBytes(tag, raw, b.subarray(0,headerSize));
    session.busy = true;
    let dh, ss, buf;
    try {
        dh = x.sharedSecret(session.dh, b.slice(0,32));
        ss = kem.decapsulate(b.slice(32,1120), session.dk);
        const key = await messageKey(dh,ss,ad);
        check(!session.closed);
        buf = await aead.open(key, b.subarray(1120,headerSize), b.subarray(headerSize), ad);
        check(!session.closed && buf.length === size);
        const end = 2 + new DataView(buf.buffer,buf.byteOffset).getUint16(0);
        check(end <= size && buf.subarray(end).every(n => n === 0));
        const text = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(buf.subarray(2,end));
        const tx = select(JSON.parse(text));
        check(JSON.stringify(tx) === text && checkPaymentSignatures(tx));
        closeAudit(session);
        return tx;
    } finally { session.busy = false; dh?.fill(0); ss?.fill(0); buf?.fill(0); }
}
