import { asU64 } from "./uint.js";
// Byte-exact JavaScript port of the Rust canonical_for_signing dispatcher.
//
// Source-of-truth references (verified by reading these files line-by-line
// before porting):
//   * lrb_core/src/types.rs:198-218  — Tx::canonical_bytes (legacy v1)
//   * lrb_core/src/types.rs:243-287  — Tx::canonical_bytes_v2
//   * lrb_core/src/types.rs:294-300  — Tx::canonical_for_signing dispatcher
//   * lrb_core/src/types.rs:79-85    — StealthMeta::canonical_repr
//   * lrb_core/src/types.rs:114-125  — TxPayload::canonical_repr (variant tag 0x01)
//   * lrb_core/src/stealth_registry.rs:193-219 — StealthIdentity::canonical_bytes
//   * lrb_core/src/pq.rs:73-78        — pq_pk_commitment (blake3(PQ_VERSION_TAG || pk))
//   * lrb_core/src/pq.rs:33           — PQ_VERSION_TAG = "Φ:PQ:v1"
//   * lrb_core/src/types.rs:224       — CANONICAL_V2_TAG = "Φ:V2:v1"
//
// The cross-compat test suite spawns `target/release/examples/canonical_helper`
// for each fixture and asserts byte equality between the Rust output and
// what this module produces.

import { sha256 } from "@noble/hashes/sha2";
import { blake3 as blake3Hash } from "@noble/hashes/blake3";

import {
    KEM_CT_BYTES,
    KEM_PK_BYTES,
    KEM_SK_BYTES,
    PQ_VERSION_TAG,
} from "./crypto/constants.js";

const CANONICAL_V2_TAG = "\u{03A6}:V2:v1"; // "Φ:V2:v1" — verified types.rs:224
const TEXT_ENCODER = new TextEncoder();

// ─── helpers ──────────────────────────────────────────────────

function utf8(s) {
    return TEXT_ENCODER.encode(s);
}

function u64BE(n) {
    // Match Rust `u64::to_be_bytes()`. We use BigInt to avoid 53-bit precision
    // issues for values > 2^53.
    const out = new Uint8Array(8);
    let bn = asU64(n);
    for (let i = 7; i >= 0; i--) {
        out[i] = Number(bn & 0xffn);
        bn >>= 8n;
    }
    return out;
}

function u32BE(n) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n >>> 0, false);
    return out;
}

function concat(parts) {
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

function asU8(v, name) {
    if (v instanceof Uint8Array) return v;
    if (Array.isArray(v)) {
        for (const byte of v) {
            if (!Number.isInteger(byte) || byte < 0 || byte > 255) throw new TypeError(`${name} must contain bytes`);
        }
        return new Uint8Array(v);
    }
    if (typeof v === "string") return hexToBytes(v);
    throw new TypeError(`${name} must be Uint8Array | number[] | hex string`);
}

function hexToBytes(s) {
    if (typeof s !== "string" || s.length % 2 !== 0 || /[^0-9a-f]/i.test(s)) {
        throw new TypeError(`bad hex string`);
    }
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

// ─── pq_pk_commitment — pq.rs:73 ──────────────────────────────

/**
 * `blake3(PQ_VERSION_TAG || pq_pk_bytes)` — returns 32 bytes.
 * Mirrors `lrb_core::pq::pq_pk_commitment` exactly.
 */
export function pqPkCommitment(pqPkBytes) {
    const tag = utf8(PQ_VERSION_TAG);
    const buf = concat([tag, pqPkBytes]);
    return blake3Hash(buf);
}

// ─── StealthIdentity.canonical_bytes — stealth_registry.rs:193 ─

/**
 * Deterministic byte form of a StealthIdentity. Layout (mirrors Rust):
 *   version (1B) | mode (1B: 0=Stealth, 1=Transparent)
 *   | scan_pub_x25519 (32B)
 *   | scan_pub_mlkem_len (4B BE u32) | scan_pub_mlkem (variable)
 *   | sks_present (1B): 0 or 1
 *   if 1: transparent_scan_sk_x25519 (32B)
 *         | transparent_scan_sk_mlkem_len (4B BE u32) | transparent_scan_sk_mlkem
 *   | registered_at_block (8B BE u64)
 *   | registered_at_unix  (8B BE u64)
 */
export function stealthIdentityCanonicalBytes(identity) {
    if (typeof identity !== "object" || identity === null) {
        throw new TypeError("identity must be an object");
    }
    const version = identity.version;
    if (version !== 1 && version !== 2) throw new RangeError("Unsupported Stealth version");
    let modeByte;
    if (identity.mode === "Stealth") modeByte = 0x00;
    else if (identity.mode === "Transparent") modeByte = 0x01;
    else throw new TypeError(`unknown StealthMode: ${identity.mode}`);

    const scanPubX25519 = asU8(identity.scan_pub_x25519, "scan_pub_x25519");
    if (scanPubX25519.length !== 32) {
        throw new TypeError(`scan_pub_x25519 must be 32 bytes (got ${scanPubX25519.length})`);
    }
    const scanPubMlkem = asU8(identity.scan_pub_mlkem, "scan_pub_mlkem");
    if (scanPubMlkem.length !== KEM_PK_BYTES) {
        throw new TypeError(
            `scan_pub_mlkem must be ${KEM_PK_BYTES} bytes (got ${scanPubMlkem.length})`,
        );
    }

    const spendingKey = identity.spend_pub == null ? null : asU8(identity.spend_pub, "spend_pub");
    if (version === 2 ? spendingKey?.length !== 32 : spendingKey !== null) throw new TypeError("Invalid spending key for Stealth version");
    const transparent = identity.mode === "Transparent";
    if ((identity.transparent_scan_sk_x25519 != null) !== transparent ||
            (identity.transparent_scan_sk_mlkem != null) !== transparent) throw new TypeError("Scan key disclosure does not match registry mode");
    const parts = [
        new Uint8Array([version]),
        new Uint8Array([modeByte]),
        ...(spendingKey ? [spendingKey] : []),
        scanPubX25519,
        u32BE(scanPubMlkem.length),
        scanPubMlkem,
    ];

    const tSkX = identity.transparent_scan_sk_x25519;
    const tSkKem = identity.transparent_scan_sk_mlkem;
    if (tSkX != null && tSkKem != null) {
        const skX = asU8(tSkX, "transparent_scan_sk_x25519");
        if (skX.length !== 32) throw new TypeError("transparent_scan_sk_x25519 must be 32 bytes");
        const skKem = asU8(tSkKem, "transparent_scan_sk_mlkem");
        if (skKem.length !== KEM_SK_BYTES) {
            throw new TypeError(`transparent_scan_sk_mlkem must be ${KEM_SK_BYTES} bytes`);
        }
        parts.push(new Uint8Array([0x01]));
        parts.push(skX);
        parts.push(u32BE(skKem.length));
        parts.push(skKem);
    } else {
        parts.push(new Uint8Array([0x00]));
    }

    parts.push(u64BE(identity.registered_at_block ?? 0));
    parts.push(u64BE(identity.registered_at_unix ?? 0));

    return concat(parts);
}

// ─── StealthMeta.canonical_repr — types.rs:79 ────────────────

/** version (1B) || ephemeral_x25519 (32B) || mlkem_ct (1088B) */
export function stealthMetaCanonicalRepr(meta) {
    if (typeof meta !== "object" || meta === null) {
        throw new TypeError("meta must be an object");
    }
    const version = meta.version;
    if (version !== 1 && version !== 2) throw new RangeError("Unsupported Stealth version");
    const eph = asU8(meta.ephemeral_x25519, "ephemeral_x25519");
    if (eph.length !== 32) throw new TypeError("ephemeral_x25519 must be 32 bytes");
    const ct = asU8(meta.mlkem_ct, "mlkem_ct");
    if (ct.length !== KEM_CT_BYTES) {
        throw new TypeError(`mlkem_ct must be ${KEM_CT_BYTES} bytes`);
    }
    return concat([new Uint8Array([version]), eph, ct]);
}

// ─── TxPayload.canonical_repr — types.rs:114 ─────────────────

/** kind_tag (1B = 0x01 for RegisterStealthIdentity) || identity.canonical_bytes() */
export function txPayloadCanonicalRepr(payload) {
    if (typeof payload !== "object" || payload === null) {
        throw new TypeError("payload must be an object");
    }
    if (payload.kind === "RegisterStealthIdentity") {
        const inner = stealthIdentityCanonicalBytes(payload.identity);
        return concat([new Uint8Array([0x01]), inner]);
    }
    if (payload.kind === "AddPqPubkey") {
        const key = asU8(payload.pq_pubkey, "pq_pubkey");
        if (key.length !== 1952) throw new TypeError("expected an ML-DSA-65 public key");
        return concat([new Uint8Array([0x02]), u32BE(key.length), key]);
    }
    throw new TypeError(`unknown TxPayload kind: ${payload.kind}`);
}

// ─── core canonical builders ─────────────────────────────────

/**
 * Build the byte INPUT to SHA-256 for canonical_bytes_v1 (legacy).
 * Returns the input bytes; caller hashes if it wants a digest.
 */
function v1Input(tx) {
    const parts = [
        utf8(tx.from),
        utf8("|"),
        utf8(tx.to),
        utf8("|"),
        u64BE(tx.amount),
        utf8("|"),
        u64BE(tx.nonce),
    ];
    const fee = asU64(tx.fee ?? 0);
    // BigInt(0n) !== 0 is TRUE in JS (different types), so we coerce
    // before comparing — otherwise a sign-time path that holds fee as a
    // BigInt would emit the |fee| segment for fee=0 and disagree with
    // both Rust and the post-JSON-roundtrip view.
    if (fee !== 0n) {
        parts.push(utf8("|fee|"));
        parts.push(u64BE(fee));
    }
    if (tx.pq_public_key && tx.pq_public_key.length > 0) {
        const pqPk = asU8(tx.pq_public_key, "pq_public_key");
        parts.push(utf8("|"));
        parts.push(utf8(PQ_VERSION_TAG));
        parts.push(utf8("|"));
        parts.push(pqPkCommitment(pqPk));
    }
    return concat(parts);
}

/**
 * Build the byte INPUT for canonical_bytes_v2 — extends v1 with the
 * domain-separated `Φ:V2:v1` tag and presence-tagged stealth_meta + payload.
 */
function v2Input(tx) {
    const v1 = v1Input(tx);
    const parts = [
        v1,
        utf8("|"),
        utf8(CANONICAL_V2_TAG),
        utf8("|sm:"),
    ];
    if (tx.stealth_meta) {
        parts.push(new Uint8Array([0x01]));
        parts.push(stealthMetaCanonicalRepr(tx.stealth_meta));
    } else {
        parts.push(new Uint8Array([0x00]));
    }
    parts.push(utf8("|pl:"));
    if (tx.payload) {
        parts.push(new Uint8Array([0x01]));
        parts.push(txPayloadCanonicalRepr(tx.payload));
    } else {
        parts.push(new Uint8Array([0x00]));
    }
    return concat(parts);
}

/** SHA-256(v1Input(tx)) — matches Rust Tx::canonical_bytes byte-for-byte. */
export function canonicalBytesV1(tx) {
    return sha256(v1Input(tx));
}

/** SHA-256(v2Input(tx)) — matches Rust Tx::canonical_bytes_v2 byte-for-byte. */
export function canonicalBytesV2(tx) {
    return sha256(v2Input(tx));
}

// Diagnostic-only: returns the BYTES that get hashed by canonical_for_signing.
// Useful for cross-stack debugging when the digests differ but you need to
// find WHERE the input bytes diverge.
export function _debugCanonicalInput(tx) {
    const hasMeta = tx.stealth_meta != null;
    const hasPayload = tx.payload != null;
    return hasMeta || hasPayload ? v2Input(tx) : v1Input(tx);
}

/**
 * Pure dispatcher — picks v1 if both v2-only fields (stealth_meta, payload)
 * are absent, v2 otherwise. Mirrors Rust types.rs:294 exactly.
 */
export function canonicalForSigning(tx) {
    const hasMeta = tx.stealth_meta != null;
    const hasPayload = tx.payload != null;
    const inner = hasMeta || hasPayload ? canonicalBytesV2(tx) : canonicalBytesV1(tx);
    const domain = tx.network_domain;
    if (domain == null) return inner;
    if (typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain)) {
        throw new TypeError("Invalid payment network domain");
    }
    return sha256.create()
        .update(utf8("LOGOS:TX:NETWORK:v1\0"))
        .update(utf8(domain))
        .update(inner)
        .digest();
}

/** blake3(canonical_for_signing(tx)) hex — matches Tx::compute_id. */
export function computeTxId(tx) {
    const digest = blake3Hash(canonicalForSigning(tx));
    return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}
