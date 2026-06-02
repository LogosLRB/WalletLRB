// BLAKE3 — fast cryptographic hash + keyed mode.
//
// Wraps `@noble/hashes/blake3`. Used throughout the stealth pipeline
// (stealth seed derivation, pq_pk_commitment, etc.) and elsewhere on
// the project. Output is always 32 bytes here (the library supports
// arbitrary lengths but the protocol uses 32 exclusively).

import { blake3 as blake3Hash } from "@noble/hashes/blake3";

const HASH_BYTES = 32;

/**
 * Plain BLAKE3 hash. Input is `Uint8Array` (or any TypedArray view) or
 * `string` — strings are encoded as UTF-8 before hashing, exactly as
 * blake3's reference encoding.
 *
 * Returns a fresh `Uint8Array(32)`.
 */
export function hash(input) {
    const bytes = toBytes(input);
    const out = blake3Hash(bytes, { dkLen: HASH_BYTES });
    if (out.length !== HASH_BYTES) {
        throw new Error(`blake3 unexpected output length ${out.length}`);
    }
    return out;
}

/**
 * Keyed BLAKE3. The key MUST be exactly 32 bytes — same convention as
 * `blake3::Hasher::new_keyed` on the Rust side.
 */
export function keyedHash(key, input) {
    if (!(key instanceof Uint8Array) || key.length !== 32) {
        throw new TypeError("blake3 key must be 32 bytes");
    }
    const bytes = toBytes(input);
    const out = blake3Hash(bytes, { key, dkLen: HASH_BYTES });
    return out;
}

function toBytes(input) {
    if (input instanceof Uint8Array) {
        return input;
    }
    if (ArrayBuffer.isView(input)) {
        return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    if (typeof input === "string") {
        return new TextEncoder().encode(input);
    }
    throw new TypeError("blake3 input must be Uint8Array | TypedArray | string");
}
