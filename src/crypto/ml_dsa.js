// ML-DSA-65 — post-quantum signing (FIPS 204).
//
// Wraps `@noble/post-quantum`'s `ml_dsa65`. Byte sizes verified at module
// load time against the Rust constants (`PQ_*_BYTES`) — fail loud and
// early if the JS library ever drifts.
//
// Cross-implementation interop: the Rust side (`pqcrypto-mldsa`) and
// the JS side (`@noble/post-quantum`) both implement the FIPS 204 final
// standard, so signatures produced in one stack verify in the other for
// the same key. A regression test asserts this in `test/crypto/ml_dsa.test.js`
// (sign in JS → verify in JS round-trip; cross-stack interop is
// guaranteed by spec compliance, not by an end-to-end integration here).

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";

import { PQ_PK_BYTES, PQ_SIG_BYTES, PQ_SK_BYTES } from "./constants.js";

// Self-check — the wallet refuses to start if @noble/post-quantum's
// reported lengths drift from the FIPS 204 / Rust mirror. This guards
// against a silent dependency upgrade producing a wallet that signs Tx
// the chain rejects for `bad_pq_pk_len` / `bad_pq_sig_len`.
//
// The constants live on `ml_dsa65.lengths` in @noble/post-quantum 0.4.x.
{
    const reported = ml_dsa65.lengths ?? {};
    const checks = [
        ["public", PQ_PK_BYTES],
        ["secret", PQ_SK_BYTES],
        ["signature", PQ_SIG_BYTES],
    ];
    for (const [name, expected] of checks) {
        const actual = reported[name];
        if (actual !== undefined && actual !== expected) {
            throw new Error(
                `ml-dsa-65 ${name} length mismatch: lib reports ${actual}, FIPS 204 / Rust expects ${expected}`,
            );
        }
    }
}

/**
 * Generate a fresh ML-DSA-65 keypair. Optionally seeded for deterministic
 * keygen (32 bytes); without a seed the OS RNG is used.
 *
 * Returns { publicKey, secretKey }:
 *   publicKey  = 1952 B (PQ_PK_BYTES)
 *   secretKey  = 4032 B (PQ_SK_BYTES)
 */
export function keygen(seed) {
    if (seed === undefined) {
        seed = new Uint8Array(32);
        crypto.getRandomValues(seed);
    } else if (!(seed instanceof Uint8Array) || seed.length !== 32) {
        throw new TypeError("ml_dsa keygen seed must be 32 bytes");
    }
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    if (publicKey.length !== PQ_PK_BYTES) {
        throw new Error(`bad ml_dsa pk len: ${publicKey.length}`);
    }
    if (secretKey.length !== PQ_SK_BYTES) {
        throw new Error(`bad ml_dsa sk len: ${secretKey.length}`);
    }
    return { publicKey, secretKey };
}

/**
 * Detached signature over `message`. Output is exactly PQ_SIG_BYTES
 * bytes; the wallet's canonical_msg_pq path on the chain side requires
 * this exact length.
 */
export function sign(message, secretKey) {
    if (!(secretKey instanceof Uint8Array) || secretKey.length !== PQ_SK_BYTES) {
        throw new TypeError(`ml_dsa sk must be ${PQ_SK_BYTES} bytes`);
    }
    if (!(message instanceof Uint8Array)) {
        throw new TypeError("ml_dsa message must be Uint8Array");
    }
    const sig = ml_dsa65.sign(secretKey, message);
    if (sig.length !== PQ_SIG_BYTES) {
        throw new Error(`bad ml_dsa sig len: ${sig.length}`);
    }
    return sig;
}

/**
 * Verify a detached signature. Returns true/false. Throws only on
 * malformed input lengths.
 */
export function verify(signature, message, publicKey) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== PQ_PK_BYTES) {
        throw new TypeError(`ml_dsa pk must be ${PQ_PK_BYTES} bytes`);
    }
    if (!(signature instanceof Uint8Array) || signature.length !== PQ_SIG_BYTES) {
        throw new TypeError(`ml_dsa sig must be ${PQ_SIG_BYTES} bytes`);
    }
    if (!(message instanceof Uint8Array)) {
        throw new TypeError("ml_dsa message must be Uint8Array");
    }
    return ml_dsa65.verify(publicKey, message, signature);
}
