// ML-KEM-768 — post-quantum KEM (FIPS 203).
//
// Wraps `@noble/post-quantum`'s `ml_kem768`. Used by the stealth pipeline
// to encapsulate against the recipient's `scan_pub_mlkem` and to
// decapsulate ciphertexts the recipient finds in incoming TX.
//
// Byte sizes verified at module load against the Rust mirror constants —
// `pq_kem.rs:32-37` + `@noble/post-quantum/ml-kem`. Any drift between the
// two stacks would silently break stealth-output recovery; we want a
// loud failure here instead.

import { ml_kem768 } from "@noble/post-quantum/ml-kem";

import {
    KEM_CT_BYTES,
    KEM_PK_BYTES,
    KEM_SK_BYTES,
    KEM_SS_BYTES,
} from "./constants.js";

{
    const reported = ml_kem768.lengths ?? {};
    const checks = [
        ["public", KEM_PK_BYTES],
        ["secret", KEM_SK_BYTES],
        ["cipherText", KEM_CT_BYTES],
        // shared-secret length is not always exposed; test it at first encap
        // in the test suite instead.
    ];
    for (const [name, expected] of checks) {
        const actual = reported[name];
        if (actual !== undefined && actual !== expected) {
            throw new Error(
                `ml-kem-768 ${name} length mismatch: lib reports ${actual}, FIPS 203 / Rust expects ${expected}`,
            );
        }
    }
}

/**
 * Generate a fresh ML-KEM-768 keypair. Optionally seeded (64 bytes per
 * FIPS 203 keygen-derand input — split into d || z).
 *
 * Returns { publicKey, secretKey }:
 *   publicKey  = 1184 B (KEM_PK_BYTES)
 *   secretKey  = 2400 B (KEM_SK_BYTES)
 */
export function keygen(seed) {
    if (seed === undefined) {
        seed = new Uint8Array(64);
        crypto.getRandomValues(seed);
    } else if (!(seed instanceof Uint8Array) || seed.length !== 64) {
        throw new TypeError("ml_kem keygen seed must be 64 bytes (d||z)");
    }
    const { publicKey, secretKey } = ml_kem768.keygen(seed);
    if (publicKey.length !== KEM_PK_BYTES) {
        throw new Error(`bad ml_kem pk len: ${publicKey.length}`);
    }
    if (secretKey.length !== KEM_SK_BYTES) {
        throw new Error(`bad ml_kem sk len: ${secretKey.length}`);
    }
    return { publicKey, secretKey };
}

/**
 * Encapsulate against `recipientPublicKey`.
 * Returns { cipherText, sharedSecret } —
 *   cipherText   = 1088 B (KEM_CT_BYTES) — to be transmitted
 *   sharedSecret = 32 B   (KEM_SS_BYTES) — sender mixes into stealth seed
 */
export function encapsulate(recipientPublicKey) {
    if (!(recipientPublicKey instanceof Uint8Array) || recipientPublicKey.length !== KEM_PK_BYTES) {
        throw new TypeError(`ml_kem pk must be ${KEM_PK_BYTES} bytes`);
    }
    const result = ml_kem768.encapsulate(recipientPublicKey);
    // Library may use either `cipherText` or `ciphertext` field name; normalize.
    const cipherText = result.cipherText ?? result.ciphertext;
    const sharedSecret = result.sharedSecret;
    if (!cipherText || cipherText.length !== KEM_CT_BYTES) {
        throw new Error(`bad ml_kem ct len: ${cipherText?.length}`);
    }
    if (!sharedSecret || sharedSecret.length !== KEM_SS_BYTES) {
        throw new Error(`bad ml_kem ss len: ${sharedSecret?.length}`);
    }
    return { cipherText, sharedSecret };
}

/**
 * Decapsulate a ciphertext with `recipientSecretKey`. Returns the 32-byte
 * shared secret. Note that ML-KEM uses *implicit rejection*: a tampered
 * ciphertext does NOT throw — it returns a deterministically-derived
 * "fake" shared secret that will not match the sender's. The caller is
 * responsible for using the shared secret only via a KDF that an
 * attacker cannot influence (the project's stealth pipeline mixes it
 * with sigma / domain bytes through blake3, which closes this gap).
 */
export function decapsulate(cipherText, recipientSecretKey) {
    if (!(cipherText instanceof Uint8Array) || cipherText.length !== KEM_CT_BYTES) {
        throw new TypeError(`ml_kem ct must be ${KEM_CT_BYTES} bytes`);
    }
    if (!(recipientSecretKey instanceof Uint8Array) || recipientSecretKey.length !== KEM_SK_BYTES) {
        throw new TypeError(`ml_kem sk must be ${KEM_SK_BYTES} bytes`);
    }
    const sharedSecret = ml_kem768.decapsulate(cipherText, recipientSecretKey);
    if (sharedSecret.length !== KEM_SS_BYTES) {
        throw new Error(`bad ml_kem ss len: ${sharedSecret.length}`);
    }
    return sharedSecret;
}
