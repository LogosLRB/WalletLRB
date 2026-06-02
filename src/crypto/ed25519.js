// Ed25519 — sign/verify + deterministic-from-seed keypair.
//
// Mirrors the Rust side (`ed25519-dalek 2.x`) byte-for-byte:
//   * 32-byte secret seed (NOT the expanded 64-byte form)
//   * 32-byte verifying key
//   * 64-byte detached signature (R || s)
//
// `@noble/curves/ed25519` is a constant-time pure-JS implementation that
// has been audited (see https://github.com/paulmillr/noble-curves). Same
// signing rules as ed25519-dalek (RFC 8032 strict signatures); a sig
// produced here verifies on the Rust side and vice-versa.

import { ed25519 } from "@noble/curves/ed25519";

import { ED25519_PK_BYTES, ED25519_SIG_BYTES, ED25519_SK_BYTES } from "./constants.js";

/**
 * Derive the Ed25519 verifying key (32 B) from a 32-byte seed.
 * The seed IS the secret key in the dalek convention.
 */
export function publicKeyFromSeed(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== ED25519_SK_BYTES) {
        throw new TypeError(`ed25519 seed must be ${ED25519_SK_BYTES} bytes`);
    }
    return ed25519.getPublicKey(seed);
}

/**
 * Generate a fresh keypair. Uses crypto.getRandomValues for the seed.
 * Returns { publicKey, secretKey } where secretKey is the 32-byte seed.
 */
export function keygen() {
    const secretKey = new Uint8Array(ED25519_SK_BYTES);
    crypto.getRandomValues(secretKey);
    const publicKey = ed25519.getPublicKey(secretKey);
    return { publicKey, secretKey };
}

/**
 * Sign `message` with the 32-byte seed. Returns a 64-byte detached signature.
 */
export function sign(message, seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== ED25519_SK_BYTES) {
        throw new TypeError(`ed25519 seed must be ${ED25519_SK_BYTES} bytes`);
    }
    if (!(message instanceof Uint8Array)) {
        throw new TypeError("ed25519 message must be Uint8Array");
    }
    return ed25519.sign(message, seed);
}

/**
 * Verify a detached signature. Returns true/false (does NOT throw on
 * mismatch — throws only on malformed inputs).
 */
export function verify(signature, message, publicKey) {
    if (!(signature instanceof Uint8Array) || signature.length !== ED25519_SIG_BYTES) {
        throw new TypeError(`ed25519 sig must be ${ED25519_SIG_BYTES} bytes`);
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== ED25519_PK_BYTES) {
        throw new TypeError(`ed25519 pk must be ${ED25519_PK_BYTES} bytes`);
    }
    if (!(message instanceof Uint8Array)) {
        throw new TypeError("ed25519 message must be Uint8Array");
    }
    return ed25519.verify(signature, message, publicKey);
}
