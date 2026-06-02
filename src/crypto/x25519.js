// X25519 — Diffie–Hellman key agreement.
//
// Mirrors the Rust side (`x25519-dalek 2.x`):
//   * 32-byte static secret (clamped on use, NOT pre-clamped as input)
//   * 32-byte public key
//   * 32-byte shared secret (raw — NO HKDF wrapping — same as dalek's
//     `StaticSecret::diffie_hellman` output)

import { x25519 } from "@noble/curves/ed25519";

import { X25519_PK_BYTES, X25519_SK_BYTES } from "./constants.js";

/**
 * Derive the X25519 public key (32 B) from a 32-byte secret scalar.
 * The secret is consumed as-is (the underlying library handles clamping
 * inside the scalar-mult — same convention as `StaticSecret`).
 */
export function publicKeyFromSecret(secret) {
    if (!(secret instanceof Uint8Array) || secret.length !== X25519_SK_BYTES) {
        throw new TypeError(`x25519 secret must be ${X25519_SK_BYTES} bytes`);
    }
    return x25519.getPublicKey(secret);
}

/**
 * Generate a fresh X25519 keypair.
 */
export function keygen() {
    const secret = new Uint8Array(X25519_SK_BYTES);
    crypto.getRandomValues(secret);
    const publicKey = x25519.getPublicKey(secret);
    return { publicKey, secretKey: secret };
}

/**
 * Compute a 32-byte shared secret = X25519(myStaticSecret, theirPublicKey).
 *
 * Note: the raw DH output is suitable as input to a KDF (e.g. blake3) —
 * the project's stealth-seed derivation hashes it together with sigma /
 * domain bytes / KEM shared secret. Direct use as a symmetric key without
 * a KDF would leak structure of the curve to an attacker.
 */
export function sharedSecret(myStaticSecret, theirPublicKey) {
    if (!(myStaticSecret instanceof Uint8Array) || myStaticSecret.length !== X25519_SK_BYTES) {
        throw new TypeError(`x25519 secret must be ${X25519_SK_BYTES} bytes`);
    }
    if (!(theirPublicKey instanceof Uint8Array) || theirPublicKey.length !== X25519_PK_BYTES) {
        throw new TypeError(`x25519 public key must be ${X25519_PK_BYTES} bytes`);
    }
    return x25519.getSharedSecret(myStaticSecret, theirPublicKey);
}
