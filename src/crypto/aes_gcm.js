// AES-256-GCM via SubtleCrypto.
//
// Browsers (and Node 18+) ship a constant-time AES-GCM implementation
// in `crypto.subtle`. We import the 32-byte raw key with
// `extractable: false` so the imported `CryptoKey` cannot be exported
// back to JS via `subtle.exportKey()` — JS code that reads the key
// material is restricted to whatever `subtle.encrypt`/`decrypt` return.
//
// Output convention:
//   * `nonce` is an explicit 12-byte random IV per call (NIST SP 800-38D).
//     We never reuse a nonce under the same key (caller MUST allocate a
//     fresh nonce per encrypt — `generateNonce()` provided here).
//   * `cipherText` from `seal()` is the concatenation `ct || tag` exactly
//     as `subtle.encrypt` returns. `open()` accepts the same blob.
//
// Authentication: failed `open()` (tampered cipher / nonce / aad / key)
// throws a `KeystoreCryptoError` with kind `"bad_mac"` so the caller can
// distinguish from generic SubtleCrypto exceptions.

import { AES_KEY_BYTES, AES_NONCE_BYTES, AES_TAG_BYTES } from "./constants.js";

/** Typed error so callers can distinguish AES-GCM auth failure. */
export class AesGcmError extends Error {
    constructor(kind, cause) {
        super(`aes-gcm: ${kind}`);
        this.name = "AesGcmError";
        this.kind = kind;
        if (cause !== undefined) this.cause = cause;
    }
}

/**
 * Import a raw 32-byte key as a non-extractable AES-256-GCM `CryptoKey`.
 * Callers cannot read the bytes back from this handle.
 */
export async function importKey(rawKeyBytes) {
    if (!(rawKeyBytes instanceof Uint8Array) || rawKeyBytes.length !== AES_KEY_BYTES) {
        throw new TypeError(`aes-gcm key must be ${AES_KEY_BYTES} bytes`);
    }
    return crypto.subtle.importKey(
        "raw",
        rawKeyBytes,
        { name: "AES-GCM" },
        /* extractable */ false,
        ["encrypt", "decrypt"],
    );
}

/** Allocate a fresh 12-byte nonce from the OS RNG. */
export function generateNonce() {
    const nonce = new Uint8Array(AES_NONCE_BYTES);
    crypto.getRandomValues(nonce);
    return nonce;
}

/**
 * AES-256-GCM encrypt. Returns a fresh `Uint8Array` containing
 * `cipherText || tag`. Caller stores `nonce` alongside.
 */
export async function seal(key, nonce, plaintext, additionalData) {
    if (!(nonce instanceof Uint8Array) || nonce.length !== AES_NONCE_BYTES) {
        throw new TypeError(`aes-gcm nonce must be ${AES_NONCE_BYTES} bytes`);
    }
    if (!(plaintext instanceof Uint8Array)) {
        throw new TypeError("aes-gcm plaintext must be Uint8Array");
    }
    const params = {
        name: "AES-GCM",
        iv: nonce,
        tagLength: AES_TAG_BYTES * 8,
    };
    if (additionalData) {
        params.additionalData = additionalData;
    }
    const buf = await crypto.subtle.encrypt(params, key, plaintext);
    return new Uint8Array(buf);
}

/**
 * AES-256-GCM decrypt. Throws `AesGcmError("bad_mac")` on auth failure
 * (tampered cipher, wrong key, wrong nonce, wrong AAD). Other Subtle
 * exceptions surface as `AesGcmError("decrypt_failed", cause)`.
 */
export async function open(key, nonce, cipherText, additionalData) {
    if (!(nonce instanceof Uint8Array) || nonce.length !== AES_NONCE_BYTES) {
        throw new TypeError(`aes-gcm nonce must be ${AES_NONCE_BYTES} bytes`);
    }
    if (!(cipherText instanceof Uint8Array) || cipherText.length < AES_TAG_BYTES) {
        throw new TypeError("aes-gcm ciphertext too short to contain tag");
    }
    const params = {
        name: "AES-GCM",
        iv: nonce,
        tagLength: AES_TAG_BYTES * 8,
    };
    if (additionalData) {
        params.additionalData = additionalData;
    }
    try {
        const buf = await crypto.subtle.decrypt(params, key, cipherText);
        return new Uint8Array(buf);
    } catch (err) {
        // SubtleCrypto throws a generic `OperationError` for any auth /
        // crypto failure — including wrong-key. Map to a typed error so
        // the keystore can surface "wrong password" cleanly.
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes("decrypt") || err?.name === "OperationError") {
            throw new AesGcmError("bad_mac", err);
        }
        throw new AesGcmError("decrypt_failed", err);
    }
}
