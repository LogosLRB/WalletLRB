import { describe, expect, it } from "vitest";

import * as aes from "../../src/crypto/aes_gcm.js";

function rand(n) {
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
}

describe("aes-256-gcm", () => {
    it("seal/open roundtrip recovers plaintext exactly", async () => {
        const key = await aes.importKey(rand(32));
        const nonce = aes.generateNonce();
        const plaintext = new TextEncoder().encode("hello aes");
        const ct = await aes.seal(key, nonce, plaintext);
        const back = await aes.open(key, nonce, ct);
        expect(Array.from(back)).toEqual(Array.from(plaintext));
    });

    it("seal/open with AAD roundtrip succeeds and tampering AAD fails", async () => {
        const key = await aes.importKey(rand(32));
        const nonce = aes.generateNonce();
        const plaintext = new TextEncoder().encode("aad-bound");
        const aad = new TextEncoder().encode("logos:domain");
        const ct = await aes.seal(key, nonce, plaintext, aad);
        const back = await aes.open(key, nonce, ct, aad);
        expect(Array.from(back)).toEqual(Array.from(plaintext));

        // Tampered AAD → bad_mac, NOT a generic exception.
        const wrongAad = new TextEncoder().encode("WRONG");
        await expect(aes.open(key, nonce, ct, wrongAad)).rejects.toMatchObject({
            name: "AesGcmError",
            kind: "bad_mac",
        });
    });

    it("tampered ciphertext fails with bad_mac", async () => {
        const key = await aes.importKey(rand(32));
        const nonce = aes.generateNonce();
        const ct = await aes.seal(key, nonce, new Uint8Array([1, 2, 3]));
        ct[0] ^= 0x01;
        await expect(aes.open(key, nonce, ct)).rejects.toMatchObject({
            kind: "bad_mac",
        });
    });

    it("wrong nonce fails with bad_mac", async () => {
        const key = await aes.importKey(rand(32));
        const nonce = aes.generateNonce();
        const ct = await aes.seal(key, nonce, new Uint8Array([4, 5, 6]));
        const wrongNonce = aes.generateNonce();
        await expect(aes.open(key, wrongNonce, ct)).rejects.toMatchObject({
            kind: "bad_mac",
        });
    });

    it("wrong key fails with bad_mac", async () => {
        const key1 = await aes.importKey(rand(32));
        const key2 = await aes.importKey(rand(32));
        const nonce = aes.generateNonce();
        const ct = await aes.seal(key1, nonce, new Uint8Array([7, 8, 9]));
        await expect(aes.open(key2, nonce, ct)).rejects.toMatchObject({
            kind: "bad_mac",
        });
    });

    it("imported key is non-extractable (subtle.exportKey throws)", async () => {
        const key = await aes.importKey(rand(32));
        // SubtleCrypto's exportKey on a non-extractable key throws an
        // InvalidAccessError (DOMException) — confirm the implementation
        // actually marked the key non-extractable.
        await expect(crypto.subtle.exportKey("raw", key)).rejects.toThrow();
    });

    it("malformed key length throws TypeError", async () => {
        await expect(aes.importKey(rand(31))).rejects.toThrow();
    });
});
