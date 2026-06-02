import { describe, expect, it } from "vitest";

import {
    KEM_CT_BYTES,
    KEM_PK_BYTES,
    KEM_SK_BYTES,
    KEM_SS_BYTES,
} from "../../src/crypto/constants.js";
import * as mlKem from "../../src/crypto/ml_kem.js";

describe("ml-kem-768", () => {
    it("byte sizes match Rust / FIPS 203 constants", () => {
        expect(KEM_PK_BYTES).toBe(1184);
        expect(KEM_SK_BYTES).toBe(2400);
        expect(KEM_CT_BYTES).toBe(1088);
        expect(KEM_SS_BYTES).toBe(32);
    });

    it("seeded keygen is deterministic across calls", () => {
        const seed = new Uint8Array(64).fill(0xaa);
        const a = mlKem.keygen(seed);
        const b = mlKem.keygen(seed);
        expect(Array.from(a.publicKey)).toEqual(Array.from(b.publicKey));
        expect(Array.from(a.secretKey)).toEqual(Array.from(b.secretKey));
        expect(a.publicKey.length).toBe(KEM_PK_BYTES);
        expect(a.secretKey.length).toBe(KEM_SK_BYTES);
    });

    it("encap/decap roundtrip yields the same shared secret", () => {
        const { publicKey, secretKey } = mlKem.keygen();
        const { cipherText, sharedSecret: ssSend } = mlKem.encapsulate(publicKey);
        expect(cipherText.length).toBe(KEM_CT_BYTES);
        expect(ssSend.length).toBe(KEM_SS_BYTES);

        const ssRecv = mlKem.decapsulate(cipherText, secretKey);
        expect(ssRecv.length).toBe(KEM_SS_BYTES);
        expect(Array.from(ssRecv)).toEqual(Array.from(ssSend));
    });

    it("tampered ciphertext yields a different shared secret (implicit rejection)", () => {
        const { publicKey, secretKey } = mlKem.keygen();
        const { cipherText, sharedSecret: ssSend } = mlKem.encapsulate(publicKey);
        cipherText[0] ^= 0x01;
        const ssRecv = mlKem.decapsulate(cipherText, secretKey);
        // ML-KEM does NOT throw on tampered ct — it returns a deterministic
        // "fake" SS that cannot match the sender's. The wallet relies on a
        // KDF mixing both ss values to detect this in the stealth pipeline.
        expect(Array.from(ssRecv)).not.toEqual(Array.from(ssSend));
    });

    it("decapsulating with the wrong secret key yields a different secret", () => {
        const a = mlKem.keygen();
        const b = mlKem.keygen();
        const { cipherText, sharedSecret: ssA } = mlKem.encapsulate(a.publicKey);
        const wrongSs = mlKem.decapsulate(cipherText, b.secretKey);
        expect(Array.from(wrongSs)).not.toEqual(Array.from(ssA));
    });

    it("malformed input lengths throw TypeError", () => {
        expect(() => mlKem.encapsulate(new Uint8Array(KEM_PK_BYTES - 1))).toThrow();
        expect(() => mlKem.decapsulate(new Uint8Array(KEM_CT_BYTES - 1), new Uint8Array(KEM_SK_BYTES))).toThrow();
        expect(() => mlKem.decapsulate(new Uint8Array(KEM_CT_BYTES), new Uint8Array(KEM_SK_BYTES - 1))).toThrow();
    });
});
