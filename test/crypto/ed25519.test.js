import { describe, expect, it } from "vitest";

import * as ed from "../../src/crypto/ed25519.js";

describe("ed25519", () => {
    it("derives the public key deterministically from a 32-byte seed", () => {
        const seed = new Uint8Array(32).fill(7);
        const pk1 = ed.publicKeyFromSeed(seed);
        const pk2 = ed.publicKeyFromSeed(seed);
        expect(pk1.length).toBe(32);
        expect(Array.from(pk1)).toEqual(Array.from(pk2));
    });

    it("sign/verify roundtrip succeeds", () => {
        const { publicKey, secretKey } = ed.keygen();
        const msg = new TextEncoder().encode("hello logos");
        const sig = ed.sign(msg, secretKey);
        expect(sig.length).toBe(64);
        expect(ed.verify(sig, msg, publicKey)).toBe(true);
    });

    it("tampered signature is rejected", () => {
        const { publicKey, secretKey } = ed.keygen();
        const msg = new TextEncoder().encode("hello logos");
        const sig = ed.sign(msg, secretKey);
        sig[0] ^= 0x01;
        expect(ed.verify(sig, msg, publicKey)).toBe(false);
    });

    it("verification with a different pubkey fails", () => {
        const a = ed.keygen();
        const b = ed.keygen();
        const msg = new TextEncoder().encode("witness");
        const sig = ed.sign(msg, a.secretKey);
        expect(ed.verify(sig, msg, b.publicKey)).toBe(false);
    });

    it("malformed seed length throws", () => {
        expect(() => ed.publicKeyFromSeed(new Uint8Array(31))).toThrow();
        expect(() => ed.sign(new Uint8Array([1, 2]), new Uint8Array(31))).toThrow();
    });
});
