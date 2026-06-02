import { describe, expect, it } from "vitest";

import * as x25519 from "../../src/crypto/x25519.js";

describe("x25519", () => {
    it("derives a 32-byte public key from a 32-byte secret", () => {
        const sk = new Uint8Array(32).fill(0x11);
        const pk = x25519.publicKeyFromSecret(sk);
        expect(pk.length).toBe(32);
    });

    it("DH is symmetric: shared(a_sk, b_pk) == shared(b_sk, a_pk)", () => {
        const a = x25519.keygen();
        const b = x25519.keygen();
        const ss_a = x25519.sharedSecret(a.secretKey, b.publicKey);
        const ss_b = x25519.sharedSecret(b.secretKey, a.publicKey);
        expect(Array.from(ss_a)).toEqual(Array.from(ss_b));
        expect(ss_a.length).toBe(32);
    });

    it("DH with an unrelated counterparty produces a different secret", () => {
        const a = x25519.keygen();
        const b = x25519.keygen();
        const c = x25519.keygen();
        const ab = x25519.sharedSecret(a.secretKey, b.publicKey);
        const ac = x25519.sharedSecret(a.secretKey, c.publicKey);
        expect(Array.from(ab)).not.toEqual(Array.from(ac));
    });

    it("malformed input lengths throw TypeError", () => {
        expect(() => x25519.publicKeyFromSecret(new Uint8Array(31))).toThrow();
        expect(() => x25519.sharedSecret(new Uint8Array(31), new Uint8Array(32))).toThrow();
        expect(() => x25519.sharedSecret(new Uint8Array(32), new Uint8Array(31))).toThrow();
    });
});
