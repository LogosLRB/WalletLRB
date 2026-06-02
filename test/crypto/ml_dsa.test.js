import { describe, expect, it } from "vitest";

import { PQ_PK_BYTES, PQ_SIG_BYTES, PQ_SK_BYTES } from "../../src/crypto/constants.js";
import * as mlDsa from "../../src/crypto/ml_dsa.js";

describe("ml-dsa-65", () => {
    it("byte sizes match Rust constants (FIPS 204)", () => {
        // Sanity: the constants module must agree with FIPS 204 public values.
        // The Rust mirror is verified at module load by ml_dsa.js itself; this
        // assertion is the JS-side counterpart.
        expect(PQ_PK_BYTES).toBe(1952);
        expect(PQ_SK_BYTES).toBe(4032);
        expect(PQ_SIG_BYTES).toBe(3309);
    });

    it("seeded keygen is deterministic", () => {
        const seed = new Uint8Array(32).fill(0x42);
        const a = mlDsa.keygen(seed);
        const b = mlDsa.keygen(seed);
        expect(a.publicKey.length).toBe(PQ_PK_BYTES);
        expect(a.secretKey.length).toBe(PQ_SK_BYTES);
        expect(Array.from(a.publicKey)).toEqual(Array.from(b.publicKey));
        expect(Array.from(a.secretKey)).toEqual(Array.from(b.secretKey));
    });

    it("unseeded keygen yields different keypairs across calls", () => {
        const a = mlDsa.keygen();
        const b = mlDsa.keygen();
        expect(Array.from(a.publicKey)).not.toEqual(Array.from(b.publicKey));
    });

    it("sign/verify roundtrip succeeds", () => {
        const { publicKey, secretKey } = mlDsa.keygen();
        const msg = new TextEncoder().encode("hello pq");
        const sig = mlDsa.sign(msg, secretKey);
        expect(sig.length).toBe(PQ_SIG_BYTES);
        expect(mlDsa.verify(sig, msg, publicKey)).toBe(true);
    });

    it("tampered signature is rejected", () => {
        const { publicKey, secretKey } = mlDsa.keygen();
        const msg = new TextEncoder().encode("witness");
        const sig = mlDsa.sign(msg, secretKey);
        sig[0] ^= 0x01;
        expect(mlDsa.verify(sig, msg, publicKey)).toBe(false);
    });

    it("verification with a wrong pubkey fails", () => {
        const a = mlDsa.keygen();
        const b = mlDsa.keygen();
        const msg = new TextEncoder().encode("witness");
        const sig = mlDsa.sign(msg, a.secretKey);
        expect(mlDsa.verify(sig, msg, b.publicKey)).toBe(false);
    });

    it("malformed input lengths throw TypeError", () => {
        const { publicKey, secretKey } = mlDsa.keygen();
        expect(() => mlDsa.sign(new Uint8Array([1]), new Uint8Array(31))).toThrow();
        expect(() => mlDsa.verify(new Uint8Array(63), new Uint8Array([1]), publicKey)).toThrow();
        // Sane sk-length but a sig length one byte short: rejected.
        const okSig = mlDsa.sign(new Uint8Array([1]), secretKey);
        const shortSig = okSig.slice(0, okSig.length - 1);
        expect(() => mlDsa.verify(shortSig, new Uint8Array([1]), publicKey)).toThrow();
    });
});
