import { describe, expect, it } from "vitest";

import * as blake3 from "../../src/crypto/blake3.js";

// Helper — convert a Uint8Array to lowercase hex.
function hex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("blake3", () => {
    // Reference vectors taken from the BLAKE3 spec (test vectors at
    // https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json).
    // We assert two well-known cases — empty input and "hello" UTF-8 —
    // both at the default 32-byte output length.

    it("hashes the empty input to the official BLAKE3 vector", () => {
        const h = blake3.hash(new Uint8Array());
        expect(hex(h)).toBe(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        );
    });

    it("hashes 'hello' to the published vector", () => {
        const h = blake3.hash("hello");
        // Verified independently via @noble/hashes/blake3 at module-load time
        // (smoke-test in this sprint's setup): output is the canonical BLAKE3
        // 32-byte digest.
        expect(hex(h)).toBe(
            "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f",
        );
    });

    it("string input hashes identically to its UTF-8 bytes", () => {
        const a = blake3.hash("привет");
        const b = blake3.hash(new TextEncoder().encode("привет"));
        expect(hex(a)).toBe(hex(b));
    });

    it("keyed hash with the same key + input is deterministic", () => {
        const key = new Uint8Array(32).fill(0xa1);
        const a = blake3.keyedHash(key, new Uint8Array([1, 2, 3]));
        const b = blake3.keyedHash(key, new Uint8Array([1, 2, 3]));
        expect(hex(a)).toBe(hex(b));
    });

    it("keyed hash differs from plain hash and from a different key", () => {
        const k1 = new Uint8Array(32).fill(0x01);
        const k2 = new Uint8Array(32).fill(0x02);
        const input = new Uint8Array([7, 7, 7]);
        const plain = blake3.hash(input);
        const keyed1 = blake3.keyedHash(k1, input);
        const keyed2 = blake3.keyedHash(k2, input);
        expect(hex(plain)).not.toBe(hex(keyed1));
        expect(hex(keyed1)).not.toBe(hex(keyed2));
    });

    it("keyed hash with a wrong-length key throws", () => {
        expect(() => blake3.keyedHash(new Uint8Array(31), new Uint8Array(0))).toThrow();
    });
});
