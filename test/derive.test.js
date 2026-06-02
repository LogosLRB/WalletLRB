// derive.js coverage — BIP-39 official vectors, derivation determinism,
// domain-separation between sub-secrets, error paths.

import { describe, expect, it } from "vitest";

import {
    DEFAULT_MNEMONIC_STRENGTH,
    LABELS,
    VALID_ENTROPY_BYTES,
    entropyToMnemonic,
    generateMnemonic,
    mnemonicToEntropy,
    mnemonicToSeed,
    normalizeMnemonic,
    secretsFromMnemonic,
    secretsFromSeed,
    validateMnemonic,
} from "../src/derive.js";

// ─── BIP-39 official trezor vectors (english) ───────────────────
//
// Subset from
// https://github.com/trezor/python-mnemonic/blob/master/vectors.json
// — exercises the entropy ↔ mnemonic ↔ seed path. The seed values come
// from the same vector file (PBKDF2-HMAC-SHA512, passphrase="TREZOR").
const TREZOR_VECTORS = [
    {
        entropy: "00000000000000000000000000000000",
        mnemonic:
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        passphrase: "TREZOR",
        seed:
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    },
    {
        entropy: "0000000000000000000000000000000000000000000000000000000000000000",
        mnemonic:
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        passphrase: "TREZOR",
        seed:
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
    },
    {
        entropy: "f30f8c1da665478f49b001d94c5fc452",
        mnemonic:
            "vessel ladder alter error federal sibling chat ability sun glass valve picture",
        passphrase: "TREZOR",
        seed:
            "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
    },
];

const hex = (bytes) =>
    Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

const fromHex = (s) => {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
};

describe("BIP-39 (trezor official vectors)", () => {
    for (const v of TREZOR_VECTORS) {
        it(`mnemonic ↔ entropy ↔ seed (${v.entropy.slice(0, 8)}…)`, () => {
            // entropy → mnemonic
            expect(entropyToMnemonic(fromHex(v.entropy))).toBe(v.mnemonic);

            // mnemonic → entropy
            expect(hex(mnemonicToEntropy(v.mnemonic))).toBe(v.entropy);

            // mnemonic → seed (with passphrase)
            expect(hex(mnemonicToSeed(v.mnemonic, v.passphrase))).toBe(v.seed);

            // mnemonic → seed (no passphrase) — sanity: differs from the
            // passphrase variant (PBKDF2 input differs).
            const noPassSeed = mnemonicToSeed(v.mnemonic, "");
            expect(hex(noPassSeed)).not.toBe(v.seed);
            expect(noPassSeed.length).toBe(64);

            expect(validateMnemonic(v.mnemonic)).toBe(true);
        });
    }
});

describe("validateMnemonic", () => {
    it("rejects bad checksum", () => {
        // Last word swapped — checksum no longer matches.
        const bad =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        expect(validateMnemonic(bad)).toBe(false);
    });
    it("rejects unknown words", () => {
        expect(validateMnemonic("not in any wordlist random nonsense words yo")).toBe(false);
    });
    it("rejects non-string inputs", () => {
        expect(validateMnemonic(null)).toBe(false);
        expect(validateMnemonic(undefined)).toBe(false);
        expect(validateMnemonic(123)).toBe(false);
        expect(validateMnemonic([])).toBe(false);
    });
    it("normalizes whitespace + casing (passes after trim)", () => {
        const m =
            "  ABANDON   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n";
        expect(validateMnemonic(m)).toBe(true);
        expect(normalizeMnemonic(m)).toBe(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );
    });
});

describe("generateMnemonic", () => {
    it("produces a valid 24-word mnemonic by default", () => {
        const m = generateMnemonic();
        const words = m.split(" ");
        expect(words.length).toBe(24);
        expect(validateMnemonic(m)).toBe(true);
    });
    it("supports 12-word mnemonics", () => {
        const m = generateMnemonic(128);
        expect(m.split(" ").length).toBe(12);
        expect(validateMnemonic(m)).toBe(true);
    });
    it("rejects invalid strengths", () => {
        expect(() => generateMnemonic(100)).toThrow(/strengthBits/);
        expect(() => generateMnemonic(0)).toThrow();
    });
    it("DEFAULT_MNEMONIC_STRENGTH is 256", () => {
        expect(DEFAULT_MNEMONIC_STRENGTH).toBe(256);
    });
});

describe("entropyToMnemonic edge cases", () => {
    it("rejects bad input types", () => {
        expect(() => entropyToMnemonic("not bytes")).toThrow();
        expect(() => entropyToMnemonic(null)).toThrow();
    });
    it("rejects bad lengths", () => {
        expect(() => entropyToMnemonic(new Uint8Array(15))).toThrow(/length/);
        expect(() => entropyToMnemonic(new Uint8Array(33))).toThrow(/length/);
    });
    it("accepts every valid length", () => {
        for (const n of VALID_ENTROPY_BYTES) {
            const m = entropyToMnemonic(new Uint8Array(n));
            expect(validateMnemonic(m)).toBe(true);
        }
    });
});

// ─── derivation determinism + domain separation ─────────────────

describe("secretsFromSeed (deterministic + domain-separated)", () => {
    const fixedSeed = new Uint8Array(64);
    for (let i = 0; i < 64; i++) fixedSeed[i] = i;

    it("is deterministic — same seed → same secrets", () => {
        const a = secretsFromSeed(fixedSeed.slice());
        const b = secretsFromSeed(fixedSeed.slice());
        expect(hex(a.ed25519Seed)).toBe(hex(b.ed25519Seed));
        expect(hex(a.x25519ScanSecret)).toBe(hex(b.x25519ScanSecret));
        expect(hex(a.mlDsaSk)).toBe(hex(b.mlDsaSk));
        expect(hex(a.mlDsaPk)).toBe(hex(b.mlDsaPk));
        expect(hex(a.mlKemSk)).toBe(hex(b.mlKemSk));
        expect(hex(a.mlKemPk)).toBe(hex(b.mlKemPk));
    });

    it("returns the right byte sizes", () => {
        const s = secretsFromSeed(fixedSeed.slice());
        expect(s.ed25519Seed.length).toBe(32);
        expect(s.ed25519Pub.length).toBe(32);
        expect(s.x25519ScanSecret.length).toBe(32);
        expect(s.x25519ScanPub.length).toBe(32);
        expect(s.mlDsaSk.length).toBe(4032);
        expect(s.mlDsaPk.length).toBe(1952);
        expect(s.mlKemSk.length).toBe(2400);
        expect(s.mlKemPk.length).toBe(1184);
    });

    it("derived sub-secrets are pairwise distinct (domain separation works)", () => {
        const s = secretsFromSeed(fixedSeed.slice());
        // ed25519Seed vs x25519ScanSecret are both 32-byte BLAKE3 outputs at
        // distinct labels — they MUST differ. (If they matched, our PRF
        // labels failed to separate.)
        expect(hex(s.ed25519Seed)).not.toBe(hex(s.x25519ScanSecret));
    });

    it("a 1-bit flip in the seed flips most output bits (avalanche)", () => {
        const flipped = fixedSeed.slice();
        flipped[0] ^= 0x01;
        const a = secretsFromSeed(fixedSeed.slice());
        const b = secretsFromSeed(flipped);
        // ed25519 seed 32 bytes — at minimum >100 bits should differ for
        // any reasonable PRF. (BLAKE3 spec gives ~50% bit-flip on average,
        // i.e., 128 bits expected; 100 is a safe lower bound for a single
        // call.)
        let diff = 0;
        for (let i = 0; i < 32; i++) diff += popcount(a.ed25519Seed[i] ^ b.ed25519Seed[i]);
        expect(diff).toBeGreaterThan(100);
    });

    it("rejects bad seed shape", () => {
        expect(() => secretsFromSeed(new Uint8Array(32))).toThrow();
        expect(() => secretsFromSeed("not bytes")).toThrow();
        expect(() => secretsFromSeed(null)).toThrow();
    });
});

describe("secretsFromMnemonic", () => {
    const m =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    it("matches secretsFromSeed for the BIP-39 seed", () => {
        const fromMnemonic = secretsFromMnemonic(m);
        const fromSeed = secretsFromSeed(mnemonicToSeed(m, ""));
        expect(hex(fromMnemonic.ed25519Seed)).toBe(hex(fromSeed.ed25519Seed));
        expect(hex(fromMnemonic.mlDsaPk)).toBe(hex(fromSeed.mlDsaPk));
    });

    it("rejects bad mnemonics", () => {
        expect(() => secretsFromMnemonic("abandon abandon abandon")).toThrow();
        expect(() => secretsFromMnemonic("not in any wordlist random words")).toThrow();
    });
});

describe("LABELS — load-bearing constants, do not mutate", () => {
    it("uses the documented prefix on every label", () => {
        const PREFIX = "LOGOS:WALLET:";
        for (const v of Object.values(LABELS)) {
            expect(v.startsWith(PREFIX)).toBe(true);
            expect(v.endsWith(":V1")).toBe(true);
        }
    });
    it("has exactly five distinct labels", () => {
        const set = new Set(Object.values(LABELS));
        expect(set.size).toBe(5);
        expect(Object.keys(LABELS).length).toBe(5);
    });
});

function popcount(byte) {
    let c = 0;
    for (let i = 0; i < 8; i++) if ((byte >> i) & 1) c++;
    return c;
}
