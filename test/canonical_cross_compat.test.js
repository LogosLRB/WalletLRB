// Sprint S1b cross-compat — JS canonical/sig output MUST byte-equal Rust.
//
// Each test spawns `target/release/examples/canonical_helper` and compares
// its stdout against the JS-side output. The helper is built once (by the
// sprint runner / `cargo build --example canonical_helper --release`); a
// missing binary fails this entire suite loud.
//
// Helper subcommands referenced here:
//   * canonical            — Tx::canonical_for_signing dispatcher
//   * kdf                  — withdrawal_kdf_versioned (v3 default)
//   * ed_seed_to_pub       — Ed25519 pk from 32-byte seed
//   * ed_sign / ed_verify  — Ed25519 detached signatures
//   * mldsa_sign / mldsa_verify — ML-DSA-65 detached signatures
//   * pq_pk_commitment     — pq_pk_commitment(pk)
//   * system_registry_rid  — base58 of blake3("LOGOS:STEALTH_REGISTRY:V1")

import { execFileSync } from "node:child_process";
import path from "node:path";
import { existsSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { canonicalForSigning, computeTxId, pqPkCommitment } from "../src/canonical.js";
import * as argon2 from "../src/crypto/argon2.js";
import * as edWrap from "../src/crypto/ed25519.js";
import * as mlDsaWrap from "../src/crypto/ml_dsa.js";
import * as mlKemWrap from "../src/crypto/ml_kem.js";
import { committedPaymentRid, ed25519FromSeed, signCommittedPayment } from "../src/tx.js";
import { SYSTEM_REGISTRY_RID } from "../src/registry_flow.js";

// Helper binary path — built by `cargo build --example canonical_helper --release`
// at the workspace root. The wallet's cwd at test time is
// .../source-workspace/www/wallet-v560 → 2 levels up to source-workspace.
const HELPER = process.env.LRB_CANONICAL_HELPER ?? path.resolve(
    process.cwd(),
    "..",
    "..",
    "target",
    "release",
    "examples",
    "canonical_helper",
);

const helperExists = existsSync(HELPER);

function runHelper(args, opts = {}) {
    if (!helperExists) {
        throw new Error(
            `canonical_helper not found at ${HELPER}. Build with: cargo build --example canonical_helper --release`,
        );
    }
    return execFileSync(HELPER, args, {
        encoding: "utf8",
        timeout: 30_000,
        maxBuffer: 16 * 1024 * 1024,
        ...opts,
    }).trim();
}

function helperCanonical(tx) {
    return runHelper(["canonical"], { input: JSON.stringify(tx) });
}

function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ─── Tx fixture builders ────────────────────────────────────────

const ED_SEED_A = new Uint8Array(32).fill(0x11);
const ED_SEED_B = new Uint8Array(32).fill(0x22);
const PUB_A = ed25519FromSeed(ED_SEED_A).publicKey;
const PUB_B = ed25519FromSeed(ED_SEED_B).publicKey;
const RID_A = ed25519FromSeed(ED_SEED_A).rid;
const RID_B = ed25519FromSeed(ED_SEED_B).rid;

function legacyTx(amount, nonce, fee = 0) {
    return {
        id: "",
        from: RID_A,
        to: RID_B,
        amount,
        nonce,
        public_key: Array.from(PUB_A),
        signature: [],
        fee,
        pq_public_key: "",
        pq_signature: "",
    };
}

function metaFixed(seed) {
    // Deterministic 1088-byte mlkem_ct via byte-fill — the canonical bytes
    // do NOT verify the ct against any keypair (that's the receiver's job
    // via decapsulation), so any 1088 bytes is a valid shape for the
    // canonical-bytes test.
    const eph = new Uint8Array(32).fill(seed & 0xff);
    const ct = new Uint8Array(1088);
    for (let i = 0; i < ct.length; i++) ct[i] = (seed * 7 + i) & 0xff;
    return {
        version: 1,
        ephemeral_x25519: bytesToHex(eph),
        mlkem_ct: bytesToHex(ct),
    };
}

function payloadFixed(seed) {
    const scanX = new Uint8Array(32).fill((seed + 1) & 0xff);
    const scanK = new Uint8Array(1184);
    for (let i = 0; i < scanK.length; i++) scanK[i] = (seed * 11 + i) & 0xff;
    return {
        kind: "RegisterStealthIdentity",
        identity: {
            version: 1,
            mode: "Stealth",
            scan_pub_x25519: bytesToHex(scanX),
            scan_pub_mlkem: bytesToHex(scanK),
            registered_at_block: 0,
            registered_at_unix: 0,
        },
    };
}

const FIXTURES = [
    {
        name: "f01-legacy-v1-no-fee",
        tx: legacyTx(7, 1, 0),
    },
    {
        name: "f02-legacy-v1-with-fee",
        tx: legacyTx(13, 21, 783),
    },
    {
        name: "f03-v2-stealth-meta-only",
        tx: { ...legacyTx(99, 5), stealth_meta: metaFixed(0x42) },
    },
    {
        name: "f04-v2-payload-only",
        tx: { ...legacyTx(0, 1), to: SYSTEM_REGISTRY_RID, payload: payloadFixed(0x55) },
    },
    {
        name: "f05-v2-both-stealth-meta-and-payload",
        tx: {
            ...legacyTx(0, 1),
            to: SYSTEM_REGISTRY_RID,
            stealth_meta: metaFixed(0x42),
            payload: payloadFixed(0x55),
        },
    },
    {
        name: "f06-v2-payload-transparent-mode",
        tx: {
            ...legacyTx(0, 1),
            to: SYSTEM_REGISTRY_RID,
            payload: {
                kind: "RegisterStealthIdentity",
                identity: {
                    version: 1,
                    mode: "Transparent",
                    scan_pub_x25519: bytesToHex(new Uint8Array(32).fill(0xaa)),
                    scan_pub_mlkem: bytesToHex(new Uint8Array(1184).fill(0xbb)),
                    transparent_scan_sk_x25519: bytesToHex(new Uint8Array(32).fill(0xcc)),
                    transparent_scan_sk_mlkem: bytesToHex(new Uint8Array(2400).fill(0xdd)),
                    registered_at_block: 0,
                    registered_at_unix: 0,
                },
            },
        },
    },
    {
        name: "f07-v1-with-pq-pubkey-no-payload",
        tx: {
            ...legacyTx(42, 99, 1234),
            // Legacy v1 path with pq_pk_commitment mixed in (Φ:PQ:v1 tail).
            pq_public_key: bytesToHex(new Uint8Array(1952).fill(0xee)),
            pq_signature: bytesToHex(new Uint8Array(3309).fill(0xff)),
        },
    },
];

// ─── Tx canonical cross-compat ──────────────────────────────────

describe("cross-compat: Tx.canonical_for_signing JS vs Rust", () => {
    it("helper binary is present", () => {
        expect(helperExists).toBe(true);
    });

    for (const fixture of FIXTURES) {
        it(`${fixture.name}: JS canonical bytes match Rust`, () => {
            const jsHex = bytesToHex(canonicalForSigning(fixture.tx));
            const rustHex = helperCanonical(fixture.tx);
            expect(jsHex).toBe(rustHex);
        });
    }

    it("Tx.compute_id (blake3 of canonical) shape + reproducibility", async () => {
        // Convenience: confirm that the `Tx.id` we'd ship is a 64-char hex
        // (32-byte blake3 digest) AND is byte-equal to blake3 of the
        // helper's canonical output. The helper's canonical hex IS what
        // Rust hashes to compute the id, so any drift in our compute_id
        // surfaces here.
        const { blake3 } = await import("@noble/hashes/blake3");
        const tx = FIXTURES[4].tx; // f05 — v2 with both stealth_meta + payload
        const jsId = computeTxId(tx);
        const rustCanonHex = helperCanonical(tx);
        const canonBytes = new Uint8Array(rustCanonHex.length / 2);
        for (let i = 0; i < canonBytes.length; i++) {
            canonBytes[i] = parseInt(rustCanonHex.slice(i * 2, i * 2 + 2), 16);
        }
        const expectedId = bytesToHex(blake3(canonBytes));
        expect(jsId).toBe(expectedId);
        expect(jsId).toMatch(/^[0-9a-f]{64}$/);
    });
});

// ─── Argon2id cross-compat ──────────────────────────────────────

describe("cross-compat: Argon2id v3 JS vs Rust", () => {
    it("same (password, salt) → same 32-byte output", async () => {
        const password = "correct horse battery staple";
        const saltBytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) saltBytes[i] = i + 1;
        const saltHex = bytesToHex(saltBytes);

        const jsKey = await argon2.deriveKeyV3(password, saltBytes);
        const rustHex = runHelper(["kdf", password, saltHex, "3"]);

        expect(bytesToHex(jsKey)).toBe(rustHex);
    });

    it("v2 path also matches", async () => {
        const password = "test_v2_password";
        const saltBytes = new Uint8Array(32).fill(0xa5);
        const saltHex = bytesToHex(saltBytes);

        const jsKey = await argon2.deriveKeyV2(password, saltBytes);
        const rustHex = runHelper(["kdf", password, saltHex, "2"]);

        expect(bytesToHex(jsKey)).toBe(rustHex);
    });
});

// ─── Ed25519 cross-verify (both directions) ─────────────────────

describe("cross-compat: Ed25519 sig cross-verify", () => {
    it("seed → pub: JS == Rust", () => {
        const seedHex = bytesToHex(ED_SEED_A);
        const rustPub = runHelper(["ed_seed_to_pub", seedHex]);
        const jsPub = bytesToHex(edWrap.publicKeyFromSeed(ED_SEED_A));
        expect(jsPub).toBe(rustPub);
    });

    it("JS-signed message → Rust verifies OK", () => {
        const msg = new TextEncoder().encode("logos cross-compat ed25519");
        const jsSig = edWrap.sign(msg, ED_SEED_A);
        const result = runHelper([
            "ed_verify",
            bytesToHex(PUB_A),
            bytesToHex(msg),
            bytesToHex(jsSig),
        ]);
        expect(result).toBe("OK");
    });

    it("Rust-signed message → JS verifies true", () => {
        const msg = new TextEncoder().encode("logos cross-compat ed25519 reverse");
        const rustSigHex = runHelper(["ed_sign", bytesToHex(ED_SEED_A), bytesToHex(msg)]);
        const sig = new Uint8Array(rustSigHex.length / 2);
        for (let i = 0; i < sig.length; i++) sig[i] = parseInt(rustSigHex.slice(i * 2, i * 2 + 2), 16);
        expect(edWrap.verify(sig, msg, PUB_A)).toBe(true);
    });

    it("tampered Rust sig → JS verifies false", () => {
        const msg = new TextEncoder().encode("witness");
        const rustSigHex = runHelper(["ed_sign", bytesToHex(ED_SEED_A), bytesToHex(msg)]);
        const sig = new Uint8Array(rustSigHex.length / 2);
        for (let i = 0; i < sig.length; i++) sig[i] = parseInt(rustSigHex.slice(i * 2, i * 2 + 2), 16);
        sig[0] ^= 0x01;
        expect(edWrap.verify(sig, msg, PUB_A)).toBe(false);
    });
});

// ─── ML-DSA-65 cross-verify (both directions) ───────────────────

describe("cross-compat: ML-DSA-65 sig cross-verify", () => {
    // ML-DSA seeded keygen output between @noble/post-quantum and
    // pqcrypto-mldsa is NOT guaranteed byte-equal (the two impls may
    // differ in internal seed-expansion ordering even though both
    // implement FIPS 204). We DON'T compare keypair bytes; instead we
    // generate keypairs in one stack and use the OTHER stack to verify.

    it("JS-signed → Rust verifies OK (sig produced in JS, pk also in JS)", () => {
        const { publicKey, secretKey } = mlDsaWrap.keygen(new Uint8Array(32).fill(0x33));
        const msg = new TextEncoder().encode("logos cross-compat mldsa");
        const sig = mlDsaWrap.sign(msg, secretKey);

        const result = runHelper([
            "mldsa_verify",
            bytesToHex(publicKey),
            bytesToHex(msg),
            bytesToHex(sig),
        ]);
        expect(result).toBe("OK");
    });

    it("Rust-signed (using JS-generated sk) → JS verifies true", () => {
        // Same ALG, same FIPS 204 standard — sk produced by @noble must
        // be a valid input for pqcrypto-mldsa::sign_detached. The sk
        // format is the FIPS 204 spec form, identical across stacks.
        const { publicKey, secretKey } = mlDsaWrap.keygen(new Uint8Array(32).fill(0x44));
        const msg = new TextEncoder().encode("rust signs, js verifies");
        const rustSigHex = runHelper(["mldsa_sign", bytesToHex(secretKey), bytesToHex(msg)]);
        const sig = new Uint8Array(rustSigHex.length / 2);
        for (let i = 0; i < sig.length; i++) sig[i] = parseInt(rustSigHex.slice(i * 2, i * 2 + 2), 16);
        expect(mlDsaWrap.verify(sig, msg, publicKey)).toBe(true);
    });

    it("tampered Rust ML-DSA sig → JS verifies false", () => {
        const { publicKey, secretKey } = mlDsaWrap.keygen(new Uint8Array(32).fill(0x55));
        const msg = new TextEncoder().encode("tamper witness");
        const rustSigHex = runHelper(["mldsa_sign", bytesToHex(secretKey), bytesToHex(msg)]);
        const sig = new Uint8Array(rustSigHex.length / 2);
        for (let i = 0; i < sig.length; i++) sig[i] = parseInt(rustSigHex.slice(i * 2, i * 2 + 2), 16);
        sig[0] ^= 0x01;
        expect(mlDsaWrap.verify(sig, msg, publicKey)).toBe(false);
    });
});

// ─── pq_pk_commitment cross-compat ─────────────────────────────

describe("cross-compat: pq_pk_commitment", () => {
    it("blake3(PQ_VERSION_TAG || pk) JS == Rust", () => {
        // Use a real ML-DSA pk so we exercise the full 1952-byte input.
        const { publicKey } = mlDsaWrap.keygen(new Uint8Array(32).fill(0x66));
        const jsHex = bytesToHex(pqPkCommitment(publicKey));
        const rustHex = runHelper(["pq_pk_commitment", bytesToHex(publicKey)]);
        expect(jsHex).toBe(rustHex);
    });
});

// ─── SYSTEM_REGISTRY_RID parity ────────────────────────────────

describe("cross-compat: SYSTEM_REGISTRY_RID", () => {
    it("JS == Rust", () => {
        const rustRid = runHelper(["system_registry_rid"]);
        expect(SYSTEM_REGISTRY_RID).toBe(rustRid);
    });
});

it.skipIf(!helperExists)("verifies both wallet signatures over the bound transfer in Rust", () => {
    const keys = mlDsaWrap.keygen(new Uint8Array(32).fill(0x33));
    const domain = "ab".repeat(32);
    const from = committedPaymentRid(PUB_A, keys.publicKey);
    const body = signCommittedPayment({
        from, to: RID_B, amount: 5000n, nonce: 1n, fee: 0n,
        ed25519Seed: ED_SEED_A, mlDsaPk: keys.publicKey, mlDsaSk: keys.secretKey,
        networkDomain: domain,
    });
    const tx = {
        ...legacyTx(5000, 1),
        from,
        network_domain: domain,
        pq_public_key: body.pq_pk_hex,
    };
    const digest = helperCanonical(tx);
    expect(digest).toBe(bytesToHex(canonicalForSigning(tx)));
    expect(runHelper(["ed_verify", bytesToHex(PUB_A), digest, body.sig_hex])).toBe("OK");
    expect(runHelper(["mldsa_verify", body.pq_pk_hex, digest, body.pq_sig_hex])).toBe("OK");
});
