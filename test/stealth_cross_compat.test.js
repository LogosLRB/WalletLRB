// Sprint S1c — stealth-pipeline cross-compat: JS implementation must
// agree byte-for-byte with `lrb_core/src/stealth.rs`.
//
// Approach: each fixture exercises both the generate side and the
// recover side, and asserts that JS-generated artifacts are recoverable
// by Rust (and vice-versa) with matching stealth_rid + spend_seed bytes.
//
// Helper subcommands consumed:
//   * stealth_generate_recipient <scan_x_b58> <scan_kem_b58> <spend_hex> <sigma>
//       → {stealth_rid, ephemeral_x25519_b58, mlkem_ct_b58, version}
//   * stealth_recover_hybrid <scan_sk_x25519_hex> <scan_sk_mlkem_hex>
//       <eph_x25519_hex> <mlkem_ct_hex> <sigma_str> <candidate_rid_b58>
//       → {matched, recovered_rid?, spend_seed_hex?}

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";

import {
    DEFAULT_WALLET_STEALTH_SIGMA,
    hybridStealthSeed,
    recoverStealthSpendKey,
} from "../src/stealth.js";
import * as mlKem from "../src/crypto/ml_kem.js";
import { childPublicKey, spendingPublicKey } from "../src/crypto/stealth_child.js";

const HELPER = process.env.LRB_CANONICAL_HELPER ?? path.resolve(
    process.cwd(),
    "..", "..", "target", "release", "examples", "canonical_helper",
);
const HELPER_PRESENT = existsSync(HELPER);

function runHelper(args, opts = {}) {
    if (!HELPER_PRESENT) {
        throw new Error(
            `canonical_helper not found at ${HELPER} — build with ` +
            `'cargo build --example canonical_helper --release'`,
        );
    }
    return execFileSync(HELPER, args, {
        encoding: "utf8",
        timeout: 30_000,
        maxBuffer: 16 * 1024 * 1024,
        ...opts,
    }).trim();
}

function helperRustRecover({ scan_sk_x25519, scan_sk_mlkem, ephemeral_x25519, mlkem_ct, sigma, candidate_rid }) {
    const out = runHelper([
        "stealth_recover_hybrid",
        bytesToHex(scan_sk_x25519),
        bytesToHex(scan_sk_mlkem),
        bytesToHex(ephemeral_x25519),
        bytesToHex(mlkem_ct),
        sigma,
        candidate_rid,
    ]);
    return JSON.parse(out);
}

function helperRustGenerate({ scan_pub_x25519, scan_pub_mlkem, spend_pub, sigma }) {
    const out = runHelper([
        "stealth_generate_recipient",
        bs58.encode(asBytes(scan_pub_x25519)),
        bs58.encode(asBytes(scan_pub_mlkem)),
        bytesToHex(spend_pub),
        sigma,
    ]);
    return JSON.parse(out);
}

function bytesToHex(b) {
    const u = asBytes(b);
    return Array.from(u, (x) => x.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(s) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
}
function asBytes(v) {
    if (v instanceof Uint8Array) return v;
    if (Array.isArray(v)) return new Uint8Array(v);
    if (typeof v === "string") return hexToBytes(v);
    throw new TypeError("asBytes: bad input type");
}

// Past outputs remain recoverable. Generate fixtures locally without re-enabling
// legacy payment creation in the production wallet or in the node.
function legacyOutputFixture(recipient, sigma) {
    const ephemeral = new Uint8Array(32).fill(41);
    const ephemeral_x25519 = x25519.getPublicKey(ephemeral);
    const dh = x25519.getSharedSecret(ephemeral, recipient.scan_pub_x25519);
    const { cipherText: mlkem_ct, sharedSecret } = mlKem.encapsulate(recipient.scan_pub_mlkem);
    const spend_seed = hybridStealthSeed(dh, sharedSecret, sigma);
    const stealth_rid = bs58.encode(ed25519.getPublicKey(spend_seed));
    return { stealth_rid, ephemeral_x25519, mlkem_ct, spend_seed };
}

/** Build a deterministic recipient keypair pair (Stealth mode) — same
 * bytes every run so cross-compat results are reproducible. */
function deterministicStealthRecipient(tag) {
    // X25519 scan key — derive from a fixed 32-byte seed by reusing the
    // seed AS the scalar (acceptable for tests).
    const xSk = new Uint8Array(32).fill(tag);
    const xPub = x25519.getPublicKey(xSk);
    // ML-KEM-768 keypair from a 64-byte seed (FIPS 203 d||z).
    const kemSeed = new Uint8Array(64).fill(tag ^ 0x55);
    const { publicKey: kemPk, secretKey: kemSk } = mlKem.keygen(kemSeed);
    return {
        scan_sk_x25519: xSk,
        scan_pub_x25519: xPub,
        scan_sk_mlkem: kemSk,
        scan_pub_mlkem: kemPk,
        identity: { mode: "Stealth", scan_pub_x25519: xPub, scan_pub_mlkem: kemPk },
    };
}

/** Same as above but flagged as a "Transparent mode" recipient — for the
 * purposes of the stealth recover path, mode doesn't change the scan
 * keys (Transparent only adds the published transparent_scan_sk_*).
 * The recover path uses the SAME scan_sk_* whether the recipient is in
 * Stealth or Transparent mode — Transparent just means a third-party
 * also has those keys. So byte-equality holds either way. */
function deterministicTransparentRecipient(tag) {
    const r = deterministicStealthRecipient(tag);
    return { ...r, identity: { ...r.identity, mode: "Transparent" } };
}

describe("stealth cross-compat: helper presence", () => {
    it("canonical_helper exists", () => {
        expect(HELPER_PRESENT).toBe(true);
    });
});

// ─── seed-mixer byte-equality (lowest level) ────────────────────

describe("stealth cross-compat: hybridStealthSeed mixing function", () => {
    it("JS-generated artifacts → Rust recover yields the SAME spend_seed", () => {
        // The seed is private inside Rust (`fn`, not `pub fn`), but
        // recover_stealth_spend_key_hybrid surfaces it via the returned
        // SigningKey bytes. So we infer seed-equality by recovering on
        // both sides and asserting the spend_seed byte-equals.
        const recipient = deterministicStealthRecipient(0x77);
        const sigma = "sigma-mix-test";
        // JS generate.
        const out = legacyOutputFixture(recipient.identity, sigma);
        // JS recover (sanity).
        const jsRecovered = recoverStealthSpendKey({
            scan_sk_x25519: recipient.scan_sk_x25519,
            scan_sk_mlkem: recipient.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma,
            candidate_rid: out.stealth_rid,
        });
        expect(jsRecovered).not.toBeNull();
        expect(bytesToHex(jsRecovered.spend_seed)).toBe(bytesToHex(out.spend_seed));
        // Rust recover.
        const rustRecovered = helperRustRecover({
            scan_sk_x25519: recipient.scan_sk_x25519,
            scan_sk_mlkem: recipient.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma,
            candidate_rid: out.stealth_rid,
        });
        expect(rustRecovered.matched).toBe(true);
        // Byte-equality of the two critical outputs.
        expect(rustRecovered.recovered_rid).toBe(out.stealth_rid);
        expect(rustRecovered.spend_seed_hex).toBe(bytesToHex(out.spend_seed));
    });

    it("hybridStealthSeed is deterministic for fixed inputs", () => {
        const sharedDh = new Uint8Array(32).fill(0x11);
        const mlkemSs = new Uint8Array(32).fill(0x22);
        const a = hybridStealthSeed(sharedDh, mlkemSs, "fixed-sigma");
        const b = hybridStealthSeed(sharedDh, mlkemSs, "fixed-sigma");
        expect(bytesToHex(a)).toBe(bytesToHex(b));
        expect(a.length).toBe(32);
    });

    it("hybridStealthSeed differs when sigma differs (sigma is mixed in)", () => {
        const sharedDh = new Uint8Array(32).fill(0x11);
        const mlkemSs = new Uint8Array(32).fill(0x22);
        const a = hybridStealthSeed(sharedDh, mlkemSs, "sigma-A");
        const b = hybridStealthSeed(sharedDh, mlkemSs, "sigma-B");
        expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    });

    it("default empty sigma is honored (wallet convention)", () => {
        const sharedDh = new Uint8Array(32).fill(0x33);
        const mlkemSs = new Uint8Array(32).fill(0x44);
        const a = hybridStealthSeed(sharedDh, mlkemSs);
        const b = hybridStealthSeed(sharedDh, mlkemSs, "");
        const c = hybridStealthSeed(sharedDh, mlkemSs, DEFAULT_WALLET_STEALTH_SIGMA);
        expect(bytesToHex(a)).toBe(bytesToHex(b));
        expect(bytesToHex(b)).toBe(bytesToHex(c));
    });
});

// ─── fixture coverage required by S1c spec ──────────────────────

describe("stealth cross-compat: required fixtures", () => {
    const SIGMA = "fixture-sigma";

    it("F1: JS generates → Rust recovers (Stealth mode recipient)", () => {
        const r = deterministicStealthRecipient(0x42);
        const out = legacyOutputFixture(r.identity, SIGMA);
        const rustResult = helperRustRecover({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(rustResult.matched).toBe(true);
        expect(rustResult.recovered_rid).toBe(out.stealth_rid);
        expect(rustResult.spend_seed_hex).toBe(bytesToHex(out.spend_seed));
    });

    it("F2: Rust generates V2 → JS recovers the committed public child", () => {
        const r = deterministicStealthRecipient(0x55);
        const spend_pub = spendingPublicKey(new Uint8Array(32).fill(0x56));
        const rustOut = helperRustGenerate({
            scan_pub_x25519: r.scan_pub_x25519,
            scan_pub_mlkem: r.scan_pub_mlkem,
            spend_pub,
            sigma: SIGMA,
        });
        const jsRecovered = recoverStealthSpendKey({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: bs58.decode(rustOut.ephemeral_x25519_b58),
            mlkem_ct: bs58.decode(rustOut.mlkem_ct_b58),
            version: rustOut.version,
            spend_pub,
            sigma: SIGMA,
            candidate_rid: rustOut.stealth_rid,
        });
        expect(jsRecovered).not.toBeNull();
        expect(jsRecovered.stealth_rid).toBe(rustOut.stealth_rid);
        const derivedPub = childPublicKey(spend_pub, jsRecovered.chain_secret);
        const derivedRid = bs58.encode(derivedPub);
        expect(derivedRid).toBe(rustOut.stealth_rid);
    });

    it("F3: JS generates → Rust recovers (Transparent mode recipient)", () => {
        // Transparent mode doesn't change the recover-side math; the
        // recipient's `mode` is a registry-level marker. The same
        // scan_sk_* recovers either way. We assert that explicitly here.
        const r = deterministicTransparentRecipient(0x88);
        const out = legacyOutputFixture(r.identity, SIGMA);
        const rustResult = helperRustRecover({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(rustResult.matched).toBe(true);
        expect(rustResult.recovered_rid).toBe(out.stealth_rid);
    });

    it("F4: wrong recipient → no recovery (constant-time RID compare)", () => {
        const alice = deterministicStealthRecipient(0xa1);
        const bob = deterministicStealthRecipient(0xb1);
        // Sender produces output for Alice.
        const out = legacyOutputFixture(alice.identity, SIGMA);
        // Bob attempts recovery with HIS scan keys against Alice's
        // ephemeral + ct → must fail.
        const jsResult = recoverStealthSpendKey({
            scan_sk_x25519: bob.scan_sk_x25519,
            scan_sk_mlkem: bob.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(jsResult).toBeNull();
        // Rust agrees.
        const rustResult = helperRustRecover({
            scan_sk_x25519: bob.scan_sk_x25519,
            scan_sk_mlkem: bob.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: out.mlkem_ct,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(rustResult.matched).toBe(false);
    });

    it("F5: tampered mlkem_ct → no recovery, no exception (implicit rejection)", () => {
        const r = deterministicStealthRecipient(0xc1);
        const out = legacyOutputFixture(r.identity, SIGMA);
        const tamperedCt = new Uint8Array(out.mlkem_ct);
        tamperedCt[0] ^= 0x01;
        // JS — must NOT throw, just return null.
        let jsThrew = false;
        let jsResult = "untouched";
        try {
            jsResult = recoverStealthSpendKey({
                scan_sk_x25519: r.scan_sk_x25519,
                scan_sk_mlkem: r.scan_sk_mlkem,
                ephemeral_x25519: out.ephemeral_x25519,
                mlkem_ct: tamperedCt,
                sigma: SIGMA,
                candidate_rid: out.stealth_rid,
            });
        } catch {
            jsThrew = true;
        }
        expect(jsThrew).toBe(false);
        expect(jsResult).toBeNull();
        // Rust — same behavior (returns matched:false, no error).
        const rustResult = helperRustRecover({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: out.ephemeral_x25519,
            mlkem_ct: tamperedCt,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(rustResult.matched).toBe(false);
    });

    it("F6: tampered ephemeral_x25519 → no recovery, no exception", () => {
        const r = deterministicStealthRecipient(0xd1);
        const out = legacyOutputFixture(r.identity, SIGMA);
        const tamperedEph = new Uint8Array(out.ephemeral_x25519);
        tamperedEph[0] ^= 0x01;
        let jsThrew = false;
        let jsResult = "untouched";
        try {
            jsResult = recoverStealthSpendKey({
                scan_sk_x25519: r.scan_sk_x25519,
                scan_sk_mlkem: r.scan_sk_mlkem,
                ephemeral_x25519: tamperedEph,
                mlkem_ct: out.mlkem_ct,
                sigma: SIGMA,
                candidate_rid: out.stealth_rid,
            });
        } catch {
            jsThrew = true;
        }
        expect(jsThrew).toBe(false);
        expect(jsResult).toBeNull();
        const rustResult = helperRustRecover({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: tamperedEph,
            mlkem_ct: out.mlkem_ct,
            sigma: SIGMA,
            candidate_rid: out.stealth_rid,
        });
        expect(rustResult.matched).toBe(false);
    });

    it("F7: malformed inputs → no exception, returns null (defensive scan path)", () => {
        // Block scan must NEVER throw — it's the wallet's main loop. Pass
        // shaped-but-junk inputs and assert null/false.
        const r = deterministicStealthRecipient(0xe1);
        const noisyTooShortEph = new Uint8Array(31); // wrong length
        const result = recoverStealthSpendKey({
            scan_sk_x25519: r.scan_sk_x25519,
            scan_sk_mlkem: r.scan_sk_mlkem,
            ephemeral_x25519: noisyTooShortEph,
            mlkem_ct: new Uint8Array(1088),
            sigma: SIGMA,
            candidate_rid: "AnyRid",
        });
        expect(result).toBeNull();
    });
});
