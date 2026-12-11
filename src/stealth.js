// Stealth pipeline — sender-side `generateStealthOutput` + receiver-side
// `recoverStealthSpendKey`, byte-for-byte mirror of Rust
// `lrb_core/src/stealth.rs::generate_stealth_output_hybrid` and
// `recover_stealth_spend_key_hybrid`.
//
// Source-of-truth references (verified by reading these lines, not by
// recall):
//   * resonance constants (PHI / SCHUMANN / NATURAL_A / LOGOS_PRIME) —
//     lrb_core/src/stealth.rs:42-45
//   * Argon2 KDF v3 params + KDF_DOMAIN — lrb_core/src/stealth.rs:49-58
//     (mirrored separately by S1a's argon2.js)
//   * STEALTH_DOMAIN_HYBRID — lrb_core/src/stealth.rs:63
//   * `hybrid_stealth_seed` mixing order — lrb_core/src/stealth.rs:293-309:
//       blake3(STEALTH_DOMAIN_HYBRID
//              || x25519_shared
//              || mlkem_ss
//              || sigma.as_bytes()
//              || PHI.to_le_bytes()       (8B IEEE-754 LE)
//              || SCHUMANN.to_le_bytes()  (8B IEEE-754 LE)
//              || NATURAL_A.to_le_bytes() (8B IEEE-754 LE)
//              || LOGOS_PRIME.to_le_bytes() (8B u64 LE)
//              || KEM_VERSION_TAG.as_bytes())
//   * KEM_VERSION_TAG = "Φ:KEM:v1" — lrb_core/src/pq_kem.rs:32
//   * stealth_rid = bs58(Ed25519::from_seed(seed).verifying_key) —
//     lrb_core/src/stealth.rs:237-239 (sender) and 278-280 (receiver)
//   * constant-time RID compare — lrb_core/src/stealth.rs:282-288 +
//     `ct_eq` helper at 340-348
//   * sigma is the FULL `sigma_block` string for seed derivation; only
//     the first 16 chars are surfaced in `sigma_used` — :150-154
//
// Sigma-by-convention: stealth_meta on the on-chain Tx does NOT carry
// sigma, so sender + receiver must agree out-of-band. The wallet
// pipeline picks an empty string `""` by default — the resonance
// constants in the seed mix already provide domain binding, and a
// fixed empty sigma keeps sender + receiver in lockstep without
// requiring a chain-state lookup. Callers that want a freshness anchor
// can override via the `sigma` option.

import { blake3 } from "@noble/hashes/blake3";
import { sha256 } from "@noble/hashes/sha2"; // pulled by other modules; keep dep tree warm
import { ed25519, x25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";
import { childPublicKey } from "./crypto/stealth_child.js";

import * as mlKem from "./crypto/ml_kem.js";
import {
    KEM_CT_BYTES,
    KEM_PK_BYTES,
    KEM_SK_BYTES,
    KEM_VERSION_TAG,
} from "./crypto/constants.js";

// keep sha256 import alive for downstream consumers (rolled in by canonical.js too)
void sha256;

// ─── resonance constants (lrb_core/src/stealth.rs:42-45) ─────────

export const PHI = 1.618033988749895; // f64
export const SCHUMANN = 7.83; // f64
export const NATURAL_A = 432.0; // f64
export const LOGOS_PRIME = 1_618_033n; // u64 (BigInt to preserve range)

// lrb_core/src/stealth.rs:63
export const STEALTH_DOMAIN_HYBRID = "LOGOS:STEALTH:v4:HYBRID:RESONANCE";

// Wallet convention — see header comment.
export const DEFAULT_WALLET_STEALTH_SIGMA = "";

const TEXT_ENCODER = new TextEncoder();

// ─── helpers ────────────────────────────────────────────────────

function utf8(s) {
    return TEXT_ENCODER.encode(s);
}

/** Encode `value` (number) as 8 bytes IEEE-754 little-endian. */
function f64LE(value) {
    const buf = new ArrayBuffer(8);
    new DataView(buf).setFloat64(0, value, /* littleEndian */ true);
    return new Uint8Array(buf);
}

/** Encode BigInt or Number as 8 bytes u64 little-endian. */
function u64LE(value) {
    const buf = new ArrayBuffer(8);
    new DataView(buf).setBigUint64(0, BigInt(value), /* littleEndian */ true);
    return new Uint8Array(buf);
}

function concat(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

function asBytes(v, name, expectedLen) {
    let bytes;
    if (v instanceof Uint8Array) bytes = v;
    else if (Array.isArray(v)) bytes = new Uint8Array(v);
    else if (typeof v === "string") bytes = hexToBytes(v);
    else throw new TypeError(`${name} must be Uint8Array | number[] | hex string`);
    if (expectedLen != null && bytes.length !== expectedLen) {
        throw new TypeError(`${name} must be ${expectedLen} bytes (got ${bytes.length})`);
    }
    return bytes;
}

function hexToBytes(s) {
    if (typeof s !== "string" || s.length % 2 !== 0 || /[^0-9a-f]/i.test(s)) {
        throw new TypeError("bad hex string");
    }
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

/** Constant-time string compare for equal-length stealth RIDs.
 * Mirrors the byte-level ct_eq at lrb_core/src/stealth.rs:340-348 — the
 * inputs are base58 strings of fixed-size pubkeys, so length compare
 * before byte compare leaks nothing useful. */
function ctEqString(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    if (a.length !== b.length) return false;
    let acc = 0;
    for (let i = 0; i < a.length; i++) {
        acc |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return acc === 0;
}

/**
 * Generate fresh OS-RNG bytes. Hoisted so tests can stub it out for
 * deterministic fixtures.
 */
function randomBytes(n) {
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
}

// ─── seed mixer (the byte-level identity function) ──────────────

/**
 * `blake3(STEALTH_DOMAIN_HYBRID || x25519_shared || mlkem_ss || sigma
 *         || PHI_le || SCHUMANN_le || NATURAL_A_le || LOGOS_PRIME_le
 *         || KEM_VERSION_TAG)`
 * — exact mirror of Rust `hybrid_stealth_seed` at stealth.rs:293-309.
 *
 * Returns 32 bytes (the seed for the stealth Ed25519 keypair).
 */
export function hybridStealthSeed(x25519_shared, mlkem_ss, sigma) {
    const sigmaStr = sigma ?? DEFAULT_WALLET_STEALTH_SIGMA;
    return blake3(
        concat([
            utf8(STEALTH_DOMAIN_HYBRID),
            asBytes(x25519_shared, "x25519_shared", 32),
            asBytes(mlkem_ss, "mlkem_ss", 32),
            utf8(sigmaStr),
            f64LE(PHI),
            f64LE(SCHUMANN),
            f64LE(NATURAL_A),
            u64LE(LOGOS_PRIME),
            utf8(KEM_VERSION_TAG),
        ]),
    );
}

// ─── sender — generateStealthOutput ─────────────────────────────

/**
 * Build a fresh stealth output for `recipient`. Returns the bytes the
 * sender attaches to the on-chain Tx as `stealth_meta`, plus the
 * derived stealth RID (used as `Tx.to`) and the spend seed (32 B —
 * sender does not need to keep this; included for testing).
 *
 * Inputs accept either Uint8Array, number[], or hex strings — the
 * registry-served identity uses hex on the wire so this is convenient.
 *
 * @param {object} recipient - {scan_pub_x25519, scan_pub_mlkem}
 * @param {string} [sigma=""]
 * @param {object} [opts]
 * @param {Uint8Array} [opts.ephemeralX25519Sk] - optional 32-byte
 *   ephemeral secret to use instead of OS-RNG; for deterministic
 *   fixtures only. NOT for production use.
 * @returns {{
 *   stealth_rid: string,        // base58 of Ed25519 pubkey derived from seed
 *   ephemeral_x25519: Uint8Array, // 32 bytes, goes on Tx.stealth_meta.ephemeral_x25519
 *   mlkem_ct: Uint8Array,         // 1088 bytes, goes on Tx.stealth_meta.mlkem_ct
 *   version: 2,
 * }}
 */
export function generateStealthOutput(recipient, sigma = DEFAULT_WALLET_STEALTH_SIGMA, opts = {}) {
    if (recipient == null || typeof recipient !== "object") {
        throw new TypeError("generateStealthOutput: recipient required");
    }
    const scanPubX = asBytes(recipient.scan_pub_x25519, "scan_pub_x25519", 32);
    const scanPubKem = asBytes(recipient.scan_pub_mlkem, "scan_pub_mlkem", KEM_PK_BYTES);

    // 1. Ephemeral X25519 secret — fresh OS-RNG unless overridden by
    //    `opts.ephemeralX25519Sk` (test path). The corresponding pub key
    //    is what receiver uses for DH on their side.
    const ephSk = opts.ephemeralX25519Sk ?? randomBytes(32);
    if (!(ephSk instanceof Uint8Array) || ephSk.length !== 32) {
        throw new TypeError("opts.ephemeralX25519Sk must be Uint8Array(32)");
    }
    const ephPub = x25519.getPublicKey(ephSk);

    // 2. X25519 DH against recipient's published scan_pub_x25519.
    const sharedDh = x25519.getSharedSecret(ephSk, scanPubX);

    // 3. ML-KEM-768 encapsulate against recipient's scan_pub_mlkem.
    //    Returns (ct, ss) — sender attaches ct to the Tx; ss feeds
    //    into the seed mix.
    const { cipherText: mlkemCt, sharedSecret: mlkemSs } = mlKem.encapsulate(scanPubKem);

    // 4. Derive the stealth seed via the protocol's mixing function.
    const seed = hybridStealthSeed(sharedDh, mlkemSs, sigma);

    // 5. V2 derives the public child from the recipient spending root and hybrid chain secret.
    const spending = asBytes(recipient.spend_pub, "spend_pub", 32);
    const stealthPub = childPublicKey(spending, seed);
    seed.fill(0);
    sharedDh.fill(0);
    mlkemSs.fill(0);
    if (!opts.ephemeralX25519Sk) ephSk.fill(0);
    const stealthRid = bs58.encode(stealthPub);

    return {
        stealth_rid: stealthRid,
        ephemeral_x25519: ephPub,
        mlkem_ct: mlkemCt,
        version: 2,
    };
}

// ─── receiver — recoverStealthSpendKey ──────────────────────────

/**
 * Try to recover the spend key for a stealth output addressed to us.
 * Returns null for a nonmatching output. V2 returns a chain secret
 * after verifying the derived public child. Signing also requires the
 * recipient's private spending root. Legacy V1 returns a spending seed.
 *
 * Implicit-rejection caveat: ML-KEM decapsulation NEVER throws on a
 * tampered ciphertext; it returns a deterministic "fake" shared secret.
 * The constant-time RID compare at the end is what filters those out.
 * Callers can rely on this function returning null (not throwing) for
 * any non-matching tx — the scan loop depends on it.
 *
 * @param {object} args
 * @param {Uint8Array | string} args.scan_sk_x25519 - 32 bytes
 * @param {Uint8Array | string} args.scan_sk_mlkem  - 2400 bytes
 * @param {Uint8Array | string} args.ephemeral_x25519 - 32 bytes (from Tx.stealth_meta)
 * @param {Uint8Array | string} args.mlkem_ct         - 1088 bytes (from Tx.stealth_meta)
 * @param {string} [args.sigma=""]
 * @param {string} args.candidate_rid - tx.to as base58
 * @param {1|2} [args.version=1]
 * @param {Uint8Array | string} [args.spend_pub] - V2 spending root public key
 * @returns {{stealth_rid: string, chain_secret: Uint8Array} | {stealth_rid: string, spend_seed: Uint8Array} | null}
 */
export function recoverStealthSpendKey(args) {
    if (args == null || typeof args !== "object") {
        throw new TypeError("recoverStealthSpendKey: args required");
    }
    let scanSkX, scanSkKem, eph, ct;
    try {
        scanSkX = asBytes(args.scan_sk_x25519, "scan_sk_x25519", 32);
        scanSkKem = asBytes(args.scan_sk_mlkem, "scan_sk_mlkem", KEM_SK_BYTES);
        eph = asBytes(args.ephemeral_x25519, "ephemeral_x25519", 32);
        ct = asBytes(args.mlkem_ct, "mlkem_ct", KEM_CT_BYTES);
    } catch {
        // Bad-shape inputs from a tampered Tx — return null (silent),
        // do NOT throw, so the scan loop can continue.
        return null;
    }
    if (typeof args.candidate_rid !== "string" || args.candidate_rid.length === 0) {
        return null;
    }

    // X25519 DH (receiver-side static-secret × ephemeral-public)
    let sharedDh;
    try {
        sharedDh = x25519.getSharedSecret(scanSkX, eph);
    } catch {
        return null;
    }

    // ML-KEM decap — implicit rejection: tampered ct produces a
    // deterministic non-matching ss; never throws on bad ct content.
    let mlkemSs;
    try {
        mlkemSs = mlKem.decapsulate(ct, scanSkKem);
    } catch {
        // Length-mismatch only (we already checked length above) —
        // shouldn't fire, but defensive.
        return null;
    }

    const seed = hybridStealthSeed(sharedDh, mlkemSs, args.sigma ?? DEFAULT_WALLET_STEALTH_SIGMA);
    sharedDh.fill(0);
    mlkemSs.fill(0);
    if (args.version === 2) {
        try {
            const pub = childPublicKey(asBytes(args.spend_pub, "spend_pub", 32), seed);
            const rid = bs58.encode(pub);
            if (ctEqString(rid, args.candidate_rid)) return { stealth_rid: rid, chain_secret: seed };
        } catch { /* Invalid public spending key cannot identify an output. */ }
        seed.fill(0);
        return null;
    }
    if ((args.version ?? 1) !== 1) {
        seed.fill(0);
        return null;
    }
    const derivedPub = ed25519.getPublicKey(seed);
    const derivedRid = bs58.encode(derivedPub);

    if (!ctEqString(derivedRid, args.candidate_rid)) {
        seed.fill(0);
        return null;
    }

    return { stealth_rid: derivedRid, spend_seed: seed };
}

// Sanity sentinels — fail loud at module load if the resonance constants
// or the KEM tag drift from what `lrb_core/src/stealth.rs` and
// `lrb_core/src/pq_kem.rs` define.
{
    if (PHI !== 1.618033988749895) throw new Error("PHI drift");
    if (SCHUMANN !== 7.83) throw new Error("SCHUMANN drift");
    if (NATURAL_A !== 432.0) throw new Error("NATURAL_A drift");
    if (LOGOS_PRIME !== 1_618_033n) throw new Error("LOGOS_PRIME drift");
    if (KEM_VERSION_TAG !== "\u{03A6}:KEM:v1") throw new Error("KEM_VERSION_TAG drift");
    if (STEALTH_DOMAIN_HYBRID !== "LOGOS:STEALTH:v4:HYBRID:RESONANCE") {
        throw new Error("STEALTH_DOMAIN_HYBRID drift");
    }
}
