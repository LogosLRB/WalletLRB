// BIP-39 mnemonic ↔ keypair derivation.
//
// ## Why this exists
//
// S1a–c stored four independently-randomized secret keys. That works
// for a foundation but is hostile to backup: a 32-byte Ed25519 seed and
// a 4032-byte ML-DSA-65 secret key cannot both be written down on a
// piece of paper. S1d treats a single BIP-39 mnemonic as the recovery
// material; the four secrets are deterministic sub-secrets of that one
// seed.
//
// ## Why BIP-39 specifically
//
// BIP-39 is the lowest-friction recovery format any wallet user will
// recognize. It is also a strict spec — `@scure/bip39` validates the
// checksum, so a typo in any of the 24 words is caught at the
// `mnemonicToSeed` boundary instead of producing silently-wrong keys.
// We use the english wordlist; the wallet UI does not localize the
// mnemonic itself (the user's recovery phrase is portable across
// language settings).
//
// ## Derivation construction
//
// BIP-39 produces a 64-byte master seed via PBKDF2(mnemonic, "mnemonic"
// + passphrase). We do NOT use BIP-32 / SLIP-10 because:
//   * SLIP-10 supports Ed25519 but not ML-DSA-65 / ML-KEM-768; mixing
//     curve-specific derivations forks the spec for two of the four
//     keys, defeating the point of a single recovery format.
//   * Each of our four keys has a different secret-byte size and
//     different keygen API; the simplest, audit-friendly construction
//     is "one PRF, four labels".
//
// We use BLAKE3 keyed-hash as that PRF. The 64-byte BIP-39 seed is the
// PRF key (truncated to 32 bytes — BLAKE3's keyed mode requires exactly
// 32 bytes, and the second half of the BIP-39 seed is well-mixed with
// the first by PBKDF2's iteration). Each sub-secret has a domain-tagged
// label:
//
//   ed25519Seed         = blake3_keyed(seedKey, "LOGOS:WALLET:ED25519:V1")     // 32 B → seed
//   x25519ScanSecret    = blake3_keyed(seedKey, "LOGOS:WALLET:X25519:V1")      // 32 B → secret
//   mlDsaSeed           = blake3_keyed(seedKey, "LOGOS:WALLET:MLDSA65:V1")     // 32 B → ml_dsa.keygen seed
//   mlKemSeed (low 32)  = blake3_keyed(seedKey, "LOGOS:WALLET:MLKEM768:LO:V1") // 32 B
//   mlKemSeed (high 32) = blake3_keyed(seedKey, "LOGOS:WALLET:MLKEM768:HI:V1") // 32 B → concat → 64 B keygen seed
//
// The two-half ML-KEM derivation keeps each PRF call at the BLAKE3
// keyed-mode 32-byte ceiling while producing the 64-byte (d || z) seed
// FIPS 203 keygen wants. PRF outputs at distinct labels are
// computationally independent; concatenating two such outputs is a
// well-known trick (e.g., HKDF-Expand with counter, but BLAKE3-keyed is
// already a PRF so we don't need a counter).
//
// Domain separation between the four labels is total: an attacker who
// recovers `ed25519Seed` learns nothing about the other three secrets,
// because BLAKE3-keyed outputs at distinct messages are independent.
// We rely on this so the wallet can publish the X25519 + ML-KEM scan
// public keys without any inference path back to the Ed25519 spend
// key.
//
// ## What we do NOT do
//
// * No BIP-44 derivation paths. There is no chain-code propagation in
//   our scheme — each key is derived directly from the master seed.
//   Account / change derivation (`m/44'/coin'/account'/change/index`)
//   is irrelevant to this wallet (one identity per keystore by design).
// * No optional BIP-39 passphrase ("25th word"). The S1d UX does not
//   surface it; adding it later means bumping `KEYSTORE_FORMAT_VERSION`
//   so old keystores can be transparently upgraded.

import { blake3 } from "@noble/hashes/blake3";
import { sha256 } from "@noble/hashes/sha2";
import {
    generateMnemonic as bip39Generate,
    mnemonicToEntropy as bip39MnemonicToEntropy,
    entropyToMnemonic as bip39EntropyToMnemonic,
    mnemonicToSeedSync as bip39MnemonicToSeed,
    validateMnemonic as bip39Validate,
} from "@scure/bip39";
import { wordlist as englishWordlist } from "@scure/bip39/wordlists/english";

import * as edModule from "./crypto/ed25519.js";
import * as mlDsaModule from "./crypto/ml_dsa.js";
import * as mlKemModule from "./crypto/ml_kem.js";
import * as xModule from "./crypto/x25519.js";

// ─── public constants ───────────────────────────────────────────

/** Default mnemonic strength (bits). 256 = 24 words. */
export const DEFAULT_MNEMONIC_STRENGTH = 256;

/** BIP-39 entropy sizes we accept (12, 15, 18, 21, 24 words). */
export const VALID_ENTROPY_BYTES = Object.freeze([16, 20, 24, 28, 32]);

/** Domain labels — exact strings hashed under blake3-keyed. */
export const LABELS = Object.freeze({
    ED25519: "LOGOS:WALLET:ED25519:V1",
    X25519: "LOGOS:WALLET:X25519:V1",
    MLDSA: "LOGOS:WALLET:MLDSA65:V1",
    MLKEM_LO: "LOGOS:WALLET:MLKEM768:LO:V1",
    MLKEM_HI: "LOGOS:WALLET:MLKEM768:HI:V1",
});

const TEXT_ENCODER = new TextEncoder();

// ─── mnemonic helpers ───────────────────────────────────────────

/**
 * Generate a fresh BIP-39 mnemonic (24 words by default). Uses the OS
 * RNG. The english wordlist is hardcoded — see header for rationale.
 */
export function generateMnemonic(strengthBits = DEFAULT_MNEMONIC_STRENGTH) {
    if (![128, 160, 192, 224, 256].includes(strengthBits)) {
        throw new TypeError(
            `generateMnemonic: strengthBits must be one of 128/160/192/224/256, got ${strengthBits}`,
        );
    }
    return bip39Generate(englishWordlist, strengthBits);
}

/**
 * Validate a mnemonic (checks word membership AND checksum). Returns
 * `true` for a valid 12/15/18/21/24-word english mnemonic, `false`
 * otherwise. Does NOT throw — meant for live UI validation.
 */
export function validateMnemonic(mnemonic) {
    if (typeof mnemonic !== "string") return false;
    const trimmed = normalizeMnemonic(mnemonic);
    if (!trimmed) return false;
    try {
        return bip39Validate(trimmed, englishWordlist);
    } catch {
        return false;
    }
}

/**
 * Trim/collapse whitespace and lower-case. The user's typed input is
 * tolerant of double spaces and stray newlines; the wordlist itself is
 * lowercase ASCII.
 */
export function normalizeMnemonic(mnemonic) {
    if (typeof mnemonic !== "string") return "";
    return mnemonic.trim().replace(/\s+/g, " ").toLowerCase();
}

/**
 * Convert a mnemonic to its raw entropy bytes (16/20/24/28/32 B).
 * Throws on bad checksum or unknown word.
 */
export function mnemonicToEntropy(mnemonic) {
    return bip39MnemonicToEntropy(normalizeMnemonic(mnemonic), englishWordlist);
}

/**
 * Convert raw entropy bytes back to a mnemonic. Useful when the
 * keystore stores entropy and the user asks to view their phrase.
 */
export function entropyToMnemonic(entropy) {
    if (!(entropy instanceof Uint8Array)) {
        throw new TypeError("entropyToMnemonic: entropy must be Uint8Array");
    }
    if (!VALID_ENTROPY_BYTES.includes(entropy.length)) {
        throw new TypeError(
            `entropyToMnemonic: entropy length must be one of ${VALID_ENTROPY_BYTES.join("/")}, got ${entropy.length}`,
        );
    }
    return bip39EntropyToMnemonic(entropy, englishWordlist);
}

/**
 * Convert mnemonic to the BIP-39 64-byte seed (PBKDF2). Synchronous —
 * `@scure/bip39` exposes both sync and async variants; sync is fine
 * here because the cost is dwarfed by Argon2 in the keystore.
 */
export function mnemonicToSeed(mnemonic, passphrase = "") {
    return bip39MnemonicToSeed(normalizeMnemonic(mnemonic), passphrase);
}

// ─── derivation core ────────────────────────────────────────────

/**
 * Derive the four keypair secrets from a 64-byte BIP-39 seed.
 *
 * Returns the same shape `keystore.unlock()` produced in S1a, with two
 * additions: `mlDsaPk` and `mlKemPk` are now surfaced (they are
 * deterministic from their respective sub-seeds, so we compute them
 * once and pin them on the secrets object — saves the
 * registry/send paths from re-deriving via keygen on every send).
 *
 * @param {Uint8Array} seed64 — 64-byte output of `mnemonicToSeed`
 * @returns {{
 *   ed25519Seed: Uint8Array, ed25519Pub: Uint8Array,
 *   x25519ScanSecret: Uint8Array, x25519ScanPub: Uint8Array,
 *   mlDsaSk: Uint8Array, mlDsaPk: Uint8Array,
 *   mlKemSk: Uint8Array, mlKemPk: Uint8Array,
 * }}
 */
export function secretsFromSeed(seed64) {
    if (!(seed64 instanceof Uint8Array) || seed64.length !== 64) {
        throw new TypeError("secretsFromSeed: seed must be Uint8Array(64)");
    }
    // BLAKE3 keyed mode requires exactly 32 bytes of key. We use the
    // first 32 bytes of the BIP-39 seed; the second half is mixed in
    // by PBKDF2's iterations (each PBKDF2 round depends on all prior
    // output bytes), so first-32 already commits to the full 64-byte
    // seed.
    const prfKey = seed64.slice(0, 32);

    // v559-compat: double SHA-256 of the full 64-byte BIP-39 seed.
    // The v559 production wallet uses this construction; matching it
    // ensures the same mnemonic produces the same rid in v560, so an
    // existing on-chain identity (e.g., the 5.6M LGN holder) rebinds
    // transparently. The BLAKE3-keyed PRF was a fresh-wallet design
    // that broke v559 backward-compat. LABELS.ED25519 is now unused;
    // left in place for audit trail.
    const ed25519Seed = sha256(sha256(seed64));
    const x25519ScanSecret = prf(prfKey, LABELS.X25519);
    const mlDsaSeed = prf(prfKey, LABELS.MLDSA);
    const mlKemSeedLo = prf(prfKey, LABELS.MLKEM_LO);
    const mlKemSeedHi = prf(prfKey, LABELS.MLKEM_HI);

    const mlKemSeed64 = new Uint8Array(64);
    mlKemSeed64.set(mlKemSeedLo, 0);
    mlKemSeed64.set(mlKemSeedHi, 32);

    const ed25519Pub = edModule.publicKeyFromSeed(ed25519Seed);
    const x25519ScanPub = xModule.publicKeyFromSecret(x25519ScanSecret);
    const mlDsa = mlDsaModule.keygen(mlDsaSeed);
    const mlKem = mlKemModule.keygen(mlKemSeed64);

    // Zero intermediates we no longer need. JS GC eventually reclaims
    // these, but a deliberate fill makes a memory-dump attack notice
    // strictly less material.
    mlDsaSeed.fill(0);
    mlKemSeedLo.fill(0);
    mlKemSeedHi.fill(0);
    mlKemSeed64.fill(0);
    prfKey.fill(0);

    return {
        ed25519Seed,
        ed25519Pub,
        x25519ScanSecret,
        x25519ScanPub,
        mlDsaSk: mlDsa.secretKey,
        mlDsaPk: mlDsa.publicKey,
        mlKemSk: mlKem.secretKey,
        mlKemPk: mlKem.publicKey,
    };
}

/**
 * Convenience: mnemonic → secrets in one call.
 */
export function secretsFromMnemonic(mnemonic, passphrase = "") {
    if (!validateMnemonic(mnemonic)) {
        throw new TypeError("secretsFromMnemonic: invalid mnemonic (bad word or checksum)");
    }
    const seed = mnemonicToSeed(mnemonic, passphrase);
    try {
        return secretsFromSeed(seed);
    } finally {
        seed.fill(0);
    }
}

// ─── private ────────────────────────────────────────────────────

/**
 * Pseudorandom function: blake3-keyed(prfKey, label_utf8_bytes).
 *
 * Returns 32 bytes. We do NOT pad / hash the label string ourselves —
 * BLAKE3 absorbs arbitrary-length input deterministically.
 */
function prf(prfKey, label) {
    if (!(prfKey instanceof Uint8Array) || prfKey.length !== 32) {
        throw new TypeError("prf: prfKey must be Uint8Array(32)");
    }
    const labelBytes = TEXT_ENCODER.encode(label);
    const out = blake3(labelBytes, { key: prfKey, dkLen: 32 });
    if (out.length !== 32) {
        throw new Error(`prf: blake3 output length ${out.length}, expected 32`);
    }
    return out;
}
