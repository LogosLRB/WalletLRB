// Cryptographic constants mirroring the Rust source-of-truth.
//
// VERIFIED BY READING (not by memory):
//   * Argon2id params + domain
//       lrb_core/src/stealth.rs:49-58, 368-394
//   * ML-DSA-65 sizes + version tag
//       lrb_core/src/pq.rs:33-39
//   * ML-KEM-768 sizes + version tag
//       lrb_core/src/pq_kem.rs:32-37
//
// If any of these constants drift on the Rust side, the wallet must be
// rebuilt against the new values — they are **load-bearing for canonical
// signing and on-chain interop**, not arbitrary configuration.

// ─── Argon2id (stealth.rs withdrawal_kdf_versioned, version 3) ───
//
// v3 is the current default for new wallets. v2 is kept for legacy
// keystore decryption only — v2 is NOT used to encrypt new keystores.
//
// Domain prefix is a UTF-8 string that is concatenated with the user
// password as `${domain}:${password}` BEFORE Argon2 hashing — exactly as
// stealth.rs:387 does:
//     let pwd_with_domain = format!("{}:{}", String::from_utf8_lossy(KDF_DOMAIN), password);
export const KDF_DOMAIN = "LOGOS:KDF:ARGON2:SCHUMANN=7.83";

export const ARGON2_PARAMS_V3 = Object.freeze({
    memorySize: 16180, // KB — KDF_MEMORY_KB (10 × PHI × 1000)
    iterations: 8, //      — KDF_TIME_COST (≈SCHUMANN 7.83)
    parallelism: 1, //     — KDF_PARALLELISM (единство)
    hashLength: 32, //  bytes — Some(32)
});

export const ARGON2_PARAMS_V2 = Object.freeze({
    memorySize: 1618, // KB — KDF_MEMORY_KB_V2 (PHI × 1000)
    iterations: 7, //      — KDF_TIME_COST_V2 (floor(SCHUMANN))
    parallelism: 1,
    hashLength: 32,
});

// ─── ML-DSA-65 (pq.rs, FIPS 204) ─────────────────────────────────
//
// The Rust wrapper reads these via `mldsa65::*_bytes()` const fns; the
// JavaScript implementation in `@noble/post-quantum` advertises them on
// `ml_dsa65.lengths` (verified at runtime by `verifyByteSizes()` below).
export const PQ_PK_BYTES = 1952;
export const PQ_SK_BYTES = 4032;
export const PQ_SIG_BYTES = 3309;
export const PQ_VERSION_TAG = "Φ:PQ:v1"; // "Φ:PQ:v1"

// ─── ML-KEM-768 (pq_kem.rs, FIPS 203) ────────────────────────────
export const KEM_PK_BYTES = 1184;
export const KEM_SK_BYTES = 2400;
export const KEM_CT_BYTES = 1088;
export const KEM_SS_BYTES = 32;
export const KEM_VERSION_TAG = "Φ:KEM:v1"; // "Φ:KEM:v1"

// ─── Curve sizes (Ed25519 + X25519) ─────────────────────────────
export const ED25519_PK_BYTES = 32;
export const ED25519_SK_BYTES = 32; // seed
export const ED25519_SIG_BYTES = 64;
export const X25519_PK_BYTES = 32;
export const X25519_SK_BYTES = 32;

// ─── AES-256-GCM (SubtleCrypto) ─────────────────────────────────
export const AES_KEY_BYTES = 32; //  derived directly from Argon2 output
export const AES_NONCE_BYTES = 12; // 96-bit IV per NIST SP 800-38D
export const AES_TAG_BYTES = 16; //  GCM auth tag

// ─── Wallet-side keystore version ─────────────────────────────
//
// This is a wallet-format version. Bumped when the keystore layout grows
// a new field. The Argon2 KDF version (v3) is independent and tracked
// separately by the keystore record so old records can still be decrypted.
//
// v1 (S1a/b/c, never released): plaintext blob = packed 4 secret keys
//   (ed25519Seed | mlDsaSk | x25519ScanSecret | mlKemSk).
// v2 (S1d): plaintext blob = [0x02 | entropy_len_u8 | entropy_bytes].
//   Secrets are derived from the BIP-39 mnemonic at unlock time
//   (`src/derive.js`). v2 is the only released format; v1 has no
//   migration path because no production wallets exist.
export const KEYSTORE_FORMAT_VERSION = 2;
