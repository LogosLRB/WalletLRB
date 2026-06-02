/**
 * Keystore on-disk layout constants.
 *
 * v1 plaintext layout (9632 bytes):
 *   [ ed25519_seed[32] ]
 *   [ x25519_sk[32] ]
 *   [ mldsa_pk[1952] ]    ← stored to avoid library-version-dependent
 *   [ mldsa_sk[4032] ]      pubkey-recovery (@noble doesn't expose
 *   [ mlkem_pk[1184] ]      `getPublicKey(sk)` in 0.4.x)
 *   [ mlkem_sk[2400] ]
 *
 * v1 on-disk blob layout (V1_HEADER_LEN + KEYSTORE_PLAINTEXT_LEN + 16 = 9689 bytes):
 *   [ version_u8 = 0x01 ]
 *   [ salt[32] ]
 *   [ nonce[12] ]
 *   [ ciphertext (incl. 16-byte AES-GCM tag) ]
 *
 * S1d rewrites for v2 (17-33 bytes plaintext = BIP-39 entropy + version
 * byte) — paper-backable. v2 receives the same KDF recipe so v1 backups
 * can be re-encrypted into v2 without changing the passphrase.
 */

export const KEYSTORE_V1_VERSION = 0x01;
export const KEYSTORE_V2_VERSION = 0x02; // reserved for S1d

// Plaintext layout offsets — see comment above for the meaning.
export const PT_ED25519_SEED_OFF = 0;
export const PT_X25519_SK_OFF = 32;
export const PT_MLDSA_PK_OFF = 64;
export const PT_MLDSA_SK_OFF = 64 + 1952;
export const PT_MLKEM_PK_OFF = 64 + 1952 + 4032;
export const PT_MLKEM_SK_OFF = 64 + 1952 + 4032 + 1184;
export const KEYSTORE_PLAINTEXT_LEN = 64 + 1952 + 4032 + 1184 + 2400; // 9632

// On-disk header: version(1) + salt(32) + nonce(12) = 45.
export const V1_HEADER_LEN = 1 + 32 + 12;
