// Encrypted keystore for wallet v560 — v2 (mnemonic-backed).
//
// Lifecycle:
//
//   const exists = await Keystore.exists();
//   if (!exists) {
//       await Keystore.create({ password });           // fresh 24-word
//       // OR
//       await Keystore.create({ password, mnemonic }); // restore
//   }
//   const session = await Keystore.unlock(password);
//   // ... session.secrets.{ed25519Seed,mlDsaSk,mlDsaPk,x25519ScanSecret,
//   //                       x25519ScanPub,mlKemSk,mlKemPk,ed25519Pub,
//   //                       mnemonic, entropy}
//   session.lock();
//
// Encryption pipeline (mirrors the Rust stealth.rs convention):
//
//   kdf_key  = Argon2id(password_with_domain, salt, V3 params)
//   aes_key  = importKey(kdf_key, AES-GCM, extractable=false)
//   blob     = [0x02 | len_u8(entropy) | entropy]
//   ct       = AES-GCM-Seal(aes_key, nonce, blob, AAD = wallet domain)
//
// The blob is tiny (17–33 bytes) compared to v1's ~6.5 KB. Argon2 is
// the dominant cost, dwarfed by which the entropy → secrets derivation
// (~5 ms of BLAKE3 + ML-DSA / ML-KEM keygen) is invisible to the user.
//
// Why v2 derives instead of stores: a single 24-word mnemonic IS the
// recovery material a user can write down. v1's stored secrets cannot
// be backed up by hand (4 KB of ML-DSA secret key). See `derive.js`
// for the derivation construction.

import {
    AES_KEY_BYTES,
    ED25519_SK_BYTES,
    KEM_SK_BYTES,
    KEYSTORE_FORMAT_VERSION,
    PQ_SK_BYTES,
    X25519_SK_BYTES,
} from "../crypto/constants.js";

import * as aesGcm from "../crypto/aes_gcm.js";
import * as argon2 from "../crypto/argon2.js";

import {
    DEFAULT_MNEMONIC_STRENGTH,
    VALID_ENTROPY_BYTES,
    entropyToMnemonic,
    generateMnemonic,
    mnemonicToEntropy,
    mnemonicToSeed,
    secretsFromSeed,
    validateMnemonic,
} from "../derive.js";

import {
    KeystoreAlreadyExistsError,
    KeystoreCorruptError,
    KeystoreLockedError,
    KeystoreNotInitializedError,
    KeystoreUnsupportedVersionError,
    KeystoreWrongPasswordError,
} from "./errors.js";
import {
    deleteRecord,
    getRecord,
    openDatabase,
    insertRecord,
    upgradeRecord,
    recordExists,
} from "./store.js";

import { passwordError } from "./password.js";

const KEYSTORE_AAD = new TextEncoder().encode("LOGOS:WALLET:KEYSTORE:V1");
const SALT_BYTES = 32;
const BLOB_VERSION_TAG = 0x02;
// 1 byte version + 1 byte len + entropy bytes (16…32). Used for shape
// validation only; the actual length per-record is read from the blob.
const MAX_BLOB_LEN = 1 + 1 + 32;

/**
 * Whether a keystore record already exists in IndexedDB.
 */
export async function exists() {
    const db = await openDatabase();
    try {
        return await recordExists(db);
    } finally {
        db.close();
    }
}

/**
 * Read-only export of the persisted keystore record (Sprint S7 helper).
 * Returns the JSON-shaped record from IndexedDB — `{format_version,
 * kdf_version, kdf_salt, aes_nonce, ciphertext, created_at_unix, ...}`
 * — or `null` when no keystore is initialised.
 *
 * This is the backup-grade dump the Settings panel offers to copy:
 * the password is NOT derivable from this blob; the only way to
 * recover the wallet is to feed the same password back through
 * `unlock()` on a restored copy.
 */
export async function exportRecord() {
    const db = await openDatabase();
    try {
        const record = await getRecord(db);
        return record ?? null;
    } finally {
        db.close();
    }
}

/**
 * Permanently delete the keystore. Caller is responsible for first
 * locking any active session and for asking the user to confirm.
 */
export async function destroy() {
    const db = await openDatabase();
    try {
        await deleteRecord(db);
    } finally {
        db.close();
    }
}

/**
 * Create a new keystore.
 *
 * @param {object} options
 * @param {string} options.password
 * @param {string} [options.mnemonic] — restore from existing 12/15/18/21/24-word
 *   BIP-39 mnemonic. If omitted, a fresh 24-word mnemonic is generated.
 * @param {number} [options.strengthBits=256] — only honored when generating
 *   a new mnemonic; ignored if `mnemonic` is provided.
 *
 * @returns {Promise<{mnemonic: string}>} — the mnemonic that was stored.
 *   For freshly generated wallets the caller MUST surface this to the
 *   user and have them confirm before declaring onboarding complete.
 *   For restore flows it just echoes the input.
 */
export async function create({ password, mnemonic, strengthBits, register33 = false } = {}) {
    const issue = passwordError(password);
    if (issue) throw new TypeError(issue);
    const db = await openDatabase();
    try {
        if (await recordExists(db)) {
            throw new KeystoreAlreadyExistsError();
        }
        let chosenMnemonic;
        if (mnemonic !== undefined) {
            if (typeof mnemonic !== "string" || !validateMnemonic(mnemonic)) {
                throw new TypeError("create: mnemonic invalid (bad word or checksum)");
            }
            chosenMnemonic = mnemonic;
        } else {
            chosenMnemonic = generateMnemonic(strengthBits ?? DEFAULT_MNEMONIC_STRENGTH);
        }
        const entropy = mnemonicToEntropy(chosenMnemonic);
        if (!VALID_ENTROPY_BYTES.includes(entropy.length)) {
            throw new TypeError(`create: derived entropy length ${entropy.length} not allowed`);
        }

        try {
            const record = {
                id: "main",
                ...(register33 === true && import.meta.env?.VITE_LOGOS_TESTNET21 === "1"
                    ? { registration33: import.meta.env.VITE_BOUND_PAYMENT_DOMAIN } : {}),
                format_version: KEYSTORE_FORMAT_VERSION,
                ...await encryptRecord(password, entropy),
                created_at_unix: Math.floor(Date.now() / 1000),
            };
            // The preliminary check avoids needless work. Only add() decides who wins.
            try {
                await insertRecord(db, record);
            } catch (e) {
                if (e?.name === "ConstraintError") throw new KeystoreAlreadyExistsError();
                throw e;
            }
        } finally {
            entropy.fill(0);
        }
        return { mnemonic: chosenMnemonic };
    } finally {
        db.close();
    }
}

// Verify the replacement envelope before committing it. A rejected write
// leaves the old key derivation parameters and ciphertext together.
async function encryptRecord(password, entropy) {
    const salt = randomBytes(SALT_BYTES);
    const raw = await argon2.deriveKeyV3(password, salt);
    const blob = packBlob(entropy);
    try {
        const key = await aesGcm.importKey(raw);
        const nonce = aesGcm.generateNonce();
        const cipher = await aesGcm.seal(key, nonce, blob, KEYSTORE_AAD);
        const roundtrip = await aesGcm.open(key, nonce, cipher, KEYSTORE_AAD);
        try {
            if (roundtrip.length !== blob.length || !roundtrip.every((b, i) => b === blob[i]))
                throw new KeystoreCorruptError("verification failed");
        } finally {
            roundtrip.fill(0);
        }
        return { kdf_version: 3, kdf_salt: bytesToHex(salt),
            aes_nonce: bytesToHex(nonce), ciphertext: bytesToHex(cipher) };
    } finally {
        raw.fill(0);
        blob.fill(0);
    }
}

/**
 * Open an existing keystore with the user's password. Returns a Session
 * holding all derived secret material plus the mnemonic. On wrong
 * password, throws `KeystoreWrongPasswordError` (NOT a generic AES
 * exception).
 */
export async function unlock(password) {
    if (typeof password !== "string" || password.length === 0) {
        throw new TypeError("unlock: password must be a non-empty string");
    }
    const db = await openDatabase();
    try {
        const record = await getRecord(db);
        if (!record) {
            throw new KeystoreNotInitializedError();
        }
        if (record.format_version !== KEYSTORE_FORMAT_VERSION) {
            throw new KeystoreUnsupportedVersionError(record.format_version);
        }
        const salt = hexToBytes(record.kdf_salt, "kdf_salt");
        const nonce = hexToBytes(record.aes_nonce, "aes_nonce");
        const cipherText = hexToBytes(record.ciphertext, "ciphertext");

        const kdfKey =
            record.kdf_version === 3
                ? await argon2.deriveKeyV3(password, salt)
                : record.kdf_version === 2
                  ? await argon2.deriveKeyV2(password, salt)
                  : (() => {
                      throw new KeystoreCorruptError(
                          `unknown kdf_version: ${record.kdf_version}`,
                      );
                  })();
        try {
            const aesKey = await aesGcm.importKey(kdfKey);
            let blob;
            try {
                blob = await aesGcm.open(aesKey, nonce, cipherText, KEYSTORE_AAD);
            } catch (err) {
                if (err?.kind === "bad_mac") {
                    throw new KeystoreWrongPasswordError(err);
                }
                throw err;
            }
            let entropy;
            try {
                entropy = unpackBlob(blob);
            } finally {
                blob.fill(0);
            }
            if (record.kdf_version === 2) {
                try {
                    const encrypted = await encryptRecord(password, entropy);
                    if (!await upgradeRecord(db, record, encrypted))
                        throw new Error("keystore changed");
                } catch {
                    entropy.fill(0);
                    throw new Error("Не удалось обновить хранилище. Проверьте свободное место и повторите вход.");
                }
            }

            // mnemonic is a string — derived once at unlock and held by
            // the session. Strings are immutable in JS so we can only
            // drop the reference at lock time, not zero them in place.
            const mnemonic = entropyToMnemonic(entropy);

            // BIP-39 seed (64 B) → 4 keypair derivation. The seed is
            // zeroed inside `secretsFromMnemonic`'s seed-allocation
            // path; we replicate that pattern here so the seed never
            // outlives this scope.
            const seed64 = mnemonicToSeed(mnemonic);
            let secrets;
            try {
                secrets = secretsFromSeed(seed64);
            } finally {
                seed64.fill(0);
            }

            // Pin entropy + mnemonic on the session (the session zeroes
            // entropy and drops mnemonic on lock).
            secrets.entropy = entropy;
            secrets.mnemonic = mnemonic;
            const session = new Session(secrets);
            session.autoGrant33 = import.meta.env?.VITE_LOGOS_TESTNET21 === "1" &&
                !!record.registration33 && record.registration33 === import.meta.env.VITE_BOUND_PAYMENT_DOMAIN;
            return session;
        } finally {
            kdfKey.fill(0);
        }
    } finally {
        db.close();
    }
}

// ─── Session ────────────────────────────────────────────────────

/**
 * A mutable container for in-memory secret material. The `secrets`
 * property is `null` once `lock()` has been called; ALL secret
 * material is overwritten with zeros at lock time. The mnemonic
 * (string, immutable) is dropped — we cannot zero it in place; rely
 * on GC.
 */
export class Session {
    constructor(secrets) {
        this._secrets = secrets;
        this._locked = false;
        // Sprint S8 — wall-clock ms-since-epoch the session was unlocked.
        // Public field; consumers (Settings card 6) read it as
        // `session.createdAt`. Not secret material; not zeroed on lock.
        this.createdAt = Date.now();
    }

    /** True after `lock()` has been called. */
    get locked() {
        return this._locked;
    }

    /**
     * Live secrets. Throws `KeystoreLockedError` if `lock()` has been
     * called. Callers should NOT cache the returned `Uint8Array`s —
     * `lock()` zeros them in place.
     */
    get secrets() {
        if (this._locked) {
            throw new KeystoreLockedError();
        }
        return this._secrets;
    }

    /**
     * Zero all secret material in memory. Idempotent. Subsequent reads
     * of `secrets` throw.
     */
    lock() {
        if (this._locked) return;
        zeroSecrets(this._secrets);
        this._secrets = null;
        this._locked = true;
    }
}

// ─── helpers ────────────────────────────────────────────────────

/**
 * Pack the BIP-39 entropy into the v2 plaintext blob:
 *
 *   [0]    BLOB_VERSION_TAG (0x02)
 *   [1]    entropy length (16/20/24/28/32)
 *   [2..]  entropy bytes
 */
function packBlob(entropy) {
    if (!(entropy instanceof Uint8Array) || !VALID_ENTROPY_BYTES.includes(entropy.length)) {
        throw new TypeError("packBlob: entropy must be 16/20/24/28/32 bytes");
    }
    const buf = new Uint8Array(2 + entropy.length);
    buf[0] = BLOB_VERSION_TAG;
    buf[1] = entropy.length;
    buf.set(entropy, 2);
    return buf;
}

/**
 * Reverse of `packBlob`. Throws `KeystoreCorruptError` on a malformed
 * blob (wrong version tag or impossible length).
 */
function unpackBlob(blob) {
    if (!(blob instanceof Uint8Array) || blob.length < 3 || blob.length > MAX_BLOB_LEN) {
        throw new KeystoreCorruptError(`blob length ${blob?.length} outside [3, ${MAX_BLOB_LEN}]`);
    }
    if (blob[0] !== BLOB_VERSION_TAG) {
        throw new KeystoreCorruptError(`blob version tag ${blob[0]} != ${BLOB_VERSION_TAG}`);
    }
    const len = blob[1];
    if (!VALID_ENTROPY_BYTES.includes(len)) {
        throw new KeystoreCorruptError(`entropy length ${len} not in valid set`);
    }
    if (blob.length !== 2 + len) {
        throw new KeystoreCorruptError(`blob length ${blob.length} != 2 + ${len}`);
    }
    return blob.slice(2);
}

function zeroSecrets(s) {
    if (!s) return;
    for (const [k, v] of Object.entries(s)) {
        if (v instanceof Uint8Array) v.fill(0);
        if (k === "mnemonic") s.mnemonic = null;
    }
}

function randomBytes(n) {
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
}

function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
        s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
}

function hexToBytes(hex, fieldName) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) {
        throw new KeystoreCorruptError(`${fieldName ?? "field"}: not valid hex`);
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

// Side-effect: keep these length constants reachable for typecheckers.
void AES_KEY_BYTES;
void ED25519_SK_BYTES;
void KEM_SK_BYTES;
void PQ_SK_BYTES;
void X25519_SK_BYTES;

// Re-export error types so callers can `import { ... } from "./keystore/index.js"`
// without reaching into the errors module.
export {
    KeystoreAlreadyExistsError,
    KeystoreCorruptError,
    KeystoreError,
    KeystoreLockedError,
    KeystoreNotInitializedError,
    KeystoreUnsupportedVersionError,
    KeystoreWrongPasswordError,
} from "./errors.js";
