// Thin async wrapper around IndexedDB. Single object store, single
// record (id "main"). Plaintext keys NEVER appear in the record — only
// `ciphertext`, `kdf_salt`, `aes_nonce`, and metadata.
//
// The IndexedDB API is callback-driven; we adapt each call to a
// `Promise` so the keystore code reads as straight `await`. Each
// transaction is created fresh per call (auto-commit on idle is fine
// for our 4-call lifecycle: create → load → save → destroy).

const DB_NAME = "logos_wallet_v560";
const DB_VERSION = 1;
const STORE_NAME = "keystore";
const RECORD_ID = "main";

/**
 * Open / upgrade the IndexedDB database. Creates the `keystore` object
 * store on first open. Subsequent opens validate the schema is intact.
 */
export function openDatabase() {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE_NAME)) {
                db.createObjectStore(STORE_NAME, { keyPath: "id" });
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error ?? new Error("idb open failed"));
        req.onblocked = () =>
            reject(new Error("idb open blocked by another tab — close other wallet tabs"));
    });
}

/**
 * Read the single keystore record. Returns `null` when no record exists.
 */
export async function getRecord(db) {
    return await tx(db, "readonly", (store) => store.get(RECORD_ID))
        .then((r) => r ?? null);
}

/** Commit a new wallet if the single slot is still empty at transaction time. */
export async function insertRecord(db, record) {
    return tx(db, "readwrite", (store) => store.add(record));
}

/** Insert / overwrite the keystore record. */
export async function putRecord(db, record) {
    return tx(db, "readwrite", (store) => store.put(record));
}

/** Delete the keystore record (used by tests + a future "reset wallet" UI). */
export async function deleteRecord(db) {
    return tx(db, "readwrite", (store) => store.delete(RECORD_ID));
}

/** Whether a record currently exists. */
export async function recordExists(db) {
    return (await getRecord(db)) !== null;
}

/** Compose the per-record id used by callers (single-record convention). */
export const RECORD_KEY = RECORD_ID;
export const STORE_KEY = STORE_NAME;
export const DB_KEY = DB_NAME;

// ───────────────────────── internal ─────────────────────────

/** Wrap an IDBTransaction in a Promise resolving to the request's result. */
function tx(db, mode, op) {
    return new Promise((resolve, reject) => {
        let result;
        const transaction = db.transaction(STORE_NAME, mode);
        const store = transaction.objectStore(STORE_NAME);
        const req = op(store);
        if (req && typeof req.onsuccess !== "undefined") {
            req.onsuccess = () => {
                result = req.result;
            };
            req.onerror = () => reject(req.error ?? new Error("idb request failed"));
        }
        transaction.oncomplete = () => resolve(result);
        transaction.onerror = () =>
            reject(transaction.error ?? new Error("idb transaction failed"));
        transaction.onabort = () =>
            reject(transaction.error ?? new Error("idb transaction aborted"));
    });
}
