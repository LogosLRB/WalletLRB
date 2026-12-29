// Operational wallet state — IndexedDB-backed.
//
// ## What lives here vs. in keystore
//
// Keystore (`src/keystore/index.js`) uses the wallet password to encrypt
// BIP-39 entropy.
//
// Wallet state (THIS module) holds operational data — RPC URL, theme,
// cached RID, registry status, the inbox of recovered stealth
// outputs, the activity log, and the scan cursor. IndexedDB stores
// these fields directly. DCM recovery uses app-encrypted envelopes
// derived from the unlocked wallet root.
//
// ## Why a separate DB
//
// `keystore/store.js` opens `logos_wallet_v560` at version 1. Adding
// a new object store there forces a schema bump and an
// `onupgradeneeded` migration. A second DB is simpler and lets the
// "delete wallet" path wipe operational state independently of the
// crypto keystore (e.g., a user might want to clear inbox history
// without destroying the seed).
//
// ## Atomicity
//
// All mutations go through a single readwrite transaction so a partial
// write cannot land. The library functions are thin async wrappers
// around `IDBTransaction` lifecycle events — `oncomplete` resolves the
// promise; `onabort`/`onerror` reject. No mutex needed because IDB
// already serializes concurrent transactions on the same store.

const DB_NAME = "logos_wallet_v560_state";
const DB_VERSION = 1;
const STORE_NAME = "state";
const RECORD_ID = "main";

/**
 * Default state — what's returned when no record has been written
 * yet. Anything that lands here MUST be JSON-serializable (IDB
 * structured-clone supports more, but we keep the surface narrow so a
 * "show me my wallet" diagnostic can JSON.stringify the whole state).
 */
export function defaultState() {
    return {
        version: 1,
        rpcUrl: "",
        theme: "dark",
        rid: "",
        // registryStatus: "unknown" | "checking" | "registered" | "not_registered"
        registryStatus: "unknown",
        registryMode: null, // "Stealth" | "Transparent" | null
        inbox: [], // [{tx_id, stealth_rid, amount, block_height, spend_seed_hex, recovered_at_unix, spent}]
        paymentContacts: [], // [{owner, address, label}]
        activity: [], // [{kind, txid?, amount?, to?, from?, block_height?, ts}]
        // scanCursor: per-rid last-scanned-height (object so a user
        // restoring on a fresh device starts from height 1, not stale).
        scanCursor: {}, // { [rid]: heightNumber }
        createdAt: Math.floor(Date.now() / 1000),
        updatedAt: Math.floor(Date.now() / 1000),
    };
}

/**
 * Open / upgrade. Creates the `state` object store on first open.
 */
export function openWalletStateDb() {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE_NAME)) {
                db.createObjectStore(STORE_NAME, { keyPath: "id" });
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error ?? new Error("idb open failed (state)"));
        req.onblocked = () =>
            reject(new Error("state-db open blocked — close other wallet tabs"));
    });
}

/**
 * Read the current state, falling back to `defaultState()` if no
 * record has been written yet.
 */
export async function getState() {
    const db = await openWalletStateDb();
    try {
        const r = await tx(db, "readonly", (s) => s.get(RECORD_ID));
        if (!r) return defaultState();
        // Backfill missing keys when the schema grows. This avoids a
        // hard migration step — old records simply pick up new
        // defaults at next read.
        return { ...defaultState(), ...r, id: undefined, version: r.version ?? 1 };
    } finally {
        db.close();
    }
}

/**
 * Overwrite the entire record. Used for the rare "wipe and restore"
 * path; most callers use `update(patch)` instead.
 */
export async function putState(state) {
    const db = await openWalletStateDb();
    try {
        const stamped = { ...state, id: RECORD_ID, updatedAt: Math.floor(Date.now() / 1000) };
        await tx(db, "readwrite", (s) => s.put(stamped));
    } finally {
        db.close();
    }
}

/**
 * Merge `patch` into the current record. Atomic per-call: the read
 * and write happen inside one transaction so two concurrent
 * `update()` calls cannot interleave-corrupt. (The browser blocks
 * second-tab writes anyway via `onblocked`, but we still want the
 * single-tab guarantees.)
 */
export async function update(patch) {
    if (patch == null || typeof patch !== "object") {
        throw new TypeError("update: patch must be an object");
    }
    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite");
            const store = transaction.objectStore(STORE_NAME);
            const getReq = store.get(RECORD_ID);
            getReq.onsuccess = () => {
                const cur = getReq.result ?? { ...defaultState(), id: RECORD_ID };
                const merged = {
                    ...cur,
                    ...patch,
                    id: RECORD_ID,
                    updatedAt: Math.floor(Date.now() / 1000),
                };
                store.put(merged);
            };
            getReq.onerror = () => reject(getReq.error ?? new Error("idb update get failed"));
            transaction.oncomplete = () => resolve();
            transaction.onerror = () =>
                reject(transaction.error ?? new Error("idb update tx failed"));
            transaction.onabort = () =>
                reject(transaction.error ?? new Error("idb update tx aborted"));
        });
    } finally {
        db.close();
    }
}

/**
 * Append an item to a wallet list atomically.
 * Optional `dedupeBy` — caller supplies a key extractor; if any
 * existing item produces the same key, the append is a no-op (used
 * by the scan service to avoid duplicating a recovered output on a
 * re-scan).
 *
 * The list is bounded to `maxItems` (default 1000) by trimming from
 * the head — old entries fall off; new entries land at the tail.
 */
export async function appendList(field, item, opts = {}) {
    if (field !== "inbox" && field !== "activity" && field !== "paymentContacts") {
        throw new TypeError(`appendList: unsupported field ${field}`);
    }
    if (item == null || typeof item !== "object") {
        throw new TypeError("appendList: item must be an object");
    }
    const dedupeBy = opts.dedupeBy;
    const maxItems = opts.maxItems ?? 1000;

    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite");
            const store = transaction.objectStore(STORE_NAME);
            const getReq = store.get(RECORD_ID);
            getReq.onsuccess = () => {
                const cur = getReq.result ?? { ...defaultState(), id: RECORD_ID };
                const list = Array.isArray(cur[field]) ? cur[field].slice() : [];
                if (typeof dedupeBy === "function") {
                    const key = dedupeBy(item);
                    if (list.some((x) => dedupeBy(x) === key)) {
                        // No-op — already present.
                        resolve({ duplicate: true });
                        return;
                    }
                }
                list.push(item);
                while (list.length > maxItems) list.shift();
                const merged = {
                    ...cur,
                    [field]: list,
                    id: RECORD_ID,
                    updatedAt: Math.floor(Date.now() / 1000),
                };
                store.put(merged);
            };
            getReq.onerror = () => reject(getReq.error ?? new Error("idb append get failed"));
            transaction.oncomplete = () => resolve({ duplicate: false });
            transaction.onerror = () =>
                reject(transaction.error ?? new Error("idb append tx failed"));
            transaction.onabort = () =>
                reject(transaction.error ?? new Error("idb append tx aborted"));
        });
    } finally {
        db.close();
    }
}

// Reserve an exit/claim across tabs and move its receipt into activity atomically.
export async function changeStakeRecovery(scope, change) {
    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite", { durability: "strict" });
            const store = transaction.objectStore(STORE_NAME);
            const request = store.get(RECORD_ID);
            let changed = false;
            let error;
            request.onsuccess = () => {
                try {
                    const state = request.result ?? { ...defaultState(), id: RECORD_ID };
                    const pending = { ...state.stakeRecovery };
                    const update = change(pending[scope]);
                    if (!update) return;
                    if (update.pending) pending[scope] = update.pending;
                    else delete pending[scope];
                    const activity = state.activity ?? [];
                    const receipt = update.receipt;
                    if (receipt && !activity.some(row => row.kind === receipt.kind && row.txid === receipt.txid)) {
                        state.activity = [...activity, receipt].slice(-1000);
                    }
                    store.put({ ...state, stakeRecovery: pending, updatedAt: Math.floor(Date.now() / 1000) });
                    changed = true;
                } catch (cause) {
                    error = cause;
                    transaction.abort();
                }
            };
            transaction.oncomplete = () => resolve(changed);
            transaction.onabort = () => reject(error ?? transaction.error ?? new Error("Stake recovery write failed"));
        });
    } finally {
        db.close();
    }
}

/** Replace an opaque DCM envelope only if it still matches the caller's read. */
export async function replaceDcmRecoveryEnvelope(scope, previous, next) {
    if (typeof scope !== "string" || !/^[0-9a-f]{64}$/.test(scope) ||
        typeof next?.nonce !== "string" || !/^[0-9a-f]{24}$/.test(next.nonce) ||
        typeof next.cipher !== "string" || next.cipher.length < 32 || next.cipher.length % 2 !== 0 ||
        /[^0-9a-f]/.test(next.cipher)) {
        throw new TypeError("Invalid DCM recovery envelope");
    }
    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite", { durability: "strict" });
            const store = transaction.objectStore(STORE_NAME);
            const request = store.get(RECORD_ID);
            let replaced = false;
            request.onsuccess = () => {
                const state = request.result ?? { ...defaultState(), id: RECORD_ID };
                const current = state.dcmRecovery?.[scope];
                if ((current === undefined) !== (previous === undefined) ||
                    current?.nonce !== previous?.nonce || current?.cipher !== previous?.cipher) return;
                const envelope = { nonce: next.nonce, cipher: next.cipher };
                const dcmRecovery = { ...state.dcmRecovery, [scope]: envelope };
                store.put({ ...state, dcmRecovery, updatedAt: Math.floor(Date.now() / 1000) });
                replaced = true;
            };
            transaction.oncomplete = () => resolve(replaced);
            transaction.onabort = () => reject(transaction.error ?? new Error("DCM recovery write failed"));
        });
    } finally {
        db.close();
    }
}

/**
 * Mark an inbox item as `spent: true` by tx_id. No-op if the item is
 * missing. Used after the user spends a recovered stealth output.
 */
export async function markInboxSpent(txId) {
    if (typeof txId !== "string") {
        throw new TypeError("markInboxSpent: txId must be string");
    }
    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite");
            const store = transaction.objectStore(STORE_NAME);
            const getReq = store.get(RECORD_ID);
            getReq.onsuccess = () => {
                const cur = getReq.result;
                if (!cur || !Array.isArray(cur.inbox)) {
                    resolve({ updated: false });
                    return;
                }
                const inbox = cur.inbox.map((x) =>
                    x.tx_id === txId ? { ...x, spent: true } : x,
                );
                store.put({ ...cur, inbox, updatedAt: Math.floor(Date.now() / 1000) });
            };
            getReq.onerror = () => reject(getReq.error ?? new Error("idb markSpent get failed"));
            transaction.oncomplete = () => resolve({ updated: true });
            transaction.onerror = () =>
                reject(transaction.error ?? new Error("idb markSpent tx failed"));
            transaction.onabort = () =>
                reject(transaction.error ?? new Error("idb markSpent tx aborted"));
        });
    } finally {
        db.close();
    }
}

/** Set the scan cursor for a given RID. */
export async function setScanCursor(rid, height) {
    if (typeof rid !== "string" || rid.length === 0) {
        throw new TypeError("setScanCursor: rid must be a non-empty string");
    }
    const h = Number(height);
    if (!Number.isFinite(h) || h < 0) {
        throw new TypeError("setScanCursor: height must be a non-negative finite number");
    }
    const db = await openWalletStateDb();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite");
            const store = transaction.objectStore(STORE_NAME);
            const getReq = store.get(RECORD_ID);
            getReq.onsuccess = () => {
                const cur = getReq.result ?? { ...defaultState(), id: RECORD_ID };
                const scanCursor = { ...(cur.scanCursor ?? {}), [rid]: Math.floor(h) };
                store.put({
                    ...cur,
                    scanCursor,
                    id: RECORD_ID,
                    updatedAt: Math.floor(Date.now() / 1000),
                });
            };
            getReq.onerror = () => reject(getReq.error ?? new Error("idb setCursor get failed"));
            transaction.oncomplete = () => resolve();
            transaction.onerror = () =>
                reject(transaction.error ?? new Error("idb setCursor tx failed"));
            transaction.onabort = () =>
                reject(transaction.error ?? new Error("idb setCursor tx aborted"));
        });
    } finally {
        db.close();
    }
}

/**
 * Wipe the wallet state record. Used by "delete wallet" in Settings.
 */
export async function destroyState() {
    const db = await openWalletStateDb();
    try {
        await tx(db, "readwrite", (s) => s.delete(RECORD_ID));
    } finally {
        db.close();
    }
}

/**
 * Read the persisted RPC URL (Sprint S7 helper). Returns "" when the
 * field has never been set, matching the "use same-origin /api"
 * convention the boot path applies.
 */
export async function getRpcUrl() {
    const s = await getState();
    return typeof s?.rpcUrl === "string" ? s.rpcUrl : "";
}

/**
 * Persist the RPC URL (Sprint S7 helper). Trimmed; empty string is
 * a valid value meaning "use same-origin /api". Caller is responsible
 * for re-creating any live ChainClient after this returns.
 */
export async function setRpcUrl(url) {
    const trimmed = typeof url === "string" ? url.trim() : "";
    await update({ rpcUrl: trimmed });
    return trimmed;
}

// ─── private ────────────────────────────────────────────────────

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
            req.onerror = () => reject(req.error ?? new Error("idb req failed (state)"));
        }
        transaction.oncomplete = () => resolve(result);
        transaction.onerror = () =>
            reject(transaction.error ?? new Error("idb tx failed (state)"));
        transaction.onabort = () =>
            reject(transaction.error ?? new Error("idb tx aborted (state)"));
    });
}

export async function protectInboxItem(previous, sealedSeed, ownerRid) {
    const db = await openWalletStateDb();
    try {
        await new Promise((resolve, reject) => {
            const transaction = db.transaction(STORE_NAME, "readwrite");
            const store = transaction.objectStore(STORE_NAME);
            const get = store.get(RECORD_ID);
            get.onsuccess = () => {
                const state = get.result;
                const current = state?.inbox?.find((item) => item.tx_id === previous.tx_id);
                if (current && previous.spend_seed_hex &&
                    current.spend_seed_hex === previous.spend_seed_hex &&
                    current.stealth_rid === previous.stealth_rid) {
                    current.sealed_seed = sealedSeed;
                    current.owner_rid = ownerRid;
                    delete current.spend_seed_hex;
                    store.put(state);
                }
            };
            transaction.oncomplete = resolve;
            transaction.onabort = () => reject(transaction.error ?? new Error("Inbox migration failed"));
        });
    } finally {
        db.close();
    }
}
