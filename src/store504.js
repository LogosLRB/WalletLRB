// Testnet D v50.4: the anonymous executor's own storage (fourth review). v50.3 keeps its operations in localStorage
// ("logos-shielded50-pending") and rewrites that key without the Web Lock, so v50.4 never writes it: the key is only
// read, as the source of v50.3 records. Everything v50.4 keeps lives in IndexedDB "logos-anon504", written only by the
// writer tab (anon504_lock.js), every change in one transaction:
//   ops:     kept v50.4 operations, key "<scope>\n<first nullifier>" (scope: network and wallet, anon504_run.scope504);
//   legacy:  what v50.4 observed about each v50.3 record, key = hash of the record as v50.3 stored it (a record that a
//            v50.3 tab rewrites is a new observation): first seen by v50.4, last resubmission, resolution;
//   archive: read-only copies of operations that expired or that the user marked as a conflict.
// Reads are synchronous, from a cache that load504() fills (every tab loads before it shows or decides anything).
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";

const NAME = "logos-anon504", VERSION = 1, STORES = ["ops", "legacy", "archive"];
/** At most this many kept operations per wallet and network; a new one is refused, none is ever evicted. */
export const KEEP504 = 6;
/** Read-only copies kept per wallet (or per network for v50.3 records). */
const ARCHIVE504 = 24;
/** The v50.3 key: read, never written. */
export const LEGACY_KEY50 = "logos-shielded50-pending";
const SAVE = "Не удалось сохранить операцию на устройстве (хранилище браузера). Ничего не отправлено.";
const LOAD = "Хранилище браузера недоступно: сохранённые анонимные операции не прочитаны. Ничего не отправлено.";

const empty = () => ({ ops: new Map(), legacy: new Map(), archive: new Map() });
let cache = empty(), loaded = false;
const failure = m => Object.assign(new Error(m), { outcome: "not-sent" });
const opKey = (scope, nf) => scope + "\n" + nf;

function open() {
    return new Promise((resolve, reject) => {
        let req;
        try { req = indexedDB.open(NAME, VERSION); } catch { reject(failure(LOAD)); return; }
        req.onupgradeneeded = () => { for (const s of STORES) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s); };
        req.onerror = () => reject(failure(LOAD));
        req.onblocked = () => reject(failure(LOAD));
        req.onsuccess = () => resolve(req.result);
    });
}

/** Reads the whole store into the cache (a few kept operations, small records). */
export async function load504() {
    const db = await open();
    const next = empty();
    await new Promise((resolve, reject) => {
        let tx;
        try { tx = db.transaction(STORES, "readonly"); } catch { db.close(); reject(failure(LOAD)); return; }
        for (const s of STORES) {
            const st = tx.objectStore(s), keys = st.getAllKeys(), values = st.getAll();
            values.onsuccess = () => keys.result.forEach((k, i) => next[s].set(k, values.result[i]));
        }
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onabort = () => { db.close(); reject(failure(LOAD)); };
    });
    cache = next;
    loaded = true;
}
/** True once a load succeeded in this tab. */
export const loaded504 = () => loaded;

/**
 * One transaction: steps [{ store, key, value }] (value undefined deletes). guard, optional: { store, range, test(keys) }
 * reads the keys of a range first; test returns a reason to refuse (nothing is written) or null. Resolves after commit.
 */
async function change(steps, guard = null) {
    const db = await open();
    await new Promise((resolve, reject) => {
        let tx, why = null;
        try { tx = db.transaction(STORES, "readwrite", { durability: "strict" }); } catch { db.close(); reject(failure(SAVE)); return; }
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onabort = () => { db.close(); reject(failure(why ?? SAVE)); };
        const apply = () => {
            for (const s of steps) {
                const st = tx.objectStore(s.store);
                if (s.value === undefined) st.delete(s.key); else st.put(s.value, s.key);
            }
        };
        if (!guard) { apply(); return; }
        const req = tx.objectStore(guard.store).getAllKeys(guard.range);
        req.onsuccess = () => { why = guard.test(req.result); if (why) tx.abort(); else apply(); };
    });
    for (const s of steps) { if (s.value === undefined) cache[s.store].delete(s.key); else cache[s.store].set(s.key, s.value); }
}

const byTime = (a, b) => (a.at ?? 0) - (b.at ?? 0) || String(a.op?.nf?.[0]).localeCompare(String(b.op?.nf?.[0]));

/** Kept operations of one wallet and network, oldest first. */
export function ops504(scope) {
    return [...cache.ops.values()].filter(p => p?.scope === scope && p?.op?.nf).sort(byTime);
}

/** Keeps a built operation before it can reach the node; refused (nothing kept) when KEEP504 are kept already. */
export async function remember504(scope, built, extra = {}) {
    const nf = built.op.nf[0], key = opKey(scope, nf);
    const full = `На этом устройстве уже ${KEEP504} неподтверждённых анонимных операций. ` +
        "Новые операции будут доступны, когда они подтвердятся или истекут.";
    if (ops504(scope).filter(p => p.op.nf[0] !== nf).length >= KEEP504) throw failure(full);
    const record = { scope, op: built.op, deposit: built.deposit ?? null, kind: built.kind, at: Date.now(), v: 504, ...extra };
    await change([{ store: "ops", key, value: record }], { store: "ops",
        range: IDBKeyRange.bound(scope + "\n", scope + "\n￿"),
        test: keys => keys.filter(k => k !== key).length >= KEEP504 ? full : null });
    return record;
}

/** Records what happened to a kept operation (sent, lastSubmitAt, dep: the deposit payment). */
export async function mark504(scope, nf, patch) {
    const key = opKey(scope, nf), p = cache.ops.get(key);
    if (!p) return null;
    const next = { ...p, ...patch };
    await change([{ store: "ops", key, value: next }]);
    return next;
}

/** Deletes a kept operation (included, or refused by the node before it could be included). */
export async function forget504(scope, nf) {
    const key = opKey(scope, nf);
    if (cache.ops.has(key)) await change([{ store: "ops", key, value: undefined }]);
}

/**
 * Archives a read-only copy and releases the operation in the same transaction: an own one is deleted, a v50.3 one
 * (legacyHash) is marked resolved (its key is never written). reason: "expired" | "conflict"; evidence: what the user saw.
 */
export async function archive504(scope, p, reason, evidence = null, { legacyHash = null } = {}) {
    const at = Date.now();
    const copy = { scope, kind: p.kind, at: p.at, lastSubmitAt: p.lastSubmitAt ?? p.seen?.lastSubmitAt ?? null, archivedAt: at, reason,
        nf: p.op.nf, cm: p.op.cm, pub_in: p.op.pub_in, pub_out: p.op.pub_out, recipient: p.op.recipient ?? null,
        deposit: p.deposit ?? null, dep: p.dep ?? null, legacy: !!legacyHash, evidence };
    const steps = [{ store: "archive", key: opKey(scope, p.op.nf[0]) + "\n" + at, value: copy }];
    const older = [...cache.archive.entries()].filter(([, a]) => a?.scope === scope).sort((a, b) => a[1].archivedAt - b[1].archivedAt);
    for (const [k] of older.slice(0, Math.max(0, older.length + 1 - ARCHIVE504))) steps.push({ store: "archive", key: k, value: undefined });
    if (legacyHash) steps.push({ store: "legacy", key: legacyHash, value: { ...(cache.legacy.get(legacyHash) ?? {}), resolved: { state: reason, at } } });
    else steps.push({ store: "ops", key: opKey(scope, p.op.nf[0]), value: undefined });
    await change(steps);
    return copy;
}

/** Read-only copies of one wallet (or, for v50.3 records, of the network), newest first. */
export function archived504(scope) {
    return [...cache.archive.values()].filter(a => a?.scope === scope).sort((a, b) => b.archivedAt - a.archivedAt);
}

// ── v50.3 records (read-only) ──
/** The identity of a v50.3 record: a hash of its content as stored (a rewrite by a v50.3 tab is a new record). */
export const legacyHash504 = p => bytesToHex(sha256(utf8ToBytes("LOGOS/TestnetD/legacy504/v1\0" + JSON.stringify(p))));

/** v50.3 records of this network, as v50.3 keeps them (read-only), each with its content hash. */
let seenRaw = null, seenAll = [];   // the last raw value read and its records with hashes (records are ~200 KB each)
export function legacyRecords50(domain) {
    let raw = null;
    try { raw = globalThis.localStorage?.getItem(LEGACY_KEY50) ?? null; } catch { raw = null; }
    if (raw !== seenRaw) {
        let all = [];
        try { all = JSON.parse(raw || "[]"); } catch { all = []; }
        seenAll = (Array.isArray(all) ? all : []).filter(p => Array.isArray(p?.op?.nf) && p.op.nf.length === 2)
            .map(p => ({ ...p, hash: legacyHash504(p) }));
        seenRaw = raw;
    }
    return seenAll.filter(p => p.domain === domain);
}

/** What v50.4 observed about a v50.3 record, or null. */
export const legacyState504 = hash => cache.legacy.get(hash) ?? null;

/** Writer: notes the first time v50.4 sees each v50.3 record of this network (its expiry is counted from then on). */
export async function observeLegacy504(domain, now = Date.now()) {
    const steps = legacyRecords50(domain).filter(p => !cache.legacy.has(p.hash))
        .map(p => ({ store: "legacy", key: p.hash, value: { domain, nf: p.op.nf[0], firstSeenBy504At: now } }));
    if (steps.length) await change(steps);
}

/** Writer: updates what v50.4 knows about a v50.3 record (lastSubmitAt of a resubmission, resolved). */
export async function markLegacy504(hash, patch) {
    const value = { ...(cache.legacy.get(hash) ?? { firstSeenBy504At: Date.now() }), ...patch };
    await change([{ store: "legacy", key: hash, value }]);
    return value;
}

/** Tests only: empty the store and the cache. */
export async function clear504() {
    await load504();
    await change([...cache.ops.keys()].map(key => ({ store: "ops", key, value: undefined }))
        .concat([...cache.legacy.keys()].map(key => ({ store: "legacy", key, value: undefined })))
        .concat([...cache.archive.keys()].map(key => ({ store: "archive", key, value: undefined }))));
    await load504();
}
