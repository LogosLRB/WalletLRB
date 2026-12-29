// LRB50 candidate (Testnet D): wallet-side protection against linking pool entries and exits.
// Nothing here changes what the network accepts. It chooses safer defaults and explains,
// before confirmation, which public facts could connect an exit to an entry.
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils";
import { FEE50 } from "./shielded50.js";

// Facts that apply even for a large pool or a delayed send. Keep these visible before signing,
// independent of the optional risk hints in shieldWarnings50 and exitWarnings50.
export const PUBLIC_KEYS50 = "При первом расходовании с этого адреса в блоке публикуются открытые ключи Ed25519 и ML-DSA-65.";
export const DISCLOSURE50 = Object.freeze({
    shield: "Пополнение видно всем. По адресу депозита можно напрямую связать его с вашим открытым адресом и суммой пополнения.",
    transfer: "Внутри пула сумма и адреса сторон скрыты. Время и комиссия видны. Полная анонимность не гарантируется.",
    unshield: "При выводе сумма и адрес получателя видны всем. Вход и выход можно сопоставить по сумме и времени.",
    ordinary: "Обычный перевод на многоразовый адрес lrbpq2_. Сумма, оба адреса и время видны в блоке.",
    stealth: "Публичный перевод по стелс-RID. Сумма, оба адреса и время видны в блоке. Один RID всегда ведёт на один адрес. Код lrbs1_ многоразовый. Повторные поступления можно связать.",
});

export function poolDisclosure50(kind) {
    if (kind === "shield") return DISCLOSURE50.shield + " " + PUBLIC_KEYS50;
    if (kind === "unshield") return DISCLOSURE50.unshield;
    if (kind === "transfer") return DISCLOSURE50.transfer;
    return null; // A merge has no public deposit or withdrawal.
}

/** Below this many pool operations an exit is easy to match with an entry. */
export const MIN_OPS50 = 50;
/** Blocks (~8 s each, so about an hour) a note should rest in the pool before it leaves. */
export const MIN_AGE50 = 450;
/** Optional random submission delay, milliseconds. */
export const DELAY50 = Object.freeze({ min: 60_000, max: 15 * 60_000 });

/** Russian plural: plural50(5, ["операция", "операции", "операций"]) -> "операций". */
export function plural50(n, [one, few, many]) {
    const a = Math.abs(n) % 100, b = a % 10;
    if (a > 10 && a < 20) return many;
    if (b === 1) return one;
    return b >= 2 && b <= 4 ? few : many;
}
const OPS = ["операция", "операции", "операций"], BLOCKS = ["блок", "блока", "блоков"];

const lgn = micro => {
    const s = (micro / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
    return s.replace(".", ",") + " LGN";
};

/** At most two significant decimal digits: 0,01 / 0,05 / 0,12 / 1,5 LGN. */
export function isRound50(micro) {
    if (!Number.isSafeInteger(micro) || micro <= 0) return false;
    let v = micro;
    while (v % 10 === 0) v /= 10;
    return v < 100;
}

/** The nearest round amount not above `micro` (null when nothing round fits). */
export function roundDown50(micro) {
    if (!Number.isSafeInteger(micro) || micro <= 0) return null;
    const digits = String(micro).length;
    const unit = digits > 2 ? 10 ** (digits - 2) : 1;
    const r = Math.floor(micro / unit) * unit;
    return r > 0 ? r : null;
}

function poolWarnings(state) {
    const ops = Number(state?.ops);
    if (!Number.isSafeInteger(ops)) return ["Размер пула неизвестен: нельзя оценить, насколько выход скрыт среди входов."];
    return ops < MIN_OPS50
        ? [`В пуле всего ${ops} ${plural50(ops, OPS)}. При таком малом числе участников наблюдатель может сопоставить вход и выход по суммам и времени.`]
        : [];
}

/** Warnings shown before a shield (the amount entering the pool is public). */
export function shieldWarnings50({ state, amount }) {
    const w = poolWarnings(state);
    if (!isRound50(amount)) {
        const r = roundDown50(amount);
        w.push(`Сумма пополнения ${lgn(amount)} видна всем, и её легко узнать при выводе.` +
            (r ? ` Безопаснее круглая сумма, например ${lgn(r)}.` : ""));
    }
    return w;
}

/**
 * Warnings shown before an unshield (amount and recipient leaving the pool are public).
 * `spends` are the wallet's own notes that the operation consumes.
 */
export function exitWarnings50({ state, height, spends, amount, recipient, mainAddress, fresh, fee = state?.fee ?? FEE50 }) {
    const w = poolWarnings(state);
    if (recipient && mainAddress && recipient === mainAddress)
        w.push("Это ваш основной адрес. Если с него же вы пополняли пул, вход и выход связаны напрямую. Лучше вывести на новый отдельный адрес.");
    else if (!fresh)
        w.push("Адрес получателя виден всем. Если он уже связан с вами, вывод связывается с вами.");
    if (!isRound50(amount)) {
        const r = roundDown50(amount);
        w.push(`Сумма вывода ${lgn(amount)} необычная и легко узнаётся.` + (r ? ` Безопаснее круглая сумма, например ${lgn(r)}.` : ""));
    }
    const total = (spends ?? []).reduce((a, n) => a + n.value, 0);
    if (spends?.length && total === amount + fee)
        w.push("Вы выводите ноту целиком. Сумма вывода тогда отличается от суммы входа только на комиссии, и их легко сопоставить. Оставьте часть в пуле.");
    if (Number.isSafeInteger(height)) {
        const youngest = Math.max(...(spends ?? []).map(n => n.height).filter(Number.isSafeInteger));
        const age = height - youngest;
        if (Number.isFinite(youngest) && age < MIN_AGE50) {
            const when = age <= 0 ? "только что" : `${age} ${plural50(age, BLOCKS)} назад (около ${Math.max(1, Math.round(age * 8 / 60))} мин)`;
            w.push(`Нота пришла ${when}. Вывод сразу после входа легко сопоставить по времени: подождите хотя бы час.`);
        }
    }
    return w;
}

/** Exit accounts have their own index range, apart from stealth addresses handed to other people. */
export const EXIT_BASE50 = 0x40000000;
const EXIT_MAX50 = 0x7fffffff - EXIT_BASE50;
const used50 = s => BigInt(s?.balance ?? -1) !== 0n || BigInt(s?.nonce ?? -1) !== 0n;

/**
 * Local monotonic counter of exit accounts, per wallet and network (IndexedDB serializes tabs).
 * Losing it (restore, another browser) is safe: freshExit50 checks every candidate on chain.
 */
export function reserveExit50(root, domain, after = 0) {
    if (!Number.isSafeInteger(after) || after < 0 || after >= EXIT_MAX50) return Promise.reject(new Error("Номер счёта вне диапазона."));
    if (typeof domain !== "string" || !/^[a-f0-9]{64}$/.test(domain)) return Promise.reject(new Error("Сеть не определена."));
    const id = bytesToHex(sha256(concatBytes(utf8ToBytes("LOGOS/TESTNET/D/EXIT/50/v1/counter\0" + domain), root.ed25519Pub, root.mlDsaPk)));
    return new Promise((ok, fail) => {
        const req = indexedDB.open("logos-shielded50-exit", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("counters");
        req.onerror = () => fail(req.error);
        req.onblocked = () => fail(new Error("Хранилище занято."));
        req.onsuccess = () => {
            const db = req.result;
            try {
                const tx = db.transaction("counters", "readwrite", { durability: "strict" });
                const store = tx.objectStore("counters"), old = store.get(id);
                let n;
                tx.oncomplete = () => { db.close(); ok(n); };
                tx.onabort = () => { db.close(); fail(new Error("Номер не сохранён. Вывод не отправлен.")); };
                old.onsuccess = () => {
                    const last = old.result ?? 0;
                    if (!Number.isSafeInteger(last) || last < 0 || last >= EXIT_MAX50) { tx.abort(); return; }
                    n = Math.max(last, after) + 1;
                    store.put(n, id);
                };
            } catch (e) { db.close(); fail(e); }
        };
    });
}

/**
 * The next exit account that the chain has never seen: no balance and no transfer sent from it.
 * reserve(after) -> n, address(index) -> lrbpq2 address, lookup(address) -> { balance, nonce }.
 * Used accounts (after a restore the local counter starts again) are skipped, never reused.
 */
export async function freshExit50({ reserve, address, lookup, limit = 64 }) {
    let after = 0;
    for (let k = 0; k < limit; k++) {
        const n = await reserve(after);
        if (!Number.isSafeInteger(n) || n < 1 || n > EXIT_MAX50 || n <= after) throw new Error("Номер отдельного счёта вне диапазона.");
        const index = EXIT_BASE50 + n, a = address(index);
        if (!used50(await lookup(a))) return { n, index, address: a, skipped: k };
        after = n;
    }
    throw new Error(`Подряд ${limit} отдельных счетов уже использованы. Вывод не отправлен.`);
}

/**
 * Finds the wallet's exit accounts again (after a restore or in another browser): walks the exit range until
 * `gap` unused accounts in a row. Each step asks the gateway for one balance.
 * v50.4 (fourth review): the gap is RECOVERY_GAP50 = 20. An index is reserved only after the writer, payment and
 * storage checks passed, so unused indices come only from withdrawals that failed after the reservation; twenty in a
 * row cover a long run of such failures (five did not).
 */
export const RECOVERY_GAP50 = 20;
export async function recoverExits50({ address, lookup, gap = RECOVERY_GAP50, limit = 512 }) {
    const found = [];
    for (let n = 1, idle = 0; n <= limit && idle < gap; n++) {
        const index = EXIT_BASE50 + n, a = address(index), s = await lookup(a);
        if (used50(s)) { found.push({ n, index, address: a, balance: String(s.balance), nonce: String(s.nonce) }); idle = 0; }
        else idle++;
    }
    return found;
}

/** Display number of an exit account (1, 2, …). */
export const exitNumber50 = index => (Number.isSafeInteger(index) && index > EXIT_BASE50 ? index - EXIT_BASE50 : index);

/** Uniform random delay in [DELAY50.min, DELAY50.max] from the browser CSPRNG. */
export function randomDelay50() {
    const r = crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32;
    return Math.floor(DELAY50.min + r * (DELAY50.max - DELAY50.min));
}

/** Waits `ms`, reporting the remaining time; stops early when `stillCurrent()` turns false. */
export async function wait50(ms, { stillCurrent = () => true, onTick = () => {} } = {}) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        if (!stillCurrent()) throw new Error("Сеанс изменился. Операция не отправлена.");
        onTick(Math.ceil((end - Date.now()) / 1000));
        await new Promise(r => setTimeout(r, Math.min(1000, Math.max(0, end - Date.now()))));
    }
    // v50.4: the session may have been locked during the last tick.
    if (!stillCurrent()) throw new Error("Сеанс изменился. Операция не отправлена.");
}

/** Parses Cloudflare's /cdn-cgi/trace: the key exchange of THIS browser's TLS connection. */
export function parseTrace50(text) {
    const kex = /(?:^|\n)kex=([A-Za-z0-9_-]{1,64})(?:\r?\n|$)/.exec(String(text ?? ""))?.[1] ?? null;
    const tls = /(?:^|\n)tls=([A-Za-z0-9._-]{1,16})(?:\r?\n|$)/.exec(String(text ?? ""))?.[1] ?? null;
    return { kex, tls, pq: kex === null ? null : /MLKEM|Kyber/i.test(kex) };
}

/** Same-origin check of the connection. Returns { kex, tls, pq } with pq=null when unknown. */
export async function connection50(signal) {
    try {
        const r = await fetch("/cdn-cgi/trace", {
            method: "GET", mode: "same-origin", credentials: "omit", cache: "no-store",
            redirect: "error", referrerPolicy: "no-referrer", signal,
        });
        if (!r.ok) return { kex: null, tls: null, pq: null };
        return parseTrace50((await r.text()).slice(0, 4096));
    } catch {
        return { kex: null, tls: null, pq: null };
    }
}

/** True when this browser can build proofs (Tor Browser "Safer"/"Safest" disables WebAssembly). */
export const wasmAvailable50 = () => typeof WebAssembly === "object" && typeof WebAssembly.instantiate === "function";

// Exits to the wallet's own separate public accounts (public data and a local index only).
// v50.4: moved here from the Shielded screen, so that an exit is recorded whenever its withdrawal is found included.
const EXITS = "logos-shielded50-exits";
export function exits50(domain) {
    try { return JSON.parse(localStorage.getItem(EXITS) || "[]").filter(e => e?.domain === domain && Number.isSafeInteger(e.index)); }
    catch { return []; }
}
/**
 * v50.4 (fourth review): no global truncation. Each wallet keeps at most EXIT_CAP50 entries; beyond that only the
 * oldest entries of the same wallet are dropped (they are found again with "Найти выводы в сети"), never another
 * wallet's. Writer tab only (anon504_lock.write504).
 */
export const EXIT_CAP50 = 128;
const readExits = () => { try { const a = JSON.parse(localStorage.getItem(EXITS) || "[]"); return Array.isArray(a) ? a : []; } catch { return []; } };
export function keepExit50(row) {
    let all = readExits().filter(e => !(e?.domain === row.domain && e?.index === row.index));
    all.push(row);
    const own = all.filter(e => e?.domain === row.domain);
    if (own.length > EXIT_CAP50) {
        const drop = new Set(own.slice(0, own.length - EXIT_CAP50));
        all = all.filter(e => !drop.has(e));
    }
    localStorage.setItem(EXITS, JSON.stringify(all));
}
/**
 * Moves the entries of `from` (an older network-only list) that `mine(entry)` claims to `to` (a wallet's scope),
 * in place: same position, nothing appended, other entries untouched. An entry the wallet already has is dropped.
 */
export function relabelExits50(from, to, mine) {
    const all = readExits(), have = new Set(all.filter(e => e?.domain === to).map(e => e.index)), next = [];
    let changed = false;
    for (const e of all) {
        let claim = false;
        if (e?.domain === from && Number.isSafeInteger(e.index)) { try { claim = !!mine(e); } catch { claim = false; } }
        if (!claim) { next.push(e); continue; }
        changed = true;
        if (have.has(e.index)) continue;
        have.add(e.index);
        next.push({ ...e, domain: to });
    }
    if (changed) localStorage.setItem(EXITS, JSON.stringify(next));
    return changed;
}
