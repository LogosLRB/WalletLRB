// LRB50 candidate (Testnet D): wallet-side protection against linking pool entries and exits.
// Nothing here changes what the network accepts. It chooses safer defaults and explains,
// before confirmation, which public facts could connect an exit to an entry.
import { FEE50 } from "./shielded50.js";

/** Below this many pool operations an exit is easy to match with an entry. */
export const MIN_OPS50 = 50;
/** Blocks (~8 s each, so about an hour) a note should rest in the pool before it leaves. */
export const MIN_AGE50 = 450;
/** Optional random submission delay, milliseconds. */
export const DELAY50 = Object.freeze({ min: 60_000, max: 15 * 60_000 });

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
        ? [`В пуле всего ${ops} операций. При таком малом числе участников наблюдатель может сопоставить вход и выход по суммам и времени.`]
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
export function exitWarnings50({ state, height, spends, amount, recipient, mainAddress, fresh }) {
    const w = poolWarnings(state);
    if (recipient && mainAddress && recipient === mainAddress)
        w.push("Это ваш основной адрес. Если с него же вы пополняли пул, вход и выход связаны напрямую. Лучше вывести на новый одноразовый адрес.");
    else if (!fresh)
        w.push("Адрес получателя виден всем. Если он уже связан с вами, вывод связывается с вами.");
    if (!isRound50(amount)) {
        const r = roundDown50(amount);
        w.push(`Сумма вывода ${lgn(amount)} необычная и легко узнаётся.` + (r ? ` Безопаснее круглая сумма, например ${lgn(r)}.` : ""));
    }
    const total = (spends ?? []).reduce((a, n) => a + n.value, 0);
    if (spends?.length && total === amount + FEE50)
        w.push("Вы выводите ноту целиком. Сумма вывода тогда отличается от суммы входа только на комиссии, и их легко сопоставить. Оставьте часть в пуле.");
    if (Number.isSafeInteger(height)) {
        const youngest = Math.max(...(spends ?? []).map(n => n.height).filter(Number.isSafeInteger));
        const age = height - youngest;
        if (Number.isFinite(youngest) && age < MIN_AGE50)
            w.push(`Нота пришла ${age} блоков назад (около ${Math.max(1, Math.round(age * 8 / 60))} мин). Вывод сразу после входа легко сопоставить по времени: подождите хотя бы час.`);
    }
    return w;
}

/** Uniform random delay in [DELAY50.min, DELAY50.max] from the browser CSPRNG. */
export function randomDelay50() {
    const r = crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32;
    return Math.floor(DELAY50.min + r * (DELAY50.max - DELAY50.min));
}

/** Waits `ms`, reporting the remaining time; stops early when `stillCurrent()` turns false. */
export async function wait50(ms, { stillCurrent = () => true, onTick = () => {} } = {}) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        if (!stillCurrent()) throw new Error("Сеанс изменился. Операция сохранена на устройстве и не отправлена.");
        onTick(Math.ceil((end - Date.now()) / 1000));
        await new Promise(r => setTimeout(r, Math.min(1000, Math.max(0, end - Date.now()))));
    }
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
