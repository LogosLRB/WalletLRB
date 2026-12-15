// Testnet D v50.4: carries out anonymous operations with the v50.3 primitives (shielded50.js), for the Send screen
// (run504: a plan of send504.js) and the "Анонимный баланс" screen (one504: a single operation).
//
// One operation, in this order:
//   1. the optional random delay (privacy50) comes first, before anything is built: the proof commits to the pool
//      root (its anchor), so a proof built before the delay would show when it was made;
//   2. a fresh scan; parts that a kept operation already spends are left out (reserved504/usable504); while an
//      earlier outgoing payment has an unknown outcome, no new one is built (unresolved504);
//   3. the operation is built on that view and kept on this device (remember50, per wallet and network: scope504),
//      then sent once; the session is checked right before sending;
//   4. a shield waits for its public deposit (an ordinary payment): the amount is checked against the confirmed one,
//      the payment is reserved across tabs (payDeposit504) and its dispatch recorded;
//   5. inclusion is awaited and then checked against the chain (status50): only the operation's own commitments
//      under its nullifiers count as success; a different operation spending the same part is a conflict.
// Errors carry `outcome`: "not-sent" (nothing left the device or the node refused it: safe to try again),
// "unknown" (it may have been accepted: never build a second payment until the chain shows the result),
// "conflict" (its parts were spent by another operation: it can never be included).
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import {
    scan50, prepareShield50, prepareMerge50, prepareTransfer50, prepareUnshield50, buildable50, open50,
    submit50, settle50, remember50, forget50, mark50, pending50, status50,
} from "./shielded50.js";
import { randomDelay50, wait50, keepExit50 } from "./privacy50.js";
import { asU64 } from "./uint.js";
import { lgn, plan504, same504, changed504 } from "./send504.js";

const WORDS = {
    shield: ["готовим пополнение анонимного баланса…", "узел проверяет пополнение…", "ждём включения пополнения в блок…"],
    merge: ["объединяем части анонимного баланса…", "узел проверяет объединение…", "ждём включения объединения в блок…"],
    transfer: ["готовим анонимный перевод…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
    unshield: ["готовим перевод из анонимного баланса…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
};
const OUTGOING = new Set(["transfer", "unshield"]);
export const UNRESOLVED504 = "Предыдущая анонимная операция отправлена, но ещё не подтверждена. Чтобы не заплатить дважды, " +
    "дождитесь её включения в блок и обновите анонимный баланс.";

const fail = (outcome, message, extra = {}) => Object.assign(new Error(message), { outcome, ...extra });
const notSent = m => fail("not-sent", m);
const dot = m => String(m ?? "").replace(/\.?$/, ".");

/**
 * Kept operations belong to one wallet on one network: "<network domain>:<hash of the wallet's anonymous address>".
 * Another wallet in the same browser never sees, spends around, or pays for them.
 */
export function scope504(keys) {
    return keys.domain + ":" + bytesToHex(sha256(utf8ToBytes("LOGOS/TestnetD/pending504/v1\0" + keys.address))).slice(0, 32);
}

/**
 * v50.3 records (scoped by network only, no dispatch state) are taken over by the wallet whose keys open one of
 * their outputs (every operation of this wallet has an output to itself), and marked legacy: whether they were sent
 * or their deposit paid is unknown. Records of other wallets stay untouched.
 */
export async function adopt504(keys) {
    const scope = scope504(keys);
    for (const p of pending50(keys.domain)) {
        let mine = false;
        for (let j = 0; j < 2 && !mine; j++) mine = !!(await open50(keys, p.op.enc?.[j], p.op.cm?.[j], keys.domain).catch(() => null));
        if (mine) {
            forget50(scope, p.op.nf[0]);
            mark50(keys.domain, p.op.nf[0], { domain: scope, legacy: true });
        }
    }
    return scope;
}

/** Notes a kept (not yet included) operation already spends: never plan with them twice. */
export function reserved504(scope) {
    return new Set(pending50(scope).flatMap(p => p?.op?.nf ?? []));
}

/** The view without parts that a kept operation already spends. */
export function usable504(view, reserved) {
    if (!view) return view;
    const notes = view.notes.map(n => reserved?.has(n.nf) && !n.spent ? { ...n, spent: true, reserved: true } : n);
    return { ...view, notes, balance: notes.filter(n => !n.spent).reduce((a, n) => a + n.value, 0) };
}

/** What both screens may spend: the view without the parts of kept operations of this wallet and network. */
export const spendable504 = (view, scope) => usable504(view, reserved504(scope));

/**
 * Kept outgoing operations (transfer, unshield, merge) that may have reached the node and whose outcome is not known:
 * sent by this version, or kept by v50.3 (unknown). A shield moves money to the wallet itself: it never blocks.
 */
export function unresolved504(scope) {
    return pending50(scope).filter(p => p.kind !== "shield" && (p.sent || p.legacy));
}

/**
 * Matches the kept operations with a fresh scan: included ones are forgotten (done; a withdrawal to a fresh one-time
 * account is added to the exit list first), conflicting ones are forgotten too (they can never be included).
 * Returns { done, conflicts } (kept records, done ones with their height).
 */
export function reconcile504(scope, view) {
    const done = [], conflicts = [];
    for (const p of pending50(scope)) {
        const s = status50(view, p.op);
        if (s.state === "included") {
            if (p.exit) keepExit50({ ...p.exit, height: s.height, at: Date.now() });
            forget50(scope, p.op.nf[0]);
            done.push({ ...p, height: s.height });
        } else if (s.state === "conflict") { forget50(scope, p.op.nf[0]); conflicts.push(p); }
    }
    return { done, conflicts };
}

/**
 * The part of a shield's deposit still to pay, from the node's answer: 0 < due <= the confirmed amount (pub_in).
 * A malformed or impossible deposit balance is refused: the wallet never pays more than the user confirmed.
 */
export function due504(op, answer) {
    let have, want;
    try { have = asU64(answer?.deposit_balance ?? "0"); want = asU64(op?.pub_in); }
    catch { throw notSent("Узел сообщил неверный баланс депозита. Пополнение не оплачено, средства не списаны."); }
    if (want <= 0n) throw notSent("Пополнение без суммы. Средства не списаны.");
    const due = have >= want ? 0n : want - have;
    if (!(due >= 0n && due <= want)) throw notSent("Узел сообщил неверный баланс депозита. Средства не списаны.");
    return due;
}

/**
 * What a retry of a kept shield should do about its deposit: "none" (paid or not a queued shield), "pay" (never
 * dispatched by this version), "wait" (a payment was dispatched) or "unknown" (kept by v50.3: it may have been paid).
 */
export function depositAction504(record, answer) {
    if (record?.kind !== "shield" || answer?.status !== "queued") return "none";
    if (due504(record.op, answer) === 0n) return "none";
    if (record.depositTx) return "wait";
    if (record.legacy && !record.depositAttempt) return "unknown";
    return "pay";
}

/** A durable reservation shared by all tabs: true for the first caller of (scope, deposit, attempt), false after. */
export function reserveDeposit504(scope, deposit, attempt) {
    const key = bytesToHex(sha256(utf8ToBytes(`LOGOS/TestnetD/deposit504/v1\0${scope}\0${deposit}\0${attempt}`)));
    const failure = () => notSent("Не удалось сохранить отметку о платеже депозита. Средства не списаны.");
    return new Promise((resolve, reject) => {
        let open;
        try { open = indexedDB.open("logos-shielded504-deposits", 1); } catch { reject(failure()); return; }
        open.onupgradeneeded = () => open.result.createObjectStore("paid");
        open.onerror = open.onblocked = () => reject(failure());
        open.onsuccess = () => {
            const db = open.result;
            try {
                const tx = db.transaction("paid", "readwrite", { durability: "strict" });
                tx.oncomplete = () => { db.close(); resolve(true); };
                tx.onabort = () => { db.close(); tx.error?.name === "ConstraintError" ? resolve(false) : reject(failure()); };
                tx.objectStore("paid").add(Date.now(), key);
            } catch { db.close(); reject(failure()); }
        };
    });
}

/**
 * Pays a kept shield's deposit at most once across tabs: the latest record is read, an attempt is reserved
 * (reserveDeposit504), the record is read again, the amount still due is computed (due: amount or async function of
 * the record), and the payment's id is recorded right before dispatch. A payment the node refused for certain frees
 * the next attempt. Returns { state: "sent" | "wait" | "busy" | "paid" | "gone", tx }; throws "not-sent" or "unknown".
 */
export async function payDeposit504({ scope, nf, due, pay, onDeposit = () => {}, stillCurrent = () => true }) {
    const latest = () => pending50(scope).find(p => p.op.nf[0] === nf);
    let r = latest();
    if (!r) return { state: "gone" };
    if (r.depositTx) return { state: "wait", tx: r.depositTx };
    const attempt = (r.depositAttempt ?? 0) + 1;
    if (!await reserveDeposit504(scope, r.deposit, attempt)) return { state: "busy" };
    mark50(scope, nf, { depositAttempt: attempt });
    r = latest();
    if (!r) return { state: "gone" };
    if (r.depositTx) return { state: "wait", tx: r.depositTx };
    const amount = typeof due === "function" ? await due(r) : due;
    if (amount === 0n) return { state: "paid" };
    if (!(typeof amount === "bigint" && amount > 0n && amount <= BigInt(r.op.pub_in)))
        throw notSent("Сумма депозита не совпала с подтверждённой. Средства не списаны.");
    if (!stillCurrent()) throw notSent("Сеанс изменился. Пополнение не оплачено, средства не списаны.");
    let dispatched = false;
    try {
        const tx = await pay(r.deposit, amount, { onDispatch: id => { dispatched = true; mark50(scope, nf, { depositTx: id }); onDeposit(id); } });
        return { state: "sent", tx };
    } catch (e) {
        if (!dispatched) throw notSent("Пополнение не оплачено: " + dot(e?.message ?? e) + " Средства не списаны.");
        if (e?.refused) {
            mark50(scope, nf, { depositTx: null, depositRefused: Date.now() });
            throw notSent("Узел отклонил платёж депозита: " + dot(e?.message ?? e) + " Средства не списаны.");
        }
        throw fail("unknown", "Платёж депозита отправлен, но ответ не получен: " + dot(e?.message ?? e));
    }
}

/**
 * The job of the Send screen after a fresh scan: an operation whose outcome was unknown is now settled by what the
 * chain shows (included: done, or the top-up done and the transfer not sent; conflict: not done). Pure.
 */
export function settleJob504(job, view, fmt = lgn) {
    const w = job?.await;
    if (!job || job.running || job.outcome !== "unknown" || !w?.op || !view) return job;
    const s = status50(view, w.op);
    if (s.state === "included") {
        const heights = [...(job.heights ?? []), s.height];
        if (w.step === job.of) return { ...job, outcome: "done", error: "", await: null, heights, done: { heights, at: Date.now(), late: true } };
        return { ...job, outcome: "not-sent", await: null, heights, error: `Пополнение выполнено (блок ${s.height})` +
            (job.plan?.topUp ? `: ${fmt(job.plan.topUp - job.plan.shieldedFee)} на анонимном балансе` : "") + ". Перевод не отправлен, его можно отправить заново." };
    }
    if (s.state === "conflict")
        return { ...job, outcome: "conflict", await: null, error: "Перевод не выполнен: части анонимного баланса потрачены другой операцией." };
    return job;
}

async function scanAgain(chain, keys, tries = 3) {
    let last;
    for (let i = 0; i < tries; i++) {
        try { return await scan50(chain, keys); } catch (e) { last = e; await new Promise(r => setTimeout(r, 300 * (i + 1))); }
    }
    throw last;
}

/**
 * One anonymous operation. build(view) returns the operation built on the given (spendable) view.
 * check(view), optional: throws (nothing sent) when the operation should not go ahead on this view.
 * pay(deposit, amount, { onDispatch }): pays a shield's public deposit; onDispatch(id) must be called right before
 * the payment leaves the device. extra: kept with the operation (exit: the fresh one-time account of a withdrawal).
 * onSent(op): the operation may reach the node from now on. Returns { height, view, built }.
 */
export async function one504({ chain, keys, kind, build, check = null, pay = null, delay = false, delayMs = randomDelay50,
    stillCurrent = () => true, say = () => {}, onDeposit = () => {}, onSent = () => {}, extra = {}, settleOptions = {},
    unknownWaitMs = 120_000 }) {
    if (!WORDS[kind]) throw notSent("Неизвестная операция.");
    const scope = scope504(keys);
    const live = () => { if (!stillCurrent()) throw notSent("Сеанс изменился. Операция не отправлена."); };
    await adopt504(keys);
    if (OUTGOING.has(kind) && unresolved504(scope).length) throw notSent(UNRESOLVED504);
    if (delay) {
        await wait50(delayMs(), { stillCurrent, onTick: sec => say(
            `случайная задержка: операция будет подготовлена и отправлена через ${sec} с. Не закрывайте вкладку.`) })
            .catch(e => { throw notSent(e?.message ?? "Операция не отправлена."); });
    }
    let built;
    try {
        live();
        say("проверяем анонимный баланс…");
        const view = spendable504(await scan50(chain, keys), scope);
        const why = buildable50(view);
        if (why) throw notSent(why);
        if (OUTGOING.has(kind) && unresolved504(scope).length) throw notSent(UNRESOLVED504);
        if (check) check(view);
        live();
        say(WORDS[kind][0]);
        built = await build(view);
        live();
        remember50(scope, built, extra);
    } catch (e) {
        throw e?.outcome ? e : notSent(e?.message ?? "Операция не подготовлена.");
    }
    const nf = built.op.nf[0];
    if (!stillCurrent()) { forget50(scope, nf); throw notSent("Сеанс изменился. Операция не отправлена."); }
    // From here on the operation may reach the node.
    mark50(scope, nf, { sent: true });
    onSent(built.op);
    say(WORDS[kind][1]);
    let answer = null, uncertain = null;
    try {
        answer = await submit50(chain, built);
    } catch (e) {
        if (e?.outcome === "rejected") { forget50(scope, nf); throw notSent(dot(e.message) + " Средства не списаны."); }
        uncertain = e;
    }
    if (!uncertain && kind === "shield" && answer.status === "queued") {
        const due = due504(built.op, answer);
        if (due > 0n) {
            say(`переводим ${lgn(Number(due))} с открытого баланса в анонимный пул…`);
            try {
                const paid = await payDeposit504({ scope, nf, due, pay, onDeposit, stillCurrent });
                if (paid.state === "busy" || paid.state === "wait") uncertain = { message: "депозит оплачивается в другой вкладке" };
            } catch (e) {
                if (e?.outcome === "not-sent") throw e;
                uncertain = e;
            }
        }
    }
    say(WORDS[kind][2]);
    let height;
    try {
        height = await settle50(chain, built, { stillCurrent, ...settleOptions, ...(uncertain ? { timeoutMs: unknownWaitMs } : {}) });
    } catch (e) {
        throw fail("unknown", "Операция отправлена, но подтверждение не получено (" + ((uncertain ?? e)?.message ?? "нет ответа") + ").");
    }
    say("сверяем результат с блокчейном…");
    let view;
    try { view = await scanAgain(chain, keys); }
    catch (e) {
        throw fail("unknown", `Узел сообщает, что операция в блоке ${height}, но сверить её с блокчейном не удалось ` +
            `(${e?.message ?? e}). Анонимный баланс не обновлён.`, { stale: true });
    }
    const s = status50(view, built.op);
    if (s.state === "included") {
        if (extra.exit) keepExit50({ ...extra.exit, height: s.height, at: Date.now() });
        forget50(scope, nf);
        return { height: s.height, view, built };
    }
    if (s.state === "conflict") {
        forget50(scope, nf);
        throw fail("conflict", "Выбранные части анонимного баланса потрачены другой операцией (например, на экране «Анонимный баланс»). " +
            "Эта операция не выполнена.", { view });
    }
    throw fail("unknown", "Узел отметил операцию, но в блокчейне её пока нет.", { view });
}

/**
 * run504({ chain, keys, plan, to, memo, pay, delay, stillCurrent, onProgress, onDeposit, onSent, onStepDone, ... })
 *  - plan: from plan504 (steps: shield/merge/transfer/unshield); before any value moves it is computed again from a
 *    fresh scan and must stay the same (same504: steps, amounts, fees and the parts it spends), else nothing is sent
 *    and the user confirms again;
 *  - the random delay applies to the final step (after a top-up, before the anonymous payment is built);
 *  - onProgress({ step, of, kind, text }): one plain sentence for the single progress line;
 *  - onSent({ step, kind, op }) / onStepDone({ step, kind, height }): for the job of the Send screen.
 * Returns { heights, view }. Errors keep `outcome`; after a completed first step the message says so.
 */
export async function run504({ chain, keys, plan, to, memo = "", pay, delay = false, stillCurrent = () => true,
    onProgress = () => {}, onDeposit = () => {}, onSent = () => {}, onStepDone = () => {}, settleOptions = {}, unknownWaitMs,
    delayMs = randomDelay50 }) {
    if (!plan?.ok || !Array.isArray(plan.steps) || plan.steps.length < 1 || !plan.inputs) throw notSent("Нечего отправлять.");
    await adopt504(keys);
    if (unresolved504(scope504(keys)).length) throw notSent(UNRESOLVED504);
    const of = plan.steps.length, heights = [];
    let view = null;
    for (let i = 0; i < of; i++) {
        const s = plan.steps[i], n = i + 1, last = i === of - 1;
        const say = text => onProgress({ step: n, of, kind: s.kind, text: of > 1 ? `Шаг ${n} из ${of}: ${text}` : text });
        const check = i > 0 ? null : v => {
            const again = plan504({ ...plan.inputs, notes: v.notes, shieldedFee: v.fee });
            if (!same504(plan, again)) throw notSent(changed504(plan, again) + " Ничего не отправлено. Проверьте и подтвердите заново.");
        };
        const build = v => s.kind === "shield" ? prepareShield50(keys, v, s.value)
            : s.kind === "merge" ? prepareMerge50(keys, v, v.notes)
            : s.kind === "transfer" ? prepareTransfer50(keys, v, v.notes, to, plan.amount, memo)
            : prepareUnshield50(keys, v, v.notes, to, plan.amount);
        try {
            const r = await one504({ chain, keys, kind: s.kind, build, check, pay, delay: delay && last, delayMs, stillCurrent, say,
                onDeposit, onSent: op => onSent({ step: n, kind: s.kind, op }), settleOptions, unknownWaitMs });
            heights.push(r.height);
            view = r.view;
            onStepDone({ step: n, kind: s.kind, height: r.height });
        } catch (e) {
            if (i === 0) {
                if (e.outcome === "unknown") e.message += " Не отправляйте перевод заново: проверьте результат позже кнопкой «Обновить счёт».";
                throw e;
            }
            const first = plan.steps[0].kind === "shield"
                ? `Пополнение выполнено: ${lgn(plan.topUp - plan.shieldedFee)} теперь на анонимном балансе.`
                : "Части анонимного баланса объединены.";
            const tail = e.outcome === "not-sent" ? " Перевод не отправлен: " + e.message + " Его можно отправить заново."
                : e.outcome === "conflict" ? " Перевод не выполнен: " + e.message
                : " Перевод отправлен, но результат пока неизвестен: " + e.message +
                  " Не отправляйте его заново: проверьте результат позже кнопкой «Обновить счёт».";
            throw Object.assign(new Error(first + tail), { outcome: e.outcome, stale: e.stale, view: e.view, heights });
        }
    }
    return { heights, view };
}
