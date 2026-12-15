// Testnet D v50.4: carries out anonymous operations with the v50.3 primitives (shielded50.js), for the Send screen
// (run504: a plan of send504.js) and the "Анонимный баланс" screen (one504: a single operation).
//
// One operation, in this order:
//   1. the optional random delay (privacy50) comes first, before anything is built: the proof commits to the pool
//      root (its anchor), so a proof built before the delay would show when it was made;
//   2. a fresh scan; parts that a kept operation already spends are left out (reserved504/usable504);
//   3. the operation is built on that view and kept on this device (remember50), then sent once; the session is
//      checked right before sending;
//   4. a shield waits for its public deposit (an ordinary payment); the dispatch of that payment is recorded;
//   5. inclusion is awaited and then checked against the chain (status50): only the operation's own commitments
//      under its nullifiers count as success; a different operation spending the same part is a conflict.
// Errors carry `outcome`: "not-sent" (nothing left the device or the node refused it: safe to try again),
// "unknown" (it may have been accepted: never build a second payment until the chain shows the result),
// "conflict" (its parts were spent by another operation: it can never be included).
import {
    scan50, prepareShield50, prepareMerge50, prepareTransfer50, prepareUnshield50, buildable50,
    submit50, settle50, remember50, forget50, mark50, pending50, status50,
} from "./shielded50.js";
import { randomDelay50, wait50 } from "./privacy50.js";
import { lgn, plan504, same504, changed504 } from "./send504.js";

const WORDS = {
    shield: ["готовим пополнение анонимного баланса…", "узел проверяет пополнение…", "ждём включения пополнения в блок…"],
    merge: ["объединяем части анонимного баланса…", "узел проверяет объединение…", "ждём включения объединения в блок…"],
    transfer: ["готовим анонимный перевод…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
    unshield: ["готовим перевод из анонимного баланса…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
};

const fail = (outcome, message, extra = {}) => Object.assign(new Error(message), { outcome, ...extra });
const notSent = m => fail("not-sent", m);

/** Notes a kept (not yet included) operation already spends: never plan with them twice. */
export function reserved504(domain) {
    return new Set(pending50(domain).flatMap(p => p?.op?.nf ?? []));
}

/** The view without parts that a kept operation already spends. */
export function usable504(view, reserved) {
    if (!view) return view;
    const notes = view.notes.map(n => reserved?.has(n.nf) && !n.spent ? { ...n, spent: true, reserved: true } : n);
    return { ...view, notes, balance: notes.filter(n => !n.spent).reduce((a, n) => a + n.value, 0) };
}

/** What both screens may spend: the view without the parts of kept operations of this wallet and network. */
export const spendable504 = (view, domain) => usable504(view, reserved504(domain));

/** Kept operations that were sent and whose outcome is not known yet (an unfunded shield cannot be included). */
export function unresolved504(domain) {
    return pending50(domain).filter(p => p.sent && !(p.kind === "shield" && !p.depositTx));
}

/**
 * Matches the kept operations with a fresh scan: included ones are forgotten (done), conflicting ones are forgotten
 * too (they can never be included; their parts are spent). Returns { done, conflicts } (kept records).
 */
export function reconcile504(domain, view) {
    const done = [], conflicts = [];
    for (const p of pending50(domain)) {
        const s = status50(view, p.op);
        if (s.state === "included") { forget50(domain, p.op.nf[0]); done.push({ ...p, height: s.height }); }
        else if (s.state === "conflict") { forget50(domain, p.op.nf[0]); conflicts.push(p); }
    }
    return { done, conflicts };
}

/** What a retry of a kept shield should do about its deposit: "none" (paid), "pay" (never dispatched) or "wait". */
export function depositAction504(record, answer) {
    if (record?.kind !== "shield" || answer?.status !== "queued") return "none";
    const have = BigInt(answer.deposit_balance ?? "0");
    if (have >= BigInt(record.op.pub_in)) return "none";
    return record.depositTx ? "wait" : "pay";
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
 * the payment leaves the device. Returns { height, view, built }.
 */
export async function one504({ chain, keys, kind, build, check = null, pay = null, delay = false, delayMs = randomDelay50,
    stillCurrent = () => true, say = () => {}, onDeposit = () => {}, settleOptions = {}, unknownWaitMs = 120_000 }) {
    if (!WORDS[kind]) throw notSent("Неизвестная операция.");
    const domain = keys.domain;
    const live = () => { if (!stillCurrent()) throw notSent("Сеанс изменился. Операция не отправлена."); };
    if (delay) {
        await wait50(delayMs(), { stillCurrent, onTick: sec => say(
            `случайная задержка: операция будет подготовлена и отправлена через ${sec} с. Не закрывайте вкладку.`) })
            .catch(e => { throw notSent(e?.message ?? "Операция не отправлена."); });
    }
    let built;
    try {
        live();
        say("проверяем анонимный баланс…");
        const view = spendable504(await scan50(chain, keys), domain);
        const why = buildable50(view);
        if (why) throw notSent(why);
        if (check) check(view);
        live();
        say(WORDS[kind][0]);
        built = await build(view);
        live();
        remember50(domain, built);
    } catch (e) {
        throw e?.outcome ? e : notSent(e?.message ?? "Операция не подготовлена.");
    }
    const nf = built.op.nf[0];
    if (!stillCurrent()) { forget50(domain, nf); throw notSent("Сеанс изменился. Операция не отправлена."); }
    // From here on the operation may reach the node.
    mark50(domain, nf, { sent: true });
    say(WORDS[kind][1]);
    let answer = null, uncertain = null;
    try {
        answer = await submit50(chain, built);
    } catch (e) {
        if (e?.outcome === "rejected") { forget50(domain, nf); throw notSent(e.message.replace(/\.?$/, ".") + " Средства не списаны."); }
        uncertain = e;
    }
    if (!uncertain && kind === "shield" && answer.status === "queued") {
        const have = BigInt(answer.deposit_balance ?? "0"), due = BigInt(built.op.pub_in) - have;
        if (due > 0n) {
            say(`переводим ${lgn(Number(due))} с открытого баланса в анонимный пул…`);
            let dispatched = false;
            try {
                await pay(built.deposit, due, { onDispatch: id => { dispatched = true; mark50(domain, nf, { depositTx: id }); onDeposit(id); } });
            } catch (e) {
                if (!dispatched) throw notSent("Пополнение не оплачено: " + String(e?.message ?? e).replace(/\.?$/, ".") + " Средства не списаны.");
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
    if (s.state === "included") { forget50(domain, nf); return { height: s.height, view, built }; }
    if (s.state === "conflict") {
        forget50(domain, nf);
        throw fail("conflict", "Выбранные части анонимного баланса потрачены другой операцией (например, на экране «Анонимный баланс»). " +
            "Эта операция не выполнена.", { view });
    }
    throw fail("unknown", "Узел отметил операцию, но в блокчейне её пока нет.", { view });
}

/**
 * run504({ chain, keys, plan, to, memo, pay, delay, stillCurrent, onProgress, onDeposit, settleOptions, delayMs })
 *  - plan: from plan504 (steps: shield/merge/transfer/unshield); before any value moves it is computed again from a
 *    fresh scan and must stay the same (same504), else nothing is sent and the user confirms again;
 *  - the random delay applies to the final step (after a top-up, before the anonymous payment is built);
 *  - onProgress({ step, of, kind, text }): one plain sentence for the single progress line.
 * Returns { heights, view }. Errors keep `outcome`; after a completed top-up the message says so.
 */
export async function run504({ chain, keys, plan, to, memo = "", pay, delay = false, stillCurrent = () => true,
    onProgress = () => {}, onDeposit = () => {}, settleOptions = {}, unknownWaitMs, delayMs = randomDelay50 }) {
    if (!plan?.ok || !Array.isArray(plan.steps) || plan.steps.length < 1 || !plan.inputs) throw notSent("Нечего отправлять.");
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
                onDeposit, settleOptions, unknownWaitMs });
            heights.push(r.height);
            view = r.view;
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
