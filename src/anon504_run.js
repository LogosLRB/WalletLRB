// Testnet D v50.4: carries out a payment plan of send504.js with the v50.3 operations, one after another.
// Each operation is built on a fresh scan of the pool, kept on this device before it is sent (remember50),
// sent once, and the next one starts only after the previous one is in a block. The optional random delay
// (privacy50) is applied right before the final anonymous operation, so that it does not follow a public
// top-up in time. No network access other than through `chain` and `pay`.
import {
    scan50, prepareShield50, prepareMerge50, prepareTransfer50, prepareUnshield50,
    submit50, settle50, remember50, forget50, pending50,
} from "./shielded50.js";
import { randomDelay50, wait50 } from "./privacy50.js";
import { lgn } from "./send504.js";

const WORDS = {
    shield: ["готовим пополнение анонимного баланса…", "узел проверяет пополнение…", "ждём включения пополнения в блок…"],
    merge: ["объединяем части анонимного баланса…", "узел проверяет объединение…", "ждём включения объединения в блок…"],
    transfer: ["готовим анонимный перевод…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
    unshield: ["готовим перевод из анонимного баланса…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
};

/** Notes a kept (not yet published) operation already spends: never plan with them twice. */
export function reserved504(domain) {
    return new Set(pending50(domain).flatMap(p => p?.op?.nf ?? []));
}

/** The view without parts that a kept operation already spends. */
export function usable504(view, reserved) {
    if (!view) return view;
    const notes = view.notes.map(n => reserved?.has(n.nf) && !n.spent ? { ...n, spent: true, reserved: true } : n);
    return { ...view, notes, balance: notes.filter(n => !n.spent).reduce((a, n) => a + n.value, 0) };
}

/**
 * run504({ chain, keys, plan, to, memo, view, pay, delay, stillCurrent, onProgress, settleOptions })
 *  - plan: from plan504 (steps: shield/merge/transfer/unshield)
 *  - to: lrbz50. address (transfer) or lrbpq2_ address (unshield)
 *  - pay(deposit, amount): pays the public deposit of a top-up from the open balance (ordinary payment)
 *  - onProgress({ step, of, kind, text }): one plain sentence for the single progress line
 * Returns { heights, view }. On a failure after a completed top-up, the error says that the top-up is done.
 */
export async function run504({ chain, keys, plan, to, memo = "", view = null, pay, delay = false, stillCurrent = () => true,
    onProgress = () => {}, settleOptions = {}, delayMs = randomDelay50 }) {
    if (!plan?.ok || !Array.isArray(plan.steps) || plan.steps.length < 1) throw new Error("Нечего отправлять.");
    const of = plan.steps.length, heights = [];
    const say = (step, kind, text) => onProgress({ step, of, kind, text: of > 1 ? `Шаг ${step} из ${of}: ${text}` : text });
    const reserved = () => reserved504(keys.domain);
    let current = view, toppedUp = false;
    const after = e => !toppedUp ? e : new Error(`Пополнение выполнено: ${lgn(plan.topUp - plan.shieldedFee)} теперь на анонимном балансе. ` +
        `Перевод не отправлен: ${e?.message ?? e}`);
    for (let i = 0; i < of; i++) {
        const s = plan.steps[i], n = i + 1, last = i === of - 1;
        try {
            if (!WORDS[s.kind]) throw new Error("Неизвестный шаг.");
            if (!stillCurrent()) throw new Error("Сеанс изменился. Отправка остановлена.");
            if (i > 0 || !current) {
                say(n, s.kind, "проверяем анонимный баланс…");
                current = await scan50(chain, keys);
            }
            const usable = usable504(current, reserved());
            say(n, s.kind, WORDS[s.kind][0]);
            let built;
            if (s.kind === "shield") built = await prepareShield50(keys, usable, s.value);
            else if (s.kind === "merge") built = await prepareMerge50(keys, usable, usable.notes);
            else if (s.kind === "transfer") built = await prepareTransfer50(keys, usable, usable.notes, to, plan.amount, memo);
            else if (s.kind === "unshield") built = await prepareUnshield50(keys, usable, usable.notes, to, plan.amount);
            else throw new Error("Неизвестный шаг.");
            if (!stillCurrent()) throw new Error("Сеанс изменился. Операция не отправлена.");
            remember50(keys.domain, built);
            if (delay && last) {
                await wait50(delayMs(), { stillCurrent, onTick: sec => say(n, s.kind,
                    `случайная задержка: перевод уйдёт через ${sec} с. Он уже сохранён на этом устройстве, не закрывайте вкладку.`) });
            }
            say(n, s.kind, WORDS[s.kind][1]);
            const answer = await submit50(chain, built);
            if (s.kind === "shield" && answer.status === "queued") {
                const have = BigInt(answer.deposit_balance ?? "0");
                if (have < BigInt(built.op.pub_in)) {
                    say(n, s.kind, `переводим ${lgn(s.value)} с открытого баланса в анонимный пул…`);
                    try { await pay(built.deposit, BigInt(built.op.pub_in) - have); }
                    catch (e) {
                        throw new Error("Пополнение не оплачено: " + (e?.message ?? e) +
                            " Подготовленная операция сохранена на этом устройстве (экран «Анонимный баланс»).");
                    }
                }
            }
            say(n, s.kind, WORDS[s.kind][2]);
            const h = await settle50(chain, built, { stillCurrent, ...settleOptions });
            forget50(keys.domain, built.op.nf[0]);
            heights.push(h);
            if (s.kind === "shield") toppedUp = true;
        } catch (e) { throw after(e); }
    }
    say(of, plan.final, "проверяем анонимный баланс…");
    current = await scan50(chain, keys).catch(() => current);
    return { heights, view: current };
}
