// Testnet D v50.4: one Send screen for ordinary, recipient-code and anonymous payments.
// Pure planning only (no network, no keys): what the recipient text is, which operations a payment
// needs, what it costs in total and what it reveals. The operations themselves are the v50.3 ones
// (shielded50.js, stealth_send.js); nothing here changes what the network accepts.
import { isCommittedPaymentRid, committedAddressPrefix } from "./tx.js";
import { isReceipt51, oncePrefix } from "./address51.js";
import { readStealthRid } from "./once44.js";
import { PREFIX50, MAX50, fee50, parseAddress50, selectNotes50 } from "./shielded50.js";
import { DISCLOSURE50, poolDisclosure50, isRound50, plural50, shieldWarnings50, exitWarnings50, MIN_OPS50 } from "./privacy50.js";

export const OPS504 = ["операция", "операции", "операций"];

/**
 * What the text in the recipient field is.
 * kind: "empty" | "ordinary" (lrbpq2_) | "khe" (lrbpq2_once_) | "stealth" (lrbs1_, reusable RID) | "anonymous" (lrbz50.) | "invalid".
 */
export function recipient504(text, domain) {
    const raw = typeof text === "string" ? text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "") : "";
    if (!raw) return { kind: "empty" };
    if (raw.startsWith(PREFIX50)) {
        try { parseAddress50(raw); return { kind: "anonymous", address: raw }; }
        catch (e) { return { kind: "invalid", error: (e?.message ?? "Анонимный адрес повреждён.") + " Скопируйте адрес целиком." }; }
    }
    if (raw.startsWith("lrbs1_")) {
        const rid = readStealthRid(raw, domain);
        return rid?.address ? { kind: "stealth", address: rid.address, raw: rid.raw } : { kind: "invalid", error: rid?.error };
    }
    if (raw.startsWith(oncePrefix))
        return isReceipt51(raw, domain) ? { kind: "khe", address: raw }
            : { kind: "invalid", error: "KHE-адрес повреждён или выпущен для другой сети." };
    if (raw.startsWith(committedAddressPrefix))
        return isCommittedPaymentRid(raw) ? { kind: "ordinary", address: raw }
            : { kind: "invalid", error: "Обычный адрес lrbpq2_ повреждён или неполный. Скопируйте адрес целиком." };
    return { kind: "invalid", error: "Не похоже на адрес. Адрес начинается с lrbpq2_ (обычный), lrbz50. (анонимный), lrbs1_ (многоразовый код) или lrbpq2_once_ (одно зачисление)." };
}

/** Smallest amount with at most two significant digits that is not below `micro` (see isRound50). */
export function roundUp504(micro) {
    if (!Number.isSafeInteger(micro) || micro <= 0) return null;
    if (isRound50(micro)) return micro;
    const unit = 10 ** (String(micro).length - 2);
    const r = Math.ceil(micro / unit) * unit;
    return Number.isSafeInteger(r) ? r : null;
}

/** The placeholder of finalInputs for the part that the preparatory step of a plan creates. */
export const OUT504 = "@out";
const free504 = notes => (notes ?? []).filter(n => !n.spent && n.value > 0).sort((a, b) => b.value - a.value);

/** Most that one anonymous operation can send from the current anonymous balance (two parts at most). */
export function anonymousMax504(notes, fee) {
    const f = free504(notes);
    const best = (f[0]?.value ?? 0) + (f[1]?.value ?? 0) - fee;
    return best > 0 ? best : 0;
}

/**
 * Plan of an anonymous payment of `amount` micro-LGN.
 * final: "transfer" (to an anonymous lrbz50. address) or "unshield" (out of the pool to an ordinary lrbpq2_ address).
 * The anonymous balance is used first. If two of its parts cannot cover the payment, either one merge of the two
 * largest parts makes it possible (nothing public), or a top-up from the open balance is added (public deposit).
 * The top-up is rounded up to a round amount when the open balance allows: the deposit is public, and a round
 * deposit is harder to match with the payment. The rest stays on the anonymous balance.
 * Returns { ok: true, final, steps, ops, shieldedFee, amount, fee: { ordinary, shielded, total }, fromOpen, topUp,
 * anonymousBefore, anonymousAfter, fromAnonymous }
 * or { ok: false, reason, message }.
 */
export function plan504({ final, amount, notes, openBalance, ordinaryFee, shieldedFee, round = true }) {
    if (final !== "transfer" && final !== "unshield") throw new Error("final");
    if (!Number.isSafeInteger(shieldedFee) || shieldedFee <= 0) return { ok: false, reason: "fee", message: "Комиссия анонимных операций неизвестна. Обновите страницу." };
    if (!Number.isSafeInteger(amount) || amount <= 0 || amount + shieldedFee > MAX50)
        return { ok: false, reason: "amount", message: "Укажите сумму больше нуля." };
    const f = free504(notes);
    const anonymous = f.reduce((a, n) => a + n.value, 0);
    const need = amount + shieldedFee;
    // Every shielded operation pays its fee out of the anonymous balance; the top-up deposit is an ordinary payment.
    const inputs = { final, amount, openBalance, ordinaryFee, round };
    // spends: the existing parts the payment is expected to use (their identities); a different choice at execution
    // time (another part arrived or was spent) changes what the payment reveals and needs a new confirmation.
    // finalInputs (fourth review): the parts the final step is expected to spend once the preparatory step (merge or
    // top-up) is done: existing parts by nullifier, the part that step creates as OUT504 (bound by its commitment at
    // execution, run504), with its value and height (null: new). Warnings and the binding of the final step use them.
    const done = (steps, fromOpen, topUp, spends = [], created = null) => {
        const ops = steps.length;
        const projected = created === null ? f : [...f.filter(n => !spends.includes(n)), { nf: OUT504, value: created, height: null }];
        const finalInputs = (created === null ? spends : selectNotes50(projected, need) ?? [])
            .map(n => ({ nf: n.nf, value: n.value, height: n.height ?? null }));
        const ordinary = topUp ? ordinaryFee : 0;
        const anonymousAfter = anonymous + topUp - amount - ops * shieldedFee;
        // How much each balance goes down. With a top-up the existing anonymous parts may pay a share too
        // (mixed funding); a round top-up larger than needed leaves the rest on the anonymous balance.
        // fromOpen + fromAnonymous = amount + fee.total + what stays added to the anonymous balance.
        return { ok: true, final, steps, ops, shieldedFee, amount, fromOpen, topUp, anonymousBefore: anonymous, anonymousAfter,
            fromAnonymous: Math.max(0, anonymous - anonymousAfter), inputs, spends: spends.map(n => n.nf).sort(),
            finalInputs, finalSpends: finalInputs.map(n => n.nf).sort(),
            fee: { ordinary, shielded: ops * shieldedFee, total: ordinary + ops * shieldedFee } };
    };
    // 1. One operation from the anonymous balance.
    const one = selectNotes50(f, need);
    if (one) return done([{ kind: final }], 0, 0, one);
    // 2. Enough on the anonymous balance, but in more than two parts: merge the two largest once (nothing public).
    if (f.length >= 3 && anonymous >= need + shieldedFee) {
        const merged = f[0].value + f[1].value - shieldedFee;
        if (merged >= need || merged + f[2].value >= need)
            return done([{ kind: "merge" }, { kind: final }], 0, 0, [f[0], f[1]], merged);
    }
    // 3. Top-up from the open balance, paired with the largest anonymous part (if any).
    if (!Number.isSafeInteger(ordinaryFee) || ordinaryFee < 0) return { ok: false, reason: "fee", message: "Комиссия перевода неизвестна." };
    const base = f[0]?.value ?? 0;
    const exact = need - base + shieldedFee;       // the new part is worth exact - fee = need - base
    if (!Number.isSafeInteger(openBalance))
        return { ok: false, reason: "open-unknown", message: "Анонимного баланса не хватает, а открытый баланс ещё не загружен. Нажмите «Обновить счёт»." };
    const open = openBalance;
    let topUp = round ? roundUp504(exact) : exact;
    if (topUp === null || topUp + ordinaryFee > open) topUp = exact;
    if (topUp + ordinaryFee > open)
        return { ok: false, reason: "open", need: exact + ordinaryFee, message: "Не хватает средств. Анонимного баланса (" +
            lgn(anonymous) + ") мало, а для пополнения нужно " + lgn(exact + ordinaryFee) + " на открытом балансе." };
    return done([{ kind: "shield", value: topUp }, { kind: final }], topUp + ordinaryFee, topUp, [], topUp - shieldedFee);
}

/**
 * True when two plans move the same value the same way: steps (and top-up amount), public debit and fee total.
 * The executor re-plans from a fresh scan before moving value and stops when this is false.
 */
export function same504(a, b) {
    return !!(a?.ok && b?.ok && a.final === b.final && a.amount === b.amount && a.topUp === b.topUp && a.fromOpen === b.fromOpen &&
        a.fee.total === b.fee.total && a.steps.length === b.steps.length &&
        a.steps.every((s, i) => s.kind === b.steps[i].kind && (s.value ?? null) === (b.steps[i].value ?? null)) &&
        JSON.stringify(a.spends ?? []) === JSON.stringify(b.spends ?? []) &&
        JSON.stringify(a.finalSpends ?? []) === JSON.stringify(b.finalSpends ?? []));
}

/** Plain description of a plan change, for the message that asks for a new confirmation. */
export function changed504(before, after, fmt = lgn) {
    if (!after?.ok) return "Анонимный баланс изменился после подтверждения, и перевод в прежнем виде невозможен" +
        (after?.message ? ": " + after.message : ".");
    const top = p => p.topUp ? `пополнение ${fmt(p.topUp)}` : "без пополнения";
    if (after.topUp === before.topUp && after.fee.total === before.fee.total && after.steps.length === before.steps.length)
        return "Анонимный баланс изменился после подтверждения: перевод потратил бы другие его части, а от этого зависит, что можно о нём узнать.";
    return `Анонимный баланс изменился после подтверждения: теперь ${top(after)}, комиссия ${fmt(after.fee.total)}` +
        ` (было: ${top(before)}, ${fmt(before.fee.total)}).`;
}

/**
 * Checks before the confirmation dialog of an anonymous payment; returns the reason in plain words or null.
 * contactError: the result of checkedRecipient() for a selected verified contact (it must match the recipient).
 * unresolved: kept operations whose outcome is unknown (a second payment could pay twice).
 */
export function anonymousCheck504({ target, fromRid, amount, memoBytes = 0, plan, contactSelected = false, contactError = null, unresolved = 0 }) {
    if (unresolved > 0) return "Предыдущая анонимная операция отправлена, но ещё не подтверждена. Чтобы не заплатить дважды, " +
        "дождитесь её включения в блок и нажмите «Обновить счёт».";
    if (contactSelected && contactError) return contactError + " Снимите выбор контакта или выберите другой.";
    if (target?.kind === "ordinary" && target.address === fromRid) return "Адрес получателя должен отличаться от вашего адреса.";
    if (!amount) return "Укажите сумму больше нуля, не больше 6 знаков после запятой.";
    if (target?.kind === "anonymous" && memoBytes > 39) return "Сообщение слишком длинное: не больше 39 байт (около 19 русских букв).";
    if (!plan?.ok) return plan?.message ?? "Перевод невозможен.";
    return null;
}

/**
 * The open balance is read again only if a public deposit was actually sent, and right after the top-up step
 * (before the random delay of the anonymous step), never at the completion of the anonymous step itself.
 */
export const refreshAfterJob504 = job => !!(job && job.depositSent && (job.topUpDone || !job.running));

/** Ordinary payment: amount plus the network fee from the open balance. */
export function ordinaryPlan504({ amount, openBalance, fee }) {
    if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, reason: "amount", message: "Укажите сумму больше нуля." };
    const total = amount + fee;
    return Number.isSafeInteger(openBalance) && total > openBalance
        ? { ok: false, reason: "open", message: "Недостаточно средств на открытом балансе." }
        : { ok: true, final: "pay", steps: [{ kind: "pay" }], ops: 1, shieldedFee: 0, fee: { ordinary: fee, shielded: 0, total: fee }, fromOpen: total, amount };
}

/** "0,51 LGN" (Russian decimal comma, like privacy50). */
export function lgn(micro) {
    const s = (Number(micro) / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
    return s.replace(".", ",") + " LGN";
}

/** Number of network operations of a plan; a top-up is two (the public deposit and the shielded operation). */
export const operations504 = plan => plan.steps.length + (plan.steps.some(s => s.kind === "shield") ? 1 : 0);

/** One line about the fee for the form: "Комиссия 0,002349 LGN (3 операции)". */
export function feeLine504(plan, fmt = lgn) {
    const n = operations504(plan);
    return `Комиссия ${fmt(plan.fee.total)}` + (n > 1 ? ` (${n} ${plural50(n, OPS504)})` : "");
}

/** Every fee of the plan in plain words, for "подробнее". */
export function feeParts504(plan, fmt = lgn) {
    const parts = [], f = plan.shieldedFee;
    for (const s of plan.steps) {
        if (s.kind === "shield") {
            parts.push(`перевод ${fmt(s.value)} с открытого баланса в анонимный пул: ${fmt(plan.fee.ordinary)}`);
            parts.push(`зачисление на анонимный баланс: ${fmt(f)}`);
        }
        if (s.kind === "merge") parts.push(`объединение частей анонимного баланса: ${fmt(f)}`);
        if (s.kind === "transfer") parts.push(`анонимный перевод: ${fmt(f)}`);
        if (s.kind === "unshield") parts.push(`перевод из анонимного пула на обычный адрес: ${fmt(f)}`);
        if (s.kind === "pay") parts.push(`обычный перевод: ${fmt(plan.fee.ordinary)}`);
    }
    return parts;
}

/**
 * What an anonymous payment may reveal: one short line (or null) and the full list for "подробнее".
 * - top-up: the public deposit identifies the funding address, even when the next operation is delayed;
 * - unshield: the amount and recipient are public;
 * - transfer: the amount and addresses are hidden in the transfer itself, not at the boundaries.
 */
export function privacy504(plan, { state, height, notes, recipient, mainAddress, delay = false } = {}) {
    if (!plan?.ok) return { line: null, visible: null, details: [], linkable: false };
    const details = [];
    const topUp = plan.steps.find(s => s.kind === "shield");
    if (topUp) {
        details.push("Время пополнения и следующей операции видно в блокчейне. По ним можно предположить связь между операциями.");
        for (const w of shieldWarnings50({ state, amount: topUp.value })) if (!details.includes(w)) details.push(w);
        details.push("Даже если пополнить баланс заранее, связь пополнения с открытым адресом сохранится.");
    }
    if (plan.final === "unshield") {
        // The recipient is someone else's ordinary address: the line above already says it is public, so the
        // generic "recipient is visible" item of exitWarnings50 is left out (fresh: true); the main-address check stays.
        // fourth review: the parts the withdrawal itself will spend, the part a top-up or merge creates included
        // (its age is zero: it is created right before the withdrawal).
        const spends = (plan.finalInputs ?? selectNotes50(free504(notes), plan.amount + plan.shieldedFee) ?? [])
            .map(n => ({ value: n.value, height: n.height ?? height }));
        for (const w of exitWarnings50({ state, height, spends, amount: plan.amount,
            recipient, mainAddress, fresh: true, fee: plan.shieldedFee })) if (!details.includes(w)) details.push(w);
    } else if (!topUp) {
        const ops = Number(state?.ops);
        if (Number.isSafeInteger(ops) && ops < MIN_OPS50)
            details.push(`В анонимном пуле пока ${ops} ${plural50(ops, OPS504)}. Сумма и получатель перевода всё равно не видны, ` +
                "но при выводе из пула сопоставить вход и выход проще, пока участников мало.");
    }
    // linkable refers to the public top-up, not to an inferred link to the subsequent payment.
    const linkable = !!topUp;
    const visible = poolDisclosure50(plan.final);
    const line = !topUp ? null : poolDisclosure50("shield") + (delay
        ? " Задержка на 1–15 минут не скрывает эту связь."
        : " Следующую операцию можно сопоставить с пополнением по времени.");
    return { line, visible, details, linkable };
}

/** Plain sentence about what a payment to this kind of recipient shows publicly. */
export function visibility504(kind, anonymous) {
    if (kind === "anonymous") return DISCLOSURE50.transfer;
    if (kind === "khe") return "Публичный перевод на KHE-адрес lrbpq2_once_. Оба адреса и сумма видны в блоке. Допускается одно зачисление.";
    if (kind === "stealth") return DISCLOSURE50.stealth + " Этот браузер блокирует повторную отправку по коду. Попросите новый RID.";
    if (kind === "ordinary") return anonymous ? DISCLOSURE50.unshield : DISCLOSURE50.ordinary;
    return "Вставьте адрес получателя: обычный (lrbpq2_…), анонимный (lrbz50.…), многоразовый код (lrbs1_…) или KHE (lrbpq2_once_…, одно зачисление).";
}

export { fee50 };

// A pool-only instruction cannot acquire a public debit when the balance changes.
// A public instruction is scoped to the precise quote displayed to the user.
// No approval is persisted or reused after restart.
export function confirmedFunding504({ plan, approvedPublicDebit = 0, pay }) {
    const refuse = () => { throw Object.assign(new Error(
        "Публичное пополнение не подтверждено для этой суммы. Проверьте баланс и комиссию заново."
    ), { outcome: "not-sent" }); };
    if (!plan?.ok || !Array.isArray(plan.steps) || !Number.isSafeInteger(approvedPublicDebit)
        || approvedPublicDebit < 0 || approvedPublicDebit !== plan.fromOpen) refuse();
    const { topUp, fromOpen, fee } = plan;
    if (approvedPublicDebit === 0) {
        if (topUp !== 0 || fee?.ordinary !== 0 || plan.steps.some(s => s.kind === "shield") || pay != null) refuse();
        return null;
    }
    if (!Number.isSafeInteger(topUp) || topUp <= 0 || !Number.isSafeInteger(fee?.ordinary) || fee.ordinary < 0 ||
        fromOpen !== topUp + fee.ordinary || plan.steps.length !== 2 || plan.steps[0]?.kind !== "shield" ||
        plan.steps[0].value !== topUp || plan.steps[1]?.kind !== plan.final ||
        !["transfer","unshield"].includes(plan.final) || typeof pay !== "function") refuse();
    let used = false;
    return (deposit, due, context) => {
        if (used || typeof due !== "bigint" || due <= 0n || due > BigInt(topUp)) refuse();
        used = true;
        return pay(deposit, due, context);
    };
}
