// Testnet D v50.4: carries out anonymous operations with the v50.3 primitives (shielded50.js), for the Send screen
// (run504: a plan of send504.js) and the "Анонимный баланс" screen (one504, retry504: a single operation).
//
// Rules (after four reviews):
//  - one writer: only the tab holding the browser-wide lock changes anonymous state (anon504_lock.js); v50.4 keeps
//    its operations in its own store (store504.js), the v50.3 key is only read;
//  - one operation: the random delay comes before the scan and the proof; parts of kept operations are left out;
//    the plan (and the parts the final step spends, the part a preparatory step creates bound by its commitment) is
//    checked again before value moves and after the delay; the session is checked before every submission; the
//    deposit of a shield is paid once, right after it is built (one reservation per deposit: reserved ->
//    dispatched(tx) -> refused (the payment was refused or its receipt says it can no longer be included) | paid
//    (its receipt is final)), never by a retry; a new top-up while an earlier deposit is outstanding needs the
//    user's explicit acknowledgement;
//  - kept records are released only when the chain shows the operation's own commitments as a complete consistent
//    pair (included); when they expired (more than 987 s (node queue) + 30 min after the last possible submission,
//    and both nullifiers absent from a full pool snapshot taken after a finalized head read after that moment: no
//    request about a particular nullifier is ever made for this); or when the user, shown the evidence (a nullifier
//    spent at a finalized height by a leaf pair that is not the operation's own, past its window), marks a conflict;
//    a read-only copy is archived, nothing is ever sent again automatically;
//  - v50.3 records are never taken over: they block outgoing payments only of the wallet whose parts they spend
//    (or, before a scan shows that, with a message), with the time the block lifts; a v50.3 shield of this wallet can
//    be resubmitted exactly as stored (never paid).
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import {
    scan50, prepareShield50, prepareMerge50, prepareTransfer50, prepareUnshield50, buildable50, selectNotes50,
    submit50, settle50, status50, call50, open50,
} from "./shielded50.js";
import {
    load504, ops504, remember504, mark504, forget504, archive504, archived504, legacyRecords50, legacyState504,
    observeLegacy504, markLegacy504, KEEP504,
} from "./store504.js";
import { randomDelay50, wait50, keepExit50, relabelExits50, exits50 } from "./privacy50.js";
import { paymentOutcomeUnknown, paymentReceipt, poolProfileMatches, confirmPoolRoute } from "./payment_policy.js";
import { asU64 } from "./uint.js";
import { lgn, plan504, same504, changed504, OUT504 } from "./send504.js";
import { writer504, OTHER_TAB504 } from "./anon504_lock.js";

const WORDS = {
    shield: ["готовим пополнение анонимного баланса…", "узел проверяет пополнение…", "ждём включения пополнения в блок…"],
    merge: ["объединяем части анонимного баланса…", "узел проверяет объединение…", "ждём включения объединения в блок…"],
    transfer: ["готовим анонимный перевод…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
    unshield: ["готовим перевод из анонимного баланса…", "узел проверяет перевод…", "ждём включения перевода в блок…"],
};
const OUTGOING = new Set(["transfer", "unshield"]);
/** Node queues drop an operation after 987 s; 30 more minutes cover clocks and late blocks. */
export const EXPIRY504 = (987 + 30 * 60) * 1000;

const fail = (outcome, message, extra = {}) => Object.assign(new Error(message), { outcome, ...extra });
const notSent = m => fail("not-sent", m);
const dot = m => String(m ?? "").replace(/\.?$/, ".");
const clock = t => new Date(t).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
const writerOnly = () => { if (!writer504()) throw notSent(OTHER_TAB504); };
const fresh504 = async () => { try { await load504(); } catch (e) { throw notSent(e?.message ?? "Хранилище браузера недоступно."); } };

/**
 * Kept operations belong to one wallet on one network: "<network domain>:<hash of the wallet's anonymous address>".
 * Another wallet in the same browser never sees, spends around, or pays for them.
 */
export function scope504(keys) {
    return keys.domain + ":" + bytesToHex(sha256(utf8ToBytes("LOGOS/TestnetD/pending504/v1\0" + keys.address))).slice(0, 32);
}

/** This wallet's kept operations (v50.4 store). */
export const pending504 = scope => ops504(scope);

/**
 * The last moment a kept operation may have been submitted. Own: its last submission (or creation). v50.3: the
 * latest of its creation, the first time v50.4 saw this exact record (a rewrite by a v50.3 tab is a new record) and
 * a resubmission by v50.4; not yet seen by the writer: now.
 */
export function lastSubmit504(p, now = Date.now()) {
    if (!p.legacy) return p.lastSubmitAt ?? p.at ?? 0;
    const s = p.seen ?? legacyState504(p.hash);
    return Math.max(p.at ?? 0, s?.firstSeenBy504At ?? now, s?.lastSubmitAt ?? 0);
}
/** When a kept record may expire: its last possible submission plus EXPIRY504. */
export const expiresAt504 = (p, now = Date.now()) => lastSubmit504(p, now) + EXPIRY504;

/** v50.3 records of this network that v50.4 has not resolved: read-only, never adopted. */
export function legacy504(domain) {
    return legacyRecords50(domain).map(p => ({ ...p, legacy: true, seen: legacyState504(p.hash) })).filter(p => !p.seen?.resolved);
}

/**
 * Whose a v50.3 record is, judged from a complete scan of this wallet: "mine" when it spends a part of this wallet,
 * "other" when it spends none (every part of this wallet is in the scan), "unknown" without a scan.
 */
export function owner504(p, view) {
    if (!Array.isArray(view?.notes)) return "unknown";
    const mine = new Set(view.notes.map(n => n.nf));
    return p.op.nf.some(nf => mine.has(nf)) ? "mine" : "other";
}

/** Notes a kept (not yet included) operation already spends, own or v50.3: never plan with them twice. */
export function reserved504(scope, domain = scope.split(":")[0]) {
    return new Set([...ops504(scope), ...legacy504(domain)].flatMap(p => p?.op?.nf ?? []));
}

/** The view without parts that a kept operation already spends. */
export function usable504(view, reserved) {
    if (!view) return view;
    const notes = view.notes.map(n => reserved?.has(n.nf) && !n.spent ? { ...n, spent: true, reserved: true } : n);
    return { ...view, notes, balance: notes.filter(n => !n.spent).reduce((a, n) => a + n.value, 0) };
}

/** What both screens may spend: the view without the parts of kept operations. */
export const spendable504 = (view, scope) => usable504(view, reserved504(scope));

/**
 * Kept outgoing operations that may still be included and block this wallet: its own sent ones, and v50.3 ones that
 * spend its parts (or whose owner a scan has not shown yet). Shields move money to the wallet itself and never block.
 */
export function unresolved504(scope, view = null, domain = scope.split(":")[0]) {
    return [...ops504(scope).filter(p => p.kind !== "shield" && p.sent),
        ...legacy504(domain).filter(p => p.kind !== "shield").map(p => ({ ...p, owner: owner504(p, view) })).filter(p => p.owner !== "other")];
}

/** The reason no new outgoing anonymous payment may be built now (with the time the block lifts), or null. */
export function guard504(scope, view = null, domain = scope.split(":")[0]) {
    const list = unresolved504(scope, view, domain);
    if (!list.length) return null;
    const until = clock(Math.max(...list.map(p => expiresAt504(p))));
    if (list.some(p => p.legacy && p.owner === "unknown"))
        return "В этом браузере есть анонимная операция, сохранённая прежней версией кошелька. Чья она, станет ясно после " +
            "проверки анонимного баланса; до этого анонимные переводы заблокированы. Нажмите «Обновить».";
    return list.some(p => p.legacy)
        ? "Анонимная операция, сохранённая прежней версией кошелька, тратит части вашего анонимного баланса и ещё может быть " +
          `включена в блок. Чтобы не заплатить дважды, анонимные переводы заблокированы примерно до ${until} (позже, если узел ` +
          "не ответит). Если её части уже потратила другая операция, это можно отметить на экране «Анонимный баланс»."
        : "Предыдущая анонимная операция отправлена, но ещё не подтверждена. Чтобы не заплатить дважды, дождитесь её включения " +
          `в блок; если она не будет включена, блокировка снимется примерно в ${until}.`;
}

/** This wallet's top-ups whose deposit payment was sent (or is final) and that are not yet on the anonymous balance. */
export const outstanding504 = scope => ops504(scope).filter(p => p.kind === "shield" && ["dispatched", "paid"].includes(p.dep?.state));
export const OUTSTANDING504 = "Предыдущее пополнение оплачено с открытого баланса (платёж депозита отправлен), но ещё не " +
    "зачислено на анонимный баланс. Новое пополнение спишет средства ещё раз. Ничего не отправлено: если вы понимаете это, " +
    "подтвердите новое пополнение отдельно.";

/**
 * A full pool snapshot for decisions about kept records: a finalized head read first (headAt: the moment before
 * that read), then the whole pool (scan50). No request names a particular nullifier.
 */
export async function scan504(chain, keys, onProgress, head = null) {
    const headAt = head ? (head.readAt ?? Date.now()) : Date.now();
    const h = head ?? await chain.head();
    if (!poolProfileMatches(chain, h, keys?.domain))
        throw notSent("Узел не подтвердил сеть кошелька. Обновите данные.");
    const view = await scan50(chain, keys, onProgress, h);
    return Object.assign(view, { headAt, finalized: Number.isSafeInteger(h?.finalized) ? h.finalized : null });
}

/** True when the snapshot shows the record past its window: a finalized head read after its last possible submission. */
const past504 = (p, view) => Number.isSafeInteger(view?.finalized) && Number.isSafeInteger(view?.headAt) && view.headAt > expiresAt504(p, view.headAt);

/**
 * The public receipt of a shield's deposit payment (its stored txid), as the Send screen reads one (paymentReceipt).
 * expired or rejected: it can no longer be included -> dep "refused"; finalized -> dep "paid"; anything else: as is.
 */
async function depositCheck504(chain, scope, p) {
    const tx = p.dep?.tx;
    if (!tx || typeof chain?.txStatus !== "function" || !["dispatched", "paid"].includes(p.dep?.state)) return p;
    let r;
    try { r = paymentReceipt(tx, scope.split(":")[0], await chain.txStatus(tx), await chain.head()); }
    catch { return p; }
    const dep = r.state === "expired" || r.state === "rejected" ? { ...p.dep, state: "refused", receipt: r.state }
        : r.state === "finalized" ? { ...p.dep, state: "paid", height: r.height } : null;
    if (!dep || (dep.state === p.dep.state && dep.height === p.dep.height)) return p;
    return (await mark504(scope, p.op.nf[0], { dep })) ?? { ...p, dep };
}

/**
 * Matches the kept records (own and v50.3) with a full snapshot (scan504). Writer only.
 *  - included (own consistent pair): released (a fresh exit account is added to the exit list first) -> done;
 *  - absent (neither nullifier in the snapshot) and past the window: archived and released -> expired; a shield whose
 *    deposit was sent waits (the deposit may sit at its address) until its receipt says it can no longer be included
 *    (read by txid, only past the window); a v50.3 shield never expires (it can be resubmitted);
 *  - everything else stays (unknown, or still inside its window).
 */
export async function reconcile504(scope, view, { chain = null } = {}) {
    writerOnly();
    await fresh504();
    const domain = scope.split(":")[0], done = [], expired = [];
    if (!view?.ops) return { done, expired };
    await observeLegacy504(domain);
    for (const p of ops504(scope)) {
        const s = status50(view, p.op);
        if (s.state === "included") {
            if (p.exit) keepExit50({ ...p.exit, height: s.height, at: Date.now() });
            await forget504(scope, p.op.nf[0]);
            done.push({ ...p, height: s.height });
            continue;
        }
        if (s.state !== "absent" || !past504(p, view)) continue;
        const q = p.kind === "shield" && chain ? await depositCheck504(chain, scope, p) : p;
        if (q.kind === "shield" && ["dispatched", "paid"].includes(q.dep?.state)) continue;
        await archive504(scope, q, "expired");
        expired.push(q);
    }
    for (const p of legacy504(domain)) {
        const s = status50(view, p.op);
        if (s.state === "included") {
            await markLegacy504(p.hash, { resolved: { state: "included", height: s.height, at: Date.now() } });
            done.push({ ...p, height: s.height });
            continue;
        }
        if (p.kind === "shield" || s.state !== "absent" || !past504(p, view)) continue;
        await archive504(domain, p, "expired", null, { legacyHash: p.hash });
        expired.push(p);
    }
    return { done, expired };
}

/**
 * The evidence that a kept operation can never be included, or null: one of its nullifiers is carried, at a height the
 * snapshot's finalized head covers, only by leaves that are not this operation's own commitments, and the record is
 * past its window. Shown to the user, who decides (markConflict504); never acted on automatically.
 */
export function conflict504(p, view) {
    if (!view?.byNf || !past504(p, view)) return null;
    for (const nf of p.op.nf) {
        const leaves = view.byNf.get(nf) ?? [];
        if (!leaves.length) continue;
        if (leaves.some(l => p.op.cm.includes(l.cm))) return null;
        const height = Math.min(...leaves.map(l => l.height));
        if (!(height <= view.finalized)) continue;
        return { nf, height, finalized: view.finalized, leaves: leaves.map(l => ({ index: l.index, cm: l.cm })), checkedAt: view.headAt };
    }
    return null;
}

/**
 * The user confirmed a conflict (writer only): the evidence is computed again from the given snapshot; the record is
 * archived read-only as "конфликт (подтверждено пользователем)" and released. Own record: { nf }; v50.3: { hash }.
 */
export async function markConflict504(scope, { nf = null, hash = null }, view) {
    writerOnly();
    await fresh504();
    const domain = scope.split(":")[0];
    const p = hash ? legacy504(domain).find(x => x.hash === hash) : ops504(scope).find(x => x.op.nf[0] === nf);
    if (!p) return { state: "gone", message: "Эта операция уже обработана." };
    const evidence = conflict504(p, view);
    if (!evidence) throw notSent("Последняя проверка блокчейна не подтверждает конфликт. Ничего не изменено.");
    if (p.legacy) await archive504(domain, p, "conflict", evidence, { legacyHash: p.hash });
    else await archive504(scope, p, "conflict", evidence);
    return { state: "conflict", record: p, evidence, message: "Операция отмечена как конфликт и больше не блокирует переводы." };
}

/**
 * The part of a shield's deposit still to pay from a fresh "queued" answer that states the deposit balance:
 * 0 <= due <= the confirmed amount (pub_in). Anything else is refused: nothing is paid.
 */
export function due504(op, answer) {
    if (answer?.status !== "queued") throw notSent("Узел не поставил пополнение в очередь. Средства не списаны.");
    let have, want;
    try { have = asU64(answer.deposit_balance); want = asU64(op?.pub_in); }
    catch { throw notSent("Узел сообщил неверный баланс депозита. Пополнение не оплачено, средства не списаны."); }
    if (want <= 0n) throw notSent("Пополнение без суммы. Средства не списаны.");
    return have >= want ? 0n : want - have;
}

/** One durable reservation per deposit address of this wallet, shared by all tabs: true for the first caller only. */
export function reserveDeposit504(scope, deposit) {
    const key = bytesToHex(sha256(utf8ToBytes(`LOGOS/TestnetD/deposit504/v2\0${scope}\0${deposit}`)));
    const failure = () => notSent("Не удалось сохранить отметку о платеже депозита. Средства не списаны.");
    return new Promise((resolve, reject) => {
        let open;
        try { open = indexedDB.open("logos-shielded504-deposits", 2); } catch { reject(failure()); return; }
        open.onupgradeneeded = () => { if (!open.result.objectStoreNames.contains("paid")) open.result.createObjectStore("paid"); };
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
 * Pays the deposit of the shield just built (executor only): reserved -> dispatched(tx), saved before the payment
 * reaches the transport -> refused (a definitive refusal: paymentOutcomeUnknown is false) | unknown (no answer).
 * The amount is the one computed from the fresh answer and never more than the confirmed one.
 */
async function payDeposit504({ scope, nf, deposit, pubIn, due, pay, onDeposit, stillCurrent }) {
    if (!(typeof due === "bigint" && due > 0n && due <= BigInt(pubIn))) throw notSent("Сумма депозита не совпала с подтверждённой. Средства не списаны.");
    if (!await reserveDeposit504(scope, deposit)) throw notSent("Этот депозит уже оплачивается. Второй раз платить не нужно.");
    await mark504(scope, nf, { dep: { state: "reserved" } });
    if (!stillCurrent()) throw notSent("Сеанс изменился. Пополнение не оплачено, средства не списаны.");
    let tx = null;
    try {
        await pay(deposit, due, { onDispatch: async id => {
            await mark504(scope, nf, { dep: { state: "dispatched", tx: id } });
            tx = id;
            onDeposit(id);
        } });
    } catch (e) {
        if (!tx) throw notSent("Пополнение не оплачено: " + dot(e?.message ?? e) + " Средства не списаны.");
        if (!paymentOutcomeUnknown(e)) {
            await mark504(scope, nf, { dep: { state: "refused", tx } }).catch(() => {});
            throw notSent("Узел отклонил платёж депозита: " + dot(e?.message ?? e) + " Средства не списаны.");
        }
        throw fail("unknown", "Платёж депозита отправлен, но ответ не получен: " + dot(e?.message ?? e) +
            " Второй раз не платите: результат проверяется по идентификатору платежа.");
    }
}

/** True for a job whose result is final and has been shown (only then may it be cleared or replaced). */
export const terminal504 = job => !job || (!job.running && job.outcome !== "unknown");

/**
 * The job of the Send screen after a fresh scan (pure): an operation whose outcome was unknown is settled by the
 * chain (included: done, or the top-up done and the transfer not sent), by its expiry or by a conflict the user
 * confirmed (not sent).
 */
export function settleJob504(job, view, expired = [], fmt = lgn, conflicts = []) {
    const w = job?.await;
    if (!job || job.running || job.outcome !== "unknown" || !w?.op) return job;
    if (expired.some(nf => nf === w.op.nf[0])) return { ...job, outcome: "not-sent", await: null,
        error: "Операция не была включена в блок и истекла: она больше не будет отправлена. Перевод можно отправить заново." };
    if (conflicts.some(nf => nf === w.op.nf[0])) return { ...job, outcome: "not-sent", await: null,
        error: "Операция не была включена: её части потратила другая операция (конфликт подтверждён вами). Перевод можно отправить заново." };
    if (!view) return job;
    const s = status50(view, w.op);
    if (s.state !== "included") return job;
    const heights = [...(job.heights ?? []), s.height];
    if (w.step === job.of) return { ...job, outcome: "done", error: "", await: null, heights, done: { heights, at: Date.now(), late: true } };
    return { ...job, outcome: "not-sent", await: null, heights, error: `Пополнение выполнено (блок ${s.height})` +
        (job.plan?.topUp ? `: ${fmt(job.plan.topUp - job.plan.shieldedFee)} на анонимном балансе` : "") + ". Перевод не отправлен, его можно отправить заново." };
}

async function scanAgain(chain, keys, tries = 3) {
    let last;
    for (let i = 0; i < tries; i++) {
        try { return await scan504(chain, keys); } catch (e) { last = e; await new Promise(r => setTimeout(r, 300 * (i + 1))); }
    }
    throw last;
}

/** The parts a payment of `amount` would spend now (sorted identities), or null. */
export function selection504(view, amount) {
    const s = selectNotes50(view.notes, amount + view.fee);
    return s ? s.map(n => n.nf).sort() : null;
}

/**
 * The parts the final step of a plan would spend on this view, named as in plan.finalSpends: existing parts by
 * nullifier, the part the preparatory step created (its first output, commitment `out`) as OUT504.
 */
export function finalSelection504(view, amount, out) {
    const s = selectNotes50(view.notes, amount + view.fee);
    return s ? s.map(n => (out && n.cm === out ? OUT504 : n.nf)).sort() : null;
}

/**
 * One anonymous operation (writer only). build(view) builds it on the given (spendable) view; check(view), optional,
 * throws (nothing sent) when it should not go ahead. pay(deposit, amount, { onDispatch }) pays a shield's deposit.
 * extra is kept with the operation (exit: the fresh one-time account of a withdrawal). onSent(op): the operation may
 * reach the node from now on. view: the caller's latest snapshot (the owner of v50.3 records before the delay).
 * ackOutstanding: the user acknowledged an outstanding deposit (a new top-up debits again). Returns { height, view, built }.
 */
export async function one504({ chain, keys, kind, build, check = null, pay = null, delay = false, delayMs = randomDelay50,
    stillCurrent = () => true, say = () => {}, onDeposit = () => {}, onSent = () => {}, extra = {}, settleOptions = {},
    unknownWaitMs = 120_000, view: before = null, ackOutstanding = false }) {
    if (!WORDS[kind]) throw notSent("Неизвестная операция.");
    writerOnly();
    await fresh504();
    const scope = scope504(keys);
    const live = () => { if (!stillCurrent()) throw notSent("Сеанс изменился. Операция не отправлена."); };
    const guard = v => {
        const g = OUTGOING.has(kind) && guard504(scope, v);
        if (g) throw notSent(g);
        if (kind === "shield" && !ackOutstanding && outstanding504(scope).length) throw notSent(OUTSTANDING504);
    };
    guard(before);
    if (delay) {
        await wait50(delayMs(), { stillCurrent, onTick: sec => say(
            `случайная задержка: операция будет подготовлена и отправлена через ${sec} с. Не закрывайте вкладку.`) })
            .catch(e => { throw notSent(e?.message ?? "Операция не отправлена."); });
    }
    let built;
    try {
        live();
        say("проверяем анонимный баланс…");
        await fresh504();
        const full = await scan504(chain, keys);
        const view = spendable504(full, scope);
        const why = buildable50(view);
        if (why) throw notSent(why);
        if (before?.fee !== undefined && before.fee !== view.fee)
            throw notSent("Комиссия изменилась. Подтвердите операцию заново.");
        guard(full);
        if (check) check(view);
        live();
        say(WORDS[kind][0]);
        built = await build(view);
        live();
        await confirmPoolRoute(chain, keys.domain, view.format);
        live();
        await remember504(scope, built, extra);
    } catch (e) {
        throw e?.outcome ? e : notSent(e?.message ?? "Операция не подготовлена.");
    }
    const nf = built.op.nf[0];
    if (!stillCurrent()) { await forget504(scope, nf).catch(() => {}); throw notSent("Сеанс изменился. Операция не отправлена."); }
    // From here on the operation may reach the node (saved first: a failure to save sends nothing).
    try { await mark504(scope, nf, { sent: true, lastSubmitAt: Date.now() }); }
    catch (e) { await forget504(scope, nf).catch(() => {}); throw notSent(e?.message ?? "Операция не сохранена. Ничего не отправлено."); }
    onSent(built.op);
    say(WORDS[kind][1]);
    let answer = null, uncertain = null;
    try {
        answer = await submit50(chain, built);
    } catch (e) {
        if (e?.outcome === "rejected") { await forget504(scope, nf).catch(() => {}); throw notSent(dot(e.message) + " Средства не списаны."); }
        uncertain = e;
    }
    if (!uncertain && kind === "shield" && answer.status === "queued") {
        const due = due504(built.op, answer);
        if (due > 0n) {
            say(`переводим ${lgn(Number(due))} с открытого баланса в анонимный пул…`);
            try { await payDeposit504({ scope, nf, deposit: built.deposit, pubIn: built.op.pub_in, due, pay, onDeposit, stillCurrent }); }
            catch (e) { if (e?.outcome === "not-sent") throw e; uncertain = e; }
        }
    }
    say(WORDS[kind][2]);
    let height;
    try {
        height = await settle50(chain, built, { stillCurrent, ...settleOptions, ...(uncertain ? { timeoutMs: unknownWaitMs } : {}),
            onResubmit: () => mark504(scope, nf, { lastSubmitAt: Date.now() }) });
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
        await forget504(scope, nf).catch(() => {});
        return { height: s.height, view, built };
    }
    throw fail("unknown", s.state === "unknown"
        ? "Части баланса этой операции отмечены как потраченные, но саму операцию в блокчейне подтвердить не удалось."
        : "Узел отметил операцию, но в блокчейне её пока нет.", { view });
}

/** What a retry may say about a shield whose deposit is still due (never "paid" without a final receipt). */
async function dueState504(chain, scope, rec) {
    const p = await depositCheck504(chain, scope, rec);
    if (p.dep?.state === "paid") return { state: "waiting", message: `Платёж депозита подтверждён (блок ${p.dep.height}), но узел его ` +
        "ещё не учёл. Второй раз платить не нужно; проверьте позже." };
    if (p.dep?.state === "dispatched") return { state: "waiting", message: "Платёж депозита отправлен, но ещё не подтверждён. " +
        "Второй раз платить не нужно: результат проверяется по идентификатору платежа; проверьте позже." };
    if (p.dep?.state === "refused") return { state: "unpaid", message: "Платёж депозита не прошёл: средства не списаны. " +
        "Это пополнение истечёт само; при необходимости сделайте новое." };
    return { state: "unpaid", message: "Пополнение не оплачено. Отсюда оно не оплачивается: при необходимости сделайте новое " +
        "пополнение, а это истечёт само." };
}

/**
 * Retry of a kept operation from the "Анонимный баланс" screen (writer only): the same operation is submitted again
 * (the expiry clock restarts); a refusal of this resubmission never deletes the record (an earlier submission may
 * still be included); "spent" is checked against the chain; a shield's deposit is never paid here.
 * Returns { state: "gone" | "rejected" | "unknown" | "unpaid" | "waiting" | "included" | "pending", message, view }.
 */
export async function retry504({ chain, keys, nf, stillCurrent = () => true, settleOptions = {} }) {
    writerOnly();
    await fresh504();
    const scope = scope504(keys);
    const rec = ops504(scope).find(p => p.op.nf[0] === nf);
    if (!rec) return { state: "gone", message: "Эта операция уже обработана." };
    if (!stillCurrent()) throw notSent("Сеанс изменился. Ничего не отправлено.");
    // A prior dispatch may still settle. A refused retry must leave it in storage.
    await confirmPoolRoute(chain, keys.domain);
    if (!stillCurrent()) throw notSent("Сеанс изменился. Ничего не отправлено.");
    await mark504(scope, nf, { sent: true, lastSubmitAt: Date.now() });
    let answer;
    try { answer = await submit50(chain, rec); }
    catch (e) {
        return { state: e?.outcome === "rejected" ? "rejected" : "unknown", message: (e?.outcome === "rejected"
            ? "Узел не принял повторную отправку. Прежняя отправка ещё может быть включена: операция остаётся в списке. "
            : "Ответ узла не получен. ") + dot(e?.message) };
    }
    if (rec.kind === "shield" && answer.status === "queued") {
        let due;
        try { due = due504(rec.op, answer); } catch (e) { return { state: "unknown", message: e.message }; }
        if (due > 0n) return dueState504(chain, scope, ops504(scope).find(p => p.op.nf[0] === nf) ?? rec);
    }
    if (!stillCurrent()) throw notSent("Сеанс изменился.");
    try {
        await settle50(chain, rec, { stillCurrent, timeoutMs: 120_000, ...settleOptions,
            onResubmit: () => mark504(scope, nf, { lastSubmitAt: Date.now() }) });
    } catch { return { state: "pending", message: "Операция снова в очереди узла; включение ещё не подтверждено." }; }
    const view = await scanAgain(chain, keys);
    const r = await reconcile504(scope, view, { chain });
    return r.done.some(p => p.op.nf[0] === nf)
        ? { state: "included", message: "Операция включена в блок.", view, reconciled: r }
        : { state: "unknown", message: "Операцию не удалось подтвердить по блокчейну; она остаётся в списке.", view, reconciled: r };
}

/**
 * True when a v50.3 shield belongs to this wallet: the statement code accepts the stored proof and derives the
 * stored deposit address from it, and its new part opens with this wallet's keys under this wallet's spending key.
 */
export async function legacyShieldMine504(keys, rec) {
    try {
        if (rec?.kind !== "shield" || typeof rec.deposit !== "string") return false;
        const network = keys.domain;
        const v = await call50(7, { network, op: rec.op });
        if (!v?.ok || v.deposit !== rec.deposit) return false;
        const n = await open50(keys, rec.op.enc[0], rec.op.cm[0], network);
        if (!n) return false;
        const c = await call50(2, { network, sk: keys.sk, value: n.value, rcm: n.rcm, nf: rec.op.nf, j: 0, cm: rec.op.cm[0] });
        return !!c?.ok;
    } catch { return false; }
}

/**
 * "Повторить отправку скрытия" (writer only): resubmits the exact stored proof of a v50.3 shield of this wallet
 * (legacyShieldMine504). Never pays, never adopts the record; only its last submission time is noted (v50.4 store).
 * Returns { state: "gone" | "rejected" | "unknown" | "unpaid" | "pending" | "included", message, view }.
 */
export async function resubmitLegacy504({ chain, keys, hash, stillCurrent = () => true, settleOptions = {} }) {
    writerOnly();
    await fresh504();
    const rec = legacy504(keys.domain).find(p => p.hash === hash);
    if (!rec) return { state: "gone", message: "Эта операция уже обработана." };
    if (rec.kind !== "shield") throw notSent("Повторно отправить можно только пополнение. Ничего не отправлено.");
    if (!await legacyShieldMine504(keys, rec))
        throw notSent("Это пополнение не принадлежит этому кошельку или повреждено: повторная отправка недоступна. Ничего не отправлено.");
    if (!stillCurrent()) throw notSent("Сеанс изменился. Ничего не отправлено.");
    // A prior dispatch may still settle. A refused retry must leave it in storage.
    await confirmPoolRoute(chain, keys.domain);
    if (!stillCurrent()) throw notSent("Сеанс изменился. Ничего не отправлено.");
    await markLegacy504(hash, { lastSubmitAt: Date.now() });
    let answer;
    try { answer = await submit50(chain, rec); }
    catch (e) {
        return { state: e?.outcome === "rejected" ? "rejected" : "unknown", message: (e?.outcome === "rejected"
            ? "Узел не принял повторную отправку. " : "Ответ узла не получен. ") + dot(e?.message) };
    }
    if (answer.status === "queued") {
        let due;
        try { due = due504(rec.op, answer); } catch (e) { return { state: "unknown", message: e.message }; }
        if (due > 0n) return { state: "unpaid", message: `Узел снова поставил пополнение в очередь, но на адрес депозита ещё не ` +
            `поступило ${lgn(Number(due))}. Отсюда депозит не оплачивается, ничего не списано.` };
    }
    if (!stillCurrent()) throw notSent("Сеанс изменился.");
    try {
        await settle50(chain, rec, { stillCurrent, timeoutMs: 120_000, ...settleOptions,
            onResubmit: () => markLegacy504(hash, { lastSubmitAt: Date.now() }) });
    } catch { return { state: "pending", message: "Пополнение снова в очереди узла; зачисление ещё не подтверждено." }; }
    const view = await scanAgain(chain, keys);
    const r = await reconcile504(scope504(keys), view, { chain });
    return r.done.some(p => p.hash === hash)
        ? { state: "included", message: "Пополнение зачислено на анонимный баланс.", view, reconciled: r }
        : { state: "unknown", message: "Зачисление не удалось подтвердить по блокчейну; пополнение остаётся в списке.", view, reconciled: r };
}

/**
 * run504({ chain, keys, plan, to, memo, pay, delay, stillCurrent, onProgress, onDeposit, onSent, onStepDone, view,
 * ackOutstanding, ... }) Writer only. The plan is computed again from a fresh scan before any value moves (same504:
 * steps, amounts, fees, the parts it spends and the parts its final step will spend). After a preparatory step (top-up
 * or merge) the final step may spend only the confirmed parts plus the part that step created (by its commitment):
 * checked right after that step and again after the random delay; anything else needs a new confirmation.
 */
export async function run504({ chain, keys, plan, to, memo = "", pay, delay = false, stillCurrent = () => true,
    onProgress = () => {}, onDeposit = () => {}, onSent = () => {}, onStepDone = () => {}, settleOptions = {}, unknownWaitMs,
    delayMs = randomDelay50, view: before = null, ackOutstanding = false }) {
    if (!plan?.ok || !Array.isArray(plan.steps) || plan.steps.length < 1 || !plan.inputs) throw notSent("Нечего отправлять.");
    writerOnly();
    await fresh504();
    const scope = scope504(keys);
    const g = guard504(scope, before);
    if (g) throw notSent(g);
    const of = plan.steps.length, heights = [], want = JSON.stringify(plan.finalSpends ?? plan.spends ?? []);
    let view = before, out = null;
    const bound = (v, when) => {
        if (v.fee !== plan.shieldedFee) throw notSent("Комиссия изменилась. Подтвердите перевод заново.");
        if (JSON.stringify(finalSelection504(v, plan.amount, out)) !== want)
            throw notSent(`Анонимный баланс изменился ${when}: перевод потратил бы не те части, что вы подтвердили. ` +
                "Ничего не отправлено. Подтвердите перевод заново.");
    };
    for (let i = 0; i < of; i++) {
        const s = plan.steps[i], n = i + 1, last = i === of - 1;
        const say = text => onProgress({ step: n, of, kind: s.kind, text: of > 1 ? `Шаг ${n} из ${of}: ${text}` : text });
        const check = i === 0 ? v => {
            const again = plan504({ ...plan.inputs, notes: v.notes, shieldedFee: v.fee });
            if (!same504(plan, again)) throw notSent(changed504(plan, again) + " Ничего не отправлено. Проверьте и подтвердите заново.");
        } : last && out ? v => bound(v, "во время подготовки") : null;
        const build = v => s.kind === "shield" ? prepareShield50(keys, v, s.value)
            : s.kind === "merge" ? prepareMerge50(keys, v, v.notes)
            : s.kind === "transfer" ? prepareTransfer50(keys, v, v.notes, to, plan.amount, memo)
            : prepareUnshield50(keys, v, v.notes, to, plan.amount);
        try {
            const r = await one504({ chain, keys, kind: s.kind, build, check, pay, delay: delay && last, delayMs, stillCurrent, say,
                onDeposit, onSent: op => onSent({ step: n, kind: s.kind, op }), settleOptions, unknownWaitMs, view, ackOutstanding });
            heights.push(r.height);
            view = r.view;
            onStepDone({ step: n, kind: s.kind, height: r.height });
            if (!last) {
                out = r.built.op.cm[0];   // the part this step created: the only new part the final step may spend
                bound(spendable504(r.view, scope), "после подготовки");
            }
        } catch (e) {
            if (heights.length === 0) {   // the first step did not complete: nothing moved, or its outcome is unknown
                if (e.outcome === "unknown") e.message += " Не отправляйте перевод заново: проверьте результат позже кнопкой «Обновить счёт».";
                throw e;
            }
            const first = plan.steps[0].kind === "shield"
                ? `Пополнение выполнено: ${lgn(plan.topUp - plan.shieldedFee)} теперь на анонимном балансе.`
                : "Части анонимного баланса объединены.";
            const tail = e.outcome === "not-sent" ? " Перевод не отправлен: " + e.message + " Его можно отправить заново."
                : " Перевод отправлен, но результат пока неизвестен: " + e.message +
                  " Не отправляйте его заново: проверьте результат позже кнопкой «Обновить счёт».";
            throw Object.assign(new Error(first + tail), { outcome: e.outcome, stale: e.stale, view: e.view ?? view, heights });
        }
    }
    return { heights, view };
}

/**
 * Exit records of this wallet (writer only): v50.3/v50.4 entries kept under the network only are moved to the
 * wallet's scope in place when the address derived from this wallet for that index matches (other wallets' entries
 * stay where they are, nothing is appended or truncated).
 */
export function migrateExits504(scope, domain, addressOf) {
    writerOnly();
    relabelExits50(domain, scope, e => addressOf(e.index) === e.address);
    return exits50(scope);
}

export { archived504, KEEP504 };
