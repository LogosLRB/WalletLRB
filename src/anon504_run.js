// Testnet D v50.4: carries out anonymous operations with the v50.3 primitives (shielded50.js), for the Send screen
// (run504: a plan of send504.js) and the "Анонимный баланс" screen (one504, retry504: a single operation).
//
// Rules (after three reviews):
//  - one writer: only the tab holding the browser-wide lock changes anonymous state (anon504_lock.js);
//  - one operation: the random delay comes before the scan and the proof; parts of kept operations are left out;
//    the plan (and the parts the final step spends) is checked again before value moves; the session is checked
//    before every submission; the deposit of a shield is paid once, right after it is built (one reservation per
//    deposit: reserved -> dispatched(tx) -> refused | done), never by a retry;
//  - kept records (per wallet and network, scope504) are deleted only when the chain shows the operation's own
//    commitments as a complete consistent pair (included), or when they expired: more than 987 s (node queue) +
//    30 min after the last submission and both nullifiers read unspent after that moment ("не отправлена (истекла)",
//    a read-only copy is archived, it is never sent again automatically);
//  - anything else (a nullifier spent by something not provably this operation, a lost answer) stays "unknown" and
//    keeps outgoing payments blocked until it is included or expires;
//  - v50.3 records (network only) are never taken over by a wallet; while one may still be included, outgoing
//    anonymous payments in this browser are blocked, with the time the block lifts.
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import {
    scan50, prepareShield50, prepareMerge50, prepareTransfer50, prepareUnshield50, buildable50, selectNotes50,
    submit50, settle50, remember50, forget50, mark50, pending50, status50, archive50, archived50,
} from "./shielded50.js";
import { randomDelay50, wait50, keepExit50, exits50 } from "./privacy50.js";
import { asU64 } from "./uint.js";
import { lgn, plan504, same504, changed504 } from "./send504.js";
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

/**
 * Kept operations belong to one wallet on one network: "<network domain>:<hash of the wallet's anonymous address>".
 * Another wallet in the same browser never sees, spends around, or pays for them.
 */
export function scope504(keys) {
    return keys.domain + ":" + bytesToHex(sha256(utf8ToBytes("LOGOS/TestnetD/pending504/v1\0" + keys.address))).slice(0, 32);
}

/** When a kept record may expire: its last submission (or creation) plus EXPIRY504. */
export const expiresAt504 = p => (p.lastSubmitAt ?? p.at ?? 0) + EXPIRY504;

/** v50.3 records of this network (no owner, no dispatch state): never adopted, only checked against the chain. */
export const legacy504 = domain => pending50(domain);

/** Notes a kept (not yet included) operation already spends, own or v50.3: never plan with them twice. */
export function reserved504(scope, domain = scope.split(":")[0]) {
    return new Set([...pending50(scope), ...legacy504(domain)].flatMap(p => p?.op?.nf ?? []));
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
 * Kept outgoing operations that may still be included: this wallet's sent or unknown ones and every v50.3 one of
 * this network (its owner is unknown). Shields move money to the wallet itself and never block.
 */
export function unresolved504(scope, domain = scope.split(":")[0]) {
    return [...pending50(scope).filter(p => p.kind !== "shield" && p.sent),
        ...legacy504(domain).filter(p => p.kind !== "shield").map(p => ({ ...p, legacy: true }))];
}

/** The reason no new outgoing anonymous payment may be built now (with the time the block lifts), or null. */
export function guard504(scope, domain = scope.split(":")[0]) {
    const list = unresolved504(scope, domain);
    if (!list.length) return null;
    const until = clock(Math.max(...list.map(expiresAt504)));
    return list.some(p => p.legacy)
        ? "В этом браузере есть анонимная операция, сохранённая прежней версией кошелька, и она ещё может быть включена в блок. " +
          `Чтобы не заплатить дважды, анонимные переводы заблокированы примерно до ${until} (позже, если операция будет включена или узел не ответит).`
        : "Предыдущая анонимная операция отправлена, но ещё не подтверждена. Чтобы не заплатить дважды, дождитесь её включения " +
          `в блок; если она не будет включена, блокировка снимется примерно в ${until}.`;
}

/**
 * Matches the kept records (own and v50.3) with a fresh scan. Writer only.
 *  - included (own consistent pair): forgotten (a fresh exit account is added to the exit list first) -> done;
 *  - absent and past expiresAt504 with both nullifiers unspent at a head read now: archived and forgotten -> expired
 *    (a shield whose deposit was dispatched, or a v50.3 shield, is kept: its deposit may wait at the address);
 *  - everything else stays (unknown or still inside its window).
 */
export async function reconcile504(scope, view, { chain = null, now = Date.now } = {}) {
    writerOnly();
    const domain = scope.split(":")[0], done = [], expired = [];
    for (const [where, p] of [...pending50(scope).map(p => [scope, p]), ...legacy504(domain).map(p => [domain, { ...p, legacy: true }])]) {
        const s = status50(view, p.op);
        if (s.state === "included") {
            if (p.exit) keepExit50({ ...p.exit, height: s.height, at: Date.now() });
            forget50(where, p.op.nf[0]);
            done.push({ ...p, height: s.height });
            continue;
        }
        const depositMayWait = p.kind === "shield" && (p.legacy || p.dep?.state === "dispatched");
        if (s.state !== "absent" || depositMayWait || !chain || now() <= expiresAt504(p)) continue;
        if (await unspentNow504(chain, p.op, expiresAt504(p))) {
            archive50(where, p, "expired");
            forget50(where, p.op.nf[0]);
            expired.push(p);
        }
    }
    return { done, expired };
}

/** Both nullifiers unspent, read after a finalized head that was itself read after `after`. */
async function unspentNow504(chain, op, after) {
    try {
        const head = await chain.head();
        if (!Number.isSafeInteger(head?.finalized) || Date.now() <= after) return false;
        for (const nf of op.nf) {
            const s = await chain.shieldedNullifier(nf);
            if (!s || s.spent !== null) return false;
        }
        return true;
    } catch { return false; }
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
 * Pays the deposit of the shield just built (executor only): reserved -> dispatched(tx) -> refused | (done on inclusion).
 * The amount is the one computed from the fresh answer and never more than the confirmed one.
 */
async function payDeposit504({ scope, nf, deposit, pubIn, due, pay, onDeposit, stillCurrent }) {
    if (!(typeof due === "bigint" && due > 0n && due <= BigInt(pubIn))) throw notSent("Сумма депозита не совпала с подтверждённой. Средства не списаны.");
    if (!await reserveDeposit504(scope, deposit)) throw notSent("Этот депозит уже оплачивается. Второй раз платить не нужно.");
    mark50(scope, nf, { dep: { state: "reserved" } });
    if (!stillCurrent()) throw notSent("Сеанс изменился. Пополнение не оплачено, средства не списаны.");
    let tx = null;
    try {
        await pay(deposit, due, { onDispatch: id => { tx = id; mark50(scope, nf, { dep: { state: "dispatched", tx: id } }); onDeposit(id); } });
    } catch (e) {
        if (!tx) throw notSent("Пополнение не оплачено: " + dot(e?.message ?? e) + " Средства не списаны.");
        if (e?.refused) {
            mark50(scope, nf, { dep: { state: "refused", tx } });
            throw notSent("Узел отклонил платёж депозита: " + dot(e?.message ?? e) + " Средства не списаны.");
        }
        throw fail("unknown", "Платёж депозита отправлен, но ответ не получен: " + dot(e?.message ?? e));
    }
}

/** True for a job whose result is final and has been shown (only then may it be cleared). */
export const terminal504 = job => !job || (!job.running && job.outcome !== "unknown");

/**
 * The job of the Send screen after a fresh scan (pure): an operation whose outcome was unknown is settled by the
 * chain (included: done, or the top-up done and the transfer not sent) or by its expiry (not sent).
 */
export function settleJob504(job, view, expired = [], fmt = lgn) {
    const w = job?.await;
    if (!job || job.running || job.outcome !== "unknown" || !w?.op) return job;
    if (expired.some(nf => nf === w.op.nf[0])) return { ...job, outcome: "not-sent", await: null,
        error: "Операция не была включена в блок и истекла: она больше не будет отправлена. Перевод можно отправить заново." };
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
        try { return await scan50(chain, keys); } catch (e) { last = e; await new Promise(r => setTimeout(r, 300 * (i + 1))); }
    }
    throw last;
}

/** The parts a payment of `amount` would spend now (sorted identities), or null. */
export function selection504(view, amount) {
    const s = selectNotes50(view.notes, amount + view.fee);
    return s ? s.map(n => n.nf).sort() : null;
}

/**
 * One anonymous operation (writer only). build(view) builds it on the given (spendable) view; check(view), optional,
 * throws (nothing sent) when it should not go ahead. pay(deposit, amount, { onDispatch }) pays a shield's deposit.
 * extra is kept with the operation (exit: the fresh one-time account of a withdrawal). onSent(op): the operation may
 * reach the node from now on. Returns { height, view, built }.
 */
export async function one504({ chain, keys, kind, build, check = null, pay = null, delay = false, delayMs = randomDelay50,
    stillCurrent = () => true, say = () => {}, onDeposit = () => {}, onSent = () => {}, extra = {}, settleOptions = {},
    unknownWaitMs = 120_000 }) {
    if (!WORDS[kind]) throw notSent("Неизвестная операция.");
    writerOnly();
    const scope = scope504(keys);
    const live = () => { if (!stillCurrent()) throw notSent("Сеанс изменился. Операция не отправлена."); };
    const guard = () => { const g = OUTGOING.has(kind) && guard504(scope); if (g) throw notSent(g); };
    guard();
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
        guard();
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
    mark50(scope, nf, { sent: true, lastSubmitAt: Date.now() });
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
            try { await payDeposit504({ scope, nf, deposit: built.deposit, pubIn: built.op.pub_in, due, pay, onDeposit, stillCurrent }); }
            catch (e) { if (e?.outcome === "not-sent") throw e; uncertain = e; }
        }
    }
    say(WORDS[kind][2]);
    let height;
    try {
        height = await settle50(chain, built, { stillCurrent, ...settleOptions, ...(uncertain ? { timeoutMs: unknownWaitMs } : {}),
            onResubmit: () => mark50(scope, nf, { lastSubmitAt: Date.now() }) });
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
    throw fail("unknown", s.state === "unknown"
        ? "Части баланса этой операции отмечены как потраченные, но саму операцию в блокчейне подтвердить не удалось."
        : "Узел отметил операцию, но в блокчейне её пока нет.", { view });
}

/**
 * Retry of a kept operation from the "Анонимный баланс" screen (writer only): the same operation is submitted again
 * (the expiry clock restarts); a refusal of this resubmission never deletes the record (an earlier submission may
 * still be included); "spent" is checked against the chain; a shield's deposit is never paid here.
 * Returns { state: "gone" | "rejected" | "unknown" | "unpaid" | "waiting" | "included" | "pending", message, view }.
 */
export async function retry504({ chain, keys, nf, stillCurrent = () => true, settleOptions = {} }) {
    writerOnly();
    const scope = scope504(keys);
    const latest = () => pending50(scope).find(p => p.op.nf[0] === nf);
    const rec = latest();
    if (!rec) return { state: "gone", message: "Эта операция уже обработана." };
    if (!stillCurrent()) throw notSent("Сеанс изменился. Ничего не отправлено.");
    mark50(scope, nf, { sent: true, lastSubmitAt: Date.now() });
    let answer;
    try { answer = await submit50(chain, rec); }
    catch (e) {
        return { state: e?.outcome === "rejected" ? "rejected" : "unknown", message: (e?.outcome === "rejected"
            ? "Узел не принял повторную отправку. Прежняя отправка ещё может быть включена: операция остаётся в списке. "
            : "Ответ узла не получен. ") + dot(e?.message) };
    }
    if (kind504(rec) === "shield" && answer.status === "queued") {
        let due;
        try { due = due504(rec.op, answer); } catch (e) { return { state: "unknown", message: e.message }; }
        if (due > 0n) return rec.dep?.state === "dispatched"
            ? { state: "waiting", message: "Депозит оплачен, но ещё не поступил. Второй раз платить не нужно; проверьте позже." }
            : { state: "unpaid", message: "Пополнение не оплачено. Отсюда оно не оплачивается: при необходимости сделайте новое пополнение, " +
                "а это истечёт само." };
    }
    if (!stillCurrent()) throw notSent("Сеанс изменился.");
    try {
        await settle50(chain, rec, { stillCurrent, timeoutMs: 120_000, ...settleOptions,
            onResubmit: () => mark50(scope, nf, { lastSubmitAt: Date.now() }) });
    } catch { return { state: "pending", message: "Операция снова в очереди узла; включение ещё не подтверждено." }; }
    const view = await scanAgain(chain, keys);
    const r = await reconcile504(scope, view, { chain });
    return r.done.some(p => p.op.nf[0] === nf)
        ? { state: "included", message: "Операция включена в блок.", view }
        : { state: "unknown", message: "Операцию не удалось подтвердить по блокчейну; она остаётся в списке.", view };
}
const kind504 = r => r?.kind;

/**
 * run504({ chain, keys, plan, to, memo, pay, delay, stillCurrent, onProgress, onDeposit, onSent, onStepDone, ... })
 * Writer only. The plan is computed again from a fresh scan before any value moves (same504: steps, amounts, fees and
 * the parts it spends). After a preparatory step (top-up or merge) the parts of the final step are bound and checked
 * again after the random delay: another choice needs a new confirmation.
 */
export async function run504({ chain, keys, plan, to, memo = "", pay, delay = false, stillCurrent = () => true,
    onProgress = () => {}, onDeposit = () => {}, onSent = () => {}, onStepDone = () => {}, settleOptions = {}, unknownWaitMs,
    delayMs = randomDelay50 }) {
    if (!plan?.ok || !Array.isArray(plan.steps) || plan.steps.length < 1 || !plan.inputs) throw notSent("Нечего отправлять.");
    writerOnly();
    const g = guard504(scope504(keys));
    if (g) throw notSent(g);
    const of = plan.steps.length, heights = [];
    let view = null, bound = null;
    for (let i = 0; i < of; i++) {
        const s = plan.steps[i], n = i + 1, last = i === of - 1;
        const say = text => onProgress({ step: n, of, kind: s.kind, text: of > 1 ? `Шаг ${n} из ${of}: ${text}` : text });
        const check = i === 0 ? v => {
            const again = plan504({ ...plan.inputs, notes: v.notes, shieldedFee: v.fee });
            if (!same504(plan, again)) throw notSent(changed504(plan, again) + " Ничего не отправлено. Проверьте и подтвердите заново.");
        } : last && bound ? v => {
            if (JSON.stringify(selection504(v, plan.amount)) !== JSON.stringify(bound))
                throw notSent("Анонимный баланс изменился во время подготовки: перевод потратил бы другие его части. Подтвердите перевод заново.");
        } : null;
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
            if (!last) {
                bound = selection504(spendable504(r.view, scope504(keys)), plan.amount);
                if (!bound) throw notSent("После подготовки анонимного баланса не хватает для перевода.");
            }
        } catch (e) {
            if (i === 0) {
                if (e.outcome === "unknown") e.message += " Не отправляйте перевод заново: проверьте результат позже кнопкой «Обновить счёт».";
                throw e;
            }
            const first = plan.steps[0].kind === "shield"
                ? `Пополнение выполнено: ${lgn(plan.topUp - plan.shieldedFee)} теперь на анонимном балансе.`
                : "Части анонимного баланса объединены.";
            const tail = e.outcome === "not-sent" ? " Перевод не отправлен: " + e.message + " Его можно отправить заново."
                : " Перевод отправлен, но результат пока неизвестен: " + e.message +
                  " Не отправляйте его заново: проверьте результат позже кнопкой «Обновить счёт».";
            throw Object.assign(new Error(first + tail), { outcome: e.outcome, stale: e.stale, view: e.view, heights });
        }
    }
    return { heights, view };
}

/**
 * Exit records of this wallet: v50.3/v50.4 entries kept under the network only are moved to the wallet's scope when
 * the address derived from this wallet for that index matches (other wallets' entries stay where they are).
 */
export function migrateExits504(scope, domain, addressOf) {
    for (const e of exits50(domain)) {
        let mine = false;
        try { mine = addressOf(e.index) === e.address; } catch { mine = false; }
        if (mine && !exits50(scope).some(x => x.index === e.index)) keepExit50({ ...e, domain: scope });
    }
    return exits50(scope);
}

export { archived50 };
