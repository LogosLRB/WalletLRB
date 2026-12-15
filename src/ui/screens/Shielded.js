// LRB50 candidate (Testnet D only): shielded notes. Amounts and recipients inside the pool are
// not published; deposits into and withdrawals from the pool remain visible ordinary payments.
import { useEffect, useRef, useState } from "preact/hooks";
import { html } from "../htm.js";
import { Button, Card, CopyPill, Notice, formatLgn } from "../components.js";
import { FEE_STANDARD } from "../../fees.js";
import { Connection504 } from "../Connection504.js";
import { setAnonView504 } from "../anon504.js";
import {
    one504, retry504, reconcile504, spendable504, scope504, guard504, migrateExits504, legacy504, archived504, selection504, expiresAt504,
    scan504, pending504, outstanding504, OUTSTANDING504, conflict504, markConflict504, resubmitLegacy504, owner504, KEEP504,
} from "../../anon504_run.js";
import { load504 } from "../../store504.js";
import { acquire504, write504, writer504, OTHER_TAB504 } from "../../anon504_lock.js";
import { getAppState, useAppState } from "../state.js";
import { setRoute } from "../router.js";
import { confirmAction } from "../verify.js";
import { liveHead37 } from "../../local_stealth37.js";
import { protectedAccount } from "../../payment_policy.js";
import { sendCommittedValue } from "../../stealth_send.js";
import { address27 } from "../../stealth27.js";
import { Send } from "./Send.js";
import {
    shieldWarnings50, exitWarnings50, randomDelay50, wait50, connection50, wasmAvailable50, MIN_OPS50, plural50,
    freshExit50, reserveExit50, recoverExits50, exitNumber50, exits50, keepExit50, RECOVERY_GAP50,
} from "../../privacy50.js";
import {
    MAX50, keys50, dispose50, prepareShield50, fee50, buildable50, prepareMerge50, prepareUnshield50, selectNotes50,
} from "../../shielded50.js";

const listOf = items => html`<ul>${items.map((t, i) => html`<li key=${i}>${t}</li>`)}</ul>`;
const OPS = ["операция", "операции", "операций"];
const CLASSICAL = conn => conn?.pq === false
    ? [`Соединение браузера с сайтом использует классический обмен ключами (${conn.kex}). Записанный сейчас трафик будущий квантовый компьютер сможет расшифровать и узнать, с какого IP отправлена операция. Обновите браузер: Chrome 131+, Firefox 132+, Safari 26+.`]
    : [];

/** "1" / "1,5" / ".25" -> micro-LGN (safe integer) or null. */
export function parseMicro50(s) {
    const t = String(s ?? "").trim().replace(",", ".");
    if (!/^\d*\.?\d{0,6}$/.test(t) || t === "" || t === ".") return null;
    const [whole, frac = ""] = t.split(".");
    const micro = Number(BigInt(whole || "0") * 1_000_000n + BigInt((frac + "000000").slice(0, 6)));
    return Number.isSafeInteger(micro) && micro > 0 && micro <= MAX50 ? micro : null;
}

const field = (label, value, set, busy, mode = "text") => html`<label class="field">
    <span class="field-label">${label}</span>
    <input class="field-input" type="text" inputmode=${mode} autocomplete="off" spellcheck=${false}
        value=${value} onInput=${e => set(e.target.value.trim())} disabled=${busy} />
</label>`;
const kinds = { shield: "Пополнение", transfer: "Анонимный перевод", unshield: "Вывод", merge: "Объединение" };
const reasons = { expired: "не отправлена (истекла)", conflict: "конфликт (подтверждено пользователем)" };
const short = h => String(h).slice(0, 12) + "…";

export function Shielded() {
    const { chain, session } = useAppState();
    const [net, ready] = useState(null), [view, setView] = useState(null);
    const [error, fail] = useState(""), [status, say] = useState(""), [busy, lock] = useState(false);
    const [shieldAmount, setShieldAmount] = useState("");
    const [outTo, setOutTo] = useState(""), [outAmount, setOutAmount] = useState("");
    const [pending, setPending] = useState([]), [legacy, setLegacy] = useState([]), [archived, setArchived] = useState([]);
    const [exitMode, setExitMode] = useState("fresh"), [delayOn, setDelayOn] = useState(false);
    const [conn, setConn] = useState(null), [exits, setExits] = useState([]), [spendExit, setSpendExit] = useState(null);
    const alive = useRef(false), keys = useRef(null);
    const valid = () => alive.current && !!session && !session.locked &&
        getAppState().session === session && getAppState().chain === chain;

    async function rescan(k = keys.current) {
        if (!k || !valid()) return;
        say("Читаем анонимный пул и ищем свои поступления…");
        const v = await scan504(chain, k, (n, total) => valid() && say(`Читаем анонимный пул: ${n} из ${total}`));
        if (!valid()) return;
        const scope = scope504(k);
        let r = { done: [], expired: [] };
        await load504();
        if (writer504()) {
            const got = await write504(() => reconcile504(scope, v, { chain }), { wait: false }).catch(() => null);
            if (got && !got.skipped) r = got;
        }
        if (!valid()) return;
        setView(v);
        setAnonView504(v, r);
        lists(k);
        say("");
    }
    // The kept operations, v50.3 records and read-only copies as the store holds them now.
    function lists(k = keys.current) {
        if (!k) return;
        const scope = scope504(k);
        setPending(pending504(scope));
        setLegacy(legacy504(k.domain));
        setArchived([...archived504(scope), ...archived504(k.domain)]);
        setExits(exits50(scope));
    }

    useEffect(() => {
        alive.current = true;
        ready(null); setView(null); fail(""); say(""); lock(false);
        setSpendExit(null);
        if (chain && session) (async () => {
            if (!wasmAvailable50())
                throw Error("Браузер отключил WebAssembly (например, Tor Browser на уровне «Безопаснее»). Доказательства строятся в браузере, поэтому для этого сайта нужен уровень безопасности «Стандартный».");
            connection50().then(c => valid() && setConn(c));
            const head = await liveHead37(chain, session, valid);
            if (!valid()) return;
            if (!head.shielded || head.shielded.format !== "shielded50-v1")
                throw Error("Скрытые платежи в этой сети пока не включены.");
            const domain = chain.paymentNetworkDomain;
            const k = await keys50(session.secrets, domain);
            if (!valid()) { dispose50(k); return; }
            keys.current = k;
            const own = protectedAccount(head, domain, session.secrets).address;
            const lock = await acquire504();
            if (!valid()) return;
            if (!lock.held) fail(lock.reason);
            // exit accounts of this wallet only (entries of other wallets stay with them), by the writer only
            else await write504(() => migrateExits504(scope504(k), domain, i => address27(session.secrets, domain, i))).catch(() => {});
            setOutTo("");
            ready({ session, chain, domain, own, scope: scope504(k) });
            await rescan(k);
        })().catch(e => { if (valid()) { fail(e?.message ?? "Скрытые платежи недоступны."); say(""); } });
        return () => {
            alive.current = false;
            if (keys.current) { dispose50(keys.current); keys.current = null; }
        };
    }, [session, chain]);

    // v50.4 (one504): optional delay first -> fresh scan without kept parts (no new outgoing payment while an earlier
    // one is unresolved) -> build -> keep locally -> session check -> node verifies -> (shield: pay deposit once,
    // dispatch recorded) -> inclusion -> checked against the chain. The verified view of the executor is installed
    // at once; no second scan can turn a completed operation into an error.
    async function run(title, fields, kind, prepare, warnings = [], after = null, extra = {}, check = null) {
        if (busy || !valid() || !keys.current || !view) return;
        const why = buildable50(view);
        if (why) { fail(why); return; }
        if (!writer504()) { fail(OTHER_TAB504); return; }
        const g = kind !== "shield" && kind !== "merge" && guard504(scope504(keys.current), view);
        if (g) { fail(g); return; }
        // v50.4 (fourth review): a top-up while an earlier deposit is outstanding debits again: the user acknowledges it
        // in a separate dialog first.
        const ackOutstanding = kind === "shield" && outstanding504(scope504(keys.current)).length > 0;
        if (ackOutstanding && !await confirmAction({ kind: "Предыдущее пополнение ещё не зачислено", fields: [],
            note: OUTSTANDING504.replace(/ Ничего не отправлено:.*$/, ""), noteKind: "warn",
            confirmLabel: "Понимаю, пополнить ещё раз", cancelLabel: "Отмена" })) return;
        const warn = [...warnings, ...CLASSICAL(conn)];
        const base = "Доказательство строится в браузере, ключи не покидают устройство." +
            (delayOn ? " Операция будет подготовлена и отправлена в случайный момент через 1–15 минут, не закрывайте вкладку." : "");
        // v50.4: one line, the list under "подробнее" (never a wall of text).
        const note = warn.length ? html`<p>${base}</p><details><summary>Что может связать эту операцию с вами: ${warn.length}
            ${plural50(warn.length, ["пункт", "пункта", "пунктов"])} (подробнее)</summary>${listOf(warn)}</details>` : base;
        if (!await confirmAction({ kind: title, fields, note, noteKind: warn.length ? "warn" : "info",
            confirmLabel: warn.length ? "Понимаю, отправить" : undefined })) return;
        lock(true); fail("");
        const k = keys.current, scope = scope504(k);
        try {
            const r = await write504(() => one504({ chain, keys: k, kind, build: prepare, check, delay: delayOn, stillCurrent: valid, extra,
                view, ackOutstanding,
                say: t => valid() && say(t[0].toUpperCase() + t.slice(1)),
                pay: (deposit, amount, { onDispatch }) => sendCommittedValue(chain, session.secrets, {
                    confirmedDomain: net.domain, from: net.own, to: deposit, amount, fee: FEE_STANDARD, stillCurrent: valid, onDispatch,
                }) }));
            if (!valid()) return;
            setView(r.view);
            setAnonView504(r.view);
            if (after) after(r.height);
            setShieldAmount(""); setOutAmount("");
            say(`Готово: операция в блоке ${r.height}.`);
        } catch (e) {
            if (valid()) {
                fail((e?.message ?? "Операция не выполнена.") +
                    (e?.outcome === "unknown" ? " Не повторяйте операцию: проверьте позже кнопкой «Обновить»." : ""));
                say("");
                if (e?.view) { setView(e.view); setAnonView504(e.view); }
            }
        } finally {
            if (alive.current) { lock(false); lists(k); }
        }
    }

    // A kept operation: the same operation is submitted again (same nullifiers: it cannot be paid twice; the expiry
    // clock restarts). A refusal never deletes it, "spent" is checked against the chain, a deposit is never paid here.
    async function retry(p) {
        if (busy || !valid() || !keys.current) return;
        if (!writer504()) { fail(OTHER_TAB504); return; }
        const k = keys.current, scope = scope504(k);
        lock(true); fail("");
        try {
            say("Узел проверяет операцию…");
            const r = await write504(() => retry504({ chain, keys: k, nf: p.op.nf[0], stillCurrent: valid }));
            if (!valid()) return;
            if (r.view) { setView(r.view); setAnonView504(r.view, r.reconciled); }
            say("");
            (r.state === "included" ? say : fail)(r.message);
        } catch (e) { if (valid()) { say(""); fail(e?.message ?? "Проверка не удалась."); } }
        finally { if (alive.current) { lock(false); lists(k); } }
    }

    // v50.4 (fourth review): a v50.3 shield of this wallet: its exact stored proof is submitted again (ownership is
    // checked first; nothing is paid, the record is not taken over).
    async function resubmitLegacy(p) {
        if (busy || !valid() || !keys.current) return;
        if (!writer504()) { fail(OTHER_TAB504); return; }
        const k = keys.current;
        lock(true); fail("");
        try {
            say("Проверяем, что пополнение принадлежит этому кошельку, и отправляем его повторно…");
            const r = await write504(() => resubmitLegacy504({ chain, keys: k, hash: p.hash, stillCurrent: valid }));
            if (!valid()) return;
            if (r.view) { setView(r.view); setAnonView504(r.view, r.reconciled); }
            say("");
            (r.state === "included" ? say : fail)(r.message);
        } catch (e) { if (valid()) { say(""); fail(e?.message ?? "Повторная отправка не удалась."); } }
        finally { if (alive.current) { lock(false); lists(k); } }
    }

    // v50.4 (fourth review): the user marks a kept operation as a conflict after seeing the evidence from the last
    // full snapshot; it is archived read-only and stops blocking.
    async function markConflict(p) {
        if (busy || !valid() || !keys.current || !view) return;
        if (!writer504()) { fail(OTHER_TAB504); return; }
        const ev = conflict504(p, view);
        if (!ev) { fail("Последняя проверка блокчейна не подтверждает конфликт. Нажмите «Обновить» и повторите."); return; }
        const ok = await confirmAction({ kind: "Отметить как конфликт", fields: [
            { label: "Операция", value: `${kinds[p.kind] ?? "Операция"} · ${new Date(p.at).toLocaleString("ru-RU")}` },
            { label: "Часть баланса (нуллификатор)", value: short(ev.nf), mono: true },
            { label: "Потрачена в блоке", value: `${ev.height} (финализирован; проверено до блока ${ev.finalized})` },
            { label: "Чем потрачена", value: ev.leaves.map(l => `запись № ${l.index}: ${short(l.cm)}`).join(", "), mono: true },
            { label: "Срок операции", value: `истёк ${new Date(expiresAt504(p)).toLocaleString("ru-RU")}` },
        ], note: "Часть баланса этой операции потратила другая операция, а срок самой операции истёк: включить её уже нельзя. " +
            "Операция будет сохранена только для истории («конфликт (подтверждено пользователем)») и перестанет блокировать переводы. " +
            "Ничего не отправляется.", noteKind: "warn", confirmLabel: "Отметить как конфликт", cancelLabel: "Отмена" });
        if (!ok || !valid()) return;
        const k = keys.current, scope = scope504(k);
        lock(true); fail("");
        try {
            const r = await write504(() => markConflict504(scope, p.legacy ? { hash: p.hash } : { nf: p.op.nf[0] }, view));
            if (!valid()) return;
            setAnonView504(view, { done: [], expired: [], conflicts: r.record ? [r.record] : [] });
            say(r.message);
        } catch (e) { if (valid()) fail(e?.message ?? "Не удалось отметить конфликт."); }
        finally { if (alive.current) { lock(false); lists(k); } }
    }

    if (spendExit) return html`<div class="screen">
        <${Button} kind="secondary" onClick=${() => setSpendExit(null)}>Назад к скрытым платежам<//>
        <${Send} single=${spendExit} />
    </div>`;
    const good = net && net.session === session && net.chain === chain;
    if (!good) return html`<div class="screen" role="status">${error || "Сверяем сеть…"}</div>`;
    const k = keys.current;
    // Parts that a kept (not yet included) operation spends are neither shown as available nor spent twice.
    const usable = view && k ? spendable504(view, scope504(k)) : null;
    const free = usable?.notes.filter(n => !n.spent && n.value > 0) ?? [];
    const shieldMicro = parseMicro50(shieldAmount), outMicro = parseMicro50(outAmount);
    const fee = view ? fee50(view.state) : null, feeText = fee ? formatLgn(String(fee)) : "—";
    const ops = Number(view?.state?.ops);
    const outReady = exitMode === "fresh" || (exitMode === "main" ? !!net.own : outTo.startsWith("lrbpq2_"));
    async function unshield() {
        if (busy || !valid() || !view || !outMicro || !k) return;
        let target = exitMode === "main" ? net.own : outTo, index = null, number = null, skipped = 0;
        // v50.4 (fourth review): every check that can refuse the withdrawal comes before an exit index is reserved.
        const why = buildable50(view) || (!writer504() && OTHER_TAB504) || guard504(scope504(k), view) ||
            (pending504(scope504(k)).length >= KEEP504 && `На этом устройстве уже ${KEEP504} неподтверждённых анонимных операций. ` +
                "Новые операции будут доступны, когда они подтвердятся или истекут.") ||
            (!selectNotes50(usable.notes, outMicro + (fee ?? 0)) && "Не хватает анонимных средств в одной-двух частях баланса. Сначала объедините их.");
        if (why) { fail(why); return; }
        if (exitMode === "fresh") {
            // The local counter may be new (restore, another browser): the chain confirms the account was never used.
            say("Проверяем, что новый одноразовый счёт ещё не использовался…");
            const fresh = await write504(() => freshExit50({
                reserve: after => reserveExit50(session.secrets, net.domain, after),
                address: i => address27(session.secrets, net.domain, i),
                lookup: a => chain.balance(a),
            })).finally(() => valid() && say(""));
            if (!valid()) return;
            ({ index, n: number, address: target, skipped } = fresh);
        }
        const tip = await chain.head().then(h => h.finalized).catch(() => null);
        const spends = selectNotes50(usable.notes, outMicro + (fee ?? 0)) ?? [];
        const warnings = exitWarnings50({ state: view.state, height: tip, spends, amount: outMicro,
            recipient: target, mainAddress: net.own, fresh: exitMode === "fresh" });
        await run("Вывод из пула", [
            { label: "Получатель", value: index !== null ? `Новый одноразовый счёт № ${number}` : target },
            ...(index !== null ? [{ label: "Адрес", value: target, mono: true },
                { label: "Проверка в сети", value: skipped ? `счёт не использовался (пропущено занятых: ${skipped})` : "счёт не использовался" }] : []),
            { label: "Сумма", value: formatLgn(String(outMicro)) },
            { label: "Комиссия", value: feeText },
        ], "unshield", v => prepareUnshield50(k, v, v.notes, target, outMicro), warnings, null,
            // The fresh exit account is kept with the operation: it reaches the exit list on inclusion, also when that
            // is only found by a later scan (reconcile504).
            index === null ? {} : { exit: { domain: net.scope, index, number, address: target, amount: outMicro } },
            // the parts shown in the warnings are the parts spent: another choice after the delay needs a new confirmation
            v => {
                if (JSON.stringify(selection504(v, outMicro)) !== JSON.stringify(spends.map(n => n.nf).sort()))
                    throw new Error("Анонимный баланс изменился после подтверждения: вывод потратил бы другие его части. Ничего не отправлено, подтвердите заново.");
            });
    }
    async function findExits() {
        if (busy || !valid()) return;
        if (!writer504()) { fail(OTHER_TAB504); return; }
        lock(true); say("Ищем одноразовые счета вывода…");
        try {
            // the exit list is written by the writer only, in its queue
            const found = await write504(async () => {
                const list = await recoverExits50({
                    address: i => address27(session.secrets, net.domain, i),
                    lookup: a => chain.balance(a),
                });
                if (!valid()) return null;
                for (const f of list)
                    if (!exits50(net.scope).some(e => e.index === f.index))
                        keepExit50({ domain: net.scope, index: f.index, number: f.n, address: f.address, amount: Number(f.balance), recovered: true, at: Date.now() });
                return list;
            });
            if (!valid() || !found) return;
            setExits(exits50(net.scope));
            say(found.length ? `Найдено счетов: ${found.length}.` : "Одноразовых счетов вывода в сети не найдено.");
        } finally { if (valid()) lock(false); }
    }

    return html`<div class="screen">
        <${Card} kind="hero" title="Анонимный баланс · CANDIDATE">
            <p>Только Testnet D. Анонимные переводы не показывают в блокчейне сумму, отправителя и получателя.
               Пополнение анонимного баланса и вывод из него видны как обычные переводы. Комиссия операции: ${feeText}.</p>
            <${Connection504} conn=${conn} />
            ${status && html`<p role="status">${status}</p>`}
            ${error && html`<${Notice} kind="error">${error}<//>`}
            ${view && html`
                <div class="balance-headline"><span class="balance-amount">${formatLgn(String(usable.balance))}</span></div>
                ${buildable50(view) && html`<${Notice} kind="warn">${buildable50(view)}<//>`}
                ${Number.isSafeInteger(ops) && ops < MIN_OPS50 && html`<p data-testid="small-pool">Анонимных операций в сети пока мало
                    (${ops} ${plural50(ops, OPS)}): пополняйте заранее и круглыми суммами.</p>`}
                <details data-testid="pool-details"><summary>Подробнее о пуле</summary>
                    <p>Частей вашего анонимного баланса (нот): ${free.length}. Всего нот в пуле: ${view.count}, операций: ${Number.isSafeInteger(ops) ? ops : "—"}.</p>
                    <p>Пока участников мало, вход и выход можно сопоставить по суммам и времени. Пользуйтесь круглыми суммами
                       и не выводите сразу после пополнения.</p>
                </details>
                ${free.length > 0 && html`<details><summary>Поступления и сообщения</summary>
                    <ul>${free.map(n => html`<li key=${n.index}>${formatLgn(String(n.value))}, блок ${n.height}${n.memo
                        ? html`. Сообщение отправителя (не проверяется сетью): «${n.memo}»` : ""}</li>`)}</ul>
                </details>`}`}
            ${k && html`<details><summary>Анонимный адрес для получения</summary>
                <p>Адрес постоянный. Он содержит открытые ключи X25519 и ML-KEM-768 для шифрования поступлений.</p>
                <code class="rid-full">${k.address.slice(0, 48)}…</code>
                <${CopyPill} text=${k.address} label="Скопировать анонимный адрес" />
            </details>`}
            <${Button} kind="secondary" disabled=${busy} onClick=${() => rescan().catch(e => fail(e.message))}>Обновить<//>
            <${Button} kind="secondary" disabled=${busy} onClick=${() => setRoute("/dashboard")}>Назад<//>
        <//>
        <${Card} title="Пополнить анонимный баланс">
            <p>Сумма перейдёт с вашего открытого баланса. Пополнение видно всем, поэтому безопаснее пополнять заранее,
               круглой суммой, а отправлять позже.</p>
            ${field("Сумма, LGN", shieldAmount, setShieldAmount, busy, "decimal")}
            <${Button} disabled=${busy || !shieldMicro || !fee || shieldMicro <= fee} onClick=${() => run("Пополнить анонимный баланс", [
                { label: "Сумма", value: formatLgn(String(shieldMicro)) },
                { label: "Поступит на анонимный баланс", value: formatLgn(String(shieldMicro - fee)) },
                { label: "Комиссии", value: `${formatLgn(String(FEE_STANDARD))} за перевод в пул и ${feeText} за зачисление` },
                { label: "Спишется с открытого баланса", value: formatLgn(String(shieldMicro + FEE_STANDARD)) },
            ], "shield", v => prepareShield50(k, v, shieldMicro), shieldWarnings50({ state: view?.state, amount: shieldMicro }))}>Пополнить<//>
        <//>
        <${Card} title="Анонимный перевод">
            <p>Отправляйте анонимно с экрана «Отправить»: вставьте анонимный адрес получателя (lrbz50.…).
               Если анонимного баланса не хватит, кошелёк сам пополнит его одним подтверждением.</p>
            <${Button} kind="secondary" disabled=${busy} onClick=${() => setRoute("/send")}>Открыть «Отправить»<//>
        <//>
        <${Card} title="Вывести на открытый адрес">
            <p>Сумма и адрес получателя вывода будут видны в блоке.</p>
            <div role="radiogroup" aria-label="Куда вывести">
                ${[["fresh", "Новый одноразовый счёт этого кошелька (рекомендуется)"], ["main", "Основной адрес"], ["other", "Другой адрес lrbpq2"]]
                    .map(([id, label]) => html`<label class="radio" key=${id}>
                        <input type="radio" name="exit-target" value=${id} checked=${exitMode === id} disabled=${busy}
                            onChange=${() => setExitMode(id)} /> ${label}</label>`)}
            </div>
            ${exitMode === "main" && html`<${Notice} kind="warn">Если вы пополняли пул с основного адреса, вывод на него же прямо связывает вход и выход.<//>`}
            ${exitMode === "other" && field("Адрес lrbpq2", outTo, setOutTo, busy)}
            ${field("Сумма, LGN", outAmount, setOutAmount, busy, "decimal")}
            <${Button} disabled=${busy || !outMicro || !outReady} onClick=${() => unshield().catch(e => fail(e?.message ?? "Вывод не выполнен."))}>Вывести<//>
            ${free.length >= 2 && html`<${Button} kind="secondary" disabled=${busy} onClick=${() => run("Объединить части баланса", [
                { label: "Части", value: "две крупнейшие" }, { label: "Комиссия", value: feeText },
            ], "merge", v => prepareMerge50(k, v, v.notes))}>Объединить две части баланса<//>`}
        <//>
        <${Card} title="Защита от сопоставления по времени">
            <label style="display:flex;align-items:center;gap:8px">
                <input type="checkbox" checked=${delayOn} disabled=${busy} onChange=${e => setDelayOn(e.target.checked)} />
                <span>Отправлять операции в случайный момент в течение 1–15 минут после подтверждения</span>
            </label>
            <p class="muted small">Готовая операция хранится на устройстве. Вкладка должна оставаться открытой до отправки.</p>
        <//>
        <${Card} title="Выводы на одноразовые счета">
            ${exits.length > 0 && html`<p>Эти счета не связаны с вашим основным адресом. Если перевести с них средства на основной адрес, связь появится снова.</p>`}
            ${exits.map(e => html`<div key=${e.index + ":" + e.at}>
                <p>Счёт № ${exitNumber50(e.index)} · ${e.recovered ? "найден в сети" : formatLgn(String(e.amount))}${Number.isSafeInteger(e.height) ? ` · блок ${e.height}` : ""}</p>
                <code class="rid-full">${e.address}</code>
                <${Button} kind="secondary" disabled=${busy} onClick=${() => setSpendExit({ index: e.index, address: e.address, number: exitNumber50(e.index) })}>Перевести с этого счёта<//>
            </div>`)}
            <details><summary>Восстановить список после переустановки или в другом браузере</summary>
                <p class="muted small">Кошелёк по очереди запросит у шлюза балансы ваших одноразовых счетов, пока не встретит ${RECOVERY_GAP50} неиспользованных подряд.
                   Шлюз и Cloudflare увидят, что эти счета запрашивал один и тот же посетитель. Если это важно, сделайте это через Tor Browser.</p>
                <${Button} kind="secondary" disabled=${busy || !net} onClick=${() => findExits().catch(e => fail(e?.message ?? "Поиск не выполнен."))}>Найти выводы в сети<//>
            </details>
        <//>
        ${pending.length > 0 && html`<${Card} title="Ожидают включения">
            <p>Операции хранятся только на этом устройстве. Не очищайте данные сайта, пока они не включены в блок.</p>
            ${pending.map(p => html`<div key=${p.op.nf[0]} data-testid="kept-op">
                <p>${kinds[p.kind] ?? "Операция"} · ${new Date(p.at).toLocaleString("ru-RU")}
                   ${p.deposit ? " · депозит " + formatLgn(String(p.op.pub_in)) : ""}</p>
                ${p.deposit && html`<code class="rid-full">${p.deposit}</code>`}
                <p class="muted small">${p.kind === "shield" ? ({
                        dispatched: "Платёж депозита отправлен; пополнение ждёт его зачисления. Второй раз платить не нужно.",
                        paid: `Платёж депозита подтверждён (блок ${p.dep?.height}); пополнение ждёт включения. Второй раз платить не нужно.`,
                        refused: "Платёж депозита не прошёл, средства не списаны: пополнение истечёт само.",
                    })[p.dep?.state] ?? "Пополнение не оплачено: истечёт само, если не будет включено."
                    : p.sent ? `Отправлена, результат проверяется по блокчейну; если не будет включена — истечёт после ${new Date(expiresAt504(p)).toLocaleTimeString("ru-RU")}.`
                    : "Не отправлена."}</p>
                <${Button} kind="secondary" disabled=${busy} onClick=${() => retry(p)}>${p.sent ? "Отправить повторно и проверить" : "Отправить"}<//>
                ${view && conflict504(p, view) && html`<${Button} kind="secondary" disabled=${busy} data-testid="mark-conflict"
                    onClick=${() => markConflict(p)}>Отметить как конфликт<//>`}
            </div>`)}
        <//>`}
        ${legacy.length > 0 && html`<${Card} title="Сохранены прежней версией кошелька">
            <p>Эти операции сохранены кошельком v50.3 в этом браузере. Новая версия их не изменяет и не присваивает. Перевод, который
               тратит части вашего анонимного баланса, блокирует анонимные переводы, пока может быть включён в блок.</p>
            ${legacy.map(p => html`<div key=${p.hash} data-testid="legacy-op">
                <p>${kinds[p.kind] ?? "Операция"} · ${new Date(p.at).toLocaleString("ru-RU")}${p.kind === "shield"
                    ? (p.deposit ? " · депозит " + formatLgn(String(p.op.pub_in)) : "")
                    : ` · ${({ mine: "тратит части вашего баланса", other: "другого кошелька", unknown: "владелец ещё не проверен" })[owner504(p, view)]}` +
                      ` · проверка не раньше ${new Date(expiresAt504(p)).toLocaleString("ru-RU")}`}</p>
                ${p.kind === "shield" && html`<${Button} kind="secondary" disabled=${busy} data-testid="legacy-resubmit"
                    onClick=${() => resubmitLegacy(p)}>Повторить отправку скрытия<//>`}
                ${view && conflict504(p, view) && html`<${Button} kind="secondary" disabled=${busy} data-testid="mark-conflict"
                    onClick=${() => markConflict(p)}>Отметить как конфликт<//>`}
            </div>`)}
        <//>`}
        ${archived.length > 0 && html`<details><summary>Завершённые без включения (только для истории, больше не отправляются)</summary>
            ${archived.map(a => html`<p key=${a.nf[0] + a.archivedAt} class="muted small" data-testid="archived-op">${kinds[a.kind] ?? "Операция"} ·
                ${new Date(a.at).toLocaleString("ru-RU")} · ${reasons[a.reason] ?? a.reason}${a.evidence ? ` (блок ${a.evidence.height})` : ""}</p>`)}
        </details>`}
    </div>`;
}
