// LRB50 candidate (Testnet D only): shielded notes. Amounts and recipients inside the pool are
// not published; deposits into and withdrawals from the pool remain visible ordinary payments.
import { useEffect, useRef, useState } from "preact/hooks";
import { html } from "../htm.js";
import { Button, Card, CopyPill, Notice, formatLgn } from "../components.js";
import { FEE_STANDARD } from "../../fees.js";
import { Connection504 } from "../Connection504.js";
import { setAnonView504 } from "../anon504.js";
import {
    one504, reconcile504, spendable504, depositAction504, due504, payDeposit504, adopt504, scope504, unresolved504, UNRESOLVED504,
} from "../../anon504_run.js";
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
    freshExit50, reserveExit50, recoverExits50, exitNumber50, exits50, keepExit50,
} from "../../privacy50.js";
import {
    MAX50, keys50, dispose50, scan50, prepareShield50, fee50, buildable50,
    prepareMerge50, prepareUnshield50, submit50, settle50, pending50, forget50, mark50, selectNotes50,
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

export function Shielded() {
    const { chain, session } = useAppState();
    const [net, ready] = useState(null), [view, setView] = useState(null);
    const [error, fail] = useState(""), [status, say] = useState(""), [busy, lock] = useState(false);
    const [shieldAmount, setShieldAmount] = useState("");
    const [outTo, setOutTo] = useState(""), [outAmount, setOutAmount] = useState("");
    const [pending, setPending] = useState([]);
    const [exitMode, setExitMode] = useState("fresh"), [delayOn, setDelayOn] = useState(false);
    const [conn, setConn] = useState(null), [exits, setExits] = useState([]), [spendExit, setSpendExit] = useState(null);
    const alive = useRef(false), keys = useRef(null);
    const valid = () => alive.current && !!session && !session.locked &&
        getAppState().session === session && getAppState().chain === chain;

    async function rescan(k = keys.current) {
        if (!k || !valid()) return;
        say("Читаем анонимный пул и ищем свои поступления…");
        const v = await scan50(chain, k, (n, total) => valid() && say(`Читаем анонимный пул: ${n} из ${total}`));
        if (!valid()) return;
        const scope = await adopt504(k);
        if (!valid()) return;
        const r = reconcile504(scope, v);
        if (r.conflicts.some(p => p.sent || p.legacy)) fail("Отправленная операция не выполнена: её части баланса потрачены другой операцией.");
        setView(v);
        setAnonView504(v, r);
        setPending(pending50(scope));
        setExits(exits50(k.domain));
        say("");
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
            setOutTo("");
            ready({ session, chain, domain, own });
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
    async function run(title, fields, kind, prepare, warnings = [], after = null, extra = {}) {
        if (busy || !valid() || !keys.current || !view) return;
        const why = buildable50(view);
        if (why) { fail(why); return; }
        if (kind !== "shield" && kind !== "merge" && unresolved504(scope504(keys.current)).length) { fail(UNRESOLVED504); return; }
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
            const r = await one504({ chain, keys: k, kind, build: prepare, delay: delayOn, stillCurrent: valid, extra,
                say: t => valid() && say(t[0].toUpperCase() + t.slice(1)),
                pay: (deposit, amount, { onDispatch }) => sendCommittedValue(chain, session.secrets, {
                    confirmedDomain: net.domain, from: net.own, to: deposit, amount, fee: FEE_STANDARD, stillCurrent: valid, onDispatch,
                }) });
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
            if (alive.current) { lock(false); setPending(pending50(scope)); setExits(exits50(net.domain)); }
        }
    }

    // A kept operation: the same operation is sent again (it cannot be paid twice: same nullifiers). An unfunded
    // shield gets its deposit only after a separate confirmation, at most once across tabs (payDeposit504); for a
    // shield kept by v50.3 the wallet first looks for the payment in the open account's history.
    async function retry(p) {
        if (busy || !valid() || !keys.current) return;
        const k = keys.current, scope = scope504(k), nf = p.op.nf[0];
        lock(true); fail("");
        try {
            const rec = pending50(scope).find(x => x.op.nf[0] === nf);
            if (!rec) { say("Эта операция уже обработана."); return; }
            if (!valid()) return;
            mark50(scope, nf, { sent: true });
            let answer;
            try { answer = await submit50(chain, rec); }
            catch (e) {
                if (e?.outcome === "rejected") forget50(scope, nf);
                throw e;
            }
            let action = depositAction504(rec, answer);
            if (action === "unknown") {
                const rows = await chain.history(net.own, { limit: 100 }).catch(() => null);
                if (!Array.isArray(rows)) throw new Error("Не удалось проверить историю открытого счёта. Повторите позже.");
                action = rows.some(row => row?.from === net.own && row?.to === rec.deposit) ? "wait" : "legacy";
            }
            if (action === "wait") {
                say("Пополнение уже оплачено, платёж ещё не поступил. Проверьте позже; второй раз платить не нужно.");
                return;
            }
            if (action === "pay" || action === "legacy") {
                const due = due504(rec.op, answer);
                if (!await confirmAction({ kind: "Оплатить пополнение", fields: [
                    { label: "Сумма", value: formatLgn(String(due)) }, { label: "Комиссия", value: formatLgn(String(FEE_STANDARD)) },
                    { label: "Адрес депозита", value: rec.deposit, mono: true }],
                    note: action === "legacy"
                        ? "Пополнение подготовлено прежней версией кошелька. В истории открытого счёта платежа на этот адрес нет. " +
                          "Если вы оплатили его только что, отмените и проверьте позже. Платёж будет виден всем."
                        : "Пополнение подготовлено, но не оплачено. Платёж уйдёт с открытого баланса и будет виден всем.",
                    noteKind: action === "legacy" ? "warn" : "info", confirmLabel: "Оплатить" })) return;
                // After the confirmation: the latest record and the deposit balance are read again under the reservation.
                const paid = await payDeposit504({ scope, nf, stillCurrent: valid,
                    due: async r => due504(r.op, await submit50(chain, r)),
                    pay: (deposit, amount, { onDispatch }) => sendCommittedValue(chain, session.secrets, {
                        confirmedDomain: net.domain, from: net.own, to: deposit, amount, fee: FEE_STANDARD, stillCurrent: valid, onDispatch }) });
                if (paid.state === "busy" || paid.state === "wait") {
                    say("Это пополнение уже оплачивается (возможно, в другой вкладке). Второй раз платить не нужно.");
                    return;
                }
                if (paid.state === "gone") { say("Эта операция уже обработана."); return; }
            }
            say("Ждём включения в блок…");
            await settle50(chain, rec, { stillCurrent: valid, timeoutMs: 120_000 });
            await rescan();
        } catch (e) { if (valid()) fail(e?.message ?? "Проверка не удалась."); }
        finally { if (alive.current) { lock(false); setPending(pending50(scope)); } }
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
        if (busy || !valid() || !view || !outMicro) return;
        let target = exitMode === "main" ? net.own : outTo, index = null, number = null, skipped = 0;
        if (exitMode === "fresh") {
            // The local counter may be new (restore, another browser): the chain confirms the account was never used.
            say("Проверяем, что новый одноразовый счёт ещё не использовался…");
            const fresh = await freshExit50({
                reserve: after => reserveExit50(session.secrets, net.domain, after),
                address: i => address27(session.secrets, net.domain, i),
                lookup: a => chain.balance(a),
            }).finally(() => valid() && say(""));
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
            index === null ? {} : { exit: { domain: net.domain, index, number, address: target, amount: outMicro } });
    }
    async function findExits() {
        if (busy || !valid()) return;
        lock(true); say("Ищем одноразовые счета вывода…");
        try {
            const found = await recoverExits50({
                address: i => address27(session.secrets, net.domain, i),
                lookup: a => chain.balance(a),
            });
            if (!valid()) return;
            for (const f of found)
                if (!exits50(net.domain).some(e => e.index === f.index))
                    keepExit50({ domain: net.domain, index: f.index, number: f.n, address: f.address, amount: Number(f.balance), recovered: true, at: Date.now() });
            setExits(exits50(net.domain));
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
                <p class="muted small">Кошелёк по очереди запросит у шлюза балансы ваших одноразовых счетов, пока не встретит пять неиспользованных подряд.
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
                <p class="muted small">${p.legacy ? "Сохранена прежней версией кошелька: неизвестно, была ли она отправлена" +
                        (p.kind === "shield" && !p.depositTx ? " и оплачена." : ".")
                    : p.kind === "shield" && !p.depositTx ? "Пополнение не оплачено."
                    : p.sent ? "Отправлена, результат проверяется по блокчейну." : "Не отправлена."}</p>
                <${Button} kind="secondary" disabled=${busy} onClick=${() => retry(p)}>${p.kind === "shield" && !p.depositTx
                    ? "Проверить пополнение" : p.sent || p.legacy ? "Проверить" : "Отправить"}<//>
            </div>`)}
        <//>`}
    </div>`;
}
