// LRB50 candidate (Testnet D only): shielded notes. Amounts and recipients inside the pool are
// not published; deposits into and withdrawals from the pool remain visible ordinary payments.
import { useEffect, useRef, useState } from "preact/hooks";
import { html } from "../htm.js";
import { Button, Card, CopyPill, Notice, formatLgn } from "../components.js";
import { getAppState, useAppState } from "../state.js";
import { setRoute } from "../router.js";
import { confirmAction } from "../verify.js";
import { liveHead37 } from "../../local_stealth37.js";
import { protectedAccount } from "../../payment_policy.js";
import { sendCommittedValue } from "../../stealth_send.js";
import { address27 } from "../../stealth27.js";
import { Send } from "./Send.js";
import {
    shieldWarnings50, exitWarnings50, randomDelay50, wait50, connection50, wasmAvailable50, MIN_OPS50,
    freshExit50, reserveExit50, recoverExits50, exitNumber50,
} from "../../privacy50.js";
import {
    FEE50, MAX50, keys50, dispose50, scan50, parseAddress50, prepareShield50, prepareTransfer50,
    prepareMerge50, prepareUnshield50, submit50, settle50, pending50, remember50, forget50, selectNotes50,
} from "../../shielded50.js";

// Exits to the wallet's own single-use accounts (public data and a local index only).
const EXITS = "logos-shielded50-exits";
export function exits50(domain) {
    try { return JSON.parse(localStorage.getItem(EXITS) || "[]").filter(e => e?.domain === domain && Number.isSafeInteger(e.index)); }
    catch { return []; }
}
function keepExit50(row) {
    let all = [];
    try { all = JSON.parse(localStorage.getItem(EXITS) || "[]"); } catch { all = []; }
    all = all.filter(e => !(e?.domain === row.domain && e?.index === row.index));
    all.push(row);
    localStorage.setItem(EXITS, JSON.stringify(all.slice(-64)));
}
const listOf = items => html`<ul>${items.map((t, i) => html`<li key=${i}>${t}</li>`)}</ul>`;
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
const kinds = { shield: "Скрытие", transfer: "Скрытый перевод", unshield: "Вывод" };

export function Shielded() {
    const { chain, session } = useAppState();
    const [net, ready] = useState(null), [view, setView] = useState(null);
    const [error, fail] = useState(""), [status, say] = useState(""), [busy, lock] = useState(false);
    const [shieldAmount, setShieldAmount] = useState("");
    const [to, setTo] = useState(""), [amount, setAmount] = useState(""), [memo, setMemo] = useState("");
    const [outTo, setOutTo] = useState(""), [outAmount, setOutAmount] = useState("");
    const [pending, setPending] = useState([]);
    const [exitMode, setExitMode] = useState("fresh"), [delayOn, setDelayOn] = useState(false);
    const [conn, setConn] = useState(null), [exits, setExits] = useState([]), [spendExit, setSpendExit] = useState(null);
    const alive = useRef(false), keys = useRef(null);
    const valid = () => alive.current && !!session && !session.locked &&
        getAppState().session === session && getAppState().chain === chain;

    async function rescan(k = keys.current) {
        if (!k || !valid()) return;
        say("Читаем общий список нот и ищем свои…");
        const v = await scan50(chain, k, (n, total) => valid() && say(`Прочитано нот: ${n} из ${total}`));
        if (!valid()) return;
        setView(v);
        setPending(pending50(k.domain));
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

    // Build -> keep locally -> node verifies -> (shield: pay deposit) -> wait for inclusion.
    async function run(title, fields, prepare, deposit = false, warnings = [], after = null) {
        if (busy || !valid() || !keys.current || !view) return;
        const warn = [...warnings, ...CLASSICAL(conn)];
        const base = "Доказательство строится в браузере, ключи не покидают устройство." +
            (delayOn ? " Операция уйдёт в случайный момент в течение 1–15 минут, не закрывайте вкладку." : "");
        const note = warn.length ? html`<p>${base}</p><p><b>Что может связать эту операцию с вами:</b></p>${listOf(warn)}` : base;
        if (!await confirmAction({ kind: title, fields, note, noteKind: warn.length ? "warn" : "info",
            confirmLabel: warn.length ? "Понимаю, отправить" : undefined })) return;
        lock(true); fail("");
        try {
            say("Строим доказательство в браузере…");
            const built = await prepare();
            if (!valid()) return;
            remember50(net.domain, built);
            if (delayOn) await wait50(randomDelay50(), { stillCurrent: valid,
                onTick: s => say(`Случайная задержка: отправка через ${s} с. Операция уже сохранена на устройстве.`) });
            say("Узел проверяет доказательство…");
            const answer = await submit50(chain, built);
            if (deposit && answer.status === "queued") {
                const have = BigInt(answer.deposit_balance ?? "0");
                if (have < BigInt(built.op.pub_in)) {
                    say("Переводим сумму на разовый адрес депозита…");
                    await sendCommittedValue(chain, session.secrets, {
                        confirmedDomain: net.domain, from: net.own, to: built.deposit,
                        amount: BigInt(built.op.pub_in) - have, fee: FEE50, stillCurrent: valid,
                    });
                }
            }
            say("Ждём включения в блок…");
            const height = await settle50(chain, built, { stillCurrent: valid });
            forget50(net.domain, built.op.nf[0]);
            if (after) after(height);
            await rescan();
            setShieldAmount(""); setAmount(""); setMemo(""); setTo(""); setOutAmount("");
        } catch (e) {
            if (valid()) { fail(e?.message ?? "Операция не выполнена."); say(""); setPending(pending50(net.domain)); }
        } finally {
            if (alive.current) lock(false);
        }
    }

    async function retry(p) {
        if (busy || !valid()) return;
        lock(true); fail("");
        try {
            const answer = await submit50(chain, p);
            say(answer.status === "spent" ? "Операция уже в блоке." : "Операция снова в очереди узла.");
            if (answer.status === "spent") forget50(net.domain, p.op.nf[0]);
            await rescan();
        } catch (e) { if (valid()) fail(e?.message ?? "Повтор не удался."); }
        finally { if (alive.current) lock(false); }
    }

    if (spendExit) return html`<div class="screen">
        <${Button} kind="secondary" onClick=${() => setSpendExit(null)}>Назад к скрытым платежам<//>
        <${Send} single=${spendExit} />
    </div>`;
    const good = net && net.session === session && net.chain === chain;
    if (!good) return html`<div class="screen" role="status">${error || "Сверяем сеть…"}</div>`;
    const k = keys.current;
    const free = view?.notes.filter(n => !n.spent && n.value > 0) ?? [];
    const shieldMicro = parseMicro50(shieldAmount), sendMicro = parseMicro50(amount), outMicro = parseMicro50(outAmount);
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
        const spends = selectNotes50(view.notes, outMicro + FEE50) ?? [];
        const warnings = exitWarnings50({ state: view.state, height: tip, spends, amount: outMicro,
            recipient: target, mainAddress: net.own, fresh: exitMode === "fresh" });
        await run("Вывод из пула", [
            { label: "Получатель", value: index !== null ? `Новый одноразовый счёт № ${number}` : target },
            ...(index !== null ? [{ label: "Адрес", value: target, mono: true },
                { label: "Проверка в сети", value: skipped ? `счёт не использовался (пропущено занятых: ${skipped})` : "счёт не использовался" }] : []),
            { label: "Сумма", value: formatLgn(String(outMicro)) },
            { label: "Комиссия", value: "0,000783 LGN" },
        ], () => prepareUnshield50(k, view, view.notes, target, outMicro), false, warnings, height => {
            if (index === null) return;
            keepExit50({ domain: net.domain, index, number, address: target, amount: outMicro, height, at: Date.now() });
            setExits(exits50(net.domain));
        });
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
    let validTo = false;
    try { parseAddress50(to); validTo = true; } catch { /* not a shielded address */ }

    return html`<div class="screen">
        <${Card} kind="hero" title="Скрытые платежи · CANDIDATE">
            <p>Только Testnet D. Внутри пула суммы, отправитель и получатель не публикуются.
               Пополнение пула и вывод из него видны как обычные переводы. Комиссия каждой операции 0,000783 LGN.</p>
            <p class="muted small" data-testid="pq-connection">${conn === null ? "Проверяем соединение…"
                : conn.pq === true ? `Соединение с сайтом постквантовое: ${conn.kex}.`
                : conn.pq === false ? `Соединение с сайтом классическое (${conn.kex}). Обновите браузер, чтобы обмен ключами был постквантовым.`
                : "Тип обмена ключами с сайтом проверить не удалось."}
               IP-адрес видит Cloudflare. Чтобы его скрыть, откройте сайт в Tor Browser на уровне безопасности «Стандартный»: Cloudflare сам отдаёт ему onion-адрес.</p>
            ${status && html`<p role="status">${status}</p>`}
            ${error && html`<${Notice} kind="error">${error}<//>`}
            ${view && html`
                <div class="balance-headline"><span class="balance-amount">${formatLgn(String(view.balance))}</span></div>
                <p>Скрытых нот: ${free.length}. Всего нот в пуле: ${view.count}, операций: ${Number.isSafeInteger(ops) ? ops : "—"}.</p>
                ${Number.isSafeInteger(ops) && ops < MIN_OPS50 && html`<${Notice} kind="warn">В пуле пока мало операций (${ops}).
                    Пока участников мало, вход и выход можно сопоставить по суммам и времени. Пользуйтесь круглыми суммами
                    и не выводите сразу после пополнения.<//>`}
                ${free.length > 0 && html`<details><summary>Ваши скрытые ноты и заметки</summary>
                    <ul>${free.map(n => html`<li key=${n.index}>${formatLgn(String(n.value))}, блок ${n.height}${n.memo
                        ? html`. Заметка отправителя (не проверяется сетью): «${n.memo}»` : ""}</li>`)}</ul>
                </details>`}`}
            ${k && html`<details><summary>Скрытый адрес для получения</summary>
                <p>Адрес содержит открытые ключи X25519 и ML-KEM-768 для шифрования нот.</p>
                <code class="rid-full">${k.address.slice(0, 48)}…</code>
                <${CopyPill} text=${k.address} label="Скопировать скрытый адрес" />
            </details>`}
            <${Button} kind="secondary" disabled=${busy} onClick=${() => rescan().catch(e => fail(e.message))}>Обновить<//>
            <${Button} kind="secondary" disabled=${busy} onClick=${() => setRoute("/dashboard")}>Назад<//>
        <//>
        <${Card} title="Скрыть LGN">
            <p>Сумма уйдёт с вашего адреса lrbpq2 на разовый адрес депозита и превратится в скрытую ноту.</p>
            ${field("Сумма, LGN", shieldAmount, setShieldAmount, busy, "decimal")}
            <${Button} disabled=${busy || !shieldMicro || shieldMicro <= FEE50} onClick=${() => run("Скрыть LGN", [
                { label: "Сумма", value: formatLgn(String(shieldMicro)) },
                { label: "В скрытой ноте", value: formatLgn(String(shieldMicro - FEE50)) },
                { label: "Комиссии", value: "0,000783 LGN за перевод на депозит и 0,000783 LGN из пула" },
            ], () => prepareShield50(k, view, shieldMicro), true, shieldWarnings50({ state: view?.state, amount: shieldMicro }))}>Скрыть<//>
        <//>
        <${Card} title="Скрытый перевод">
            ${field("Скрытый адрес получателя (lrbz50.)", to, setTo, busy)}
            ${field("Сумма, LGN", amount, setAmount, busy, "decimal")}
            ${field("Заметка (до 39 байт, видна только получателю)", memo, setMemo, busy)}
            <${Button} disabled=${busy || !validTo || !sendMicro} onClick=${() => run("Скрытый перевод", [
                { label: "Получатель", value: to.slice(0, 24) + "…" },
                { label: "Сумма", value: formatLgn(String(sendMicro)) },
                { label: "Комиссия", value: "0,000783 LGN" },
            ], () => prepareTransfer50(k, view, view.notes, to, sendMicro, memo))}>Отправить скрыто<//>
        <//>
        <${Card} title="Вывести на адрес lrbpq2">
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
            ${free.length >= 2 && html`<${Button} kind="secondary" disabled=${busy} onClick=${() => run("Объединить ноты", [
                { label: "Ноты", value: "две крупнейшие" }, { label: "Комиссия", value: "0,000783 LGN" },
            ], () => prepareMerge50(k, view, view.notes))}>Объединить две ноты<//>`}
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
            ${pending.map(p => html`<div key=${p.op.nf[0]}>
                <p>${kinds[p.kind] ?? "Операция"} · ${new Date(p.at).toLocaleString("ru-RU")}
                   ${p.deposit ? " · депозит " + formatLgn(String(p.op.pub_in)) : ""}</p>
                ${p.deposit && html`<code class="rid-full">${p.deposit}</code>`}
                <${Button} kind="secondary" disabled=${busy} onClick=${() => retry(p)}>Отправить повторно<//>
            </div>`)}
        <//>`}
    </div>`;
}
