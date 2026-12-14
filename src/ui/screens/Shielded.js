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
import {
    FEE50, MAX50, keys50, dispose50, scan50, parseAddress50, prepareShield50, prepareTransfer50,
    prepareMerge50, prepareUnshield50, submit50, settle50, pending50, remember50, forget50,
} from "../../shielded50.js";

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
        say("");
    }

    useEffect(() => {
        alive.current = true;
        ready(null); setView(null); fail(""); say(""); lock(false);
        if (chain && session) (async () => {
            const head = await liveHead37(chain, session, valid);
            if (!valid()) return;
            if (!head.shielded || head.shielded.format !== "shielded50-v1")
                throw Error("Скрытые платежи в этой сети пока не включены.");
            const domain = chain.paymentNetworkDomain;
            const k = await keys50(session.secrets, domain);
            if (!valid()) { dispose50(k); return; }
            keys.current = k;
            const own = protectedAccount(head, domain, session.secrets).address;
            setOutTo(own ?? "");
            ready({ session, chain, domain, own });
            await rescan(k);
        })().catch(e => { if (valid()) { fail(e?.message ?? "Скрытые платежи недоступны."); say(""); } });
        return () => {
            alive.current = false;
            if (keys.current) { dispose50(keys.current); keys.current = null; }
        };
    }, [session, chain]);

    // Build -> keep locally -> node verifies -> (shield: pay deposit) -> wait for inclusion.
    async function run(title, fields, prepare, deposit = false) {
        if (busy || !valid() || !keys.current || !view) return;
        if (!await confirmAction({ kind: title, fields, note: "Доказательство строится в браузере, ключи не покидают устройство." })) return;
        lock(true); fail("");
        try {
            say("Строим доказательство в браузере…");
            const built = await prepare();
            if (!valid()) return;
            remember50(net.domain, built);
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
            await settle50(chain, built, { stillCurrent: valid });
            forget50(net.domain, built.op.nf[0]);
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

    const good = net && net.session === session && net.chain === chain;
    if (!good) return html`<div class="screen" role="status">${error || "Сверяем сеть…"}</div>`;
    const k = keys.current;
    const free = view?.notes.filter(n => !n.spent && n.value > 0) ?? [];
    const shieldMicro = parseMicro50(shieldAmount), sendMicro = parseMicro50(amount), outMicro = parseMicro50(outAmount);
    let validTo = false;
    try { parseAddress50(to); validTo = true; } catch { /* not a shielded address */ }

    return html`<div class="screen">
        <${Card} kind="hero" title="Скрытые платежи · CANDIDATE">
            <p>Только Testnet D. Внутри пула суммы, отправитель и получатель не публикуются.
               Пополнение пула и вывод из него видны как обычные переводы. Комиссия каждой операции 0,000783 LGN.</p>
            ${status && html`<p role="status">${status}</p>`}
            ${error && html`<${Notice} kind="error">${error}<//>`}
            ${view && html`
                <div class="balance-headline"><span class="balance-amount">${formatLgn(String(view.balance))}</span></div>
                <p>Скрытых нот: ${free.length}. Всего нот в пуле: ${view.count}.</p>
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
            ], () => prepareShield50(k, view, shieldMicro), true)}>Скрыть<//>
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
            ${field("Адрес lrbpq2", outTo, setOutTo, busy)}
            ${field("Сумма, LGN", outAmount, setOutAmount, busy, "decimal")}
            <${Button} disabled=${busy || !outMicro || !outTo.startsWith("lrbpq2_")} onClick=${() => run("Вывод из пула", [
                { label: "Получатель", value: outTo },
                { label: "Сумма", value: formatLgn(String(outMicro)) },
                { label: "Комиссия", value: "0,000783 LGN" },
            ], () => prepareUnshield50(k, view, view.notes, outTo, outMicro))}>Вывести<//>
            ${free.length >= 2 && html`<${Button} kind="secondary" disabled=${busy} onClick=${() => run("Объединить ноты", [
                { label: "Ноты", value: "две крупнейшие" }, { label: "Комиссия", value: "0,000783 LGN" },
            ], () => prepareMerge50(k, view, view.notes))}>Объединить две ноты<//>`}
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
