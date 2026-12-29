import { useEffect, useRef, useState } from "preact/hooks";
import { html } from "./htm.js";
import { Button, Card, CopyPill, Notice, formatLgn } from "./components.js";
import { issue51, receipt51, recover51, readReceipt51 } from "../receipt51.js";
import { history51, spend51 } from "../khe_payment.js";
import { readPaymentStatus } from "../payment_policy.js";
import { AccountActivity } from "./screens/TestnetAccount.js";
import { getAppState } from "./state.js";
import { FEE_STANDARD, transferDebit } from "../fees.js";

const integer = value => {
    if (!/^(0|[1-9][0-9]{0,14})$/.test(String(value))) throw Error("Укажите целое число.");
    return Number(value);
};

// KHE: each issued address commits to a fresh Ed25519 + ML-DSA-65 pair
// derived from the wallet root by index. The spend sends only those one-time
// public keys and signatures; the root public keys remain off-chain.
export function KheD({ chain, session, domain, counter, setCounter }) {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [index, setIndex] = useState(null);
    const [address, setAddress] = useState("");
    const [lookup, setLookup] = useState("");
    const [to, setTo] = useState("");
    const [amount, setAmount] = useState("");
    const [view, setView] = useState(null);
    const [ticket, setTicket] = useState(null);
    const [status, setStatus] = useState(null);
    const mounted = useRef(true), running = useRef(false);
    useEffect(() => () => { mounted.current = false; }, []);
    const current = () => mounted.current && !session.locked && getAppState().session === session &&
        getAppState().chain === chain && chain.paymentNetworkDomain === domain;
    const pending = ticket && !["verified", "rejected", "expired"].includes(status?.state);
    useEffect(() => {
        if (!ticket) return;
        let cancelled = false, timer, attempts = 0;
        const valid = () => !cancelled && current();
        const poll = async () => {
            const result = await readPaymentStatus(chain, ticket, valid);
            if (!valid()) return;
            if (result.terminal || ++attempts >= 20) setStatus(result);
            else timer = setTimeout(poll, 1500);
        };
        poll();
        return () => { cancelled = true; clearTimeout(timer); };
    }, [ticket, chain, session, domain]);
    const reset = () => {
        setTicket(null); setStatus(null); setView(null); setTo(""); setAmount("");
    };

    const run = action => async () => {
        if (running.current || !current()) return;
        running.current = true;
        setBusy(true); setError("");
        try { await action(); }
        catch (e) { setError(e?.kind ? "Не удалось получить данные сети." : e?.message || "Операция не завершена."); }
        finally { running.current = false; setBusy(false); }
    };
    const issue = run(async () => {
        const result = await issue51(session.secrets, domain, counter ?? 0, current);
        reset();
        setIndex(result.index);
        setAddress(result.address);
        setCounter?.(result.index);
    });
    const restore = run(async () => {
        const i = integer(lookup);
        if (!i) throw Error("Укажите номер KHE-адреса.");
        // Recovery must commit the high-water mark before exposing the
        // address. Otherwise a reload on this device could issue index i
        // again after a restore from another device.
        const restored = await recover51(session.secrets, domain,
            // recover51 also verifies that the address belongs to this root.
            // The one-index range is sufficient because the user supplied it.
            // Keep a known newer local high-water mark if React is ahead.
            receipt51(session.secrets, domain, i),
            { first: i, last: i, through: Math.max(counter ?? 0, i), current });
        reset();
        readReceipt51(restored.address, domain);
        setIndex(restored.index); setAddress(restored.address);
        setCounter?.(restored.lastIssued);
    });
    const refresh = run(async () => {
        setView(null);
        setView(await history51(chain, session, domain, address, current));
    });
    const send = run(async () => {
        if (pending || !address || index === null) return;
        const result = await spend51(chain, session, domain, { index, from: address, to, amount: integer(amount) }, current);
        if (!current()) return;
        reset();
        setTicket(result);
    });

    const quote = /^[1-9][0-9]{0,14}$/.test(amount) ? transferDebit(Number(amount), FEE_STANDARD) : null;
    return html`<${Card} title="KHE · одно зачисление">
        <p>Каждый KHE-адрес lrbpq2_once_ — отдельная пара Ed25519 и ML-DSA-65. В расходе публикуются только
        её открытые ключи и подписи; корневые ключи кошелька остаются в кошельке. Адрес
        допускает одно зачисление; для нового платежа создайте новый KHE-адрес.</p>
        ${counter === null && html`<p role="status">Проверяем нумерацию кошелька…</p>`}
        ${counter === -1 && html`<${Notice} kind="error">Хранилище недоступно; KHE-адрес не создан.<//>`}
        <${Button} disabled=${busy || pending || counter === -1} onClick=${issue}>
            ${address ? "Создать новый KHE-адрес" : "Создать KHE-адрес"}
        <//>
        ${address && html`
            <p>Номер KHE-адреса: ${index}. Сохраните его для восстановления.</p>
            <code class="rid-full" data-khe="address">${address}</code>
            <${CopyPill} text=${address} label="Скопировать KHE-адрес" />
            <p>Отправлять средства на этот адрес можно один раз. После зачисления откройте
            расход ниже; сумма и получатель остаются публичными.</p>
            <p>При обновлении узел увидит запросы баланса и истории этого адреса.</p>
            <${Button} disabled=${busy} kind="secondary" onClick=${refresh}>Обновить баланс и историю<//>
            ${view && html`
                <p>Баланс по данным узла: ${formatLgn(view.balance.balance)}.</p>
                <${AccountActivity} view=${view} current=${current} key=${address} />
            `}
            <label class="field"><span class="field-label">Получатель KHE-расхода</span>
                <input class="field-input" type="text" autocomplete="off" value=${to}
                    onInput=${e => setTo(e.target.value.trim())} disabled=${busy} /></label>
            <label class="field"><span class="field-label">Сумма, микро-LGN</span>
                <input class="field-input" type="text" inputmode="numeric" autocomplete="off"
                    value=${amount} onInput=${e => setAmount(e.target.value.trim())} disabled=${busy} /></label>
            ${quote && html`<p>Комиссия ${formatLgn(quote.fee)} · всего к списанию ${formatLgn(quote.total)}.</p>`}
            <${Button} disabled=${busy || pending || !to || !quote} kind="secondary" onClick=${send}>Отправить с KHE-адреса<//>
            <p>Кошелёк указывает fee 783. При fee 0 или 783 спишется сумма плюс 783 микро-LGN.</p>
            ${ticket && html`<p role="status">
                ${status?.state === "verified" ? "Финализация проверена в блоке " + status.height +
                    ". Проверены обе подписи отправителя и " + status.count + " из 4 валидаторов."
                    : status?.state === "rejected" ? "Узел отклонил перевод."
                    : status?.state === "expired" ? "Срок ожидания истёк. Сверьте историю."
                    : status ? "Финализация не подтверждена. Не повторяйте перевод."
                    : ticket.uncertain ? "Ответ узла не подтверждён. Проверяем локальный TXID."
                    : "Ожидаем сертификат финализации."}
                TXID: <code>${ticket.id}</code></p>`}
            ${pending && status && html`<${Button} disabled=${busy} kind="secondary"
                onClick=${() => { setStatus(null); setTicket({ ...ticket }); }}>Повторить проверку<//>`}
        `}
        <label class="field"><span class="field-label">Восстановить KHE-адрес по номеру</span>
            <input class="field-input" type="text" inputmode="numeric" autocomplete="off" value=${lookup}
                onInput=${e => setLookup(e.target.value.trim())} disabled=${busy} /></label>
        <${Button} disabled=${busy || pending || !lookup} kind="secondary" onClick=${restore}>Показать адрес<//>
        ${error && html`<${Notice} kind="error">${error}<//>`}
    <//>`;
}
