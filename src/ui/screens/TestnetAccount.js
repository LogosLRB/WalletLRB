import { IssueStatement, ReceiveStatement } from "../Audit48.js";
import { verifyHistory } from "../../history44.js";
import { WalletUpdate } from "../WalletUpdate.js";
import { setRoute } from "../router.js";
import { useEffect, useState } from "preact/hooks";
import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { Card, Button, Notice, CopyPill, formatLgn, shortRid } from "../components.js";
import { grantAtHeight38, retryLocator38, registerNewAccount, registrationOffer } from "../../registration33.js";
import { protectedAccount } from "../../payment_policy.js";

function downloadGrant(grant, name = "logos-testnet-grant.json") {
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([grant.file], { type: "application/json" }));
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function GrantFile({ view, current }) {
    const [height, setHeight] = useState("");
    const [status, setStatus] = useState(null);
    const [busy, setBusy] = useState(false);
    const confirmed = view.grant?.file ? view.grant : status?.view.head === view.head ? status.grant : null;
    async function read() {
        if (busy || !current() || !/^[1-9][0-9]{0,14}$/.test(height)) return;
        setBusy(true);
        setStatus(null);
        let grant = null;
        try {
            grant = await grantAtHeight38(view.chain, { address: view.rid, domain: view.head.payment_network_domain },
                Number(height), current);
        } catch { /* No certificate is a safe failure. */ }
        if (current()) setStatus({ view, grant });
        setBusy(false);
    }
    return html`<details>
        <summary>Квитанция выдачи 100 LGN</summary>
        <p>Проверяется выдача для этого адреса. Текущий баланс проверяйте отдельно.</p>
        ${!view.grant?.file && html`<p>Запрос по высоте блока не создаёт новую заявку.</p>
            <label>Высота блока выдачи
                <input inputmode="numeric" autocomplete="off" disabled=${busy} value=${height}
                    onInput=${e => { setHeight(e.currentTarget.value); setStatus(null); }} />
            </label>
            <${Button} kind="secondary" disabled=${busy || !/^[1-9][0-9]{0,14}$/.test(height)}
                onClick=${read}>Проверить выдачу по высоте<//>
            ${status?.view.head === view.head && html`<p role="status">${confirmed?.text ?? "Выдача для этого адреса не подтверждена."}</p>`}`}
        ${confirmed && html`<p>Файл содержит публичный адрес, данные блока и подписи.</p>
            <${Button} kind="secondary" onClick=${() => { if (current()) downloadGrant(confirmed); }}>Сохранить квитанцию выдачи<//>
            <p><a href="/explorer/#local" target="_blank" rel="noopener noreferrer">Проверить квитанцию локально</a></p>`}
    </details>`;
}

function PaymentHistory({ view, current, row }) {
    const [busy, checking] = useState(false);
    const [answer, setAnswer] = useState(null);
    const status = answer?.row === row ? answer : null;
    const [publicRow, disclose] = useState(null);
    useEffect(() => {
        const hide = () => { if (document.hidden) disclose(null); };
        document.addEventListener("visibilitychange", hide);
        return () => document.removeEventListener("visibilitychange", hide);
    }, []);
    async function check() {
        if (busy || !current()) return;
        checking(true);
        setAnswer(null);
        let receipt = null;
        try { receipt = await verifyHistory(view.chain, view.head, view.rid, row, current); }
        catch { /* Missing evidence does not establish a bad transfer. */ }
        if (current()) { setAnswer({ row, receipt }); checking(false); }
    }
    return html`<div class="history-payment">
        <p>${row.from === view.rid ? "Отправлено" : "Получено"} ${formatLgn(row.amount)}
            · блок ${row.height}</p>
        <button type="button" class="signature-check" onClick=${check} disabled=${busy}>
            ${busy ? "Проверяем…" : "Проверить подписи"}</button>
        ${status && html`<p role="status">${status.receipt
            ? "Блок " + row.height + ". Проверены обе подписи отправителя и " + status.receipt.voters.length +
              " из 4 валидаторов · Ed25519 и ML-DSA-65."
            : "Подписи не подтверждены. Обновите историю и повторите проверку."}</p>`}
        ${status?.receipt && html`<p>Файл содержит публичные данные блока.
            <button type="button" class="signature-check" onClick=${() => {
                if (current()) downloadGrant({file:JSON.stringify(status.receipt.record)}, "logos-receipt-" + row.height + ".json");
            }}>Сохранить квитанцию</button>
            <a href="/explorer/#local" rel="noopener noreferrer" target="_blank">Проверить файл локально</a></p>`}
        ${status?.receipt && html`<${IssueStatement} record=${status.receipt.record} row=${row} owner=${view.rid} current=${current} />`}
        <details open=${publicRow === row} onToggle=${e => disclose(e.currentTarget.open && !document.hidden ? row : null)}>
            <summary>Публичный поиск</summary>
            ${publicRow === row && html`<p>Идентификатор попадёт в ссылку и может сохраниться в истории браузера.
                Эксплорер отправит его серверу после нажатия «Найти».</p>
                <a href=${"/explorer/#lookup=" + row.txid} rel="noreferrer noopener">${shortRid(row.txid, 10, 10)}</a>`}
        </details>
    </div>`;
}

// A history entry is an index record. Only a separate node receipt asserts finality.
export function TestnetAccount({ receive }) {
    const { session, chain } = useAppState();
    const [seq, refresh] = useState(0);
    const [snapshot, show] = useState(null);
    const [error, fail] = useState(null);
    const [progress, update] = useState(null);
    const sameAccount = () => session && !session.locked && session === getAppState().session &&
        chain === getAppState().chain;
    useEffect(() => {
        let cancelled = false;
        let timer;
        const retry = ms => { timer = setTimeout(() => {
            if (current()) refresh(n => n + 1);
        }, ms); };
        const current = () => !cancelled && sameAccount();
        show(null);
        fail(null);
        setAppState({ head: null, balance: null });
        if (!current() || !chain) return;
        const requested = session.autoGrant33 || session.requestGrant33;
        update("Проверяем сеть и счёт…");
        (async () => {
            const head = await chain.head();
            if (head.threshold !== 3 || !head.synthetic_only ||
                !/^logos-lrb21-test-[a-f0-9]{32}$/.test(head.chain_id))
                throw new Error("Сеть LRB21 не подтверждена.");
            if (!current()) return;
            const policy = protectedAccount(head, chain.paymentNetworkDomain, session.secrets);
            if (!policy.address) throw new Error(policy.error);
            const rid = policy.address;
            if (requested && !session.grant33) update("Проверяем заявку на 100 тестовых LGN…");
            const grant = await registerNewAccount(chain, session, head, policy, current);
            if (!current()) return;
            const balance = await chain.balance(rid);
            if (!current()) return;
            const status = grant ?? registrationOffer(head, balance, policy);
            const view = { rid, head, balance, history: null, session, chain, grant: status };
            setAppState({ head, balance });
            show(view);
            update(null);
            if (status?.wait) retry(head.distribution ? 6500 : 30000);
            if (receive) return;
            const rows = await chain.history(rid, { limit: 20 }).catch(() => null);
            if (!current()) return;
            const history = Array.isArray(rows) && rows.every(row =>
                (row.from === rid || row.to === rid) && /^[a-f0-9]{64}$/.test(row.txid) &&
                Number.isSafeInteger(row.amount) && row.amount > 0) ? rows : null;
            show({ ...view, history });
        })().catch(e => {
            if (!current()) return;
            update(null);
            if (requested && !session.grant33) retry(30000);
            fail(e?.kind === "transport" ? e.message : "Невозможно подтвердить счёт и сеть. Проверьте подключение и повторите.");
        });
        return () => { cancelled = true; clearTimeout(timer); };
    }, [session, chain, seq, receive]);
    const data = snapshot?.session === session && snapshot.chain === chain ? snapshot : null;
    const reload = () => refresh(v => v + 1);
    function requestGrant() {
        if (!sameAccount() || session.requestGrant33 || !data?.grant?.request) return;
        session.requestGrant33 = { rid: data.rid, domain: data.head.payment_network_domain };
        reload();
    }
    return html`<div class="screen">
        <${WalletUpdate} canOpen=${!!data && !progress && !data.grant?.wait} />
        <${Card} kind="hero" title=${receive ? "Получить тестовые LGN" : "Тестовые LGN · lrbpq2"}>
            <p>Новая Testnet LRB21. Старая история и балансы в неё не переносятся.
               Используйте отдельный тестовый кошелёк.</p>
            ${progress && html`<p role="status">${progress}</p>`}
            ${error ? html`<${Notice} kind="error">${error}<//>` : null}
            ${data && html`
                <div class="balance-headline"><span class="balance-amount">${formatLgn(data.balance.balance)}</span></div>
                ${data.grant && html`<p role="status">${data.grant.text}</p>`}
                ${data.grant?.request && html`
                    <${Button} onClick=${requestGrant}>Запросить 100 тестовых LGN<//>
                `}
                ${data.grant?.retry && html`
                    <${Button} onClick=${reload}>${data.grant.proofOnly ? "Повторить проверку" : "Повторить запрос"}<//>
                `}
                ${data.grant?.proofOnly && html`
                    <${Button} kind="secondary" onClick=${() => {
                        if (!sameAccount()) return;
                        retryLocator38(chain, session, { address: data.rid, domain: data.head.payment_network_domain });
                        reload();
                    }}>Повторно отправить заявку на выдачу<//>
                `}
                ${(data.grant?.file || (!data.grant?.wait && data.head.distribution?.issued > 0)) &&
                    html`<${GrantFile} view=${data} current=${sameAccount} />`}
                <p>Финализирован блок ${data.head.finalized}</p>
                <code class="rid-full">${data.rid}</code>
                <${CopyPill} text=${data.rid} label="Скопировать адрес" />
                ${receive && html`<p>Для получения перевода передайте отправителю только публичный адрес.</p>`}
                <details><summary>Сеть и подписи</summary>
                    <p>Chain ID · идентификатор сети</p><code class="rid-full">${data.head.chain_id}</code>
                    <p>Домен подписи</p><code class="rid-full">${data.head.payment_network_domain}</code>
                    <p>Кошелёк подписывает перевод ключами Ed25519 и ML-DSA-65. В блоке видны сумма и оба адреса.</p>
                </details>
            `}
            ${import.meta.env?.VITE_LOGOS_STEALTH27 === "1" && html`
                <${Button} kind="secondary" onClick=${() => setRoute("/stealth")}>Стелс-RID · разовый адрес<//>
            `}
            ${import.meta.env?.VITE_LOGOS_SHIELDED50 === "1" && data?.head?.shielded?.format === "shielded50-v1" && html`
                <${Button} kind="secondary" onClick=${() => setRoute("/shielded")}>Скрытые платежи · CANDIDATE<//>
            `}
            <${Button} kind="secondary" disabled=${!!progress} onClick=${reload}>Обновить<//>
        <//>
        ${data && !receive && html`<${Card} title="Последние переводы">
            <${ReceiveStatement} current=${sameAccount} />
            ${!data.history ? "История временно недоступна." : !data.history.length ? "Переводов пока нет." :
                data.history.map(row => html`<${PaymentHistory} view=${data} row=${row}
                    current=${sameAccount} key=${row.txid} />`)}
        <//>`}
    </div>`;
}
