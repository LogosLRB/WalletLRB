import { setRoute } from "../router.js";
import { useEffect, useState } from "preact/hooks";
import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { Card, Button, Notice, CopyPill, formatLgn, shortRid } from "../components.js";
import { registerNewAccount } from "../../registration33.js";
import { protectedAccount } from "../../payment_policy.js";

// A history entry is an index record. Only a separate node receipt asserts finality.
export function TestnetAccount({ receive }) {
    const { session, chain } = useAppState();
    const [seq, refresh] = useState(0);
    const [snapshot, show] = useState(null);
    const [error, fail] = useState(null);
    useEffect(() => {
        let cancelled = false;
        let timer;
        const retry = ms => { timer = setTimeout(() => {
            if (current()) refresh(n => n + 1);
        }, ms); };
        const current = () => !cancelled && session === getAppState().session &&
            chain === getAppState().chain;
        show(null);
        fail(null);
        setAppState({ head: null, balance: null });
        if (!session || !chain) return;
        (async () => {
            const head = await chain.head();
            if (head.threshold !== 3 || !head.synthetic_only ||
                !/^logos-lrb21-test-[a-f0-9]{32}$/.test(head.chain_id))
                throw new Error("Сеть LRB21 не подтверждена.");
            if (!current()) return;
            const policy = protectedAccount(head, chain.paymentNetworkDomain, session.secrets);
            if (!policy.address) throw new Error(policy.error);
            const rid = policy.address;
            const grant = await registerNewAccount(chain, session, head, policy);
            if (!current()) return;
            const balance = await chain.balance(rid);
            if (!current()) return;
            const rows = receive ? [] : await chain.history(rid, { limit: 20 }).catch(() => null);
            if (!current()) return;
            const history = Array.isArray(rows) && rows.every(row =>
                (row.from === rid || row.to === rid) && /^[a-f0-9]{64}$/.test(row.txid) &&
                Number.isSafeInteger(row.amount) && row.amount > 0) ? rows : null;
            setAppState({ head, balance });
            show({ rid, head, balance, history, session, grant });
            if (grant?.wait) retry(head.distribution ? 6500 : 30000);
        })().catch(() => {
            if (current() && session.autoGrant33 && !session.grant33) retry(30000);
            if (current()) fail("Невозможно подтвердить счёт и сеть. Проверьте подключение и повторите.");
        });
        return () => { cancelled = true; clearTimeout(timer); };
    }, [session, chain, seq, receive]);
    const data = snapshot?.session === session ? snapshot : null;
    return html`<div class="screen">
        <${Card} kind="hero" title=${receive ? "Получить тестовые LGN" : "Тестовые LGN · lrbpq2"}>
            <p>Новая Testnet LRB21. Старая история и балансы в неё не переносятся.
               Используйте отдельный тестовый кошелёк.</p>
            ${error ? html`<${Notice} kind="error">${error}<//>` : null}
            ${data && html`
                <div class="balance-headline"><span class="balance-amount">${formatLgn(data.balance.balance)}</span></div>
                ${data.grant && html`<p role="status">${data.grant.text}</p>`}
                <p>Финализирован блок ${data.head.finalized}</p>
                <code class="rid-full">${data.rid}</code>
                <${CopyPill} text=${data.rid} label="Скопировать адрес" />
                ${receive && html`<p>Для получения тестовых LGN передайте координатору тестирования только этот публичный адрес.</p>`}
                <details><summary>Идентификатор сети</summary><code class="rid-full">${data.head.chain_id}</code></details>
            `}
            ${import.meta.env?.VITE_LOGOS_STEALTH27 === "1" && html`
                <${Button} kind="secondary" onClick=${() => setRoute("/stealth")}>Разовый адрес · опытный режим<//>
            `}
            <${Button} kind="secondary" onClick=${() => refresh(v => v + 1)}>Обновить<//>
        <//>
        ${data && !receive && html`<${Card} title="Последние переводы">
            ${!data.history ? "История временно недоступна." : !data.history.length ? "Переводов пока нет." :
                data.history.map(row => html`<p key=${row.txid}>
                    ${row.from === data.rid ? "Отправлено" : "Получено"} ${formatLgn(row.amount)}
                    <br/><a href=${"/explorer/?q=" + row.txid}>${shortRid(row.txid, 10, 10)}</a>
                </p>`)}
        <//>`}
    </div>`;
}
