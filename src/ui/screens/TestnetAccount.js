import { supportedFormat } from "../../shielded_format.js";
import { parseBlockHeight } from "../../uint.js";
import { IssueStatement, ReceiveStatement } from "../Audit48.js";
import { ACTIVITY_BLOCKS, activityPage, recentPayments, verifyHistory } from "../../history44.js";
import { WalletUpdate } from "../WalletUpdate.js";
import { setRoute } from "../router.js";
import { useEffect, useRef, useState } from "preact/hooks";
import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { Card, Button, Notice, CopyPill, formatLgn, shortRid } from "../components.js";
import { grantAtHeight38, retryLocator38, registerNewAccount, registrationOffer } from "../../registration33.js";
import { protectedAccount } from "../../payment_policy.js";
import { paymentAddressCode } from "../../payment_recipient.js";
import { useAnon504, loadAnon504, clearJob504 } from "../anon504.js";
import { DISCLOSURE50, PUBLIC_KEYS50 } from "../../privacy50.js";
import { QrCode } from "../Qr504.js";

const shortAnon = a => a.slice(0, 18) + "…" + a.slice(-10);

// v50.4: the anonymous balance next to the open one, in plain words.
function AnonBalance({ anon }) {
    if (anon.status === "off") return null;
    const amount = anon.status === "nowasm" ? "недоступен"
        : anon.balance !== null && anon.balance !== undefined ? formatLgn(anon.balance) : "…";
    return html`<div class="balance-box" data-testid="balance-anon">
        <span class="balance-label">Анонимный</span>
        <div class="balance-headline"><span class="balance-anon">${amount}</span></div>
        ${anon.status === "nowasm" ? html`<small class="muted">Браузер отключил WebAssembly (например, Tor Browser на уровне
            «Безопаснее»). Для анонимных переводов нужен уровень «Стандартный».</small>`
        : anon.status === "error" ? html`<small class="muted" role="status">Не удалось проверить: ${anon.error}</small>`
        : anon.status === "stale" ? html`<small class="muted" role="status">Не обновлён: ${anon.error} Нажмите «Обновить».</small>`
        : anon.status === "loading" ? html`<small class="muted" role="status">Считаем анонимный баланс${anon.progress ? ` (${anon.progress})` : ""}…</small>`
        : html`<small class="muted">${DISCLOSURE50.transfer} Пополнение и вывод публичны.</small>`}
        ${anon.notice && html`<small class="muted" role="status">${anon.notice}</small>`}
        ${anon.kept > 0 && !anon.job?.running && html`<small class="muted">Ожидают отправки на этом устройстве: ${anon.kept}.
            <a href="#/shielded" onClick=${e => { e.preventDefault(); setRoute("/shielded"); }}>Открыть</a></small>`}
    </div>`;
}

// v50.4: one line about an anonymous payment that runs in the background (started on the Send screen).
function AnonJob({ anon }) {
    const job = anon.job;
    if (!job) return null;
    if (job.running) return html`<p role="status" data-testid="anon-job">Анонимный перевод: ${job.text}</p>`;
    // v50.4: an unknown outcome is not a failure (it may have been paid): never "not done" until the chain shows it.
    const text = !job.error ? "Анонимный перевод выполнен."
        : job.outcome === "unknown" ? "Анонимный перевод: результат пока неизвестен. " + job.error
        : job.outcome === "not-sent" ? "Анонимный перевод не отправлен: " + job.error
        : "Анонимный перевод не выполнен: " + job.error;
    return html`<p role="status" data-testid="anon-job">${text} ${job.outcome !== "unknown" &&
        html`<button type="button" class="signature-check" onClick=${() => clearJob504()}>Скрыть</button>`}</p>`;
}

// v50.4: the receive screen shows both addresses, each with copy, QR code and one sentence on when to use it.
// The anonymous address carries the ML-KEM key (QR version 30): copying is the main action, the QR code is folded.
function ReceiveAddresses({ rid, anon }) {
    return html`<${Card} title="Обычный адрес">
            <div data-testid="receive-open">
                <code class="rid-full">${rid}</code>
                <${CopyPill} text=${rid} label="Скопировать обычный адрес" />
                <p>Адрес lrbpq2_ можно использовать повторно. Сумма и оба адреса будут видны всем.</p>
                <${QrCode} text=${rid} label="QR-код обычного адреса" />
                <p class="muted small">Код сверки: ${paymentAddressCode(rid)}</p>
            </div>
        <//>
        ${anon.status !== "off" && html`<${Card} title="Анонимный адрес">
            <div data-testid="receive-anon">
            ${anon.address ? html`
                <code class="rid-full" title=${anon.address}>${shortAnon(anon.address)}</code>
                <p>Этот адрес подходит для переводов внутри пула. Его можно использовать повторно.
                    ${DISCLOSURE50.transfer} Пополнение и вывод публичны.</p>
                <${CopyPill} primary text=${anon.address} label="Скопировать адрес" />
                <p class="muted small">Код сверки: ${paymentAddressCode(anon.address)}</p>
                <details data-testid="receive-anon-qr"><summary>Показать QR-код</summary>
                    <p class="muted small">QR-код большой: если телефон его не читает, скопируйте адрес.</p>
                    <${QrCode} text=${anon.address} label="QR-код анонимного адреса" />
                </details>
                <details><summary>Показать адрес целиком</summary><code class="rid-full">${anon.address}</code></details>`
            : anon.status === "nowasm" ? html`<p>Анонимный адрес недоступен: браузер отключил WebAssembly.</p>`
            : anon.status === "error" ? html`<p role="status">Анонимный адрес не получен: ${anon.error}</p>`
            : html`<p role="status">Готовим анонимный адрес…</p>`}
            </div>
        <//>`}`;
}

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
    const blockHeight = parseBlockHeight(height);
    const [status, setStatus] = useState(null);
    const [busy, setBusy] = useState(false);
    const confirmed = view.grant?.file ? view.grant : status?.view.head === view.head ? status.grant : null;
    async function read() {
        if (busy || !current() || blockHeight === null) return;
        setBusy(true);
        setStatus(null);
        let grant = null;
        try {
            grant = await grantAtHeight38(view.chain, { address: view.rid, domain: view.head.payment_network_domain },
                blockHeight, current);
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
            <${Button} kind="secondary" disabled=${busy || blockHeight === null}
                onClick=${read}>Проверить выдачу по высоте<//>
            ${status?.view.head === view.head && html`<p role="status">${confirmed?.text ?? "Выдача для этого адреса не подтверждена."}</p>`}`}
        ${confirmed && html`<p>Файл содержит публичный адрес, данные блока и подписи.</p>
            <${Button} kind="secondary" onClick=${() => { if (current()) downloadGrant(confirmed); }}>Сохранить квитанцию выдачи<//>
            <p><a href="/explorer/#local" target="_blank" rel="noopener noreferrer">Проверить квитанцию локально</a></p>`}
    </details>`;
}

export function PaymentHistory({ view, current, row }) {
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

export function AccountActivity({view, current}) {
    const [page, setPage] = useState(null);
    const [height, setHeight] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, fail] = useState(false);
    const request = useRef(null);
    useEffect(() => () => { request.current = null; }, [view]);
    const next = page ? page.start - 1 : Math.min(view.history?.at(-1)?.height ?? view.head.finalized, view.head.finalized);
    const end = height ? parseBlockHeight(height) : next;
    async function load() {
        if (!current() || !end || end > view.head.finalized || request.current) return;
        const token = request.current = {};
        const valid = () => request.current === token && current();
        setBusy(true);
        fail(false);
        try {
            const result = await activityPage(view, end, valid, height ? undefined : page?.previousHash);
            if (valid()) { setPage(result); setHeight(""); }
        } catch { if (valid()) fail(true); }
        finally {
            if (request.current === token) { request.current = null; setBusy(false); }
        }
    }
    const render = row => html`<${PaymentHistory} view=${view} row=${row} current=${current} key=${row.txid} />`;
    return html`<p>До 20 переводов из доступной истории. Старый узел может пропускать новые записи. Для подтверждения проверьте подписи.</p>
        ${!view.history ? "Список недоступен." : view.history.length ? view.history.map(render) : "В списке нет переводов."}
        <details><summary>Более ранние переводы</summary>
            <p>Проверяем до ${ACTIVITY_BLOCKS} публичных блоков за запрос. Сервер видит диапазон и IP.
                Совпадения ищутся на устройстве. Новый диапазон заменяет предыдущий.</p>
            <label>Последний блок диапазона (до ${view.head.finalized})
                <input class="field-input" inputmode="numeric" autocomplete="off" disabled=${busy}
                    placeholder=${String(next || "")} value=${height} onInput=${e => setHeight(e.target.value)} />
            </label>
            <${Button} kind="secondary" busy=${busy} disabled=${!end || end > view.head.finalized}
                onClick=${load}>${height ? "Показать диапазон" : next ? "Предыдущие блоки" : "Достигнут первый блок"}<//>
            ${error && html`<p role="alert">Диапазон не получен полностью. Повторите запрос или обновите счёт.</p>`}
            ${page && html`<p role="status">Блоки ${page.start}–${page.end}. Дополнительных переводов в ответе — ${page.items.length}.</p>
                ${page.items.map(render)}`}
        </details>`;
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
            const history = recentPayments(rows, rid, head.payment_network_domain);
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
    const reload = () => { refresh(v => v + 1); loadAnon504({ force: true }); };
    const anon = useAnon504({ load: import.meta.env?.VITE_LOGOS_SHIELDED50 === "1" });
    function requestGrant() {
        if (!sameAccount() || session.requestGrant33 || !data?.grant?.request) return;
        session.requestGrant33 = { rid: data.rid, domain: data.head.payment_network_domain };
        reload();
    }
    return html`<div class="screen">
        <${WalletUpdate} canOpen=${!!data && !progress && !data.grant?.wait} />
        ${receive && data && html`<${ReceiveAddresses} rid=${data.rid} anon=${anon} />`}
        <${Card} kind="hero" title=${receive ? "Получить тестовые LGN" : "Тестовые LGN"}>
            <p>Новая Testnet LRB21. Старая история и балансы в неё не переносятся.
               Используйте отдельный тестовый кошелёк.</p>
            ${progress && html`<p role="status">${progress}</p>`}
            ${error ? html`<${Notice} kind="error">${error}<//>` : null}
            ${data && html`
                <div class="balance-pair">
                    <div class="balance-box" data-testid="balance-open">
                        <span class="balance-label">Открытый</span>
                        <div class="balance-headline"><span class="balance-amount">${formatLgn(data.balance.balance)}</span></div>
                        <small class="muted">Обычный адрес lrbpq2_ многоразовый. Сумма и адреса видны всем.</small>
                    </div>
                    <${AnonBalance} anon=${anon} />
                </div>
                <${AnonJob} anon=${anon} />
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
                ${!receive && html`<code class="rid-full">${data.rid}</code>
                <${CopyPill} text=${data.rid} label="Скопировать адрес" />`}
                <details><summary>Сеть и подписи</summary>
                    <p>Chain ID · идентификатор сети</p><code class="rid-full">${data.head.chain_id}</code>
                    <p>Домен подписи</p><code class="rid-full">${data.head.payment_network_domain}</code>
                    <p>${DISCLOSURE50.ordinary} ${PUBLIC_KEYS50}</p>
                </details>
            `}
            ${import.meta.env?.VITE_LOGOS_STEALTH27 === "1" && html`
                <${Button} kind="secondary" onClick=${() => setRoute("/stealth")}>Код lrbs1_ и адрес KHE<//>
            `}
            ${import.meta.env?.VITE_LOGOS_SHIELDED50 === "1" && supportedFormat(data?.head?.shielded?.format) && html`
                <${Button} kind="secondary" onClick=${() => setRoute("/shielded")}>Анонимный баланс: пополнить или вывести<//>
            `}
            <${Button} kind="secondary" disabled=${!!progress} onClick=${reload}>Обновить<//>
        <//>
        ${data && !receive && html`<${Card} title="История переводов">
            <${ReceiveStatement} current=${sameAccount} />
            <${AccountActivity} view=${data} current=${sameAccount} key=${seq + ":" + data.rid + ":" + !!data.history} />
        <//>`}
    </div>`;
}
