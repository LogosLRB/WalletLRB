import { useState, useRef, useEffect } from "preact/hooks";
import { html } from "./htm.js";
import { formatLgn } from "./components.js";
import { auditSession, closeAudit, auditCode, encryptOrder, readOrder, singleOrder } from "../audit48.js";

function save(text, name) {
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([text],{type:"text/plain;charset=utf-8"}));
    link.href = url;
    link.download = "logos-audit-" + name + ".txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
}
async function load(input, limit) {
    const file = input.files?.[0];
    input.value = "";
    if (!file || file.size > limit) throw Error();
    const bytes = await file.arrayBuffer();
    return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);
}
const codeText = s => s.match(/.{4}/g).join(" ");
export function IssueStatement({record, row, owner, current}) {
    const [target, set] = useState(null);
    const [message, show] = useState("");
    const [busy, mark] = useState(false);
    const generation = useRef(0);
    useEffect(() => () => { generation.current++; }, [record]);
    function reset() { generation.current++; set(null); show(""); mark(false); }
    async function prepare(e) {
        reset();
        const n = generation.current;
        try {
            const file = await load(e.currentTarget,2600);
            if (!current() || n !== generation.current) return;
            const tx = singleOrder(record,row,owner);
            set({file,code:auditCode(file),tx});
        } catch { if (current() && n === generation.current) show("Не удалось проверить запрос или квитанцию."); }
    }
    async function send() {
        if (busy || !target || !current()) return;
        const n = generation.current;
        mark(true);
        try {
            const file = await encryptOrder(record,row,owner,target.file,target.code);
            if (!current() || n !== generation.current) return;
            save(file,"response");
            reset();
            show("Передайте файл только выбранному аудитору.");
        } catch {
            if (n === generation.current && current()) { reset(); show("Выписка не создана. Проверьте запрос."); }
        }
    }
    return html`<details onToggle=${e => { if (!e.currentTarget.open) reset(); }}>
        <summary>Выписка для аудитора</summary>
        <p>Один перевод без других операций блока. В сети он остаётся публичным. Полномочия аудитора проверьте отдельно.</p>
        <label>Файл запроса аудитора <input type="file" data-audit-request="1" disabled=${busy} onChange=${prepare}/></label>
        ${target && html`<p>Аудитор увидит ${formatLgn(target.tx.amount)}, комиссию ${formatLgn(target.tx.fee)},
            номер операции ${target.tx.nonce}, публичные ключи, подписи и идентификаторы.</p>
            <p>Отправитель</p><code class="rid-full">${target.tx.from}</code>
            <p>Получатель</p><code class="rid-full">${target.tx.to}</code>
            <p>Перевод</p><code class="rid-full">${target.tx.id}</code>
            <p>Сверьте весь код с аудитором по независимому доверенному каналу.</p>
            <code class="rid-full">${codeText(target.code)}</code>
            <button type="button" class="signature-check" disabled=${busy} onClick=${send}>Код совпадает · сохранить выписку</button>`}
        ${message && html`<p role="status">${message}</p>`}
    </details>`;
}

export function ReceiveStatement({current}) {
    const ref = useRef(null);
    const [code, display] = useState("");
    const [value, set] = useState(null);
    const [error, fail] = useState("");
    function reset() { closeAudit(ref.current); ref.current = null; display(""); set(null); fail(""); }
    useEffect(() => {
        const clear = () => reset();
        const hide = () => { if (document.hidden) set(null); };
        window.addEventListener("pagehide",clear);
        document.addEventListener("visibilitychange",hide);
        return () => {
            window.removeEventListener("pagehide",clear);
            document.removeEventListener("visibilitychange",hide);
            closeAudit(ref.current); ref.current = null;
        };
    }, []);
    function create() {
        if (!current()) return;
        reset();
        try {
            ref.current = auditSession();
            display(auditCode(ref.current.file));
            save(ref.current.file,"request");
        } catch { reset(); fail("Не удалось создать запрос."); }
    }
    async function receive(e) {
        const s = ref.current;
        if (!s || s.busy || !current()) return;
        try {
            const file = await load(e.currentTarget,36000);
            if (s !== ref.current || !current() || s.busy) return;
            const tx = await readOrder(s,file);
            if (s !== ref.current || !current()) return;
            reset();
            if (!document.hidden) set(tx);
        } catch { if (s === ref.current && current()) fail("Нужна подлинная выписка для этого запроса."); }
    }
    return html`<details onToggle=${e => { if (!e.currentTarget.open) reset(); }}>
        <summary>Принять выписку</summary>
        <p>Сохраните запрос и передайте его участнику перевода. Ключ действует в этой вкладке до закрытия раздела, выхода из кошелька или первого успешного открытия.</p>
        ${!code && !value && html`<button type="button" class="signature-check" onClick=${create}>Создать запрос аудитора</button>`}
        ${code && html`<p>Сверьте код по независимому доверенному каналу.</p>
            <code class="rid-full">${codeText(code)}</code>
            <label>Зашифрованная выписка <input type="file" data-audit-response="1" onChange=${receive}/></label>`}
        ${error && html`<p role="status">${error}</p>`}
        ${value && html`<p>Обе подписи отправителя проверены. Для подтверждения включения в блок нужна полная квитанция.
            Личность передавшего файл не устанавливается. При смене вкладки результат скроется.</p>
            <p>${formatLgn(value.amount)} · комиссия ${formatLgn(value.fee)} · номер операции ${value.nonce}</p>
            <p>Отправитель</p><code class="rid-full">${value.from}</code>
            <p>Получатель</p><code class="rid-full">${value.to}</code>
            <p>Перевод</p><code class="rid-full">${value.id}</code>`}
        ${(code || value) && html`<button type="button" class="signature-check" onClick=${reset}>Завершить проверку</button>`}
    </details>`;
}
