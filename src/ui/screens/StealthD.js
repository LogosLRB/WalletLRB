// Optional synthetic Testnet profile only. No account data in hashes or URLs.
import { useState, useEffect, useRef } from "preact/hooks";
import { html } from "../htm.js";
import { Button, Card, CopyPill, Notice, formatLgn } from "../components.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { liveHead37, localStealth37 } from "../../local_stealth37.js";
import { receiverRid } from "../receiverRid.js";
import { lastIssued27, address27, dispose27, reserve27, invite27, inviteCode27, seal27, open27, scan27, recentWindow45, matchReceipt28 } from "../../stealth27.js";
import { inspectRounds49, roundMessage49 } from "../../roundView49.js";
import { parseBlockHeight } from "../../uint.js";
import { Send } from "./Send.js";
import { KheD } from "../KheD.js";

const integer = (v, min = 1) => {
    if (!/^(0|[1-9][0-9]{0,14})$/.test(v) || Number(v) < min)
        throw Error("Укажите целый номер в допустимом диапазоне.");
    return Number(v);
};
const exchangeTime = 15 * 60 * 1000;
const input = (label, value, set, disabled) => html`<label class="field">
    <span class="field-label">${label}</span>
    <input class="field-input" type="text" inputmode="numeric" autocomplete="off"
        value=${value} onInput=${e => set(e.target.value.trim())} disabled=${disabled} />
</label>`;
const message = (label, value, set, busy) => html`<label class="field">
    <span class="field-label">${label}</span>
    <textarea class="field-input" rows="3" maxlength="9000" value=${value} spellcheck=${false}
        autocomplete="off" disabled=${busy} readOnly=${!set}
        onInput=${set ? e => set(e.target.value.trim()) : undefined}></textarea>
    ${!set && html`<${CopyPill} text=${value} label="Скопировать" />`}
</label>`;

export function StealthD() {
    const { chain, session } = useAppState();
    const [net, ready] = useState(null), [error, fail] = useState("");
    const [busy, lock] = useState(false), [index, setIndex] = useState("");
    const [counter, setCounter] = useState(null);
    const [cursor, setCursor] = useState(""), [ticket, setTicket] = useState(null);
    const [question, setQuestion] = useState(""), [response, setResponse] = useState("");
    const [offer, setOffer] = useState(""), [sealed, setSealed] = useState("");
    const [spend, setSpend] = useState(null), [pay, setPay] = useState("");
    const [first, setFirst] = useState("1"), [last, setLast] = useState("8");
    const [from, setFrom] = useState(""), [to, setTo] = useState("");
    const [receipt, setReceipt] = useState(null);
    const [scan, setScan] = useState(null), [progress, update] = useState("");
    const [recent, showRecent] = useState(null);
    const generation = useRef(0);
    const running = useRef(false), alive = useRef(false), invite = useRef(null), expiry = useRef(null);
    const valid = () => alive.current && !!session && !session.locked && getAppState().session === session && getAppState().chain === chain;
    const discard = () => {
        clearTimeout(expiry.current);
        if (invite.current) {
            invite.current.closed = true;
            dispose27(invite.current);
            invite.current = null;
        }
    };
    useEffect(() => {
        alive.current = true;
        const conceal = () => {
            generation.current++;
            showRecent(null); setReceipt(null); setScan(null); update("");
        };
        const visibility = () => { if (document.hidden) conceal(); };
        conceal();
        document.addEventListener("visibilitychange", visibility);
        window.addEventListener("pagehide", conceal);
        ready(null); setCounter(null); setReceipt(null); setSpend(null); setPay(""); setTicket(null); setScan(null);
        setQuestion(""); setResponse(""); setOffer(""); setSealed(""); setIndex(""); setCursor("");
        fail(""); update(""); running.current = false; lock(false);
        if (chain && session) (async () => {
            const domain = chain.paymentNetworkDomain;
            // Keep the high-water mark on this device. Absence of the
            // counter is not evidence that a restored wallet has never issued.
            lastIssued27(session.secrets, domain).then(n => {
                if (!valid()) return;
                setCounter(n);
                if (n) setCursor(String(n));
            }).catch(() => { if (valid()) setCounter(-1); });
            if (session.stealthOnly35) {
                const pins = localStealth37(chain, session.secrets);
                if (!valid()) return;
                setFrom(""); setTo("");
                ready({ session, chain, ...pins, local:true });
                return;
            }
            const head = await liveHead37(chain, session, valid);
            if (!valid()) return;
            setAppState({ head });
            setFrom(String(Math.max(1, head.finalized - 49))); setTo(String(head.finalized));
            ready({ session, chain, chainId:head.chain_id, domain:chain.paymentNetworkDomain });
        })().catch(e => { if (valid()) fail(e?.kind === "transport" ? e.message : "Не удалось подтвердить профиль Testnet. Вернитесь на главный экран и повторите."); });
        return () => {
            alive.current = false; generation.current++;
            document.removeEventListener("visibilitychange", visibility);
            window.removeEventListener("pagehide", conceal);
            discard();
        };
    }, [session, chain]);
    const good = net && net.session === session && net.chain === chain;
    if (!good) return html`<div class="screen" role="status">${error || "Сверяем сеть…"}</div>`;
    const domain = net.domain;
    const run = action => async () => {
        if (running.current || !valid()) return;
        running.current = true; lock(true); fail("");
        try { await action(); }
        catch (e) { if (valid()) fail(e.message || "Операция не завершена."); }
        finally { if (valid()) { running.current = false; lock(false); update(""); } }
    };
    const issueAddress = async (quick) => {
        const after = integer(cursor, 0);
        if (quick && question) throw Error("Завершите или очистите обмен в дополнительных настройках.");
        const code = question ? inviteCode27(question, domain) : null;
        const i = await reserve27(session.secrets, domain, after);
        if (!valid()) return;
        showRecent(null); setCursor(String(i)); setCounter(i);
        const address = address27(session.secrets, domain, i);
        const result = code ? await seal27(session.secrets, domain, i, question) : "";
        if (valid()) {
            const delivery = quick ? receiverRid(address, domain) : null;
            setIndex(String(i)); setTicket({ index:i, address, code, quick, delivery });
            setResponse(result); setQuestion("");
        }
    };
    const issue = run(() => issueAddress(false));
    const quickIssue = run(() => issueAddress(true));
    const copyRid = run(async () => {
        await ticket.delivery.copy();
        if (valid()) setTicket(current => current === ticket ? { ...ticket, delivery:null } : current);
    });
    const restore = run(() => {
        const i = integer(index);
        setTicket({ index:i, address:address27(session.secrets,domain,i) });
        setResponse("");
    });
    const request = run(() => {
        discard();
        invite.current = invite27(domain);
        setOffer(invite.current.request); setSealed("");
        expiry.current = setTimeout(() => {
            discard();
            if (valid()) { setOffer(""); setSealed(""); fail("Запрос истёк. Создайте новый."); }
        }, exchangeTime);
    });
    const receive = run(async () => {
        const result = await open27(domain, invite.current, sealed);
        if (valid()) { discard(); setPay(result); setOffer(""); setSealed(""); }
    });
    const saveReceipt = row => {
        if (!valid()) return;
        const file = new Blob([JSON.stringify(row.record)], {type:"application/json"});
        const url = URL.createObjectURL(file);
        const a = document.createElement("a");
        a.href = url;
        a.download = "logos-receipt-" + row.height + ".json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
    };
    const inspect = e => {
        const file = e.currentTarget.files?.[0];
        e.currentTarget.value = "";
        if (!file) return;
        return run(async () => {
            setReceipt(null);
            const pin = import.meta.env.VITE_LOGOS_SEAT25_PIN, at = import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
            const seat = pin === undefined && at === undefined ? null : { pin, activation:Number(at) };
            const range = { first:integer(first), last:integer(last) };
            try {
                const r = await matchReceipt28({file,root:session.secrets,domain,chainId:net.chainId,
                    ...range,seat,current:valid});
                if (valid()) setReceipt(r);
            } catch { throw Error("Квитанция не прошла проверку. Проверьте сеть, файл и диапазон номеров."); }
        })();
    };
    const openAccount = run(async () => {
        if (!ticket) return;
        const head = await liveHead37(chain, session, valid);
        if (!valid()) return;
        setAppState({ head });
        setSpend(ticket);
    });
    const recentSearch = before => run(async () => {
        const epoch = generation.current;
        const current = () => valid() && !document.hidden && generation.current === epoch;
        if (!current()) return;
        // A failed attempt at an earlier page must not move the cursor.
        if (before === null) showRecent(null);
        update("Сверяем сеть…");
        try {
            const head = await liveHead37(chain, session, current);
            if (!current()) return;
            const range = recentWindow45(counter, head.finalized, before);
            const pin = import.meta.env.VITE_LOGOS_SEAT25_PIN, at = import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
            const seat = pin === undefined && at === undefined ? null : { pin, activation:Number(at) };
            update("Проверяем блоки " + range.from + "–" + range.to + "…");
            const publicBlocks = [];
            const result = await scan27({chain,root:session.secrets,domain,chainId:net.chainId,seat,
                ...range,current,onPublicBlock:b => publicBlocks.push({
                    height:b.height,hash:b.block_hash,time:b.timestamp_ms,transactions:b.txs.length,
                    txids:b.txs.map(t => t.id)
                }),onPage:h => { if (current()) update("Проверен блок " + h); }});
            if (current()) showRecent({...result,publicBlocks});
        } catch (e) {
            if (current()) throw e?.kind === "transport" ? e :
                Error("Не удалось проверить весь диапазон. Повторите проверку позже.");
        }
    });
    const verifyRecent = run(async () => {
        if (!recent) return;
        const epoch = generation.current;
        const current = () => valid() && !document.hidden && generation.current === epoch;
        if (!current()) return;
        showRecent({...recent,roundCheck:null});
        let roundCheck = {status:"unavailable"};
        try {
            const head = await liveHead37(chain, session, current);
            if (!current()) return;
            if (head.finalized >= recent.to && recent.publicBlocks.length === recent.to - recent.from + 1) {
                roundCheck = await inspectRounds49(recent.publicBlocks,current,
                    h => update("Проверяем подписи блока " + h + "…"));
            }
        } catch { /* Keep the ordinary scan visible after an unavailable optional check. */ }
        if (current()) showRecent({...recent,roundCheck});
    });
    const search = run(async () => {
        setScan(null);
        const pin = import.meta.env.VITE_LOGOS_SEAT25_PIN, at = import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
        const seat = pin === undefined && at === undefined ? null : { pin, activation:Number(at) };
        const range = { first:integer(first), last:integer(last) };
        const latest = net.local && !from && !to;
        if (!latest) {
            range.from = parseBlockHeight(from);
            range.to = parseBlockHeight(to);
            if (range.from === null || range.to === null) throw Error("Укажите допустимые высоты блоков.");
        }
        const head = await liveHead37(chain, session, valid);
        if (!valid()) return;
        if (latest) {
            range.from = Math.max(1, head.finalized - 49);
            range.to = head.finalized;
            setFrom(String(range.from)); setTo(String(range.to));
        }
        if (range.to > head.finalized ||
            range.last < range.first || range.to < range.from || range.last-range.first >= 64 ||
            range.to-range.from >= 500) throw Error("Выберите до 64 номеров и до 500 финализированных блоков.");
        try {
            const rows = await scan27({ chain, root:session.secrets, domain, chainId:net.chainId, seat, ...range,
                current:valid, onPage:h => { if (valid()) update("Проверен блок " + h); } });
            if (valid()) setScan(rows);
        } catch (err) {
            if (err instanceof RangeError && err.message.startsWith("Разделите диапазон")) throw err;
            throw Error("Поиск не завершён. Блоки или доказательства недоступны либо не прошли проверку."); }
    });
    const warn = html`<${Notice} kind="warn">Опытный режим · только тестовые LGN. Видны отправитель,
        отдельный адрес, сумма, время и последующие расходы. Запросы к серверу могут связать адреса.
        Сверьте полный адрес с получателем по независимому каналу. Адрес можно использовать повторно, но это связывает платежи.<//>`;
    if (pay && net.local) return html`<div class="screen">${warn}
        <${Card} title="Отдельный адрес проверен">
            <code class="rid-full">${pay}</code>
            <${CopyPill} text=${pay} label="Скопировать адрес" />
            <p>Проверено владение ключами отдельного адреса. Сверьте адрес с получателем.
            Основной счёт не запрашивался. Для платежа с него нужен обычный режим.</p>
        <//>
    </div>`;
    if (spend || pay) return html`<div class="screen">${warn}
        ${pay && html`<p>Проверено владение ключами отдельного адреса. Личность собеседника нужно сверить отдельно. При отправке узел увидит ваш адрес и запрос баланса.</p>
            <code class="rid-full">${pay}</code>`}
        <${Send} single=${spend} initialRecipient=${pay} />
    </div>`;
    return html`<div class="screen">
        <${Card} title="Стелс-RID · многоразовый код lrbs1_">
            <p>Для каждого перевода лучше создать новый RID. Отправитель вставляет его в обычную форму, указывает сумму и подтверждает.</p>
            <p>В блокчейне публичны адреса отправителя и получателя, сумма и время. Один RID всегда ведёт на один адрес.
                Сеть допускает повторные зачисления на этот обычный адрес lrbpq2_. Их можно связать.
                Для одного зачисления выберите KHE (lrbpq2_once_) ниже.</p>
            ${counter === null && html`<p role="status">Проверяем нумерацию на этом устройстве…</p>`}
            ${counter === -1 && html`<${Notice} kind="error">Хранилище недоступно. Новый адрес не создан.<//>`}
            ${counter === 0 && !cursor && html`
                <p>На этом устройстве нет истории выдачи. Если уже получали отдельный адрес, укажите последний номер в дополнительных настройках. Выдавайте адреса только на одном устройстве.</p>
                <${Button} disabled=${busy} kind="secondary" onClick=${() => setCursor("0")}>Впервые на этом кошельке<//>`}
            ${counter !== null && counter >= 0 && cursor && html`
                <${Button} disabled=${busy || !!question} onClick=${quickIssue}>${ticket?.quick ? "Создать новый стелс-RID" : "Создать стелс-RID"}<//>`}
            ${ticket?.quick && html`
                ${ticket.delivery ? html`
                    <code class="rid-full" data-once="rid">${ticket.delivery.rid}</code>
                    <button type="button" class="copy-pill" disabled=${busy} onClick=${copyRid}>Скопировать стелс-RID</button>
                    <p>Передайте только RID одному отправителю по доверенному каналу. Сверяйте его целиком.</p>`
                : html`<p role="status" data-once="copied">Стелс-RID № ${ticket.index} скопирован. Отправьте его только одному человеку.
                    Для следующего перевода создайте и скопируйте новый RID. Старый остаётся в буфере обмена до замены.</p>`}
                <p>Сохраните номер ${ticket.index} для восстановления.</p>
                <details><summary>Отдельный адрес в блоке</summary><code class="rid-full">${ticket.address}</code></details>
                <p>При открытии счёта узел увидит запрос баланса этого адреса.</p>
                <${Button} disabled=${busy} kind="secondary" onClick=${openAccount}>Открыть отдельный счёт<//>`}
            ${counter > 0 && !ticket && html`<p>Сохраните последний номер ${counter} для восстановления. Выдавайте адреса с одного устройства.</p>
                <${Button} disabled=${busy} kind="secondary" onClick=${run(() => {
                    setIndex(String(counter));
                    setTicket({ index:counter, address:address27(session.secrets,domain,counter), previous:true });
                })}>Показать последний счёт · № ${counter}<//>`}
            ${ticket?.previous && html`<p>Счёт № ${ticket.index}. Запрос баланса будет виден узлу.</p>
                <${Button} disabled=${busy} kind="secondary" onClick=${openAccount}>Открыть отдельный счёт<//>`}
            ${counter > 0 && html`
                <${Button} kind="secondary" disabled=${busy} onClick=${recentSearch(null)}>Проверить поступления<//>
                <p>Проверим на устройстве до 32 последних номеров и 32 блоков. Сервер увидит ваш IP и запрошенные блоки. Номера адресов и совпадения останутся на устройстве.</p>
                ${busy && progress && html`<p role="status">${progress}</p>`}
                ${recent && html`<div aria-live="polite">
                    <p data-once="recent-range">Блоки ${recent.from}–${recent.to} · номера ${recent.first}–${recent.last}.</p>
                    ${!recent.rows.length && html`<p data-once="recent-empty">В просмотренных блоках совпадений нет.</p>`}
                    ${recent.rows.map(r => html`<p data-once="recent-match" key=${r.txid}>
                        Получено ${formatLgn(r.amount)} · № ${r.index} · блок ${r.height}
                        <${Button} disabled=${busy} kind="secondary" onClick=${() => saveReceipt(r)}>Скачать квитанцию блока<//>
                    </p>`)}
                    <p>Проверка не подтверждает полноту истории или текущий баланс. В квитанции видны публичные данные блока.</p>
                    <${Button} kind="secondary" disabled=${busy} onClick=${verifyRecent}>Проверить подписи всех блоков<//>
                    <p>Дополнительная проверка запросит по одному сертификату для каждой высоты, включая пустые блоки. Совпадения не отправляются.</p>
                    ${recent.roundCheck && html`<p role="status" data-once="round-check" data-round=${recent.roundCheck.status}>
                        ${roundMessage49(recent.roundCheck)}
                    </p>`}
                    ${recent.from > 1 && html`<${Button} kind="secondary" disabled=${busy} onClick=${recentSearch(recent.from)}>Предыдущие 32 блока<//>`}
                    <${Button} kind="secondary" disabled=${busy} onClick=${() => showRecent(null)}>Скрыть результат<//>
                </div>`}`}
            ${error && html`<${Notice} kind="error">${error}<//>`}
        <//>
        <${KheD} chain=${chain} session=${session} domain=${domain} counter=${counter} setCounter=${setCounter} />
        <details class="once-more">
        <summary>Дополнительно · обмен, восстановление и квитанции</summary>
        <${Card} title="Отдельный адрес">${warn}
            ${net.local && html`<p>Локальный режим. Выдача и восстановление адреса, обмен реквизитами
                и проверка файла проходят без запросов к API. Поиск по сети, открытие счёта для отправки
                и переход на основной счёт требуют подключения. Переводы в блокчейне публичны.</p>`}
            <p>Получатель создаёт адрес. Для зашифрованного обмена отправитель сначала создаёт запрос ниже.
            Сверьте код запроса отдельно. Передавайте длинные сообщения целиком.</p>
            <p>Используйте одно устройство для выдачи номеров. Храните последний выданный номер отдельно,
            включая неоплаченные запросы. После восстановления введите его до создания следующего адреса.</p>
            ${input("Последний выданный номер (0 только для нового кошелька)", cursor, setCursor, busy)}
            ${message("Запрос отправителя (по желанию)", question, setQuestion, busy)}
            <${Button} disabled=${busy || !cursor} onClick=${issue}>Выдать новый адрес<//>
            ${ticket && !ticket.quick && !ticket.previous && html`<p>Отдельный адрес № ${ticket.index}</p>
                ${ticket.code && html`<p>Код запроса <code class="rid-full">${ticket.code}</code></p>`}
                <code class="rid-full" data-once="address">${ticket.address}</code>
                ${response ? message("Зашифрованный ответ",response,null,false) :
                    html`<${CopyPill} text=${ticket.address} label="Скопировать адрес" />`}
                <p>При открытии счёта сервер увидит запрос баланса этого адреса.</p>
                <${Button} disabled=${busy} kind="secondary" onClick=${openAccount}>Открыть счёт и отправить LGN<//>`}
        <//>
        <${Card} title="Отправителю">
            <p>Запрос хранится в этой вкладке до 15 минут. Не закрывайте экран до получения ответа.</p>
            <${Button} disabled=${busy} onClick=${request}>${offer ? "Заменить запрос" : "Создать запрос"}<//>
            ${offer && html`${message("Мой запрос", offer, null, false)}
                <p>Код запроса <code class="rid-full">${inviteCode27(offer,domain)}</code></p>
                ${message("Ответ получателя", sealed, setSealed, busy)}
                <${Button} disabled=${busy || !sealed} onClick=${receive}>Проверить ответ<//>`}
        <//>
        <${Card} title="Восстановление по номеру">
            ${input("Номер адреса", index, setIndex, busy)}
            <${Button} kind="secondary" disabled=${busy || !index} onClick=${restore}>Показать прежний адрес<//>
        <//>
        <${Card} title="Найти входящие платежи">
            <p>Сервер видит диапазон и высоты всех непустых блоков. Адреса и номера совпадений при поиске остаются на устройстве.
            За один поиск можно проверить до 32 непустых блоков. Квитанция содержит публичные данные всего блока.
            Проверка входящих не гарантирует полноту истории или текущий остаток.</p>
            ${input("Первый номер", first, setFirst, busy)}
            ${input("Последний номер", last, setLast, busy)}
            <p>Если есть файл квитанции, сравните его с этими номерами на устройстве.
            Проверка файла не обращается к серверу. Она подтверждает перевод в блоке, но не текущий баланс.
            Загружайте только публичные квитанции. Не выбирайте резервную копию кошелька.</p>
            <label class="field"><span class="field-label">Проверить квитанцию на устройстве (JSON до 2 МиБ)</span>
                <input type="file" accept=".json,application/json" data-once="receipt" disabled=${busy}
                    onChange=${inspect} /></label>
            ${receipt && html`<p role="status" data-once="checked">
                ${receipt.match===null ? "Квитанция действительна. Совпадений нет" : "Подтверждён перевод на отдельный адрес № "+receipt.match}
                · номера ${receipt.first}–${receipt.last} · блок ${receipt.height} · ${formatLgn(receipt.amount)}
                <code class="rid-full">${receipt.txid}</code></p>`}
            <p>Для поиска по сети укажите диапазон блоков.
                ${net.local && "Если оба поля пусты, проверим последние 50 финализированных блоков."}</p>
            ${input("От блока", from, setFrom, busy)}
            ${input("До блока", to, setTo, busy)}
            <${Button} disabled=${busy} onClick=${search}>Проверить входящие<//>
            <p role="status">${progress}</p>
            ${scan && html`<a href="/explorer/#local" rel="noreferrer" target="_blank">Проверить файл в эксплорере</a>
                <p>Блоки ${scan.from}–${scan.to}, номера ${scan.first}–${scan.last}.
                Подтверждено входящих переводов · ${scan.rows.length}</p>
                ${scan.rows.map(r=>html`<p key=${r.txid}>№ ${r.index} · блок ${r.height} · ${formatLgn(r.amount)}
                    <code class="rid-full">${r.txid}</code>
                    <${Button} kind="secondary" onClick=${()=>saveReceipt(r)}>Сохранить квитанцию<//></p>`)}`}
        <//>
        </details>
    </div>`;
}
