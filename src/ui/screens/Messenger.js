// src/ui/screens/Messenger.js
// ──────────────────────────────────────────────────────────────────────
// Messenger screen: list of contacts + active conversation view.
//
// MVP behaviour:
//   — Left column: list of contacts (from address book).
//   — Right column (or full-screen on mobile): active chat thread.
//   — Send button → sealed message via /messenger-api/drop_frame.
//   — Polls inbox every 10 seconds for new messages.
//
// Wallet RID = messenger RID — same address for receiving LGN and chat.

import { requiresMailboxBalance } from "../../messenger/mailbox.js";
import { useEffect, useRef, useState } from "preact/hooks";

import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { useAppState } from "../state.js";
import { registerMessengerKeys, ridFromSession } from "../app.js";
import {
    Button, Card, KvRow, Notice, ScreenHeader, CopyPill, shortRid, formatTsRu,
} from "../components.js";

function formatDayLabelRu(d) {
    const now = new Date();
    const today = now.toISOString().slice(0, 10);
    const dayKey = d.toISOString().slice(0, 10);
    const yesterday = new Date(now.getTime() - 86400 * 1000).toISOString().slice(0, 10);
    if (dayKey === today) return "Сегодня";
    if (dayKey === yesterday) return "Вчера";
    return d.toLocaleDateString("ru-RU", { day: "numeric", month: "long", year: "numeric" });
}
import * as messenger from "../../messenger/index.js";
import { pollOnceShared } from "../../messenger/poll_service.js";

// Poll cadence when user is ACTIVELY on /messenger screen.
// Background poll service in App.js handles the slower interval when user
// is on other screens. pollOnceShared() lock prevents double-polling.
function nextPollDelay(active) {
    if (active) {
        // 3..6 seconds — feels real-time when chat is open
        return 3000 + Math.floor(Math.random() * 3000);
    }
    // On /messenger but no active chat: hand off to background service.
    return 12000 + Math.floor(Math.random() * 4000);
}

// Gate threshold: minimum LGN balance to access messenger
const MIN_LGN_FOR_MESSENGER = 10000;   // 10K LGN
const MIN_MICRO = BigInt(MIN_LGN_FOR_MESSENGER) * 1000000n;

export function MessengerAccess({ready, onEnable}) {
    const app = useAppState();
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [historyRid, setHistoryRid] = useState("");
    const contacts = ready ? messenger.listContacts() : [];
    async function enable() {
        setBusy(true);
        setError(null);
        try {
            if (await requiresMailboxBalance()) {
                const balance = await app.chain.balance(ridFromSession(app.session));
                if (BigInt(balance.balance) < MIN_MICRO) throw new Error("Недостаточно LGN для доступа к этой службе доставки.");
            }
            await registerMessengerKeys(app.chain, app.session);
            onEnable(app.session);
        } catch (e) { setError(e.message); }
        finally { setBusy(false); }
    }
    return html`<div class="screen-messenger">
        ${ScreenHeader({title:"Включить чат"})}
        <p>Чат использует RID кошелька. По этому адресу видны открытые ключи, регистрация и операции в эксплорере.
        Сервер доставки видит RID получателя и время обращений. Публикация ключей остаётся в истории блокчейна.</p>
        <p>Кнопка включает доставку до блокировки кошелька. Постоянного фонового трафика для маскировки нет.
        Дополнение запросов не скрывает время активности.</p>
        ${error && Notice({kind:"error",children:error})}
        <${Button} disabled=${!ready} busy=${busy} onClick=${enable}>Подтвердить ключи для доставки<//>
        ${contacts.length > 0 && html`<details><summary>История на этом устройстве</summary>
            <select aria-label="Контакт" value=${historyRid} onChange=${e => setHistoryRid(e.target.value)}>
                <option value="">Выберите контакт</option>
                ${contacts.map(c => html`<option value=${c.rid}>${c.nickname}</option>`)}
            </select>
            ${historyRid && messenger.listMessages(historyRid).map(m => html`<p>${m.dir === "out" ? "Вы" : "Собеседник"} · ${m.text}</p>`)}
        </details>`}

    </div>`;
}

export function Messenger() {
    const app = useAppState();
    const rid = app.session ? ridFromSession(app.session) : "";

    const [contacts, setContacts] = useState(() => messenger.listContacts());
    const [activeRid, setActiveRid] = useState(null);
    const [messages, setMessages] = useState([]);
    const [draft, setDraft] = useState("");
    const [sending, setSending] = useState(false);
    const [serverHealth, setServerHealth] = useState(null);
    const [pollStatus, setPollStatus] = useState(null);
    const [error, setError] = useState(null);

    // ─── Balance gate ──────────────────────────────────────────────
    const [balanceOk, setBalanceOk] = useState(null);   // null=checking, false=blocked, true=ok
    const [myBalanceLgn, setMyBalanceLgn] = useState(null);
    const [balanceAttempt, retryBalance] = useState(0);

    // Check own balance on mount + whenever app.balance changes
    useEffect(() => {
        let cancelled = false;
        setBalanceOk(null);
        (async () => {
            if (!app.chain || !rid) return;
            try {
                if (!await requiresMailboxBalance()) {
                    if (!cancelled) { setMyBalanceLgn(null); setBalanceOk(true); }
                    return;
                }
                const r = await app.chain.balance(rid);
                if (cancelled) return;
                const micro = BigInt(r.balance ?? 0);
                setMyBalanceLgn(Number(micro / 1000000n));
                setBalanceOk(micro >= MIN_MICRO);
            } catch {
                if (!cancelled) {
                    setBalanceOk("unavailable");
                }
            }
        })();
        return () => { cancelled = true; };
    }, [app.chain, rid, balanceAttempt]);

    const messagesEndRef = useRef(null);

    function reloadContacts() {
        setContacts(messenger.listContacts());
    }

    function reloadMessages() {
        if (activeRid) {
            setMessages(messenger.listMessages(activeRid));
        }
    }

    async function poll() {
        if (!app.session) return;
        try {
            // Uses shared lock so background poll service + this active poll
            // don't run concurrently (which could cause duplicate-decrypt).
            const r = await pollOnceShared(app.session, app.chain);
            if (r.skipped) {
                // Background poll was in flight — just refresh UI from latest state.
                reloadMessages();
                reloadContacts();
                return;
            }
            const parts = [`decoded ${r.decoded ?? 0}, failed ${r.failed ?? 0}`];
            if (r.error) parts.push("Не удалось проверить входящие");
            if (r.ackPending) parts.push("Доставка сохранена, сервер не подтвердил получение квитанции");
            if (r.outbox && r.outbox.tried > 0) {
                parts.push(`outbox: sent ${r.outbox.sent}, ${r.outbox.still_queued} ждут`);
            }
            setPollStatus(parts.join(" • "));
            reloadMessages();
            reloadContacts();
        } catch (e) {
            setPollStatus(`poll error: ${e?.message ?? e}`);
        }
    }

    // Initial health + poll. Uses jittered self-scheduling instead of
    // setInterval — also lets us choose faster cadence when the user has
    // a chat open (responsive feel) vs slower when idle.
    const activeRidRef = useRef(activeRid);
    useEffect(() => { activeRidRef.current = activeRid; }, [activeRid]);

    useEffect(() => {
        let cancelled = false;
        let timer = null;
        (async () => {
            try {
                const ok = await messenger.health();
                if (!cancelled) setServerHealth(ok ? "ok" : "down");
            } catch {
                if (!cancelled) setServerHealth("down");
            }
            if (!cancelled) await poll();
            const tick = async () => {
                if (cancelled) return;
                await poll();
                if (!cancelled) {
                    timer = setTimeout(tick, nextPollDelay(!!activeRidRef.current));
                }
            };
            timer = setTimeout(tick, nextPollDelay(!!activeRidRef.current));
        })();
        return () => {
            cancelled = true;
            if (timer) clearTimeout(timer);
        };
    }, [app.session]);

    // Scroll-to-bottom only if user is already near the bottom (within 150px).
    // Avoids "snap-back" when user has scrolled up to read history and a new
    // message arrives mid-read. On contact-switch always force-scroll to bottom.
    const prevLenRef = useRef(0);
    const prevActiveRidRef = useRef(activeRid);
    useEffect(() => {
        const grew = messages.length > prevLenRef.current;
        const switchedContact = prevActiveRidRef.current !== activeRid;
        prevLenRef.current = messages.length;
        prevActiveRidRef.current = activeRid;

        const endEl = messagesEndRef.current;
        if (!endEl) return;
        // Try to find the scroll container (.message-list); fall back to body
        const listEl = endEl.parentElement;
        const nearBottom = (() => {
            if (!listEl) return true;
            const remaining = listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight;
            return remaining < 150;
        })();
        if (switchedContact || (grew && nearBottom)) {
            endEl.scrollIntoView({
                behavior: switchedContact ? "auto" : "smooth",
                block: "end",
            });
        }
    }, [messages.length, activeRid]);

    // When active contact changes — reload messages
    useEffect(() => { reloadMessages(); }, [activeRid]);

    // ── Live UI refresh on WS push ───────────────────────────────────
    // Background WS service appends incoming messages to localStorage WITHOUT
    // calling Messenger.js's poll(). Subscribe to a CustomEvent fired by
    // ingestPushedFrame so the open chat repaints instantly on new push.
    useEffect(() => {
        function onUpdate(ev) {
            const incomingRid = ev?.detail?.rid;
            // Always refresh contact list (unread badges) + active chat (msg list).
            reloadContacts();
            if (incomingRid && incomingRid === activeRid) {
                reloadMessages();
            } else if (!activeRid) {
                reloadMessages();
            }
        }
        if (typeof window !== "undefined") {
            window.addEventListener("logos:messenger:update", onUpdate);
            return () => window.removeEventListener("logos:messenger:update", onUpdate);
        }
    }, [activeRid]);

    async function handleSend() {
        if (!activeRid || draft.trim().length === 0 || sending) return;
        const contact = messenger.findContact(activeRid);
        if (!contact) {
            setError("Контакт не найден");
            return;
        }
        setSending(true);
        setError(null);
        try {
            // sendMessage always returns ok=true: either delivers or enqueues.
            const r = await messenger.sendMessage(app.session, contact, draft.trim(), app.chain);
            if (!r.ok && !r.queued) throw new Error(r.error);
            setDraft("");
            reloadMessages();
            reloadContacts();
            if (r.queued) {
                // Soft notice (not an error) — show that it'll auto-retry.
                setPollStatus(r.reason === "awaiting_recipient_keys"
                    ? "В очереди. Ожидаются ключи адресата."
                    : "В очереди. Служба доставки не подтвердила приём.");
            }
        } catch (e) {
            setError(e?.message ?? String(e));
        } finally {
            setSending(false);
        }
    }

    function handleSelectContact(c) {
        setActiveRid(c.rid);
        setError(null);
        messenger.markRead(c.rid);
        reloadContacts();   // refresh unread badges
        // Kick off background PoW pre-compute for the chat partner so the next
        // Send is near-instant (uses a ready ticket from the pool).
        try {
            const ridBytes = (() => {
                // Minimal bs58 decode — wallet already has bs58 in deps but
                // avoid an extra import here.
                const ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
                let n = 0n;
                for (const ch of c.rid) {
                    const idx = ALPH.indexOf(ch);
                    if (idx < 0) return null;
                    n = n * 58n + BigInt(idx);
                }
                let pad = 0;
                for (const ch of c.rid) { if (ch === "1") pad++; else break; }
                const hex = n.toString(16);
                const padded = hex.length % 2 === 0 ? hex : "0" + hex;
                const out = new Uint8Array(pad + padded.length / 2);
                for (let i = 0; i < padded.length; i += 2) {
                    out[pad + i / 2] = parseInt(padded.substr(i, 2), 16);
                }
                return out;
            })();
            if (ridBytes && ridBytes.length === 32) {
                messenger.setActivePrecomputeRecipients([ridBytes]);
            }
        } catch {}
    }

    function handleDeleteMessage(idx) {
        if (!activeRid) return;
        if (!confirm("Удалить это сообщение из истории? (только локально, у адресата останется)")) return;
        messenger.deleteMessageAt(activeRid, idx);
        reloadMessages();
    }

    function handleClearChat() {
        if (!activeContact) return;
        if (!confirm(`Удалить ВСЮ переписку с ${activeContact.nickname}? (только локально)`)) return;
        messenger.clearHistory(activeContact.rid);
        reloadMessages();
        reloadContacts();
    }

    function handleRenameContact() {
        if (!activeContact) return;
        const newName = prompt("Новое имя:", activeContact.nickname);
        if (!newName || newName.trim().length === 0) return;
        try {
            messenger.renameContact(activeContact.rid, newName);
            reloadContacts();
        } catch (e) {
            setError(e?.message ?? String(e));
        }
    }

    const activeContact = activeRid ? messenger.findContact(activeRid) : null;

    // ─── Gate UI ────────────────────────────────────────────────────
    if (balanceOk === null) {
        return html`
            <div class="screen-messenger">
                ${ScreenHeader({ title: "Мессенджер", subtitle: "Проверка доступа..." })}
                <div class="empty centered">Загрузка...</div>
            </div>
        `;
    }
    if (balanceOk === "unavailable") {
        return html`<div class="screen-messenger">
            ${ScreenHeader({title:"Мессенджер",subtitle:"Не удалось проверить баланс"})}
            <button onClick=${() => retryBalance(n => n + 1)}>Повторить проверку</button>
        </div>`;
    }
    if (balanceOk === false) {
        return html`
            <div class="screen-messenger">
                ${ScreenHeader({
                    title: "Мессенджер",
                    subtitle: "Эксклюзивный доступ для держателей ≥10 000 LGN",
                })}
                ${Notice({
                    kind: "warn",
                    children: html`
                        <b>Доступ закрыт.</b><br/>
                        Для использования LOGOS Messenger требуется удерживать минимум
                        <b>10 000 LGN</b> на этом адресе.<br/><br/>
                        Текущий баланс: <b>${myBalanceLgn} LGN</b>
                        ${myBalanceLgn !== null && myBalanceLgn > 0 ? html`
                            (не хватает <b>${MIN_LGN_FOR_MESSENGER - myBalanceLgn} LGN</b>)
                        ` : ""}<br/><br/>
                        Сервер также отклонит входящие сообщения если баланс &lt;10 000 LGN.
                    `,
                })}
                ${Button({
                    onClick: () => setRoute("/dashboard"),
                    children: "← На главную",
                    kind: "secondary",
                })}
            </div>
        `;
    }

    return html`
        <div class="screen-messenger">
            ${ScreenHeader({
                title: "Мессенджер",
                subtitle: myBalanceLgn === null ? "Защищённые сообщения" : `Ваш баланс: ${myBalanceLgn} LGN`,
            })}

            <p>Ключи доставки подтверждены.</p>
            <div class="messenger-status">
                <span>Server: <b>${serverHealth ?? "..."}</b></span>
                ${pollStatus && html`<span> • ${pollStatus}</span>`}
                <span> • Мой адрес: <code>${shortRid(rid)}</code></span>
            </div>

            ${error && Notice({ kind: "error", children: error })}

            <div class="messenger-layout">
                <aside class="contacts-panel">
                    <div class="panel-header">
                        <span>Контакты</span>
                        <button class="link-btn" onclick=${() => setRoute("/contacts")}>+ Управлять</button>
                    </div>
                    ${contacts.length === 0 ? html`
                        <div class="empty">
                            Адресная книга пуста.<br/>
                            <button class="link-btn" onclick=${() => setRoute("/contacts")}>Добавить контакт</button>
                        </div>
                    ` : html`
                        <ul class="contacts-list">
                            ${contacts.map((c) => {
                                const unread = messenger.getUnreadCount(c.rid);
                                return html`
                                <li
                                    class=${"contact-row " + (c.rid === activeRid ? "active" : "")}
                                    onclick=${() => handleSelectContact(c)}
                                >
                                    <div class="contact-nickname">
                                        ${c.nickname}
                                        ${unread > 0 ? html`<span class="unread-badge">${unread}</span>` : ""}
                                    </div>
                                    <div class="contact-rid">${shortRid(c.rid)}</div>
                                </li>`;
                            })}
                        </ul>
                    `}
                </aside>

                <section class="chat-panel">
                    ${!activeContact ? html`
                        <div class="empty centered">
                            Выберите контакт слева чтобы начать диалог
                        </div>
                    ` : html`
                        <div class="chat-header">
                            <b>${activeContact.nickname}</b>
                            <small><code>${shortRid(activeContact.rid)}</code></small>
                            <span style="flex:1"></span>
                            <button class="link-btn" onclick=${handleRenameContact} title="Переименовать">✎</button>
                            <button class="link-btn" onclick=${reloadMessages} title="Обновить">↻</button>
                            <button class="link-btn danger" onclick=${handleClearChat} title="Очистить чат">🗑</button>
                        </div>

                        <div class="message-list">
                            ${messages.length === 0 ? html`
                                <div class="empty">Нет сообщений</div>
                            ` : (() => {
                                // Group consecutive messages from the same side; show a date
                                // divider when day changes (Telegram-style).
                                const out = [];
                                let prevDayKey = null;
                                let prevDir = null;
                                messages.forEach((m, idx) => {
                                    const d = new Date(m.ts >= 1e12 ? m.ts : m.ts * 1000);
                                    const dayKey = d.toISOString().slice(0, 10);
                                    if (dayKey !== prevDayKey) {
                                        out.push(html`<div class="msg-date-sep">${formatDayLabelRu(d)}</div>`);
                                        prevDayKey = dayKey;
                                        prevDir = null;
                                    }
                                    const isOut = m.dir === "out";
                                    const showName = !isOut && prevDir !== m.dir;
                                    const timeStr = d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
                                    const groupClass = prevDir === m.dir ? " msg-grouped" : "";
                                    out.push(html`
                                        <div class=${"msg-row msg-row-" + m.dir}>
                                            ${showName && html`<div class="msg-sender-name">${activeContact.nickname}</div>`}
                                            <div class=${"msg msg-" + m.dir + " msg-status-" + (m.status ?? "sent") + groupClass}>
                                                <button class="msg-delete" title="Удалить локально" onclick=${() => handleDeleteMessage(idx)}>×</button>
                                                <div class="msg-text">${m.text}</div>
                                                <div class="msg-meta">
                                                    <span class="msg-time">${timeStr}</span>
                                                    ${isOut && m.status === "queued" ? html` <span class="msg-tick" title="В очереди — будет доставлено как только сеть пропустит">🕐</span>` : ""}
                                                    ${isOut && m.status === "failed" ? html` <span class="msg-tick" title=${m.error || "Ошибка"}>⚠</span>` : ""}
                                                    ${isOut && m.status === "sent" ? html` <span class="msg-tick" title="Отправлено">✓</span>` : ""}
                                                    ${isOut && m.status === "delivered" ? html` <span class="msg-tick" title="Доставлено">✓✓</span>` : ""}
                                                </div>
                                            </div>
                                        </div>
                                    `);
                                    prevDir = m.dir;
                                });
                                return out;
                            })()}
                            <div ref=${messagesEndRef}></div>
                        </div>

                        <div class="compose">
                            <textarea
                                class="compose-input"
                                placeholder="Сообщение..."
                                value=${draft}
                                onInput=${(e) => setDraft(e.target.value)}
                                onkeydown=${(e) => {
                                    if (e.key === "Enter" && !e.shiftKey) {
                                        e.preventDefault();
                                        handleSend();
                                    }
                                }}
                                disabled=${sending}
                            ></textarea>
                            ${Button({
                                onClick: handleSend,
                                disabled: sending || draft.trim().length === 0,
                                children: sending ? "Шифрую..." : "Отправить",
                                kind: "primary",
                            })}
                        </div>
                    `}
                </section>
            </div>
        </div>
    `;
}
