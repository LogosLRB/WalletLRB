// src/ui/screens/Contacts.js
// ──────────────────────────────────────────────────────────────────────
// Address book: add / remove contacts, auto-fetch их ключи с блокчейна.

import { useEffect, useState } from "preact/hooks";

import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { useAppState } from "../state.js";
import {
    Button, Card, Notice, ScreenHeader, CopyPill, shortRid, formatTsRu,
} from "../components.js";
import * as messenger from "../../messenger/index.js";

export function Contacts({online}) {
    const app = useAppState();
    const [contacts, setContacts] = useState(() => messenger.listContacts());
    const [newRid, setNewRid] = useState("");
    const [newNickname, setNewNickname] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [ok, setOk] = useState(null);

    function reload() {
        setContacts(messenger.listContacts());
    }

    async function fetchKeysForContact(rid) {
        if (!app.chain) return null;
        return await messenger.fetchContactKeysFromRegistry(app.chain, rid);
    }

    async function handleAdd() {
        setError(null); setOk(null);
        const rid = newRid.trim();
        const nick = newNickname.trim();
        if (!rid || !nick) {
            setError("Введите RID и имя");
            return;
        }
        // basic base58 sanity: 32 bytes ed25519 pub → ~44 chars base58
        if (rid.length < 40 || rid.length > 50) {
            setError("Неверный формат RID (ожидается base58 длиной ~44 символа)");
            return;
        }
        setBusy(true);
        try {
            messenger.addContact(rid, nick);
            if (!online) {
                setOk("Контакт сохранён на устройстве. Проверка ключей доступна после включения чата.");
                setNewRid(""); setNewNickname(""); reload();
                return;
            }
            const keys = await fetchKeysForContact(rid);
            if (keys && (keys.x25519_pub || keys.mlkem_pub)) {
                messenger.setContactKeys(rid, keys);
                setOk(`Добавлен '${nick}' ✓ можно писать`);
            } else {
                setOk(`Добавлен '${nick}'. Ключи появятся после регистрации адресатом в чате. После этого можно писать.`);
            }
            setNewRid(""); setNewNickname("");
            reload();
        } catch (e) {
            setError(e?.message ?? String(e));
        } finally {
            setBusy(false);
        }
    }

    async function handleRefresh(rid) {
        if (!online) { setError("Включите чат для проверки ключей в сети."); return; }
        setError(null); setOk(null);
        setBusy(true);
        try {
            const keys = await fetchKeysForContact(rid);
            if (keys && (keys.x25519_pub || keys.mlkem_pub)) {
                messenger.setContactKeys(rid, keys);
                setOk(`Ключи обновлены для ${shortRid(rid)}`);
                reload();
            } else {
                setError(`Ключи для ${shortRid(rid)} не найдены в registry`);
            }
        } catch (e) {
            setError(e?.message ?? String(e));
        } finally {
            setBusy(false);
        }
    }

    function handleRemove(rid) {
        if (!confirm("Удалить контакт? (история сообщений тоже сотрётся)")) return;
        messenger.clearHistory(rid);
        messenger.removeContact(rid);
        reload();
    }

    function handleRename(rid, currentName) {
        const next = prompt("Новое имя:", currentName);
        if (!next || next.trim().length === 0) return;
        try {
            messenger.renameContact(rid, next);
            setOk(`Переименовано: ${next.trim()}`);
            reload();
        } catch (e) {
            setError(e?.message ?? String(e));
        }
    }

    function handlePanic() {
        if (!confirm("⚠ Стереть ВСЕ данные мессенджера (контакты, переписку, ключи мессенджера)?\n\nКошелёк и BIP39 seed остаются. Адрес твоего кошелька не меняется.")) return;
        if (!confirm("Точно? Это действие невозможно отменить.")) return;
        const n = messenger.clearAllMessengerData();
        setOk(`Стёрто ${n} ключей localStorage. Перезагрузи страницу.`);
        reload();
    }

    return html`
        <div class="screen-contacts">
            ${ScreenHeader({
                title: "Адресная книга",
                subtitle: "Контакты для мессенджера. RID = адрес кошелька получателя.",
            })}

            ${error && Notice({ kind: "error", children: error })}
            ${ok && Notice({ kind: "success", children: ok })}

            ${Card({
                title: "Добавить контакт",
                children: html`
                    <div class="kv">
                        <label>
                            <span>Имя (никнейм)</span>
                            <input
                                type="text"
                                placeholder="Иван"
                                value=${newNickname}
                                onInput=${(e) => setNewNickname(e.target.value)}
                                disabled=${busy}
                            />
                        </label>
                        <label>
                            <span>RID (адрес кошелька)</span>
                            <input
                                type="text"
                                placeholder="введите RID контакта"
                                value=${newRid}
                                onInput=${(e) => setNewRid(e.target.value)}
                                disabled=${busy}
                                style="font-family: monospace; font-size: 0.85em;"
                            />
                        </label>
                    </div>
                    ${Button({
                        onClick: handleAdd,
                        disabled: busy || !newRid.trim() || !newNickname.trim(),
                        children: busy ? "Добавляю..." : "Добавить",
                        kind: "primary",
                    })}
                `,
            })}

            ${Card({
                title: `Контакты (${contacts.length})`,
                children: contacts.length === 0 ? html`
                    <div class="empty">Список пуст</div>
                ` : html`
                    <ul class="contacts-mgr-list">
                        ${contacts.map((c) => html`
                            <li class="contact-mgr-row">
                                <div class="cmgr-main">
                                    <div class="cmgr-nick">${c.nickname}</div>
                                    <div class="cmgr-rid">${CopyPill({ text: c.rid })}</div>
                                    ${c.x25519_pub && c.mlkem_pub && html`
                                        <div class="cmgr-fingerprint">
                                            <span class="fp-label">Fingerprint:</span>
                                            <code>${messenger.contactFingerprint(c) ?? "?"}</code>
                                            <small>сверь голосом/лично с контактом перед важной перепиской</small>
                                        </div>
                                    `}
                                    <div class="cmgr-status">
                                        ${c.x25519_pub && c.mlkem_pub
                                            ? html`<span style="color:#3a3">✓ ключи загружены</span>`
                                            : html`<span style="color:#a33">⚠ нет ключей — сообщения не отправятся</span>`}
                                        ${c.added_at && html` • <small>добавлен ${formatTsRu(c.added_at)}</small>`}
                                    </div>
                                </div>
                                <div class="cmgr-actions">
                                    <button class="link-btn" onclick=${() => handleRename(c.rid, c.nickname)} disabled=${busy}>✎ переименовать</button>
                                    <button class="link-btn" onclick=${() => handleRefresh(c.rid)} disabled=${busy}>↻ обновить ключи</button>
                                    <button class="link-btn danger" onclick=${() => handleRemove(c.rid)}>удалить</button>
                                </div>
                            </li>
                        `)}
                    </ul>
                `,
            })}

            ${Card({
                title: "🌐 Endpoint (для анонимности)",
                children: html`
                    <div class="empty" style="text-align:left">
                        <p>Текущий: <code>${messenger.getEndpoint()}</code></p>
                        <p>Чем выше уровень — тем меньше метаданных утекает посредникам:</p>
                        <ul>
                            ${Object.entries(messenger.ENDPOINT_PRESETS).map(([k, v]) => html`
                                <li>
                                    <button class="link-btn" onclick=${() => {
                                        messenger.setEndpoint(v.url);
                                        setOk(`Endpoint: ${v.label}. Перезагрузи страницу.`);
                                    }}>
                                        [${v.privacy}] ${v.label}
                                    </button>
                                    <small><code>${v.url}</code></small>
                                </li>
                            `)}
                        </ul>
                        <p><b>Tor onion</b> требует Tor Browser (либо браузер с Tor-расширением).</p>
                        <p><b>msg.*</b> работает после того как админ настроил DNS A-record + LE cert.</p>
                    </div>
                `,
            })}

            ${Card({
                title: "⚠ Опасная зона",
                children: html`
                    <div class="empty" style="text-align:left">
                        <p><b>Panic-кнопка:</b> стереть ВСЕ данные мессенджера (контакты, переписку,
                        unread-счётчики, last-seen). Кошелёк и BIP39 seed НЕ затрагиваются —
                        твой адрес остаётся тем же, баланс LGN остаётся.</p>
                        <button class="link-btn danger" onclick=${handlePanic}>🔥 Стереть все данные мессенджера</button>
                    </div>
                `,
            })}

            ${Button({
                onClick: () => setRoute("/messenger"),
                children: "← В мессенджер",
                kind: "secondary",
            })}
        </div>
    `;
}
