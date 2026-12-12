// Settings — Sprint S7 port of v559's "Настройки" panel.
//
// Cards (top → bottom):
//   1. Локальное хранилище     — show RID, clear keys (danger)
//   2. 🛡 Post-Quantum Signature — always-on status (no toggle)
//   3. Endpoints                — RPC API / Bridge API / Explorer + RPC URL editor
//   4. Внешний вид              — theme switcher
//   5. Резервная копия          — copy keystore JSON + show seed phrase
//   6. Сессия                   — current RID + lock-now
//   7. О кошельке               — version + build hash footer
//
// Pure helpers (`clearKeysFlow`, `exportKeystoreJson`, `showSeedFlow`,
// `saveRpcUrl`) are exported at module level so the test suite can
// exercise them without mounting Preact. The component below threads
// the real keystore / walletStore / router modules through them.

/* global __APP_VERSION__, __APP_BUILD__ */

import { useEffect, useState } from "preact/hooks";

import * as keystoreMod from "../../keystore/index.js";
import * as walletStoreMod from "../../wallet_store.js";
import { ChainClient } from "../../rpc.js";
import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { setAppState, useAppState } from "../state.js";
import { setTheme, THEMES } from "../theme.js";
import {
    Button,
    Card,
    CopyPill,
    Field,
    KvRow,
    MnemonicGrid,
    Notice,
    PasswordField,
    ScreenHeader,
    shortRid,
} from "../components.js";
import { confirmAction } from "../verify.js";

const EXPLORER_URL = "https://logosblockchain.com/explorer/";

// ─── pure helpers (exported for test/settings_helpers.test.js) ──

/**
 * End-to-end "clear keys" flow. Order matters:
 *   1. lock any live session  — zeros secret material
 *   2. stop the scan service  — releases the scan-cursor lock
 *   3. keystore.destroy()     — wipes the encrypted record
 *   4. walletStore.destroyState() — wipes operational state
 *   5. router redirect to /onboarding
 *
 * Throws `Error("clearKeysFlow: confirmed must be true")` when called
 * without `opts.confirmed === true` — the UI uses this as a guardrail
 * so a stray "delete" button click cannot wipe the wallet without a
 * second-stage confirm.
 *
 * `deps` is an injected-dependency bag so tests can stub each piece.
 */
export async function clearKeysFlow(deps, opts) {
    const confirmed = opts?.confirmed === true;
    if (!confirmed) {
        throw new Error("clearKeysFlow: confirmed must be true");
    }
    const { keystore, walletStore, router, session, scanService } = deps;
    try { session?.lock?.(); } catch { /* idempotent */ }
    try { scanService?.stop?.(); } catch { /* idempotent */ }
    await keystore.destroy();
    await walletStore.destroyState();
    router("/onboarding");
}

/**
 * Read the keystore record + serialize as a pretty-printed JSON string
 * the user can paste into a password manager / printed backup. Returns
 * `null` when no keystore is initialised (caller renders "no wallet
 * yet").
 *
 * The blob is NOT plaintext-secret-material — it's the AES-GCM record
 * (kdf params, salt, nonce, ciphertext). The password is still
 * required to decrypt; the export is purely a copy of the IDB row so
 * the user can rebuild the wallet on a fresh device.
 */
export async function exportKeystoreJson(keystore) {
    const record = await keystore.exportRecord();
    if (record == null) return null;
    return JSON.stringify(record, null, 2);
}

/**
 * Unlock a temporary session with the supplied password, read the
 * mnemonic, lock the temp session, and return the mnemonic. Throws
 * the keystore's typed error subclasses on wrong password / corrupt
 * record / locked state.
 *
 * The temporary session is locked before this function returns even
 * on success — the *caller* receives only the mnemonic string and is
 * responsible for clearing its own state when the user dismisses the
 * reveal UI. (Strings cannot be zeroed in JS; we minimise their
 * lifetime by dropping references.)
 */
export async function showSeedFlow(keystore, password) {
    const probe = await keystore.unlock(password);
    try {
        const m = probe.secrets.mnemonic;
        if (typeof m !== "string" || m.length === 0) {
            throw new Error("showSeedFlow: session has no mnemonic");
        }
        return m;
    } finally {
        try { probe.lock(); } catch { /* idempotent */ }
    }
}

/**
 * Persist a new RPC URL via walletStore. Trims whitespace, validates
 * the protocol prefix when non-empty, and returns the trimmed value.
 * Caller re-creates the live ChainClient.
 */
export async function saveRpcUrl(walletStore, url) {
    const trimmed = typeof url === "string" ? url.trim() : "";
    if (trimmed.length > 0 && !/^https?:\/\//.test(trimmed)) {
        throw new Error("RPC URL must start with http:// or https://");
    }
    if (typeof walletStore.setRpcUrl === "function") {
        return await walletStore.setRpcUrl(trimmed);
    }
    // Backwards-compatible fallback if a stub omits the new helper.
    await walletStore.update({ rpcUrl: trimmed });
    return trimmed;
}

// ─── Messenger toggles (Double Ratchet + Strict PQ) ─────────────
import * as messenger from "../../messenger/index.js";

function MessengerSecurityToggles() {
    const [dr, setDr] = useState(messenger.isDrEnabled());
    const [strict, setStrict] = useState(messenger._isStrictPq());
    return html`
        <label style="display:flex;align-items:center;gap:8px;padding:6px 0">
            <input type="checkbox" checked=${dr} onchange=${(e) => {
                messenger.setDrEnabled(e.target.checked);
                setDr(e.target.checked);
            }} />
            <span><b>Double Ratchet (V4)</b> — отдельный ключ для каждого сообщения</span>
        </label>
        <p class="muted small" style="margin:0 0 12px 26px">
            В V4 ключ X25519 обновляется по ходу сеанса, а ключ получателя ML-KEM постоянен.
            Постквантовое восстановление секретности после компрометации сеанса пока не подтверждено.
            Включай режим, когда у всех контактов wallet ≥ v582.
            Старые wallet'ы не смогут расшифровать v4 wire.
        </p>
        <label style="display:flex;align-items:center;gap:8px;padding:6px 0">
            <input type="checkbox" checked=${strict} onchange=${(e) => {
                messenger._setStrictPq(e.target.checked);
                setStrict(e.target.checked);
            }} />
            <span><b>Strict ML-DSA mode</b> — отказ принимать сообщения от контактов без опубликованного ML-DSA pubkey</span>
        </label>
        <p class="muted small" style="margin:0 0 0 26px">
            Защита от quantum-импersonation. Включай когда все твои собеседники прошли первый round-trip с v580+.
        </p>
    `;
}

// ─── Settings screen ────────────────────────────────────────────

export function Settings() {
    const app = useAppState();
    const rid = app.session?.secrets?.ed25519Pub
        ? bs58Pub(app.session.secrets.ed25519Pub)
        : "";

    // Card 1 — local storage
    const [ridShown, setRidShown] = useState(false);
    const [dangerOpen, setDangerOpen] = useState(false);

    // Card 3 — RPC URL
    const [rpcUrl, setRpcUrlState] = useState(app.walletState?.rpcUrl ?? "");
    const [savingRpc, setSavingRpc] = useState(false);
    const [rpcNote, setRpcNote] = useState(null);

    // Card 4 — theme
    const [theme, setThemeLocal] = useState(app.walletState?.theme ?? "system");

    // Card 5 — backup
    const [exportNote, setExportNote] = useState(null);
    const [revealStep, setRevealStep] = useState("hidden"); // hidden | confirming | revealed
    const [confirmPw, setConfirmPw] = useState("");
    const [revealErr, setRevealErr] = useState(null);
    const [revealedMnemonic, setRevealedMnemonic] = useState(null);

    useEffect(() => {
        if (!rpcNote) return;
        const id = setTimeout(() => setRpcNote(null), 2200);
        return () => clearTimeout(id);
    }, [rpcNote]);

    useEffect(() => {
        if (!exportNote) return;
        const id = setTimeout(() => setExportNote(null), 2200);
        return () => clearTimeout(id);
    }, [exportNote]);

    // ── Card 1 actions ───────────────────────────────────────
    async function doClearKeys() {
        // Centralised verify modal (Sprint S8) — replaces the local
        // .modal-backdrop block. clearKeysFlow pure helper unchanged.
        const ok = await confirmAction({
            kind: "Seed-фраза у вас под рукой?",
            fields: [
                { label: "Действие", value: "Очистка локального хранилища" },
            ],
            note: "Это действие необратимо. После очистки восстановление возможно только по 24-словной seed-фразе.",
            noteKind: "error",
            tone: "danger",
            confirmLabel: "Да, очистить",
            cancelLabel: "Отмена",
        });
        if (!ok) return;
        try {
            await clearKeysFlow(
                {
                    keystore: keystoreMod,
                    walletStore: walletStoreMod,
                    router: setRoute,
                    session: app.session,
                    scanService: app.scanService,
                },
                { confirmed: true },
            );
            setAppState({ session: null, scanService: null, walletState: null });
        } catch (e) {
            setExportNote(`Ошибка: ${e?.message ?? e}`);
        }
    }

    // ── Card 3 actions ───────────────────────────────────────
    async function onSaveRpc() {
        setSavingRpc(true);
        try {
            const trimmed = await saveRpcUrl(walletStoreMod, rpcUrl);
            const ws = await walletStoreMod.getState();
            const fallbackBase =
                `${typeof location !== "undefined" ? location.origin + "/api" : ""}` ||
                "http://127.0.0.1:8080";
            const next = new ChainClient(trimmed.length > 0 ? trimmed : fallbackBase);
            if (app.chain?.bridgeKey) next.setBridgeKey(app.chain.bridgeKey);
            setAppState({ chain: next, walletState: ws });
            setRpcNote("RPC URL сохранён.");
        } catch (e) {
            setRpcNote(`Ошибка: ${e?.message ?? e}`);
        } finally {
            setSavingRpc(false);
        }
    }

    async function onResetRpc() {
        setRpcUrlState("");
        await saveRpcUrl(walletStoreMod, "");
        const ws = await walletStoreMod.getState();
        const fallbackBase =
            `${typeof location !== "undefined" ? location.origin + "/api" : ""}` ||
            "http://127.0.0.1:8080";
        const next = new ChainClient(fallbackBase);
        if (app.chain?.bridgeKey) next.setBridgeKey(app.chain.bridgeKey);
        setAppState({ chain: next, walletState: ws });
        setRpcNote("Сброшено к /api (тот же origin).");
    }

    // ── Card 4 actions ───────────────────────────────────────
    async function changeTheme(next) {
        setThemeLocal(next);
        setTheme(next);
        await walletStoreMod.update({ theme: next });
        const ws = await walletStoreMod.getState();
        setAppState({ walletState: ws });
    }

    // ── Card 5 actions ───────────────────────────────────────
    async function onCopyKeystore() {
        try {
            const json = await exportKeystoreJson(keystoreMod);
            if (json == null) {
                setExportNote("Кошелёк ещё не создан.");
                return;
            }
            await copyToClipboard(json);
            setExportNote("Скопировано. Сохрани в безопасном месте.");
        } catch (e) {
            setExportNote(`Ошибка: ${e?.message ?? e}`);
        }
    }

    async function onReveal() {
        setRevealErr(null);
        try {
            const m = await showSeedFlow(keystoreMod, confirmPw);
            setRevealedMnemonic(m);
            setRevealStep("revealed");
        } catch (e) {
            setRevealErr(
                e?.kind === "wrong_password" || /wrong_password|bad_mac/i.test(e?.message ?? "")
                    ? "Неверный пароль."
                    : (e?.message ?? String(e)),
            );
        }
    }

    function dismissReveal() {
        setRevealedMnemonic(null);
        setConfirmPw("");
        setRevealStep("hidden");
    }

    // ── Card 6 actions ───────────────────────────────────────
    function onLockNow() {
        try { app.session?.lock?.(); } catch { /* idempotent */ }
        setAppState({ session: null });
        setRoute("/unlock");
    }

    // ── Endpoint values (read-only, for Card 3) ──────────────
    const rpcBase = app.chain?.baseUrl ?? "(не подключено)";
    const walletApiBase = app.chain?.walletApiBase ?? "(не подключено)";

    // Version constants — `__APP_VERSION__` / `__APP_BUILD__` are
    // injected by Vite's `define`; the typeof guard keeps Node/test
    // runs from blowing up when define hasn't materialised them.
    const version = typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "v560";
    const build = typeof __APP_BUILD__ !== "undefined" ? __APP_BUILD__ : "dev";

    return html`<div class="screen">
        <${ScreenHeader} title="Настройки" />

        <${Card} title="Локальное хранилище">
            <p class="muted">RID и зашифрованный seed хранятся локально в браузере.</p>
            ${ridShown
                ? html`<${KvRow}
                    label="RID"
                    mono=${true}
                    value=${html`<span class="rid-short">${rid}</span><${CopyPill} text=${rid} label="Скопировать" />`}
                />`
                : html`<${Button} kind="secondary" onClick=${() => setRidShown(true)}>Показать RID<//>`}
            ${ridShown
                ? html`<${Button} kind="ghost" onClick=${() => setRidShown(false)}>Скрыть<//>`
                : null}

            <div class="danger-zone" style="margin-top: var(--sp-3);">
                ${!dangerOpen
                    ? html`<${Button} kind="ghost" onClick=${() => setDangerOpen(true)}>
                        Развернуть зону удаления
                    <//>`
                    : html`<div>
                        <${Notice} kind="error">
                            Удаление ключей очистит локальное хранилище. Восстановление
                            возможно ТОЛЬКО по seed-фразе.
                        <//>
                        <div class="btn-stack">
                            <${Button} kind="danger" onClick=${doClearKeys}>
                                Очистить ключи
                            <//>
                            <${Button} kind="ghost" onClick=${() => setDangerOpen(false)}>
                                Свернуть
                            <//>
                        </div>
                    </div>`}
            </div>
        <//>

        <${Card} title="🛡 Post-Quantum Signature">
            <div class="pill-row">
                <span class="pill pill-green">Активен</span>
            </div>
            <p>
                Каждая транзакция подписана гибридно: Ed25519 + ML-DSA-65.
                Алгоритм всегда активен.
            </p>
            <p class="muted small">Подписи проверяются нодой при отправке.</p>
        <//>

        <${Card} title="🔐 Messenger — анонимность">
            <p class="muted small">Переключатели влияют только на новые сообщения.</p>
            ${MessengerSecurityToggles()}
        <//>

        <${Card} title="Эндпоинты">
            <${KvRow}
                label="RPC API"
                mono=${true}
                value=${html`<span class="kv-endpoint">${rpcBase}</span><${CopyPill} text=${rpcBase} label="Скопировать" />`}
            />
            <${KvRow}
                label="Bridge API"
                mono=${true}
                value=${html`<span class="kv-endpoint">${walletApiBase}</span><${CopyPill} text=${walletApiBase} label="Скопировать" />`}
            />
            <${KvRow}
                label="Explorer"
                mono=${true}
                value=${html`<span class="kv-endpoint">${EXPLORER_URL}</span><${CopyPill} text=${EXPLORER_URL} label="Скопировать" />`}
            />
            <div class="btn-stack">
                <${Button} kind="secondary" onClick=${() => {
                    if (typeof window !== "undefined") window.open(EXPLORER_URL, "_blank", "noopener,noreferrer");
                }}>Открыть Explorer →<//>
            </div>

            <${Field}
                label="Свой RPC URL"
                value=${rpcUrl}
                onInput=${setRpcUrlState}
                placeholder="https://example.com/api"
                autocomplete="off"
                hint="Пусто = тот же origin + /api"
            />
            <div class="btn-stack">
                <${Button} busy=${savingRpc} onClick=${onSaveRpc}>Сохранить<//>
                <${Button} kind="ghost" onClick=${onResetRpc}>Сбросить<//>
                ${rpcNote ? html`<span class="saved-note muted">${rpcNote}</span>` : null}
            </div>
        <//>

        <${Card} title="Внешний вид">
            <div class="theme-row">
                ${THEMES.map(
                    (t) => html`<label class=${`theme-opt${theme === t ? " is-active" : ""}`}>
                        <input
                            type="radio"
                            name="theme"
                            value=${t}
                            checked=${theme === t}
                            onChange=${() => changeTheme(t)}
                        />
                        <span>${t === "dark" ? "Тёмная (по умолчанию)" : t === "light" ? "Светлая" : "Система"}</span>
                    </label>`,
                )}
            </div>
            <p class="muted small">
                В v559 светлая тема не поддерживалась; v560 — экспериментальная.
            </p>
        <//>

        <${Card} title="Резервная копия">
            <p>
                Экспортируй зашифрованный keystore — можешь восстановить кошелёк по паролю,
                если seed-фразы под рукой нет.
            </p>
            <div class="btn-stack">
                <${Button} kind="secondary" onClick=${onCopyKeystore}>
                    Скопировать keystore JSON
                <//>
                ${exportNote ? html`<span class="saved-note muted">${exportNote}</span>` : null}
            </div>

            <p style="margin-top: var(--sp-3);">
                Или экспортируй seed-фразу заново (потребуется пароль).
            </p>
            ${revealStep === "hidden"
                ? html`<${Button} kind="secondary" onClick=${() => setRevealStep("confirming")}>
                    Показать seed-фразу
                <//>`
                : null}
            ${revealStep === "confirming"
                ? html`<div>
                    <${PasswordField}
                        label="Пароль"
                        value=${confirmPw}
                        onInput=${setConfirmPw}
                        autocomplete="current-password"
                    />
                    ${revealErr ? html`<${Notice} kind="error">${revealErr}<//>` : null}
                    <div class="btn-stack">
                        <${Button} onClick=${onReveal}>Раскрыть<//>
                        <${Button} kind="ghost" onClick=${dismissReveal}>Отмена<//>
                    </div>
                </div>`
                : null}
            ${revealStep === "revealed"
                ? html`<div>
                    <${Notice} kind="warn">
                        Спрячь экран. Любой, кто увидит эти слова, заберёт всё.
                    <//>
                    <${MnemonicGrid} words=${revealedMnemonic ? revealedMnemonic.split(" ") : []} />
                    <${Button} kind="ghost" onClick=${dismissReveal}>Скрыть seed-фразу<//>
                </div>`
                : null}

            <${Notice} kind="warn">
                Никогда не вводи seed-фразу на сторонних сайтах. LOGOS не запросит её
                ни в чате, ни по почте.
            <//>
        <//>

        <${Card} title="Сессия">
            <${KvRow}
                label="Текущий RID"
                mono=${true}
                value=${rid
                    ? html`<span class="rid-short">${shortRid(rid, 8, 8)}</span><${CopyPill} text=${rid} label="Скопировать" />`
                    : "—"}
            />
            <${KvRow} label="Статус" value=${app.session ? "разблокирован" : "заблокирован"} />
            <${KvRow}
                label="Сессия активна"
                value=${app.session?.createdAt
                    ? `${Math.max(0, Math.floor((Date.now() - app.session.createdAt) / 60000))} мин`
                    : "—"}
            />
            <div class="btn-stack">
                <${Button} kind="secondary" onClick=${onLockNow}>Заблокировать сейчас<//>
            </div>
        <//>

        <${Card} title="О кошельке">
            <p class="muted small" style="text-align: center; font-family: var(--font-mono);">
                LOGOS LRB Wallet — Resonance Blockchain<br/>
                <strong>${version}</strong> · build <strong>${build}</strong><br/>
                © LOGOS LRB
            </p>
        <//>
    </div>`;
}

// ─── helpers (component-local) ──────────────────────────────────

import bs58 from "bs58";

function bs58Pub(u8) {
    return bs58.encode(u8);
}

async function copyToClipboard(text) {
    if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "absolute";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
}
