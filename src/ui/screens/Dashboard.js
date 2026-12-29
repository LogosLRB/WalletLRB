// Dashboard — LGN balance card + Внешние балансы + История LGN +
// local activity + scan status.
//
// All chain reads are USER-INITIATED via the per-card "Обновить"
// buttons; the previous 5-second balance auto-poll was removed in
// Sprint S5 to match v559's Активы panel behaviour.

import { useEffect, useRef, useState } from "preact/hooks";

import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import {
    Button,
    Card,
    CopyPill,
    KvRow,
    Notice,
    ScreenHeader,
    classifyHistoryDirection,
    formatLgn,
    formatTsRu,
    shortRid,
} from "../components.js";

export function Dashboard() {
    const app = useAppState();
    const rid = app.session ? ridFromSession(app.session) : "";

    // ── LGN balance card state ───────────────────────────────
    const [lgnRefreshing, setLgnRefreshing] = useState(false);
    const [head, setHead] = useState(app.head);
    const [latencyMs, setLatencyMs] = useState(null);

    // ── External balances card state ─────────────────────────
    const [extBalances, setExtBalances] = useState(null);
    const [extLoading, setExtLoading] = useState(false);
    const [extErr, setExtErr] = useState(null);

    // ── History card state ───────────────────────────────────
    const [history, setHistory] = useState(null); // null = not-yet-loaded; []=empty
    const [histLoading, setHistLoading] = useState(false);
    const [histCursor, setHistCursor] = useState(null);
    const historySnapshot = useRef(null);
    const [histLegacy, setHistLegacy] = useState(false);
    const historyRequest = useRef(0);
    const [histErr, setHistErr] = useState(null);
    const [histExpandedTxid, setHistExpandedTxid] = useState(null);

    async function refreshLgn() {
        if (!app.chain || !rid) return;
        setLgnRefreshing(true);
        const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
        try {
            const [h, b] = await Promise.all([
                app.chain.head(),
                app.chain.balance(rid),
            ]);
            const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
            setLatencyMs(Math.round(t1 - t0));
            setHead(h);
            setAppState({ head: h, balance: b });
        } catch (e) {
            setAppState({ error: e?.message ?? String(e) });
        } finally {
            setLgnRefreshing(false);
        }
    }

    async function refreshExternal() {
        if (!app.chain || !rid) return;
        setExtLoading(true);
        setExtErr(null);
        try {
            const data = await app.chain.bridgeBalances(rid);
            setExtBalances(data);
        } catch {
            setExtErr("bridge_unavailable");
        } finally {
            setExtLoading(false);
        }
    }

    async function refreshHistory(cursor = null) {
        if (!app.chain || !rid) return;
        const id = ++historyRequest.current;
        const current = () => historyRequest.current === id &&
            getAppState().session === app.session && getAppState().chain === app.chain;
        setHistLoading(true);
        setHistErr(null);
        if (!cursor) {
            historySnapshot.current = null;
            setHistory(null);
            setHistCursor(null);
            setHistLegacy(false);
        }
        try {
            const page = await app.chain.finalizedHistory(rid, { limit: 50, cursor });
            if (!current()) return;
            const snapshot = `${page.snapshot_height}:${page.snapshot_hash}`;
            if (cursor && historySnapshot.current !== snapshot) {
                throw new Error("Снимок истории изменился. Обновите историю.");
            }
            historySnapshot.current = snapshot;
            setHistory((previous) => cursor ? [...(previous ?? []), ...page.items] : page.items);
            setHistCursor(page.next_cursor);
        } catch (e) {
            if (!current()) return;
            if (!cursor && (e.status === 404 || e.status === 405)) {
                try {
                    const items = await app.chain.history(rid, { limit: 20 });
                    if (current()) {
                        setHistory(Array.isArray(items) ? items.slice(0,20) : []);
                        setHistLegacy(true);
                    }
                } catch (legacyError) {
                    if (current()) setHistErr(legacyError?.message ?? String(legacyError));
                }
            } else {
                setHistErr(e?.message ?? String(e));
            }
        } finally {
            if (current()) setHistLoading(false);
        }
    }

    // Initial one-shot load (no auto-poll loop).
    useEffect(() => {
        if (!app.chain || !rid) return;
        refreshLgn();
        refreshExternal();
        refreshHistory();
        return () => { historyRequest.current += 1; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, rid]);

    const balanceMicro = app.balance?.balance != null ? app.balance.balance : null;
    const balanceNonce = app.balance?.nonce ?? null;
    const activities = (app.walletState?.activity ?? []).slice(-10).reverse();
    const scanStatus = app.scanService?.getStatus?.();

    return html`<div class="screen">
        <${ScreenHeader} title="Кошелёк" />

        <${Card} kind="hero" title="LGN · классический счёт">
            <div class="balance-headline">
                <span class="balance-amount">${formatLgn(balanceMicro)}</span>
                <span class=${`balance-spinner${lgnRefreshing ? " is-spinning" : ""}`}>•</span>
            </div>
            <div class="pill-row">
                <span class="pill">nonce: ${balanceNonce ?? "—"}</span>
                <span class="pill">latency: ${latencyMs != null ? `${latencyMs} ms` : "—"}</span>
                <span class="pill">height: ${head?.height ?? "—"}</span>
            </div>
            <${KvRow} label="Адрес" mono=${true} value=${html`
                <span class="rid-short">${shortRid(rid, 8, 8)}</span>
                <small>Для пополнения откройте «Получить». Баланс lrbpq2 доступен в разделе «Отправить».</small>
            `} />
            <${KvRow} label="Курсор сканирования" value=${
                scanStatus?.cursorHeight != null ? scanStatus.cursorHeight : "—"
            } />
            <div class="btn-stack" style="margin-top: var(--sp-3);">
                <${Button} kind="secondary" busy=${lgnRefreshing} onClick=${refreshLgn}>
                    Обновить
                <//>
                <${Button} kind="secondary" onClick=${() => setRoute("/send")}>
                    ↑ Отправить
                <//>
                <${Button} kind="secondary" onClick=${() => setRoute("/receive")}>
                    ↓ Получить
                <//>
                <${Button} kind="secondary" onClick=${() => setRoute("/staking")}>
                    Σ Стейкинг
                <//>
                <${Button} kind="secondary" onClick=${() => setRoute("/bridge")}>
                    ⇄ Bridge
                <//>
            </div>
            <details class="raw-balance">
                <summary>Сырые данные</summary>
                <pre class="raw-pre">${JSON.stringify(app.balance ?? {}, null, 2)}</pre>
            </details>
        <//>

        ${app.walletState?.registryStatus === "not_registered"
            ? html`<${Notice} kind="info">
                Stealth-идентификатор ещё не зарегистрирован. Открой
                <a href="#/receive" onClick=${(e) => {
                    e.preventDefault();
                    setRoute("/receive");
                }}>Получить</a>, чтобы опубликовать.
            <//>`
            : null}

        <${Card} title="Внешние балансы (Bridge)">
            ${extErr === "bridge_unavailable"
                ? html`<${Notice} kind="warn">Bridge недоступен<//>`
                : null}
            <${KvRow} label="ETH" mono=${true} value=${extBalances?.balances?.ETH ?? "—"} />
            <${KvRow} label="USDT (ERC-20)" mono=${true} value=${extBalances?.balances?.USDT_ERC20 ?? "—"} />
            <${KvRow} label="BTC" mono=${true} value=${"—"} />
            <${KvRow} label="TRX" mono=${true} value=${"—"} />
            <div class="btn-stack" style="margin-top: var(--sp-3);">
                <${Button} kind="secondary" busy=${extLoading} onClick=${refreshExternal}>
                    Обновить
                <//>
                <${Button} kind="secondary" onClick=${() => setRoute("/bridge")}>
                    Получить адрес депозита →
                <//>
            </div>
        <//>

        <${Card} title="История классического счёта">
            ${histErr
                ? html`<${Notice} kind="error">${histErr}<//>`
                : null}
            ${histLegacy ? html`<${Notice} kind="warn">Показано до 20 последних записей. Полная история на этом узле недоступна.<//>` : null}
            ${!histErr && history != null && history.length === 0
                ? html`<p class="muted">История пуста</p>`
                : null}
            ${history != null && history.length > 0
                ? html`<ul class="history-list">
                    ${history.map((it) => {
                        const dir = classifyHistoryDirection(it, rid);
                        const isExpanded = histExpandedTxid === it.txid;
                        const counter = dir === "in" ? it.from : it.to;
                        return html`<li class=${`history-row history-${dir}`}>
                            <button
                                type="button"
                                class="history-summary"
                                onClick=${() => setHistExpandedTxid(isExpanded ? null : it.txid)}
                            >
                                <span class="history-dir">
                                    ${dir === "in" ? "← Входящие" : dir === "out" ? "→ Исходящие" : "·"}
                                </span>
                                <span class="history-amount">${formatLgn(it.amount)}</span>
                                <span class="history-counter">${counter}</span>
                                <span class="history-ts">${formatTsRu(it.ts)}</span>
                            </button>
                            ${isExpanded
                                ? html`<div class="history-detail">
                                    <${KvRow} label="txid" mono=${true} value=${it.txid} />
                                    <${KvRow} label="height" value=${it.height ?? "—"} />
                                    <${KvRow} label="nonce" value=${it.nonce ?? "—"} />
                                    <${KvRow} label="from" mono=${true} value=${it.from} />
                                    <${KvRow} label="to" mono=${true} value=${it.to} />
                                </div>`
                                : null}
                        </li>`;
                    })}
                </ul>`
                : null}
            <div class="btn-stack" style="margin-top: var(--sp-3);">
                <${Button} kind="secondary" busy=${histLoading} onClick=${() => refreshHistory()}>
                    Обновить
                <//>
                ${histCursor && html`<${Button} kind="secondary" disabled=${histLoading}
                    onClick=${() => refreshHistory(histCursor)}>Загрузить ещё<//>`}
            </div>
        <//>

        <${Card} title="Недавняя активность">
            ${activities.length === 0
                ? html`<p class="muted">Пока нет активности.</p>`
                : html`<ul class="activity-list">
                    ${activities.map(
                        (a) => html`<li class=${`activity activity-${a.kind}`}>
                            <span class="activity-kind">${kindLabel(a.kind)}</span>
                            <span class="activity-amount">${
                                a.amount != null ? formatLgn(a.amount) : ""
                            }</span>
                            <span class="activity-target">${
                                a.kind === "send"
                                    ? `→ ${shortRid(a.to, 6, 4)}`
                                    : a.kind === "receive"
                                      ? a.txid
                                          ? shortRid(a.txid, 8, 6)
                                          : ""
                                      : a.kind === "register"
                                        ? a.mode ?? ""
                                        : ""
                            }</span>
                            <span class="activity-ts">${formatTsRu(a.ts)}</span>
                        </li>`,
                    )}
                </ul>`}
        <//>

        ${scanStatus?.lastError
            ? html`<${Notice} kind="warn">ошибка сканирования: ${scanStatus.lastError}<//>`
            : null}
    </div>`;
}

function kindLabel(kind) {
    if (kind === "send") return "↑ отправлено";
    if (kind === "receive") return "↓ получено";
    if (kind === "register") return "✓ зарегистрировано";
    if (kind === "bridge_withdraw") return "⇄ вывод через Bridge";
    if (typeof kind === "string" && kind.startsWith("stake_")) return "Σ " + kind.slice(6);
    return kind;
}
