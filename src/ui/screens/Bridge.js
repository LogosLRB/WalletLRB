// Bridge screen — Sprint S4 port of v559's #panel-bridge.
//
// Four cards, identical surface to v559:
//   1. Intro (info text)
//   2. Курс (quote calculator)
//   3. Пополнение (topup deposit address)
//   4. Вывод (withdraw → ETH; Ed25519-signed + Basic-Auth header)
//
// Optional balances header card if `/v1/balances/:rid` succeeds.
//
// Security:
//   - Basic-Auth password is held in React component state ONLY.
//     It is cleared on success, on error, and on screen unmount.
//   - The password is never written to walletStore, IndexedDB, or
//     localStorage.
//   - No /v1/withdraw POST is fired automatically; the user must
//     explicitly confirm in the inline modal.

import { useEffect, useState } from "preact/hooks";

import { html } from "../htm.js";
import { ridFromSession } from "../app.js";
import { useAppState } from "../state.js";
import * as walletStore from "../../wallet_store.js";
import {
    BRIDGE_NETWORKS,
    BridgeAuthError,
    BridgeError,
    getBalances,
    getQuote,
    getWithdrawStatus,
    requestTopup,
    submitWithdraw,
} from "../../bridge.js";
import {
    Button,
    Card,
    CopyPill,
    Field,
    KvRow,
    Notice,
    PasswordField,
    ScreenHeader,
} from "../components.js";
import { confirmAction } from "../verify.js";

const DIRECTIONS = Object.freeze([
    { id: "lgn_to_usdt", label: "LGN → USDT", from: "LGN", to: "USDT" },
    { id: "usdt_to_lgn", label: "USDT → LGN", from: "USDT", to: "LGN" },
]);

const ETHERSCAN_TX = "https://etherscan.io/tx/";

export function Bridge() {
    const app = useAppState();
    const rid = app.session ? ridFromSession(app.session) : "";

    // External balances (header card). Optional — silently hidden on RPC error.
    const [balances, setBalances] = useState(null);

    // ── Card 2 — Quote ───────────────────────────────────────
    const [qAmount, setQAmount] = useState("");
    const [qDirection, setQDirection] = useState("lgn_to_usdt");
    const [qBusy, setQBusy] = useState(false);
    const [qErr, setQErr] = useState(null);
    const [qResult, setQResult] = useState(null);

    // ── Card 3 — Topup ───────────────────────────────────────
    const [tBusy, setTBusy] = useState(false);
    const [tErr, setTErr] = useState(null);
    const [tAddress, setTAddress] = useState(null);

    // ── Card 4 — Withdraw ────────────────────────────────────
    const [wAmount, setWAmount] = useState("");
    const [wTo, setWTo] = useState("");
    const [wPassword, setWPassword] = useState("");
    const [wBusy, setWBusy] = useState(false);
    const [wErr, setWErr] = useState(null);
    const [wResult, setWResult] = useState(null);
    const [wStatus, setWStatus] = useState(null);

    // Load external balances once on mount. Failure is silent — the
    // bridge proxy may be unreachable in some environments, the
    // quote/topup/withdraw flows do not require this read.
    useEffect(() => {
        if (!app.chain || !rid) return;
        let cancelled = false;
        (async () => {
            try {
                const b = await getBalances(app.chain, rid);
                if (!cancelled) setBalances(b);
            } catch {
                /* silent */
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [app.chain, rid]);

    // Wipe the password on unmount (defence-in-depth — React unmount
    // already drops the state, but be explicit for reviewers).
    useEffect(() => {
        return () => setWPassword("");
    }, []);

    async function onCalcQuote() {
        setQErr(null);
        setQResult(null);
        const amt = (qAmount ?? "").trim();
        if (amt.length === 0) {
            setQErr("Введите сумму");
            return;
        }
        setQBusy(true);
        try {
            const r = await getQuote(app.chain, {
                amount: amt,
                direction: qDirection,
            });
            setQResult(r);
        } catch (e) {
            setQErr(e?.message ?? String(e));
        } finally {
            setQBusy(false);
        }
    }

    async function onGetTopupAddress() {
        setTErr(null);
        setTAddress(null);
        setTBusy(true);
        try {
            const r = await requestTopup(app.chain, app.session);
            setTAddress(r);
        } catch (e) {
            setTErr(e?.message ?? String(e));
        } finally {
            setTBusy(false);
        }
    }

    async function onWithdrawStart() {
        setWErr(null);
        setWResult(null);
        const amt = (wAmount ?? "").trim();
        const to = (wTo ?? "").trim();
        const pw = wPassword ?? "";
        if (amt.length === 0 || to.length === 0 || pw.length === 0) {
            setWErr("Заполни сумму, адрес и пароль");
            return;
        }
        if (!/^0x[0-9a-fA-F]{40}$/.test(to)) {
            setWErr("Адрес ETH должен быть 0x… (42 символа)");
            return;
        }
        if (!/^\d+(\.\d+)?$/.test(amt) || /^0(\.0+)?$/.test(amt)) {
            setWErr("Сумма должна быть положительным десятичным числом");
            return;
        }

        // Centralised verify modal (Sprint S8). submitWithdraw call
        // below is byte-identical to the prior local-modal version.
        const ok = await confirmAction({
            kind: "Подтверди вывод",
            fields: [
                { label: "Сумма", value: `${amt} USDT` },
                { label: "Сеть", value: onlyPair.label },
                { label: "Адрес", value: to, mono: true },
            ],
            note: "Подпись Ed25519 + Basic-Auth выполняются локально. Запрос отправляется на сервер моста только после подтверждения.",
            noteKind: "info",
            confirmLabel: "Подписать и отправить",
            cancelLabel: "Отмена",
        });
        if (!ok) return;

        setWBusy(true);
        setWErr(null);
        try {
            const resp = await submitWithdraw(app.chain, app.session, {
                amount: wAmount.trim(),
                to_address: wTo.trim(),
                password: wPassword,
            });
            setWResult(resp);
            await walletStore.appendList(
                "activity",
                {
                    kind: "bridge_withdraw",
                    amount: wAmount.trim(),
                    to: wTo.trim(),
                    request_id: resp.request_id,
                    txid: resp.txid ?? null,
                    status: resp.status ?? "broadcasted",
                    ts: Math.floor(Date.now() / 1000),
                },
                { dedupeBy: (x) => x.kind + ":" + x.request_id },
            );
            // Clear the password immediately on success.
            setWPassword("");
        } catch (e) {
            if (e instanceof BridgeAuthError) {
                setWErr("Неверный пароль для вывода (Basic-Auth)");
            } else if (e instanceof BridgeError) {
                setWErr(e.message);
            } else {
                setWErr(e?.message ?? String(e));
            }
            // Also clear the password on auth failure — forces re-entry
            // (defensive against shoulder-surf during error display).
            if (e instanceof BridgeAuthError) setWPassword("");
        } finally {
            setWBusy(false);
        }
    }

    async function onRefreshStatus() {
        if (!wResult?.request_id) return;
        try {
            const s = await getWithdrawStatus(app.chain, wResult.request_id);
            setWStatus(s);
        } catch (e) {
            setWErr(e?.message ?? String(e));
        }
    }

    const onlyPair = BRIDGE_NETWORKS[0];

    return html`<div class="screen">
        <${ScreenHeader} title="Bridge" />

        ${balances
            ? html`<${Card} title="Внешний баланс" kind="muted">
                <${KvRow}
                    label="ETH"
                    mono=${true}
                    value=${balances?.balances?.ETH ?? "—"}
                />
                <${KvRow}
                    label="USDT (ERC-20)"
                    mono=${true}
                    value=${balances?.balances?.USDT_ERC20 ?? "—"}
                />
            <//>`
            : null}

        <${Card} title="Bridge USDT ⇄ LGN">
            <p>
                Депонируй USDT (ERC-20) на свой bridge-адрес — получишь
                LGN на чейне. Вывод LGN → USDT доступен с подписью
                кошелька. Поддерживается только: ${onlyPair.label}.
            </p>
        <//>

        <${Card} title="Курс">
            <${Field}
                label="Сумма"
                kind="text"
                value=${qAmount}
                onInput=${setQAmount}
                placeholder="100"
                inputmode="decimal"
            />
            <div class="kv-row">
                <span class="kv-label">Направление</span>
                <span class="kv-value">
                    ${DIRECTIONS.map(
                        (d) => html`<label class="radio">
                            <input
                                type="radio"
                                name="bridge-direction"
                                value=${d.id}
                                checked=${qDirection === d.id}
                                onChange=${() => setQDirection(d.id)}
                            />
                            ${d.label}
                        </label>`,
                    )}
                </span>
            </div>
            <${Button} busy=${qBusy} onClick=${onCalcQuote}>Рассчитать<//>
            ${qErr ? html`<${Notice} kind="error">${qErr}<//>` : null}
            ${qResult
                ? html`<${Notice} kind="info">
                    ${quoteSummary(qResult, qDirection)}
                <//>`
                : null}
        <//>

        <${Card} title="Пополнение">
            <p>Получить адрес для депозита USDT (ERC-20).</p>
            <${Button}
                busy=${tBusy}
                onClick=${onGetTopupAddress}
            >Получить адрес<//>
            ${tErr ? html`<${Notice} kind="error">${tErr}<//>` : null}
            ${tAddress
                ? html`<div class="topup-result">
                    <p class="muted small">
                        Адрес депозита (ETH/USDT-ERC20):
                    </p>
                    <div class="rid-block">
                        <code class="rid-full">${tAddress.address}</code>
                        <${CopyPill} text=${tAddress.address} label="скопировать" />
                    </div>
                    <${Notice} kind="warn">
                        Отправляй ТОЛЬКО USDT (ERC-20). Другие токены
                        будут утеряны.
                    <//>
                </div>`
                : null}
        <//>

        <${Card} title="Вывод">
            <${Field}
                label="Сумма USDT"
                kind="text"
                value=${wAmount}
                onInput=${setWAmount}
                placeholder="100.5"
                inputmode="decimal"
            />
            <${Field}
                label="ETH-адрес получателя"
                kind="text"
                value=${wTo}
                onInput=${setWTo}
                placeholder="0x…"
                autocomplete="off"
            />
            <${PasswordField}
                label="Пароль вывода (Basic-Auth)"
                value=${wPassword}
                onInput=${setWPassword}
                placeholder="••••••••"
                autocomplete="off"
                hint="Пароль не сохраняется в кошельке."
            />
            <${Button}
                busy=${wBusy}
                disabled=${wBusy}
                onClick=${onWithdrawStart}
            >Вывести USDT<//>
            ${wErr ? html`<${Notice} kind="error">${wErr}<//>` : null}
            ${wResult
                ? html`<div class="withdraw-result">
                    <${Notice} kind="info">
                        Запрос принят. request_id:
                        <code>${wResult.request_id}</code>
                    <//>
                    ${wResult.txid
                        ? html`<${KvRow}
                            label="ETH TX"
                            mono=${true}
                            value=${html`<a
                                href="${ETHERSCAN_TX}${wResult.txid}"
                                target="_blank"
                                rel="noreferrer noopener"
                            >${wResult.txid}</a>`}
                        />`
                        : null}
                    <${KvRow}
                        label="Статус"
                        value=${statusBadge(wStatus?.status ?? wResult.status ?? "broadcasted")}
                    />
                    <${Button} kind="secondary" onClick=${onRefreshStatus}>Обновить статус<//>
                    ${wResult.txid
                        ? html`<p class="muted small">
                            <a
                                href="${ETHERSCAN_TX}${wResult.txid}"
                                target="_blank"
                                rel="noreferrer noopener"
                            >Открыть в Etherscan →</a>
                        </p>`
                        : null}
                </div>`
                : null}
        <//>

    </div>`;
}

function quoteSummary(q, direction) {
    const dirSpec = DIRECTIONS.find((d) => d.id === direction);
    const fromTok = dirSpec?.from ?? "?";
    const toTok = dirSpec?.to ?? "?";
    const input = q?.input_amount ?? "—";
    const output = q?.output_amount ?? "—";
    const feePct = q?.fee_pct ?? "—";
    const fee = q?.fee ?? "—";
    return `${input} ${fromTok} = ${output} ${toTok} · комиссия ${feePct}% (${fee} ${fromTok})`;
}

function statusBadge(s) {
    if (!s) return "—";
    return s;
}
