// Staking screen — Sprint S3 port of v559 modules/staking.js UI.
//
// Five actions (v559 button labels, Russian):
//   "Положить"              → delegate(amount > 0)
//   "Снять (cooldown 6765 блоков)" → undelegate(amount, may be 0)
//   "Забрать после cooldown"  → claim()
//   "Собрать %"              → harvest()
//   "Обновить"               → reload stakeMy()
//
// Validator picker: if `/validator/list` returns successfully, render
// a <select> with each validator's shortened rid + joined-epoch hint.
// A "Другой..." option reveals a manual text input fallback. Most
// users only ever delegate to the three core validators, so the
// picker is the right primary affordance — but the text field
// remains for any future validator set growth or manual entry.
//
// Confirm modal mirrors Send.js — see ConfirmModal below.

import { useEffect, useState } from "preact/hooks";

import { html } from "../htm.js";
import { setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import * as walletStore from "../../wallet_store.js";
import {
    delegate,
    undelegate,
    claim,
    harvest,
    STAKE_COOLDOWN_BLOCKS,
    StakeBadValidator,
    StakeNonceConflict,
    StakeBadSignature,
} from "../../staking.js";
import {
    Button,
    Card,
    Field,
    Notice,
    ScreenHeader,
    formatLgn,
    shortRid,
} from "../components.js";
import { confirmAction } from "../verify.js";

const ACTION_LABELS = Object.freeze({
    delegate: "Стейкинг к валидатору",
    undelegate: "Снятие стейка",
    claim: "Возврат стейка и наград",
    harvest: "Получение наград",
});

const MANUAL_VALIDATOR = "__manual__";

export function Staking() {
    const app = useAppState();
    const fromRid = app.session ? ridFromSession(app.session) : "";

    const [validators, setValidators] = useState([]);             // [{rid, joined_epoch, ...}]
    const [validatorSel, setValidatorSel] = useState("");          // dropdown value
    const [validatorManual, setValidatorManual] = useState("");    // text input when "__manual__"
    const [amountLgn, setAmountLgn] = useState("");
    const [my, setMy] = useState(null);                             // /stake/my response
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [okMsg, setOkMsg] = useState(null);

    // ─── parse / select helpers ─────────────────────────────

    function parseLgnInput(s) {
        if (typeof s !== "string") return null;
        const t = s.trim().replace(",", ".");
        if (t.length === 0) return null;
        if (!/^\d*\.?\d*$/.test(t)) return null;
        const [whole, frac = ""] = t.split(".");
        if (frac.length > 6) return null;
        const padded = (frac + "000000").slice(0, 6);
        let micro;
        try {
            micro = BigInt(whole || "0") * 1_000_000n + BigInt(padded || "0");
        } catch {
            return null;
        }
        if (micro > BigInt(Number.MAX_SAFE_INTEGER)) return null;
        return micro;
    }

    function currentValidator() {
        return validatorSel === MANUAL_VALIDATOR
            ? validatorManual.trim()
            : validatorSel.trim();
    }

    function clearForm() {
        setValidatorSel("");
        setValidatorManual("");
        setAmountLgn("");
        setErr(null);
        setOkMsg(null);
    }

    // ─── data loaders ──────────────────────────────────────

    async function loadMy() {
        if (!app.chain || !fromRid) return;
        try {
            const j = await app.chain.stakeMy(fromRid);
            setMy(j);
        } catch (e) {
            setErr("Ошибка: " + (e?.message ?? String(e)));
        }
    }

    async function loadValidatorList() {
        if (!app.chain) return;
        try {
            const j = await app.chain.validatorList();
            const list = Array.isArray(j?.validators) ? j.validators : [];
            setValidators(list);
            // Auto-select the first validator if nothing's picked yet,
            // for a smoother first-time UX.
            if (list.length > 0 && validatorSel === "") {
                setValidatorSel(list[0].rid);
            }
        } catch {
            // Silent — fall back to manual entry only.
            setValidators([]);
        }
    }

    useEffect(() => {
        loadMy();
        loadValidatorList();
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, fromRid]);

    // ─── action launchers ──────────────────────────────────

    async function runAction(action) {
        setErr(null);
        setOkMsg(null);
        if (!app.chain || !app.session) {
            setErr("Кошелёк заблокирован.");
            return;
        }
        const validator = currentValidator();
        if (!validator) {
            setErr("Ошибка: выберите валидатор.");
            return;
        }
        let amountMicro = 0n;
        if (action === "delegate" || action === "undelegate") {
            const parsed = parseLgnInput(amountLgn);
            if (action === "delegate") {
                if (parsed == null || parsed <= 0n) {
                    setErr("Ошибка: сумма должна быть положительным числом.");
                    return;
                }
            } else {
                // undelegate accepts 0 (full-position) or a positive amount.
                if (parsed != null && parsed > 0n) amountMicro = parsed;
            }
            if (parsed != null) amountMicro = parsed;
        }

        // Centralised verify modal (Sprint S8). Action submit path
        // below is byte-identical to the prior local-modal version.
        const showAmount = action === "delegate" || action === "undelegate";
        const fields = [
            { label: "Действие", value: ACTION_LABELS[action] ?? action },
            { label: "Отправитель", value: shortRid(fromRid, 10, 10), mono: true },
            { label: "Валидатор", value: validator, mono: true },
        ];
        if (showAmount && amountMicro > 0n) {
            fields.push({ label: "Сумма", value: formatLgn(amountMicro) });
        }
        const undelegateZero = action === "undelegate" && amountMicro === 0n;
        const ok = await confirmAction({
            kind: "Подтвердите операцию",
            fields,
            note: undelegateZero
                ? `Сумма не указана — снятие применится ко всей позиции (cooldown ${STAKE_COOLDOWN_BLOCKS} блоков).`
                : null,
            noteKind: "warn",
            confirmLabel: "Подтвердить",
            cancelLabel: "Отмена",
        });
        if (!ok) return;

        setBusy(true);
        try {
            let resp;
            if (action === "delegate") {
                resp = await delegate(app.chain, app.session, {
                    validator,
                    amount_micro: amountMicro,
                });
            } else if (action === "undelegate") {
                resp = await undelegate(app.chain, app.session, {
                    validator,
                    amount_micro: amountMicro,
                });
            } else if (action === "claim") {
                resp = await claim(app.chain, app.session, { validator });
            } else {
                resp = await harvest(app.chain, app.session, { validator });
            }
            await walletStore.appendList(
                "activity",
                {
                    kind: "stake_" + action,
                    validator,
                    amount: Number(amountMicro),
                    status: JSON.stringify(resp).slice(0, 200),
                    ts: Math.floor(Date.now() / 1000),
                },
                {
                    dedupeBy: (x) =>
                        x.kind + ":" + x.validator + ":" + x.amount + ":" + x.ts,
                },
            );
            const ws = await walletStore.getState();
            setAppState({ walletState: ws });
            setOkMsg(
                {
                    delegate: "Делегация открыта",
                    undelegate: "Начался период разблокировки",
                    claim: "Стейк забран",
                    harvest: "Проценты собраны",
                }[action] ?? "OK",
            );
            // Refresh balance + delegations after the chain commits (one slot).
            setTimeout(() => {
                loadMy();
                if (app.chain && fromRid) {
                    app.chain.balance(fromRid).then((b) => setAppState({ balance: b })).catch(() => {});
                }
            }, 800);
        } catch (e) {
            if (e instanceof StakeBadValidator) {
                setErr("Ошибка: невалидный validator RID — " + e.message);
            } else if (e instanceof StakeNonceConflict) {
                setErr("Ошибка: конфликт nonce — попробуйте ещё раз.");
            } else if (e instanceof StakeBadSignature) {
                setErr("Ошибка: подпись отклонена цепью — " + e.message);
            } else {
                setErr("Ошибка: " + (e?.message ?? String(e)));
            }
        } finally {
            setBusy(false);
        }
    }

    // ─── render ────────────────────────────────────────────

    const apyPct = my?.apy_bps != null ? (Number(my.apy_bps) / 100).toFixed(2) : "—";
    const pendingTotal = my?.total_pending_reward ?? 0;
    const delegations = Array.isArray(my?.delegations) ? my.delegations : [];
    const rewardsMap = new Map(
        (Array.isArray(my?.rewards) ? my.rewards : []).map((r) => [
            r.validator,
            r.pending_reward ?? 0,
        ]),
    );

    return html`<div class="screen">
        <${ScreenHeader} title="Стейкинг LGN" />

        <${Card}>
            <p class="muted small">
                Положи LGN в делегацию — получай проценты. APY задаётся нодой
                (LRB_STAKE_APY_BPS, default 5%). Cooldown при снятии — ${STAKE_COOLDOWN_BLOCKS} блоков.
            </p>

            <label class="field">
                <span class="field-label">RID валидатора</span>
                ${validators.length > 0
                    ? html`<select
                        class="mode-select"
                        value=${validatorSel}
                        onChange=${(e) => setValidatorSel(e.target.value)}
                      >
                          ${validators.map(
                              (v) => html`<option value=${v.rid}>
                                  ${shortRid(v.rid, 8, 6)} (joined epoch ${v.joined_epoch ?? 0})
                              </option>`,
                          )}
                          <option value=${MANUAL_VALIDATOR}>Другой…</option>
                      </select>`
                    : html`<input
                        class="field-input"
                        value=${validatorSel}
                        onInput=${(e) => setValidatorSel(e.target.value)}
                        placeholder="RID валидатора (base58, 32 байта)"
                        autocomplete="off"
                        spellcheck=${false}
                      />`}
                ${validatorSel === MANUAL_VALIDATOR
                    ? html`<input
                        class="field-input"
                        style="margin-top: var(--sp-1);"
                        value=${validatorManual}
                        onInput=${(e) => setValidatorManual(e.target.value)}
                        placeholder="RID валидатора (base58, 32 байта)"
                        autocomplete="off"
                        spellcheck=${false}
                      />`
                    : null}
            </label>

            <${Field}
                label="Сумма (LGN)"
                value=${amountLgn}
                onInput=${setAmountLgn}
                placeholder="например 10 или 1.5"
                hint="1 LGN = 1 000 000 micro-LGN. Для Claim/Harvest сумма не нужна."
                inputmode="decimal"
                autocomplete="off"
            />

            <div class="btn-stack">
                <${Button} kind="primary" busy=${busy} onClick=${() => runAction("delegate")}>
                    Положить
                <//>
                <${Button} kind="secondary" busy=${busy} onClick=${() => runAction("undelegate")}>
                    Снять (cooldown ${STAKE_COOLDOWN_BLOCKS} блоков)
                <//>
                <${Button} kind="secondary" busy=${busy} onClick=${() => runAction("claim")}>
                    Забрать после cooldown
                <//>
                <${Button} kind="secondary" busy=${busy} onClick=${() => runAction("harvest")}>
                    Собрать %
                <//>
                <${Button} kind="ghost" busy=${busy} onClick=${loadMy}>
                    Обновить
                <//>
                <${Button} kind="ghost" onClick=${clearForm}>
                    Очистить
                <//>
            </div>

            ${err ? html`<${Notice} kind="error">${err}<//>` : null}
            ${okMsg ? html`<${Notice} kind="info">${okMsg}<//>` : null}
        <//>

        <${Card} title="Мои делегации">
            <p class="muted small">
                APY: ${apyPct}% · накоплено процентов: ${pendingTotal} µLGN · делегаций: ${delegations.length}
            </p>
            ${delegations.length === 0
                ? html`<p class="muted">Нет активных делегаций.</p>`
                : html`<ul class="activity-list">
                    ${delegations.map((d) => {
                        const pending = rewardsMap.get(d.validator) ?? 0;
                        const state = d.undelegating
                            ? `в cooldown (unlock в блоке ${
                                  d.unlock_at_height ?? ((d.undelegate_height ?? 0) + STAKE_COOLDOWN_BLOCKS)
                              })`
                            : "активна";
                        return html`<li class="activity">
                            <span class="activity-kind is-mono">${shortRid(d.validator, 8, 6)}</span>
                            <span class="activity-amount">${formatLgn(d.amount)}</span>
                            <span class="activity-target">${state}</span>
                            <span class="activity-ts">
                                накопленные награды: ${pending} µLGN
                            </span>
                        </li>`;
                    })}
                </ul>`}
        <//>

    </div>`;
}
