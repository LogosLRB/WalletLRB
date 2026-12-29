// Staking screen — Sprint S3 port of v559 modules/staking.js UI.
//
// Actions:
//   "Положить"              → delegate(amount > 0)
//   "Снять всю позицию" / "Забрать стейк" → действие над выбранной позицией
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
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";

import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import * as walletStore from "../../wallet_store.js";
import {
    delegate,
    harvest,
    STAKE_COOLDOWN_BLOCKS,
    StakeBadValidator,
    StakeNonceConflict,
    StakeBadSignature,
} from "../../staking.js";
import { confirmStakeOperation, pendingStakeRecovery, reconcileStakeRecovery,
    stakeClaimable, stakeUnlockHeight } from "../../stake_recovery.js";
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
    undelegate: "Начать выход из всей позиции",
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
    const [view, setView] = useState(null);
    const [stakePending, setPending] = useState(null);
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [okMsg, setOkMsg] = useState(null);
    const mounted = useRef(false);
    const runningAction = useRef(false);
    const loadSequence = useRef(0);
    useLayoutEffect(() => {
        mounted.current = true;
        return () => { mounted.current = false; };
    }, []);

    function currentSession() {
        const current = getAppState();
        return mounted.current && current.chain === app.chain && current.session === app.session;
    }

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
        const { chain, session } = app;
        const sequence = ++loadSequence.current;
        const current = () => currentSession() && sequence === loadSequence.current;
        setErr(null);
        try {
            const saved = await pendingStakeRecovery(chain, fromRid);
            if (!current()) return;
            setPending(saved ?? null);
            const [mine, head] = await Promise.allSettled([chain.stakeMy(fromRid), chain.head()]);
            if (!current()) return;
            setView({ chain, session, my: mine.value, finalized: head.value?.finalized });
            if (saved && head.status === "fulfilled") {
                const result = await reconcileStakeRecovery(chain, fromRid, {
                    mine: mine.value, head: head.value, current,
                });
                if (!current()) return;
                const unresolved = await pendingStakeRecovery(chain, fromRid);
                if (!current()) return;
                setPending(unresolved ?? null);
                if (result.receipt) {
                    const state = await walletStore.getState();
                    if (!current()) return;
                    setAppState({ walletState: state });
                    setOkMsg(result.receipt.kind === "stake_undelegate"
                        ? "Выход начат. После срока ожидания нажмите «Забрать стейк»."
                        : "Возврат стейка подтверждён в финализированном блоке.");
                    chain.balance(fromRid).then(balance => {
                        if (current()) setAppState({ balance });
                    }).catch(() => {});
                }
            }
            if (mine.status === "rejected") throw mine.reason;
            if (head.status === "rejected") throw head.reason;
        } catch (e) {
            if (current()) setErr("Ошибка: " + (e?.message ?? String(e)));
        }
    }

    async function loadValidatorList() {
        if (!app.chain) return;
        try {
            const j = await app.chain.validatorList();
            if (!currentSession()) return;
            const list = Array.isArray(j?.validators) ? j.validators.filter(entry => entry.status === "Active") : [];
            setValidators(list);
            // Auto-select the first validator if nothing's picked yet,
            // for a smoother first-time UX.
            if (list.length > 0 && validatorSel === "") {
                setValidatorSel(list[0].rid);
            }
        } catch {
            // Silent — fall back to manual entry only.
            if (currentSession()) setValidators([]);
        }
    }

    useEffect(() => {
        setPending(null);
        setOkMsg(null);
        loadMy();
        loadValidatorList();
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, app.session, fromRid]);

    // ─── action launchers ──────────────────────────────────

    async function runAction(action) {
        if (runningAction.current) return;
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
        if (action === "delegate") {
            if (!validators.some(entry => entry.rid === validator)) {
                setErr("Выберите активного валидатора из списка сети.");
                return;
            }
            amountMicro = parseLgnInput(amountLgn);
            if (amountMicro == null || amountMicro <= 0n) {
                setErr("Ошибка: сумма должна быть положительным числом.");
                return;
            }
        }

        const fields = [
            { label: "Действие", value: ACTION_LABELS[action] ?? action },
            { label: "Отправитель", value: shortRid(fromRid, 10, 10), mono: true },
            { label: "Валидатор", value: validator, mono: true },
        ];
        if (action === "delegate") {
            fields.push({ label: "Сумма", value: formatLgn(amountMicro) });
        }
        runningAction.current = true;
        setBusy(true);
        try {
            const ok = await confirmAction({
                kind: "Подтвердите операцию", fields, confirmLabel: "Подтвердить", cancelLabel: "Отмена",
            });
            if (!ok || !currentSession()) return;
            let resp;
            if (action === "delegate") {
                resp = await delegate(app.chain, app.session, {
                    validator,
                    amount_micro: amountMicro,
                });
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
                    harvest: "Проценты собраны",
                }[action] ?? "OK",
            );
            // Refresh balance + delegations after the chain commits (one slot).
            setTimeout(() => {
                if (currentSession()) {
                    loadMy();
                    app.chain.balance(fromRid).then(balance => {
                        if (currentSession()) setAppState({ balance });
                    }).catch(() => {});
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
            runningAction.current = false;
            setBusy(false);
        }
    }

    async function runPositionAction(action, validator) {
        if (runningAction.current || !app.chain || !app.session) return;
        runningAction.current = true;
        setBusy(true);
        setErr(null);
        setOkMsg(null);
        try {
            const order = await confirmStakeOperation(app.chain, app.session, { action, validator }, position =>
                confirmAction({
                    kind: "Подтвердите операцию",
                    fields: [
                        { label: "Действие", value: ACTION_LABELS[action] },
                        { label: "Владелец", value: position.rid, mono: true },
                        { label: "Валидатор", value: position.validator, mono: true },
                        { label: "Вся позиция", value: formatLgn(position.amount) },
                        { label: "Номер поручения", value: String(position.nonce) },
                    ],
                    note: action === "undelegate"
                        ? `Сумма в поручении равна нулю для выхода из всей позиции. Через ${STAKE_COOLDOWN_BLOCKS} блоков после включения обновите позиции и нажмите «Забрать стейк».`
                        : null,
                    noteKind: "warn",
                    confirmLabel: action === "undelegate" ? "Начать выход из всей позиции" : "Забрать стейк",
                    cancelLabel: "Отмена",
                }), currentSession);
            if (order && currentSession()) {
                setPending(order);
                await loadMy();
            }
        } catch (error) {
            if (currentSession()) setErr("Ошибка: " + (error?.message ?? String(error)));
        } finally {
            runningAction.current = false;
            setBusy(false);
        }
    }

    // ─── render ────────────────────────────────────────────

    const currentView = view?.session === app.session && view?.chain === app.chain ? view : null;
    const my = currentView?.my;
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
                hint="1 LGN = 1 000 000 micro-LGN. Сумма используется только при делегировании."
                inputmode="decimal"
                autocomplete="off"
            />

            <div class="btn-stack">
                <${Button} kind="primary" busy=${busy} onClick=${() => runAction("delegate")}>
                    Положить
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
            ${stakePending ? html`<${Notice} kind="warn">
                Ожидается подтверждение поручения №${stakePending.nonce} у ${shortRid(stakePending.validator)}.
                Нажмите «Обновить», чтобы свериться с финализированными блоками.
            <//>` : null}
        <//>

        <${Card} title="Мои делегации">
            <p>Для полного выхода нажмите «Снять всю позицию» у нужного валидатора.
                Поле суммы выше не используется. Частичный выход недоступен.
                Когда блок разблокировки финализирован, обновите список и нажмите «Забрать стейк».</p>
            <p class="muted small">
                APY: ${apyPct}% · накоплено процентов: ${pendingTotal} µLGN · делегаций: ${delegations.length}
            </p>
            ${delegations.length === 0
                ? html`<p class="muted">Нет активных делегаций.</p>`
                : html`<ul class="activity-list">
                    ${delegations.map((d) => {
                        const pending = rewardsMap.get(d.validator) ?? 0;
                        const unlock = stakeUnlockHeight(d);
                        const claimable = stakeClaimable(d, currentView?.finalized);
                        const state = claimable ? "доступна к возврату" : d.undelegating
                            ? (unlock ? `срок ожидания до блока ${unlock}` : "выход начат") : "активна";
                        return html`<li class="activity">
                            <span class="activity-kind is-mono">${shortRid(d.validator, 8, 6)}</span>
                            <span class="activity-amount">${formatLgn(d.amount)}</span>
                            <span class="activity-target">${state}</span>
                            <span class="activity-ts">
                                накопленные награды: ${pending} µLGN
                            </span>
                            ${d.undelegating === false || claimable ? html`<div style="grid-column: 1 / -1">
                                <${Button} kind="secondary" busy=${busy} disabled=${Boolean(stakePending)}
                                    onClick=${() => runPositionAction(claimable ? "claim" : "undelegate", d.validator)}>
                                    ${claimable ? "Забрать стейк" : "Снять всю позицию"}
                                <//>
                            </div>` : null}
                        </li>`;
                    })}
                </ul>`}
        <//>

    </div>`;
}
