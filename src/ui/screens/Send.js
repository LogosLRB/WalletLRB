import { asU64 } from "../../uint.js";
// Send screen.
//
// Two paths from the same form:
//   * Stealth OFF (default) — transparent value Tx via /submit_tx.
//     Body shape matches v559's lgn_send.js exactly: flat hex-keyed
//     `{from, to, amount, nonce, fee, memo, sig_hex, pq_pk_hex,
//     pq_sig_hex}`. Hybrid Ed25519 + ML-DSA-65 is always on (matches
//     v559's default-ON PQ toggle).
//   * Stealth ON  — uses sendStealthValue() via /submit_tx_full
//     (the only path that takes stealth_meta on the wire).
//
// Fee tier picker mirrors v559's `lgn_send.js` UI: three radio
// options with phi-derived priority. Defaults to "standard" (783 µ-LGN),
// which the chain treats as base-fee.
//
// On success: TxidResultCard with copy-to-clipboard + Open-in-Explorer
// link, mirroring v559's `#txidResult` block.

import { useEffect, useRef, useState } from "preact/hooks";

import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import * as walletStore from "../../wallet_store.js";
import { sendStealthValue, RecipientNotRegisteredError } from "../../stealth_send.js";
import { committedAddressPrefix, committedPaymentRid, hybridPaymentRid, signCommittedPayment, signLgnTransferV559 } from "../../tx.js";
import { FEE_TIERS, DEFAULT_FEE_TIER, feeForTier, transferDebit, deferredFeeFromRefusal } from "../../fees.js";
import {
    Button,
    Card,
    Field,
    Notice,
    ScreenHeader,
    CopyPill,
    formatLgn,
    shortRid,
} from "../components.js";
import { confirmAction } from "../verify.js";
import { checkedRecipient, paymentAddress } from "../../payment_recipient.js";

const EXPLORER_BASE = "https://logosblockchain.com/explorer/";

export function Send() {
    const app = useAppState();
    const [recipient, setRecipient] = useState("");
    const [contactAddress, setContactAddress] = useState("");
    const [contactLabel, setContactLabel] = useState("");
    const active = useRef(false);
    const owner = app.session ? ridFromSession(app.session) : "";
    const contacts = (app.walletState?.paymentContacts ?? []).filter((c) => c.owner === owner);
    const contact = contacts.find((c) => c.address === contactAddress);
    const [amountLgn, setAmountLgn] = useState("");
    const [feeTier, setFeeTier] = useState(DEFAULT_FEE_TIER);
    const [deferredOffer, setDeferredOffer] = useState(null);
    const [stealth, setStealth] = useState(false);
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [okTxid, setOkTxid] = useState(null);

    const [selectedAddressMode, setAddressMode] = useState(null);
    const [hybridBalance, setHybridBalance] = useState(null);
    const enabled = app.head?.hybrid_payment_addresses === true;
    const committedEnabled = app.head?.committed_payment_addresses === true;
    const keys = app.session?.secrets;
    const addressMode = selectedAddressMode ?? (committedEnabled ? "committed" : enabled ? "hybrid" : "legacy");
    const committed = addressMode === "committed" && committedEnabled && Boolean(keys?.mlDsaPk);
    const hybrid = committed || (addressMode === "hybrid" && enabled && Boolean(keys?.mlDsaPk));
    const fromRid = committed ? committedPaymentRid(keys.ed25519Pub, keys.mlDsaPk)
        : hybrid ? hybridPaymentRid(keys.ed25519Pub, keys.mlDsaPk)
        : app.session ? ridFromSession(app.session) : "";
    const balance = hybrid ? (hybridBalance?.rid === fromRid ? hybridBalance : null) : app.balance;
    const balanceMicro = balance?.balance != null ? BigInt(balance.balance) : null;
    useEffect(() => {
        let current = true;
        if (hybrid) app.chain?.balance(fromRid).then(value => { if (current) setHybridBalance(value); })
            .catch(() => { if (current) setHybridBalance(null); });
        return () => { current = false; };
    }, [hybrid, fromRid, app.chain, okTxid]);

    function parseLgnInput(s) {
        // "1" / "1.5" / ".25" → micro-LGN BigInt. Reject negatives,
        // NaN, more than 6 fractional digits, anything above
        // MAX_SAFE_INTEGER (= 9007199254740991 → 9.007 trillion LGN).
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

    function clearForm() {
        setRecipient("");
        setContactAddress("");
        setAmountLgn("");
        setFeeTier(DEFAULT_FEE_TIER);
        setDeferredOffer(null);
        setErr(null);
        setOkTxid(null);
    }

    async function submitTx() {
        setErr(null);
        setOkTxid(null);
        if (!app.chain || !app.session) {
            setErr("Кошелёк заблокирован.");
            return;
        }
        if (!app.head) {
            setErr("Дождитесь получения параметров сети.");
            return;
        }
        if (active.current) return;
        if (addressMode !== "legacy" && !hybrid) {
            setErr("Выбранный формат адреса сейчас недоступен. Выберите счёт заново.");
            return;
        }
        const checked = checkedRecipient(recipient, contact, {
            allowHybrid: enabled && !stealth,
            allowCommitted: committedEnabled && !stealth,
        });
        if (checked.error) {
            setErr(checked.error);
            return;
        }
        const recipientTrim = checked.address;
        const amount = parseLgnInput(amountLgn);
        if (amount == null || amount <= 0n) {
            setErr("Ошибка: сумма должна быть положительным числом (макс 6 знаков после точки).");
            return;
        }
        const quoted = deferredOffer?.rid === fromRid ? deferredOffer.fee : null;
        if (feeTier === "deferred" && !quoted) {
            setErr("Запросите актуальную комиссию для этого счёта.");
            return;
        }
        const feeMicro = feeTier === "deferred" ? quoted : BigInt(feeForTier(feeTier));
        const debit = transferDebit(amount, feeMicro);
        if (balanceMicro != null && debit.total > balanceMicro) {
            setErr(`Ошибка: недостаточно средств. Доступно ${formatLgn(balanceMicro)}.`);
            return;
        }

        active.current = true;
        setBusy(true);
        try {
            const ok = await confirmAction({
                kind: "Подтвердите перевод",
                fields: [
                    { label: "Отправитель", value: fromRid, mono: true },
                    { label: "Получатель", value: recipientTrim, mono: true },
                    { label: "Контакт", value: checked.contact?.label ?? "Адрес без проверенного контакта" },
                    { label: "Код сверки адреса", value: checked.code, mono: true },
                    { label: "Сумма", value: formatLgn(amount) },
                    { label: "Всего к списанию", value: formatLgn(debit.total) },
                    { label: "Комиссия", value: `${formatLgn(feeMicro)} · ${feeTier}` },
                ],
                requiredText: checked.contact ? undefined : recipientTrim,
                note: "Сверьте полный адрес с получателем. Код помогает заметить ошибки ввода.",
                noteKind: "warn",
                confirmLabel: "Подтвердить и отправить",
                cancelLabel: "Отмена",
            });
            if (!ok) return;
            const current = getAppState();
            if (current.session !== app.session || current.chain !== app.chain) {
                setErr("Кошелёк или подключение изменились. Подтвердите перевод заново.");
                return;
            }
            const senderSecrets = {
                ed25519Seed: app.session.secrets.ed25519Seed,
                ed25519Pub: app.session.secrets.ed25519Pub,
                mlDsaPk: app.session.secrets.mlDsaPk,
                mlDsaSk: app.session.secrets.mlDsaSk,
            };
            let txid;
            if (stealth) {
                // Stealth path stays on /submit_tx_full (sendStealthValue
                // builds the full Tx with stealth_meta).
                const result = await sendStealthValue(app.chain, senderSecrets, {
                    recipient_rid: recipientTrim,
                    amount,
                    fee: feeMicro,
                    hybrid: true,
                });
                txid = result.txid;
            } else {
                txid = await sendTransparentV559Compat({
                    chain: app.chain,
                    senderSecrets,
                    from: fromRid,
                    to: recipientTrim,
                    amount,
                    fee: feeMicro,
                });
            }
            await walletStore.appendList(
                "activity",
                {
                    kind: stealth ? "send_stealth" : "send",
                    txid,
                    amount: Number(amount),
                    fee: Number(feeMicro),
                    to: recipientTrim,
                    stealth,
                    tier: feeTier,
                    ts: Math.floor(Date.now() / 1000),
                },
                { dedupeBy: (x) => x.kind + ":" + x.txid },
            );
            const ws = await walletStore.getState();
            setAppState({ walletState: ws });
            setOkTxid(txid);
            setDeferredOffer(null);
            setFeeTier(DEFAULT_FEE_TIER);
            setRecipient("");
            setContactAddress("");
            setAmountLgn("");
        } catch (e) {
            const offer = deferredFeeFromRefusal(e?.body);
            if (offer !== null) {
                setDeferredOffer({ rid: fromRid, fee: offer });
                setErr("Узел занят. Можно подождать или выбрать комиссию отложенной очереди и подписать перевод заново.");
            } else if (e instanceof RecipientNotRegisteredError) {
                setErr(
                    "Ошибка: получатель не опубликовал stealth-identity. Отправьте обычным переводом или попросите получателя зарегистрироваться.",
                );
            } else {
                setErr("Ошибка: " + (e?.message ?? String(e)));
            }
        } finally {
            active.current = false;
            setBusy(false);
        }
    }

    async function savePaymentContact() {
        const parsed = paymentAddress(recipient);
        const label = contactLabel.trim();
        if (active.current || !owner || !parsed || !label || label.length > 80) return;
        active.current = true;
        setBusy(true);
        try {
            const saved = await confirmAction({
                kind: "Сохранить проверенный платёжный контакт",
                fields: [
                    { label: "Имя", value: label },
                    { label: "Полный адрес", value: parsed.address, mono: true },
                ],
                requiredText: parsed.address,
                note: "Для проверки используйте адрес, полученный от адресата по доверенному каналу.",
                confirmLabel: "Сохранить",
            });
            if (!saved || getAppState().session !== app.session || getAppState().chain !== app.chain) return;
            await walletStore.appendList("paymentContacts", { owner, address: parsed.address, label }, {
                dedupeBy: (c) => c.owner + ":" + c.address,
            });
            const walletState = await walletStore.getState();
            if (getAppState().session !== app.session) return;
            setAppState({ walletState });
            setContactAddress(parsed.address);
            setContactLabel("");
        } catch (e) {
            setErr(e?.message ?? String(e));
        } finally {
            active.current = false;
            setBusy(false);
        }
    }

    return html`<div class="screen">
        <${ScreenHeader} title="Отправить LGN" />

        <${Card}>
            ${(enabled || committedEnabled) && keys?.mlDsaPk && html`<label class="field">
                <span class="field-label">Счёт списания</span>
                <select class="field-input" value=${addressMode} disabled=${busy} onChange=${e => {
                    setAddressMode(e.target.value); setStealth(false); setDeferredOffer(null);
                }}>
                    <option value="legacy">Классический RID</option>
                    ${enabled && html`<option value="hybrid">Гибридный lrbpq1</option>`}
                    ${committedEnabled && html`<option value="committed">Гибридный lrbpq2</option>`}
                </select>
            </label>`}
            <p class="balance-line">
                Доступно: <strong>${formatLgn(balanceMicro)}</strong>
            </p>

            ${contacts.length > 0 && html`<label class="field">
                <span class="field-label">Проверенный платёжный контакт</span>
                <select class="field-input" value=${contactAddress} disabled=${busy} onChange=${(e) => {
                    const address = e.target.value;
                    setContactAddress(address);
                    setRecipient(address);
                }}>
                    <option value="">Ввести новый адрес</option>
                    ${contacts.map((c) => html`<option value=${c.address}>${c.label} · ${c.address}</option>`)}
                </select>
            </label>`}
            <${Field}
                label="Получатель (RID)"
                value=${recipient}
                onInput=${setRecipient}
                placeholder="Введите полный RID"
                disabled=${busy}
                autocapitalize="off"
                dir="ltr"
                error=${contact && checkedRecipient(recipient, contact).error}
                autocomplete="off"
                spellcheck=${false}
            />

            ${!contact && paymentAddress(recipient) && html`<div>
                <${Field} label="Имя нового платёжного контакта" value=${contactLabel}
                    onInput=${setContactLabel} maxlength="80" disabled=${busy} />
                <${Button} kind="secondary" disabled=${busy || !contactLabel.trim()}
                    onClick=${savePaymentContact}>Проверить и сохранить контакт<//>
            </div>`}

            <${Field}
                label="Сумма (LGN)"
                disabled=${busy}
                value=${amountLgn}
                onInput=${setAmountLgn}
                placeholder="0.000000"
                inputmode="decimal"
                autocomplete="off"
            />

            <div class="fee-tier-picker">
                <span class="field-label">Скорость (комиссия)</span>
                ${FEE_TIERS.map((t) => html`<label class="fee-tier-opt${feeTier === t.id ? " is-active" : ""}">
                    <input
                        type="radio"
                        name="feeTier"
                        value=${t.id}
                        disabled=${busy}
                        checked=${feeTier === t.id}
                        onChange=${() => setFeeTier(t.id)}
                    />
                    <span>${t.label}</span>
                </label>`)}
                ${deferredOffer?.rid === fromRid && html`<label class="fee-tier-opt">
                    <input type="radio" name="feeTier" value="deferred" disabled=${busy} checked=${feeTier === "deferred"}
                        onChange=${() => setFeeTier("deferred")} />
                    <span>Отложенная очередь · ${formatLgn(deferredOffer.fee)}</span>
                </label>`}
            </div>

            <label class="toggle-row">
                <input
                    type="checkbox"
                    disabled=${hybrid || busy} checked=${stealth}
                    onChange=${(e) => setStealth(e.target.checked)}
                />
                <span>
                    <strong>Stealth-отправка</strong>
                    <small class="muted">
                        В блоке видны адрес отправителя, сумма и одноразовый адрес получателя.
                        Повторное использование адреса и объединение выходов позволяют связать платежи.
                        Перед отправкой кошелёк передаёт RPC-серверу постоянный адрес получателя, чтобы получить его открытые ключи.
                    </small>
                </span>
            </label>

            ${err ? html`<${Notice} kind="error">${err}<//>` : null}

            <div class="btn-stack">
                <${Button} kind="primary" busy=${busy} onClick=${submitTx}>
                    Отправить
                <//>
                <${Button} kind="secondary" disabled=${busy} onClick=${clearForm}>
                    Очистить
                <//>
            </div>
        <//>

        ${okTxid ? html`<${Card} title="TX отправлена" kind="success">
            <div class="kv-row">
                <span class="kv-label">TXID</span>
                <span class="kv-value is-mono">${shortRid(okTxid, 10, 10)}</span>
                <${CopyPill} text=${okTxid} label="Скопировать" />
            </div>
            <p class="muted small">
                <a href=${`${EXPLORER_BASE}tx/${encodeURIComponent(okTxid)}`}
                   target="_blank"
                   rel="noopener noreferrer">
                    Открыть в Explorer →
                </a>
            </p>
        <//>` : null}

    </div>`;
}

/**
 * Transparent LGN transfer via v559's `/submit_tx` shape. Hybrid
 * Ed25519+ML-DSA-65 always on (matches v559's default-ON PQ toggle).
 *
 * Fetches fresh nonce from `/balance/{rid}` (committed nonce + 1),
 * signs the v1 canonical bytes, and POSTs the flat-hex body. Returns
 * the chain's `txid` on success; throws on any non-2xx or `ok=false`.
 */
async function sendTransparentV559Compat({
    chain,
    senderSecrets,
    from,
    to,
    amount,
    fee,
}) {
    const balance = await chain.balance(from);
    const nextNonce = asU64(balance.nonce) + 1n;

    const committedSender = from.startsWith(committedAddressPrefix);
    const sign = committedSender ? signCommittedPayment : signLgnTransferV559;
    const body = sign({
        from,
        to,
        amount,
        nonce: nextNonce,
        fee,
        ed25519Seed: senderSecrets.ed25519Seed,
        mlDsaPk: senderSecrets.mlDsaPk,
        mlDsaSk: senderSecrets.mlDsaSk,
    });

    const resp = committedSender ? await chain.submitTxFull(body) : await chain.submitTx(body);
    if (!resp?.ok) {
        const msg = resp?.info ?? "(no info)";
        const err = new Error(`/submit_tx refused: ${msg}`);
        err.body = resp;
        throw err;
    }
    return resp.txid;
}
