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
import { readStealthRid, reserveSend44 } from "../../once44.js";
import { account27, dispose27 } from "../../stealth27.js";
import * as walletStore from "../../wallet_store.js";
import { sendStealthValue, RecipientNotRegisteredError } from "../../stealth_send.js";
import { confirmedByHeight35 } from "../../height_receipt35.js";
import { checkReleaseReceipt } from "../../round_finality.js";
import { computeTxId } from "../../canonical.js";
import { protectedAccount, signPinnedPayment, paymentReceipt, paymentFailure } from "../../payment_policy.js";
import { committedAddressPrefix, hybridPaymentRid, signLgnTransferV559 } from "../../tx.js";
import { FEE_TIERS, DEFAULT_FEE_TIER, feeForTier, transferDebit, transferableBalance, deferredFeeFromRefusal } from "../../fees.js";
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
import { WalletUpdate } from "../WalletUpdate.js";
import { confirmAction } from "../verify.js";
import { checkedRecipient, paymentAddress, paymentAddressCode } from "../../payment_recipient.js";

const EXPLORER_BASE = "https://logosblockchain.com/explorer/";

export function Send({ single = null, initialRecipient = "" } = {}) {
    const preset = !!(single || initialRecipient);
    const mounted = useRef(true);
    useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
    const testnet21 = import.meta.env?.VITE_LOGOS_TESTNET21 === "1";
    const app = useAppState();
    const mainForm = testnet21 && !preset;
    const [recipient, setRecipient] = useState(initialRecipient);
    const [ticket, setTicket] = useState(null);
    const oneRid = testnet21 && !initialRecipient && import.meta.env?.VITE_LOGOS_STEALTH27 === "1"
        ? readStealthRid(recipient, app.chain?.paymentNetworkDomain) : null;
    const once = !!(preset || oneRid || ticket?.once);
    const ordinaryD = testnet21 && !once;
    const [reloadId, reload] = useState(0);
    // Opening Send while the dashboard is still loading cancels its request.
    // Recover the missing network profile here, without requesting a grant.
    useEffect(() => {
        if (!mainForm || !app.chain || !app.session || app.head) return;
        let active = true;
        const current = () => active && getAppState().session === app.session &&
            getAppState().chain === app.chain && !app.session.locked;
        app.chain.head().then(head => {
            if (!current()) return;
            const policy = protectedAccount(head, app.chain.paymentNetworkDomain, app.session.secrets);
            if (policy.error) { setErr(policy.error); return; }
            setAppState({ head });
        }).catch(e => {
            if (current()) setErr(e?.kind === "transport" ? e.message : "Не удалось проверить сеть. Обновите счёт и повторите.");
        });
        return () => { active = false; };
    }, [mainForm, app.chain, app.session, app.head, reloadId]);
    const [contactAddress, setContactAddress] = useState("");
    const [contactLabel, setContactLabel] = useState("");
    const active = useRef(false);
    const owner = app.session ? ridFromSession(app.session) : "";
    const contacts = preset ? [] : (app.walletState?.paymentContacts ?? []).filter((c) => c.owner === owner);
    const contact = contacts.find((c) => c.address === contactAddress);
    const [amountLgn, setAmountLgn] = useState("");
    const [feeTier, setFeeTier] = useState(DEFAULT_FEE_TIER);
    const [deferredOffer, setDeferredOffer] = useState(null);
    const [stealth, setStealth] = useState(false);
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [reported, setReported] = useState(null);
    const okTxid = ticket?.chain === app.chain && ticket?.owner === owner ? ticket?.id : null;
    const receipt = reported?.ticket === ticket ? reported?.receipt : null;
    const waiting = mainForm && ticket?.uncertain && !receipt?.terminal;
    const label = {
        pending: ticket?.uncertain && !receipt ? "Проверяем статус по локальному TXID." : ticket?.once ? "Ожидается подтверждение перевода в блоке." : "Узел принял перевод. Ожидается финализация.",
        included: "Перевод в блоке. Ожидается финализация.",
        rejected: "Узел отклонил перевод.",
        expired: "Срок ожидания истёк. Проверьте историю перед повтором.",
        unknown: "Статус пока не подтверждён. Не отправляйте перевод повторно до проверки.",
        verified: "Кошелёк проверил финализацию в блоке " + receipt?.height +
            ". Проверены Ed25519 и ML-DSA-65 отправителя и валидаторов (" + receipt?.count + " из 4).",
        mismatch: "Сертификат не прошёл проверку. Сверьте историю перед повтором.",
        unchecked: "Узел подтвердил финализацию в блоке " + receipt?.height +
            ". Кошелёк не получил сертификат. Проверьте историю перед повтором.",
        finalized: "Узел подтвердил финализацию в блоке " + receipt?.height + ".",
    }[receipt?.state ?? "pending"];
    useEffect(() => {
        if (!okTxid || !ticket?.domain || !app.chain) return;
        let cancelled = false, timer, attempts = 0;
        if (ticket.once) {
            const current = () => !cancelled && mounted.current && getAppState().session === app.session &&
                getAppState().chain === ticket.chain;
            confirmedByHeight35(ticket.chain, ticket, current)
                .then(receipt => { if (current()) { setErr(null); setReported({ ticket, receipt }); } })
                .catch(() => { if (current()) setReported({ ticket, receipt:{state:"unknown", terminal:true} }); });
            return () => { cancelled = true; };
        }
        const check = async () => {
            let status;
            try {
                const current = await app.chain.txStatus(okTxid);
                const head = await app.chain.head();
                status = paymentReceipt(okTxid, ticket.domain, current, head);
                if (testnet21 && status.state === "finalized") {
                    let record;
                    try { record = await app.chain.finality(okTxid); }
                    catch { /* An older node cannot supply a certificate. */ }
                    if (cancelled) return;
                    if (!record) {
                        status = { ...status, state: "unchecked", terminal: false };
                    } else {
                        const checked = checkReleaseReceipt(record, okTxid, status.height, ticket.domain);
                        status = checked.verified && checked.from === ticket.from && checked.to === ticket.to
                            && checked.amount === ticket.amount
                            ? { ...status, state: "verified", count: checked.voters.length }
                            : { ...status, state: "mismatch" };
                    }
                }
            } catch {
                status = { state: "unknown", terminal: false };
            }
            if (cancelled) return;
            const exhausted = !status.terminal && ++attempts >= 20;
            if (ticket.uncertain && status.terminal) setErr(null);
            if (ticket.uncertain && exhausted)
                setErr("Проверка завершена без подтверждения. Сохраните TXID и сверьте историю. Повторной отправки не было.");
            setReported({ ticket, receipt: status, exhausted });
            if (!status.terminal && !exhausted) timer = setTimeout(check, 1500);
        };
        check();
        return () => { cancelled = true; clearTimeout(timer); };
    }, [ticket, okTxid, app.chain]);

    const [selectedAddressMode, setAddressMode] = useState(null);
    const [hybridBalance, setHybridBalance] = useState(null);
    const enabled = app.head?.hybrid_payment_addresses === true;
    const keys = app.session?.secrets;
    const primary = protectedAccount(app.head, app.chain?.paymentNetworkDomain, keys);
    const account = single && primary.address ? { ...primary, address: single.address } : primary;
    const committedEnabled = Boolean(account.address);
    const addressMode = selectedAddressMode ?? "committed";
    const committed = addressMode === "committed" && committedEnabled;
    const hybrid = committed || (addressMode === "hybrid" && enabled && Boolean(keys?.mlDsaPk && keys?.mlDsaSk));
    const fromRid = committed ? account.address
        : hybrid ? hybridPaymentRid(keys.ed25519Pub, keys.mlDsaPk)
        : addressMode === "legacy" ? owner : "";
    const balance = !fromRid ? null : hybrid ? (hybridBalance?.rid === fromRid ? hybridBalance : null) : app.balance;
    const balanceMicro = balance?.balance != null ? BigInt(balance.balance) : null;
    useEffect(() => {
        let current = true;
        if (hybrid && !initialRecipient) app.chain?.balance(fromRid).then(value => { if (current) setHybridBalance(value); })
            .catch(() => { if (current) setHybridBalance(null); });
        return () => { current = false; };
    }, [hybrid, fromRid, app.chain, okTxid, initialRecipient, ordinaryD && receipt?.state === "verified"]);
    const networkFee = BigInt(feeForTier(DEFAULT_FEE_TIER));
    const maxSend = balanceMicro === null ? null : transferableBalance(balanceMicro, networkFee);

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
        setRecipient(initialRecipient);
        setContactAddress("");
        setAmountLgn("");
        setFeeTier(DEFAULT_FEE_TIER);
        setDeferredOffer(null);
        setErr(null);
        setTicket(null);
    }

    async function submitTx() {
        if (waiting || active.current) return;
        if (oneRid?.error) { setErr(oneRid.error); return; }
        if (oneRid && contactAddress) { setErr("Сначала снимите выбор сохранённого контакта."); return; }
        if (once && (!testnet21 || import.meta.env?.VITE_LOGOS_STEALTH27 !== "1" ||
            ticket || (initialRecipient && recipient !== initialRecipient))) return;
        setErr(null);
        setTicket(null);
        if (!app.chain || !app.session) {
            setErr("Кошелёк заблокирован.");
            return;
        }
        if (!app.head) {
            setErr("Дождитесь получения параметров сети.");
            return;
        }
        if (!fromRid || (stealth && addressMode !== "legacy")) {
            setErr("Выбранный формат адреса сейчас недоступен. Выберите счёт заново.");
            return;
        }
        const checked = checkedRecipient(oneRid?.address ?? recipient, contact, {
            allowHybrid: enabled && !stealth,
            allowCommitted: committedEnabled && !stealth,
        });
        if (checked.error) {
            setErr(checked.error);
            return;
        }
        const recipientTrim = checked.address;
        if (testnet21 && (!committed || stealth || !recipientTrim.startsWith(committedAddressPrefix))) {
            setErr("В LRB21 доступны только переводы между адресами lrbpq2.");
            return;
        }
        if (testnet21 && recipientTrim === fromRid) {
            setErr("Адрес получателя должен отличаться от адреса отправителя.");
            return;
        }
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
        if (!mainForm && balanceMicro != null && debit.total > balanceMicro) {
            setErr(`Ошибка: недостаточно средств. Доступно ${formatLgn(balanceMicro)}.`);
            return;
        }

        let temporary, submitted;
        active.current = true;
        setBusy(true);
        try {
            // A transfer can arrive while the form is open. An old balance
            // must not veto an otherwise valid payment. Recheck before signing too.
            if (mainForm && (balanceMicro == null || debit.total > balanceMicro)) {
                const fresh = await app.chain.balance(fromRid);
                if (!mounted.current || getAppState().session !== app.session || getAppState().chain !== app.chain) return;
                if (fresh.rid !== fromRid) throw new Error("Счёт изменился. Обновите счёт.");
                setHybridBalance(fresh);
                requireFunds(fresh.balance, amount, feeMicro);
            }
            const ok = await confirmAction({
                kind: oneRid ? "Перевод на разовый RID" : "Подтвердите перевод",
                fields: [
                    ...(oneRid ? [{ label: "Стелс-RID", value: oneRid.raw, mono: true }] : []),
                    { label: oneRid ? "Разовый адрес в блоке" : "Получатель", value: recipientTrim, mono: true },
                    ...(!oneRid ? [{ label: "Контакт", value: checked.contact?.label ?? "Адрес без проверенного контакта" }] : []),
                    { label: "Код сверки адреса", value: checked.code, mono: true },
                    { label: "Сумма", value: formatLgn(amount) },
                    { label: "Комиссия", value: testnet21 ? formatLgn(feeMicro) : `${formatLgn(feeMicro)} · ${feeTier}` },
                    { label: "Всего к списанию", value: formatLgn(debit.total) },
                    { label: "Отправитель", value: fromRid, mono: true },
                    ...(committed ? [{ label: "Домен подписи", value: account.domain, mono: true }] : []),
                ],
                note: once ? "В блоке будут видны оба адреса, сумма и время. Сверьте полный адрес. Узел получит запрос баланса отправителя." :
                    "Сверьте полный адрес с получателем. В блоке будут видны оба адреса, сумма и время.",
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
            if (!mounted.current) return;
            if (single) {
                temporary = account27(current.session.secrets, account.domain, single.index);
                if (temporary.address !== fromRid) throw new Error("Сверьте номер разового адреса.");
            }
            const senderSecrets = temporary ?? app.session.secrets;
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
                    confirmedDomain: account.domain,
                    beforeDispatch: oneRid ? () => reserveSend44(senderSecrets, account.domain, recipientTrim) : null,
                    onDispatch: testnet21 ? (id,head) => {
                        submitted = { id, domain:account.domain, chain:app.chain, owner, once, height:head.finalized,
                            chainId:head.chain_id, from:fromRid, to:recipientTrim, amount:Number(amount) };
                    } : null,
                    stillCurrent: () => mounted.current && getAppState().session === app.session && getAppState().chain === app.chain,
                    from: fromRid,
                    to: recipientTrim,
                    amount,
                    fee: feeMicro,
                });
            }
            if (getAppState().session !== app.session || getAppState().chain !== app.chain) return;
            setTicket(submitted ?? { id: txid, chain: app.chain, owner, domain: !stealth && committed ? account.domain : null });
            if (!once) {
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
            }

            setDeferredOffer(null);
            setFeeTier(DEFAULT_FEE_TIER);
            setRecipient(initialRecipient);
            setContactAddress("");
            setAmountLgn("");
        } catch (e) {
            if (!mounted.current || getAppState().session !== app.session || getAppState().chain !== app.chain) return;
            if (submitted) {
                const { check, message } = paymentFailure(e, once);
                if (check === "blocks") setTicket(submitted);
                if (check === "txid") {
                    setTicket({ ...submitted, uncertain: true });
                    setRecipient("");
                    setContactAddress("");
                    setAmountLgn("");
                }
                setErr(message);
                return;
            }
            if (testnet21 && ["http", "network", "parse"].includes(e?.kind)) {
                setErr("Не удалось проверить сеть или счёт. Перевод не отправлен.");
                return;
            }
            const offer = testnet21 ? null : deferredFeeFromRefusal(e?.body);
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
            dispose27(temporary);
            active.current = false;
            setBusy(false);
        }
    }

    function savePublicReceipt() {
        if (!receipt?.record || !okTxid || receipt.state !== "verified") return;
        const object = URL.createObjectURL(new Blob([JSON.stringify(receipt.record)], {type:"application/json"}));
        const link = document.createElement("a");
        link.href = object;
        link.download = "logos-public-receipt.json";
        link.click();
        setTimeout(() => URL.revokeObjectURL(object), 30000);
    }

    async function savePaymentContact() {
        const parsed = paymentAddress(recipient);
        const label = contactLabel.trim();
        if (once || active.current || !owner || !parsed || !label || label.length > 80) return;
        if (testnet21 && (!committed || !parsed.address.startsWith(committedAddressPrefix))) {
            setErr("В этой сети получателю нужен адрес lrbpq2.");
            return;
        }
        active.current = true;
        setBusy(true);
        try {
            const saved = await confirmAction({
                kind: "Сохранить проверенный платёжный контакт",
                fields: [
                    { label: "Имя", value: label },
                    ...(committed ? [{ label: "Домен подписи", value: account.domain, mono: true }] : []),
                    { label: "Полный адрес", value: parsed.address, mono: true },
                    { label: "Код сверки адреса", value: paymentAddressCode(parsed.address), mono: true },
                ],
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
            ${single && html`<p>Списание с разового адреса № ${single.index}</p><code class="rid-full">${fromRid}</code>`}
            ${!testnet21 && html`<label class="field">
                <span class="field-label">Счёт списания</span>
                <select class="field-input" value=${addressMode} disabled=${busy || once} onChange=${e => {
                    setAddressMode(e.target.value); setStealth(false); setDeferredOffer(null);
                    setFeeTier(DEFAULT_FEE_TIER); setErr(null);
                }}>
                    <option value="committed">Гибридный lrbpq2</option>
                    <option value="hybrid" disabled=${testnet21 || !enabled || !keys?.mlDsaSk || !keys?.mlDsaPk}>Предыдущий lrbpq1</option>
                    <option value="legacy" disabled=${testnet21}>Классический RID · прежний счёт</option>
                </select>
            </label>`}
            ${addressMode === "committed" && account.error && html`<${Notice} kind="warn">${account.error}<//>`}
            ${addressMode !== "committed" && html`<${Notice} kind="warn">
                Прежний счёт раскрывает открытый ключ. Для этого режима нет привязки подписи к сети.
            <//>`}
            <p class="balance-line">
                ${initialRecipient ? "Баланс будет запрошен после подтверждения." : "Доступно " + formatLgn(balanceMicro)}
            </p>

            ${mainForm && html`<div>
                <p>Комиссия ${formatLgn(networkFee)} · Можно отправить ${formatLgn(maxSend)}</p>
                <${Button} kind="secondary" disabled=${busy || !maxSend}
                    onClick=${() => { setAmountLgn(formatLgn(maxSend).replace(/ LGN$/, "")); setErr(null); }}>Вся доступная сумма<//>
                <${Button} kind="secondary" disabled=${busy} onClick=${() => {
                    setErr(null); setHybridBalance(null); setAppState({ head: null }); reload(i => i + 1);
                }}>Обновить счёт<//>
            </div>`}

            ${contacts.length > 0 && html`<label class="field">
                <span class="field-label">Проверенный платёжный контакт</span>
                <select class="field-input" value=${contactAddress} disabled=${busy || waiting || !!ticket?.once} onChange=${(e) => {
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
                onInput=${v => { setRecipient(v); setErr(null); }}
                placeholder="Введите полный RID"
                disabled=${busy || waiting || !!initialRecipient || !!ticket?.once}
                autocapitalize="off"
                dir="ltr"
                error=${contact && checkedRecipient(recipient, contact).error}
                autocomplete="off"
                spellcheck=${false}
            />

            ${mainForm && import.meta.env?.VITE_LOGOS_STEALTH27 === "1" && !ticket && html`
                <p class="muted small" role="status">${oneRid
                    ? oneRid.error || "Стелс-RID · разовый адрес. Сумма и адреса в блоке публичны."
                    : recipient ? "Обычный перевод · адреса и сумма публичны." : "Можно вставить обычный RID или разовый стелс-RID."}</p>`}
            ${!once && !contact && paymentAddress(recipient) && html`<details class="payment-contact">
                <summary>Сохранить контакт</summary>
                <${Field} label="Имя нового платёжного контакта" value=${contactLabel}
                    onInput=${setContactLabel} maxlength="80" disabled=${busy} />
                <${Button} kind="secondary" disabled=${busy || !contactLabel.trim()}
                    onClick=${savePaymentContact}>Проверить и сохранить контакт<//>
            </details>`}

            <${Field}
                label="Сумма (LGN)"
                disabled=${busy}
                value=${amountLgn}
                onInput=${setAmountLgn}
                placeholder="0.000000"
                inputmode="decimal"
                autocomplete="off"
            />

            ${testnet21 && preset && html`<p>Комиссия ${formatLgn(networkFee)}</p>`}
            ${!testnet21 && html`<div class="fee-tier-picker">
                <span class="field-label">Скорость (комиссия)</span>
                ${FEE_TIERS.filter(t => !testnet21 || t.id === DEFAULT_FEE_TIER).map((t) => html`<label class="fee-tier-opt${feeTier === t.id ? " is-active" : ""}">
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
            </div>`}

            ${!testnet21 && html`<label class="toggle-row">
                <input
                    type="checkbox"
                    disabled=${addressMode !== "legacy" || busy} checked=${stealth}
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
            </label>`}

            ${err ? html`<${Notice} kind="error">${err}<//>` : null}

            <div class="btn-stack">
                <${Button} kind="primary" busy=${busy} disabled=${!fromRid || waiting || !!(ticket && once)} onClick=${submitTx}>
                    Отправить
                <//>
                <${Button} kind="secondary" disabled=${busy || !!(ticket && once) || (waiting && !(reported?.ticket === ticket && reported.exhausted))} onClick=${clearForm}>
                    Очистить
                <//>
            </div>
        <//>

        ${testnet21 && ticket?.domain && html`<p class="muted small">Перед отправкой кошелёк проверил обе подписи отправителя · Ed25519 и ML-DSA-65.</p>`}
        ${ordinaryD && html`<${WalletUpdate} />`}
        ${okTxid ? html`<${Card} title="Статус перевода" kind=${receipt?.state === (testnet21 ? "verified" : "finalized") ? "success" : undefined}>
            <p role="status">${label}</p>
            ${ticket.once && html`<p>Проверка по публичным блокам. Запрос по ID платежа не отправляется.</p>`}
            ${receipt?.record && html`<p>Файл содержит публичные данные подписанного блока.</p>
                <${Button} kind="secondary" onClick=${savePublicReceipt}>Сохранить публичную квитанцию<//>
                <p><a href="/explorer/#local" target="_blank" rel="noopener noreferrer">Проверить файл локально</a></p>`}
            <div class="kv-row">
                <span class="kv-label">TXID</span>
                <span class="kv-value is-mono">${shortRid(okTxid, 10, 10)}</span>
                <${CopyPill} text=${okTxid} label="Скопировать" />
            </div>
            ${ticket.domain ? null : html`<p class="muted small">
                <a href=${`${EXPLORER_BASE}tx/${encodeURIComponent(okTxid)}`}
                   target="_blank"
                   rel="noopener noreferrer">
                    Открыть в Explorer →
                </a>
            </p>`}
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
    confirmedDomain,
    beforeDispatch,
    onDispatch,
    stillCurrent,
    from,
    to,
    amount,
    fee,
}) {
    const committedSender = from.startsWith(committedAddressPrefix);
    const head = committedSender ? await chain.head() : null;
    if (committedSender) {
        const profile = protectedAccount(head, chain.paymentNetworkDomain, senderSecrets);
        if (!stillCurrent() || profile.address !== from || profile.domain !== confirmedDomain)
            throw new Error(profile.error ?? "Счёт или сеть изменились. Подтвердите перевод заново.");
    }
    const balance = await chain.balance(from);
    if (!stillCurrent() || balance.rid !== from) throw new Error("Счёт изменился. Подтвердите перевод заново.");
    if (committedSender) requireFunds(balance.balance, amount, fee);
    const fields = { from, to, amount, fee, nonce: asU64(balance.nonce) + 1n };
    const body = committedSender
        ? signPinnedPayment(head, chain.paymentNetworkDomain, senderSecrets, fields, confirmedDomain)
        : signLgnTransferV559({ ...fields, ...senderSecrets });

    const expected = committedSender ? computeTxId({ ...body, pq_public_key: senderSecrets.mlDsaPk }) : null;
    if (beforeDispatch) {
        await beforeDispatch();
        if (!stillCurrent()) throw new Error("Сеанс изменился. Отправка отменена.");
    }
    if (committedSender && onDispatch) onDispatch(expected, head);
    const resp = committedSender ? await chain.submitTxFull(body) : await chain.submitTx(body);
    if (!resp?.ok) {
        const msg = resp?.info ?? "(no info)";
        const err = new Error(`/submit_tx refused: ${msg}`);
        err.body = resp;
        err.refused = resp?.ok === false;
        throw err;
    }
    if (committedSender && expected !== resp.txid) {
        const err = new Error("Идентификатор ответа не совпал. Проверьте историю перед повторной отправкой.");
        err.wrongId = true;
        throw err;
    }
    return resp.txid;
}

function requireFunds(balance, amount, fee) {
    const debit = transferDebit(amount, fee);
    if (debit.total > asU64(balance)) {
        const maximum = transferableBalance(balance, fee);
        throw new Error(`Недостаточно средств. Комиссия ${formatLgn(debit.fee)}. Можно отправить ${formatLgn(maximum)}.`);
    }
}
