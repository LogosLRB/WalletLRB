import { asU64 } from "../../uint.js";
// Testnet D resolves recipient-issued lrbs1_ locally. Both paths use lrbpq2_.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";

import { html } from "../htm.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import { oncePrefix } from "../../address51.js";
import { readStealthRid } from "../../once44.js";
import { account27, dispose27 } from "../../stealth27.js";
import * as walletStore from "../../wallet_store.js";
import { sendStealthValue, sendCommittedValue } from "../../stealth_send.js";
import { confirmedByHeight35 } from "../../height_receipt35.js";
import { sendLegacyRegistryValue, RecipientNotRegisteredError } from "../../legacy_registry_send.js";
import { protectedAccount, readPaymentStatus, paymentFailure } from "../../payment_policy.js";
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
import { useAnon504, anonSnapshot504, runAnon504, clearJob504, loadAnon504 } from "../anon504.js";
import {
    recipient504, plan504, privacy504, feeLine504, feeParts504, visibility504, anonymousMax504, operations504,
    anonymousCheck504, refreshAfterJob504,
} from "../../send504.js";
import { buildable50, MAX50 } from "../../shielded50.js";
import { OUTSTANDING504, terminal504 } from "../../anon504_run.js";
import { plural50, PUBLIC_KEYS50 } from "../../privacy50.js";
import { Connection504 } from "../Connection504.js";

const listOf504 = items => html`<ul>${items.map((t, i) => html`<li key=${i}>${t}</li>`)}</ul>`;
const shortAnon504 = a => a.slice(0, 18) + "…" + a.slice(-10);
const memoBytes504 = m => new TextEncoder().encode(m).length;
const refreshed504 = new Set();   // anonymous jobs after which the open balance was already read again

const EXPLORER_BASE = "https://logosblockchain.com/explorer/";

export function Send({ single = null, initialRecipient = "" } = {}) {
    const preset = !!(single || initialRecipient);
    const mounted = useRef(true);
    useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
    const testnet21 = import.meta.env?.VITE_LOGOS_TESTNET21 === "1";
    const app = useAppState();
    const mainForm = testnet21 && !preset;
    const [requireSingleCredit, setSingleCredit] = useState(false);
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
            const status = await readPaymentStatus(app.chain, ticket, () => !cancelled);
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

    // ── v50.4: anonymous payments on the same screen ──
    const shielded504 = mainForm && import.meta.env?.VITE_LOGOS_SHIELDED50 === "1";
    const anon = useAnon504({ load: shielded504 });
    const [anonChoice, setAnonChoice] = useState(false);
    const [memo, setMemo] = useState("");
    const [delayOn, setDelayOn] = useState(false);
    const [pendingAck, setAckOutstanding] = useState(null);
    const [publicGrant, setPublicGrant] = useState(null);
    const target = mainForm ? recipient504(recipient, app.chain?.paymentNetworkDomain) : null;
    const needsKhe = requireSingleCredit && target?.kind !== "khe";
    const anonReady = shielded504 && (anon.status === "ready" || anon.status === "refreshing") && !!anon.view && anon.writer && !anon.guard;
    const anonymous = shielded504 && (target?.kind === "anonymous" || (target?.kind === "ordinary" && anonChoice));
    const anonAction = target?.kind === "ordinary" ? "Вывести на открытый адрес" : "Перевести внутри пула";
    const amountMicro504 = anonymous ? parseLgnInput(amountLgn) : null;
    const amount504 = amountMicro504 != null && amountMicro504 > 0n && amountMicro504 <= BigInt(MAX50) ? Number(amountMicro504) : null;
    const buildIssue = anonymous && anonReady ? buildable50(anon.view) : null;
    const plan = anonymous && anonReady && amount504 ? plan504({
        final: target.kind === "anonymous" ? "transfer" : "unshield", amount: amount504, notes: anon.view.notes,
        openBalance: balanceMicro != null ? Number(balanceMicro) : null, ordinaryFee: Number(networkFee), shieldedFee: anon.fee,
    }) : null;
    // A changed draft always gets a fresh identity, including A → B → A.
    // Only the pure plan is serialized. No keys or wallet state are persisted.
    const poolTransfer = anonymous && target.kind === "anonymous";
    const requiresGrant = poolTransfer && plan?.ok && plan.topUp > 0;
    const network = app.chain?.paymentNetworkDomain, chainId = app.head?.chain_id;
    const scope = useMemo(() => ({}), [
        app.session, app.chain, network, chainId, owner, fromRid,
        recipient, contactAddress, amountLgn, memo, delayOn, anon.address, anon.status, anon.outstanding,
        anonReady, buildIssue, JSON.stringify(plan),
    ]);
    const ackOutstanding = pendingAck === scope;
    const granted = requiresGrant && publicGrant?.scope === scope;
    const approval = !poolTransfer || anon.status !== "ready" || !plan?.ok || buildIssue ? null
        : requiresGrant ? (granted ? publicGrant : null) : scope;
    const latestApproval = useRef(null);
    latestApproval.current = approval;
    const stillApproved = () => {
        if (!poolTransfer) return true;
        if (!mounted.current || !approval || latestApproval.current !== approval) return false;
        const current = getAppState();
        if (current.session !== app.session || current.session?.locked || current.chain !== app.chain ||
            current.chain?.paymentNetworkDomain !== network || current.head?.chain_id !== chainId) return false;
        const now = anonSnapshot504();
        return now.status === "ready" && !!now.view && now.writer && !now.guard &&
            now.address === anon.address && now.fee === anon.fee && now.outstanding === anon.outstanding &&
            JSON.stringify(plan504({ ...plan.inputs, notes: now.view.notes, shieldedFee: now.fee })) === JSON.stringify(plan);
    };
    const privacy = plan?.ok ? privacy504(plan, { state: anon.view.state, height: app.head?.finalized, notes: anon.view.notes,
        recipient: target.address, mainAddress: fromRid, delay: delayOn }) : null;
    const privacyDetails = privacy ? [...privacy.details, ...(anon.conn?.pq === false
        ? [`Соединение браузера с сайтом использует классический обмен ключами (${anon.conn.kex}). Записанный сейчас трафик будущий квантовый компьютер сможет расшифровать и узнать, с какого IP отправлен перевод. Обновите браузер: Chrome 131+, Firefox 132+, Safari 26+.`]
        : [])] : [];
    const anonMax = anonReady ? anonymousMax504(anon.view.notes, anon.fee ?? 0) : 0;
    const job = shielded504 ? anon.job : null;
    // A payment whose result was unknown and that a later scan found included: the form is cleared (v50.4).
    useEffect(() => {
        if (job?.done?.late && mounted.current) { setAmountLgn(""); setMemo(""); setRecipient(""); setAnonChoice(false); }
    }, [job?.done?.late]);
    // The open balance changes only when a public deposit (top-up) was sent: read it again then, once per job, right
    // after the top-up step (before the random delay of the anonymous step). After a fully anonymous payment, or at
    // the completion of the anonymous step, no account request is made (it would link the payment to the address).
    useEffect(() => {
        if (!refreshAfterJob504(job) || refreshed504.has(job.id)) return;
        refreshed504.add(job.id);
        setHybridBalance(null); setAppState({ head: null }); reload(i => i + 1);
    }, [job?.id, job?.running, job?.depositSent, job?.topUpDone]);

    async function submitAnonymous(approvedPublicDebit = 0) {
        if (requireSingleCredit || active.current || job?.running) return;
        setErr(null);
        clearJob504();
        if (!app.chain || !app.session || !app.head || !fromRid) { setErr("Дождитесь получения параметров сети."); return; }
        if (anon.guard) { setErr(anon.guard); return; }
        // v50.4 (fourth review): a job whose outcome is unknown is never replaced; a new top-up while an earlier deposit is
        // outstanding needs the explicit acknowledgement below the form.
        if (!terminal504(job)) { setErr("Результат предыдущего анонимного перевода ещё неизвестен. Чтобы не заплатить дважды, " +
            "новый перевод недоступен, пока он не прояснится: нажмите «Обновить счёт» позже."); return; }
        if (plan?.topUp && anon.outstanding > 0 && !ackOutstanding) { setErr(OUTSTANDING504); return; }
        if (anon.view && !anon.writer) { setErr(anon.writerReason || "Анонимные операции открыты в другой вкладке."); return; }
        const blocked = anonymousCheck504({ target, fromRid, amount: amount504, memoBytes: memoBytes504(memo), plan,
            contactSelected: !!contact, contactError: contact && ![target?.address, target?.raw, recipient.trim()].includes(contact.address)
                ? "Адрес отличается от полного адреса сохранённого контакта." : null,
            unresolved: 0 });
        if (blocked && contact) { setErr(blocked); return; }
        if (!anonReady) {
            setErr(anon.status === "nowasm" ? "Браузер отключил WebAssembly: анонимные переводы недоступны."
                : anon.status === "error" || anon.status === "stale" ? "Анонимный баланс не проверен: " + anon.error + " Нажмите «Обновить счёт»."
                : "Анонимный баланс ещё проверяется. Подождите несколько секунд.");
            return;
        }
        if (buildIssue) { setErr(buildIssue); return; }
        if (blocked) { setErr(blocked); return; }
        if (!stillApproved() || approvedPublicDebit !== plan.fromOpen) {
            setErr("Источник средств изменился. Проверьте сумму списания заново."); return;
        }
        const approvedNetwork = app.chain.paymentNetworkDomain;
        const ops = operations504(plan);
        const fields = [
            { label: "Получатель", value: target.kind === "anonymous" ? shortAnon504(target.address) : target.address, mono: true },
            { label: "Код сверки адреса", value: paymentAddressCode(target.address), mono: true },
            { label: "Сумма", value: formatLgn(plan.amount) },
            ...(target.kind === "anonymous" && memo ? [{ label: "Сообщение", value: memo }] : []),
            ...(plan.topUp ? [{ label: "Пополнение анонимного баланса", value: formatLgn(plan.topUp) }] : []),
            { label: "Комиссия", value: formatLgn(plan.fee.total) + (ops > 1 ? ` (${ops} ${plural50(ops, ["операция", "операции", "операций"])})` : "") },
            ...(plan.fromOpen ? [{ label: "Спишется с открытого баланса", value: formatLgn(plan.fromOpen) }] : []),
            ...(plan.fromAnonymous ? [{ label: "Спишется с анонимного баланса", value: formatLgn(plan.fromAnonymous) }] : []),
            ...(plan.fromOpen && plan.fromAnonymous ? [{ label: "Всего спишется", value: formatLgn(plan.fromOpen + plan.fromAnonymous) }] : []),
            { label: "Останется на анонимном балансе", value: formatLgn(plan.anonymousAfter) },
            { label: "Когда", value: delayOn ? "в случайный момент через 1–15 минут" : "сразу" },
        ];
        const note = html`<p>${privacy.visible}</p>
            ${privacy.line && html`<p data-testid="confirm-privacy">${privacy.line}</p>`}
            ${privacyDetails.length > 0 && html`<details><summary>Что может связать перевод с вами: подробнее</summary>${listOf504(privacyDetails)}</details>`}
            <details><summary>Из чего складывается комиссия</summary>${listOf504(feeParts504(plan, formatLgn))}</details>`;
        const ok = await confirmAction({
            kind: target.kind === "anonymous" ? "Перевод внутри пула" : "Вывод на открытый адрес",
            fields, note, noteKind: privacy.line || privacyDetails.length ? "warn" : "info",
            confirmLabel: plan.topUp
                ? (target.kind === "anonymous" ? "Пополнить публично и перевести" : "Пополнить публично и вывести")
                : anonAction, cancelLabel: "Отмена",
        });
        const approvalValid = stillApproved();
        if (poolTransfer && mounted.current) { setPublicGrant(null); setAckOutstanding(null); }
        if (!ok) return;
        if (!approvalValid) {
            if (mounted.current) setErr("Условия перевода изменились. Проверьте сумму и источник средств заново.");
            return;
        }
        const session = app.session, chain = app.chain;
        if (getAppState().session !== session || getAppState().chain !== chain || session.locked || chain.paymentNetworkDomain !== approvedNetwork) {
            setErr("Кошелёк или подключение изменились. Подтвердите перевод заново.");
            return;
        }
        active.current = true;
        setBusy(true);
        try {
            await runAnon504({
                plan, approvedPublicDebit, to: target.address, memo: target.kind === "anonymous" ? memo : "", delay: delayOn,
                ackOutstanding: !!(plan.topUp && anon.outstanding > 0 && ackOutstanding),
                // Do not hand a public payment callback to a plan approved as pool-only.
                pay: !plan.topUp ? null : (deposit, value, { onDispatch }) => sendCommittedValue(chain, session.secrets, {
                    confirmedDomain: approvedNetwork, from: fromRid, to: deposit, amount: value, fee: networkFee,
                    stillCurrent: () => getAppState().session === session && getAppState().chain === chain && !session.locked,
                    onDispatch,
                }),
            });
            if (mounted.current) { setAmountLgn(""); setMemo(""); setRecipient(""); setAnonChoice(false); setAckOutstanding(null); }
        } catch (e) {
            if (mounted.current) setErr(e?.message ?? String(e));
        } finally {
            active.current = false;
            if (mounted.current) setBusy(false);
        }
    }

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
        setMemo(""); setAnonChoice(false); setDelayOn(false); setAckOutstanding(null); setPublicGrant(null);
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
        if (needsKhe) { setErr("Для одного зачисления нужен адрес KHE lrbpq2_once_."); return; }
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
            networkDomain: account.domain,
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
                kind: oneRid ? "Публичный перевод по стелс-RID" : "Подтвердите перевод",
                fields: [
                    ...(oneRid ? [{ label: "Стелс-RID", value: oneRid.raw, mono: true }] : []),
                    { label: oneRid ? "Адрес в блоке" : "Получатель", value: recipientTrim, mono: true },
                    ...(!oneRid ? [{ label: "Контакт", value: checked.contact?.label ?? "Адрес без проверенного контакта" }] : []),
                    { label: "Код сверки адреса", value: checked.code, mono: true },
                    { label: "Сумма", value: formatLgn(amount) },
                    { label: "Комиссия", value: testnet21 ? formatLgn(debit.fee) : `${formatLgn(feeMicro)} · ${feeTier}` },
                    { label: "Всего к списанию", value: formatLgn(debit.total) },
                    { label: "Отправитель", value: fromRid, mono: true },
                    ...(committed ? [{ label: "Домен подписи", value: account.domain, mono: true }] : []),
                ],
                note: committed ? visibility504(oneRid ? "stealth" : recipientTrim.startsWith(oncePrefix) ? "khe" : "ordinary", false) + " " + PUBLIC_KEYS50 +
                    " Сверьте полный адрес с получателем." + (once ? " Узел получит запрос баланса отправителя." : "")
                    : "Сверьте полный адрес с получателем. В блоке будут видны оба адреса, сумма и время.",
                noteKind: "warn",
                confirmLabel: oneRid ? "Отправить публично по стелс-RID" : "Подтвердить и отправить",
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
                if (temporary.address !== fromRid) throw new Error("Сверьте номер отдельного адреса.");
            }
            const senderSecrets = temporary ?? app.session.secrets;
            let txid;
            if (committed) {
                const payment = {
                    requireSingleCredit, confirmedDomain: account.domain,
                    from: fromRid, to: recipientTrim, amount, fee: feeMicro,
                    checkFunds: requireFunds,
                    stillCurrent: () => mounted.current && getAppState().session === app.session &&
                        !app.session.locked && getAppState().chain === app.chain,
                    onDispatch: testnet21 ? (id,head) => {
                        submitted = { id, domain:account.domain, chain:app.chain, owner, once, height:head.finalized,
                            chainId:head.chain_id, from:fromRid, to:recipientTrim, amount:Number(amount) };
                    } : null,
                };
                txid = oneRid
                    ? (await sendStealthValue(app.chain, senderSecrets, { ...payment, recipient_rid: oneRid.raw })).txid
                    : await sendCommittedValue(app.chain, senderSecrets, payment);
            } else if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1") {
                throw Error("Для Testnet D требуется счёт lrbpq2.");
            } else if (stealth) {
                txid = (await sendLegacyRegistryValue(app.chain, senderSecrets, {
                    recipient_rid: recipientTrim, amount, fee: feeMicro, hybrid: true,
                })).txid;
            } else {
                const balance = await app.chain.balance(fromRid);
                if (!mounted.current || getAppState().session !== app.session || getAppState().chain !== app.chain ||
                    balance.rid !== fromRid) throw Error("Счёт изменился. Подтвердите перевод заново.");
                const resp = await app.chain.submitTx(signLgnTransferV559({
                    from: fromRid, to: recipientTrim, amount, fee: feeMicro, nonce: asU64(balance.nonce) + 1n,
                    ...senderSecrets,
                }));
                if (!resp?.ok) throw Object.assign(Error("Перевод отклонён."), { body: resp });
                txid = resp.txid;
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
            } else if (!testnet21 && e instanceof RecipientNotRegisteredError) {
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
            ${single && html`<p>Списание с отдельного адреса № ${single.number ?? single.index}</p><code class="rid-full">${fromRid}</code>`}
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
                ${initialRecipient ? "Баланс будет запрошен после подтверждения." : (shielded504 ? "Открытый баланс: " : "Доступно ") + formatLgn(balanceMicro)}
            </p>
            ${shielded504 && anon.status !== "off" && html`<p class="balance-line-anon" data-testid="send-anon-balance">Анонимный баланс: ${
                anon.status === "nowasm" ? "недоступен в этом браузере" : anon.balance != null ? formatLgn(anon.balance) : "проверяем…"}</p>`}

            ${mainForm && html`<div>
                ${!anonymous && html`<p>Комиссия ${formatLgn(networkFee)} · Можно отправить ${formatLgn(maxSend)}</p>`}
                ${anonymous
                    ? html`<${Button} kind="secondary" disabled=${busy || !anonMax}
                        onClick=${() => { setAmountLgn(formatLgn(anonMax).replace(/ LGN$/, "")); setErr(null); }}>Весь анонимный баланс<//>`
                    : html`<${Button} kind="secondary" disabled=${busy || !maxSend}
                        onClick=${() => { setAmountLgn(formatLgn(maxSend).replace(/ LGN$/, "")); setErr(null); }}>Вся доступная сумма<//>`}
                <${Button} kind="secondary" disabled=${busy} onClick=${() => {
                    setErr(null); setHybridBalance(null); setAppState({ head: null }); reload(i => i + 1);
                    if (shielded504) loadAnon504({ force: true });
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
                label=${mainForm ? "Адрес получателя" : "Получатель (RID)"}
                value=${recipient}
                onInput=${v => { if (memo && recipient504(v, app.chain?.paymentNetworkDomain).address !== target?.address) setMemo("");
                    setRecipient(v); setErr(null); }}
                placeholder=${mainForm ? "lrbpq2_…, lrbs1_… или lrbpq2_once_…" : "Введите полный RID"}
                disabled=${busy || waiting || !!initialRecipient || !!ticket?.once}
                autocapitalize="off"
                dir="ltr"
                error=${contact && checkedRecipient(recipient, contact, { networkDomain: account.domain }).error}
                autocomplete="off"
                spellcheck=${false}
            />

            ${mainForm && !ticket && html`<label class="toggle-row">
                <input type="checkbox" checked=${requireSingleCredit} disabled=${busy || waiting}
                    onChange=${e => { setSingleCredit(e.target.checked); setErr(null); }} />
                <span>Только KHE (lrbpq2_once_) · сеть разрешает одно зачисление</span>
            </label>`}
            ${needsKhe && html`<p role="status">Введите полный KHE-адрес этой сети. Код lrbs1_ и обычный адрес допускают повторные зачисления.</p>`}
            ${mainForm && (import.meta.env?.VITE_LOGOS_STEALTH27 === "1" || recipient.trim().startsWith(oncePrefix)) && !ticket && html`
                <p class="muted small" role="status" data-testid="recipient-kind" data-kind=${target.kind}>${target.kind === "invalid"
                    ? target.error : visibility504(target.kind, anonymous)}</p>`}
            ${shielded504 && target.kind === "ordinary" && !ticket && html`<div role="radiogroup" aria-label="Как отправить" class="send-mode">
                <label class="radio"><input type="radio" name="send-mode" value="open" checked=${!anonChoice} disabled=${busy}
                    onChange=${() => { setAnonChoice(false); setErr(null); }} /> Обычный перевод</label>
                <label class="radio"><input type="radio" name="send-mode" value="anonymous" checked=${anonChoice}
                    disabled=${busy || anon.status === "off" || anon.status === "nowasm"}
                    onChange=${() => { setAnonChoice(true); setErr(null); }} /> Вывести из пула на открытый адрес</label>
            </div>`}
            ${shielded504 && target.kind === "stealth" && !ticket && html`<p class="muted small">Для перевода внутри пула попросите у получателя адрес lrbz50.…</p>`}
            ${!once && !contact && paymentAddress(recipient) && html`<details class="payment-contact">
                <summary>Сохранить контакт</summary>
                <${Field} label="Имя нового платёжного контакта" value=${contactLabel}
                    onInput=${setContactLabel} maxlength="80" disabled=${busy} />
                <${Button} kind="secondary" disabled=${busy || !contactLabel.trim()}
                    onClick=${savePaymentContact}>Проверить и сохранить контакт<//>
            </details>`}

            ${anonymous && target.kind === "anonymous" && html`<${Field}
                label="Сообщение получателю (необязательно, видно только ему)"
                value=${memo} onInput=${v => { setMemo(v); setErr(null); }} disabled=${busy} autocomplete="off"
                error=${memoBytes504(memo) > 39 ? "Не больше 39 байт (около 19 русских букв)." : null} />`}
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
            ${testnet21 && !anonymous && html`<p class="muted small">Комиссия за открытый перевод — 783 микро-LGN (0,000783 LGN).
                В запросе допустимы только 0 или 783. В обоих случаях спишется сумма перевода плюс 783 микро-LGN.</p>`}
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

            ${anonymous && html`<div class="send-summary" data-testid="anon-summary">
                ${anon.notice && html`<p role="status" data-testid="anon-notice">${anon.notice}</p>`}
                ${!anonReady && html`<p role="status" data-testid="anon-not-ready">${anon.guard ? anon.guard
                    : anon.view && !anon.writer ? anon.writerReason || "Анонимные операции открыты в другой вкладке."
                    : anon.status === "stale" ? "Анонимный баланс не удалось обновить: " + anon.error + " Нажмите «Обновить счёт»."
                    : anon.status === "off" ? "Анонимные переводы в этой сети не включены."
                    : anon.status === "nowasm" ? "Анонимные переводы недоступны: браузер отключил WebAssembly."
                    : anon.status === "error" ? "Анонимный баланс не проверен: " + anon.error : "Проверяем анонимный баланс…"}</p>`}
                ${buildIssue && html`<${Notice} kind="warn">${buildIssue}<//>`}
                ${plan && !plan.ok && html`<p class="field-err" data-testid="anon-plan-error">${plan.message}</p>`}
                ${plan?.ok && html`
                    ${plan.topUp > 0 && html`<p data-testid="anon-topup">Доступные средства в пуле не покрывают этот перевод с комиссией.
                        ${requiresGrant ? "По умолчанию перевод остановлен. Уменьшите сумму или разрешите публичное пополнение." :
                        "Можно отдельно подтвердить публичное пополнение."}</p>`}
                    ${requiresGrant && html`<label class="toggle-row"><input type="checkbox" data-testid="anon-public-optin"
                        checked=${granted} disabled=${busy || anon.status !== "ready" || !!buildIssue}
                        onChange=${e => { setPublicGrant(e.target.checked ? {scope} : null); setAckOutstanding(null); setErr(null); }} />
                        <span>Только для этого перевода разрешаю публичное пополнение на ${formatLgn(plan.topUp)}.
                        С открытого баланса с комиссией спишется ${formatLgn(plan.fromOpen)}. Адрес и сумма пополнения будут видны всем.</span></label>`}
                    <p data-testid="anon-fee">${feeLine504(plan, formatLgn)} · ${requiresGrant && !granted ? "При разрешении пополнения спишется" : "Всего спишется"}: ${[
                        plan.fromOpen ? formatLgn(plan.fromOpen) + " с открытого баланса" : null,
                        plan.fromAnonymous ? formatLgn(plan.fromAnonymous) + " с анонимного" : null].filter(Boolean).join(", ")}</p>
                    <details><summary>Из чего складывается комиссия</summary>${listOf504(feeParts504(plan, formatLgn))}</details>
                    ${privacy.line && html`<p data-testid="anon-privacy">${privacy.line}</p>`}
                    ${privacyDetails.length > 0 && html`<details data-testid="anon-privacy-details">
                        <summary>Что может связать перевод с вами: подробнее</summary>${listOf504(privacyDetails)}</details>`}`}
                ${plan?.ok && plan.topUp > 0 && anon.outstanding > 0 && html`<label class="toggle-row"><input type="checkbox"
                    data-testid="anon-ack-outstanding" checked=${ackOutstanding} disabled=${busy || (requiresGrant && !granted)} onChange=${e => setAckOutstanding(e.target.checked ? scope : null)} />
                    <span>Предыдущее пополнение оплачено, но ещё не зачислено. Понимаю: новое пополнение спишет средства ещё раз.</span></label>`}
                <label class="toggle-row"><input type="checkbox" data-testid="anon-delay" checked=${delayOn} disabled=${busy}
                    onChange=${e => setDelayOn(e.target.checked)} />
                    <span>Отправить через 1–15 минут в случайный момент. Задержка не скрывает пополнение и вывод.
                        Не закрывайте вкладку до отправки.</span></label>
                <${Connection504} conn=${anon.conn} />
            </div>`}

            ${err ? html`<${Notice} kind="error">${err}<//>` : null}

            <div class="btn-stack">
                <${Button} kind="primary" busy=${busy} disabled=${needsKhe || !fromRid || waiting || !!(ticket && once) || (anonymous && !!job?.running)
                    || (poolTransfer && !approval)}
                    onClick=${!anonymous ? submitTx : plan?.ok && plan.topUp > 0 && (!poolTransfer || granted)
                        ? () => submitAnonymous(plan.fromOpen) : () => submitAnonymous()}>
                    ${!anonymous ? "Отправить" : plan?.ok && plan.topUp > 0 && (!poolTransfer || granted)
                        ? (target.kind === "anonymous" ? "Пополнить публично и перевести" : "Пополнить публично и вывести")
                        : anonAction}
                <//>
                <${Button} kind="secondary" disabled=${busy || !!(ticket && once) || (waiting && !(reported?.ticket === ticket && reported.exhausted))} onClick=${clearForm}>
                    Очистить
                <//>
            </div>
        <//>

        ${job && html`<${Card} title=${job.plan?.final === "unshield" ? "Вывод на открытый адрес" : "Перевод внутри пула"} kind=${job.done ? "success" : undefined}>
            ${job.running && html`<p role="status" data-testid="send-progress">${job.text}</p>
                <progress class="send-progress" max=${job.of} value=${Math.max(0, job.step - 0.5)}></progress>`}
            ${job.done && html`<p role="status" data-testid="send-done">${job.done.heights.length > 1
                ? `Готово. ${job.plan?.steps?.[0]?.kind === "merge" ? "Объединение частей баланса" : "Пополнение"} — в блоке ${job.done.heights[0]}, перевод — в блоке ${job.done.heights.at(-1)}.`
                : `Готово. Перевод в блоке ${job.done.heights[0]}.`}</p>`}
            ${job.error && html`<${Notice} kind="error">${job.error}<//>`}
            ${!job.running && job.outcome !== "unknown" && html`<${Button} kind="secondary" onClick=${() => clearJob504()}>Скрыть<//>`}
        <//>`}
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

function requireFunds(balance, amount, fee) {
    const debit = transferDebit(amount, fee);
    if (debit.total > asU64(balance)) {
        const maximum = transferableBalance(balance, fee);
        throw new Error(`Недостаточно средств. Комиссия ${formatLgn(debit.fee)}. Можно отправить ${formatLgn(maximum)}.`);
    }
}
