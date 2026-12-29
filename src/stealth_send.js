// Testnet D. The code resolves to a reusable public address. Both modes use
// exactly the same committed envelope. Amount and addresses stay public.
import { isReceipt51 } from "./address51.js";
import { readStealthRid, reserveSend44 } from "./once44.js";
import { computeTxId } from "./canonical.js";
import { protectedAccount, signPinnedPayment } from "./payment_policy.js";
import { isBoundPaymentRid } from "./tx.js";
import { asU64 } from "./uint.js";
import { transferDebit, FEE_STANDARD } from "./fees.js";

export async function sendStealthValue(chain, keys, opts) {
    const domain = chain.paymentNetworkDomain;
    const rid = readStealthRid(opts?.recipient_rid, domain);
    if (!rid?.address || (opts.to !== undefined && opts.to !== rid.address))
        throw Error(rid?.error ?? "Вставьте стелс-RID получателя целиком (lrbs1_).");
    if (opts.hybrid === false) throw Error("Для Testnet D нужны обе подписи.");
    const txid = await sendCommittedValue(chain, keys, { ...opts, to: rid.address,
        confirmedDomain: opts.confirmedDomain ?? domain }, true);
    return { txid, stealth_rid: rid.address };
}

export async function sendCommittedValue(chain, keys, opts, once = false) {
    const { confirmedDomain, to, amount, fee = FEE_STANDARD, onDispatch,
        stillCurrent = () => true, checkFunds } = opts;
    const pin = chain.paymentNetworkDomain;
    if (opts.requireSingleCredit && !isReceipt51(to, pin))
        throw Error("Для одного зачисления нужен адрес KHE lrbpq2_once_ этой сети.");
    if (!pin || pin !== confirmedDomain ||
        !isBoundPaymentRid(to, pin) || !stillCurrent())
        throw Error("Проверьте адрес получателя, кошелёк и сеть.");
    if (!asU64(amount) || ((once || import.meta.env?.VITE_LOGOS_TESTNET21 === "1") && ![0n, BigInt(FEE_STANDARD)].includes(asU64(fee))))
        throw Error("Проверьте сумму и комиссию Testnet D.");
    const head = await chain.head();
    const profile = protectedAccount(head, pin, keys);
    const from = profile.address;
    if (!stillCurrent() || !from || (opts.from !== undefined && opts.from !== from) || profile.domain !== confirmedDomain)
        throw Error(profile.error ?? "Счёт или сеть изменились. Подтвердите перевод заново.");
    if (to === from) throw Error("Адрес получателя должен отличаться от адреса отправителя.");
    const balance = await chain.balance(from);
    if (!stillCurrent() || balance.rid !== from || chain.paymentNetworkDomain !== pin)
        throw Error("Счёт изменился. Подтвердите перевод заново.");
    if (checkFunds) checkFunds(balance.balance, amount, fee);
    if (asU64(balance.balance) < transferDebit(amount, fee).total) throw Error("Недостаточно средств с учётом комиссии.");
    const fields = { from, to, amount, fee, nonce: asU64(balance.nonce) + 1n };
    const body = signPinnedPayment(head, pin, keys, fields, confirmedDomain);
    const expected = computeTxId({ ...body, pq_public_key: keys.mlDsaPk });
    if (once) await reserveSend44(keys, pin, to);
    if (!stillCurrent() || chain.paymentNetworkDomain !== pin) throw Error("Сеанс изменился. Отправка отменена.");
    // v50.4: awaited, so that a caller can save the dispatch durably before the payment reaches the transport
    // (a failure to save stops the payment here, before it is sent).
    if (onDispatch) await onDispatch(expected, head);
    const resp = await chain.submitTxFull(body);
    if (resp?.ok !== true || expected !== resp.txid) {
        const err = Error(resp?.ok === false ? "Перевод отклонён. Проверьте историю." :
            "Идентификатор ответа не совпал. Проверьте историю перед повторной отправкой.");
        err.body = resp;
        err.refused = resp?.ok === false;
        err.wrongId = !err.refused;
        throw err;
    }
    return expected;
}
