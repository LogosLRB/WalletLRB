import { hexToBytes } from "@noble/hashes/utils";
import { computeTxId } from "./canonical.js";
import { FEE_STANDARD, transferDebit } from "./fees.js";
import { recentPayments } from "./history44.js";
import { liveHead37 } from "./local_stealth37.js";
import { checkSignedPayment, paymentFailure } from "./payment_policy.js";
import { debit51, readReceipt51 } from "./receipt51.js";
import { isBoundPaymentRid } from "./tx.js";
import { asJsonU64, asU64 } from "./uint.js";

async function account51(chain, session, domain, from, current) {
    readReceipt51(from, domain);
    const valid = () => current() && !session.locked && chain.paymentNetworkDomain === domain;
    const head = await liveHead37(chain, session, valid);
    if (!valid()) throw Error("Сеть изменилась.");
    if (head.one_use_payment_addresses === false) throw Error("Разовые адреса ещё не активированы в этой сети.");
    const balance = await chain.balance(from);
    if (!valid() || balance.rid !== from) throw Error("Счёт или сеть изменились.");
    return { head, balance };
}

// Address-specific requests are made only after the user asks for them.
export async function history51(chain, session, domain, rid, current) {
    const { head, balance } = await account51(chain, session, domain, rid, current);
    const rows = await chain.history(rid, { limit: 20 });
    const history = recentPayments(rows, rid, domain);
    if (!current() || session.locked || chain.paymentNetworkDomain !== domain || !history)
        throw Error("Не удалось сверить историю KHE-адреса.");
    return { chain, rid, head, balance, history };
}

export async function spend51(chain, session, domain, { index, from, to, amount }, current) {
    if (from === to || !isBoundPaymentRid(to, domain)) throw Error("Проверьте адрес получателя и сеть.");
    if (!Number.isSafeInteger(amount) || amount <= 0) throw Error("Сумма должна быть больше нуля.");
    const { balance } = await account51(chain, session, domain, from, current);
    if (!current() || session.locked || chain.paymentNetworkDomain !== domain) throw Error("Сеть изменилась.");
    if (asU64(balance.balance) < transferDebit(amount, FEE_STANDARD).total)
        throw Error("Недостаточно средств с учётом комиссии.");
    const nonce = asJsonU64(asU64(balance.nonce) + 1n);
    const fields = { from, to, amount, nonce, fee: FEE_STANDARD };
    const body = debit51(session.secrets, domain, index, fields);
    checkSignedPayment(body, fields, domain);
    const id = computeTxId({ ...body, pq_public_key: hexToBytes(body.pq_pk_hex) });
    const ticket = { id, domain, from, to, amount, nonce };
    // A lost response or a different returned ID permits only receipt reads.
    try {
        const response = await chain.submitTxFull(body);
        if (response?.ok === true && response.txid === id) return ticket;
        if (response?.ok === false) throw Object.assign(Error(), { refused: true });
    } catch (error) {
        const failure = paymentFailure(error, false);
        if (!failure.check) throw Error(failure.message);
    }
    return { ...ticket, uncertain: true };
}
