import { stateFormat } from "./shielded_format.js";
import { checkReleaseReceipt } from "./round_finality.js";
import { oncePrefix } from "./address51.js";
import { activeRegistration } from "./registration33.js";
import { PQ_PK_BYTES, PQ_SK_BYTES } from "./crypto/constants.js";
import { committedPaymentRid, isBoundPaymentRid, matchesPaymentSender, signCommittedPayment } from "./tx.js";
import { hexToBytes } from "@noble/hashes/utils";
import { canonicalForSigning } from "./canonical.js";
import { verify as verifyEd } from "./crypto/ed25519.js";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { asJsonU64, asU64 } from "./uint.js";

// The release supplies the chain and the domain separately from RPC responses.
// A different operation set or quorum calls for a new qualified profile.
function matchesRelease(head, pin) {
    if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1") return true;
    const chain = import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID;
    return typeof chain === "string" && /^logos-lrb21-test-[0-9a-f]{32}$/.test(chain)
        && head?.chain_id === chain && pin === import.meta.env.VITE_BOUND_PAYMENT_DOMAIN
        && head.testnet === true && head.synthetic_only === true && head.threshold === 3
        && ((Array.isArray(head.operations) && head.operations.length === 1
            && head.operations[0] === "hybrid_payment" && head.distribution === undefined)
            || activeRegistration(head))
        && Number.isSafeInteger(head.height) && head.height > 0
        && head.signed_blocks === head.height && head.finalized === head.height;
}

// Check what will be serialized, using only the public fields of the actual
// envelope. This is a local consistency check, not a finality certificate.
export function checkSignedPayment(body, fields, pin) {
    const fail = () => { throw new Error("Проверка подписанного перевода не пройдена. Отправка отменена."); };
    if (typeof pin !== "string" || !/^[0-9a-f]{64}$/.test(pin) || body.network_domain !== pin ||
        body.from !== fields.from || body.to !== fields.to || body.memo !== null ||
        body.nonce !== asJsonU64(fields.nonce) || body.amount !== asJsonU64(fields.amount) ||
        body.fee !== asJsonU64(fields.fee ?? 0)) fail();
    const [ed, pq, edSig, pqSig] = [body.ed_pk_hex, body.pq_pk_hex, body.sig_hex, body.pq_sig_hex].map(hexToBytes);
    const once = body.from.startsWith(oncePrefix) || body.to.startsWith(oncePrefix);
    if (!matchesPaymentSender(fields.from, ed, pq, pin) ||
        ((once || import.meta.env?.VITE_LOGOS_TESTNET21 === "1") && !isBoundPaymentRid(fields.to, pin))) fail();
    const message = canonicalForSigning({ ...body, pq_public_key: pq });
    if (!verifyEd(edSig, message, ed) || !verifyPq(pqSig, message, pq)) fail();
}

const sized = (v, n) => v instanceof Uint8Array && v.length === n;

// The pin comes from the build for this RPC URL. Never take it from /head.
export function protectedAccount(head, pin, keys) {
    if (head?.committed_payment_addresses !== true)
        return { error: "Узел пока не подтвердил поддержку lrbpq2." };
    if (typeof pin !== "string" || !/^[0-9a-f]{64}$/.test(pin) || head.payment_network_domain !== pin)
        return { error: "Сеть не сверена. Для lrbpq2 нужен узел с закреплённым идентификатором сети." };
    if (!matchesRelease(head, pin))
        return { error: "Профиль тестовой сети не подтверждён. Отправка недоступна." };
    if (!sized(keys?.ed25519Pub, 32) || !sized(keys?.ed25519Seed, 32) ||
        !sized(keys?.mlDsaPk, PQ_PK_BYTES) || !sized(keys?.mlDsaSk, PQ_SK_BYTES))
        return { error: "Для lrbpq2 восстановите обе пары ключей этого кошелька." };
    return { address: committedPaymentRid(keys.ed25519Pub, keys.mlDsaPk), domain: pin };
}

// Recheck the confirmed account and the network after asynchronous RPC reads.
export function signPinnedPayment(head, pin, keys, fields, confirmedDomain) {
    const policy = protectedAccount(head, pin, keys);
    if (policy.error || pin !== confirmedDomain || fields.from !== policy.address)
        throw new Error(policy.error ?? "Счёт или сеть изменились. Подтвердите перевод заново.");
    if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && !isBoundPaymentRid(fields.to, pin))
        throw new Error("В этой сети получателю нужен адрес lrbpq2.");
    if (head.one_use_payment_addresses === false && fields.to.startsWith(oncePrefix))
        throw new Error("Разовые адреса ещё не активированы в этой сети.");
    if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1" &&
        ![0n, 783n].includes(asU64(fields.fee ?? 0)))
        throw new Error("Для этой тестовой сети доступна только стандартная комиссия.");
    const body = signCommittedPayment({
        from: fields.from, to: fields.to, amount: fields.amount, nonce: fields.nonce,
        fee: fields.fee, networkDomain: pin, ed25519Seed: keys.ed25519Seed,
        mlDsaPk: keys.mlDsaPk, mlDsaSk: keys.mlDsaSk,
    });
    checkSignedPayment(body, fields, pin);
    return body;
}

// Node-reported finality. This is not a client-side BFT certificate check.
export function paymentReceipt(txid, domain, receipt, head) {
    const unknown = { state: "unknown", terminal: false };
    if (typeof txid !== "string" || !/^[0-9a-f]{64}$/.test(txid) ||
        typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain) ||
        receipt?.txid !== txid || head?.payment_network_domain !== domain ||
        head.committed_payment_addresses !== true || !matchesRelease(head, domain)) return unknown;
    if (["expired", "rejected"].includes(receipt.status))
        return { state: receipt.status, terminal: true };
    if (["accepted", "pending"].includes(receipt.status))
        return { state: "pending", terminal: false };
    if (!Number.isSafeInteger(receipt.height) || receipt.height <= 0 ||
        !Number.isSafeInteger(head.height) || head.height < receipt.height) return unknown;
    if (receipt.status === "included") return { state: "included", terminal: false };
    if (receipt.status === "finalized" && Number.isSafeInteger(head.finalized) &&
        head.finalized >= receipt.height && head.finalized <= head.height)
        return { state: "finalized", height: receipt.height, terminal: true };
    return unknown;
}

// Only the locally computed TXID may select a receipt. A node status can
// locate the certificate, but cannot supply the release pin or prove finality.
export async function readPaymentStatus(chain, ticket, current) {
    const { id, domain } = ticket;
    const valid = () => current() && chain.paymentNetworkDomain === domain;
    const unknown = { state: "unknown", terminal: false };
    try {
        if (!valid()) return unknown;
        const receipt = await chain.txStatus(id);
        if (!valid()) return unknown;
        const head = await chain.head();
        if (!valid()) return unknown;
        const status = paymentReceipt(id, domain, receipt, head);
        if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1" || status.state !== "finalized") return status;
        const record = await chain.finality(id).catch(() => null);
        if (!valid()) return unknown;
        if (!record) return { ...status, state: "unchecked", terminal: false };
        const checked = checkReleaseReceipt(record, id, status.height, domain);
        return checked.verified && checked.from === ticket.from && checked.to === ticket.to &&
            checked.amount === ticket.amount && (ticket.nonce === undefined || checked.nonce === ticket.nonce)
            ? { ...status, state: "verified", count: checked.voters.length }
            : { ...status, state: "mismatch" };
    } catch { return unknown; }
}

// Used only after a signed payment was handed to the transport. This is
// permission to read the status of our ID, never permission to send again.
export function paymentOutcomeUnknown(error) {
    if (error?.refused === true) return false;
    const code = error?.status;
    return !Number.isInteger(code) || code < 400 || code === 408 || code >= 500;
}

// Only local copy for known issue codes. A response may contain addresses,
// a proposed network domain or arbitrary text. None belongs in a notice.
const issueHints = {
    from_address: "Проверьте полный адрес отправителя lrbpq2_.",
    to_address: "Сверьте с получателем полный адрес lrbpq2_.",
    address_checksum: "Проверьте контрольную сумму адресов lrbpq2_.",
    same_address: "Адреса отправителя и получателя должны различаться.",
    amount: "Укажите положительную сумму в LGN с точностью до 6 знаков после запятой. В запросе сумма передаётся целым числом микроединиц.",
    nonce: "Проверьте историю и обновите счёт. Кошелёк определяет номер перевода (nonce) по данным счёта.",
    fee: "Укажите комиссию (fee) 0 или 783. В обоих случаях спишется 783 микро-LGN сверх суммы.",
    memo: "В открытом переводе поле memo должно быть null.",
    fields: "Уберите лишние поля из запроса.",
    json: "Нужен один полный объект JSON в кодировке UTF-8.",
    ed_pk_hex: "Проверьте ed_pk_hex (64 шестнадцатеричных знака).",
    sig_hex: "Проверьте sig_hex (128 шестнадцатеричных знаков).",
    pq_pk_hex: "Проверьте pq_pk_hex (3904 шестнадцатеричных знака).",
    pq_sig_hex: "Проверьте pq_sig_hex (6618 шестнадцатеричных знаков).",
    payload: "Проверьте дополнительные данные перевода (payload).",
    stealth_meta: "Проверьте формат дополнительных данных stealth_meta.",
    format: "Проверьте формат запроса, соответствие ключей отправителю и обе подписи.",
};

// Testnet D only, after dispatch. A refusal never supplies a replacement
// domain or transaction ID. An uncertain reply allows only receipt reads.
export function paymentFailure(error, once) {
    const body = error?.body;
    if (error?.status === 409) {
        return { check: null, message: body?.error === "wrong_network"
            ? "Перевод отклонён (409). Идентификатор сети не совпадает. Проверьте, что кошелёк подключён к нужной тестовой сети."
            : "Перевод отклонён из-за конфликта (409). Проверьте историю переводов и обновите счёт." };
    }
    if (error?.status === 422 || (error?.status === 400 && body?.error === "invalid_payment")) {
        const issues = body?.error === "invalid_payment" && body.ok === false &&
            body.txid === null && Array.isArray(body.issues) ? body.issues : [];
        const hints = Object.entries(issueHints).filter(([code]) => issues.includes(code)).map(([, text]) => text);
        return { check: null, message: `Перевод отклонён (${error.status}). ` +
            (hints.join(" ") || "Точная причина неизвестна. Сверьте данные перевода и версию кошелька.") };
    }
    if (once) {
        return { check: "blocks", message: "Нет подтверждения приёма. Идёт проверка по блокам. Не повторяйте перевод." };
    }
    if (paymentOutcomeUnknown(error)) {
        return { check: "txid", message: error?.wrongId
            ? "Идентификатор ответа не совпал. Проверяем локальный TXID. Не повторяйте перевод."
            : "Нет подтверждения приёма. Идёт проверка по TXID. Не повторяйте перевод." };
    }
    return { check: null, message: "Перевод отклонён. Проверьте историю переводов и обновите счёт." };
}

// Use the same release profile as ordinary payments. In particular a matching
// domain alone is insufficient if an archived operation is resumed on another chain.
export function poolProfileMatches(chain, head, domain) {
    if (typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain) ||
        chain?.paymentNetworkDomain !== domain || head?.payment_network_domain !== domain) return false;
    if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1") return true;
    const url = import.meta.env.VITE_BOUND_PAYMENT_RPC_URL;
    return typeof url === "string" && url.length > 0 && chain.baseUrl === url &&
        head.committed_payment_addresses === true && matchesRelease(head, domain);
}

// New proofs must still match the advertised format after proving. A retry
// sends its saved bytes unchanged so the node can apply the v1 shield grace.
export async function confirmPoolRoute(chain, domain, format) {
    if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1") return;
    if (domain !== import.meta.env.VITE_BOUND_PAYMENT_DOMAIN ||
        chain?.baseUrl !== import.meta.env.VITE_BOUND_PAYMENT_RPC_URL ||
        chain?.paymentNetworkDomain !== domain)
        throw new Error("Сеть операции не подтверждена. Обновите данные Testnet.");
    const head = await chain.head();
    if (!poolProfileMatches(chain, head, domain) || (format !== undefined && stateFormat(head.shielded) !== format))
        throw new Error("Сеть операции не подтверждена. Обновите данные Testnet.");
}
