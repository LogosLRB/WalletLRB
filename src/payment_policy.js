import { PQ_PK_BYTES, PQ_SK_BYTES } from "./crypto/constants.js";
import { committedPaymentRid, signCommittedPayment } from "./tx.js";

const sized = (v, n) => v instanceof Uint8Array && v.length === n;

// The pin comes from the build for this RPC URL. Never take it from /head.
export function protectedAccount(head, pin, keys) {
    if (head?.committed_payment_addresses !== true)
        return { error: "Узел пока не подтвердил поддержку lrbpq2." };
    if (typeof pin !== "string" || !/^[0-9a-f]{64}$/.test(pin) || head.payment_network_domain !== pin)
        return { error: "Сеть не сверена. Для lrbpq2 нужен узел с закреплённым идентификатором сети." };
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
    return signCommittedPayment({
        from: fields.from, to: fields.to, amount: fields.amount, nonce: fields.nonce,
        fee: fields.fee, networkDomain: pin, ed25519Seed: keys.ed25519Seed,
        mlDsaPk: keys.mlDsaPk, mlDsaSk: keys.mlDsaSk,
    });
}

// Node-reported finality. This is not a client-side BFT certificate check.
export function paymentReceipt(txid, domain, receipt, head) {
    const unknown = { state: "unknown", terminal: false };
    if (typeof txid !== "string" || !/^[0-9a-f]{64}$/.test(txid) ||
        typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain) ||
        receipt?.txid !== txid || head?.payment_network_domain !== domain ||
        head.committed_payment_addresses !== true) return unknown;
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
