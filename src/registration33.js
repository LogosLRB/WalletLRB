// Public Testnet D registration. A registration never authorizes a transfer.
import { bytesToHex } from "@noble/hashes/utils";
import { sign as signEd } from "./crypto/ed25519.js";
import { sign as signML } from "./crypto/ml_dsa.js";
import { committedPaymentRid } from "./tx.js";

import { campaign, micro, limit, registrationMessage } from "./grant_message.js";
import { verifyRegistration33 } from "./round_finality.js";
export function activeRegistration(head) {
    const d = head?.distribution;
    return head?.testnet === true && head.synthetic_only === true &&
        head.threshold === 3 && head.burned === 0 &&
        Array.isArray(head.operations) && head.operations.length === 2 &&
        head.operations[0] === "hybrid_payment" && head.operations[1] === "test_registration33" &&
        d?.campaign === campaign && d.micro === micro && d.limit === limit &&
        Number.isSafeInteger(d.issued) && d.issued >= 0 && d.issued <= limit &&
        head.supply === 40_010_000_000 + d.issued * micro &&
        Number.isSafeInteger(head.height) && head.height > 0 &&
        head.height === head.finalized && head.height === head.signed_blocks;
}

export function signRegistration(head, domain, keys) {
    if (!activeRegistration(head) || head.payment_network_domain !== domain ||
        !/^[0-9a-f]{64}$/.test(domain) || head.committed_payment_addresses !== true)
        throw new Error("Сеть для выдачи тестовых LGN не подтверждена.");
    const rid = committedPaymentRid(keys.ed25519Pub, keys.mlDsaPk);
    const message = registrationMessage(domain, rid);
    return { rid, domain, campaign, ed: bytesToHex(keys.ed25519Pub), ml: bytesToHex(keys.mlDsaPk),
        sig: bytesToHex(signEd(message, keys.ed25519Seed)), pq: bytesToHex(signML(message, keys.mlDsaSk)) };
}

// Called only after protectedAccount has checked the pinned network and the current session.
// Keep retries idempotent even if the user closed the app before the node responded.
export async function registerNewAccount(chain, session, head, policy) {
    if (!session.autoGrant33) return null;
    if (!activeRegistration(head))
        return { text: "Сеть ещё не открыла выдачу тестовых LGN.", wait: true };
    const previous = session.grant33;
    if (previous?.domain === policy.domain && previous.rid === policy.address &&
        (!previous.height || previous.height <= head.finalized)) return previous;
    const claim = signRegistration(head, policy.domain, session.secrets);
    if (claim.rid !== policy.address) throw new Error("Счёт изменился.");
    const pending = { text: "Заявка на 100 тестовых LGN ожидает подтверждения сети.", wait: true };
    let receipt;
    try {
        receipt = await chain.register33(claim);
    } catch (e) {
        if (e?.status === 409 && ["full", "ineligible"].includes(e.body?.status)) {
            const text = e.body.status === "full" ? "Все 500 выдач завершены." :
                "Автоматическая выдача доступна только новому счёту.";
            return session.grant33 = { text, rid: claim.rid, domain: policy.domain };
        }
        return { text: "Не удалось проверить выдачу. Кошелёк повторит запрос.", wait: true };
    }
    if (receipt?.status !== "confirmed" || receipt.micro !== micro ||
        !Number.isSafeInteger(receipt.height) || receipt.height < 1 ||
        receipt.height > head.finalized || head.distribution.issued < 1) return pending;
    let proof;
    try { proof = await chain.registrationProof33(receipt.height); }
    catch { return pending; }
    const result = verifyRegistration33(proof, { domain: policy.domain,
        chain: import.meta.env?.VITE_BOUND_PAYMENT_CHAIN_ID, rid: claim.rid, height: receipt.height });
    if (!result.verified) return { text: "Нельзя подтвердить подписи выдачи. Повторим проверку.", wait: true };
    return session.grant33 = { text: "Подписи проверены. Выдача 100 тестовых LGN в блоке " + receipt.height + ".",
        rid: claim.rid, domain: policy.domain, height: receipt.height };
}
