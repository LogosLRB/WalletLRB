// Public Testnet D registration. A registration never authorizes a transfer.
import { bytesToHex } from "@noble/hashes/utils";
import { sign as signEd } from "./crypto/ed25519.js";
import { sign as signML } from "./crypto/ml_dsa.js";
import { committedPaymentRid } from "./tx.js";

import { campaign, micro, limit, registrationMessage } from "./grant_message.js";
import { asU64 } from "./uint.js";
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

const full = { text: "Все 500 выдач завершены." };
const ineligible = { text: "Выдача доступна только новому счёту." };
const inactive = { text: "Сеть ещё не открыла выдачу тестовых LGN.", wait: true };
const pending = { text: "Заявка на 100 тестовых LGN ожидает подтверждения сети.", wait: true };

// The RPC validates the account and both integers. A zero balance alone is insufficient.
export function registrationOffer(head, balance, policy) {
    if (!policy?.address || !policy.domain || head?.payment_network_domain !== policy.domain ||
        head.committed_payment_addresses !== true || balance?.rid !== policy.address ||
        asU64(balance.balance) !== 0n || asU64(balance.nonce) !== 0n) return null;
    if (!activeRegistration(head)) return inactive;
    if (head.distribution.issued >= limit) return full;
    return { request: true, text: "При запросе адрес и открытые ключи станут публичными. " +
        "На один новый адрес доступна одна выдача. Тестовые LGN не имеют денежной стоимости." };
}

function unavailable(stage, error) {
    // Never render untrusted server messages or raw request data.
    const code = error?.status;
    const http = Number.isInteger(code) && code >= 400 && code <= 599;
    const reason = http ? "HTTP " + code : "проверьте соединение";
    const wait = !http || code >= 500 || code === 408 || code === 429;
    return { text: stage + " (" + reason + ")." + (wait ? " Кошелёк повторит запрос." : ""),
        wait, retry: true };
}

// Navigating between dashboard and receive must not submit in parallel.
const submissions = new WeakMap();
function submit(chain, session, head, policy, manual) {
    const running = submissions.get(session);
    if (running) {
        if (running.chain !== chain || running.rid !== policy.address || running.domain !== policy.domain)
            throw new Error("Счёт изменился.");
        return running.promise;
    }
    const claim = signRegistration(head, policy.domain, session.secrets);
    if (claim.rid !== policy.address) throw new Error("Счёт изменился.");
    if (manual) manual.sent = true;
    const promise = chain.register33(claim).finally(() => submissions.delete(session));
    submissions.set(session, { promise, chain, rid: claim.rid, domain: policy.domain });
    return promise;
}

// Called after protectedAccount has checked the pinned network. Manual consent is
// bound to the unlocked session and this exact account. It is never persisted.
export async function registerNewAccount(chain, session, head, policy, current) {
    const manual = session.requestGrant33;
    if (!session.autoGrant33 && !(manual && manual.domain === policy.domain && manual.rid === policy.address))
        return null;
    if (!current() || session.locked) return null;
    if (!activeRegistration(head)) return inactive;
    const previous = session.grant33;
    if (previous?.domain === policy.domain && previous.rid === policy.address &&
        (!previous.height || previous.height <= head.finalized)) return previous;
    if (manual && !manual.sent) {
        const balance = await chain.balance(policy.address);
        if (!current() || session.locked) return null;
        const offer = registrationOffer(head, balance, policy);
        if (!offer?.request) return offer || ineligible;
    }
    let receipt;
    try {
        receipt = await submit(chain, session, head, policy, manual);
    } catch (e) {
        if (!current() || session.locked) return null;
        if (e?.status === 409 && ["full", "ineligible"].includes(e.body?.status)) {
            return session.grant33 = { ...(e.body.status === "full" ? full : ineligible),
                rid: policy.address, domain: policy.domain };
        }
        return unavailable("Не удалось отправить заявку", e);
    }
    if (!current() || session.locked) return null;
    if (receipt?.status === "pending") return pending;
    if (receipt?.status !== "confirmed" || receipt.micro !== micro ||
        !Number.isSafeInteger(receipt.height) || receipt.height < 1)
        return { text: "Сеть не подтвердила параметры выдачи.", retry: true };
    if (receipt.height > head.finalized || head.distribution.issued < 1) return pending;
    let proof;
    try { proof = await chain.registrationProof33(receipt.height); }
    catch (e) { return unavailable("Не удалось получить подтверждение выдачи", e); }
    if (!current() || session.locked) return null;
    const result = verifyRegistration33(proof, { domain: policy.domain,
        chain: import.meta.env?.VITE_BOUND_PAYMENT_CHAIN_ID, rid: policy.address, height: receipt.height });
    if (!result.verified)
        return { text: "Нельзя подтвердить подписи выдачи. Повторим проверку.", wait: true, retry: true };
    return session.grant33 = { text: "Подписи проверены. Выдача 100 тестовых LGN в блоке " + receipt.height + ".",
        rid: policy.address, domain: policy.domain, height: receipt.height };
}
