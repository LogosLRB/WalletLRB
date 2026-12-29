// Network-bound one-use payment addresses. The owner's root keys are never
// published: receipt51 derives one Ed25519 + ML-DSA-65 pair per local index
// through account27 and publishes only the lrbpq2_once_ address derived from
// that pair. The verifier needs only the address, the one-time public keys and
// the two signatures.
import { account27, dispose27, reserve27, restoreIssued27 } from "./stealth27.js";
import { FEE_STANDARD } from "./fees.js";
import { isBoundPaymentRid, signCommittedPayment } from "./tx.js";
import { address51, readReceipt51, validDomain } from "./address51.js";
export { address51, readReceipt51, isReceipt51 } from "./address51.js";

function check(ok) {
    if (!ok) throw Error("Проверьте сеть и разовый адрес.");
}

export function receipt51(root, domain, index) {
    const keys = account27(root, domain, index);
    try {
        return address51(keys.ed25519Pub, keys.mlDsaPk, domain);
    } finally {
        dispose27(keys);
    }
}

export async function issue51(root, domain, after = 0, current = () => true) {
    check(validDomain(domain));
    check(current());
    const index = await reserve27(root, domain, after);
    check(current());
    return { address: receipt51(root, domain, index), index };
}

export async function* receiptRange51(root, domain, first, last, current) {
    check(validDomain(domain) && Number.isSafeInteger(first) && first > 0 &&
          Number.isSafeInteger(last) && last >= first && last <= 0x7fffffff &&
          last - first < 64);
    for (let i = first; i <= last; i++) {
        check(current());
        yield { index: i, address: receipt51(root, domain, i) };
        if (i < last && (i - first) % 4 === 3) await new Promise(resolve => setTimeout(resolve, 0));
    }
}

// Recovery scans local indices; the address itself carries no index or last
// issued number, so the backup must supply the range and the high-water mark.
export async function recover51(root, domain, address, { first, through, last = through, current = () => true }) {
    check(validDomain(domain));
    readReceipt51(address, domain);
    check(Number.isSafeInteger(through) && through <= 0x7fffffff && through >= last);
    let index = null;
    for await (const candidate of receiptRange51(root, domain, first, last, current)) {
        if (candidate.address === address) {
            index = candidate.index;
            break;
        }
    }
    check(current());
    if (index === null) throw Error("Адрес не найден в выбранном диапазоне номеров.");
    const lastIssued = await restoreIssued27(root, domain, through);
    check(current());
    return { address, index, lastIssued };
}

export function debit51(root, domain, index, fields) {
    const { from, to, amount, nonce, fee } = fields;
    check(validDomain(domain));
    readReceipt51(from, domain);
    check(isBoundPaymentRid(to, domain));
    check(from !== to && Number.isSafeInteger(amount) && amount > 0 &&
          Number.isSafeInteger(nonce) && nonce > 0 && fee === FEE_STANDARD);
    const k = account27(root, domain, index);
    try {
        return signCommittedPayment({
            from, to, amount, nonce, fee, networkDomain: domain,
            ed25519Seed: k.ed25519Seed, mlDsaPk: k.mlDsaPk, mlDsaSk: k.mlDsaSk,
        });
    } finally {
        dispose27(k);
    }
}
