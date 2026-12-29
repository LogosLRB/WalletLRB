// Outbound data boundary, not a second proof verifier. Mirrors wire::Op.
// A local receipt, sender metadata, cleartext memo or keys must never be
// forwarded as part of a pool operation, even if the node would reject it.
import { V1, V2, formatFee } from "./shielded_format.js";
import { isCommittedPaymentRid } from "./tx.js";

const fields = new Set(["anchor", "nf", "cm", "pub_in", "pub_out", "fee", "enc", "proof", "recipient", "format"]);
function check(ok) {
    if (!ok) throw new TypeError("Лишние или недопустимые поля операции пула. Данные не отправлены.");
}
function digest(x) {
    check(typeof x === "string" && /^[0-9a-f]{64}$/.test(x));
    return x;
}
function binary(x, max, exact = false) {
    check(typeof x === "string" && x.length > 0 && x.length <= Math.ceil(max / 3) * 4);
    let bytes;
    try { bytes = atob(x); } catch { check(false); }
    check((exact ? bytes.length === max : bytes.length <= max) && btoa(bytes) === x);
    return x;
}
function pair(values, validate) {
    check(Array.isArray(values) && values.length === 2);
    return [validate(values[0]), validate(values[1])];
}
export function shieldedWire(op) {
    check(op && Object.getPrototypeOf(op) === Object.prototype);
    for (const key of Reflect.ownKeys(op)) {
        const d = Object.getOwnPropertyDescriptor(op, key);
        check(fields.has(key) && d?.enumerable && Object.hasOwn(d, "value"));
    }
    const { anchor, nf, cm, pub_in, pub_out, fee, recipient, enc, proof, format } = op;
    const tagged = Object.hasOwn(op, "format");
    check(!tagged || format === V2);
    check(fee === formatFee(tagged ? V2 : V1));
    for (const amount of [pub_in, pub_out]) check(Number.isSafeInteger(amount) && amount >= 0 && amount < 2 ** 48);
    check(pub_out ? pub_in === 0 && isCommittedPaymentRid(recipient) : !Object.hasOwn(op, "recipient"));
    const out = {
        ...(tagged ? { format } : {}), anchor: digest(anchor),
        nf: pair(nf, digest), cm: pair(cm, digest), pub_in, pub_out, fee,
        ...(pub_out ? { recipient } : {}),
        enc: pair(enc, v => binary(v, 1228, true)),
        proof: binary(proof, tagged ? 280000 : 180000),
    };
    check(out.nf[0] !== out.nf[1] && out.cm[0] !== out.cm[1]);
    return out;
}
