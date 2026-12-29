// The next-height format comes from the pinned pool route. A fee alone never
// opts into v2. Historical state responses may omit the v1 format.
export const V1 = "shielded50-v1", V2 = "shielded51-v2";
export const FEE50 = 783, FEE51 = 7830;
export const supportedFormat = format => format === V1 || format === V2;
export const formatFee = format => format === V1 ? FEE50 : format === V2 ? FEE51 : null;
export const stateFormat = state => state?.format === undefined ? V1 : state.format;

/** Upper bound for a fee announced by the network (1 LGN); anything else is not a valid state. */
export const MAX_FEE50 = 1_000_000;
export const lgn50 = micro => (micro / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "").replace(".", ",") + " LGN";
/** The fee per shielded operation announced in the network's shielded state, or null when it is not valid. */
export function fee50(state) {
    const f = state?.fee;
    return Number.isSafeInteger(f) && f > 0 && f <= MAX_FEE50 ? f : null;
}
/** null when this wallet can build operations for the view's fee, else the reason in plain words. */
export function buildable50(view) {
    const state = view?.state ?? view;
    const f = fee50(state), format = stateFormat(state);
    if (!supportedFormat(format) || (view?.format !== undefined && format !== view.format) ||
        (view?.state && view.fee !== undefined && view.fee !== f))
        return "Формат или комиссия анонимных операций изменились. Обновите данные.";
    if (f === null) return "Сеть не сообщила комиссию анонимных операций. Обновите страницу и повторите.";
    return f === formatFee(format) ? null : `Сеть изменила комиссию анонимной операции на ${lgn50(f)}, а эта версия кошелька ` +
        `строит операции с комиссией ${lgn50(formatFee(format))}. Анонимный баланс виден, но отправка недоступна до обновления кошелька.`;
}

export function checkProverBalance({ format = V1, pub_in, pub_out, spends, outs }) {
    const fee = formatFee(format);
    if (!fee || !Array.isArray(spends) || spends.length !== 2 || !Array.isArray(outs) || outs.length !== 2)
        throw new Error("Недопустимый формат операции или число входов и выходов.");
    const inputs = [pub_in, spends[0]?.value, spends[1]?.value];
    const outputs = [pub_out, outs[0]?.value, outs[1]?.value];
    // Three 48-bit amounts plus the fee fit exactly in a JS safe integer.
    if (![...inputs, ...outputs].every(n => Number.isSafeInteger(n) && n >= 0 && n < 2 ** 48))
        throw Object.assign(new RangeError("Сумма выходит за допустимые границы. Операция не отправлена."),
            { code: "amount_out_of_range" });
    const sum = values => values.reduce((a, b) => a + b, 0);
    if (sum(inputs) !== sum(outputs) + fee || (pub_in && pub_out))
        throw new Error("Суммы входов и выходов не совпадают с учётом комиссии. Операция не отправлена.");
}

export function checkProverFormat(op, format = V1) {
    if (!supportedFormat(format) || !op || op.fee !== formatFee(format) ||
        (format === V1 ? Object.hasOwn(op, "format") : op.format !== V2))
        throw new Error("Модуль доказательств вернул неверный формат или комиссию. Операция не отправлена.");
}

// The caller has checked the exact genesis bytes against the release domain.
// Never derive historical limits from today's head or the outer proof label.
export const MAX_ROUND_BYTES = 1024 * 1024;
// Matches Profile::domain_preimage in the round service. The pinned hash
// authenticates these bytes, including the schedule and the normalized domain.
export function isRoundGenesis(profile) {
    const [tag, , allocation] = profile;
    const protocol = allocation?.protocol;
    if (tag === "LOGOS/TESTNET21/GENESIS/v1") return protocol === undefined;
    return tag === "LOGOS/TESTNET21/GENESIS/v2" && protocol?.version === 3 &&
        protocol.payment_domain === "00".repeat(32) && protocol.pq_required_from === 1 &&
        protocol.committed_address_from === 1;
}

export function roundRules(profile, height) {
    const protocol = profile[2].protocol, batch = profile[8];
    const from = protocol?.shielded_v2_from;
    if (!Number.isSafeInteger(batch) || batch < 1 || batch > 16 ||
        (protocol !== undefined && ![1, 2, 3].includes(protocol?.version)) ||
        (from !== undefined && (protocol.version !== 3 || !Number.isSafeInteger(from) || from <= 0)))
        throw new Error("Invalid round profile");
    const active = from !== undefined && height >= from;
    return {
        format: active ? V2 : V1,
        grace: active && height - from < 6765,
        batch: active ? 32 : batch,
        bytes: active ? MAX_ROUND_BYTES : 512 * 1024,
    };
}
