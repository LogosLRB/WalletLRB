import { asU64 } from "./uint.js";

// LGN transfer fee tiers — v559 parity.
//
// v559 emits these three exact priorities from its fee-tier radio
// picker. The node's accept-band is wider, but v559 has shipped only
// these three to every user since 20260427 — keeping them frozen so
// the v560 wallet produces identical wire bytes for identical inputs.
//
// Numbers are in micro-LGN (1 LGN = 1_000_000 micro-LGN).

/** Base fee — applies when fee=0 is sent (effective debit includes 783 without changing the signed fee). */
export const FEE_STANDARD = 783;

/** Fast tier — ~5x base, gets included a slot or two earlier on a busy chain. */
export const FEE_FAST = 3915;

/** Express tier — 15x base, jumps ahead of fast-tier traffic. */
export const FEE_EXPRESS = 11745;

/**
 * Ordered list of tiers for the UI picker. Labels are Russian per
 * v559 strings; emoji is the v559 convention.
 */
export const FEE_TIERS = Object.freeze([
    Object.freeze({ id: "standard", label: "🐢 Обычная (783 µLGN)",      micro: FEE_STANDARD }),
    Object.freeze({ id: "fast",     label: "⚡ Быстрая (3 915 µLGN)",     micro: FEE_FAST }),
    Object.freeze({ id: "express",  label: "🚀 Экспресс (11 745 µLGN)",  micro: FEE_EXPRESS }),
]);

/** Default tier on a fresh Send screen. */
export const DEFAULT_FEE_TIER = "standard";

/**
 * Resolve a tier id to its micro-LGN amount. Throws on unknown id —
 * the Send screen owns the only call site, so an unknown id is a
 * programming error, not user input.
 */
export function feeForTier(tier) {
    const found = FEE_TIERS.find((t) => t.id === tier);
    if (!found) {
        throw new Error(`fees: unknown tier id "${tier}"`);
    }
    return found.micro;
}


/** Wire fee 0 and positive fees below the floor reserve the same base fee. */
export function transferDebit(amount, wireFee) {
    const value = asU64(amount);
    const requested = asU64(wireFee);
    const fee = requested < BigInt(FEE_STANDARD) ? BigInt(FEE_STANDARD) : requested;
    return { fee, total: value + fee };
}

export function deferredFeeFromRefusal(body) {
    if (body?.ok !== false && body?.accepted !== false) return null;
    const match = /^deferred minimum signed fee ([1-9]\d{0,19}) microLGN$/.exec(body?.info ?? "");
    if (!match) return null;
    try {
        const fee = asU64(match[1]);
        return fee >= BigInt(FEE_STANDARD) ? fee : null;
    } catch {
        return null;
    }
}

/** Most that can be sent after reserving the effective network fee. */
export function transferableBalance(balance, wireFee) {
    const funds = asU64(balance);
    const { fee } = transferDebit(0n, wireFee);
    return funds > fee ? funds - fee : 0n;
}
