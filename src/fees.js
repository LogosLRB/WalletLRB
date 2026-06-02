// LGN transfer fee tiers — v559 parity.
//
// v559 emits these three exact priorities from its fee-tier radio
// picker. The node's accept-band is wider, but v559 has shipped only
// these three to every user since 20260427 — keeping them frozen so
// the v560 wallet produces identical wire bytes for identical inputs.
//
// Numbers are in micro-LGN (1 LGN = 1_000_000 micro-LGN).

/** Base fee — applies when fee=0 is sent (server auto-fills 783). */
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
