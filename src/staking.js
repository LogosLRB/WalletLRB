import { asU64, asJsonU64 } from "./uint.js";
// Staking module — Sprint S3 port of v559 modules/staking.js.
//
// Five chain endpoints (all Ed25519-only at the chain layer —
// `verify_stake_sig_unified` in lrb_core/src/staking_gate/constants.rs explicitly
// has no PQ check, so we never produce an ML-DSA sig here even when
// the keystore exposes one):
//
//   POST /stake/delegate    — open or grow a position
//   POST /stake/undelegate  — begin cooldown
//   POST /stake/claim       — collect cooled-down balance
//   POST /stake/harvest     — pull rewards, keep position
//   GET  /stake/my/:rid     — read state (handled in rpc.js)
//
// Canonical bytes — v2 (replay-protected):
//
//   msg_str = "LOGOS:STAKE:v2|" + action + "|" + rid + "|" +
//             validator + "|" + amount_decimal + "|" +
//             stake_nonce_decimal
//   hash    = SHA-256(utf8(msg_str))
//   sig     = Ed25519_sign(hash, ed25519Seed)        → 64-byte hex
//
// `action ∈ {"delegate","undelegate","claim","harvest"}` — included
// in the canonical so a delegate-signature cannot be replayed as an
// undelegate by an attacker who intercepts the body.
//
// `stake_nonce` MUST be (current_committed_nonce + 1) per
// `/stake/nonce/:rid` response. The chain enforces a CAS-style update
// on the sled tree key so two parallel signs against the same nonce
// either both commit (impossible — the second loses the CAS) or one
// is rejected as `stake_nonce_race`. The wallet refetches the nonce
// just-before every sign, eliminating the client-side counter-drift
// surface entirely.
//
// `amount` (decimal, no separators) lives in the canonical for ALL
// four actions, even where the chain ignores it semantically
// (claim/harvest) — keeping the field in the message means the sig
// still binds it, so an attacker cannot swap a 0-amount claim for a
// large-amount one against the same nonce.

import { sha256 } from "@noble/hashes/sha2";
import bs58 from "bs58";

import { sign as edSign } from "./crypto/ed25519.js";

// ─── public constants ───────────────────────────────────────────

/** Valid action names; the chain handler rejects anything else. */
export const STAKE_ACTIONS = Object.freeze(["delegate", "undelegate", "claim", "harvest"]);

/**
 * Blocks of cooldown between `undelegate` and `claim`. Mirrors
 * `UNSTAKE_COOLDOWN_BLOCKS` in lrb_core/src/staking_gate/constants.rs. Used by
 * the UI to render the unlock-block hint per delegation.
 */
export const STAKE_COOLDOWN_BLOCKS = 6765;

/** Wire sig version. v2 = replay-protected (action + stake_nonce). */
export const STAKE_SIG_VERSION = "v2";

// ─── typed errors ───────────────────────────────────────────────

export class StakeError extends Error {
    constructor(message, kind, cause) {
        super(message);
        this.name = "StakeError";
        this.kind = kind;
        if (cause !== undefined) this.cause = cause;
    }
}

export class StakeBadValidator extends StakeError {
    constructor(message) {
        super(message, "bad_validator");
        this.name = "StakeBadValidator";
    }
}

export class StakeBadSignature extends StakeError {
    constructor(message, cause) {
        super(message, "bad_signature", cause);
        this.name = "StakeBadSignature";
    }
}

export class StakeNonceConflict extends StakeError {
    constructor(message, cause) {
        super(message, "nonce_conflict", cause);
        this.name = "StakeNonceConflict";
    }
}

// ─── canonical bytes ────────────────────────────────────────────

/**
 * Build the v2 canonical hash for a stake action. Returns a 32-byte
 * `Uint8Array` (SHA-256 of the UTF-8 message string).
 *
 * The message string is `"LOGOS:STAKE:v2|{action}|{rid}|{validator}|
 * {amount}|{stake_nonce}"`. All four numeric/text fields are
 * decimal-rendered without padding; this matches the chain's
 * `format!("LOGOS:STAKE:v2|{}|{}|{}|{}|{}", action, rid, validator,
 * amount, stake_nonce)` byte-for-byte (Rust `Display::fmt` for u64
 * produces no leading zeros).
 *
 * @param {object} args
 * @param {"delegate"|"undelegate"|"claim"|"harvest"} args.action
 * @param {string} args.rid              base58 sender RID
 * @param {string} args.validator        base58 validator RID
 * @param {bigint|number} args.amount    micro-LGN, may be 0
 * @param {bigint|number} args.stake_nonce  next-nonce from /stake/nonce
 * @returns {Uint8Array} 32-byte SHA-256 digest
 */
export function stakeCanonicalV2({ action, rid, validator, amount, stake_nonce }) {
    if (!STAKE_ACTIONS.includes(action)) {
        throw new TypeError(`stakeCanonicalV2: bad action "${action}"`);
    }
    if (typeof rid !== "string" || rid.length === 0) {
        throw new TypeError("stakeCanonicalV2: rid required");
    }
    if (typeof validator !== "string" || validator.length === 0) {
        throw new TypeError("stakeCanonicalV2: validator required");
    }
    const amountDecimal = asU64(amount ?? 0).toString();
    const nonceDecimal = asU64(stake_nonce ?? 0).toString();
    const msg = `LOGOS:STAKE:v2|${action}|${rid}|${validator}|${amountDecimal}|${nonceDecimal}`;
    return sha256(new TextEncoder().encode(msg));
}

/**
 * Sign a stake action with the given 32-byte Ed25519 seed.
 * Returns the signature as 128-char hex (64 bytes).
 */
export function signStakeAction(args, ed25519Seed) {
    if (!(ed25519Seed instanceof Uint8Array) || ed25519Seed.length !== 32) {
        throw new TypeError("signStakeAction: ed25519Seed must be Uint8Array(32)");
    }
    const hash = stakeCanonicalV2(args);
    const sig = edSign(hash, ed25519Seed);
    return bytesToHex(sig);
}

// ─── validator validation ───────────────────────────────────────

/**
 * Throws `StakeBadValidator` unless `validator` is a base58 string
 * whose decoding is exactly 32 bytes (the chain's
 * `bs58::decode(&body.validator).into_vec()` length check).
 */
export function validateValidatorRid(validator) {
    if (typeof validator !== "string" || validator.length === 0) {
        throw new StakeBadValidator("validator required");
    }
    let bytes;
    try {
        bytes = bs58.decode(validator);
    } catch (e) {
        throw new StakeBadValidator(`validator not base58: ${e?.message ?? e}`);
    }
    if (bytes.length !== 32) {
        throw new StakeBadValidator(
            `validator decoded to ${bytes.length} bytes, want 32`,
        );
    }
}

// ─── high-level helpers ─────────────────────────────────────────

/**
 * Shared submit path: validate validator → fetch fresh stake_nonce →
 * sign → POST → unwrap. Used by all four action helpers.
 *
 * Returns whatever the chain endpoint returns (`{ok, ...}`); throws
 * `StakeError` subclasses on validation, sign, or network failure.
 *
 * NOTE on amount semantics: the chain treats `amount` as required-and-
 * positive for `delegate` and ignores it for the other three. We pass
 * `amount` straight through (caller responsibility); the action helpers
 * below codify each variant's amount semantics.
 */
async function submitStakeAction(chain, session, { action, validator, amount }) {
    const wireAmount = asJsonU64(amount ?? 0);
    validateValidatorRid(validator);
    const rid = sessionRid(session);
    const nonceResp = await chain.stakeNonce(rid);
    const stake_nonce = asJsonU64(nonceResp?.next ?? 0);
    if (!Number.isFinite(stake_nonce) || stake_nonce <= 0) {
        throw new StakeError(
            `stakeNonce returned bad next=${nonceResp?.next}`,
            "bad_nonce_response",
        );
    }
    const sig_hex = signStakeAction(
        { action, rid, validator, amount: wireAmount, stake_nonce },
        session.secrets.ed25519Seed,
    );
    const body = {
        rid,
        validator,
        amount: wireAmount,
        sig_hex,
        version: STAKE_SIG_VERSION,
        stake_nonce,
    };
    try {
        let resp;
        if (action === "delegate") resp = await chain.stakeDelegate(body);
        else if (action === "undelegate") resp = await chain.stakeUndelegate(body);
        else if (action === "claim") resp = await chain.stakeClaim(body);
        else /* harvest */ resp = await chain.stakeHarvest(body);
        if (!resp?.ok) {
            const info = String(resp?.info ?? resp?.error ?? "(no info)");
            throw new StakeError(`${action} refused: ${info}`, "chain_refused");
        }
        return resp;
    } catch (e) {
        if (e instanceof StakeError) throw e;
        // RpcHttpError 401/409 → typed surfacing for the UI.
        const status = e?.status;
        const bodyText = JSON.stringify(e?.body ?? {});
        if (status === 401) {
            throw new StakeBadSignature(
                `stake ${action} rejected: ${bodyText}`,
                e,
            );
        }
        if (status === 409 || /stake_nonce_race|bad_stake_nonce/i.test(bodyText)) {
            throw new StakeNonceConflict(
                `stake ${action} nonce conflict: ${bodyText}`,
                e,
            );
        }
        throw new StakeError(
            `stake ${action} failed: ${e?.message ?? e}`,
            "chain_error",
            e,
        );
    }
}

/**
 * Delegate `amount_micro` LGN to `validator`. `amount_micro` must be > 0.
 * Returns `{ok: true, delegated, harvested}` from the chain.
 */
export async function delegate(chain, session, { validator, amount_micro }) {
    const amt = asU64(amount_micro ?? 0);
    if (amt <= 0n) {
        throw new StakeError("delegate: amount must be > 0", "bad_amount");
    }
    return await submitStakeAction(chain, session, {
        action: "delegate",
        validator,
        amount: amt,
    });
}

/**
 * Start cooldown on `amount_micro` from the position at `validator`.
 * Passing `0` (the default) is the chain's "full-position" signal for
 * v559 compat; > 0 starts partial cooldown.
 */
export async function undelegate(chain, session, { validator, amount_micro = 0 }) {
    return await submitStakeAction(chain, session, {
        action: "undelegate",
        validator,
        amount: asU64(amount_micro),
    });
}

/**
 * Claim a fully-cooled-down position from `validator`. `amount` is
 * ignored chain-side (always 0 in the canonical), but the canonical
 * still binds it so an attacker cannot pivot to a non-zero variant.
 */
export async function claim(chain, session, { validator }) {
    return await submitStakeAction(chain, session, {
        action: "claim",
        validator,
        amount: 0n,
    });
}

/**
 * Pull pending rewards without un-delegating. `amount` always 0 in
 * the canonical. Returns `{ok: true, reward, reward_wanted}` from
 * the chain.
 */
export async function harvest(chain, session, { validator }) {
    return await submitStakeAction(chain, session, {
        action: "harvest",
        validator,
        amount: 0n,
    });
}

// ─── helpers ────────────────────────────────────────────────────

function sessionRid(session) {
    if (!session?.secrets?.ed25519Pub) {
        throw new StakeError("session has no ed25519Pub", "session_missing");
    }
    return bs58.encode(session.secrets.ed25519Pub);
}

function bytesToHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) {
        s += u8[i].toString(16).padStart(2, "0");
    }
    return s;
}
