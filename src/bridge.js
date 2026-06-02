// Bridge module — Sprint S4 port of v559 modules/bridge.js.
//
// Talks to the lrb-proxy (`/wallet-api/*`, distinct from the chain
// at `/api/*`). Backend constraints:
//
//   * USDT-on-ETH only — backend rejects anything except
//     token=="USDT" && network=="ETH". v560 UI never exposes another
//     option.
//   * Withdraw POSTs require Ed25519-signed canonical + HTTP Basic-Auth
//     (rid : <htpasswd password>). The password is supplied per-call
//     and never persisted on the client.
//
// Canonical bytes — v1 (withdraw):
//
//   msg_str = "LOGOS:WITHDRAW:v1|" + rid + "|" + amount + "|" +
//             to_address + "|" + request_id
//   hash    = SHA-256(utf8(msg_str))
//   sig     = Ed25519_sign(hash, ed25519Seed)        → 64-byte hex
//
// `amount` is the decimal USDT amount as a STRING (matches the
// backend pydantic shape — `amount: constr(max_length=100)`); we keep
// it as a string in the canonical so a JS number formatter cannot
// drift the signed bytes ("100.5" vs "100.50" would yield different
// hashes — caller is responsible for canonical-formatting before
// signing). The current UI builds the canonical from the trimmed
// string the user typed.
//
// Backend pydantic constraints respected here:
//   rid:         32-64 chars
//   amount:      string, max 100 chars (decimal USDT)
//   to_address:  26-128 chars (ETH 0x… 42 chars fits)
//   request_id:  1-128 chars

import { sha256 } from "@noble/hashes/sha2";

import { sign as edSign } from "./crypto/ed25519.js";

// ─── public constants ───────────────────────────────────────────

/**
 * The only (network, token) pair the backend accepts. Exported so
 * the UI can render a single radio/option without duplicating the
 * labels. If a future sprint adds USDC/Polygon/etc., extend this list
 * + lift the hardcoded constants in `submitWithdraw` / `requestTopup`.
 */
export const BRIDGE_NETWORKS = Object.freeze([
    Object.freeze({ network: "ETH", token: "USDT", label: "USDT (ETH)" }),
]);

/** Wire sig version (the canonical literal `LOGOS:WITHDRAW:v1`). */
export const WITHDRAW_SIG_VERSION = "v1";

// ─── typed errors ───────────────────────────────────────────────

export class BridgeError extends Error {
    constructor(message, kind, cause) {
        super(message);
        this.name = "BridgeError";
        this.kind = kind;
        if (cause !== undefined) this.cause = cause;
    }
}

/** HTTP 401/403 from the proxy → wrong Basic-Auth password. */
export class BridgeAuthError extends BridgeError {
    constructor(message, cause) {
        super(message, "auth", cause);
        this.name = "BridgeAuthError";
    }
}

/** Quote endpoint declined or returned an unparseable response. */
export class BridgeQuoteError extends BridgeError {
    constructor(message, cause) {
        super(message, "quote", cause);
        this.name = "BridgeQuoteError";
    }
}

/** Withdraw endpoint declined for non-auth reasons (rejection, 5xx, …). */
export class BridgeWithdrawError extends BridgeError {
    constructor(message, cause) {
        super(message, "withdraw", cause);
        this.name = "BridgeWithdrawError";
    }
}

// ─── canonical bytes ────────────────────────────────────────────

/**
 * Build the v1 canonical hash for a withdraw. Returns a 32-byte
 * `Uint8Array` (SHA-256 of the UTF-8 message string).
 *
 * The message string is
 * `"LOGOS:WITHDRAW:v1|{rid}|{amount}|{to_address}|{request_id}"`. The
 * backend recomputes the exact same string before validating the sig,
 * so callers MUST pass through whatever string they put on the wire
 * for `amount` — no implicit number formatting here.
 *
 * @param {object} args
 * @param {string} args.rid         base58 RID
 * @param {string} args.amount      decimal USDT, as the wire string
 * @param {string} args.to_address  ETH `0x…` address
 * @param {string} args.request_id  client-generated UUID/idem key
 * @returns {Uint8Array} 32-byte SHA-256 digest
 */
export function withdrawCanonical({ rid, amount, to_address, request_id }) {
    if (typeof rid !== "string" || rid.length === 0) {
        throw new TypeError("withdrawCanonical: rid required");
    }
    if (typeof amount !== "string" || amount.length === 0) {
        throw new TypeError("withdrawCanonical: amount required (string)");
    }
    if (typeof to_address !== "string" || to_address.length === 0) {
        throw new TypeError("withdrawCanonical: to_address required");
    }
    if (typeof request_id !== "string" || request_id.length === 0) {
        throw new TypeError("withdrawCanonical: request_id required");
    }
    const msg = `LOGOS:WITHDRAW:v1|${rid}|${amount}|${to_address}|${request_id}`;
    return sha256(new TextEncoder().encode(msg));
}

/**
 * Sign a withdraw with the given 32-byte Ed25519 seed. Returns the
 * signature as 128-char hex (64 bytes).
 */
export function signWithdraw(args, ed25519Seed) {
    if (!(ed25519Seed instanceof Uint8Array) || ed25519Seed.length !== 32) {
        throw new TypeError("signWithdraw: ed25519Seed must be Uint8Array(32)");
    }
    const hash = withdrawCanonical(args);
    const sig = edSign(hash, ed25519Seed);
    return bytesToHex(sig);
}

// ─── validation ─────────────────────────────────────────────────

const ETH_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;

/**
 * Throws `BridgeWithdrawError` unless `to` is a 0x-prefixed,
 * 40-hex-char ETH address (42 chars total). We do NOT enforce
 * checksum casing — the chain accepts mixed-case, and the proxy
 * normalises before broadcasting.
 */
export function validateEthAddress(to) {
    if (typeof to !== "string" || !ETH_ADDR_RE.test(to)) {
        throw new BridgeWithdrawError(
            `to_address must be 0x-prefixed 40-hex-char ETH address, got "${to}"`,
        );
    }
}

/**
 * Throws `BridgeWithdrawError` unless `amount` is a positive decimal
 * string (e.g., "1", "0.5", "100.123456"). No exponent notation. We
 * keep this string-typed because the wire and the canonical require
 * the exact bytes the user signed.
 */
export function validateAmount(amount) {
    if (typeof amount !== "string" || amount.length === 0 || amount.length > 100) {
        throw new BridgeWithdrawError("amount required (decimal string, ≤100 chars)");
    }
    if (!/^\d+(\.\d+)?$/.test(amount)) {
        throw new BridgeWithdrawError(`amount not a decimal: "${amount}"`);
    }
    // Reject "0" / "0.0" / "0.000…".
    if (/^0(\.0+)?$/.test(amount)) {
        throw new BridgeWithdrawError("amount must be > 0");
    }
}

// ─── high-level helpers ─────────────────────────────────────────

/**
 * GET balances for the user's bridge accounts. Pure pass-through
 * to the ChainClient.
 */
export async function getBalances(chain, rid) {
    return await chain.bridgeBalances(rid);
}

/**
 * GET a quote. `direction` is one of "lgn_to_usdt" or "usdt_to_lgn".
 * Returns `{direction, input_amount, rate, fee_pct, fee, output_amount}`.
 */
export async function getQuote(chain, { amount, direction }) {
    if (direction !== "lgn_to_usdt" && direction !== "usdt_to_lgn") {
        throw new BridgeQuoteError(
            `direction must be lgn_to_usdt or usdt_to_lgn, got "${direction}"`,
        );
    }
    try {
        return await chain.bridgeQuote({ amount, direction });
    } catch (e) {
        if (e instanceof BridgeError) throw e;
        throw new BridgeQuoteError(`quote failed: ${e?.message ?? e}`, e);
    }
}

/**
 * POST /topup/request — returns `{address, token, network, rid}`. The
 * (token, network) pair is hardcoded to the only-supported value.
 */
export async function requestTopup(chain, session) {
    const rid = sessionRid(session);
    return await chain.bridgeTopupRequest({
        rid,
        network: "ETH",
        token: "USDT",
    });
}

/**
 * POST /withdraw — full sign-and-submit flow.
 *
 * Generates a client-side `request_id` (crypto.randomUUID), validates
 * inputs, builds + signs the v1 canonical, and POSTs with the
 * Basic-Auth header (built by `chain.bridgeWithdraw` from `password`).
 *
 * `password` is consumed locally and not retained anywhere on the
 * client after this call returns. The UI MUST clear its own form
 * state after `submitWithdraw` resolves or rejects.
 *
 * @param {ChainClient} chain
 * @param {Session}    session
 * @param {object}     args
 * @param {string}     args.amount      decimal USDT string (user input)
 * @param {string}     args.to_address  ETH 0x… 42-char address
 * @param {string}     args.password    HTTP Basic-Auth password (htpasswd)
 * @param {string}    [args.request_id] override (testing); defaults to crypto.randomUUID()
 * @returns {Promise<{ok:boolean, request_id:string, txid?:string, status?:string}>}
 */
export async function submitWithdraw(chain, session, { amount, to_address, password, request_id }) {
    if (typeof password !== "string" || password.length === 0) {
        throw new BridgeAuthError("password required");
    }
    validateAmount(amount);
    validateEthAddress(to_address);

    const rid = sessionRid(session);
    const reqId = request_id ?? generateRequestId();
    if (typeof reqId !== "string" || reqId.length === 0 || reqId.length > 128) {
        throw new BridgeWithdrawError(
            `request_id length must be 1-128 chars, got ${reqId?.length}`,
        );
    }

    const sig_hex = signWithdraw(
        { rid, amount, to_address, request_id: reqId },
        session.secrets.ed25519Seed,
    );

    try {
        const resp = await chain.bridgeWithdraw({
            rid,
            network: "ETH",
            token: "USDT",
            amount,
            to_address,
            request_id: reqId,
            sig_hex,
            basic_auth_password: password,
        });
        if (!resp?.ok) {
            const info = String(resp?.info ?? resp?.error ?? "(no info)");
            throw new BridgeWithdrawError(`withdraw refused: ${info}`);
        }
        return resp;
    } catch (e) {
        if (e instanceof BridgeError) throw e;
        const status = e?.status;
        if (status === 401 || status === 403) {
            throw new BridgeAuthError(
                `withdraw auth rejected (status ${status})`,
                e,
            );
        }
        throw new BridgeWithdrawError(
            `withdraw failed: ${e?.message ?? e}`,
            e,
        );
    }
}

/** GET /withdraw/status/{request_id} — poll progress. Pass-through. */
export async function getWithdrawStatus(chain, request_id) {
    return await chain.bridgeWithdrawStatus(request_id);
}

// ─── helpers ────────────────────────────────────────────────────

import bs58 from "bs58";

function sessionRid(session) {
    if (!session?.secrets?.ed25519Pub) {
        throw new BridgeError("session has no ed25519Pub", "session_missing");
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

/**
 * Generate a per-withdraw request_id. Prefer `crypto.randomUUID()`
 * (RFC 4122 v4, available on all modern browsers + Node ≥ 14.17).
 * Falls back to a timestamp-prefixed hex blob for ancient runtimes.
 */
function generateRequestId() {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
        return crypto.randomUUID();
    }
    const t = Date.now().toString(16);
    const r = Math.floor(Math.random() * 0xffff_ffff)
        .toString(16)
        .padStart(8, "0");
    return `req-${t}-${r}`;
}
