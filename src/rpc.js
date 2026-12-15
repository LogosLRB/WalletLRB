import { shieldedWire } from "./shielded_wire.js";
import { asU64 } from "./uint.js";

// Minimal HTTP client for the chain endpoints S1b needs.
//
// Endpoints are intentionally narrow — only what the Register flow
// requires. S1c/d will widen this. The base URL is configurable so the
// same client serves the smoke-spawned local node, the production
// testnet, and (eventually) mainnet.
//
// Error model:
//   * Network errors / aborts        → RpcNetworkError
//   * HTTP 4xx with JSON `{info,error}` → RpcHttpError(status, body)
//   * HTTP 5xx                       → RpcHttpError(status, body)
//   * 2xx with JSON parse failure    → RpcParseError
//
// Endpoint reference (verified by reading):
//   * GET  /head              — node/src/main.rs `get(api::head)` + node/src/api/base.rs:head
//   * GET  /balance/:rid      — node/src/api/base.rs:49 returns Balance{rid,balance,nonce}
//   * POST /registry/publish  — node/src/api/registry.rs:49
//   * GET  /registry/get/:rid — node/src/api/registry.rs:get
//   * POST /submit_tx_full    — node/src/api/tx_full.rs:submit_tx_full (Sprint S0.2)
//                               accepts a complete `lrb_core::types::Tx`
//                               JSON including `stealth_meta`/`payload`.
//   * GET  /sync/blocks       — node/src/sync.rs:serve_blocks
//                               returns Vec<Block> (each with full Tx
//                               incl. stealth_meta). Requires
//                               `X-Bridge-Key` header (LRB_SYNC_KEY env or
//                               LRB_BRIDGE_KEY fallback). S1c smoke uses
//                               this; the wallet UI uses /public/blocks
//                               (below) so end users do not need an
//                               operator credential.
//   * GET  /public/blocks     — node/src/api/public_blocks.rs (Sprint S0.3).
//                               Same Block[] payload as /sync/blocks but
//                               unauthenticated; capped at 50 blocks/req
//                               by `MAX_PUBLIC_BLOCKS_LIMIT` and lives in
//                               its own `RouteClass::PublicRead` rate-limit
//                               tier (2 RPS / burst 5). This is the read
//                               path the wallet's stealth scan loop uses
//                               by default in S1d.

// These are node reports of the two internal hops. They cannot attest the
// browser handshake, the Cloudflare tunnel or the identity of a validator.
export function strictTransport45(head) {
    const peer = head?.peer_tls, rpc = head?.private_rpc_tls;
    return peer?.version === "1.3" && peer.strict === true &&
        peer.hybrid_group === "X25519MLKEM768" && peer.classical_peers_since_start === 0 &&
        rpc?.service === "private-rpc-26" && rpc.tls === "1.3" &&
        rpc.group === "X25519MLKEM768" && rpc.tls_required === true &&
        rpc.http_connections === 0;
}

const privateRequest = () => import.meta.env?.VITE_LOGOS_TESTNET21 === "1" ? {
    mode: "same-origin", credentials: "omit", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer",
} : {};

export class RpcError extends Error {
    constructor(message, kind, cause) {
        super(message);
        this.name = "RpcError";
        this.kind = kind;
        if (cause !== undefined) this.cause = cause;
    }
}

export class RpcNetworkError extends RpcError {
    constructor(cause) {
        super(`rpc network error: ${cause?.message ?? cause}`, "network", cause);
        this.name = "RpcNetworkError";
    }
}

export class RpcHttpError extends RpcError {
    constructor(status, body) {
        super(`rpc http ${status}: ${stringifyBody(body)}`, "http");
        this.name = "RpcHttpError";
        this.status = status;
        this.body = body;
    }
}

export class RpcParseError extends RpcError {
    constructor(cause, raw) {
        super(`rpc parse error: ${cause?.message ?? cause}`, "parse", cause);
        this.name = "RpcParseError";
        this.raw = raw;
    }
}

export class ChainClient {
    /**
     * @param {string} baseUrl — e.g., "http://127.0.0.1:19090". No trailing slash.
     * @param {object} [opts]
     * @param {number} [opts.timeoutMs=10000]
     */
    constructor(baseUrl, opts = {}) {
        if (typeof baseUrl !== "string" || !/^https?:\/\//.test(baseUrl)) {
            throw new TypeError(`ChainClient: baseUrl must be http(s) URL, got ${baseUrl}`);
        }
        this.baseUrl = baseUrl.replace(/\/+$/, "");
        this.timeoutMs = opts.timeoutMs ?? 10_000;
        const env = import.meta.env;
        this.paymentNetworkDomain = this.baseUrl === env?.VITE_BOUND_PAYMENT_RPC_URL
            ? env.VITE_BOUND_PAYMENT_DOMAIN
            : null;
        // Sprint S1c — bridge key for /sync/blocks SYNC scope. Set via
        // `setBridgeKey` or pass via `opts.bridgeKey`. Production wallet
        // path without a bridge key is a tracked gap (out-of-scope here).
        this.bridgeKey = opts.bridgeKey ?? null;
        // Sprint S4 — separate origin/prefix for the lrb-proxy bridge
        // endpoints. In production both share the same host via nginx
        // (`/api/*` → chain, `/wallet-api/*` → lrb-proxy on :9090), so
        // we derive walletApiBase from baseUrl by swapping `/api` →
        // `/wallet-api`. Allow explicit override via `opts.walletApiBase`.
        this.walletApiBase = opts.walletApiBase
            ? opts.walletApiBase.replace(/\/+$/, "")
            : this.baseUrl.endsWith("/api")
                ? this.baseUrl.slice(0, -4) + "/wallet-api"
                : this.baseUrl + "/wallet-api";
    }

    /** Set or clear the bridge key used for SYNC-scoped reads. */
    setBridgeKey(key) {
        this.bridgeKey = key && typeof key === "string" ? key : null;
    }

    /** Public Testnet D certificate by height. No transaction or address selector. */
    async blockProof(height) {
        if (!Number.isSafeInteger(height) || height < 1) throw new TypeError("Invalid block height");
        return this.#getJson("/block-proof/" + height);
    }

    async finality(id) {
        if (typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id)) throw new TypeError("Invalid payment ID");
        return this.#getJson("/finality/" + id);
    }

    // ─── LRB50 candidate: shielded pool (Testnet D) ───
    async shieldedState() {
        return this.#getJson("/shielded/state");
    }
    async shieldedLeaves(from, limit = 89) {
        if (!Number.isSafeInteger(from) || from < 0 || !Number.isSafeInteger(limit) || limit < 1 || limit > 89)
            throw new TypeError("Invalid leaf range");
        return this.#getJson(`/shielded/leaves?from=${from}&limit=${limit}`);
    }
    async shieldedNullifier(nf) {
        if (typeof nf !== "string" || !/^[0-9a-f]{64}$/.test(nf)) throw new TypeError("Invalid nullifier");
        return this.#getJson("/shielded/nullifier/" + nf);
    }
    async shieldedOps(height) {
        if (!Number.isSafeInteger(height) || height < 1) throw new TypeError("Invalid block height");
        return this.#getJson("/shielded/ops/" + height);
    }
    async shieldedSubmit(op) {
        return this.#postJson("/shielded/submit", shieldedWire(op));
    }

    async txStatus(id) {
        if (typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id)) throw new TypeError("Invalid payment ID");
        return this.#getJson("/tx_status/" + id);
    }

    /**
     * GET /head — { height, finalized, rscore, sigma }.
     */
    async register33(claim) {
        return this.#postJson("/testnet/register33", claim);
    }

    async registrationProof33(height) {
        if (!Number.isSafeInteger(height) || height < 1) throw new RangeError("height");
        return this.#getJson("/registration-proof/" + height);
    }

    async head() {
        const h = await this.#getJson("/head");
        if (!Number.isSafeInteger(h?.height) || !Number.isSafeInteger(h.finalized) ||
            h.finalized < 0 || h.finalized > h.height) {
            throw new RpcParseError(new Error("Inconsistent chain heights"));
        }
        if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && !strictTransport45(h))
            throw new RpcError("Узел не подтвердил обязательный гибридный TLS 1.3 для RPC и связи между узлами. Повторите позже.", "transport");
        return h;
    }

    /**
     * GET /balance/:rid — { rid, balance, nonce }.
     * The wallet uses the `nonce` field as the next-Tx nonce: the node
     * returns the LAST committed nonce (0 for fresh accounts), and the
     * mempool reservation contract expects `nonce = committed + 1` (or
     * +1+pending). For a single-Tx flow on a quiet account, `nonce + 1`
     * is correct; the smoke test confirms this empirically.
     */
    async balance(rid) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("balance: rid must be a non-empty string");
        }
        const data = await this.#getJson(`/balance/${encodeURIComponent(rid)}`);
        // Check the account and precision before the response reaches any screen.
        if (data?.rid !== rid) throw new RpcParseError(new Error("Balance account mismatch"));
        try {
            asU64(data.balance);
            asU64(data.nonce);
        } catch {
            throw new RpcParseError(new Error("Invalid balance or nonce"));
        }
        return data;
    }

    /**
     * GET /history/:rid?limit=N — array of transfers touching this RID,
     * each `{txid, height, from, to, amount, nonce, ts}` (ts is unix
     * seconds). The chain returns the most recent first; the wallet
     * does not assume ordering and re-sorts client-side.
     *
     * `opts.limit` is forwarded as a query param; the chain caps this
     * server-side (silent cap, so a `limit=10000` request just returns
     * what it has). Default = no limit param sent.
     */
    async history(rid, opts = {}) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("history: rid must be a non-empty string");
        }
        let path = `/history/${encodeURIComponent(rid)}`;
        if (opts.limit != null) {
            path += `?limit=${encodeURIComponent(opts.limit)}`;
        }
        return await this.#getJson(path);
    }

    async finalizedHistory(rid, { limit = 50, cursor } = {}) {
        if (typeof rid !== "string" || !rid) throw new TypeError("History requires a RID");
        const query = new URLSearchParams({ limit: String(limit) });
        if (cursor != null) query.set("cursor", cursor);
        const page = await this.#getJson(`/archive/finalized/history/${encodeURIComponent(rid)}?${query}`);
        if (!Array.isArray(page?.items) || !Number.isSafeInteger(page.snapshot_height) ||
            page.snapshot_height < 1 || !/^[a-f0-9]{64}$/.test(page.snapshot_hash) || typeof page.has_more !== "boolean" ||
            (page.has_more ? typeof page.next_cursor !== "string" || !page.next_cursor : page.next_cursor !== null)) {
            throw new RpcParseError(new Error("Invalid finalized history page"), page);
        }
        return page;
    }

    /**
     * POST /registry/publish — flat Tx → { ok, txid?, info }.
     * The chain deserializes the body directly into `Tx`, so we send the
     * wire object at top level (NOT wrapped in `{tx: ...}`).
     */
    async registryPublish(txWire) {
        return await this.#postJson("/registry/publish", txWire);
    }

    /**
     * POST /submit_tx_full — flat Tx → { ok, txid?, info }.
     * Sprint S0.2 endpoint. Same flat-body convention as `/registry/publish`.
     * Testnet D uses this for both committed and recipient-issued destinations.
     */
    async submitTxFull(txWire) {
        return await this.#postJson("/submit_tx_full", txWire);
    }

    /**
     * POST /submit_tx — v559 wire shape for transparent LGN transfers.
     * Body is the flat hex-keyed form (`sig_hex`, `pq_pk_hex`,
     * `pq_sig_hex`, `memo`), produced by `tx.signLgnTransferV559()`.
     *
     * Both `/submit_tx` and `/submit_tx_full` accept hybrid-signed
     * transparent transfers; we use `/submit_tx` here for byte-exact
     * parity with v559 production traffic (so a wallet upgrade does
     * not change the rate-limit bucket, the body diff between
     * sequential TXs, or the audit-log pattern an operator sees).
     */
    async submitTx(body) {
        return await this.#postJson("/submit_tx", body);
    }

    // ─── Staking (Sprint S3) ────────────────────────────────────
    //
    // Sigs are Ed25519-only (the chain's `verify_stake_sig_unified`
    // makes no PQ check); body field `version: "v2"` + `stake_nonce`
    // engage the replay-protected canonical layout. All POSTs return
    // either `{ok: true, ...}` on success or throw `RpcHttpError`
    // (4xx/5xx) with the parsed body attached.

    /**
     * GET /stake/my/:rid — current delegations + pending rewards.
     * Response: `{apy_bps, blocks_per_year, delegations: [...],
     * rewards: [...], total_pending_reward}`.
     */
    async stakeMy(rid) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("stakeMy: rid must be a non-empty string");
        }
        return await this.#getJson(`/stake/my/${encodeURIComponent(rid)}`);
    }

    /**
     * GET /stake/nonce/:rid — `{rid, current, next, v2_required}`.
     * `next` is what the wallet uses for the v2 sig — incremented
     * atomically on the chain when the action commits, so a fresh
     * read MUST precede every sign.
     */
    async stakeNonce(rid) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("stakeNonce: rid must be a non-empty string");
        }
        return await this.#getJson(`/stake/nonce/${encodeURIComponent(rid)}`);
    }

    /**
     * POST /stake/delegate — body `{rid, validator, amount, sig_hex,
     * version: "v2", stake_nonce}`. Chain returns `{ok: true,
     * delegated, harvested}` on success. amount is a JS Number (u64
     * on the wire); 0 is invalid for delegate (validator-side check).
     */
    async stakeDelegate(body) {
        return await this.#postJson("/stake/delegate", body);
    }

    /**
     * POST /stake/undelegate — start cooldown on the position. Body
     * shape identical to delegate's; `amount` may be 0 (full-position
     * unstake) or > 0 (partial). Chain returns `{ok: true,
     * undelegate_height}`.
     */
    async stakeUndelegate(body) {
        return await this.#postJson("/stake/undelegate", body);
    }

    /**
     * POST /stake/claim — collect a fully-cooled-down stake. Body
     * shape identical; `amount` is ignored chain-side (always full
     * cooldown amount), but kept in the sig canonical for replay
     * protection.
     */
    async stakeClaim(body) {
        return await this.#postJson("/stake/claim", body);
    }

    /**
     * POST /stake/harvest — pull accrued rewards without un-delegating.
     * Body shape identical; `amount` ignored chain-side.
     */
    async stakeHarvest(body) {
        return await this.#postJson("/stake/harvest", body);
    }

    /**
     * GET /validator/list — `{count, validators: [...]}`. Each entry
     * carries rid, pubkey, joined_epoch, last_seen_height,
     * last_signed_height, live_missed_count, missed_blocks. Used by
     * the Staking screen's validator picker.
     */
    async validatorList() {
        return await this.#getJson("/validator/list");
    }

    // ─── Bridge (Sprint S4) ─────────────────────────────────────
    //
    // Talks to the lrb-proxy at `/wallet-api/*` (NOT the chain at
    // `/api/*`). In production both share the same origin via nginx;
    // `walletApiBase` is auto-derived from `baseUrl` (see ctor).
    //
    // USDT-on-ETH only — backend hard-rejects any other token/network
    // combo, and the UI never surfaces another option. The withdraw
    // POST requires:
    //   - Ed25519 signature over the v1 canonical (see src/bridge.js)
    //   - HTTP Basic-Auth with the user's rid as username
    // The Basic-Auth password is passed in *per call* and is NEVER
    // stored on the client (no IndexedDB, no localStorage, no field
    // on this client). It lives only as a function-scoped local for
    // the duration of `bridgeWithdraw`.

    /**
     * GET /wallet-api/v1/balances/{rid} — external balances for the
     * RID's bridge accounts. Returns
     * `{rid, addresses: {ETH, USDT_ERC20}, balances: {ETH, USDT_ERC20}}`.
     */
    async bridgeBalances(rid) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("bridgeBalances: rid must be a non-empty string");
        }
        return await this.#walletGetJson(`/v1/balances/${encodeURIComponent(rid)}`);
    }

    /**
     * GET /wallet-api/v1/quote?amount=&direction= — quote calculator.
     * Returns `{direction, input_amount, rate, fee_pct, fee, output_amount}`.
     *
     * NOTE: v559 frontend used POST {from_token,to_token,amount} which
     * the backend ignored and silently returned the default quote. v560
     * uses the correct GET-with-query-params shape from day one.
     */
    async bridgeQuote({ amount, direction }) {
        if (amount == null) {
            throw new TypeError("bridgeQuote: amount required");
        }
        if (typeof direction !== "string" || direction.length === 0) {
            throw new TypeError("bridgeQuote: direction required");
        }
        const qs = `?amount=${encodeURIComponent(amount)}&direction=${encodeURIComponent(direction)}`;
        return await this.#walletGetJson(`/v1/quote${qs}`);
    }

    /**
     * POST /wallet-api/v1/topup/request — request a deposit address
     * for the given (network, token) pair. Returns
     * `{address, token, network, rid}`.
     */
    async bridgeTopupRequest({ rid, network, token }) {
        return await this.#walletPostJson("/v1/topup/request", { rid, network, token });
    }

    /**
     * POST /wallet-api/v1/withdraw — submit a signed withdrawal.
     * The `basic_auth_password` arg is consumed locally to build the
     * `Authorization: Basic <base64(rid:password)>` header and is
     * NOT stored anywhere on the client.
     *
     * Returns `{ok, request_id, txid, status}`.
     */
    async bridgeWithdraw({
        rid,
        network,
        token,
        amount,
        to_address,
        request_id,
        sig_hex,
        basic_auth_password,
    }) {
        if (typeof basic_auth_password !== "string" || basic_auth_password.length === 0) {
            throw new TypeError("bridgeWithdraw: basic_auth_password required");
        }
        const auth = "Basic " + base64Of(`${rid}:${basic_auth_password}`);
        const body = { rid, network, token, amount, to_address, request_id, sig_hex };
        return await this.#walletPostJson("/v1/withdraw", body, { Authorization: auth });
    }

    /**
     * GET /wallet-api/v1/withdraw/status/{request_id} — poll the
     * progress of a previously-submitted withdraw. Returns
     * `{request_id, status, txid}`. No Basic-Auth required.
     */
    async bridgeWithdrawStatus(request_id) {
        if (typeof request_id !== "string" || request_id.length === 0) {
            throw new TypeError("bridgeWithdrawStatus: request_id must be non-empty");
        }
        return await this.#walletGetJson(
            `/v1/withdraw/status/${encodeURIComponent(request_id)}`,
        );
    }

    /**
     * GET /sync/blocks?from=N&limit=K — { blocks: Block[], has_more, peer_height }.
     * Each `Block` carries full `Tx` objects including `stealth_meta` —
     * the bridge-key-gated read path. Used only by the S1c smoke runner;
     * the wallet UI calls `publicBlocks` instead. Throws if no bridge
     * key has been set.
     */
    async syncBlocks(from, limit = 50) {
        if (!this.bridgeKey) {
            throw new RpcError(
                "syncBlocks requires a bridge key — call setBridgeKey() first",
                "no_bridge_key",
            );
        }
        const url = `/sync/blocks?from=${encodeURIComponent(from)}&limit=${encodeURIComponent(limit)}`;
        return await this.#getJson(url, { "X-Bridge-Key": this.bridgeKey });
    }

    /**
     * GET /public/blocks?from=N&limit=K — same shape as `/sync/blocks`,
     * no authentication. Sprint S0.3 endpoint. The node silently caps
     * `limit` at MAX_PUBLIC_BLOCKS_LIMIT (50); requesting more is fine,
     * the response just carries at most 50.
     *
     * Returns `{ blocks: Block[], has_more: bool, peer_height: u64 }`.
     */
    async publicBlocks(from, limit = 50) {
        const url = `/public/blocks?from=${encodeURIComponent(from)}&limit=${encodeURIComponent(limit)}`;
        return await this.#getJson(url);
    }

    /**
     * GET /registry/get/:rid — { identity }.
     * Returns null on 404 (not registered). All other non-2xx codes
     * throw.
     */
    async registryGet(rid) {
        if (typeof rid !== "string" || rid.length === 0) {
            throw new TypeError("registryGet: rid must be a non-empty string");
        }
        const url = this.baseUrl + `/registry/get/${encodeURIComponent(rid)}`;
        let resp;
        try {
            resp = await fetch(url, {
                method: "GET",
                ...privateRequest(),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new RpcNetworkError(e);
        }
        if (resp.status === 404) return null;
        if (!resp.ok) await this.#throwHttp(resp);
        return await this.#parseJsonResp(resp);
    }

    /**
     * Poll `registryGet(rid)` until non-null or until `deadlineMs` elapses.
     * Useful for smoke tests where the publish->commit cycle takes a few
     * blocks (slot=233ms × N).
     */
    async pollRegistryGet(rid, { intervalMs = 250, deadlineMs = 30_000 } = {}) {
        const start = Date.now();
        while (Date.now() - start < deadlineMs) {
            const got = await this.registryGet(rid);
            if (got !== null) return got;
            await sleep(intervalMs);
        }
        throw new RpcError(
            `pollRegistryGet: ${rid} not found within ${deadlineMs}ms`,
            "timeout",
        );
    }

    // ─── private ────────────────────────────────────────────────

    async #getJson(path, headers) {
        let resp;
        try {
            resp = await fetch(this.baseUrl + path, {
                method: "GET",
                headers: headers ?? undefined,
                ...privateRequest(),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new RpcNetworkError(e);
        }
        if (!resp.ok) await this.#throwHttp(resp);
        return await this.#parseJsonResp(resp);
    }

    async #postJson(path, body) {
        let resp;
        try {
            resp = await fetch(this.baseUrl + path, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(body),
                ...privateRequest(),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new RpcNetworkError(e);
        }
        if (!resp.ok) await this.#throwHttp(resp);
        return await this.#parseJsonResp(resp);
    }

    async #walletGetJson(path, headers) {
        let resp;
        try {
            resp = await fetch(this.walletApiBase + path, {
                method: "GET",
                headers: headers ?? undefined,
                ...privateRequest(),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new RpcNetworkError(e);
        }
        if (!resp.ok) await this.#throwHttp(resp);
        return await this.#parseJsonResp(resp);
    }

    async #walletPostJson(path, body, headers) {
        let resp;
        try {
            resp = await fetch(this.walletApiBase + path, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    ...(headers ?? {}),
                },
                body: JSON.stringify(body),
                ...privateRequest(),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new RpcNetworkError(e);
        }
        if (!resp.ok) await this.#throwHttp(resp);
        return await this.#parseJsonResp(resp);
    }

    async #parseJsonResp(resp) {
        let raw;
        try {
            raw = await resp.text();
            return raw === "" ? null : JSON.parse(raw);
        } catch (e) {
            throw new RpcParseError(e, raw);
        }
    }

    async #throwHttp(resp) {
        const raw = await resp.text();
        let body;
        try {
            body = raw === "" ? null : JSON.parse(raw);
        } catch {
            body = raw;
        }
        throw new RpcHttpError(resp.status, body);
    }
}

function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
}

/**
 * Encode a UTF-8 string as base64. `btoa` only handles 8-bit chars;
 * we go via `TextEncoder` for full UTF-8 safety (rids are base58 ASCII
 * but passwords may contain anything).
 */
function base64Of(str) {
    if (typeof Buffer !== "undefined" && Buffer.from) {
        return Buffer.from(str, "utf-8").toString("base64");
    }
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    // eslint-disable-next-line no-undef
    return btoa(bin);
}

function stringifyBody(b) {
    if (b == null) return "(empty)";
    if (typeof b === "string") return b;
    try {
        return JSON.stringify(b);
    } catch {
        return String(b);
    }
}
