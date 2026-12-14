// Sender-side stealth value-transfer flow.
//
// The payment publishes the sender, amount and a one-time destination.
// The registry RPC receives the permanent recipient RID in the lookup URL.
//
//   1. Looks up the recipient's published `StealthIdentity` via
//      `/registry/get/:rid` (registry was added in S0).
//   2. Generates a fresh stealth output for the recipient (X25519 +
//      ML-KEM-768 hybrid) — produces a one-time `stealth_rid` that
//      becomes `Tx.to`, plus the `stealth_meta` (ephemeral_x25519 +
//      mlkem_ct) that the receiver uses to recover the spend key.
//   3. Builds a value-transfer Tx with `stealth_meta` attached.
//   4. Signs (Ed25519 always; ML-DSA-65 hybrid if the sender's keystore
//      has the PQ keys).
//   5. Submits via `POST /submit_tx_full` (S0.2 endpoint — accepts the
//      complete Tx including `stealth_meta`).
//   6. Returns the txid + the stealth output (caller can show the user
//      which stealth_rid they sent to).
//
// Out of scope here: address book / contact persistence, batch send,
// fee estimation. Caller passes amount + optional fee directly.

import { ed25519 } from "@noble/curves/ed25519";

import { generateStealthOutput, DEFAULT_WALLET_STEALTH_SIGMA } from "./stealth.js";
import { buildTx, ridFromEd25519Pub, signTx, txToWireJson } from "./tx.js";

/**
 * Typed error subclasses so the caller (UI / smoke / CLI) can branch
 * on error kind without string-matching.
 */
export class StealthSendError extends Error {
    constructor(message, kind, body) {
        super(message);
        this.name = "StealthSendError";
        this.kind = kind;
        if (body !== undefined) this.body = body;
    }
}
export class RecipientNotRegisteredError extends StealthSendError {
    constructor(rid) {
        super(`recipient ${rid} has not published a StealthIdentity`, "not_registered");
        this.name = "RecipientNotRegisteredError";
        this.rid = rid;
    }
}
export class InvalidIdentityError extends StealthSendError {
    constructor(reason) {
        super(`recipient identity is invalid: ${reason}`, "invalid_identity");
        this.name = "InvalidIdentityError";
    }
}
export class SubmitRefusedError extends StealthSendError {
    constructor(info, body) {
        super(`/submit_tx_full refused: ${info}`, "submit_refused", body);
        this.name = "SubmitRefusedError";
    }
}

/**
 * Build → sign → submit a stealth value transfer.
 *
 * @param {ChainClient} chain
 * @param {object} senderSecrets - shape mirrors S1a's keystore Session.secrets:
 *   {ed25519Seed, ed25519Pub, mlDsaSk?, mlDsaPk?}
 * @param {object} opts
 * @param {string}        opts.recipient_rid
 * @param {number|bigint} opts.amount        — micro-LGN
 * @param {number|bigint} [opts.fee=0]       — micro-LGN; 0 → base fee applied
 * @param {boolean}       [opts.hybrid=false]  — also produce ML-DSA-65 sig
 *   when the keystore has PQ keys
 * @param {string}        [opts.sigma=""]    — stealth seed sigma; default
 *   follows DEFAULT_WALLET_STEALTH_SIGMA (see stealth.js)
 * @returns {Promise<{
 *   txid: string,
 *   stealth_rid: string,
 *   stealth_meta: { ephemeral_x25519: Uint8Array, mlkem_ct: Uint8Array },
 * }>}
 */
export async function sendLegacyRegistryValue(chain, senderSecrets, opts) {
    if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1" || chain?.paymentNetworkDomain || /^(lrbs1_|lrbpq2_)/.test(opts?.recipient_rid ?? ""))
        throw new Error("Для Testnet D используйте разовый стелс-RID.");
    if (senderSecrets == null || !senderSecrets.ed25519Seed) {
        throw new TypeError("sendLegacyRegistryValue: senderSecrets.ed25519Seed required");
    }
    if (opts == null || typeof opts.recipient_rid !== "string") {
        throw new TypeError("sendLegacyRegistryValue: opts.recipient_rid required");
    }
    const amount = opts.amount;
    if (amount == null || (typeof amount !== "number" && typeof amount !== "bigint")) {
        throw new TypeError("sendLegacyRegistryValue: opts.amount required (number or BigInt)");
    }
    const fee = opts.fee ?? 0;
    const sigma = opts.sigma ?? DEFAULT_WALLET_STEALTH_SIGMA;

    // 1. Fetch recipient's stealth identity from on-chain registry.
    const got = await chain.registryGet(opts.recipient_rid);
    if (got == null) {
        throw new RecipientNotRegisteredError(opts.recipient_rid);
    }
    const identity = got.identity ?? got;
    if (
        identity?.version !== 2 || !identity.spend_pub ||
        !identity?.scan_pub_x25519 ||
        !identity?.scan_pub_mlkem
    ) {
        throw new InvalidIdentityError("recipient must publish a v2 spending and scanning identity");
    }

    // 2. Generate stealth output for recipient.
    let stealth;
    try {
        stealth = generateStealthOutput(
            {
                spend_pub: identity.spend_pub,
                scan_pub_x25519: identity.scan_pub_x25519,
                scan_pub_mlkem: identity.scan_pub_mlkem,
            },
            sigma,
        );
    } catch (e) {
        throw new InvalidIdentityError(`generateStealthOutput failed: ${e.message}`);
    }

    // 3. Fetch sender nonce.
    const fromRid = ridFromEd25519Pub(ed25519.getPublicKey(senderSecrets.ed25519Seed));
    const balance = await chain.balance(fromRid);
    const nextNonce = (Number(balance.nonce) || 0) + 1;

    // 4. Build value Tx with stealth_meta.
    const tx = buildTx({
        from: fromRid,
        to: stealth.stealth_rid,
        amount,
        nonce: nextNonce,
        public_key: ed25519.getPublicKey(senderSecrets.ed25519Seed),
        fee,
        stealth_meta: {
            version: 2,
            ephemeral_x25519: stealth.ephemeral_x25519,
            mlkem_ct: stealth.mlkem_ct,
        },
    });

    // 5. Sign (Ed25519 always; ML-DSA-65 if hybrid requested + keys available).
    const keypair = { ed25519Seed: senderSecrets.ed25519Seed };
    if (opts.hybrid) {
        if (!senderSecrets.mlDsaPk || !senderSecrets.mlDsaSk) {
            throw new TypeError("sendLegacyRegistryValue: hybrid=true requires mlDsaPk + mlDsaSk on senderSecrets");
        }
        keypair.mlDsaPk = senderSecrets.mlDsaPk;
        keypair.mlDsaSk = senderSecrets.mlDsaSk;
    }
    signTx(tx, keypair);

    // 6. Submit via S0.2 endpoint.
    const wire = txToWireJson(tx);
    const resp = await chain.submitTxFull({
        from: wire.from, to: wire.to, amount: wire.amount, nonce: wire.nonce, fee: wire.fee,
        sig_hex: Array.from(wire.signature, b => b.toString(16).padStart(2, "0")).join(""),
        ...(wire.pq_public_key ? { pq_pk_hex: wire.pq_public_key, pq_sig_hex: wire.pq_signature } : {}),
        stealth_meta: wire.stealth_meta,
    });
    if (!resp?.ok) {
        throw new SubmitRefusedError(resp?.info ?? "(no info)", resp);
    }

    return {
        txid: resp.txid,
        stealth_rid: stealth.stealth_rid,
        stealth_meta: {
            ephemeral_x25519: stealth.ephemeral_x25519,
            mlkem_ct: stealth.mlkem_ct,
        },

    };
}
