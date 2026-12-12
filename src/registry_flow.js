import { asU64, asJsonU64 } from "./uint.js";
// RegisterStealthIdentity end-to-end flow.
//
// Given an unlocked keystore (or equivalently — a `secrets` object
// holding the four secret keys), build → sign → submit a service Tx
// whose payload is `RegisterStealthIdentity`. The published identity
// uses the keystore's published `scan_pub_*` keys; mode defaults to
// `Stealth` (private — no transparent_scan_sk_* in the record).
//
// This is the only on-chain flow the wallet exercises in Sprint S1b.
// Stealth-output sender / receiver pipelines live in S1c/d.

import { ed25519 } from "@noble/curves/ed25519";

import * as mlDsa from "./crypto/ml_dsa.js";
import * as mlKem from "./crypto/ml_kem.js";
import * as x25519 from "./crypto/x25519.js";
import { ridFromEd25519Pub } from "./tx.js";
import { canonicalForSigning } from "./canonical.js";
import { sign as edSign } from "./crypto/ed25519.js";
import { sign as mlDsaSign } from "./crypto/ml_dsa.js";

// SYSTEM_REGISTRY_RID — derived from `blake3("LOGOS:STEALTH_REGISTRY:V1")`,
// then base58-encoded. We recompute it here at module load instead of
// hardcoding so a future Rust-side domain change is caught immediately by
// the cross-compat test suite (which asserts equality with the helper
// binary's `system_registry_rid` output).
import { blake3 } from "@noble/hashes/blake3";
import bs58 from "bs58";

const SYSTEM_REGISTRY_DOMAIN = "LOGOS:STEALTH_REGISTRY:V1";
export const SYSTEM_REGISTRY_RID = bs58.encode(
    blake3(new TextEncoder().encode(SYSTEM_REGISTRY_DOMAIN)),
);

/**
 * Compose a StealthIdentity for the given keystore secrets.
 *
 * `opts.mode` defaults to `"Stealth"` (private — only `secrets`
 * holder can scan). Pass `"Transparent"` to ALSO publish the scan
 * secret keys so any third party can scan incoming TX. The chain's
 * `StealthIdentity::validate` (lrb_core/src/stealth_registry.rs:127)
 * requires Transparent identities to actually carry the corresponding
 * `transparent_scan_sk_*` fields, and verifies that those secret keys
 * derive/decap to the published `scan_pub_*` keys; this function pulls
 * them from `secrets.x25519ScanSecret` / `secrets.mlKemSk` when
 * `mode === "Transparent"`.
 */
import { spendingPublicKey } from "./crypto/stealth_child.js";

export function buildStealthIdentity(secrets, opts = {}) {
    if (!secrets?.x25519ScanPub || !secrets?.mlKemSk) {
        throw new TypeError("buildStealthIdentity: secrets missing scan keys");
    }
    // The ML-KEM-768 secret key embeds the public key in its serialized
    // form (FIPS 203 §7.2 — sk includes ek). However, parsing it out is
    // brittle across @noble's versions; cleaner to recompute via a fresh
    // encap-decap roundtrip... or, simpler, derive the pk by re-running
    // keygen. But ML-KEM keygen is randomized and not seedable from the
    // sk alone. We therefore require the caller to pass `mlKemPk` or
    // re-derive it once at keystore-create time.
    //
    // For S1b we accept `secrets.mlKemPk` as the canonical source; the
    // keystore's `unpackSecrets` did NOT surface it (S1a deferred), so
    // we accept it via `opts.scan_pub_mlkem` as an explicit override.
    const scanPubMlkem = opts.scan_pub_mlkem ?? secrets.mlKemPk;
    if (!scanPubMlkem) {
        throw new TypeError(
            "buildStealthIdentity: provide opts.scan_pub_mlkem (S1a keystore did not surface mlKemPk; pass it through registerFlow.run({ ...secrets, mlKemPk }))",
        );
    }

    const mode = opts.mode ?? "Stealth";
    const identity = {
        version: 2,
        spend_pub: spendingPublicKey(secrets.ed25519Seed),
        mode,
        scan_pub_x25519: secrets.x25519ScanPub,
        scan_pub_mlkem: scanPubMlkem,
        registered_at_block: 0, // overwritten by the apply layer
        registered_at_unix: 0,
    };
    if (mode === "Transparent") {
        if (!secrets.x25519ScanSecret || !secrets.mlKemSk) {
            throw new TypeError(
                "buildStealthIdentity: Transparent mode requires both " +
                "secrets.x25519ScanSecret and secrets.mlKemSk on the keystore",
            );
        }
        identity.transparent_scan_sk_x25519 = secrets.x25519ScanSecret;
        identity.transparent_scan_sk_mlkem = secrets.mlKemSk;
    }
    return identity;
}

/**
 * Build → sign → submit. Returns the published identity verified via
 * `/registry/get/:rid`.
 *
 * @param {ChainClient} chain
 * @param {object} secrets       — keystore secrets (S1a Session.secrets)
 * @param {object} [opts]
 * @param {boolean} [opts.hybrid=false] — also produce ML-DSA-65 hybrid sig
 * @param {Uint8Array} [opts.mlKemPk]   — recipient's ML-KEM-768 pubkey
 * @param {Uint8Array} [opts.mlDsaPk]   — wallet's ML-DSA-65 pubkey
 *                                         (required if hybrid=true)
 * @param {string} [opts.mode="Stealth"]
 * @param {number} [opts.pollDeadlineMs=30000]
 */
export async function publishStealthIdentity(chain, secrets, opts = {}) {
    const amount = asJsonU64(opts.amount ?? 0);
    const fee = asJsonU64(opts.fee ?? 1000);
    if (!secrets?.ed25519Seed) {
        throw new TypeError("publishStealthIdentity: secrets.ed25519Seed required");
    }
    const ed_pub = ed25519.getPublicKey(secrets.ed25519Seed);
    const fromRid = ridFromEd25519Pub(ed_pub);

    const identity = buildStealthIdentity(secrets, {
        mode: opts.mode,
        scan_pub_mlkem: opts.mlKemPk ?? secrets.mlKemPk,
    });
    const hybrid = !!opts.hybrid;
    if (hybrid && (!opts.mlDsaPk || !secrets.mlDsaSk)) {
        throw new TypeError(
            "publishStealthIdentity: hybrid=true requires opts.mlDsaPk and secrets.mlDsaSk",
        );
    }
    const mlDsaPk = hybrid ? opts.mlDsaPk : new Uint8Array();

    const balance = await chain.balance(fromRid);
    const nextNonce = asJsonU64(asU64(balance.nonce) + 1n);
    // ── Canonical signing view ─────────────────────────────────
    // The chain verifies the signature over `canonical_for_signing(tx)`
    // which (for a Tx with payload) hashes:
    //   v2 prefix | from | to | amount | nonce [| fee] [| PQ-marker | pq_pk]
    //   | stealth_meta_presence | payload_presence_tag
    //   | TxPayload::RegisterStealthIdentity tag (0x01) | StealthIdentity.canonical_bytes
    // So our signing view MUST include the same identity as the on-wire body.
    const canonView = {
        from: fromRid,
        to: SYSTEM_REGISTRY_RID,
        amount: BigInt(amount),
        nonce: BigInt(nextNonce),
        fee: BigInt(fee),
        pq_public_key: mlDsaPk,
        payload: { kind: "RegisterStealthIdentity", identity },
    };
    const msg = canonicalForSigning(canonView);
    const edSig = edSign(msg, secrets.ed25519Seed);
    const pqSig = hybrid ? mlDsaSign(msg, secrets.mlDsaSk) : new Uint8Array();

    // ── Wire body ──────────────────────────────────────────────
    // The chain's `/registry/publish` accepts the v559-style flat hex-keyed
    // body PLUS a `payload` object whose inner Vec<u8> fields are hex-encoded
    // (matching the `bytes_as_hex` serde adapter on StealthIdentity).
    const body = {
        from: fromRid,
        to: SYSTEM_REGISTRY_RID,
        amount, nonce: nextNonce, fee, memo: null,
        sig_hex: bytesToHex(edSig),
        pq_pk_hex: hybrid ? bytesToHex(opts.mlDsaPk) : "",
        pq_sig_hex: hybrid ? bytesToHex(pqSig) : "",
        payload: {
            kind: "RegisterStealthIdentity",
            identity: {
                version: identity.version,
                spend_pub: bytesToHex(identity.spend_pub),
                mode: identity.mode,
                scan_pub_x25519: bytesToHex(identity.scan_pub_x25519),
                scan_pub_mlkem:  bytesToHex(identity.scan_pub_mlkem),
                registered_at_block: identity.registered_at_block ?? 0,
                registered_at_unix:  identity.registered_at_unix  ?? 0,
                ...(identity.transparent_scan_sk_x25519 ? {
                    transparent_scan_sk_x25519: bytesToHex(identity.transparent_scan_sk_x25519),
                    transparent_scan_sk_mlkem:  bytesToHex(identity.transparent_scan_sk_mlkem),
                } : {}),
            },
        },
    };

    const submitResp = await chain.registryPublish(body);
    if (!submitResp?.ok) {
        const e = new Error(
            `registry/publish refused: ${submitResp?.info ?? "(no info)"}`,
        );
        e.body = submitResp;
        throw e;
    }
    if (opts.onSubmit) opts.onSubmit({ txid: submitResp.txid, info: submitResp.info });

    const got = await chain.pollRegistryGet(fromRid, {
        deadlineMs: opts.pollDeadlineMs ?? 30_000,
        accepts: result => {
            const record = result.identity ?? result;
            return record.version === 2 && bytesToHex(record.spend_pub) === bytesToHex(identity.spend_pub);
        },
    });
    return { fromRid, txid: submitResp.txid, identity, fetched: got };
}

function bytesToHex(u8) {
    if (typeof u8 === "string") return u8;
    if (!(u8 instanceof Uint8Array)) u8 = new Uint8Array(u8);
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
}

// Sanity: byte-level cross-check. Verified at runtime — if the noble
// blake3 ever drifts from the Rust mainnet binary, this assertion fires
// at module load.
{
    const expected = "HfGTtjYEvs8JifS3oXPvCaerAUBN9PctXefEYCBdJTeh";
    if (SYSTEM_REGISTRY_RID !== expected) {
        throw new Error(
            `SYSTEM_REGISTRY_RID drift: expected ${expected}, got ${SYSTEM_REGISTRY_RID}`,
        );
    }
}

// Side-effect re-exports so smoke / cross-compat tests don't need to
// reach into the crypto module tree directly.
export { mlDsa, mlKem, x25519 };
