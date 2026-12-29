import { asU64, asJsonU64 } from "./uint.js";
// Tx struct + hybrid signer.
//
// Mirrors the Rust serde shape of `lrb_core::types::Tx` exactly so a Tx
// produced here can round-trip through the chain's `serde_json::from_str`
// path without translation. Field reference:
//
//   id, from, to (strings)
//   amount, nonce, fee (u64)
//   public_key, signature (Vec<u8> serialised as JSON arrays of numbers)
//   pq_public_key, pq_signature (Vec<u8> serialised as hex via the
//     `bytes_as_hex` adapter — empty Vec → empty string)
//   stealth_meta, payload (optional, omit when null via
//     `skip_serializing_if = Option::is_none`)
//
// The `bundle_verified` field is `skip_deserializing` on the Rust side
// (anti-injection guard), so we never include it on the wire.

import bs58 from "bs58";
import { blake3 } from "@noble/hashes/blake3";
import { ed25519 } from "@noble/curves/ed25519";
import { address51, isReceipt51, oncePrefix } from "./address51.js";

import { canonicalForSigning, computeTxId, pqPkCommitment } from "./canonical.js";
import { sign as edSign } from "./crypto/ed25519.js";
import { sign as mlDsaSign } from "./crypto/ml_dsa.js";

/**
 * Compose a fresh Tx envelope. Caller is responsible for filling in
 * domain-meaningful fields (from / to / amount / nonce / etc.). No
 * defaults are applied to amount / nonce — pass them explicitly.
 *
 * @param {object} fields
 * @returns {object} unsigned-but-keyed Tx ready for `signTx()`
 */
export function buildTx(fields) {
    const tx = {
        id: "",
        from: required(fields, "from"),
        to: required(fields, "to"),
        amount: asU64(fields.amount ?? 0),
        nonce: asU64(fields.nonce ?? 0),
        public_key: asArray(required(fields, "public_key"), "public_key"),
        signature: [],
        fee: asU64(fields.fee ?? 0),
        pq_public_key: bytesToHexOrEmpty(fields.pq_public_key),
        pq_signature: "",
    };
    if (fields.stealth_meta) tx.stealth_meta = normalizeStealthMeta(fields.stealth_meta);
    if (fields.payload) tx.payload = fields.payload;
    return tx;
}

/**
 * Sign a Tx in place — Ed25519 always; ML-DSA-65 if both `mlDsaPk` and
 * `mlDsaSk` are provided. The Tx's `signature`, `pq_public_key`,
 * `pq_signature`, and `id` fields are filled in.
 *
 * @param {object} tx        — output of `buildTx`
 * @param {object} keypair
 * @param {Uint8Array} keypair.ed25519Seed   — 32 B Ed25519 seed (secret)
 * @param {Uint8Array} [keypair.mlDsaSk]     — 4032 B ML-DSA-65 secret key
 * @param {Uint8Array} [keypair.mlDsaPk]     — 1952 B ML-DSA-65 public key
 *
 * @returns {object} same `tx` object (mutated), now fully signed.
 */
export function signTx(tx, keypair) {
    if (!keypair?.ed25519Seed) {
        throw new TypeError("signTx: keypair.ed25519Seed required");
    }
    const wantPq = keypair.mlDsaSk && keypair.mlDsaPk;

    // Set the PQ pubkey FIRST — `canonical_for_signing` commits to it via
    // pq_pk_commitment(). Setting it after signing would invalidate the
    // signature.
    if (wantPq) {
        tx.pq_public_key = bytesToHex(keypair.mlDsaPk);
    } else {
        tx.pq_public_key = "";
    }

    const msg = canonicalForSigning(canonicalView(tx));

    const edSig = edSign(msg, keypair.ed25519Seed);
    tx.signature = Array.from(edSig);

    if (wantPq) {
        const pqSig = mlDsaSign(msg, keypair.mlDsaSk);
        tx.pq_signature = bytesToHex(pqSig);
    } else {
        tx.pq_signature = "";
    }

    tx.id = computeTxId(canonicalView(tx));
    return tx;
}

/**
 * Serialise a Tx to wire JSON (`serde` format expected by Rust Tx).
 * BigInts → numbers (for amounts/nonces this is safe up to 2^53; LOGOS
 * supply is well below that). Public-key / signature arrays stay as
 * arrays of numbers; PQ fields stay as hex strings; missing optional
 * fields are omitted.
 */
export function txToWireJson(tx) {
    const out = {
        id: tx.id,
        from: tx.from,
        to: tx.to,
        amount: asJsonU64(tx.amount),
        nonce: asJsonU64(tx.nonce),
        public_key: tx.public_key,
        signature: tx.signature,
        fee: asJsonU64(tx.fee ?? 0n),
        pq_public_key: tx.pq_public_key ?? "",
        pq_signature: tx.pq_signature ?? "",
    };
    if (tx.stealth_meta) out.stealth_meta = stealthMetaToWire(tx.stealth_meta);
    if (tx.payload) out.payload = payloadToWire(tx.payload);
    return out;
}

// ─── helpers ──────────────────────────────────────────────────

function required(o, name) {
    if (o[name] == null) throw new TypeError(`buildTx: ${name} is required`);
    return o[name];
}

function asArray(v, name) {
    if (v instanceof Uint8Array) return Array.from(v);
    if (Array.isArray(v)) return v;
    throw new TypeError(`${name} must be Uint8Array or number[]`);
}

function bytesToHex(bytes) {
    if (!(bytes instanceof Uint8Array)) {
        if (typeof bytes === "string") return bytes;
        bytes = new Uint8Array(bytes);
    }
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
    return s;
}

function bytesToHexOrEmpty(v) {
    if (v == null) return "";
    if (typeof v === "string") return v;
    return bytesToHex(v);
}

/**
 * Build a "canonical view" of the Tx — exactly the shape `canonical.js`
 * expects. We pass through everything but coerce numeric-like fields to
 * a plain JS Number / BigInt and ensure pq_public_key is a Uint8Array
 * (pqPkCommitment hashes raw bytes, not a hex string).
 */
function canonicalView(tx) {
    return {
        from: tx.from,
        to: tx.to,
        amount: tx.amount,
        nonce: tx.nonce,
        fee: tx.fee,
        pq_public_key: tx.pq_public_key ? hexToBytes(tx.pq_public_key) : new Uint8Array(),
        stealth_meta: tx.stealth_meta,
        payload: tx.payload,
    };
}

function hexToBytes(s) {
    if (typeof s !== "string") return s;
    if (s.length === 0) return new Uint8Array();
    if (s.length % 2 !== 0 || /[^0-9a-f]/i.test(s)) throw new TypeError("bad hex");
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
}

function normalizeStealthMeta(meta) {
    return {
        version: meta.version,
        ephemeral_x25519: meta.ephemeral_x25519, // canonical_repr accepts bytes/array/hex
        mlkem_ct: meta.mlkem_ct,
    };
}

function stealthMetaToWire(meta) {
    // Rust serde adapter `hex_serde::arr32` and `hex_serde::vec` → hex strings.
    return {
        version: meta.version,
        ephemeral_x25519: bytesToHex(meta.ephemeral_x25519),
        mlkem_ct: bytesToHex(meta.mlkem_ct),
    };
}

function payloadToWire(payload) {
    if (payload.kind === "RegisterStealthIdentity") {
        return {
            kind: "RegisterStealthIdentity",
            identity: identityToWire(payload.identity),
        };
    }
    if (payload.kind === "AddPqPubkey") {
        return { kind: payload.kind, pq_pubkey: bytesToHexOrEmpty(payload.pq_pubkey) };
    }
    throw new TypeError(`unknown payload kind: ${payload.kind}`);
}

function identityToWire(id) {
    const out = {
        version: id.version,
        ...(id.spend_pub ? { spend_pub: bytesToHexOrEmpty(id.spend_pub) } : {}),
        mode: id.mode, // "Stealth" | "Transparent" — serde tag for Rust enum
        scan_pub_x25519: bytesToHex(id.scan_pub_x25519),
        scan_pub_mlkem: bytesToHex(id.scan_pub_mlkem),
        registered_at_block: asJsonU64(id.registered_at_block ?? 0),
        registered_at_unix: asJsonU64(id.registered_at_unix ?? 0),
    };
    if (id.transparent_scan_sk_x25519 != null) {
        out.transparent_scan_sk_x25519 = bytesToHex(id.transparent_scan_sk_x25519);
    }
    if (id.transparent_scan_sk_mlkem != null) {
        out.transparent_scan_sk_mlkem = bytesToHex(id.transparent_scan_sk_mlkem);
    }
    return out;
}

// ─── v559-compat LGN transfer signer ─────────────────────────

/**
 * Sign an LGN transfer in v559's `/api/submit_tx` wire shape (flat
 * hex-keyed body). Used by the Send screen for transparent value
 * transfers — byte-equal to v559's lgn_send.js path so a TX produced
 * here lands on-chain with the same canonical bytes that v559 would
 * have produced for the same inputs.
 *
 * The canonical-bytes layout (verified against Rust `Tx::canonical_bytes`):
 *
 *     SHA-256(
 *         utf8(from) | "|" | utf8(to) | "|" |
 *         u64be(amount) | "|" | u64be(nonce)
 *         [ | "|fee|" | u64be(fee) ]                   if fee != 0
 *         [ | "|" | utf8("Φ:PQ:v1") | "|" |
 *             blake3(utf8("Φ:PQ:v1") || pq_pk) ]       if mlDsaPk non-empty
 *     )
 *
 * Ed25519 always; ML-DSA-65 hybrid when `mlDsaPk` and `mlDsaSk` are
 * provided (both 32-byte-seed-derived). Returns the POST body for
 * `/submit_tx` — caller does `chain.submitTx(body)`.
 *
 * @param {object} args
 * @param {string} args.from         base58 sender RID (32-byte ed25519 pub)
 * @param {string} args.to           base58 recipient RID
 * @param {bigint|number} args.amount   micro-LGN
 * @param {bigint|number} args.nonce    next nonce (= committed nonce + 1)
 * @param {bigint|number} args.fee      micro-LGN priority fee (0 OK; tier helper)
 * @param {Uint8Array}    args.ed25519Seed  32-byte seed (secret)
 * @param {Uint8Array}    [args.mlDsaPk]    1952-byte ML-DSA-65 pubkey
 * @param {Uint8Array}    [args.mlDsaSk]    4032-byte ML-DSA-65 secret key
 *
 * @returns {object} body for POST /submit_tx
 */
export function signLgnTransferV559({
    from, to, amount, nonce, fee,
    ed25519Seed, signMessage, mlDsaPk, mlDsaSk, networkDomain,
}) {
    if (typeof from !== "string" || from.length === 0) {
        throw new TypeError("signLgnTransferV559: from must be a non-empty rid string");
    }
    if (typeof to !== "string" || to.length === 0) {
        throw new TypeError("signLgnTransferV559: to must be a non-empty rid string");
    }
    if (!signMessage && (!(ed25519Seed instanceof Uint8Array) || ed25519Seed.length !== 32)) {
        throw new TypeError("signLgnTransferV559: ed25519Seed must be Uint8Array(32)");
    }

    const wantPq = mlDsaPk instanceof Uint8Array && mlDsaSk instanceof Uint8Array;
    if (from.startsWith("lrbpq1_") && (!wantPq || !ed25519Seed ||
        hybridPaymentRid(ed25519.getPublicKey(ed25519Seed), mlDsaPk) !== from)) {
        throw new Error("Keys do not match the hybrid payment address");
    }
    if (networkDomain != null && (!from.startsWith(committedAddressPrefix) || !wantPq)) {
        throw new Error("Bound payments require a committed address and both signatures");
    }
    if ((from.startsWith(oncePrefix) || to.startsWith(oncePrefix)) &&
        (!wantPq || from === to || !isBoundPaymentRid(from, networkDomain) || !isBoundPaymentRid(to, networkDomain))) {
        throw new Error("Invalid one-use payment address or network");
    }
    const pqPkBytes = wantPq ? mlDsaPk : new Uint8Array();

    // Canonical-view shape for canonicalForSigning (no stealth_meta,
    // no payload → dispatcher picks v1 path).
    const view = {
        from,
        to,
        amount: asJsonU64(amount),
        nonce: asJsonU64(nonce),
        fee: asJsonU64(fee ?? 0),
        pq_public_key: pqPkBytes,
        network_domain: networkDomain,
    };
    const msg = canonicalForSigning(view); // 32-byte SHA-256 digest

    const edSig = signMessage ? signMessage(msg) : edSign(msg, ed25519Seed); // 64 bytes
    const sigHex = bytesToHex(edSig);

    let pqPkHex = "";
    let pqSigHex = "";
    if (wantPq) {
        const pqSig = mlDsaSign(msg, mlDsaSk); // 3309 bytes
        pqPkHex = bytesToHex(mlDsaPk);
        pqSigHex = bytesToHex(pqSig);
    }

    return {
        from,
        to,
        amount: asJsonU64(amount),
        nonce: asJsonU64(nonce),
        fee: asJsonU64(fee ?? 0),
        memo: null,
        ...(networkDomain == null ? {} : { network_domain: networkDomain }),
        sig_hex: sigHex,
        pq_pk_hex: pqPkHex,
        pq_sig_hex: pqSigHex,
    };
}

/** Payment address for an immutable Ed25519 and ML-DSA-65 key pair. */
export function hybridPaymentRid(edPublic, pqPublic) {
    if (!(edPublic instanceof Uint8Array) || edPublic.length !== 32 ||
        !(pqPublic instanceof Uint8Array) || pqPublic.length !== 1952) throw new TypeError("Invalid hybrid public keys");
    const payload = new Uint8Array(64);
    payload.set(edPublic);
    payload.set(pqPkCommitment(pqPublic), 32);
    return "lrbpq1_" + bs58.encode(payload);
}

export const committedAddressPrefix = "lrbpq2_";
const committedKeyContext = "LOGOS LRB payment keys v2 / genesis 0e8559787ca21cfff0b77a37ed0cbba2e771ce8ae22ea45ab6329a55b3ba4a84";
const committedChecksumContext = "LOGOS LRB payment address checksum v2";

export function committedPaymentRid(edPublic, pqPublic) {
    if (!(edPublic instanceof Uint8Array) || edPublic.length !== 32 ||
        !(pqPublic instanceof Uint8Array) || pqPublic.length !== 1952) {
        throw new TypeError("Invalid hybrid public keys");
    }
    const keys = new Uint8Array(edPublic.length + pqPublic.length);
    keys.set(edPublic);
    keys.set(pqPublic, edPublic.length);
    const commitment = blake3(keys, { context: committedKeyContext });
    const data = new Uint8Array(36);
    data.set(commitment);
    data.set(blake3(commitment, { context: committedChecksumContext }).subarray(0, 4), 32);
    return committedAddressPrefix + bs58.encode(data);
}

export function isCommittedPaymentRid(address) {
    if (typeof address !== "string" || !/^lrbpq2_[1-9A-HJ-NP-Za-km-z]{36,50}$/.test(address)) return false;
    const encoded = address.slice(committedAddressPrefix.length);
    const data = bs58.decode(encoded);
    if (data.length !== 36 || bs58.encode(data) !== encoded) return false;
    const checksum = blake3(data.subarray(0, 32), { context: committedChecksumContext });
    return data.subarray(32).every((byte, index) => byte === checksum[index]);
}

// Only direct payments support KHE. Registration, shielded exits and lrbs1_
// must still use the ordinary committed address validator.
export function isBoundPaymentRid(address, domain) {
    return typeof address === "string" && address.startsWith(oncePrefix)
        ? isReceipt51(address, domain) : isCommittedPaymentRid(address);
}

export function matchesPaymentSender(from, ed, pq, domain) {
    return typeof from === "string" && from === (from.startsWith(oncePrefix)
        ? address51(ed, pq, domain) : committedPaymentRid(ed, pq));
}

/** Experimental direct transfer body for POST /submit_tx_full. */
export function signCommittedPayment(fields) {
    const { from, ed25519Seed, mlDsaPk, mlDsaSk } = fields;
    const edPublic = ed25519.getPublicKey(ed25519Seed);
    if (!(mlDsaSk instanceof Uint8Array) || !matchesPaymentSender(from, edPublic, mlDsaPk, fields.networkDomain)) {
        throw new Error("Keys do not match the committed payment address");
    }
    return { ...signLgnTransferV559(fields), ed_pk_hex: bytesToHex(edPublic) };
}

export function isHybridPaymentRid(value) {
    if (typeof value !== "string" || !/^lrbpq1_[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(value)) return false;
    try { return bs58.decode(value.slice(7)).length === 64; } catch { return false; }
}

export function ridFromEd25519Pub(pub32) {
    if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) {
        throw new TypeError("pub32 must be Uint8Array(32)");
    }
    return bs58.encode(pub32);
}

/**
 * Convenience: derive Ed25519 public key + RID from a 32-byte seed.
 * Matches the dalek `SigningKey::from_bytes(seed).verifying_key()` path.
 */
export function ed25519FromSeed(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
        throw new TypeError("seed must be Uint8Array(32)");
    }
    const pub = ed25519.getPublicKey(seed);
    return { publicKey: pub, rid: bs58.encode(pub) };
}
