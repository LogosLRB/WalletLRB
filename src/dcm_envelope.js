import { hkdf } from "@noble/hashes/hkdf";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { concatBytes, hexToBytes } from "@noble/hashes/utils";
import * as aes from "./crypto/aes_gcm.js";
import * as kem from "./crypto/ml_kem.js";
import * as x from "./crypto/x25519.js";
import { AES_NONCE_BYTES, AES_TAG_BYTES, KEM_CT_BYTES, KEM_SK_BYTES, X25519_PK_BYTES } from "./crypto/constants.js";
import { b64, isDigest50, unb64 } from "./shielded50.js";

const VERSION = 1;
const KEM_OFFSET = 1 + X25519_PK_BYTES;
const NONCE_OFFSET = KEM_OFFSET + KEM_CT_BYTES;
const HEADER_BYTES = NONCE_OFFSET + AES_NONCE_BYTES;
const KEY_LABEL = new TextEncoder().encode("LOGOS/DCM/wallet-envelope/v1/X25519+ML-KEM-768/AES-256-GCM\0");

function envelopeBytes(envelope, plaintextBytes) {
    const length = HEADER_BYTES + plaintextBytes + AES_TAG_BYTES;
    if (typeof envelope !== "string" || envelope.length !== 4 * Math.ceil(length / 3)) return null;
    let raw;
    try { raw = unb64(envelope); } catch { return null; }
    return raw.length === length && raw[0] === VERSION && b64(raw) === envelope ? raw : null;
}

/** Convert wallet Base64 or fetched bytes to a bounded raw delivery envelope. */
export function dcmDeliveryBytes(envelope) {
    if (envelope instanceof Uint8Array) {
        const length = HEADER_BYTES + 32 + AES_TAG_BYTES;
        if (envelope.length !== length) return null;
        const raw = Uint8Array.from(envelope);
        return raw[0] === VERSION ? raw : null;
    }
    return envelopeBytes(envelope, 32);
}

async function envelopeKey(pq, dh, aad) {
    const secret = concatBytes(pq, dh);
    let raw;
    try {
        raw = hkdf(sha512, secret, sha256(aad), KEY_LABEL, 32);
        return await aes.importKey(raw);
    } finally {
        secret.fill(0);
        raw?.fill(0);
    }
}

export async function sealDcmOpening(recipient, context, plaintext) {
    const eph = x.keygen();
    let dh, pq;
    try {
        dh = x.sharedSecret(eph.secretKey, recipient.xpk);
        const { cipherText, sharedSecret } = kem.encapsulate(recipient.ek);
        pq = sharedSecret;
        const nonce = aes.generateNonce();
        const header = concatBytes(Uint8Array.of(VERSION), eph.publicKey, cipherText, nonce);
        const aad = concatBytes(context, hexToBytes(recipient.apk), header);
        const ciphertext = await aes.seal(await envelopeKey(pq, dh, aad), nonce, plaintext, aad);
        return b64(concatBytes(header, ciphertext));
    } finally {
        eph.secretKey.fill(0);
        dh?.fill(0);
        pq?.fill(0);
    }
}

export async function openDcmOpening(keys, context, envelope, plaintextBytes) {
    const raw = envelopeBytes(envelope, plaintextBytes);
    if (!raw) return null;
    if (!isDigest50(keys?.apk) || !(keys.xs instanceof Uint8Array) || keys.xs.length !== X25519_PK_BYTES ||
        !(keys.dk instanceof Uint8Array) || keys.dk.length !== KEM_SK_BYTES) throw new TypeError("Invalid DCM recipient keys");

    let dh, pq;
    try {
        dh = x.sharedSecret(keys.xs, raw.subarray(1, KEM_OFFSET));
    } catch { // Invalid or low-order ephemeral public key.
        return null;
    }
    try {
        pq = kem.decapsulate(raw.subarray(KEM_OFFSET, NONCE_OFFSET), keys.dk);
        const aad = concatBytes(context, hexToBytes(keys.apk), raw.subarray(0, HEADER_BYTES));
        return await aes.open(await envelopeKey(pq, dh, aad), raw.subarray(NONCE_OFFSET, HEADER_BYTES),
            raw.subarray(HEADER_BYTES), aad);
    } catch (error) {
        if (error?.kind === "bad_mac") return null;
        throw error;
    } finally {
        dh.fill(0);
        pq?.fill(0);
    }
}
