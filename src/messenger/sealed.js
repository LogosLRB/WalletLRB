// src/messenger/sealed.js — sealed message v3 (constant-size, hybrid-verified)
// ──────────────────────────────────────────────────────────────────────
// PROTOCOL v3 (2026-06-01) — ИЗМЕНЕНИЯ ОТНОСИТЕЛЬНО v2:
//   1. CRIT-6 FIX: plaintext паддится до фиксированного размера ВНУТРИ AEAD.
//      Wire bytes теперь ВСЕГДА = WIRE_TARGET_BYTES (одинаково с cover frames).
//      Адверсарий не может различить real vs cover по размеру.
//   2. CRIT-1 FIX: ML-DSA-65 подпись теперь ПРОВЕРЯЕТСЯ в openMessage,
//      если у получателя есть mldsa_pub отправителя (из /identity/{rid}).
//      Если pub неизвестен — Ed25519-only verify (graceful).
//   3. Decoder обратно совместим с v2 (старые frames в очереди ещё могут
//      прийти). New ciphertexts всегда v3.
//
// v2 wire (legacy decode only):
//   [ver=2][eph_x_pub(32)][kem_ct(1088)][nonce(12)][aead(rid|sigEd|sigMlDsa|msg)]
//
// v3 wire (new ciphertexts):
//   [ver=3][eph_x_pub(32)][kem_ct(1088)][nonce(12)][aead]
//   где AEAD plaintext = [sender_rid (32B) | sig_ed (64B) | sig_mldsa (3309B)
//                       | msg_len (u16 BE, 2B) | message (msg_len bytes)
//                       | pad (zeros, до PLAINTEXT_TARGET_BYTES)]
//
// AAD для AEAD = ver || eph_x_pub || kem_ct (anti-strip-swap binding).
//
// Аутентификация:
//   — AEAD-tag доказывает «знающий AEAD ключ» = знает pair_ss + eph_x_ss + kem_ss
//   — pair_ss требует приватный X25519 одной из двух сторон
//   — Кроме того, sender_rid + sig в plaintext позволяют receiver проверить
//     «откуда» подпись (защита от impersonation внутри пары: если Bob
//     получил сообщение от «Alice», он проверяет sig против её ed25519/mldsa pub)
//
// METADATA на wire: НЕТ sender_rid в открытую. Server видит только:
//   получатель (rid в HTTP body, нужно для doставки)
//   ephemeral X25519 pub (одноразовый, не указывает на sender)
//   Kyber ciphertext (одноразовый, encapsulated to recipient pub)
//   зашифрованный blob

import { requireRatchetCounter } from "./ratchet.js";
import { x25519 } from "@noble/curves/ed25519";
import { ed25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { blake3 } from "@noble/hashes/blake3";

import {
    importKey as importAesKey,
    seal as aesSeal,
    open as aesOpen,
    generateNonce,
} from "../crypto/aes_gcm.js";

export const PROTOCOL_VERSION = 3;            // current default for new ciphertexts
export const PROTOCOL_VERSION_V4 = 4;          // Double-Ratchet variant (PFS+PCS)
export const PROTOCOL_VERSION_LEGACY_V2 = 2;
const RID_LEN = 32;
const X25519_PUB_LEN = 32;
const KEM_CT_LEN = 1088;
const AES_NONCE_LEN = 12;
const AES_TAG_LEN = 16;
const ED_SIG_LEN = 64;
const MLDSA_SIG_LEN = 3309;
const MLDSA_PUB_LEN = 1952;
const MSG_LEN_BYTES = 2;
const DR_PN_BYTES = 4;
const DR_NS_BYTES = 4;
// v4 wire = ver(1) + ratchet_pub(32) + kem_ct(1088) + pn(4) + ns(4) + nonce(12) + AEAD(...)
// overhead = 1 + 32 + 1088 + 4 + 4 + 12 + 16 = 1157

// Target wire bytes — MUST match server PAD env exactly so server cover frames
// and our real frames are indistinguishable by size on the wire. UK runs with
// FIXED_FRAME_BYTES=8192 after 2026-06-01 audit.
export const WIRE_TARGET_BYTES = 8192;

// Per-protocol AEAD/Pair domains kept separate so v2-keys never collide with v3.
const DOMAIN_AEAD = new TextEncoder().encode("LOGOS:MSG:AEAD:v2");
const DOMAIN_PAIR = new TextEncoder().encode("LOGOS:MSG:PAIR-DH:v2");

// v3 wire overhead = ver(1) + eph_x_pub(32) + kem_ct(1088) + nonce(12) + tag(16) = 1149
const WIRE_OVERHEAD_V3 = 1 + X25519_PUB_LEN + KEM_CT_LEN + AES_NONCE_LEN + AES_TAG_LEN;
// v4 wire overhead = +8 (pn + ns)
const WIRE_OVERHEAD_V4 = WIRE_OVERHEAD_V3 + DR_PN_BYTES + DR_NS_BYTES;
// Per-version inner plaintext target (so wire is exactly WIRE_TARGET_BYTES in both).
const PLAINTEXT_TARGET_BYTES_V3 = WIRE_TARGET_BYTES - WIRE_OVERHEAD_V3;   // 7043
const PLAINTEXT_TARGET_BYTES_V4 = WIRE_TARGET_BYTES - WIRE_OVERHEAD_V4;   // 7035
// Kept as named export for back-compat with callers that imported it.
export const PLAINTEXT_TARGET_BYTES = PLAINTEXT_TARGET_BYTES_V4;
// Inner fixed header bytes = rid + sigEd + sigMlDsa + msg_len
const INNER_HEADER_BYTES = RID_LEN + ED_SIG_LEN + MLDSA_SIG_LEN + MSG_LEN_BYTES;  // 3407
// Max payload text bytes — pick the SMALLER of v3/v4 so the same plaintext can
// always be encoded under either version.
export const MAX_MESSAGE_BYTES = PLAINTEXT_TARGET_BYTES_V4 - INNER_HEADER_BYTES;   // 3628

function concatU8(...parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

/**
 * Pair shared secret — symmetric for both parties via long-term X25519 DH.
 * Replaces v1's broken phase_secret (which used mySeed asymmetrically).
 */
export function derivePairSharedSecret(myX25519Sk, otherX25519Pub) {
    if (!(myX25519Sk instanceof Uint8Array) || myX25519Sk.length !== 32) {
        throw new TypeError("myX25519Sk must be Uint8Array(32)");
    }
    if (!(otherX25519Pub instanceof Uint8Array) || otherX25519Pub.length !== 32) {
        throw new TypeError("otherX25519Pub must be Uint8Array(32)");
    }
    const dh = x25519.getSharedSecret(myX25519Sk, otherX25519Pub);
    return blake3(concatU8(DOMAIN_PAIR, dh), { dkLen: 32 });
}

function deriveAeadKey(ephXSharedSecret, kemSharedSecret, pairSharedSecret) {
    const ikm = concatU8(DOMAIN_AEAD, ephXSharedSecret, kemSharedSecret, pairSharedSecret);
    return blake3(ikm, { dkLen: 32 });
}

// ─── v4 Double-Ratchet helpers ────────────────────────────────────────
const DOMAIN_AEAD_V4 = new TextEncoder().encode("LOGOS:MSG:AEAD:v4");

function encodeCounter(value) {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, requireRatchetCounter(value), false);
    return bytes;
}

function deriveAeadKeyV4(mkRatchet, kemSs) {
    const ikm = concatU8(DOMAIN_AEAD_V4, mkRatchet, kemSs);
    return blake3(ikm, { dkLen: 32 });
}

/**
 * Seal a v4 (Double-Ratchet) message. Caller passes the ratchet step output
 * `{ mk, header }` from `ratchet.ratchetEncryptStep(state)`. ML-KEM stays in
 * the mix as the post-quantum hedge.
 *
 * @param {object} senderSecrets {ed25519Seed, mlDsaSk}
 * @param {Uint8Array} senderRid                ed25519 pub (32)
 * @param {Uint8Array} recipientMlkemPub        recipient ML-KEM pub
 * @param {Uint8Array} plaintext                ≤ MAX_MESSAGE_BYTES bytes
 * @param {{ mk: Uint8Array, header: {dhs_pub:Uint8Array, pn:number, ns:number} }} ratchetStep
 */
export async function sealMessageV4(senderSecrets, senderRid, recipientMlkemPub, plaintext, ratchetStep) {
    if (!(plaintext instanceof Uint8Array)) throw new TypeError("plaintext must be Uint8Array");
    if (plaintext.length > MAX_MESSAGE_BYTES) {
        throw new RangeError(`message too long: ${plaintext.length} > ${MAX_MESSAGE_BYTES}`);
    }
    const { mk, header } = ratchetStep;
    if (!(mk instanceof Uint8Array) || mk.length !== 32) throw new TypeError("mk must be 32 bytes");
    if (!(header.dhs_pub instanceof Uint8Array) || header.dhs_pub.length !== 32) throw new TypeError("header.dhs_pub bad");

    const pn = encodeCounter(header.pn), ns = encodeCounter(header.ns);
    const { cipherText: kemCt, sharedSecret: kemSs } = ml_kem768.encapsulate(recipientMlkemPub);
    const aeadKey = deriveAeadKeyV4(mk, kemSs);

    const msgLenBE = new Uint8Array([(plaintext.length >>> 8) & 0xff, plaintext.length & 0xff]);
    const sigBlob = concatU8(header.dhs_pub, kemCt, msgLenBE, plaintext);
    const sigEd = ed25519.sign(sigBlob, senderSecrets.ed25519Seed);
    const sigMlDsa = ml_dsa65.sign(senderSecrets.mlDsaSk, sigBlob);

    const padLen = PLAINTEXT_TARGET_BYTES_V4 - INNER_HEADER_BYTES - plaintext.length;
    const inner = concatU8(
        senderRid, sigEd, sigMlDsa, msgLenBE, plaintext, new Uint8Array(padLen),
    );

    const cryptoKey = await importAesKey(aeadKey);
    const nonce = generateNonce();

    // Header on wire: ver | dhs_pub | kem_ct | pn(4) | ns(4) | nonce | AEAD(...)
    const verByte = new Uint8Array([PROTOCOL_VERSION_V4]);

    const aad = concatU8(verByte, header.dhs_pub, kemCt, pn, ns);
    const ctTag = await aesSeal(cryptoKey, nonce, inner, aad);
    const wire = concatU8(verByte, header.dhs_pub, kemCt, pn, ns, nonce, ctTag);
    if (wire.length !== WIRE_TARGET_BYTES) {
        throw new Error(`v4 wire len ${wire.length} != ${WIRE_TARGET_BYTES}`);
    }
    return wire;
}

/**
 * Open a v4 wire frame using the caller's mk derived via the ratchet's
 * receive-step. Returns the same shape as `openMessage`.
 *
 * @param {Uint8Array} mk              — message key from ratchet
 * @param {{dhs_pub:Uint8Array, pn:number, ns:number}} header parsed earlier
 * @param {Uint8Array} kemCt           — already parsed from wire
 * @param {Uint8Array} nonce
 * @param {Uint8Array} ctTag
 * @param {Uint8Array} myMlKemSk
 * @param {Uint8Array} candidate_mldsa_pub
 */
export async function openMessageV4(mk, header, kemCt, nonce, ctTag, myMlKemSk, candidate_mldsa_pub = null) {
    const pn = encodeCounter(header.pn), ns = encodeCounter(header.ns);
    const kemSs = ml_kem768.decapsulate(kemCt, myMlKemSk);
    const aeadKey = deriveAeadKeyV4(mk, kemSs);
    const cryptoKey = await importAesKey(aeadKey);

    const verByte = new Uint8Array([PROTOCOL_VERSION_V4]);
    const aad = concatU8(verByte, header.dhs_pub, kemCt, pn, ns);
    const inner = await aesOpen(cryptoKey, nonce, ctTag, aad);

    const minInner = RID_LEN + ED_SIG_LEN + MLDSA_SIG_LEN + MSG_LEN_BYTES;
    if (inner.length < minInner) throw new Error("v4 inner too short");

    let off = 0;
    const senderRid = inner.slice(off, off + RID_LEN); off += RID_LEN;
    const sigEd     = inner.slice(off, off + ED_SIG_LEN); off += ED_SIG_LEN;
    const sigMlDsa  = inner.slice(off, off + MLDSA_SIG_LEN); off += MLDSA_SIG_LEN;
    const hi = inner[off]; const lo = inner[off + 1];
    const msgLen = (hi << 8) | lo;
    off += MSG_LEN_BYTES;
    if (msgLen > MAX_MESSAGE_BYTES || off + msgLen > inner.length) {
        throw new Error(`v4 inner: bad msg_len ${msgLen}`);
    }
    const messageBytes = inner.slice(off, off + msgLen);
    const msgLenBE = new Uint8Array([hi, lo]);

    const sigBlob = concatU8(header.dhs_pub, kemCt, msgLenBE, messageBytes);
    const edOk = !!ed25519.verify(sigEd, sigBlob, senderRid);
    let pqSigOk = null;
    if (candidate_mldsa_pub != null) {
        if (!(candidate_mldsa_pub instanceof Uint8Array) || candidate_mldsa_pub.length !== MLDSA_PUB_LEN) throw new Error("Invalid ML-DSA-65 public key");
        try { pqSigOk = !!ml_dsa65.verify(candidate_mldsa_pub, sigBlob, sigMlDsa); }
        catch { pqSigOk = false; }
    }
    const sigOk = pqSigOk === null ? edOk : (edOk && pqSigOk);
    return { plaintext: messageBytes, senderRid, sigOk, edOk, pqSigOk };
}

/**
 * Parse a v4 wire frame into its components without decrypting. Used by
 * the receive loop so it can:
 *   1) extract the DR header
 *   2) feed it to ratchet.ratchetDecryptStep() (per-candidate-state)
 *   3) call openMessageV4() with the resulting mk.
 */
export function parseWireV4(wireBytes) {
    if (!(wireBytes instanceof Uint8Array) || wireBytes.length < WIRE_OVERHEAD_V4) {
        throw new Error("wire too short for v4");
    }
    let off = 0;
    const ver = wireBytes[off]; off += 1;
    if (ver !== PROTOCOL_VERSION_V4) throw new Error(`expected ver=4, got ${ver}`);
    const dhs_pub = wireBytes.slice(off, off + X25519_PUB_LEN); off += X25519_PUB_LEN;
    const kemCt   = wireBytes.slice(off, off + KEM_CT_LEN); off += KEM_CT_LEN;
    const pnView  = new DataView(wireBytes.buffer, wireBytes.byteOffset + off, 4);
    const pn = pnView.getUint32(0, false); off += 4;
    const nsView  = new DataView(wireBytes.buffer, wireBytes.byteOffset + off, 4);
    const ns = nsView.getUint32(0, false); off += 4;
    const nonce   = wireBytes.slice(off, off + AES_NONCE_LEN); off += AES_NONCE_LEN;
    const ctTag   = wireBytes.slice(off);
    return { header: { dhs_pub, pn, ns }, kemCt, nonce, ctTag };
}

/**
 * Seal a plaintext message for a recipient (wire v3 — constant size).
 */
export async function sealMessage(senderSecrets, senderRid, recipientPub, plaintext) {
    if (!(senderRid instanceof Uint8Array) || senderRid.length !== RID_LEN) {
        throw new TypeError(`senderRid must be Uint8Array(${RID_LEN})`);
    }
    if (!(recipientPub.x25519_pub instanceof Uint8Array) || recipientPub.x25519_pub.length !== X25519_PUB_LEN) {
        throw new TypeError("recipientPub.x25519_pub must be Uint8Array(32)");
    }
    if (!(recipientPub.mlkem_pub instanceof Uint8Array)) {
        throw new TypeError("recipientPub.mlkem_pub must be Uint8Array");
    }
    if (!(senderSecrets.x25519ScanSecret instanceof Uint8Array)) {
        throw new TypeError("senderSecrets.x25519ScanSecret required");
    }
    if (!(plaintext instanceof Uint8Array)) {
        throw new TypeError("plaintext must be Uint8Array");
    }
    if (plaintext.length > MAX_MESSAGE_BYTES) {
        throw new RangeError(
            `message too long: ${plaintext.length} > ${MAX_MESSAGE_BYTES} bytes`,
        );
    }

    // 1. Pair shared secret (long-term X25519 DH) — symmetric
    const pairSs = derivePairSharedSecret(senderSecrets.x25519ScanSecret, recipientPub.x25519_pub);

    // 2. Ephemeral X25519 — per-message forward secrecy
    const ephXSk = x25519.utils.randomPrivateKey();
    const ephXPub = x25519.getPublicKey(ephXSk);
    const ephXSs = x25519.getSharedSecret(ephXSk, recipientPub.x25519_pub);

    // 3. ML-KEM-768 encapsulation
    const { cipherText: kemCt, sharedSecret: kemSs } = ml_kem768.encapsulate(recipientPub.mlkem_pub);

    // 4. Combined AEAD key from 3 factors
    const aeadKey = deriveAeadKey(ephXSs, kemSs, pairSs);

    // 5. Build inner payload (sender_rid + sigs + len-prefixed msg + zero-pad
    //    to fixed PLAINTEXT_TARGET_BYTES). Signing is over the canonical inner
    //    layout WITHOUT the trailing pad — pad is privacy-only, not bound.
    const messageBytes = plaintext;
    const msgLen = messageBytes.length;
    const msgLenBE = new Uint8Array([(msgLen >>> 8) & 0xff, msgLen & 0xff]);
    // Sig over a canonical view that doesn't drift with pad:
    //   ephXPub || kemCt || msg_len || message
    const sigBlob = concatU8(ephXPub, kemCt, msgLenBE, messageBytes);
    const sigEd = ed25519.sign(sigBlob, senderSecrets.ed25519Seed);
    const sigMlDsa = ml_dsa65.sign(senderSecrets.mlDsaSk, sigBlob);

    const padLen = PLAINTEXT_TARGET_BYTES_V3 - INNER_HEADER_BYTES - msgLen;
    const pad = new Uint8Array(padLen);   // zero-filled — OK, AAD seals length
    const innerPlaintext = concatU8(senderRid, sigEd, sigMlDsa, msgLenBE, messageBytes, pad);

    if (innerPlaintext.length !== PLAINTEXT_TARGET_BYTES_V3) {
        throw new Error(
            `internal: inner len ${innerPlaintext.length} != ${PLAINTEXT_TARGET_BYTES_V3}`,
        );
    }

    // 6. AEAD seal
    const cryptoKey = await importAesKey(aeadKey);
    const nonce = generateNonce();
    const aad = concatU8(new Uint8Array([PROTOCOL_VERSION]), ephXPub, kemCt);
    const ctTag = await aesSeal(cryptoKey, nonce, innerPlaintext, aad);

    // 7. Final wire bytes — always WIRE_TARGET_BYTES, identical to cover frames
    const wire = concatU8(new Uint8Array([PROTOCOL_VERSION]), ephXPub, kemCt, nonce, ctTag);
    if (wire.length !== WIRE_TARGET_BYTES) {
        throw new Error(`internal: wire len ${wire.length} != ${WIRE_TARGET_BYTES}`);
    }
    return wire;
}

/**
 * Open a sealed message — caller iterates over candidate senders.
 *
 * @param {object} myKeys              — { x25519ScanSecret, mlKemSk }
 * @param {Uint8Array} candidatePub_x25519
 * @param {Uint8Array} wireBytes
 * @param {Uint8Array} [candidate_mldsa_pub] — if provided, ML-DSA-65 is
 *                                            verified in addition to Ed25519.
 *                                            If null/absent, sigOk reflects
 *                                            Ed25519 only and pqSigOk=null.
 * @returns {{ plaintext, senderRid, sigOk, edOk, pqSigOk }}
 */
export async function openMessage(myKeys, candidatePub_x25519, wireBytes, candidate_mldsa_pub = null) {
    if (!(wireBytes instanceof Uint8Array)) {
        throw new TypeError("wireBytes must be Uint8Array");
    }
    const minLen = 1 + X25519_PUB_LEN + KEM_CT_LEN + AES_NONCE_LEN + AES_TAG_LEN;
    if (wireBytes.length < minLen) {
        throw new Error(`wire too short: ${wireBytes.length} < ${minLen}`);
    }

    let off = 0;
    const ver = wireBytes[off]; off += 1;
    if (ver !== PROTOCOL_VERSION && ver !== PROTOCOL_VERSION_LEGACY_V2) {
        throw new Error(`unsupported protocol version: ${ver}`);
    }
    const ephXPub = wireBytes.slice(off, off + X25519_PUB_LEN); off += X25519_PUB_LEN;
    const kemCt = wireBytes.slice(off, off + KEM_CT_LEN); off += KEM_CT_LEN;
    const nonce = wireBytes.slice(off, off + AES_NONCE_LEN); off += AES_NONCE_LEN;
    const ctTag = wireBytes.slice(off);

    const pairSs = derivePairSharedSecret(myKeys.x25519ScanSecret, candidatePub_x25519);
    const ephXSs = x25519.getSharedSecret(myKeys.x25519ScanSecret, ephXPub);
    const kemSs = ml_kem768.decapsulate(kemCt, myKeys.mlKemSk);
    const aeadKey = deriveAeadKey(ephXSs, kemSs, pairSs);

    const cryptoKey = await importAesKey(aeadKey);
    // AAD must match the version actually used on the wire.
    const aad = concatU8(new Uint8Array([ver]), ephXPub, kemCt);
    const innerPlaintext = await aesOpen(cryptoKey, nonce, ctTag, aad);

    const minInner = RID_LEN + ED_SIG_LEN + MLDSA_SIG_LEN;
    if (innerPlaintext.length < minInner) {
        throw new Error("inner payload too short");
    }

    let ioff = 0;
    const senderRid = innerPlaintext.slice(ioff, ioff + RID_LEN); ioff += RID_LEN;
    const sigEd = innerPlaintext.slice(ioff, ioff + ED_SIG_LEN); ioff += ED_SIG_LEN;
    const sigMlDsa = innerPlaintext.slice(ioff, ioff + MLDSA_SIG_LEN); ioff += MLDSA_SIG_LEN;

    let messageBytes;
    let msgLenBytes;          // bytes used in sig canonical (v3 has prefix; v2 doesn't)
    if (ver === PROTOCOL_VERSION) {
        // v3: 2-byte BE msg_len, then message, then zero-pad to PLAINTEXT_TARGET_BYTES.
        if (innerPlaintext.length < minInner + MSG_LEN_BYTES) {
            throw new Error("v3 inner: missing msg_len");
        }
        const hi = innerPlaintext[ioff]; const lo = innerPlaintext[ioff + 1];
        const msgLen = (hi << 8) | lo;
        ioff += MSG_LEN_BYTES;
        if (msgLen > MAX_MESSAGE_BYTES || ioff + msgLen > innerPlaintext.length) {
            throw new Error(`v3 inner: bad msg_len ${msgLen}`);
        }
        messageBytes = innerPlaintext.slice(ioff, ioff + msgLen);
        msgLenBytes = new Uint8Array([hi, lo]);
    } else {
        // v2 (legacy): rest of plaintext after fixed sigs is the message.
        messageBytes = innerPlaintext.slice(ioff);
        msgLenBytes = null;
    }

    // Canonical sig blob:
    //   v3: ephXPub || kemCt || msg_len(2) || message
    //   v2: ephXPub || kemCt || message
    const sigBlob = ver === PROTOCOL_VERSION
        ? concatU8(ephXPub, kemCt, msgLenBytes, messageBytes)
        : concatU8(ephXPub, kemCt, messageBytes);

    const edOk = !!ed25519.verify(sigEd, sigBlob, senderRid);

    // CRIT-1: ML-DSA verify — only if we know the sender's mldsa_pub.
    let pqSigOk = null;
    if (candidate_mldsa_pub != null) {
        if (!(candidate_mldsa_pub instanceof Uint8Array) || candidate_mldsa_pub.length !== MLDSA_PUB_LEN) throw new Error("Invalid ML-DSA-65 public key");
        try {
            pqSigOk = !!ml_dsa65.verify(candidate_mldsa_pub, sigBlob, sigMlDsa);
        } catch {
            pqSigOk = false;
        }
    }

    // Aggregate verdict: if PQ pub provided, BOTH must verify (defense-in-depth).
    //                   else require Ed25519 only.
    const sigOk = pqSigOk === null ? edOk : (edOk && pqSigOk);

    return { plaintext: messageBytes, senderRid, sigOk, edOk, pqSigOk };
}

export const SEALED_MSG_OVERHEAD =
    1 + X25519_PUB_LEN + KEM_CT_LEN + AES_NONCE_LEN +
    RID_LEN + ED_SIG_LEN + MLDSA_SIG_LEN + AES_TAG_LEN;
