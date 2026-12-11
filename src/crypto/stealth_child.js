import { Bip32PrivateKey } from "#stealth-keys";
import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import { hmac } from "@noble/hashes/hmac";
import { sha512 } from "@noble/hashes/sha2";
import { concatBytes } from "@noble/hashes/utils";

const encoder = new TextEncoder();
const spendingDomain = encoder.encode("LOGOS:STEALTH:V2:SPEND:ROOT");
const chainDomain = encoder.encode("LOGOS:STEALTH:V2:CHAIN");
const publicChildPrefix = Uint8Array.of(2);
const firstChildIndex = new Uint8Array(4);

export function spendingPublicKey(walletSeed) {
    const rootSeed = blake3(spendingDomain, { key: walletSeed });
    try {
        return ed25519.getPublicKey(rootSeed);
    } finally {
        rootSeed.fill(0);
    }
}

export function childPublicKey(spendPublicKey, sharedSecret) {
    const parent = ed25519.ExtendedPoint.fromHex(spendPublicKey);
    if (parent.isSmallOrder() || !parent.isTorsionFree()) {
        throw new Error("invalid spending point");
    }
    const chain = blake3(chainDomain, { key: sharedSecret });
    try {
        const digest = hmac(sha512, chain, concatBytes(publicChildPrefix, spendPublicKey, firstChildIndex));
        let offset = 0n;
        for (let i = 27; i >= 0; i--) {
            offset = (offset << 8n) | BigInt(digest[i]);
        }
        digest.fill(0);
        const tweak = ed25519.ExtendedPoint.BASE.multiplyUnsafe(8n * offset);
        return parent.add(tweak).toRawBytes();
    } finally {
        chain.fill(0);
    }
}


export function signStealthChild(walletSeed, sharedSecret, message) {
    const rootSeed = blake3(spendingDomain, { key: walletSeed });
    const extended = sha512(rootSeed);
    rootSeed.fill(0);
    extended[0] &= 248;
    extended[31] &= 63;
    extended[31] |= 64;
    const chain = blake3(chainDomain, { key: sharedSecret });
    const keyBytes = concatBytes(extended, chain);
    chain.fill(0);
    extended.fill(0);
    let root, child, raw, signature;
    try {
        root = Bip32PrivateKey.from_bytes(keyBytes);
        child = root.derive(0);
        raw = child.to_raw_key();
        signature = raw.sign(message);
        return signature.to_bytes();
    } finally {
        signature?.free();
        raw?.free();
        child?.free();
        root?.free();
        keyBytes.fill(0);
    }
}
