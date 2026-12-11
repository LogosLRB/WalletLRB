import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { generateNonce, importKey, open, seal } from "./crypto/aes_gcm.js";
import { childPublicKey, signStealthChild, spendingPublicKey } from "./crypto/stealth_child.js";
import { scanBlock } from "./stealth_scan.js";
import { protectInboxItem } from "./wallet_store.js";
import { keygen } from "./crypto/ml_dsa.js";
import { signLgnTransferV559 } from "./tx.js";
import { asU64 } from "./uint.js";
import { transferDebit } from "./fees.js";
import { paymentAddress } from "./payment_recipient.js";

const encoder = new TextEncoder();
const inboxKeyDomain = encoder.encode("LOGOS:KEYSTORE:INBOX:V1");

async function inboxKey(seed) {
    const key = blake3(inboxKeyDomain, { key: seed });
    try {
        return await importKey(key);
    } finally {
        key.fill(0);
    }
}

export async function protectLegacyInbox(chain, secrets, inbox) {
    const pending = inbox.filter((item) => item.spend_seed_hex);
    if (!pending.length) return;
    const owner = bs58.encode(ed25519.getPublicKey(secrets.ed25519Seed));
    const key = await inboxKey(secrets.ed25519Seed);
    const scanSecrets = {
        scan_sk_x25519: secrets.x25519ScanSecret,
        scan_sk_mlkem: secrets.mlKemSk,
        spend_pub: spendingPublicKey(secrets.ed25519Seed),
    };
    for (const item of pending) {
        const response = await chain.publicBlocks(item.block_height, 1);
        const block = response.blocks?.find((entry) => entry.height === item.block_height);
        const outputs = scanBlock(block, scanSecrets);
        const seed = outputs.find((entry) =>
            entry.tx_id === item.tx_id && entry.stealth_rid === item.stealth_rid
        )?.spend_seed;
        try {
            if (!seed || bytesToHex(seed) !== item.spend_seed_hex) continue;
            const aad = encoder.encode(JSON.stringify(["LOGOS:INBOX:V1", item.tx_id, item.stealth_rid]));
            const nonce = generateNonce();
            const cipher = await seal(key, nonce, seed, aad);
            const opened = await open(key, nonce, cipher, aad);
            try {
                if (bs58.encode(ed25519.getPublicKey(opened)) !== item.stealth_rid) {
                    throw new Error("legacy output key verification failed");
                }
            } finally {
                opened.fill(0);
            }
            await protectInboxItem(item, { nonce: bytesToHex(nonce), cipher: bytesToHex(cipher) }, owner);
        } finally {
            for (const output of outputs) {
                output.spend_seed?.fill(0);
                output.chain_secret?.fill(0);
            }
        }
    }
}


export async function spendInboxOutput(chain, secrets, item, { to, amount, fee, expectedNonce, isCurrent }) {
    const senderKey = paymentAddress(item.stealth_rid, { allowHybrid: false });
    const destination = paymentAddress(to);
    if (!senderKey || !destination || destination.address === senderKey.address) {
        throw new Error("Недействительный адрес перевода");
    }
    const owner = bs58.encode(ed25519.getPublicKey(secrets.ed25519Seed));
    if (item.owner_rid && item.owner_rid !== owner) throw new Error("Выход принадлежит другому кошельку");
    const balance = await chain.balance(senderKey.address);
    const nonce = asU64(balance.nonce);
    if (nonce !== expectedNonce || transferDebit(amount, fee).total > asU64(balance.balance)) {
        throw new Error("Баланс выхода изменился. Подтвердите заново.");
    }
    let seed, chainSecret, keys, pqSeed;
    try {
        if (item.sealed_seed) {
            const aad = encoder.encode(JSON.stringify(["LOGOS:INBOX:V1", item.tx_id, item.stealth_rid]));
            seed = await open(await inboxKey(secrets.ed25519Seed), hexToBytes(item.sealed_seed.nonce),
                hexToBytes(item.sealed_seed.cipher), aad);
        } else {
            const reply = await chain.publicBlocks(item.block_height, 1);
            const block = reply.blocks?.find((entry) => entry.height === item.block_height);
            const outputs = scanBlock(block, {
                scan_sk_x25519: secrets.x25519ScanSecret,
                scan_sk_mlkem: secrets.mlKemSk,
                spend_pub: spendingPublicKey(secrets.ed25519Seed),
            });
            for (const output of outputs) {
                if (output.tx_id === item.tx_id && output.stealth_rid === senderKey.address && !seed && !chainSecret) {
                    seed = output.spend_seed;
                    chainSecret = output.chain_secret;
                } else {
                    output.spend_seed?.fill(0);
                    output.chain_secret?.fill(0);
                }
            }
        }
        const pub = chainSecret ? childPublicKey(spendingPublicKey(secrets.ed25519Seed), chainSecret)
            : seed && ed25519.getPublicKey(seed);
        if (!pub || bs58.encode(pub) !== senderKey.address) throw new Error("Не удалось восстановить ключ выхода");
        if (!isCurrent()) throw new Error("Кошелёк или сеть изменились");
        const ridBytes = bs58.decode(senderKey.address);
        const pqDomain = encoder.encode("LOGOS:STEALTH:V2:OUTPUT:MLDSA");
        const data = new Uint8Array(pqDomain.length + ridBytes.length);
        data.set(pqDomain); data.set(ridBytes, pqDomain.length);
        pqSeed = blake3(data, { key: secrets.ed25519Seed });
        keys = keygen(pqSeed);
        const tx = signLgnTransferV559({
            from: senderKey.address, to: destination.address, amount, fee, nonce: nonce + 1n,
            ed25519Seed: seed, mlDsaPk: keys.publicKey, mlDsaSk: keys.secretKey,
            signMessage: chainSecret ? (message) => signStealthChild(secrets.ed25519Seed, chainSecret, message) : undefined,
        });
        if (!isCurrent()) throw new Error("Кошелёк или сеть изменились");
        const result = await chain.submitTx(tx);
        if (!result?.ok) throw new Error(result?.info ?? "Транзакция отклонена");
        return result;
    } finally {
        seed?.fill(0);
        chainSecret?.fill(0);
        keys?.secretKey.fill(0);
        pqSeed?.fill(0);
    }
}
