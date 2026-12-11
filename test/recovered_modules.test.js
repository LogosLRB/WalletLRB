import { describe, expect, it } from "vitest";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import { concatBytes } from "@noble/hashes/utils";
import { Bip32PublicKey } from "#stealth-keys";
import { keygen, verify } from "../src/crypto/ml_dsa.js";
import { childPublicKey, signStealthChild, spendingPublicKey } from "../src/crypto/stealth_child.js";
import { signMailboxAction } from "../src/messenger/auth.js";
import { solvePow } from "../src/messenger/pow.js";
import { padJson } from "../src/messenger/padding.js";
import * as mlKem from "../src/crypto/ml_kem.js";
import { generateStealthOutput } from "../src/stealth.js";
import { scanBlock } from "../src/stealth_scan.js";

describe("restored protocol helpers", () => {
    it("matches the deployed BIP32 public child derivation", () => {
        for (const n of [1, 25, 255]) {
            const parent = spendingPublicKey(new Uint8Array(32).fill(n));
            const secret = new Uint8Array(32).fill(n ^ 42);
            const chain = blake3(new TextEncoder().encode("LOGOS:STEALTH:V2:CHAIN"), { key: secret });
            const root = Bip32PublicKey.from_bytes(concatBytes(parent, chain));
            const child = root.derive(0);
            const raw = child.to_raw_key();
            try {
                const childPub = childPublicKey(parent, secret);
                expect(childPub).toEqual(raw.as_bytes());
                const message = new Uint8Array([5, 65, 17]);
                const signature = signStealthChild(new Uint8Array(32).fill(n), secret, message);
                expect(ed25519.verify(signature, message, childPub, { zip215: false })).toBe(true);
            } finally {
                raw.free();
                child.free();
                root.free();
            }
        }
    });

    it("recovers a V2 output by scanning its synthetic block", () => {
        const scanKey = new Uint8Array(32).fill(8);
        const kem = mlKem.keygen(new Uint8Array(64).fill(9));
        const spending = spendingPublicKey(new Uint8Array(32).fill(10));
        const output = generateStealthOutput({
            scan_pub_x25519: x25519.getPublicKey(scanKey),
            scan_pub_mlkem: kem.publicKey,
            spend_pub: spending,
        });
        const block = { height: 7, txs: [{
            id: "synthetic-output", amount: 100, to: output.stealth_rid,
            stealth_meta: output,
        }] };
        const scanKeys = {
            scan_sk_x25519: scanKey, scan_sk_mlkem: kem.secretKey, spend_pub: spending,
        };
        const [match] = scanBlock(block, scanKeys);
        expect(match?.stealth_rid).toBe(output.stealth_rid);
        expect(match.chain_secret).toHaveLength(32);
        expect(match.spend_seed).toBeUndefined();
        expect(scanBlock(block, { ...scanKeys, spend_pub: spendingPublicKey(scanKey) })).toEqual([]);
    });

    it("produces both signatures over the same deployed mailbox message", () => {
        const ed25519Seed = new Uint8Array(32).fill(17);
        const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
        const pq = keygen(new Uint8Array(32).fill(30));
        const { auth, references } = signMailboxAction(
            { ed25519Seed, ed25519Pub, mlDsaSk: pq.secretKey, mlDsaPk: pq.publicKey },
            "poll",
            "https://relay.example.test/path/",
        );
        expect(auth.audience).toBe("https://relay.example.test/path");
        expect(auth.expires - auth.issued).toBe(60);
        const message = new TextEncoder().encode(JSON.stringify([
            "LOGOS:MESSENGER:MAILBOX", 2, auth.audience, auth.owner, "poll",
            auth.issued, auth.expires, auth.nonce, references,
        ]));
        expect(ed25519.verify(Buffer.from(auth.ed, "base64"), message, ed25519Pub)).toBe(true);
        expect(verify(Buffer.from(auth.pq, "base64"), message, pq.publicKey)).toBe(true);
    });

    it("preserves UTF-8 data and handles the zero-bit work profile", async () => {
        const text = "проверка 🌐";
        const padded = padJson({ text });
        expect(Buffer.byteLength(padded)).toBe(11264);
        expect(JSON.parse(padded).text).toBe(text);
        await expect(solvePow(new Uint8Array(32), 1, 2, 0)).resolves.toBe(0);
    });
});
