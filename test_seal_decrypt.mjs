import { sealMessage, openMessage } from "./src/messenger/sealed.js";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import bs58 from "bs58";

function genKeys(seedByte) {
    const seed = new Uint8Array(32).fill(seedByte);
    const ed_pub = ed25519.getPublicKey(seed);
    const x_pub = x25519.getPublicKey(seed);
    const kemSeed = new Uint8Array(64); kemSeed.set(seed,0); kemSeed.set(seed,32);
    const kem = ml_kem768.keygen(kemSeed);
    const dsaSeed = new Uint8Array(32).fill(seedByte + 1);
    const dsa = ml_dsa65.keygen(dsaSeed);
    return {
        secrets: {
            ed25519Seed: seed, ed25519Pub: ed_pub,
            x25519ScanSecret: seed, x25519ScanPub: x_pub,
            mlKemSk: kem.secretKey, mlKemPk: kem.publicKey,
            mlDsaSk: dsa.secretKey, mlDsaPk: dsa.publicKey,
        },
        rid_bytes: ed_pub,
        rid_b58: bs58.encode(ed_pub),
    };
}

const alice = genKeys(11);   // sender
const bob = genKeys(22);     // recipient

console.log("alice rid:", alice.rid_b58);
console.log("bob rid:", bob.rid_b58);

// Alice seals a message to Bob
const plaintext = new TextEncoder().encode("hello bob");
const wire = await sealMessage(
    alice.secrets,
    alice.rid_bytes,
    { x25519_pub: bob.secrets.x25519ScanPub, mlkem_pub: bob.secrets.mlKemPk },
    plaintext,
);
console.log("wire len:", wire.length);

// Bob opens — needs alice's x25519_pub as the "candidate"
const result = await openMessage(
    {
        x25519ScanSecret: bob.secrets.x25519ScanSecret,
        mlKemSk: bob.secrets.mlKemSk,
    },
    alice.secrets.x25519ScanPub,
    wire,
);
console.log("decrypt OK:", new TextDecoder().decode(result.plaintext));
console.log("sender_rid match:", bs58.encode(result.senderRid) === alice.rid_b58);
console.log("sigOk:", result.sigOk);
