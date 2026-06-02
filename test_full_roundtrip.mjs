// Simulate Alice → server → Bob roundtrip via the actual deployed pipeline.
import { sealMessage, openMessage } from "./src/messenger/sealed.js";
import { dropFrame, pollBatch, setEndpoint } from "./src/messenger/mailbox.js";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import bs58 from "bs58";

// Point at a local or DNS-only messenger server.
// Override via env: LOGOS_MSG_URL=https://msg.example.com node test_full_roundtrip.mjs
// Self-signed certs (dev/local nodes) require NODE_TLS_REJECT_UNAUTHORIZED=0.
setEndpoint(process.env.LOGOS_MSG_URL || "http://127.0.0.1:8443");

function genKeys(seedByte) {
    const seed = new Uint8Array(32).fill(seedByte);
    const ed_pub = ed25519.getPublicKey(seed);
    const x_pub = x25519.getPublicKey(seed);
    const kemSeed = new Uint8Array(64); kemSeed.set(seed,0); kemSeed.set(seed,32);
    const kem = ml_kem768.keygen(kemSeed);
    const dsaSeed = new Uint8Array(32).fill(seedByte + 1);
    const dsa = ml_dsa65.keygen(dsaSeed);
    return {
        secrets: { ed25519Seed: seed, ed25519Pub: ed_pub, x25519ScanSecret: seed, x25519ScanPub: x_pub, mlKemSk: kem.secretKey, mlKemPk: kem.publicKey, mlDsaSk: dsa.secretKey, mlDsaPk: dsa.publicKey },
        rid_bytes: ed_pub, rid_b58: bs58.encode(ed_pub),
    };
}

const alice = genKeys(91);
const bob = genKeys(92);
console.log("alice:", alice.rid_b58);
console.log("bob:", bob.rid_b58);

const msg = new TextEncoder().encode("HELLO BOB through real server");
const wire = await sealMessage(alice.secrets, alice.rid_bytes, { x25519_pub: bob.secrets.x25519ScanPub, mlkem_pub: bob.secrets.mlKemPk }, msg);
console.log("wire len:", wire.length);

console.log("dropping to server...");
const dropRes = await dropFrame(bob.rid_bytes, wire);
console.log("drop result:", dropRes);

console.log("polling as bob...");
const frames = await pollBatch(bob.rid_bytes);
console.log("bob got", frames.length, "frames (incl covers)");

for (const f of frames) {
    if (f.cover) continue;
    if (!f.payload) continue;
    try {
        const r = await openMessage({ x25519ScanSecret: bob.secrets.x25519ScanSecret, mlKemSk: bob.secrets.mlKemSk }, alice.secrets.x25519ScanPub, f.payload);
        console.log("✅ DECRYPTED:", new TextDecoder().decode(r.plaintext), "from:", bs58.encode(r.senderRid));
    } catch (e) {
        console.log("❌ failed to decrypt frame:", e.message);
    }
}
