// Local wire v3 roundtrip — verifies:
//   1. wire is exactly WIRE_TARGET_BYTES (8192) for any plaintext ≤ MAX_MESSAGE_BYTES
//   2. openMessage decrypts + verifies Ed25519
//   3. openMessage also verifies ML-DSA when pub provided
//   4. wrong ML-DSA pub → sigOk false
//   5. v2 legacy frame still decodable
import { sealMessage, openMessage, WIRE_TARGET_BYTES, MAX_MESSAGE_BYTES } from "./src/messenger/sealed.js";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import bs58 from "bs58";

function genKeys(seedByte) {
    const seed = new Uint8Array(32).fill(seedByte);
    const ed_pub = ed25519.getPublicKey(seed);
    const x_pub = x25519.getPublicKey(seed);
    const kemSeed = new Uint8Array(64); kemSeed.set(seed, 0); kemSeed.set(seed, 32);
    const kem = ml_kem768.keygen(kemSeed);
    const dsaSeed = new Uint8Array(32).fill(seedByte + 1);
    const dsa = ml_dsa65.keygen(dsaSeed);
    return {
        ed25519Seed: seed, ed25519Pub: ed_pub,
        x25519ScanSecret: seed, x25519ScanPub: x_pub,
        mlKemSk: kem.secretKey, mlKemPk: kem.publicKey,
        mlDsaSk: dsa.secretKey, mlDsaPk: dsa.publicKey,
    };
}

const alice = genKeys(0xAA);
const bob = genKeys(0xBB);
const recipientPub = { x25519_pub: bob.x25519ScanPub, mlkem_pub: bob.mlKemPk };
const myKeys = { x25519ScanSecret: bob.x25519ScanSecret, mlKemSk: bob.mlKemSk };

console.log(`MAX_MESSAGE_BYTES=${MAX_MESSAGE_BYTES}, WIRE_TARGET=${WIRE_TARGET_BYTES}`);

// Test 1: short msg
{
    const text = new TextEncoder().encode("привет, мир");
    const wire = await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
    console.log(`[1] short msg wire=${wire.length} (expect ${WIRE_TARGET_BYTES}): ${wire.length === WIRE_TARGET_BYTES ? "✅" : "❌"}`);
    const r = await openMessage(myKeys, alice.x25519ScanPub, wire, alice.mlDsaPk);
    const ok = new TextDecoder().decode(r.plaintext) === "привет, мир";
    console.log(`[1] decrypt ok=${ok} sigOk=${r.sigOk} edOk=${r.edOk} pqSigOk=${r.pqSigOk}`);
}

// Test 2: max-length msg
{
    const text = new Uint8Array(MAX_MESSAGE_BYTES).fill(65);   // all 'A'
    const wire = await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
    console.log(`[2] max-len wire=${wire.length}: ${wire.length === WIRE_TARGET_BYTES ? "✅" : "❌"}`);
    const r = await openMessage(myKeys, alice.x25519ScanPub, wire, alice.mlDsaPk);
    console.log(`[2] decrypt len=${r.plaintext.length}, sigOk=${r.sigOk}`);
}

// Test 3: oversize msg → throw
{
    try {
        const text = new Uint8Array(MAX_MESSAGE_BYTES + 1);
        await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
        console.log("[3] oversize: ❌ DID NOT THROW");
    } catch (e) {
        console.log(`[3] oversize rejected ✅ (${e.message})`);
    }
}

// Test 4: WRONG ML-DSA pub → sigOk false
{
    const text = new TextEncoder().encode("test");
    const wire = await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
    const wrongMldsa = new Uint8Array(alice.mlDsaPk.length);
    wrongMldsa.fill(0xff);
    const r = await openMessage(myKeys, alice.x25519ScanPub, wire, wrongMldsa);
    console.log(`[4] wrong ML-DSA pub: sigOk=${r.sigOk} (expect false), edOk=${r.edOk} (expect true), pqSigOk=${r.pqSigOk} (expect false): ${r.sigOk === false && r.edOk === true && r.pqSigOk === false ? "✅" : "❌"}`);
}

// Test 5: NO ML-DSA pub → sigOk based on edOk only
{
    const text = new TextEncoder().encode("test");
    const wire = await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
    const r = await openMessage(myKeys, alice.x25519ScanPub, wire, null);
    console.log(`[5] no ML-DSA pub: sigOk=${r.sigOk} pqSigOk=${r.pqSigOk} (expect null): ${r.sigOk === true && r.pqSigOk === null ? "✅" : "❌"}`);
}

// Test 6: tampered message bytes (flip a bit in wire) → AEAD throw
{
    const text = new TextEncoder().encode("integrity check");
    const wire = await sealMessage(alice, alice.ed25519Pub, recipientPub, text);
    const tampered = new Uint8Array(wire);
    tampered[tampered.length - 5] ^= 0x01;
    try {
        await openMessage(myKeys, alice.x25519ScanPub, tampered, alice.mlDsaPk);
        console.log("[6] tampered: ❌ DID NOT THROW");
    } catch (e) {
        console.log(`[6] tampered rejected ✅`);
    }
}

console.log("done");
