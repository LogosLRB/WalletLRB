// E2E test for wire v4 (Double Ratchet + ML-KEM hybrid)
import {
    sealMessageV4, openMessageV4, parseWireV4,
    WIRE_TARGET_BYTES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION_V4,
} from "./src/messenger/sealed.js";
import { initState, ratchetEncryptStep, ratchetDecryptStep } from "./src/messenger/ratchet.js";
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

const alice = genKeys(0xA1);
const bob   = genKeys(0xB2);

let stateA = initState(alice.x25519ScanSecret, alice.x25519ScanPub, bob.x25519ScanPub);
let stateB = initState(bob.x25519ScanSecret, bob.x25519ScanPub, alice.x25519ScanPub);

console.log(`MAX_MESSAGE_BYTES=${MAX_MESSAGE_BYTES}, WIRE_TARGET=${WIRE_TARGET_BYTES}, PROTOCOL_VERSION_V4=${PROTOCOL_VERSION_V4}`);

async function send_AB(text) {
    const plaintext = new TextEncoder().encode(text);
    const step = ratchetEncryptStep(stateA);
    const wire = await sealMessageV4(
        alice, alice.ed25519Pub, bob.mlKemPk, plaintext, step,
    );
    return { wire, expected_mk: Buffer.from(step.mk).toString("hex") };
}

async function recv_B(wire) {
    const parsed = parseWireV4(wire);
    const mk = ratchetDecryptStep(stateB, parsed.header);
    const r = await openMessageV4(mk, parsed.header, parsed.kemCt, parsed.nonce, parsed.ctTag, bob.mlKemSk, alice.mlDsaPk);
    return { mk_hex: Buffer.from(mk).toString("hex"), result: r };
}

console.log("=== Test 1: A → B simple roundtrip ===");
const t1_text = "привет Bob через DR";
const t1 = await send_AB(t1_text);
console.log(`  wire size: ${t1.wire.length} (expect 8192): ${t1.wire.length === 8192 ? "✅" : "❌"}`);
const t1_r = await recv_B(t1.wire);
const t1_dec = new TextDecoder().decode(t1_r.result.plaintext);
console.log(`  decrypted: "${t1_dec}" (expect "${t1_text}"): ${t1_dec === t1_text ? "✅" : "❌"}`);
console.log(`  sig OK: ${t1_r.result.sigOk}, ed: ${t1_r.result.edOk}, pq: ${t1_r.result.pqSigOk}`);
console.log(`  mk match: ${t1_r.mk_hex === t1.expected_mk ? "✅" : "❌"}`);

console.log("=== Test 2: A sends 5 more (chain key advance, no DH ratchet) ===");
for (let i = 0; i < 5; i++) {
    const t = await send_AB(`msg ${i}`);
    const r = await recv_B(t.wire);
    const ok = new TextDecoder().decode(r.result.plaintext) === `msg ${i}`;
    console.log(`  [${i}] wire=${t.wire.length}, decrypt=${ok ? "✅" : "❌"}, sigOk=${r.result.sigOk}`);
}

console.log("=== Test 3: B replies, A receives (DH ratchet rolls Alice's recv chain) ===");
async function send_BA(text) {
    const pt = new TextEncoder().encode(text);
    const step = ratchetEncryptStep(stateB);
    return await sealMessageV4(bob, bob.ed25519Pub, alice.mlKemPk, pt, step);
}
async function recv_A(wire) {
    const parsed = parseWireV4(wire);
    const mk = ratchetDecryptStep(stateA, parsed.header);
    return await openMessageV4(mk, parsed.header, parsed.kemCt, parsed.nonce, parsed.ctTag, alice.mlKemSk, bob.mlDsaPk);
}
const reply = await send_BA("привет Alice from Bob");
const reply_r = await recv_A(reply);
console.log(`  decrypted: "${new TextDecoder().decode(reply_r.plaintext)}" sigOk=${reply_r.sigOk}`);

console.log("=== Test 4: A sends after DH ratchet (new sending chain) ===");
const t4 = await send_AB("after ratchet");
const t4_r = await recv_B(t4.wire);
const t4_ok = new TextDecoder().decode(t4_r.result.plaintext) === "after ratchet" && t4_r.result.sigOk;
console.log(`  new chain msg: ${t4_ok ? "✅" : "❌"}`);

console.log("=== Test 5: out-of-order ===");
const burst = [];
for (let i = 0; i < 4; i++) burst.push(await send_AB(`burst ${i}`));
// Bob receives them in order [2, 0, 1, 3]
for (const i of [2, 0, 1, 3]) {
    try {
        const r = await recv_B(burst[i].wire);
        const ok = new TextDecoder().decode(r.result.plaintext) === `burst ${i}` && r.result.sigOk;
        console.log(`  [oo ${i}] ${ok ? "✅" : "❌"}`);
    } catch (e) {
        console.log(`  [oo ${i}] ❌ ${e.message}`);
    }
}

console.log("=== Test 6: Tampered wire (flip 1 byte in AEAD) → throw ===");
const t6 = await send_AB("integrity");
const tamp = new Uint8Array(t6.wire); tamp[tamp.length - 5] ^= 1;
try {
    await recv_B(tamp);
    console.log("  ❌ DID NOT THROW");
} catch (e) {
    console.log("  ✅ tampered rejected");
}

console.log("done");
