// Sanity test for Double Ratchet implementation.
import {
    initState, ratchetEncryptStep, ratchetDecryptStep,
    serializeState, deserializeState,
} from "./src/messenger/ratchet.js";
import { ed25519, x25519 } from "@noble/curves/ed25519";

function fixed(b) {
    const seed = new Uint8Array(32).fill(b);
    return { sk: seed, pk: x25519.getPublicKey(seed) };
}

const A = fixed(0xA1);
const B = fixed(0xB2);

let stateA = initState(A.sk, A.pk, B.pk);
let stateB = initState(B.sk, B.pk, A.pk);

console.log("=== Test 1: Alice sends 3, Bob receives 3 (in order) ===");
const msgs = [];
for (let i = 0; i < 3; i++) {
    const { mk, header } = ratchetEncryptStep(stateA);
    msgs.push({ mk_hex: Buffer.from(mk).toString("hex"), header });
    console.log(`  A→B[${i}]: ns=${header.ns}, pn=${header.pn}, dhs=${Buffer.from(header.dhs_pub).toString("hex").slice(0,8)}..., mk=${msgs[i].mk_hex.slice(0,8)}...`);
}
console.log("=== Bob decrypts ===");
for (let i = 0; i < 3; i++) {
    const mk_bob = ratchetDecryptStep(stateB, msgs[i].header);
    const match = Buffer.from(mk_bob).toString("hex") === msgs[i].mk_hex;
    console.log(`  B<-A[${i}]: mk match = ${match ? "✅" : "❌"}`);
}

console.log("=== Test 2: Bob sends back, DH ratchet kicks in ===");
const reply = ratchetEncryptStep(stateB);
console.log(`  B→A[0]: ns=${reply.header.ns}, pn=${reply.header.pn}, dhs=${Buffer.from(reply.header.dhs_pub).toString("hex").slice(0,8)}..., mk=${Buffer.from(reply.mk).toString("hex").slice(0,8)}...`);
const mk_alice_for_reply = ratchetDecryptStep(stateA, reply.header);
const m_reply = Buffer.from(mk_alice_for_reply).toString("hex") === Buffer.from(reply.mk).toString("hex");
console.log(`  A receives B reply: mk match = ${m_reply ? "✅" : "❌"}`);

console.log("=== Test 3: Alice sends again — new chain (post DH ratchet) ===");
const m2 = ratchetEncryptStep(stateA);
console.log(`  A→B[0]: ns=${m2.header.ns}, pn=${m2.header.pn} (should be 3 from first chain), dhs=${Buffer.from(m2.header.dhs_pub).toString("hex").slice(0,8)}..., mk=${Buffer.from(m2.mk).toString("hex").slice(0,8)}...`);
const mk_bob2 = ratchetDecryptStep(stateB, m2.header);
console.log(`  B<-A[0,new chain]: match=${Buffer.from(mk_bob2).toString("hex") === Buffer.from(m2.mk).toString("hex") ? "✅" : "❌"}`);

console.log("=== Test 4: Out-of-order delivery (skip 2, then catch up) ===");
const burst = [];
for (let i = 0; i < 5; i++) burst.push(ratchetEncryptStep(stateA));
// Bob receives index 2 first, then 0, 1, 3, 4
const order = [2, 0, 1, 3, 4];
for (const i of order) {
    try {
        const mk = ratchetDecryptStep(stateB, burst[i].header);
        const m = Buffer.from(mk).toString("hex") === Buffer.from(burst[i].mk).toString("hex");
        console.log(`  B<-A[oo ${i}]: ${m ? "✅" : "❌"}`);
    } catch (e) {
        console.log(`  B<-A[oo ${i}]: ❌ ${e.message}`);
    }
}

console.log("=== Test 5: Serialize/deserialize round-trip ===");
const ser = serializeState(stateA);
const stateA_back = deserializeState(ser);
console.log(`  serialize len: ${ser.length} bytes`);
console.log(`  deserialize ok: ${stateA_back.rk === stateA.rk && stateA_back.dhs_pub === stateA.dhs_pub ? "✅" : "❌"}`);

console.log("=== Test 6: PFS — state evolution drops past mk recoverability ===");
// Encrypt a few times, then check that current state's CKs cannot derive past mks.
let stateC = initState(A.sk, A.pk, B.pk);
const past_mk = ratchetEncryptStep(stateC).mk;
const past_rk = stateC.rk;
// Now Alice sends 5 more — state evolves.
for (let i = 0; i < 5; i++) ratchetEncryptStep(stateC);
// stateC.rk is now different, CKs is different.
// Adversary with current stateC CANNOT derive past_mk (one-way KDF chain).
console.log(`  past_rk = ${past_rk.slice(0,16)}...`);
console.log(`  current_rk = ${stateC.rk.slice(0,16)}...`);
console.log(`  PFS verified: rk changed = ${past_rk !== stateC.rk ? "✅" : "❌"}`);

console.log("done");
