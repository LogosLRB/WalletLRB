// State transitions and round trips. These checks do not prove forward secrecy.
import assert from "node:assert/strict";
import { timingSafeEqual } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519";
import {
    initState, ratchetEncryptStep, ratchetDecryptStep,
    serializeState, deserializeState,
} from "./src/messenger/ratchet.js";

function fixture(byte) {
    const sk = new Uint8Array(32).fill(byte);
    return { sk, pk: x25519.getPublicKey(sk) };
}

function deliver(receiver, { header, mk }) {
    const received = ratchetDecryptStep(receiver, header);
    // Compare booleans so assertion diagnostics never print key material.
    assert.ok(timingSafeEqual(received, mk), "message keys should match");
}

const a = fixture(0xa1), b = fixture(0xb2);
const alice = initState(a.sk, a.pk, b.pk);
const bob = initState(b.sk, b.pk, a.pk);
const bootstrap = alice.rk;
const first = ratchetEncryptStep(alice);
assert.ok(alice.rk !== bootstrap, "initial DH step must advance the root");
deliver(bob, first);
const root = alice.rk;
let previous = first.mk;
for (let i = 1; i < 3; i++) {
    const chain = alice.cks;
    const message = ratchetEncryptStep(alice);
    assert.ok(alice.rk === root, "same DH chain must keep its root");
    assert.ok(alice.cks !== chain, "sending chain must advance");
    assert.ok(!timingSafeEqual(message.mk, previous), "message key must advance");
    assert.equal(message.header.ns, i);
    previous = message.mk;
    deliver(bob, message);
}

deliver(alice, ratchetEncryptStep(bob));
assert.ok(alice.rk !== root, "new peer DH step must advance the root");
const next = ratchetEncryptStep(alice);
assert.equal(next.header.pn, 3);
assert.equal(next.header.ns, 0);
deliver(bob, next);

const burst = Array.from({ length: 5 }, () => ratchetEncryptStep(alice));
deliver(bob, burst[2]);
assert.equal(Object.keys(bob.skipped).length, 2);
const restored = deserializeState(serializeState(bob));
assert.ok(serializeState(restored) === serializeState(bob), "state must round-trip");
for (const index of [0, 1, 3, 4]) deliver(restored, burst[index]);
assert.equal(Object.keys(restored.skipped).length, 0);
deliver(alice, ratchetEncryptStep(restored));
console.log("PASS ratchet chain, DH rotation, ordering and restored session");
