import { expect, test } from "vitest";
import { x25519 } from "@noble/curves/ed25519";
import { sealMessageV4 } from "../src/messenger/sealed.js";
import { initState, ratchetEncryptStep, ratchetDecryptStep } from "../src/messenger/ratchet.js";

test("a delayed message in a long-lived chain remains decryptable exactly once", () => {
    const a = x25519.utils.randomPrivateKey();
    const b = x25519.utils.randomPrivateKey();
    const ap = x25519.getPublicKey(a);
    const bp = x25519.getPublicKey(b);
    const alice = initState(a, ap, bp);
    const bob = initState(b, bp, ap);
    for (let i = 0; i < 205; i++) {
        const message = ratchetEncryptStep(alice);
        expect(ratchetDecryptStep(bob, message.header)).toEqual(message.mk);
    }
    const late = ratchetEncryptStep(alice);
    const early = ratchetEncryptStep(alice);
    expect(ratchetDecryptStep(bob, early.header)).toEqual(early.mk);
    expect(ratchetDecryptStep(bob, late.header)).toEqual(late.mk);
    const delivered = structuredClone(bob);
    expect(() => ratchetDecryptStep(bob, late.header)).toThrow();
    expect(bob).toEqual(delivered);
});

test("the largest representable chain length survives a change of direction", () => {
    const a = x25519.utils.randomPrivateKey(), b = x25519.utils.randomPrivateKey();
    const alice = initState(a,x25519.getPublicKey(a),x25519.getPublicKey(b));
    const bob = initState(b,x25519.getPublicKey(b),x25519.getPublicKey(a));
    const start = ratchetEncryptStep(alice);
    ratchetDecryptStep(bob,start.header);
    alice.ns = 0xfffffffe;
    expect(ratchetEncryptStep(alice).header.ns).toBe(0xfffffffe);
    const exhausted = structuredClone(alice);
    expect(() => ratchetEncryptStep(alice)).toThrow(/exhausted/);
    expect(alice).toEqual(exhausted);
    const reply = ratchetEncryptStep(bob);
    expect(ratchetDecryptStep(alice,reply.header)).toEqual(reply.mk);
    const resumed = ratchetEncryptStep(alice);
    expect(resumed.header.pn).toBe(0xffffffff);
    expect(resumed.header.ns).toBe(0);
});

test("v4 refuses counters which cannot be encoded exactly before using a KEM key", async () => {
    const mk = new Uint8Array(32);
    for (const invalid of [-1,0x100000000,1.5,NaN]) {
        for (const field of ["pn","ns"]) {
            const header = {dhs_pub:mk,pn:0,ns:0,[field]:invalid};
            await expect(sealMessageV4({},mk,new Uint8Array(),new Uint8Array(),{mk,header})).rejects.toThrow(/invalid message counter/);
        }
    }
});
