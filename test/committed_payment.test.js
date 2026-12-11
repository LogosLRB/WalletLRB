import { expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import { committedPaymentRid, ridFromEd25519Pub, signCommittedPayment } from "../src/tx.js";
import { keygen } from "../src/crypto/ml_dsa.js";

it("matches the Rust address and authorizes only the committed key pair", () => {
    const seed = new Uint8Array(32).fill(14);
    const edPublic = ed25519.getPublicKey(seed);
    expect(committedPaymentRid(edPublic, new Uint8Array(1952).fill(11)))
        .toBe("lrbpq2_9seDm8RQ8Q2X3e8TC2FrtndnJtEr7BssjSyg2i1W4ToRJp2w5");

    const keys = keygen(new Uint8Array(32).fill(22));
    const from = committedPaymentRid(edPublic, keys.publicKey);
    const to = ridFromEd25519Pub(ed25519.getPublicKey(new Uint8Array(32).fill(15)));
    const fields = { from, to, amount: 100n, nonce: 1n, fee: 0n,
        ed25519Seed: seed, mlDsaPk: keys.publicKey, mlDsaSk: keys.secretKey };
    const body = signCommittedPayment(fields);
    expect(body.ed_pk_hex).toBe(Buffer.from(edPublic).toString("hex"));
    expect(body.pq_sig_hex.length).toBe(6618);
    expect(() => signCommittedPayment({ ...fields, mlDsaPk: new Uint8Array(1952) })).toThrow();
});
