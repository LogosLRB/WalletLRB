import { expect, it } from "vitest";
import { keygen as ed } from "../src/crypto/ed25519.js";
import { keygen as pq } from "../src/crypto/ml_dsa.js";
import { protectedAccount, signPinnedPayment } from "../src/payment_policy.js";
import { ridFromEd25519Pub } from "../src/tx.js";
const a = ed(), b = pq();
const keys = { ed25519Pub:a.publicKey, ed25519Seed:a.secretKey, mlDsaPk:b.publicKey, mlDsaSk:b.secretKey };
const pin = "f1".repeat(32);
const head = { committed_payment_addresses:true, payment_network_domain:pin };
const account = protectedAccount(head,pin,keys);
const fields = { from:account.address, to:ridFromEd25519Pub(ed().publicKey), amount:10, nonce:1, fee:0 };
it("enables a committed payment only for a matching local pin", () => {
    expect(account.address).toMatch(/^lrbpq2_/);
    const tx = signPinnedPayment(head,pin,keys,fields,pin);
    expect(tx.network_domain).toBe(pin);
    expect(tx.pq_sig_hex.length).toBe(6618);
    expect(tx.sig_hex.length).toBe(128);
});
it("never downgrades missing capabilities or missing pins", () => {
    for (const [h, p] of [[{},pin],[{ hybrid_payment_addresses:true },pin],
        [{ ...head, committed_payment_addresses:false },pin],[head,undefined],
        [head, "ea".repeat(32)],[{...head, payment_network_domain:"x"},"x"]]) {
        expect(protectedAccount(h,p,keys).address).toBeUndefined();
        expect(() => signPinnedPayment(h,p,keys,fields,pin)).toThrow();
    }
});
it("blocks incomplete key recovery", () => {
    for (const name of Object.keys(keys)) {
        const partial = { ...keys, [name]:null };
        expect(protectedAccount(head,pin,partial).address).toBeUndefined();
    }
});
it("checks for account or network changes after confirmation", () => {
    expect(() => signPinnedPayment(head,pin,keys,fields,"4b".repeat(32))).toThrow();
    expect(() => signPinnedPayment(head,pin,keys,{ ...fields, from:fields.to },pin)).toThrow();
});

import { paymentReceipt } from "../src/payment_policy.js";
const id = "39".repeat(32);
const known = { ...head, height: 11, finalized: 10 };
const done = { txid:id, status:"finalized", height:10 };
it("distinguishes finality from API acceptance and inclusion",()=>{
    for(const status of ["pending","accepted","included","expired","rejected"]){
        const result=paymentReceipt(id,pin,{...done,status},known);
        expect(result.state).not.toBe("finalized");
        expect(result.terminal).toBe(["expired","rejected"].includes(status));
    }
    expect(paymentReceipt(id,pin,done,known)).toEqual({state:"finalized",height:10,terminal:true});
});
it("requires the expected ID, pinned chain and consistent finality height",()=>{
    for(const receipt of [{...done,txid:"1".repeat(64)}, {...done,height:11}, {...done,height:0},
        {...done,height:null}, {...done,height:"10"}, {...done,height:1.5},null])
        expect(paymentReceipt(id,pin,receipt,known).state).toBe("unknown");
    for(const h of [null, {...known,finalized:12}, {...known,height:9}, {...known,finalized:undefined},
        {...known,payment_network_domain:"ff".repeat(32)}])
        expect(paymentReceipt(id,pin,done,h).state).toBe("unknown");
});
