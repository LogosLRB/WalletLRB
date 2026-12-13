import { it, expect, vi, beforeEach, afterEach } from "vitest";
import { keygen as ed } from "../src/crypto/ed25519.js";
import { keygen as pq } from "../src/crypto/ml_dsa.js";
import { committedPaymentRid, ridFromEd25519Pub } from "../src/tx.js";
import { protectedAccount, signPinnedPayment, paymentReceipt, checkSignedPayment } from "../src/payment_policy.js";

const a=ed(), b=pq(), pin="91".repeat(32), id="97".repeat(32);
const chain="logos-lrb21-test-"+"2e".repeat(16);
const keys={ed25519Pub:a.publicKey, ed25519Seed:a.secretKey, mlDsaPk:b.publicKey, mlDsaSk:b.secretKey};
const head={chain_id:chain, testnet:true, synthetic_only:true, threshold:3, signed_blocks:30, height:30,
    finalized:30, operations:["hybrid_payment"], payment_network_domain:pin, committed_payment_addresses:true};
const receipt={status:"finalized",txid:id,height:25};
const fields={from:committedPaymentRid(a.publicKey,b.publicKey),to:committedPaymentRid(ed().publicKey,pq().publicKey),
              nonce:1n,amount:10n,fee:783n};
beforeEach(()=>{
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chain);
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",pin);
});
afterEach(()=>vi.unstubAllEnvs());
it("accepts the exact signed release profile and a node receipt",()=>{
    const body=signPinnedPayment(head,pin,keys,fields,pin);
    checkSignedPayment(JSON.parse(JSON.stringify(body)),fields,pin);
    expect(paymentReceipt(id,pin,receipt,head).state).toBe("finalized");
});
it.each(Object.keys(head))("requires the declared profile attribute %s",key=>{
    const current={...head};delete current[key];
    expect(protectedAccount(current,pin,keys).error).toBeTruthy();
    expect(()=>signPinnedPayment(current,pin,keys,fields,pin)).toThrow();
    expect(paymentReceipt(id,pin,receipt,current).state).toBe("unknown");
});
it("requires the build pins and the qualified operation list",()=>{
    for(const delta of [{threshold:2},{testnet:false},{synthetic_only:false},{signed_blocks:29},
        {operations:["hybrid_payment","other"]},{finalized:29},{chain_id:chain+"0"}]){
        expect(()=>signPinnedPayment({...head,...delta},pin,keys,fields,pin)).toThrow();
    }
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",undefined);
    expect(protectedAccount(head,pin,keys).error).toBeTruthy();
});
it("restricts the recipient format in the synthetic Testnet",()=>{
    expect(()=>signPinnedPayment(head,pin,keys,{...fields,to:ridFromEd25519Pub(a.publicKey)},pin)).toThrow();
});
it("requires both signature checks, domain, account and confirmed quantities",()=>{
    const body=signPinnedPayment(head,pin,keys,fields,pin);
    for(const name of ["sig_hex","pq_sig_hex","ed_pk_hex","pq_pk_hex","network_domain"]){
        const value=body[name], change=(value[0]==="1"?"2":"1")+value.slice(1);
        expect(()=>checkSignedPayment({...body,[name]:change},fields,pin)).toThrow();
    }
    for (const name of ["amount","nonce","fee"])
        expect(()=>checkSignedPayment(body,{...fields,[name]:fields[name]+1n},pin)).toThrow();
});
