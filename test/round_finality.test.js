import { it, expect, vi, afterEach } from "vitest";
import { keygen as ed, sign as classical } from "../src/crypto/ed25519.js";
import { keygen as pq, sign as postQuantum } from "../src/crypto/ml_dsa.js";
import { committedPaymentRid, signCommittedPayment } from "../src/tx.js";
import { computeTxId } from "../src/canonical.js";
import { checkLedgerReceipt, verifyFinality } from "../src/round_finality.js";
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

const chain = "logos-lrb21-test-" + "aa".repeat(16);
const pair = () => ({ a: ed(), b: pq() });
const id = k => committedPaymentRid(k.a.publicKey, k.b.publicKey);
const keys = Array.from({length: 4}, pair), A = pair(), B = pair();
const members = keys.map(k => ({ed: [...k.a.publicKey], ml: [...k.b.publicKey]}));
const allocation = {chain_id: chain, validators: keys.map(k => ({pubkey_hex: bytesToHex(k.a.publicKey)}))};
const feed = {sources: members.map((id,group) => ({id,group}))};
const wire = x => new TextEncoder().encode(JSON.stringify(x));
const profile = ["LOGOS/TESTNET21/GENESIS/v1","4/3+dual-from-1",allocation,members,feed,id(A),true,0,8,0];
const network = blake3(wire(profile)), domain = bytesToHex(network);
function sample(height=233,epoch=1) {
    const signed = signCommittedPayment({from:id(A),to:id(B),amount:17,fee:783,nonce:1,networkDomain:domain,
        ed25519Seed:A.a.secretKey,mlDsaPk:A.b.publicKey,mlDsaSk:A.b.secretKey});
    const txid = computeTxId({...signed,pq_public_key:A.b.publicKey});
    const record = { txid, height, from:id(A),to:id(B),amount:17,nonce:1,timestamp_ms:13 };
    const tx = {id:txid,from:id(A),to:id(B),amount:17,nonce:1,public_key:[...A.a.publicKey],
        signature:[...hexToBytes(signed.sig_hex)],fee:783,network_domain:domain,bundle_verified:false,
        pq_public_key:signed.pq_pk_hex,pq_signature:signed.pq_sig_hex};
    const block = {height,prev_hash:"77".repeat(32),block_hash:"33".repeat(32),timestamp_ms:13,txs:[tx]};
    const proposal = {block, observations:[]};
    const context = [...blake3(wire(["LOGOS/LAB12/ROUND",[...network],members,feed,epoch,height,block.prev_hash]))];
    const value = [...blake3(wire(proposal))];
    const votes = keys.map((k,voter) => {
        const message = wire([context,7,"Precommit",value,voter]);
        return {round:7,step:"Precommit",value,voter,sig:{
            ed:[...classical(message,k.a.secretKey)], ml:[...postQuantum(message,k.b.secretKey)]}};
    });
    record.proof = {format:"round21-v1",genesis:JSON.stringify(profile),value:JSON.stringify(proposal),votes};
    return {record, expected:{txid,domain,chain,height}};
}
const { record, expected } = sample();
afterEach(()=>vi.unstubAllEnvs());
it("verifies all three or four dual precommits for a local transfer",()=>{
    for (const n of [3,4]) {
        const r = structuredClone(record);
        r.proof.votes.length=n;
        expect(verifyFinality(r,expected)).toMatchObject({verified:true,height:233,amount:17});
    }
});
it("checks the build pin separately from the received genesis",()=>{
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chain);
    expect(checkLedgerReceipt(record,expected.txid,233).verified).toBe(true);
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN","22".repeat(32));
    expect(checkLedgerReceipt(record,expected.txid,233).verified).toBe(false);
});
it("handles an epoch transition",()=>{
    for (const [h,epoch,ok] of [[232,0,true],[233,0,false],[466,2,true]]) {
        const x=sample(h,epoch);
        expect(verifyFinality(x.record,x.expected).verified).toBe(ok);
    }
});
it.each([
    ["no certificate", r=>delete r.proof],
    ["inconsistent amount", r=>r.amount++],
    ["unrelated block", r=>r.height++],
    ["wrong domain", (r,e)=>e.domain="aa".repeat(32)],
    ["wrong chain", (r,e)=>e.chain=chain+"c"],
    ["wrong transaction", (r,e)=>e.txid="00".repeat(32)],
    ["different trust root", r=>r.proof.genesis=r.proof.genesis.replace("4/3","4/2")],
    ["different value", r=>r.proof.value=r.proof.value.replace("77","78")],
    ["two signatures", r=>r.proof.votes.length=2],
    ["duplicate voter", r=>r.proof.votes[3]=r.proof.votes[0]],
    ["missing ML-DSA", r=>delete r.proof.votes[0].sig.ml],
    ["missing Ed25519", r=>delete r.proof.votes[0].sig.ed],
    ["different Ed25519", r=>r.proof.votes[0].sig.ed[0]^=1],
    ["different ML-DSA", r=>r.proof.votes[0].sig.ml[0]^=1],
    ["incomplete step", r=>r.proof.votes[0].step="Prevote"],
    ["disagreeing round", r=>r.proof.votes[1].round++],
])("rejects %s",(_,change)=>{
    const r=structuredClone(record),e={...expected}; change(r,e);
    expect(verifyFinality(r,e)).toEqual({verified:false});
});
it("requires a release anchor even if a remote supplies an apparent rotation",()=>{
    const r=structuredClone(record);
    r.proof.handoff="{}";
    expect(verifyFinality(r,expected)).toEqual({verified:false});
});
it("keeps historical receipts and enforces a scheduled boundary even on missing evidence",()=>{
    const seat={pin:"23".repeat(32),activation:233};
    for (const [h,epoch,ok] of [[232,0,true],[233,1,false],[466,2,false]]) {
        const x=sample(h,epoch);
        expect(verifyFinality(x.record,{...x.expected,seat}).verified).toBe(ok);
    }
});
it("rejects incomplete or non-boundary policy",()=>{
    for (const seat of [{pin:"23".repeat(32)}, {activation:466},{activation:467,pin:"ab".repeat(32)}]) {
        expect(verifyFinality(record,{...expected,seat}).verified).toBe(false);
    }
});

import { confirmedByHeight35 } from "../src/height_receipt35.js";

function byHeight35() {
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chain);
    const calls = [], height = record.height;
    const block = JSON.parse(record.proof.value).block;
    const t = { domain, chainId:chain, height:height-1, from:record.from, to:record.to, amount:record.amount, id:record.txid };
    const h = { height, signed_blocks:height, finalized:height, threshold:3, payment_network_domain:domain,
        chain_id:chain, synthetic_only:true, testnet:true };
    const api = {
        paymentNetworkDomain:domain,
        head:async()=>{calls.push(["head"]);return h;},
        publicBlocks:async(...a)=>{calls.push(["page",...a]);return {blocks:[block]};},
        blockProof:async n=>{calls.push(["proof",n]);return {height,proof:record.proof};}
    };
    return { calls, block, api, h, t, get:(current=()=>true)=>confirmedByHeight35(api,t,current,async()=>{}) };
}
it("D checks a signed payment using only a public page and a certificate by height",async()=>{
    const {calls,get}=byHeight35();
    const q=await get();
    expect(q.state).toBe("verified");
    expect(q.record.txid).toBe(record.txid);
    expect(calls).toEqual([["head"],["page",233,1],["proof",233]]);
});
it("D honors cancellation and a different network before reading a page",async()=>{
    const f=byHeight35();
    await expect(f.get(()=>false)).rejects.toThrow();
    expect(f.calls).toEqual([]);
    f.h.payment_network_domain="11".repeat(32);
    await expect(f.get()).rejects.toThrow();
    expect(f.calls).toEqual([["head"]]);
});
it("D refuses a gap, a different amount, and an unavailable proof without a txid fallback",async()=>{
    for(const mode of ["missing","amount","proof"]){
        const f=byHeight35();
        if(mode==="missing") f.api.publicBlocks=async()=>({blocks:[]});
        if(mode==="amount") f.t.amount++;
        if(mode==="proof") f.api.blockProof=async()=>null;
        f.api.txStatus=f.api.finality=vi.fn();
        await expect(f.get()).rejects.toThrow();
        expect(f.api.finality).not.toHaveBeenCalled();
    }
});
it("D processes the whole returned page even after finding the expected transfer",async()=>{
    const f=byHeight35();
    const other=sample(234,1).record;
    f.h.height=f.h.signed_blocks=f.h.finalized=234;
    const heights=[];
    f.api.publicBlocks=async()=>({blocks:[f.block,JSON.parse(other.proof.value).block]});
    f.api.blockProof=async height=>{heights.push(height);return {height,proof:height===233?record.proof:other.proof};};
    // The sample signs the same payload twice. A repeated transfer must not
    // be silently counted as a second confirmation.
    await expect(f.get()).rejects.toThrow();
    expect(heights).toEqual([233,234]);
});
it("D does not interpret an empty observed interval as a confirmed payment",async()=>{
    const f=byHeight35();
    f.h.height=f.h.finalized=f.h.signed_blocks=232;
    await expect(f.get()).rejects.toThrow();
    expect(f.calls.every(([name])=>name==="head")).toBe(true);
});

it("warm committee points never replace either signature or pin check", () => {
    expect(verifyFinality(record,expected).verified).toBe(true);
    for(const field of ["ed","ml"]) {
        for(let i=0;i<4;i++) {
            const changed=structuredClone(record);
            changed.proof.votes[i].sig[field][0]^=1;
            expect(verifyFinality(changed,expected).verified).toBe(false);
            expect(verifyFinality(record,expected).verified).toBe(true);
        }
    }
    expect(verifyFinality(record,{...expected,domain:"00".repeat(32)}).verified).toBe(false);
});
