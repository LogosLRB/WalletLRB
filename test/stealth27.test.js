import {it, expect, vi, afterEach} from "vitest";
import {secretsFromMnemonic, generateMnemonic} from "../src/derive.js";
import {committedPaymentRid} from "../src/tx.js";
import {signPinnedPayment,checkSignedPayment} from "../src/payment_policy.js";
import {account27, address27, reserve27, dispose27, invite27, inviteCode27, seal27, open27, scan27, matchReceipt28} from "../src/stealth27.js";
const phrase=generateMnemonic(),root=secretsFromMnemonic(phrase),other=secretsFromMnemonic(generateMnemonic());
const d="26".repeat(32), second="ee".repeat(32), chainId="logos-lrb21-test-"+"2e".repeat(16);
const addr=k=>committedPaymentRid(k.ed25519Pub,k.mlDsaPk);
const head={threshold:3,testnet:true,synthetic_only:true,height:7,signed_blocks:7,finalized:7,
    committed_payment_addresses:true,payment_network_domain:d,chain_id:chainId,operations:["hybrid_payment"]};
afterEach(()=>vi.unstubAllEnvs());
it("recovers both keys from the same root and scopes to a single network and index",()=>{
    const k=account27(root,d,1);
    expect(address27(secretsFromMnemonic(phrase),d,1)).toBe(k.address);
    expect(new Set([addr(root),k.address,address27(root,d,2),address27(root,second,1),address27(other,d,1)]).size).toBe(5);
    expect(k.ed25519Pub).not.toEqual(root.ed25519Pub);
    expect(k.mlDsaPk).not.toEqual(root.mlDsaPk);
    dispose27(k);
    expect(k.ed25519Seed.every(x=>!x)&&k.mlDsaSk.every(x=>!x)).toBe(true);
    expect(address27(root,d,1)).toBe(k.address);
});
it("requires both key families and the specified derivation interval",()=>{
    for(const n of [0, -1, 0.1, 2**31])expect(()=>address27(root,d,n)).toThrow();
    for(const field of ["ed25519Seed","mlDsaSk"])expect(()=>address27({...root,[field]:null},d,1)).toThrow();
});
it("allocates strictly increasing numbers across concurrent stores and manual recovery",async()=>{
    const ns=await Promise.all(Array.from({length:6},()=>reserve27(root,d)));
    expect(ns.sort((a,b)=>a-b)).toEqual([1,2,3,4,5,6]);
    expect(await reserve27(root,d,12)).toBe(13);
    expect(await reserve27(root,d,0)).toBe(14);
    expect(await reserve27(other,d)).toBe(1);
    expect(await reserve27(root,second)).toBe(1);
});
it("completes an authenticated two-key request once, bound to its domain",async()=>{
    const q=invite27(d);
    expect(inviteCode27(q.request,d)).toMatch(/^[a-f0-9]{32}$/);
    const msg=await seal27(root,d,7,q.request);
    expect(msg).not.toContain(addr(root));
    expect(msg).not.toContain(address27(root,d,7));
    expect(()=>inviteCode27(q.request,second)).toThrow();
    expect(await open27(d,q,msg)).toBe(address27(root,d,7));
    expect(q.closed&&q.dk.every(x=>x===0)&&q.dh.every(x=>x===0)).toBe(true);
    await expect(open27(d,q,msg)).rejects.toThrow();
});
it("binds replies to the selected invite and permits correction before acceptance",async()=>{
    const q=invite27(d),r=invite27(d);
    const msg=await seal27(root,d,7,q.request);
    await expect(open27(d,r,msg)).rejects.toThrow();
    await expect(open27(d,q,msg.slice(1))).rejects.toThrow();
    expect(await open27(d,q,msg)).toBe(address27(root,d,7));
    dispose27(r);
});
it("spends using the restored pair and applies the Testnet D policy",()=>{
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",d);vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chainId);
    const k=account27(secretsFromMnemonic(phrase),d,7);
    try {
        const fields={from:k.address,to:addr(other),nonce:1,amount:10,fee:783};
        const t=signPinnedPayment(head,d,k,fields,d);
        checkSignedPayment(t,fields,d);
        expect(t.stealth_meta??null).toBeNull();
        expect(t.pq_sig_hex.length).toBe(6618);expect(t.sig_hex.length).toBe(128);
        expect(()=>signPinnedPayment(head,d,root,fields,d)).toThrow();
        for(const fee of [3915,11745])expect(()=>signPinnedPayment(head,d,k,{...fields,fee},d)).toThrow();
    } finally {dispose27(k)}
});
it("walks public pages locally, without an address lookup or assuming missing pages are empty",async()=>{
    const span={root,domain:d,chainId,first:1,last:3,from:1,to:52};
    const pages=[];
    const chain={publicBlocks:async(h,n)=>{pages.push([h,n]);return {blocks:Array.from({length:n},(_,i)=>({height:i+h,txs:[]}))}}};
    const result=await scan27({...span,chain});expect(result.rows).toEqual([]);
    expect(pages).toEqual([[1,50],[51,2]]);
    await expect(scan27({...span,chain:{publicBlocks:async()=>({blocks:[]})}})).rejects.toThrow();
    await expect(scan27({...span,chain,current:()=>false})).rejects.toThrow();
    await expect(scan27({...span,chain,last:65})).rejects.toThrow();
});
it("requires a verified receipt before reporting a matching transfer",async()=>{
    const tx={id:"cc".repeat(32),to:address27(root,d,1)};
    const chain={publicBlocks:async()=>({blocks:[{height:1,txs:[tx]}]}),finality:async()=>null};
    await expect(scan27({root,domain:d,chainId,first:1,last:1,from:1,to:1,chain})).rejects.toThrow();
});

it("requests a certificate by height even with no local match, and never selects a tx over RPC",async()=>{
    const tx={id:"cc".repeat(32),to:address27(other,d,1)};
    const span={root,domain:d,chainId,first:1,last:1,from:1,to:1};
    for (const recipient of [root,other]){
        const blockProof=vi.fn(async()=>null);
        const finality=vi.fn();
        const chain={publicBlocks:async()=>({blocks:[{height:1,txs:[tx]}]}),blockProof,finality};
        await expect(scan27({...span,root:recipient,chain})).rejects.toThrow();
        expect(blockProof).toHaveBeenCalledWith(1);
        expect(finality).not.toHaveBeenCalled();
    }
});

it("rejects incomplete or oversized files without deriving a recipient",async()=>{
    const args={root,domain:d,chainId,first:1,last:3};
    for (const file of [new Blob(["{}"]),new Blob([new Uint8Array(2*1024*1024+1)]),
        new Blob([JSON.stringify({height:1,txid:"aa".repeat(32),to:address27(root,d,1)})])])
        await expect(matchReceipt28({...args,file})).rejects.toThrow();
});
it("checks cancellation after waiting for the next public read",async()=>{
    let valid=true, pages=0;
    const chain={publicBlocks:async()=>{pages++;setTimeout(()=>{valid=false},30);return {blocks:[{height:1,txs:[]}]}}};
    await expect(scan27({root,domain:d,chainId,chain,first:1,last:1,from:1,to:2,current:()=>valid})).rejects.toThrow();
    expect(pages).toBe(1);
});
