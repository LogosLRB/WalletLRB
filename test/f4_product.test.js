import { expect, it, vi } from "vitest";
import { createF4Origin } from "../../gateway/source/www/testnet-gateway/f4-origin.mjs";
import { createSite } from "../../gateway/source/www/testnet-gateway/service.mjs";
import { address51 } from "../src/address51.js";
import { committedPaymentRid } from "../src/tx.js";
import { stealthRid } from "../src/once44.js";
import { paymentFailure } from "../src/payment_policy.js";
import { transferDebit } from "../src/fees.js";
import { activityPage, recentPayments } from "../src/history44.js";

const domain = "ab".repeat(32);
const profile = { f4:true, domain, chainId:"logos-lrb21-test-" + "aa".repeat(16) };
const origin = "https://lrb.agialgebra.com";
const address = n => committedPaymentRid(new Uint8Array(32).fill(n),new Uint8Array(1952));
const from = address(1), to = address(2);
const pay = {from,to,amount:1000000,fee:783,memo:null,nonce:1,network_domain:domain,
    ed_pk_hex:"a".repeat(64),sig_hex:"a".repeat(128),pq_pk_hex:"a".repeat(3904),pq_sig_hex:"a".repeat(6618)};
const post = (body, path="/api/submit_tx_full") => new Request(origin + path,
    {method:"POST",headers:{"Content-Type":"application/json"},body});
function gateway(status = 200, text = "{}", pin = domain) {
    const upstream = vi.fn(async () => new Response(text,{status,headers:{"x-logos-domain":pin}}));
    const site = createF4Origin(profile,upstream);
    return {upstream, request:req => site.fetch(req), send:p => site.fetch(post(JSON.stringify(p)))};
}

it("F4 rejects wrong domains and disabled routes before any forwarding",async () => {
    const {upstream,request,send} = gateway();
    expect(() => createSite({},[],upstream,profile)).toThrow();
    for (const network_domain of [undefined,domain.toUpperCase(),[1],null,"00".repeat(32)]) {
        const r = await send({...pay,network_domain,networkDomain:domain,meta:{network_domain:domain}});
        expect(r.status).toBe(409);
        expect(await r.json()).toEqual({error:"wrong_network"});
    }
    for (const path of ["/api/stake/delegate","/api/stake/undelegate","/api/shielded/submit",
        "/api/testnet/register33","/messenger-api/v2/poll","/messenger-api/v2/ack","/messenger-api/v2/pad"])
        expect((await request(post("{}",path))).status).toBe(403);
    expect((await request(post("x".repeat(16385)))).status).toBe(413);
    expect(upstream).not.toHaveBeenCalled();
});

it("F4 field diagnostics are bounded, localizable and non-reflecting",async () => {
    const {upstream,request,send} = gateway();
    for (const raw of ["", "{", "[]","null"]) {
        const r = await request(post(raw));
        expect(r.status).toBe(400);
        const failure = paymentFailure({status:r.status,body:await r.json()},true);
        expect(failure.check).toBeNull();
        expect(failure.message).toContain("JSON");
    }
    for (const [changes,code] of [
        [{from:"legacy"},"from_address"],[{to:stealthRid(to,domain)},"to_address"],
        [{to:to.slice(0,-1)+(to.endsWith("1")?"2":"1")},"to_address"],[{to:from},"same_address"],
        [{amount:0},"amount"],[{amount:1.2},"amount"],[{nonce:2**53},"nonce"],[{fee:1},"fee"],
        [{fee:undefined},"fee"],[{memo:"PRIVATE"},"memo"],[{payload:null},"payload"],
        [{stealth_meta:{}},"stealth_meta"],[{PRIVATE:true},"fields"],
        ...["ed_pk_hex","sig_hex","pq_pk_hex","pq_sig_hex"].map(k=>[{[k]:"PRIVATE"},k]),
    ]) {
        const r = await send({...pay,...changes});
        expect(r.status).toBe(422);
        expect(r.headers.get("cache-control")).toBe("no-store");
        const body = await r.json();
        expect(body).toMatchObject({ok:false,txid:null,error:"invalid_payment",issues:[code]});
        expect(JSON.stringify(body)).not.toContain("PRIVATE");
        const failure = paymentFailure({status:r.status,body},false);
        expect(failure.check).toBeNull();
        expect(failure.message).not.toContain("неизвестна");
    }
    const many = await send({network_domain:domain,["PRIVATE".repeat(1000)]:true});
    expect((await many.text()).length).toBeLessThan(1024);
    expect(upstream).not.toHaveBeenCalled();
});

it("F4 preserves payment bytes and never retries upstream 400/422 or masks a pin failure",async () => {
    const once = address51(new Uint8Array(32),new Uint8Array(1952),domain);
    for (const fee of [0,783]) {
        const {send,upstream} = gateway();
        const body = {...pay,fee,to:fee ? once : to};
        expect((await send(body)).status).toBe(200);
        expect(await upstream.mock.calls[0][1].body.text()).toBe(JSON.stringify(body));
        expect(transferDebit(body.amount,fee).total).toBe(1000783n);
    }
    for (const status of [400,422]) {
        const {send,upstream} = gateway(status,status === 400 ? "PRIVATE" : "");
        const r = await send(pay);
        expect(r.status).toBe(status);
        const body = await r.json();
        expect(body.issues).toEqual(["format"]);
        expect(JSON.stringify(body)).not.toContain("PRIVATE");
        expect(upstream).toHaveBeenCalledTimes(1);
    }
    expect((await gateway(422,"","00".repeat(32)).send(pay)).status).toBe(503);
});

const id = n => n.toString(16).padStart(64,"0");
const tx = n => ({id:id(n),from,to,network_domain:domain,amount:123,nonce:n});
const block = height => ({height,block_hash:id(height),prev_hash:id(height-1),txs:[]});
const head = {payment_network_domain:domain,finalized:12};
const current = () => true;
it("caps legacy history and refuses unsupported F4 account cursors",async () => {
    const rows = Array.from({length:89},(_,i)=>({...tx(89-i),height:89-i,txid:id(89-i)}));
    const {request,upstream} = gateway(200,JSON.stringify(rows));
    const get = query => request(new Request(origin+"/api/history/"+from+query));
    for (const q of ["?cursor=abc","?limit=1&limit=2","?limit=0","?limit=51"])
        expect((await get(q)).status).toBe(400);
    expect(upstream).not.toHaveBeenCalled();
    expect(await (await get("?limit=20")).json()).toEqual(rows.slice(0,20));
    expect(await (await get("")).json()).toHaveLength(50);
    expect(recentPayments([...rows].reverse(),from,domain)).toEqual(rows.slice(0,20));
    expect(recentPayments([rows[0],rows[0]],from,domain)).toBeNull();
    expect(recentPayments([{...rows[0],to:"invalid"}],from,domain)).toBeNull();
});

it("includes other payments at the boundary, checks links and stops at genesis",async () => {
    const chain = {paymentNetworkDomain:domain,publicBlocks:vi.fn(async (start,n) => {
        const blocks = Array.from({length:n},(_,i)=>block(start+i));
        if (start===3) blocks.at(-1).txs = [tx(1),tx(2),{...tx(3),from:to}];
        return {blocks};
    })};
    const view = {head,chain,rid:from,history:[{txid:id(1)}]};
    const first = await activityPage(view,12,current);
    expect(first.items.map(r=>r.txid)).toEqual([id(2)]);
    const last = await activityPage(view,first.start-1,current,first.previousHash);
    expect(last.start).toBe(1);
    expect(chain.publicBlocks.mock.calls).toEqual([[3,10],[1,2]]);
    for (const end of [0,13,1.5]) await expect(activityPage(view,end,current)).rejects.toThrow();
    expect(chain.publicBlocks).toHaveBeenCalledTimes(2);
    await expect(activityPage(view,2,current,id(4))).rejects.toThrow();
    await expect(activityPage(view,2,()=>false)).rejects.toThrow();
    for (const blocks of [[block(1)], [block(1),block(3)], [block(1),{...block(2),prev_hash:id(7)}],
        [block(1),{...block(2),txs:[tx(1),tx(1)]}], [block(1),{...block(2),txs:[{...tx(2),to:"invalid"}]}],
        [block(1),{...block(2),txs:[{...tx(2),network_domain:"wrong"}]}]]) {
        chain.publicBlocks.mockResolvedValueOnce({blocks});
        await expect(activityPage(view,2,current)).rejects.toThrow();
    }
});
