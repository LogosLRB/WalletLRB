import { readFileSync } from "node:fs";
import { it, expect, vi, afterEach } from "vitest";
import { keygen as ed, sign as classical } from "../src/crypto/ed25519.js";
import { keygen as pq, sign as postQuantum } from "../src/crypto/ml_dsa.js";
import { committedPaymentRid, signCommittedPayment, ridFromEd25519Pub } from "../src/tx.js";
import { canonicalForSigning, computeTxId } from "../src/canonical.js";
import { checkRound49, checkRoundRange49 } from "../src/round49.js";
import { inspectRounds49 } from "../src/roundView49.js";
import { registrationMessage, campaign } from "../src/grant_message.js";
import { checkLedgerReceipt, verifyFinality, verifyShielded50, verifyRegistration33 } from "../src/round_finality.js";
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
function sample(height=233,epoch=1,other=false,genesis=profile,count=1) {
    const domain = bytesToHex(blake3(wire(genesis)));
    const signed = signCommittedPayment({from:id(A),to:id(B),amount:17,fee:783,nonce:1,networkDomain:domain,
        ed25519Seed:A.a.secretKey,mlDsaPk:A.b.publicKey,mlDsaSk:A.b.secretKey});
    const txid = computeTxId({...signed,pq_public_key:A.b.publicKey});
    const record = { txid, height, from:id(A),to:id(B),amount:17,nonce:1,timestamp_ms:13 };
    const tx = {id:txid,from:id(A),to:id(B),amount:17,nonce:1,public_key:[...A.a.publicKey],
        signature:[...hexToBytes(signed.sig_hex)],fee:783,network_domain:domain,bundle_verified:false,
        pq_public_key:signed.pq_pk_hex,pq_signature:signed.pq_sig_hex};
    const txs = [tx];
    if (other) {
        const signed2 = signCommittedPayment({from:id(B),to:id(A),amount:29,fee:783,nonce:2,networkDomain:domain,
            ed25519Seed:B.a.secretKey,mlDsaPk:B.b.publicKey,mlDsaSk:B.b.secretKey});
        txs.push({...tx,id:computeTxId({...signed2,pq_public_key:B.b.publicKey}),from:id(B),to:id(A),amount:29,nonce:2,
            public_key:[...B.a.publicKey],signature:[...hexToBytes(signed2.sig_hex)],
            pq_public_key:signed2.pq_pk_hex,pq_signature:signed2.pq_sig_hex});
    }
    for (let nonce=2; nonce<=count; nonce++) {
        const next = signCommittedPayment({from:id(A),to:id(B),amount:17,fee:783,nonce,networkDomain:domain,
            ed25519Seed:A.a.secretKey,mlDsaPk:A.b.publicKey,mlDsaSk:A.b.secretKey});
        txs.push({...tx,nonce,id:computeTxId({...next,pq_public_key:A.b.publicKey}),
            signature:[...hexToBytes(next.sig_hex)],pq_signature:next.pq_sig_hex});
    }
    const block = signedBlock(height,"77".repeat(32),txs);
    record.proof = quorum(genesis,{block, observations:[]},"round21-v1",epoch);
    return {record, expected:{txid,domain,chain,height}};
}

function quorum(genesis,proposal,format,epoch,signers=keys) {
    const current = signers.map(k=>({ed:[...k.a.publicKey],ml:[...k.b.publicKey]}));
    const network = blake3(wire(genesis)), {block} = proposal, {height} = block;
    const context = [...blake3(wire(["LOGOS/LAB12/ROUND",[...network],current,genesis[4],epoch,height,block.prev_hash]))];
    const value = [...blake3(wire(proposal))];
    const votes = signers.map((k,voter) => {
        const message = wire([context,7,"Precommit",value,voter]);
        return {round:7,step:"Precommit",value,voter,sig:{
            ed:[...classical(message,k.a.secretKey)], ml:[...postQuantum(message,k.b.secretKey)]}};
    });
    return {format,genesis:JSON.stringify(genesis),value:JSON.stringify(proposal),votes};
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

import { auditSession, closeAudit, auditCode, singleOrder, encryptOrder, readOrder } from "../src/audit48.js";
import { checkPaymentSignatures } from "../src/round_finality.js";
function pinned() {
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chain);
}
const flip = (s,i) => s.slice(0,i) + (s[i] === "f" ? "0":"f") + s.slice(i+1);
it("discloses one signed instruction from a two-order quorum without the other transaction or local metadata",async()=>{
    pinned();
    const r=sample(233,1,true).record;
    r.local="private contact";
    const s=auditSession(), t=auditSession();
    const seal = target => encryptOrder(r,r,id(A),target.file,auditCode(target.file));
    const a=await seal(s), b=await seal(t);
    expect(a.length).toBe(35072);
    expect(a).not.toBe(b);
    expect(a).not.toContain(r.txid);
    await expect(readOrder(t,a)).rejects.toThrow();
    for(const i of [0,8,90,2250,2310,a.length-1]){
        await expect(readOrder(s,flip(a,i))).rejects.toThrow();
    }
    const p=readOrder(s,a);
    await expect(readOrder(s,a)).rejects.toThrow();
    const v=await p;
    expect(v).toEqual(JSON.parse(r.proof.value).block.txs[0]);
    expect(v).toEqual(await readOrder(t,b));
    expect(checkPaymentSignatures(v)).toBe(true);
    expect(s.closed && s.dh.every(x=>!x) && s.dk.every(x=>!x)).toBe(true);
    await expect(readOrder(s,a)).rejects.toThrow();
});
it("requires owner, matching row, complete certificate, network and explicit recipient confirmation",async()=>{
    pinned();
    const s=auditSession();
    expect(()=>singleOrder(record,record,"stranger")).toThrow();
    expect(()=>singleOrder(record,{...record,amount:18},id(A))).toThrow();
    expect(()=>singleOrder({...record,proof:null},record,id(B))).toThrow();
    expect(()=>auditCode(flip(s.file,10))).toThrow();
    expect(()=>auditCode(s.file+" ")).toThrow();
    await expect(encryptOrder(record,record,id(A),s.file,"")).rejects.toThrow();
    const p=singleOrder(record,record,id(B));
    for (const q of [{id:flip(p.id,0)},{amount:18},{nonce:2},{fee:0},{from:p.to},{network_domain:"aa".repeat(32)},
        {signature:[p.signature[0]^1,...p.signature.slice(1)]},{pq_signature:flip(p.pq_signature,0)}]) {
        expect(checkPaymentSignatures({...p,...q})).toBe(false);
    }
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN","00".repeat(32));
    expect(checkPaymentSignatures(p)).toBe(false);
    expect(()=>auditCode(s.file)).toThrow();
    closeAudit(s);
});
it("cancels a pending local read when its owner leaves the session",async()=>{
    pinned();
    const s=auditSession();
    const a=await encryptOrder(record,record,id(B),s.file,auditCode(s.file));
    const p=readOrder(s,a);
    closeAudit(s);
    await expect(p).rejects.toThrow();
});

// Synthetic genesis and real dual signatures. The proof bytes exercise the
// certificate envelope, not STARK validity, which is checked by the node.
const H = 233, v1 = "shielded50-v1", v2 = "shielded51-v2";
const scheduled = structuredClone(profile);
scheduled[0] = "LOGOS/TESTNET21/GENESIS/v2";
scheduled[2].protocol = {version:3,payment_domain:"00".repeat(32),committed_address_from:1,
    one_use_address_from:1,legacy_payment_retired_from:1,pq_required_from:1,shielded_v2_from:H};
const scheduledDomain = bytesToHex(blake3(wire(scheduled)));
const op = {anchor:"01".repeat(32),nf:["02".repeat(32),"03".repeat(32)],cm:["04".repeat(32),"05".repeat(32)],
    pub_in:100000,pub_out:0,fee:783,enc:[0,1].map(n=>Buffer.alloc(1228,n).toString("base64")),proof:"AQ=="};
const tagged = {...op,format:v2,fee:7830};

function signedBlock(height,prev_hash,txs,author=keys[0]) {
    const proposer = ridFromEd25519Pub(author.a.publicKey);
    const little = (n,width=8) => {
        const bytes = Buffer.alloc(width);
        bytes.writeBigUInt64LE(BigInt(n));
        return bytes;
    };
    const time = little(13,16);
    const hash = (...values) => bytesToHex(blake3(Buffer.concat(values.map(v=>Buffer.from(v)))));
    const sigma = hash("LOGOS:RESONANCE:v1","f1=7.83Hz:SCHUMANN","f2=1.618Hz:GOLDEN_RATIO",
        "f3=432Hz:NATURAL_A","f4=864Hz:OVERTONE","L0=LOGOS-PRIME:1618033",prev_hash,proposer,little(height),time,
        ...txs.flatMap(t=>[t.from,t.to,little(t.amount),little(t.nonce),t.public_key]));
    const block_hash = hash(prev_hash,proposer,sigma,...txs.map(t=>t.id),Buffer.alloc(64),time);
    const message = new TextEncoder().encode(block_hash);
    return {height,prev_hash,timestamp_ms:13,proposer,txs,block_hash,sigma,uuid:"fixture",
        proposer_signature:bytesToHex(classical(message,author.a.secretKey)),
        pq_signature:{version:1,pq_signature:bytesToHex(postQuantum(message,author.b.secretKey))}};
}

function shieldedCertificate(height,format,shielded,genesis=scheduled) {
    const block = signedBlock(height,"07".repeat(32),[]);
    return {height,proof:quorum(genesis,{block,observations:[],shielded},format,Math.floor(height/233))};
}

it("looks up and verifies a round at the maximum safe activation height", async () => {
    const {relayRound} = await import("../../gateway/source/www/testnet-gateway/round-relay.fixture.mjs");
    const height = Number.MAX_SAFE_INTEGER, genesis = structuredClone(scheduled);
    genesis[2].protocol.shielded_v2_from = height;
    const domain = bytesToHex(blake3(wire(genesis)));
    const record = shieldedCertificate(height,v2,[tagged],genesis);
    const {block} = JSON.parse(record.proof.value);
    const row = {height,hash:block.block_hash,time:block.timestamp_ms,transactions:0,txids:[]};
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    const get = vi.fn(() => relayRound(record,{chain,domain}));
    vi.stubGlobal("fetch",get);
    try {
        expect(await inspectRounds49([row],()=>true)).toMatchObject({status:"verified",last:height});
        expect(get.mock.calls[0][0]).toBe("/api/round-proof/" + height);
        expect(await inspectRounds49([{...row,height:height+1}],()=>true)).toEqual({status:"invalid"});
        expect(get).toHaveBeenCalledTimes(1);
    } finally { vi.unstubAllGlobals(); }
});

it("checks two maximum v2 operations through quorum and proposer verification",()=>{
    const full = {...tagged,proof:Buffer.alloc(280000,3).toString("base64")};
    const r = shieldedCertificate(H,v2,[full,{...full,nf:["06".repeat(32),"07".repeat(32)],cm:["08".repeat(32),"09".repeat(32)]}]);
    const e = {chain,height:H,domain:scheduledDomain};
    expect(r.proof.value.length).toBeGreaterThan(512*1024);
    expect(verifyShielded50(r,e)).toMatchObject({verified:true,format:v2,shielded:[{fee:7830},{fee:7830}]});
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",scheduledDomain);
    expect(checkRound49(r,H)).toMatchObject({verified:true,operation:"shielded",proposerDual:true});
    expect(verifyShielded50(r,{...e,domain}).verified).toBe(false);
    r.proof.format = v1;
    expect(verifyShielded50(r,e).verified).toBe(false);
    r.proof.format = v2;
    r.proof.votes[0].sig.ml[0] ^= 1;
    expect(checkRound49(r,H).verified).toBe(false);
});

it("checks signed operation tags and v1 rescue against the pinned schedule",()=>{
    const transfer = {...op,pub_in:0};
    const historical = shieldedCertificate(H,v1,[transfer],profile);
    expect(verifyShielded50(historical,{height:H,chain,domain}).verified).toBe(true);
    for (const [height,format,ops,ok] of [
        [H-1,v1,[transfer],true],[H-1,v2,[tagged],false],[H,v1,[transfer],false],
        [H,v1,[op],true],[H+6764,v1,[op],true],[H+6765,v1,[op],false],
        [H,v2,[op,tagged],false],[H,v1,[{...op,format:v1}],false],[H,v2,[{...tagged,fee:783}],false],
        [H,v2,[{...tagged,proof:Buffer.alloc(280001).toString("base64")}],false],
    ]) {
        const r = shieldedCertificate(height,format,ops);
        expect(verifyShielded50(r,{height,chain,domain:scheduledDomain}).verified).toBe(ok);
    }
});

it.each([
    [H-1,8,true], [H-1,9,false], [H,32,true], [H,33,false],
])("applies the client payment policy at height %i with %i signed payments",async (height,count,ok)=>{
    const {relayRound} = await import("../../gateway/source/www/testnet-gateway/round-relay.fixture.mjs");
    const {record,expected} = sample(height,Math.floor(height/233),false,scheduled,count);
    const envelope = {height,proof:record.proof};
    // Both sides of the count boundary fit even the historical byte budget.
    expect(Buffer.byteLength(record.proof.value)).toBeLessThan(512*1024);
    expect(verifyFinality(record,expected).verified).toBe(ok);
    const response = await relayRound(envelope,expected);
    expect(response.status).toBe(ok ? 200 : 503);
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",scheduledDomain);
    // Exercise the wallet independently even when the height relay refuses.
    const result = checkRound49(ok ? await response.json() : envelope,height);
    if (ok) expect(result).toMatchObject({verified:true,operation:"payment",payments:count,proposerDual:true,quorum:4});
    else expect(result.verified).toBe(false);
});

const rustFixture = process.env.F4_WALLET_FIXTURE;
it.skipIf(!rustFixture)("verifies Rust observer certificates relayed by the gateway", async () => {
    const {relayFixture} = await import("../../gateway/source/www/testnet-gateway/round-relay.fixture.mjs");
    const fixture = JSON.parse(readFileSync(rustFixture, "utf8"));
    const {chain,domain} = fixture;
    const rounds = await relayFixture(fixture);
    vi.stubEnv("VITE_LOGOS_TESTNET21", "1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID", chain);
    expect(rounds.map(r => [r.height, r.proof.format])).toEqual([[2,v1],[3,v2],[4,v2]]);

    const verified = rounds.map(record => {
        const quorum = verifyShielded50(record, {chain,domain,height:record.height});
        expect(quorum.verified).toBe(true);
        expect(quorum.voters).toHaveLength(4);
        return quorum.shielded.map(op => [op.kind,op.fee]);
    });
    expect(verified).toEqual([[["shield",783]], [["shield",7830],["transfer",7830]],
        [["unshield",7830],["transfer",7830]]]);
    const before = checkRound49(rounds[0], 2);
    expect(before).toMatchObject({verified:true,proposerDual:true,quorum:4});
    expect(checkRoundRange49(rounds.slice(1), before.checkpoint)).toMatchObject({
        verified:true,linked:true,first:3,last:4,count:2,
    });

    const corrupt = structuredClone(rounds[1]);
    corrupt.proof.votes[0].sig.ml[0] ^= 1;
    expect(checkRound49(corrupt, 3, before.checkpoint).verified).toBe(false);
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", "11".repeat(32));
    expect(checkRound49(rounds[1], 3).verified).toBe(false);
});

function rotationTx(owner, replacement, nonce=1) {
    const from = ridFromEd25519Pub(owner.a.publicKey);
    const tx = {id:"",from,to:from,amount:0,nonce,public_key:[...owner.a.publicKey],signature:[],fee:0,
        bundle_verified:false,pq_public_key:bytesToHex(owner.b.publicKey),pq_signature:"",
        payload:{kind:"AddPqPubkey",pq_pubkey:bytesToHex(replacement.b.publicKey)}};
    tx.id = computeTxId(tx);
    const msg = canonicalForSigning(tx);
    tx.signature = [...classical(msg,owner.a.secretKey)];
    tx.pq_signature = bytesToHex(postQuantum(msg,owner.b.secretKey));
    return tx;
}

it("relays and verifies the old rotation QC and the new proposer, voter and payment certificates", async () => {
    const {relayFixture,relayRound} = await import("../../gateway/source/www/testnet-gateway/round-relay.fixture.mjs");
    const genesis = structuredClone(scheduled);
    delete genesis[2].protocol.shielded_v2_from;
    genesis[2].validators.forEach((v,i)=>v.rid=ridFromEd25519Pub(keys[i].a.publicKey));
    const domain = bytesToHex(blake3(wire(genesis)));
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    const updated = [{a:keys[0].a,b:pq()}, ...keys.slice(1)];
    const tx = rotationTx(keys[0],updated[0]);
    const round = (block,signers,history=[],extra={}) => {
        const {height} = block;
        const format = extra.registration ? "registration33-v1" : extra.shielded ? v1 : block.txs.length ? "round21-v1" : "round49-empty-v1";
        const proof = quorum(genesis,{block,observations:[],...extra},format,Math.floor(height/233),signers);
        if (history.length) proof.rotations = history.map(({proof:{value,votes}})=>({value,votes}));
        return {height,proof};
    };
    const before = signedBlock(231,"44".repeat(32),[]);
    const change = signedBlock(232,before.block_hash,[tx]);
    const rotation = round(change,keys);
    const {record,expected} = sample(233,1,false,genesis);
    const payment = signedBlock(233,change.block_hash,JSON.parse(record.proof.value).block.txs,updated[0]);
    const paid = round(payment,updated,[rotation]);
    const empty = signedBlock(234,payment.block_hash,[],updated[0]);
    const pool = signedBlock(235,empty.block_hash,[],updated[0]);
    const rounds = await relayFixture({chain,domain,rounds:[round(before,keys),rotation,paid,
        round(empty,updated,[rotation]),round(pool,updated,[rotation],{shielded:[op]})]});
    const start = checkRound49(rounds[0],231);
    const rotated = checkRound49(rounds[1],232,start.checkpoint);
    expect(rotated).toMatchObject({verified:true,operation:"rotation",payments:0,transactions:1});
    expect(checkRoundRange49(rounds.slice(1),start.checkpoint)).toMatchObject({verified:true,count:4});
    expect(checkRound49(rounds[2],233)).toMatchObject({verified:true,operation:"payment",seat:0,proposerDual:true});
    expect(verifyFinality({...record,proof:rounds[2].proof},expected)).toMatchObject({verified:true,amount:17});
    expect(verifyShielded50(rounds[4],{chain,domain,height:235}).verified).toBe(true);
    expect(checkRound49(rounds[0],231).verified).toBe(true);

    const scan = byHeight35();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    const api = {...scan.api,paymentNetworkDomain:domain,
        head:async()=>({...scan.h,payment_network_domain:domain}),
        publicBlocks:async()=>({blocks:[change,payment]}),blockProof:async h=>rounds[h-231]};
    expect((await confirmedByHeight35(api,{...scan.t,height:231,domain,id:record.txid},()=>true,async()=>{})).state)
        .toBe("verified");

    // Valid quorum over a stale proposer signature must still fail.
    const stale = signedBlock(233,change.block_hash,payment.txs);
    expect(checkRound49(round(stale,updated,[rotation]),233).verified).toBe(false);
    expect(checkRound49(round(stale,keys),233,rotated.checkpoint).verified).toBe(false);
    expect(checkRound49(round(change,updated),232).verified).toBe(false);
    for (const edit of [
        p=>delete p.rotations, p=>p.rotations[0].votes[0].sig.ml[0]^=1,
        p=>p.rotations[0].votes[1].sig.ed[0]^=1, p=>p.rotations.push(p.rotations[0]),
        p=>p.votes[0].sig.ml[0]^=1,
    ]) {
        const bad = structuredClone(paid);
        edit(bad.proof);
        expect(checkRound49(bad,233).verified).toBe(false);
        expect(verifyFinality({...record,proof:bad.proof},expected).verified).toBe(false);
    }
    const invalidTx = {...tx,pq_signature:flip(tx.pq_signature,0)};
    const invalid = round(signedBlock(232,before.block_hash,[invalidTx]),keys);
    const response = await relayRound(invalid,{chain,domain});
    expect(response.status).toBe(200);
    expect(checkRound49(await response.json(),232).verified).toBe(false);
    expect(checkRound49(round(payment,updated,[invalid]),233).verified).toBe(false);

    const again = [{a:updated[0].a,b:pq()}, ...keys.slice(1)];
    const second = signedBlock(236,pool.block_hash,[rotationTx(updated[0],again[0],2)],updated[0]);
    const another = round(second,updated,[rotation]);
    const last = round(signedBlock(237,second.block_hash,[],again[0]),again,[rotation,another]);
    const [a,b] = await relayFixture({chain,domain,rounds:[another,last]});
    expect(checkRound49(a,236).verified).toBe(true);
    expect(checkRound49(b,237).verified).toBe(true);
    const rid = id(B), message = registrationMessage(domain,rid);
    const registration = {rid,domain,campaign,ed:bytesToHex(B.a.publicKey),ml:bytesToHex(B.b.publicKey),
        sig:bytesToHex(classical(message,B.a.secretKey)),pq:bytesToHex(postQuantum(message,B.b.secretKey))};
    const grant = round(signedBlock(238,JSON.parse(last.proof.value).block.block_hash,[],again[0]),
        again,[rotation,another],{registration});
    // Even when the rotated validator abstains, all votes bind the current keys.
    grant.proof.votes.shift();
    const [received] = await relayFixture({chain,domain,rounds:[grant]});
    expect(checkRound49(received,238)).toMatchObject({verified:true,operation:"registration",quorum:3});
    expect(verifyRegistration33(received,{chain,domain,rid,height:238}).verified).toBe(true);
    delete received.proof.rotations;
    expect(verifyRegistration33(received,{chain,domain,rid,height:238}).verified).toBe(false);
    b.proof.rotations.reverse();
    expect(checkRound49(b,237).verified).toBe(false);
});

const rotationFixture = process.env.F4_ROTATION_FIXTURE;
it.skipIf(!rotationFixture)("checks the dormant Rust archive across validator restart and rotation",async()=>{
    const {relayFixture} = await import("../../gateway/source/www/testnet-gateway/round-relay.fixture.mjs");
    const fixture = JSON.parse(readFileSync(rotationFixture,"utf8"));
    const [first,second] = await relayFixture(fixture);
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",fixture.domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",fixture.chain);
    const q = checkRound49(first,1);
    expect(q).toMatchObject({verified:true,operation:"rotation",payments:0});
    expect(checkRound49(second,2,q.checkpoint)).toMatchObject({verified:true,operation:"empty",seat:2});
    delete second.proof.rotations;
    expect(checkRound49(second,2).verified).toBe(false);
});

import { createSite } from "../../gateway/source/www/testnet-gateway/service.mjs";
import { address51, debit51, receipt51 } from "../src/receipt51.js";
import { history51, spend51 } from "../src/khe_payment.js";
import { verifyHistory } from "../src/history44.js";
import { sendCommittedValue } from "../src/stealth_send.js";
import { readPaymentStatus } from "../src/payment_policy.js";
import { recipient504 } from "../src/send504.js";
import { checkedRecipient } from "../src/payment_recipient.js";
import { ChainClient } from "../src/rpc.js";

const walletKeys = k => ({ ed25519Seed:k.a.secretKey, ed25519Pub:k.a.publicKey,
    mlDsaPk:k.b.publicKey, mlDsaSk:k.b.secretKey });

it("KHE preview and confirmation match the Rust public vector only on its network", () => {
    const vector = readFileSync(new URL("../../core/source/lrb_core/tests/once_js_vector.rs", import.meta.url), "utf8");
    const [ed, pq, pin] = [...vector.matchAll(/hex::decode\("([0-9a-f]+)"\)/g)].map(m => m[1]);
    const address = vector.match(/"(lrbpq2_once_[A-Za-z0-9]+)"/)[1];
    expect(address51(hexToBytes(ed), hexToBytes(pq), pin)).toBe(address);
    expect(recipient504(" " + address + "\n", pin)).toEqual({kind:"khe", address});
    expect(checkedRecipient(address, null, { networkDomain:pin }).address).toBe(address);
    for (const [rid, networkDomain] of [[address, undefined], [address, domain], [flip(address, address.length - 1), pin]]) {
        expect(recipient504(rid, networkDomain).kind).toBe("invalid");
        expect(checkedRecipient(rid, null, {networkDomain}).error).toBeTruthy();
    }
});

function paymentRound(body, height, genesis = scheduled, prev = "77".repeat(32)) {
    const {from,to,amount,nonce,fee,network_domain,pq_pk_hex,pq_sig_hex,ed_pk_hex,sig_hex} = body;
    const txid = computeTxId({...body, pq_public_key:hexToBytes(pq_pk_hex)});
    const tx = { id:txid, from,to,amount,nonce,fee,network_domain,bundle_verified:false,
        public_key:[...hexToBytes(ed_pk_hex)], signature:[...hexToBytes(sig_hex)],
        pq_public_key:pq_pk_hex, pq_signature:pq_sig_hex };
    const block = signedBlock(height, prev, [tx]);
    const proof = quorum(genesis, {block, observations:[]}, "round21-v1", Math.floor(height/233));
    return {txid, height, from, to, amount, nonce, timestamp_ms:block.timestamp_ms, proof};
}

import { isBoundPaymentRid } from "../src/tx.js";

it("KHE funds, reads history and spends through the gateway with independently verified finality", async () => {
    pinned();
    const pin = scheduledDomain, base = "https://lrb.agialgebra.com/api";
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", pin);
    vi.stubEnv("VITE_BOUND_PAYMENT_RPC_URL", base);
    const client = new ChainClient(base), session = { secrets:walletKeys(B) }, current = () => true;
    const rid = receipt51(session.secrets, pin, 1);
    const records = [];
    let finalized = false;
    const reply = data => Response.json(data, { headers: { "x-logos-domain":pin } });
    const site = createSite({}, [], async (url, opts) => {
        const path = url.pathname, height = H - 1 + records.length;
        const latest = records.at(-1);
        if (path === "/head") return reply({height, signed_blocks:height, finalized:height, chain_id:chain,
            threshold:3, testnet:true, synthetic_only:true, operations:["hybrid_payment"],
            payment_network_domain:pin, committed_payment_addresses:true,
            peer_tls:{version:"1.3", strict:true, hybrid_group:"X25519MLKEM768", classical_peers_since_start:0},
            private_rpc_tls:{service:"private-rpc-26", tls:"1.3", group:"X25519MLKEM768", tls_required:true, http_connections:0}});
        if (path === "/balance/" + id(A)) return reply({rid:id(A),balance:100000,nonce:0});
        if (path === "/balance/" + rid) return reply({rid, balance:records.length === 1 ? 10000 : 0, nonce:0});
        if (path === "/history/" + rid) return reply(records.map(({proof,...row}) => row));
        if (path === "/submit_tx_full") {
            const prev = latest && JSON.parse(latest.proof.value).block.block_hash;
            const record = paymentRound(JSON.parse(await opts.body.text()), height + 1, scheduled, prev);
            records.push(record);
            return reply({ok:true, txid:record.txid});
        }
        if (path === "/tx_status/" + latest.txid)
            return reply({txid:latest.txid, status:finalized ? "finalized" : "pending", height});
        if (path === "/archive/tx/" + latest.txid) return reply(latest);
        if (path === "/public/blocks") return reply({blocks:[JSON.parse(latest.proof.value).block]});
        if (path === "/archive/block-proof/" + height) return reply({height,proof:latest.proof});
        throw Error("Unexpected route " + path);
    }, {chainId:chain, domain:pin, f4:true}, isBoundPaymentRid);
    vi.stubGlobal("fetch", (url, opts) => site.fetch(new Request(url, opts)));
    try {
        const funding = { from:id(A), to:rid, amount:10000, confirmedDomain:pin };
        const txid = await sendCommittedValue(client, walletKeys(A), funding);
        finalized = true;
        const paid = await readPaymentStatus(client, {...funding, id:txid, domain:pin}, current);
        expect(paid).toMatchObject({state:"verified",height:H,count:4});
        finalized = false;
        const view = await history51(client, session, pin, rid, current);
        expect(view.balance.balance).toBe(10000);
        const credit = await verifyHistory(client, view.head, rid, view.history[0], current);
        expect(credit).toMatchObject({ verified:true, txid, to:rid, from:id(A) });
        const spend = { from:rid, index:1, to:id(A), amount:9217 };
        await expect(spend51(client, session, pin, {...spend,amount:9218}, current)).rejects.toThrow();
        const ticket = await spend51(client, session, pin, spend, current);
        expect(ticket.id).toBe(records[1].txid);
        expect((await readPaymentStatus(client, ticket, current)).state).toBe("pending");
        finalized = true;
        expect(await readPaymentStatus(client, ticket, current)).toMatchObject({state:"verified",height:H+1,count:4});
        expect((await readPaymentStatus(client, {...ticket,amount:1}, current)).state).toBe("mismatch");
        for (const {height,proof} of records) {
            expect(checkPaymentSignatures(JSON.parse(proof.value).block.txs[0])).toBe(true);
            expect(checkRound49({height,proof},height)).toMatchObject({verified:true,proposerDual:true,payments:1});
        }
        records[1].proof.votes[0].sig.ml[0] ^= 1;
        expect((await readPaymentStatus(client, ticket, current)).state).toBe("mismatch");
        expect(records).toHaveLength(2);
    } finally { vi.unstubAllGlobals(); }
});

it("KHE verifies one-use to one-use and rejects signed wrong-domain endpoints or unrelated owner keys", () => {
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", scheduledDomain);
    const root = walletKeys(A), from = receipt51(root, scheduledDomain, 1), to = receipt51(root, scheduledDomain, 2);
    const body = debit51(root, scheduledDomain, 1, {from,to,amount:100,nonce:1,fee:783});
    const good = paymentRound(body, H);
    expect(checkLedgerReceipt(good, good.txid, H).verified).toBe(true);
    expect(checkRound49({height:H,proof:good.proof}, H).verified).toBe(true);
    // Sign the wrong endpoints and certify the resulting block. A valid vote
    // and both valid payment signatures must not override address binding.
    const foreign = address51(A.a.publicKey, A.b.publicKey, domain);
    for (const [sender,recipient] of [[id(A),foreign], [foreign,to], [from,id(B)]]) {
        const bad = {...body, from:sender, to:recipient, ed_pk_hex:bytesToHex(A.a.publicKey), pq_pk_hex:bytesToHex(A.b.publicKey)};
        const msg = canonicalForSigning({...bad,pq_public_key:A.b.publicKey});
        bad.sig_hex = bytesToHex(classical(msg,A.a.secretKey));
        bad.pq_sig_hex = bytesToHex(postQuantum(msg,A.b.secretKey));
        const r = paymentRound(bad, H);
        expect(checkPaymentSignatures(JSON.parse(r.proof.value).block.txs[0])).toBe(false);
        expect(checkLedgerReceipt(r, r.txid, H).verified).toBe(false);
        expect(checkRound49({height:H,proof:r.proof}, H).verified).toBe(false);
    }
});

it("KHE stops on a network change and uses only the local TXID after a mismatched reply", async () => {
    pinned();
    const session = { secrets:walletKeys(A) };
    const from = receipt51(session.secrets, domain, 1);
    const fields = {index:1, from, to:id(B), amount:100};
    const sent = [], queries = [];
    const client = {
        paymentNetworkDomain:domain,
        head:async () => ({chain_id:chain, height:H, signed_blocks:H, finalized:H, threshold:3, testnet:true,
            synthetic_only:true, operations:["hybrid_payment"], payment_network_domain:domain, committed_payment_addresses:true}),
        balance:async rid => ({rid, balance:883, nonce:"1"}),
        submitTxFull:async body => { sent.push(body); return {ok:true, txid:"00".repeat(32)}; },
        txStatus:async txid => { queries.push(txid); return {txid, height:H, status:"finalized"}; },
        finality:async txid => { queries.push(txid); return null; },
    };
    const send = () => spend51(client, session, domain, fields, () => true);
    const balance = client.balance;
    client.balance = rid => { client.paymentNetworkDomain = scheduledDomain; return balance(rid); };
    await expect(send()).rejects.toThrow();
    expect(sent).toHaveLength(0);
    client.paymentNetworkDomain = domain;
    client.balance = balance;
    const ticket = await send();
    const local = computeTxId({...sent[0], pq_public_key:hexToBytes(sent[0].pq_pk_hex)});
    expect(ticket).toMatchObject({id:local, uncertain:true, nonce:2});
    expect(await readPaymentStatus(client, ticket, () => true)).toMatchObject({state:"unchecked", terminal:false});
    expect(queries).toEqual([local,local]);
    expect(sent).toHaveLength(1);
});

it("KHE respects one-use and private mode activation heights authenticated by the genesis pin", () => {
    pinned();
    const genesis = structuredClone(scheduled);
    genesis[2].protocol.one_use_address_from = H;
    genesis[2].protocol.private_mode_from = H + 1;
    const pin = bytesToHex(blake3(wire(genesis)));
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", pin);
    const body = signCommittedPayment({...walletKeys(A), from:id(A), to:receipt51(walletKeys(B),pin,1),
        networkDomain:pin, amount:100, fee:783, nonce:1});
    for (const height of [H-1,H,H+1]) {
        const r = paymentRound(body, height, genesis);
        expect(checkLedgerReceipt(r, r.txid, height).verified).toBe(height === H);
        expect(checkRound49({height, proof:r.proof}, height).verified).toBe(height === H);
    }
});

it("KHE accepts a mixed payment block but rejects two credits to the same one-use address", () => {
    pinned();
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", scheduledDomain);
    const to = receipt51(walletKeys(B), scheduledDomain, 1);
    const payments = [to, id(B), to].map((recipient, i) => paymentRound(signCommittedPayment({
        ...walletKeys(A), from:id(A), to:recipient, networkDomain:scheduledDomain, amount:100, fee:783, nonce:i+1,
    }), H));
    const txs = payments.map(r => JSON.parse(r.proof.value).block.txs[0]);
    for (const count of [2,3]) {
        const block = signedBlock(H, "77".repeat(32), txs.slice(0, count));
        const proof = quorum(scheduled, {block, observations:[]}, "round21-v1", 1);
        const row = {...payments[0], proof};
        expect(checkLedgerReceipt(row, row.txid, H).verified).toBe(count === 2);
        expect(checkRound49({height:H,proof}, H).verified).toBe(count === 2);
    }
});
