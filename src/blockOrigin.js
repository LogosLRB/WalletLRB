// Release-pinned profile, LRB42 Testnet D. Pure, no storage or I/O.
// Trusted chain, domain and any earlier checkpoint come from the caller.
// A proposer signature is not a quorum certificate, freshness or a state root.
import { blake3 } from "@noble/hashes/blake3";
import { hexToBytes, bytesToHex } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { ridFromEd25519Pub, isCommittedPaymentRid } from "./tx.js";
import { verifyFinality, verifyRegistration33, verifyShielded50, checkLedgerReceipt as ledger, checkRegistrationReceipt as grant } from "./round_finality.js";
const text = new TextEncoder();
const utf8 = s => text.encode(s);
const valid = b => { if (!b) throw Error("unverified block"); };
const nat = n => Number.isSafeInteger(n) && n >= 0;
const digest = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const exact = (obj,keys) => valid(obj && !Array.isArray(obj) && Object.keys(obj).sort().join() === keys);
function little(n, width){
    valid(nat(n));
    const a = new Uint8Array(width);
    new DataView(a.buffer).setBigUint64(0,BigInt(n),true);
    return a;
}
function fixed(a,size){
    valid(Array.isArray(a) && a.length === size);
    for(const n of a) valid(nat(n) && n < 256);
    return Uint8Array.from(a);
}
function decode(s,size){
    valid(typeof s==="string" && s.length===2*size && /^[0-9a-f]+$/.test(s));
    return hexToBytes(s);
}
function canonical(s,max){
    valid(typeof s==="string" && s.length<=max && utf8(s).length<=max);
    const v=JSON.parse(s);
    valid(JSON.stringify(v)===s);
    return v;
}
function hash(...parts){
    const h=blake3.create({});
    for(const p of parts)h.update(typeof p==="string"?utf8(p):p);
    return bytesToHex(h.digest());
}
// Consensus constants copied from LRB42 resonance.rs. Height is u64, time u128.
const tags=["LOGOS:RESONANCE:v1","f1=7.83Hz:SCHUMANN","f2=1.618Hz:GOLDEN_RATIO",
    "f3=432Hz:NATURAL_A","f4=864Hz:OVERTONE","L0=LOGOS-PRIME:1618033"];
function verifyHash(b){
    const txs=b.txs;
    const parts=[...tags,b.prev_hash,b.proposer,little(b.height,8),little(b.timestamp_ms,16)];
    for(const t of txs){
        exact(t,"amount,bundle_verified,fee,from,id,network_domain,nonce,pq_public_key,pq_signature,public_key,signature,to");
        valid(digest(t.id) && isCommittedPaymentRid(t.from) && isCommittedPaymentRid(t.to));
        parts.push(t.from,t.to,little(t.amount,8),little(t.nonce,8),fixed(t.public_key,32));
    }
    valid(new Set(txs.map(t=>t.id)).size===txs.length);
    valid(hash(...parts)===b.sigma);
    // LRB42 round12::apply disallows validator actions and skip proofs.
    valid(hash(b.prev_hash,b.proposer,b.sigma,...txs.map(t=>t.id),
        new Uint8Array(64),little(b.timestamp_ms,16))===b.block_hash);
}
function point(p){
    const a=ed25519.ExtendedPoint.fromHex(p,false);
    valid(!a.isSmallOrder() && a.isTorsionFree());
}
function committee(genesis,expect){
    valid(digest(expect.domain) && typeof expect.chain==="string" &&
        /^logos-lrb21-test-[0-9a-f]{32}$/.test(expect.chain));
    const profile=canonical(genesis,192*1024);
    valid(hash(genesis)===expect.domain && Array.isArray(profile) && profile.length===10);
    const [tag,rule,g,keys,feed,payer,online,count,batch,target]=profile;
    valid(tag==="LOGOS/TESTNET21/GENESIS/v1" && rule==="4/3+dual-from-1" && g.chain_id===expect.chain &&
        Array.isArray(keys) && keys.length===4 && g.validators.length===4 && feed.treasury==null &&
        feed.sources.length===4 && isCommittedPaymentRid(payer) && online===true &&
        count===0 && nat(batch) && batch>0 && batch<=16 && target===0);
    const seats=keys.map(({ed,ml},i)=>{
        const publicEd=fixed(ed,32),publicMl=fixed(ml,1952);
        valid(g.validators[i].pubkey_hex===bytesToHex(publicEd));
        point(publicEd);
        return {publicEd,publicMl,rid:ridFromEd25519Pub(publicEd)};
    });
    valid(new Set(seats.map(e=>e.rid)).size===4 && new Set(seats.map(e=>bytesToHex(e.publicMl))).size===4);
    return {seats,batch};
}
function signedOperation(envelope,b,expect,genesis){
    const p=envelope.proof;
    valid(envelope.height===b.height && p.genesis===genesis);
    const proposal=canonical(p.value,512*1024);
    valid(JSON.stringify(proposal.block)===JSON.stringify(b));
    const common={domain:expect.domain,chain:expect.chain,height:b.height,seat:expect.seat};
    if(p.format==="registration33-v1"){
        valid(!b.txs.length);
        const rid=proposal.registration.rid;
        const qc=verifyRegistration33(envelope,{...common,rid});
        valid(qc.verified && qc.block===b.block_hash);
        return {kind:"registration",votes:qc.voters.length};
    }
    if(p.format==="shielded50-v1"){
        valid(!b.txs.length);
        const qc=verifyShielded50(envelope,common);
        valid(qc.verified && qc.block===b.block_hash);
        return {kind:"shielded",votes:qc.voters.length,shielded:qc.shielded};
    }
    valid(p.format==="round21-v1" && b.txs.length>0);
    let votes=0;
    for(const t of b.txs){
        const record={height:b.height,txid:t.id,amount:t.amount,nonce:t.nonce,from:t.from,
            to:t.to,timestamp_ms:b.timestamp_ms,proof:p};
        const qc=verifyFinality(record,{...common,txid:t.id});
        valid(qc.verified && qc.block===b.block_hash);
        votes=qc.voters.length;
    }
    return {kind:"payment",votes};
}
export function checkBlockOrigin({genesis,block:b,certificate=null},expected){
    try{
        const {seats,batch}=committee(genesis,expected);
        exact(b,"block_hash,height,pq_signature,prev_hash,proposer,proposer_signature,sigma,timestamp_ms,txs,uuid");
        valid(nat(b.height)&&b.height>0&&b.height===expected.height&&
            (digest(b.prev_hash)||(b.height===1 && typeof b.prev_hash==="string" && b.prev_hash.length<=128))&&
            digest(b.sigma)&&digest(b.block_hash)&&Array.isArray(b.txs)&&b.txs.length<=batch);
        let qc=null;
        if(certificate!==null)qc=signedOperation(certificate,b,expected,genesis);
        valid(!b.txs.length || qc!==null);
        // Only use a successor after the release-pinned verifier has checked
        // both transition quorums, member consent, activation and the block QC.
        if(expected.seat!=null){
            valid(qc!==null);
            if(b.height>=expected.seat.activation){
                valid(qc.kind==="payment");
                const {plan}=canonical(certificate.proof.handoff,256*1024);
                const publicEd=fixed(plan.incoming.ed,32),publicMl=fixed(plan.incoming.ml,1952);
                point(publicEd);
                seats[plan.slot]={publicEd,publicMl,rid:ridFromEd25519Pub(publicEd)};
            }
        }
        const seat=seats.findIndex(m=>m.rid===b.proposer);
        valid(seat>=0);
        const {publicEd,publicMl}=seats[seat];
        verifyHash(b);
        const m=utf8(b.block_hash),s=decode(b.proposer_signature,64);
        point(s.subarray(0,32));
        exact(b.pq_signature,"pq_signature,version");
        valid(b.pq_signature.version===1 && ed25519.verify(s,m,publicEd,{zip215:false}) &&
            verifyPq(decode(b.pq_signature.pq_signature,3309),m,publicMl));
        if(expected.block!==undefined)valid(expected.block===b.block_hash);
        if(expected.prev!==undefined)valid(expected.prev===b.prev_hash);
        if(expected.floor!==undefined){
            const f=expected.floor;
            valid(nat(f.height)&&f.height>0&&digest(f.block)&&f.domain===expected.domain&&f.chain===expected.chain);
            // No jumps or unsigned advancement of a caller's trusted checkpoint.
            valid((b.height===f.height && b.block_hash===f.block)||
                (b.height===f.height+1 && b.prev_hash===f.block));
        }
        const mode=qc?"quorum":"author-only";
        // Never return unbound fields (UUID, balance, supply, TLS counters, etc.).
        return {mode,height:b.height,block:b.block_hash,previous:b.prev_hash,seat,
            proposerDual:true,payments:b.txs.length,operation:qc?.kind??null,quorum:qc?.votes??0,
            certifiedInclusion:qc!==null,freshnessVerified:false,stateVerified:false};
    }catch{return {mode:"rejected",certifiedInclusion:false,freshnessVerified:false,stateVerified:false};}
}

// Same public API as the explorer verifier. Keep the ordinary verifier as
// the first mandatory gate; it authenticates the requested transaction.
function checkedReceipt(record,verified){
    if(verified?.verified!==true || import.meta.env?.VITE_LOGOS_TESTNET21!=="1")
        return {verified:false};
    const pin=import.meta.env.VITE_LOGOS_SEAT25_PIN;
    const at=import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION;
    const seat=pin===undefined && at===undefined ? null : {pin,activation:Number(at)};
    const {proof,height}=record;
    const origin=checkBlockOrigin({genesis:proof.genesis,
        block:canonical(proof.value,512*1024).block,certificate:{height,proof}},
        {chain:import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID,
         domain:import.meta.env.VITE_BOUND_PAYMENT_DOMAIN,
         height:verified.height,block:verified.block,seat});
    if(origin.mode!=="quorum" || !origin.proposerDual || !origin.certifiedInclusion ||
        origin.quorum!==verified.voters.length)return {verified:false};
    return {...verified,proposerDual:true};
}
export function checkLedgerReceipt(record,txid,height){
    try{return checkedReceipt(record,ledger(record,txid,height));}
    catch{return {verified:false};}
}
export function checkRegistrationReceipt(record,height){
    try{return checkedReceipt(record,grant(record,height));}
    catch{return {verified:false};}
}
