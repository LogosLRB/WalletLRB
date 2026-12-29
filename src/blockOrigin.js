// Release-pinned profile, LRB42 Testnet D. Pure, no storage or I/O.
// Trusted chain, domain and any earlier checkpoint come from the caller.
// A proposer signature is not a quorum certificate, freshness or a state root.
import { MAX_ROUND_BYTES } from "./shielded_format.js";
import { blake3 } from "@noble/hashes/blake3";
import { hexToBytes, bytesToHex } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import { verify as verifyPq } from "./crypto/ml_dsa.js";
import { ridFromEd25519Pub, isBoundPaymentRid } from "./tx.js";
import { genesisCommittee, verifyRoundCertificate, checkLedgerReceipt as ledger, checkRegistrationReceipt as grant } from "./round_finality.js";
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
function verifyHash(b,rotation,domain){
    const txs=b.txs;
    const parts=[...tags,b.prev_hash,b.proposer,little(b.height,8),little(b.timestamp_ms,16)];
    for(const t of txs){
        // The dedicated rotation shape and owner signatures were checked by the QC verifier.
        if(!rotation){
            exact(t,"amount,bundle_verified,fee,from,id,network_domain,nonce,pq_public_key,pq_signature,public_key,signature,to");
            valid(digest(t.id) && isBoundPaymentRid(t.from,domain) && isBoundPaymentRid(t.to,domain));
        }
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
export function checkBlockOrigin({genesis,block:b,certificate=null},expected){
    try{
        exact(b,"block_hash,height,pq_signature,prev_hash,proposer,proposer_signature,sigma,timestamp_ms,txs,uuid");
        valid(nat(b.height)&&b.height>0&&b.height===expected.height&&
            (digest(b.prev_hash)||(b.height===1 && typeof b.prev_hash==="string" && b.prev_hash.length<=128))&&
            digest(b.sigma)&&digest(b.block_hash)&&Array.isArray(b.txs));
        let qc=null, committee;
        if(certificate===null){
            valid(!b.txs.length && expected.seat==null);
            const root=genesisCommittee(genesis,expected);
            committee=root.committee;
            const floor=expected.floor;
            if(floor?.height===b.height-1 && floor.nextCommittee!==undefined)
                valid(floor.nextCommittee===hash(JSON.stringify(root.profile[3])));
        }else{
            valid(certificate.proof.genesis===genesis &&
                JSON.stringify(canonical(certificate.proof.value,MAX_ROUND_BYTES).block)===JSON.stringify(b));
            qc=verifyRoundCertificate(certificate,expected);
            committee=qc.committee;
        }
        const seats=committee.map(({classical:publicEd,pq:publicMl})=>{
            point(publicEd);
            return {publicEd,publicMl,rid:ridFromEd25519Pub(publicEd)};
        });
        const seat=seats.findIndex(m=>m.rid===b.proposer);
        valid(seat>=0);
        const {publicEd,publicMl}=seats[seat];
        verifyHash(b,qc?.kind==="rotation",expected.domain);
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
            proposerDual:true,payments:qc?.kind==="payment" ? b.txs.length : 0,
            operation:qc?.kind??null,quorum:qc?.voters.length??0,nextCommittee:qc?.nextCommittee,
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
        block:canonical(proof.value,MAX_ROUND_BYTES).block,certificate:{height,proof}},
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
