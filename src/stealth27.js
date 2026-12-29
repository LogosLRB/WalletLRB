import { MAX_ROUND_BYTES } from "./shielded_format.js";
// Testnet D: receiver-issued separate accounts. No on-chain announcement,
// no new transaction type. This provides address separation, not a shielded ledger.
import { hkdf } from "@noble/hashes/hkdf";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import * as ed from "./crypto/ed25519.js";
import * as sig from "./crypto/ml_dsa.js";
import * as x from "./crypto/x25519.js";
import * as kem from "./crypto/ml_kem.js";
import * as aead from "./crypto/aes_gcm.js";
import { PQ_SK_BYTES } from "./crypto/constants.js";
import { committedPaymentRid } from "./tx.js";
import { checkBlockOrigin } from "./blockOrigin.js";
import { verifyFinality } from "./round_finality.js";
const text=s=>new TextEncoder().encode(s);
const requireOK=ok=>{if(!ok)throw new Error("Проверьте сеть, адрес, номер или целостность запроса.")};
const n32=n=>{requireOK(Number.isSafeInteger(n)&&n>=1&&n<=0x7fffffff);const b=new Uint8Array(4);new DataView(b.buffer).setUint32(0,n);return b};
const salt=d=>{requireOK(typeof d==="string"&&/^[a-f0-9]{64}$/.test(d));return hexToBytes(d)};
const label=s=>text("LOGOS/TESTNET/D/ONCE/27/v1/"+s+"\0");
const size=(v,n)=>v instanceof Uint8Array&&v.length===n;
export function dispose27(keys){
    for(const k of ["ed25519Seed","mlDsaSk","dh","dk"])keys?.[k]?.fill(0);
}
export function account27(root,domain,index) {
    requireOK(size(root?.ed25519Seed,32)&&size(root?.mlDsaSk,PQ_SK_BYTES));
    const s=salt(domain),id=n32(index);
    const seed=hkdf(sha512,root.ed25519Seed,s,concatBytes(label("ed25519"),id),32);
    const other=hkdf(sha512,root.mlDsaSk,s,concatBytes(label("ml-dsa-65"),id),32);
    let pq;
    try{
        const pub=ed.publicKeyFromSeed(seed);
        pq=sig.keygen(other);
        return {ed25519Seed:seed,ed25519Pub:pub,mlDsaPk:pq.publicKey,mlDsaSk:pq.secretKey,
            address:committedPaymentRid(pub,pq.publicKey)};
    }catch(e){seed.fill(0);pq?.secretKey.fill(0);throw e}
    finally{other.fill(0)}
}
export function address27(root,d,i){
    const c=account27(root,d,i);
    try{return c.address}finally{dispose27(c)}
}
// Only a counter keyed by wallet+network is persisted. IDB serializes writers in different tabs.
// A new browser must recover the former high-water mark or select a fresh range.
export const lastIssued27 = (root, domain) => counter27(root, domain, 0, "read");
export const reserve27 = (root, domain, after=0) => counter27(root, domain, after, "reserve");
// Restore a locally supplied high-water mark without issuing another RID.
// Share the transaction with reservations so an older backup cannot rewind it.
export const restoreIssued27 = (root, domain, through) => counter27(root, domain, through, "restore");
async function counter27(root,domain,after,mode) {
    requireOK(Number.isSafeInteger(after)&&after>=0&&after<=0x7fffffff);
    if (mode==="reserve") requireOK(after<0x7fffffff);
    if (mode==="restore") requireOK(after>0);
    const id=bytesToHex(sha256(concatBytes(label("local-counter"),salt(domain),root.ed25519Pub,root.mlDsaPk)));
    return new Promise((ok,fail)=>{
      const req=indexedDB.open("logos-testnet-once27",1);
      req.onupgradeneeded=()=>req.result.createObjectStore("counters");
      req.onerror=()=>fail(req.error);req.onblocked=()=>fail(Error("Хранилище занято."));
      req.onsuccess=()=>{
        const db=req.result;
        try{
          const tx=db.transaction("counters",mode==="read" ? "readonly" : "readwrite",{durability:"strict"});
          const store=tx.objectStore("counters"),old=store.get(id);
          let index;
          tx.oncomplete=()=>{db.close();ok(index)};
          tx.onabort=()=>{db.close();fail(Error("Номер не сохранён. Адрес не создан."))};
          old.onsuccess=()=>{
            const n=old.result??0;
            if(!Number.isSafeInteger(n)||n<0||n>0x7fffffff){tx.abort();return}
            if (mode==="read") { index=n; return; }
            index=Math.max(n,after)+(mode==="reserve" ? 1 : 0);
            if(index>0x7fffffff){tx.abort();return}
            if(index!==n) store.put(index,id);
          };
        }catch(e){db.close();fail(e)}
      };
    });
}
const encode=b=>btoa(String.fromCharCode(...b));
function decode(input,prefix,n){
    requireOK(typeof input==="string"&&input.length===prefix.length+4*Math.ceil(n/3)&&input.startsWith(prefix));
    const b=Uint8Array.from(atob(input.slice(prefix.length)),x=>x.charCodeAt(0));
    requireOK(size(b,n)&&prefix+encode(b)===input);return b
}
const reqPrefix="lrb27q1.",resPrefix="lrb27r1.";
const reqSize=32+32+1184,headSize=32+1088+12,plainSize=32+1952+64+3309;
export function invite27(domain){
    const net=salt(domain),a=x.keygen(),b=kem.keygen();
    const publicBytes=concatBytes(net,a.publicKey,b.publicKey);
    return {request:reqPrefix+encode(publicBytes),dh:a.secretKey,dk:b.secretKey,closed:false};
}
function requestBytes(req,domain){
    const raw=decode(req,reqPrefix,reqSize);
    requireOK(bytesToHex(raw.subarray(0,32))===domain);return raw
}
export function inviteCode27(req,d){
    return bytesToHex(sha256(requestBytes(req,d))).slice(0,32);
}
// Experimental authenticated-encryption envelope. Verify the invitation and address via an
// independent channel. The two signatures establish control of the separate address only.
async function messageKey(dh,ss,ad){
    const combined=concatBytes(ss,dh);
    let k;
    try{
        k=hkdf(sha512,combined,sha256(ad),label("request-key/X25519+ML-KEM-768/AES-256-GCM"),32);
        return await aead.importKey(k)
    }finally{combined.fill(0);k?.fill(0)}
}
const proof=(ad,pk)=>concatBytes(label("control"),sha512(concatBytes(ad,pk)));
export async function seal27(root,d,i,req){
    const raw=requestBytes(req,d),pair=x.keygen();
    let dh,ss,addr;
    try {
        dh=x.sharedSecret(pair.secretKey,raw.slice(32,64));
        const result=kem.encapsulate(raw.slice(64));ss=result.sharedSecret;
        const nonce=aead.generateNonce();
        const header=concatBytes(pair.publicKey,result.cipherText,nonce);
        const ad=concatBytes(label("response"),raw,header);
        const key=await messageKey(dh,ss,ad);
        addr=account27(root,d,i);
        const pk=concatBytes(addr.ed25519Pub,addr.mlDsaPk);
        const m=proof(ad,pk);
        const body=concatBytes(pk,ed.sign(m,addr.ed25519Seed),sig.sign(m,addr.mlDsaSk));
        const encrypted=await aead.seal(key,nonce,body,ad);
        requireOK(size(encrypted,plainSize+16));
        return resPrefix+encode(concatBytes(header,encrypted))
    }finally{pair.secretKey.fill(0);dh?.fill(0);ss?.fill(0);dispose27(addr)}
}
export async function open27(d,inv,answer){
    requireOK(inv&&!inv.closed&&!inv.busy);
    const req=requestBytes(inv.request,d),body=decode(answer,resPrefix,headSize+plainSize+16);
    inv.busy=true;
    const ad=concatBytes(label("response"),req,body.slice(0,headSize));
    let dh,ss,pk;
    try{
        dh=x.sharedSecret(inv.dh,body.slice(0,32));
        ss=kem.decapsulate(body.slice(32,1120),inv.dk);
        pk=await aead.open(await messageKey(dh,ss,ad),body.slice(1120,1132),body.slice(headSize),ad);
        requireOK(!inv.closed&&size(pk,plainSize));
        const a=pk.slice(0,32),b=pk.slice(32,1984),m=proof(ad,pk.slice(0,1984));
        requireOK(ed.verify(pk.slice(1984,2048),m,a)&&sig.verify(pk.slice(2048),m,b));
        inv.closed=true;dispose27(inv);
        return committedPaymentRid(a,b);
    }finally{inv.busy=false;dh?.fill(0);ss?.fill(0);pk?.fill(0)}
}
// A page request and one certificate per non-empty height, independent of the
// receiving addresses. Incomplete pages never establish a zero balance.
// This is an inclusion check. Public block listing does not prove completeness.
// A validator update is a populated height, but never a payment. Only
// advance past it after authenticating the exact public block and its QC.
export function isCertifiedRotation(envelope, block, expected) {
    if (!block.txs.some(t => t.payload !== undefined)) return false;
    const origin = checkBlockOrigin({genesis:envelope.proof.genesis, block, certificate:envelope},
        {...expected, height:block.height});
    requireOK(origin.mode === "quorum" && origin.operation === "rotation");
    return true;
}

export function recordFromHeight(envelope, block, tx) {
    const {proof,height}=envelope;
    requireOK(height===block.height && proof?.format==="round21-v1" &&
        typeof proof.value==="string" && proof.value.length<=MAX_ROUND_BYTES);
    return {txid:tx.id,height,from:tx.from,to:tx.to,amount:tx.amount,
        nonce:tx.nonce,timestamp_ms:block.timestamp_ms,proof};
}
// A receipt is public, untrusted input. Never trust a wallet number from the file.
// No RPC, no signing, no automatic balance refresh or new address allocation.
export async function matchReceipt28({file,root,domain,chainId,first,last,seat=null,current=()=>true}) {
    n32(first); n32(last); salt(domain);
    requireOK(current() && last>=first && last-first<64 && file instanceof Blob &&
        file.size>0 && file.size<=2*1024*1024);
    const record = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer()));
    requireOK(current() && record && typeof record.txid==="string" &&
        /^[a-f0-9]{64}$/.test(record.txid) && Number.isSafeInteger(record.height) && record.height>0);
    const result = verifyFinality(record,{chain:chainId,domain,txid:record.txid,height:record.height,seat});
    requireOK(result.verified);
    let match=null;
    for(let i=first;i<=last;i++){
        requireOK(current());
        if (address27(root,domain,i)===result.to) match=i;
        if((i-first)%4===3)await new Promise(r=>setTimeout(r,0));
    }
    requireOK(current());
    return {match,first,last,txid:result.txid,height:result.height,amount:result.amount};
}

export async function scan27({chain,root,domain,chainId,first,last,from,to,seat,current=()=>true,onPage=()=>{},onPublicBlock=()=>{}}){
    n32(first);n32(last);salt(domain);
    requireOK(last>=first&&last-first<64&&Number.isSafeInteger(from)&&Number.isSafeInteger(to)&&from>0&&to>=from&&to-from<500);
    const expected=new Map(),seen=new Set(),rows=[];
    for(let i=first;i<=last;i++){
        requireOK(current());
        expected.set(address27(root,domain,i),i);
        if((i-first)%4===3)await new Promise(r=>setTimeout(r,0));
    }
    // Each block proof may also require a public page. Respect PublicRead
    // (2/s). The schedule depends on the public sequence, never on a match.
    let requested=false;
    const pace=async()=>{
        if (requested) await new Promise(r=>setTimeout(r,550));
        requireOK(current());
        requested=true;
    };
    let h=from, populated=0;
    while(h<=to){
        requireOK(current());
        const limit=Math.min(to-h+1,50);
        await pace();
        const {blocks}=await chain.publicBlocks(h,limit);
        requireOK(current()&&Array.isArray(blocks)&&blocks.length>0&&blocks.length<=limit);
        for(const b of blocks){
            requireOK(current()&&b.height===h&&Array.isArray(b.txs));
            if (b.txs.length) {
                // A fixed resource bound, never a fallback to selective queries.
                if (++populated>32) throw new RangeError("Разделите диапазон на части до 32 непустых блоков.");
                await pace();
                const envelope=await chain.blockProof(h);
                requireOK(current());
                const rotation=isCertifiedRotation(envelope,b,{chain:chainId,domain,seat});
                for(const tx of rotation ? [] : b.txs){
                    requireOK(/^[a-f0-9]{64}$/.test(tx.id)&&!seen.has(tx.id));
                    const record=recordFromHeight(envelope,b,tx);
                    const q=verifyFinality(record,{chain:chainId,domain,txid:tx.id,height:h,seat});
                    requireOK(current()&&q.verified&&q.to===tx.to&&q.from===tx.from&&q.amount===tx.amount&&q.block===b.block_hash);
                    seen.add(tx.id);
                    const index=expected.get(q.to);
                    if(index!==undefined)rows.push({index,height:h,amount:q.amount,txid:q.txid,record});
                }
            }
            onPublicBlock(b);
            h++;
        }
        onPage(h-1);
    }
    return {first,last,from,to,rows};
}

// Limit the page by public heights only. The local high-water mark, derived
// addresses and matches never select an RPC method, page size or proof.
export function recentWindow45(last, finalized, before = null) {
    n32(last);
    requireOK(Number.isSafeInteger(finalized) && finalized > 0);
    requireOK(before === null || (Number.isSafeInteger(before) && before > 1 && before - 1 <= finalized));
    const to = before === null ? finalized : before - 1;
    return { first:Math.max(1, last - 31), last, from:Math.max(1, to - 31), to };
}
