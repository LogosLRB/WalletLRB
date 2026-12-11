import { afterEach, beforeEach, expect, test, vi } from "vitest";
import bs58 from "bs58";
import { dropFrame } from "../src/messenger/mailbox.js";
vi.mock("../src/messenger/mailbox.js", async original => ({...await original(),dropFrame:vi.fn()}));
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import * as msg from "../src/messenger/index.js";
import { sealMessage, sealMessageV4 } from "../src/messenger/sealed.js";
import { initState, ratchetEncryptStep } from "../src/messenger/ratchet.js";
import { padJson } from "../src/messenger/padding.js";

function identity() {
    const seed = ed25519.utils.randomPrivateKey(), x = x25519.utils.randomPrivateKey();
    const kem = ml_kem768.keygen(), dsa = ml_dsa65.keygen();
    return { ed25519Seed:seed, ed25519Pub:ed25519.getPublicKey(seed), x25519ScanSecret:x,
        x25519ScanPub:x25519.getPublicKey(x), mlKemSk:kem.secretKey, mlKemPk:kem.publicKey,
        mlDsaSk:dsa.secretKey, mlDsaPk:dsa.publicKey };
}
const sender = identity(), recipient = identity(), session = {secrets:recipient};
const peer = bs58.encode(sender.ed25519Pub);
function record(keys, mode = "Stealth") {
    return {version:2,mode,scan_pub_x25519:Buffer.from(keys.x25519ScanPub).toString("hex"),
        scan_pub_mlkem:Buffer.from(keys.mlKemPk).toString("hex")};
}
const chain = {registryGet:async rid => record(rid === peer ? sender : recipient)};

let storage, rejectWrite;
async function unlock() {
    await msg.setStorageKey(recipient.ed25519Seed);
    await msg.warmupCache();
}
beforeEach(async () => {
    const data = new Map();
    rejectWrite = () => false;
    storage = { get length() { return data.size; }, key: i => [...data.keys()][i],
        getItem: k => data.get(k) ?? null, removeItem: k => data.delete(k),
        setItem(k,v) { if (rejectWrite(k)) throw new Error("quota"); data.set(k,String(v)); } };
    vi.stubGlobal("localStorage",storage);
    vi.stubGlobal("location",{href:"https://wallet.test/"});
    await unlock();
    msg.addContact(peer,"test peer",{x25519_pub:bs58.encode(sender.x25519ScanPub),mlkem_pub:bs58.encode(sender.mlKemPk)});
    msg.setContactKeys(peer,{mldsa_pub_hex:Buffer.from(sender.mlDsaPk).toString("hex")});
});
afterEach(() => { msg.clearStorageKey(); vi.unstubAllGlobals(); });
async function frame(version) {
    const text = crypto.getRandomValues(new Uint8Array(8));
    let payload;
    if (version === 3) {
        payload = await sealMessage(sender,sender.ed25519Pub,
            {x25519_pub:recipient.x25519ScanPub,mlkem_pub:recipient.mlKemPk},text);
    } else {
        const state = initState(sender.x25519ScanSecret,sender.x25519ScanPub,recipient.x25519ScanPub);
        payload = await sealMessageV4(sender,sender.ed25519Pub,recipient.mlKemPk,text,ratchetEncryptStep(state));
    }
    return {id:"local-1",epoch:1,token:"fixture",payload};
}
for (const version of [3,4]) {
    test("committed V"+version+" frame survives lost ACK, concurrent delivery and unlock", async () => {
        const f=await frame(version), ack=vi.fn();
        const results=await Promise.all([msg.ingestPushedFrame(session,f,ack),
            msg.ingestPushedFrame(session,{...f,id:"local-2"},ack)]);
        expect(results.filter(x=>x.decoded)).toHaveLength(1);
        expect(results.filter(x=>x.duplicate)).toHaveLength(1);
        expect(ack).toHaveBeenCalledTimes(2);
        msg.clearStorageKey(); await unlock();
        expect((await msg.ingestPushedFrame(session,f,ack)).duplicate).toBe(true);
        expect(msg.listMessages(peer)).toHaveLength(1);
    });
    test("V"+version+" write interrupted before receipt can resume without duplicate", async () => {
        const f=await frame(version), ack=vi.fn();
        rejectWrite=k=>k.startsWith("logos.messenger.inbox.v2.") && !k.endsWith(".pending");
        expect((await msg.ingestPushedFrame(session,f,ack)).decoded).toBe(false);
        expect(ack).toHaveBeenCalledTimes(0);
        rejectWrite=()=>false;
        msg.clearStorageKey(); await unlock();
        expect((await msg.ingestPushedFrame(session,f,ack)).duplicate).toBe(true);
        expect(ack).toHaveBeenCalledTimes(1);
        expect(msg.listMessages(peer)).toHaveLength(1);
    });
}
test("HTTP acknowledges only a committed local receipt", async () => {
    const f=await frame(3);
    const frames=[{...f,payload:Buffer.from(f.payload).toString("base64")},
        {id:"unreadable",payload:"AA==",epoch:1,token:"fixture"}];
    const acks=[];
    vi.stubGlobal("fetch",async (url,options)=>{
        if(url.endsWith("/v2/poll")) return Response.json({frames});
        acks.push(...JSON.parse(options.body).references);
        return Response.json({ok:true});
    });
    const result=await msg.pollAndDecrypt(session);
    expect(result).toMatchObject({decoded:1,failed:1});
    expect(acks.map(x=>x[0])).toEqual([f.id]);
    expect(msg.listMessages(peer)).toHaveLength(1);
});
test("missing or malformed pinned PQ key does not silently select classical verification",async()=>{
    const f=await frame(3), ack=vi.fn();
    msg.setContactKeys(peer,{mldsa_pub_hex:null});
    expect(msg.isStrictPq()).toBe(true);
    expect((await msg.ingestPushedFrame(session,f,ack)).decoded).toBe(false);
    msg.setStrictPq(false);
    msg.setContactKeys(peer,{mldsa_pub_hex:"invalid"});
    expect((await msg.ingestPushedFrame(session,f,ack)).decoded).toBe(false);
    expect(ack).not.toHaveBeenCalled();
    msg.setContactKeys(peer,{mldsa_pub_hex:null});
    expect((await msg.ingestPushedFrame(session,f,ack)).decoded).toBe(true);
});
test("padding uses UTF-8 bytes and preserves legitimate larger payloads",()=>{
    for(const text of ["", "тест", "🌐".repeat(150), "x".repeat(11245)]) {
        const value=padJson({text});
        expect(Buffer.byteLength(value)).toBe(11264);
        expect(JSON.parse(value).text).toBe(text);
    }
    const large="z".repeat(14000);
    expect(JSON.parse(padJson({large}))).toEqual({large});
});

for (const version of [3,4]) {
    test("V"+version+" outbox retries the identical sealed frame after restart",async()=>{
        msg.setDrEnabled(version===4);
        const requests=[];
        vi.mocked(dropFrame).mockImplementation(async (_rid,wire)=>{
            requests.push(Buffer.from(wire).toString("base64"));
            if(requests.length===1) throw new Error("response lost");
            return {ok:true};
        });
        const first=await msg.sendMessage(session,msg.findContact(peer),"same logical message",chain);
        expect(first).toMatchObject({ok:false,queued:true});
        expect(msg.listMessages(peer)).toHaveLength(1);
        msg.clearStorageKey(); await unlock();
        msg.setDrEnabled(version!==4);
        expect((await msg.flushOutbox(session,chain)).sent).toBe(1);
        expect(requests).toHaveLength(2);
        expect(requests[0]).toBe(requests[1]);
        expect(Buffer.from(requests[0],"base64")[0]).toBe(version);
        expect(msg.listMessages(peer)).toHaveLength(1);
        expect(msg.listMessages(peer)[0]).toMatchObject({id:first.id,status:"sent"});
        expect(msg.listMessages(peer)[0]).not.toHaveProperty("transportFrame");
    });
}


for (const version of [3,4]) {
    for (const exposed of ["sender","recipient"]) {
        test("V"+version+" refuses cached keys with Transparent "+exposed,async () => {
            msg.setDrEnabled(version===4);
            vi.mocked(dropFrame).mockClear();
            const unsafe = {registryGet:async rid => record(rid===peer ? sender : recipient,
                ((rid===peer)===(exposed==="recipient")) ? "Transparent" : "Stealth")};
            const result=await msg.sendMessage(session,msg.findContact(peer),"local fixture",unsafe);
            expect(result).toMatchObject({ok:false,queued:false});
            expect(msg.listMessages(peer).at(-1).status).toBe("failed");
            expect(dropFrame).not.toHaveBeenCalled();
        });
    }
}
test("queued legacy envelope without key provenance stays off the network", async () => {
    vi.mocked(dropFrame).mockClear();
    const {withInbox}=await import("../src/messenger/contacts.js");
    await withInbox(bs58.encode(recipient.ed25519Pub), store => store.save(peer,
        {id:"old-wire",dir:"out",ts:Date.now(),text:"fixture",status:"queued",transportFrame:"Aw==",wireVersion:3}));
    expect((await msg.flushOutbox(session,chain)).sent).toBe(0);
    expect(msg.listMessages(peer).at(-1).status).toBe("failed");
    expect(dropFrame).not.toHaveBeenCalled();
});
test("registry unavailability defers cached keys and retries after recovery", async () => {
    vi.mocked(dropFrame).mockClear().mockResolvedValue({ok:true});
    const unavailable={registryGet:async () => {throw new Error("offline");}};
    expect(await msg.sendMessage(session,msg.findContact(peer),"retry",unavailable)).toMatchObject({ok:false,queued:true});
    expect(dropFrame).not.toHaveBeenCalled();
    expect((await msg.flushOutbox(session,chain)).sent).toBe(1);
});
test("Stealth record carrying a scan secret or an unknown mode is refused", async () => {
    const {privateRegistryKeys}=await import("../src/messenger/registry_keys.js");
    for(const delta of [{mode:"unknown"},{transparent_scan_sk_mlkem:"00"},{transparent_scan_sk_x25519:"00"},{scan_pub_mlkem:"00"}]){
        expect(()=>privateRegistryKeys({...record(sender),...delta})).toThrow();
    }
});

test("an empty or cover-only poll does not disclose incomplete contacts", async () => {
    msg.setContactKeys(peer,{x25519_pub:null,mlkem_pub:null,mldsa_pub_hex:null});
    const registryGet = vi.fn();
    const calls = [];
    vi.stubGlobal("fetch",async url => {
        calls.push(url);
        return Response.json({frames:[{cover:true,id:"cover"}]});
    });
    await msg.pollAndDecrypt(session,{registryGet});
    expect(registryGet).not.toHaveBeenCalled();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/v2\/poll$/);
});
