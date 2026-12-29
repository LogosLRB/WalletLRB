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
    if (!globalThis.navigator?.locks) vi.stubGlobal("navigator",{locks:browserLocks()});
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
        return Response.json({ok:true,acknowledged:1});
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

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return {resolve,promise};
}

// Model the shared browser lock snapshot, including a split grant. Keep
// inbox transactions queued and reader attempts nonblocking.
function browserLocks() {
    const pending = new Map(), held = new Set();
    return {
        held, split:false,
        request(name, options, task) {
            if (typeof options === "function") [options,task] = [{},options];
            if (options.ifAvailable && pending.has(name)) return Promise.resolve(task(null));
            const run = (pending.get(name) ?? Promise.resolve()).then(async () => {
                const lock = {name, mode:"exclusive"};
                held.add(lock);
                try { return await task(lock); }
                finally { held.delete(lock); }
            });
            const release = () => { if (pending.get(name) === tail) pending.delete(name); };
            const tail = run.then(release,release);
            pending.set(name,tail);
            return run;
        },
        async query() {
            return {held:[...held].map(lock => ({...lock,
                clientId:this.split && lock.name.endsWith(".claim") ? "other" : "owner"}))};
        },
    };
}

test("browser reader checks one owner, retains only the mailbox lock and hands off a lost ACK", async () => {
    const locks = browserLocks(), requests = [];
    vi.stubGlobal("document",{});
    vi.stubGlobal("navigator",{locks});
    const incoming = await frame(4);
    let token = "first";
    vi.stubGlobal("fetch",async (url,opts) => {
        // The follower may be refreshing its inbox independently.
        const held = [...locks.held].filter(lock => lock.name.startsWith("logos.messenger.poll."));
        requests.push({held,refs:JSON.parse(opts.body).references});
        if (url.endsWith("/v2/poll")) return Response.json({frames:[{...incoming,token,
            payload:Buffer.from(incoming.payload).toString("base64")}]});
        if (token === "first") throw Error("ACK lost");
        return Response.json({ok:true,acknowledged:1});
    });
    const readers = [msg.createPollReader(session),msg.createPollReader(session)];
    try {
        locks.split = true;
        expect(await readers[0].tick()).toEqual({skipped:true});
        expect(requests).toHaveLength(0);
        locks.split = false;
        const race = await Promise.all(readers.map(r => r.tick()));
        const lead = race.findIndex(r=>r.decoded===1);
        expect(lead).toBeGreaterThanOrEqual(0);
        expect(race[1-lead]).toEqual({skipped:true});
        expect(await msg.pollAndDecrypt(session)).toEqual({skipped:true});
        expect(await readers[1-lead].tick()).toEqual({skipped:true});
        expect(requests).toHaveLength(2);
        expect(locks.held.size).toBe(1);
        await readers[lead].stop();
        expect(locks.held.size).toBe(0);
        token = "replacement";
        expect(await readers[1-lead].tick()).toEqual({decoded:0,failed:0});
        expect(requests.map(r=>r.refs)).toEqual([[],[[incoming.id,1,"first"]],[],[[incoming.id,1,token]]]);
        for (const {held} of requests) expect(held).toEqual([{
            name:expect.stringMatching(/^logos\.messenger\.poll\.v1\.[a-f0-9]{64}$/),mode:"exclusive",
        }]);
        expect(msg.listMessages(peer)).toHaveLength(1);
        expect(msg.getUnreadCount(peer)).toBe(1);
    } finally { await Promise.all(readers.map(r=>r.stop())); }
    expect(locks.held.size).toBe(0);
});

test("reopening the vault cancels an outstanding signed poll before pad or ACK", async () => {
    const entered = deferred(), response = deferred();
    const dispatch = vi.fn(async () => { entered.resolve(); return response.promise; });
    vi.stubGlobal("fetch",dispatch);
    const old = msg.createPollReader(session);
    const pending = old.tick();
    await entered.promise;
    await unlock();
    expect(await msg.pollAndDecrypt(session)).toEqual({skipped:true});
    response.resolve(Response.json({frames:[],slots:"fixed4-v1"}));
    expect(await pending).toEqual({skipped:true});
    await old.stop();
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(await old.tick()).toEqual({skipped:true});
    dispatch.mockResolvedValueOnce(Response.json({frames:[]}));
    expect(await msg.pollAndDecrypt(session)).toEqual({decoded:0,failed:0});
});

test("a stale reader yields to the same owner with changed scan keys", async () => {
    let published = recipient;
    const directory = {requireFreshChatKeys:true, registryGet:async () => record(published)};
    const old = msg.createPollReader(session,directory);
    const dispatch = vi.fn(async () => Response.json({frames:[]}));
    vi.stubGlobal("fetch",dispatch);
    expect(await old.tick()).toEqual({decoded:0,failed:0});
    const changed = identity();
    published = {...recipient, x25519ScanPub:changed.x25519ScanPub, x25519ScanSecret:changed.x25519ScanSecret,
        mlKemPk:changed.mlKemPk, mlKemSk:changed.mlKemSk};
    await expect(old.tick()).rejects.toThrow(/Ключи чата/);
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(await msg.pollAndDecrypt({secrets:published},directory)).toEqual({decoded:0,failed:0});
    expect(dispatch).toHaveBeenCalledTimes(2);
});

test("timer and screen share the elected reader and only the owner starts push", async () => {
    const {createMessengerPollService,pollOnceShared} = await import("../src/messenger/poll_service.js");
    const dispatch = vi.fn(async () => Response.json({frames:[]}));
    const sockets = [];
    vi.stubGlobal("fetch",dispatch);
    vi.stubGlobal("location",{href:"https://wallet.test/",protocol:"https:",host:"wallet.test"});
    vi.stubGlobal("WebSocket",class {
        constructor(url) { this.url = url; sockets.push(this); }
        close() { this.closed = true; this.onclose({}); }
    });
    const tabs = [0,1].map(() => {
        const first = deferred();
        const local = {secrets:recipient};
        const service = createMessengerPollService({session:local,chain,onResult:r=>{
            if (r.source === "poll-first") first.resolve(r);
        }});
        return {service,local,ready:first.promise};
    });
    try {
        for (const {service} of tabs) { service.start(); service.start(); }
        const results = await Promise.all(tabs.map(t=>t.ready));
        const lead = results.findIndex(r=>!r.skipped);
        expect(results.filter(r=>r.skipped)).toHaveLength(1);
        expect(dispatch).toHaveBeenCalledTimes(1);
        expect(sockets).toHaveLength(1);
        const other = tabs[1-lead];
        expect(await pollOnceShared(other.local,chain)).toEqual({skipped:true});
        expect(await pollOnceShared(tabs[lead].local,chain)).toMatchObject({decoded:0});
        await tabs[lead].service.stop();
        expect(sockets[0].closed).toBe(true);
        expect(await pollOnceShared(other.local,chain)).toMatchObject({decoded:0});
        expect(sockets).toHaveLength(2);
        expect(dispatch).toHaveBeenCalledTimes(3);
        msg.setEndpoint("https://second-relay.test/mail");
        expect(await pollOnceShared(other.local,chain)).toMatchObject({decoded:0});
        expect(sockets[1].closed).toBe(true);
        expect(sockets[2].url).toBe("wss://second-relay.test/mail/ws");
        expect(dispatch.mock.calls.at(-1)[0]).toBe("https://second-relay.test/mail/v2/poll");
    } finally {
        await Promise.all(tabs.map(t=>t.service.stop()));
        msg.resetEndpoint();
    }
});

test("a scan-key change during a poll leaves its frames uncommitted and unacknowledged", async () => {
    const incoming = await frame(3);
    const changed = identity();
    let published = recipient;
    const directory = {requireFreshChatKeys:true, registryGet:async () => record(published)};
    const dispatch = vi.fn(async () => {
        published = changed;
        return Response.json({frames:[{...incoming,payload:Buffer.from(incoming.payload).toString("base64")}]});
    });
    vi.stubGlobal("fetch",dispatch);
    await expect(msg.pollAndDecrypt(session,directory)).rejects.toThrow(/Ключи чата/);
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(msg.listMessages(peer)).toEqual([]);
});

test("no election without Web Locks and no unsigned fallback for rotating directories", async () => {
    const {createMessengerPollService} = await import("../src/messenger/poll_service.js");
    const directory = {requireFreshChatKeys:true, registryGet:async () => record(recipient)};
    const dispatch = vi.fn(async () => Response.json({frames:[]}));
    const socket = vi.fn();
    vi.stubGlobal("fetch",dispatch);
    vi.stubGlobal("WebSocket",socket);
    vi.stubGlobal("navigator",{});
    await expect(msg.pollAndDecrypt(session,directory)).rejects.toThrow(/Web Locks/);
    expect(dispatch).not.toHaveBeenCalled();
    vi.stubGlobal("navigator",{locks:browserLocks()});
    const result = deferred();
    const service = createMessengerPollService({session,chain:directory,onResult:result.resolve});
    try {
        service.start();
        expect(await result.promise).toMatchObject({decoded:0});
        expect(socket).not.toHaveBeenCalled();
        expect(dispatch).toHaveBeenCalledTimes(1);
    } finally { await service.stop(); }
});

test("signed poll collapses repeated references, ACKs separate deliveries once and reports a short receipt", async () => {
    const f = await frame(3);
    const delivery = {...f, payload:Buffer.from(f.payload).toString("base64")};
    const requests = [];
    let frames = [delivery, delivery, {...delivery,id:"second",token:"second-token"}];
    vi.stubGlobal("fetch", async (url, opts) => {
        requests.push(JSON.parse(opts.body));
        return Response.json(url.endsWith("/poll") ? {frames,slots:"fixed4-v1"} : {ok:true,acknowledged:1});
    });
    expect(await msg.pollAndDecrypt(session)).toEqual({decoded:1,failed:0,ackPending:true});
    expect(requests[1].references).toEqual([[f.id,1,f.token],["second",1,"second-token"]]);
    frames = [{...delivery,token:"renewed"}];
    expect(await msg.pollAndDecrypt(session)).toEqual({decoded:0,failed:0});
    expect(requests[3].references).toEqual([[f.id,1,"renewed"]]);
    expect(msg.listMessages(peer)).toHaveLength(1);
    expect(msg.getUnreadCount(peer)).toBe(1);
    frames = [delivery,{...delivery,token:"conflict"}];
    expect(await msg.pollAndDecrypt(session)).toMatchObject({error:"Conflicting mailbox reference"});
    expect(requests).toHaveLength(5);
});

test("only fixed-slot empty polls produce a signed idle receipt, never an empty ACK", async () => {
    const calls = [];
    let response = {frames:[]};
    vi.stubGlobal("fetch", async (url, opts) => {
        calls.push([url.split("/").at(-1), JSON.parse(opts.body), opts.body.length]);
        return Response.json(url.endsWith("/poll") ? response : {ok:true,acknowledged:0});
    });
    await msg.pollAndDecrypt(session);
    response = {frames:[],slots:"fixed4-v1"};
    await msg.pollAndDecrypt(session);
    expect(calls.map(c=>c[0])).toEqual(["poll","poll","pad"]);
    for (const [,body,size] of calls) {
        expect(body.references).toEqual([]);
        expect(body.auth.ed && body.auth.pq).toBeTruthy();
        expect(size).toBe(11264);
    }
});
