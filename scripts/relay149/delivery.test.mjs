// Synthetic in-process tests for the client and the relay. No listener or real accounts.
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { keygen } from "../../src/crypto/ml_dsa.js";
import { signMailboxAction } from "../../src/messenger/auth.js";
import { pollBatch, ackFrames } from "../../src/messenger/mailbox.js";
import { WIRE_TARGET_BYTES } from "../../src/messenger/sealed.js";
import { padJson } from "../../src/messenger/padding.js";
import { makeMailbox } from "./authorize.mjs";

const audience = "https://synthetic.invalid/relay";
function user(seed) {
    const ed25519Seed = new Uint8Array(32).fill(seed);
    const pq = keygen(new Uint8Array(32).fill(seed+1));
    const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
    return {owner:bs58.encode(ed25519Pub),ed25519Seed,ed25519Pub,
        mlDsaSk:pq.secretKey,mlDsaPk:pq.publicKey};
}
const alice = user(41), bob = user(71);
const lookupRegistered = owner => {
    const u = [alice,bob].find(u=>u.owner===owner);
    return u && {ed:u.ed25519Pub,pq:u.mlDsaPk};
};
const open = (db, url=audience) => makeMailbox({database:db,audience:url,lookupRegistered});
const sealed = n => new Uint8Array(WIRE_TARGET_BYTES).fill(n);
const poll = (who=alice, url=audience) => padJson(signMailboxAction(who,"poll",url));
const ack = (frames, who=alice, url=audience) => padJson(signMailboxAction(who,"ack",url,
    frames.map(f=>[f.id,f.epoch,f.token])));
const count = db => db.prepare("SELECT COUNT(*) AS n FROM mb2_frames").get().n;
const receipts = db => db.prepare("SELECT COUNT(*) AS n FROM mb2_receipts").get().n;
const refused = /mailbox request refused/;

test("the wallet reads and acknowledges only its own sealed delivery via the v2 handler",async t=>{
    const db = new DatabaseSync(":memory:");
    t.after(()=>db.close());
    const box = open(db);
    const requests = [];
    // Replace the transport before calling either client entry point.
    t.mock.method(globalThis,"fetch",async (url,options)=>{
        assert.equal(options.method,"POST");
        assert.ok(url===audience+"/v2/poll" || url===audience+"/v2/ack");
        const path = url.slice(audience.length);
        const result = box.handle(path,options.body);
        requests.push(path);
        return Response.json(result);
    });
    const id = box.enqueue(alice.owner,17,sealed(11));
    box.enqueue(bob.owner,17,sealed(22));
    const frames = await pollBatch(alice,audience);
    assert.equal(frames.length,1);
    assert.equal(frames[0].id,id);
    assert.equal(frames[0].epoch,17);
    assert.equal(frames[0].cover,false);
    assert.deepEqual(frames[0].payload,sealed(11));
    assert.equal(count(db),2);
    assert.deepEqual(await ackFrames(alice,frames,audience),{ok:true,acknowledged:1});
    assert.deepEqual(await pollBatch(alice,audience),[]);
    const [remaining] = await pollBatch(bob,audience);
    assert.deepEqual(remaining.payload,sealed(22));
    assert.equal(count(db),1);
    assert.deepEqual(requests,["/v2/poll","/v2/ack","/v2/poll","/v2/poll"]);
});

test("the full signed set is atomic and scoped to the owner, service, id, epoch and current delivery",t=>{
    const db = new DatabaseSync(":memory:");
    t.after(()=>db.close());
    const box = open(db);
    const otherUrl = audience+"/second";
    const other = open(db,otherUrl);
    box.enqueue(alice.owner,2,sealed(11));
    box.enqueue(alice.owner,3,sealed(12));
    box.enqueue(bob.owner,3,sealed(21));
    const [first,second] = box.handle("/v2/poll",poll()).frames;
    const [foreign] = box.handle("/v2/poll",poll(bob)).frames;
    assert.deepEqual(other.handle("/v2/poll",poll(alice,otherUrl)).frames,[]);
    const initial = receipts(db);
    for (const bad of [foreign,first,{...second,epoch:second.epoch+1},
        {...second,token:first.token},{...second,id:foreign.id}]) {
        assert.throws(()=>box.handle("/v2/ack",ack([first,bad])),refused);
    }
    assert.throws(()=>other.handle("/v2/ack",ack([first],alice,otherUrl)),refused);
    assert.throws(()=>box.handle("/v2/ack",ack([first],bob)),refused);
    assert.throws(()=>box.handle("/ack",ack([first])),refused);
    assert.equal(receipts(db),initial);
    assert.equal(count(db),3);
    assert.equal(box.handle("/v2/ack",ack([second,first])).acknowledged,2);
    assert.equal(box.handle("/v2/ack",ack([foreign],bob)).acknowledged,1);
    assert.equal(count(db),0);
});

test("a redelivery supersedes earlier tokens and successful operations survive connection changes",t=>{
    const dir = mkdtempSync(join(tmpdir(),"logos-delivery-"));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const path = join(dir,"delivery.sqlite");
    const db = new DatabaseSync(path), db2 = new DatabaseSync(path);
    const initialPoll = poll();
    let deliveryAck;
    try {
        const a = open(db), b = open(db2);
        a.enqueue(alice.owner,0,sealed(33));
        const [old] = a.handle("/v2/poll",initialPoll).frames;
        assert.throws(()=>b.handle("/v2/poll",initialPoll),refused);
        const [current] = b.handle("/v2/poll",poll()).frames;
        assert.equal(current.id,old.id);
        assert.notEqual(current.token,old.token);
        assert.throws(()=>a.handle("/v2/ack",ack([old])),refused);
        deliveryAck = ack([current]);
    } finally {db.close();db2.close();}
    const reopened = new DatabaseSync(path);
    try {
        const box = open(reopened);
        assert.throws(()=>box.handle("/v2/poll",initialPoll),refused);
        assert.equal(box.handle("/v2/ack",deliveryAck).acknowledged,1);
        assert.equal(count(reopened),0);
    } finally {reopened.close();}
    const again = new DatabaseSync(path);
    try {
        assert.throws(()=>open(again).handle("/v2/ack",deliveryAck),refused);
        assert.equal(receipts(again),3);
    } finally {again.close();}
});

test("bounded polling does not starve queued frames and accepts a signed partial acknowledgement",t=>{
    const db = new DatabaseSync(":memory:");
    t.after(()=>db.close());
    const box = open(db);
    for(let i=0;i<33;i++) box.enqueue(alice.owner,5,sealed(i));
    const first = box.handle("/v2/poll",poll()).frames;
    assert.equal(first.length,32);
    assert.equal(box.handle("/v2/ack",ack([first[0]])).acknowledged,1);
    const second = box.handle("/v2/poll",poll()).frames;
    assert.equal(second.length,32);
    assert.ok(!first.some(f=>f.id===second[0].id));
    assert.equal(box.handle("/v2/ack",ack(second)).acknowledged,32);
    assert.equal(count(db),0);
});
