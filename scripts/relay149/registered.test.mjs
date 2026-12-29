import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { bytesToHex } from "@noble/hashes/utils";
import { keygen as classical } from "../../src/crypto/ed25519.js";
import { keygen as postQuantum } from "../../src/crypto/ml_dsa.js";
import { signMailboxAction } from "../../src/messenger/auth.js";
import { WIRE_TARGET_BYTES } from "../../src/messenger/sealed.js";
import { makeMailbox, makeReceiver } from "./authorize.mjs";
import { registeredAudience, registeredDirectory } from "../../src/messenger/registered_keys.js";
import { syntheticNetwork } from "./registration-fixture.mjs";

function identity() {
    const a=classical(), b=postQuantum();
    return {ed25519Seed:a.secretKey,ed25519Pub:a.publicKey,mlDsaPk:b.publicKey,mlDsaSk:b.secretKey};
}
const alice = identity(), bob = identity();
const {chain,domain,entry} = syntheticNetwork();
const origin = "https://relay.example.invalid";
const audience = registeredAudience(origin,chain,domain);
const first = entry(alice,233), second = entry(bob,234);
const directory = (...entries) => registeredDirectory({chain,domain,entries});
const refusal = /Registered mailbox binding refused/;

test("the relay binds both keys to a committed registration and a 3/4 dual certificate",()=>{
    const snapshot = structuredClone(first);
    const resolve = directory(snapshot,second);
    const keys = resolve(first.owner);
    assert.deepEqual(keys.ed,alice.ed25519Pub);
    assert.deepEqual(keys.pq,alice.mlDsaPk);
    assert.equal(keys.rid,first.rid);
    assert.equal(keys.height,first.height);
    assert.equal(resolve("missing"),undefined);
    keys.pq.fill(0);
    snapshot.record.proof.value = "{}";
    assert.deepEqual(resolve(first.owner).pq,alice.mlDsaPk);
    assert.throws(()=>directory({...first,owner:second.owner}),refusal);
    assert.throws(()=>directory({...first,rid:second.rid}),refusal);
    assert.throws(()=>directory({...first,height:234}),refusal);
    assert.throws(()=>directory(first,first),refusal);
    for(const delta of [{chain:"logos-lrb21-test-"+"aa".repeat(16)},{domain:"aa".repeat(32)}]) {
        assert.throws(()=>registeredDirectory({entries:[first],chain,domain,...delta}),refusal);
    }
    for (const change of [p=>p.votes.pop(),p=>p.votes[0].sig.ed[0]^=1,p=>p.votes[0].sig.ml[0]^=1]) {
        const bad = structuredClone(first);
        change(bad.record.proof);
        assert.throws(()=>directory(bad),refusal);
    }
});

test("even a quorum cannot replace either account key or omit either valid applicant signature",()=>{
    const toggle = s => (s[0]==="0"?"1":"0")+s.slice(1);
    for(const change of [g=>g.ed=bytesToHex(bob.ed25519Pub),g=>g.ml=bytesToHex(bob.mlDsaPk),
        g=>g.sig=toggle(g.sig),g=>g.pq=toggle(g.pq)]) {
        const bad = entry(alice,233,change);
        assert.throws(()=>directory(bad),refusal);
    }
});

test("mailbox signatures cannot move between network audiences or swap a registered key",t=>{
    const db = new DatabaseSync(":memory:");
    t.after(()=>db.close());
    const relay = makeMailbox({database:db,audience,lookupRegistered:directory(first,second)});
    const poll = (user,endpoint=audience) => relay.handle("/v2/poll",JSON.stringify(signMailboxAction(user,"poll",endpoint)));
    const wrongDomain = registeredAudience(origin,chain,"cd".repeat(32));
    const wrongChain = registeredAudience(origin,"logos-lrb21-test-"+"de".repeat(16),domain);
    for(const endpoint of [origin+"/messenger-api",wrongDomain,wrongChain]) {
        assert.throws(()=>poll(alice,endpoint),/mailbox request refused/);
    }
    assert.throws(()=>poll({...alice,mlDsaPk:bob.mlDsaPk,mlDsaSk:bob.mlDsaSk}),/mailbox request refused/);
    assert.deepEqual(poll(alice),{frames:[]});
    assert.deepEqual(poll(bob),{frames:[]});
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import bs58 from "bs58";
import { syntheticScanKeys } from "./registration-fixture.mjs";
import { scanDirectory,signScanBinding } from "./scan-bindings.mjs";
import { readPrivateChatKeys } from "../../src/messenger/registry_keys.js";

const scanRefusal = /Scan key binding refused/;
const policy = {generation:1,validFrom:100,expires:200};

test("X25519 and ML-KEM public keys require both authorizations for this network and exact registration",t=>{
    const db = new DatabaseSync(":memory:");
    t.after(()=>db.close());
    const account = directory(first)(first.owner);
    const user = {...alice,...syntheticScanKeys(1)};
    const {record,pin} = signScanBinding(account,user,policy);
    const read = (a=account,r=record,p=pin,now=100)=>scanDirectory({
        database:db,lookupRegistered:()=>a,readRecord:()=>r,approvedPin:()=>p,now:()=>now,
    }).registryGet(first.owner);
    const flip = s=>(s[0]==="0"?"1":"0")+s.slice(1);
    for(const field of ["ed","ml","x","kem"]) {
        assert.throws(()=>read(account,{...record,[field]:flip(record[field])}),scanRefusal);
    }
    for (const delta of [{chain:chain+"a"},{domain:flip(domain)},{owner:second.owner},
        {block:flip(account.block)},{height:234},{proposal:flip(account.proposal)},{rid:second.rid}]) {
        assert.throws(()=>read({...account,...delta}),scanRefusal);
    }
    assert.throws(()=>read(account,record,null),scanRefusal);
    assert.throws(()=>read(account,record,pin,99),scanRefusal);
    assert.throws(()=>read(account,record,pin,200),scanRefusal);
    assert.throws(()=>read(account,{...record,expires:201}),scanRefusal);
    assert.throws(()=>read(account,record,{...pin,digest:flip(pin.digest)}),scanRefusal);
    const other=syntheticScanKeys(2);
    assert.throws(()=>signScanBinding(account,{...user,x25519ScanSecret:other.x25519ScanSecret},policy),scanRefusal);
    assert.throws(()=>signScanBinding(account,{...user,mlKemSk:other.mlKemSk},policy),scanRefusal);
    assert.throws(()=>signScanBinding(account,{...user,mlDsaSk:bob.mlDsaSk},policy),scanRefusal);
    assert.equal(read().scan_pub_mlkem,bytesToHex(user.mlKemPk));
});

test("current scan pins replace stale V2 cache entries and the accepted generation survives restart",async t=>{
    const dir = mkdtempSync(join(tmpdir(),"registered-scan-"));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const path = join(dir,"scan.sqlite");
    const lookupRegistered = directory(first);
    const user = lookupRegistered(first.owner);
    const sign = (i,generation)=>signScanBinding(user,{...alice,...syntheticScanKeys(i)},{...policy,generation});
    const v1=sign(1,1), v2=sign(2,2), conflict=sign(3,2);
    let current=v1,served=v1,clock=110;
    function open() {
        const database = new DatabaseSync(path);
        const registry = scanDirectory({database,lookupRegistered,readRecord:()=>served.record,
            approvedPin:()=>current?.pin,now:()=>clock});
        return {database,read:()=>readPrivateChatKeys(registry,first.owner)};
    }
    const a = open();
    try {
        assert.equal((await a.read()).x25519_pub,bs58.encode(syntheticScanKeys(1).x25519ScanPub));
        current=v2;
        await assert.rejects(a.read(),scanRefusal);
        served=v2;
        clock=120;
        assert.equal((await a.read()).mlkem_pub,bs58.encode(syntheticScanKeys(2).mlKemPk));
        current=null;
        await assert.rejects(a.read(),scanRefusal);
    } finally { a.database.close(); }
    const b = open();
    try {
        current=served=v1;
        await assert.rejects(b.read(),scanRefusal);
        current=served=conflict;
        await assert.rejects(b.read(),scanRefusal);
        current=served=v2;
        clock=119;
        await assert.rejects(b.read(),scanRefusal);
        clock=120;
        assert.equal((await b.read()).x25519_pub,bs58.encode(syntheticScanKeys(2).x25519ScanPub));
        clock=200;
        await assert.rejects(b.read(),scanRefusal);
    } finally { b.database.close(); }
});

test("the public scan list and mailbox lookups share atomic version floors after reopening the relay", t => {
    const dir = mkdtempSync(join(tmpdir(),"registered-batch-"));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const path = join(dir,"batch.sqlite");
    const lookupRegistered = directory(first,second);
    const users = new Map([[first.owner,alice],[second.owner,bob]]);
    const owners = [...users.keys()].sort();
    const versions = [1,2].map(generation => owners.map((owner,i) =>
        signScanBinding(lookupRegistered(owner), {...users.get(owner),...syntheticScanKeys(2*generation+i)},
            {...policy,generation})));
    let active = versions[0], clock = 110;
    const pins = rows => rows.map(({pin},i) => [owners[i],pin.generation,pin.digest]);
    const open = database => scanDirectory({database,lookupRegistered,
        readRecord:owner=>active[owners.indexOf(owner)].record,
        approvedPin:owner=>active[owners.indexOf(owner)].pin, now:()=>clock});
    const db = new DatabaseSync(path);
    try {
        const relay = open(db);
        assert.deepEqual(relay.recordsFor(owners,pins(active)),active.map(row=>row.record));
        active = versions[1];
        clock++;
        // The issuer and local directory have not finished the same update.
        assert.throws(()=>relay.recordsFor(owners,pins(versions[0])),scanRefusal);
        assert.equal(relay.registryGet(owners[1]).generation,2);
    } finally { db.close(); }
    const reopened = new DatabaseSync(path);
    try {
        const relay = open(reopened);
        const floors = () => reopened.prepare(
            "SELECT generation,checked FROM mb2_scan_floor ORDER BY owner"
        ).all().map(row=>[row.generation,row.checked]);
        assert.deepEqual(floors(),[[1,110],[2,111]]);
        clock++;
        // The second row is behind. Even the first row's timestamp and
        // generation must stay unchanged when the transaction rolls back.
        active = [versions[1][0],versions[0][1]];
        assert.throws(()=>relay.recordsFor(owners,pins(active)),scanRefusal);
        assert.deepEqual(floors(),[[1,110],[2,111]]);
        active = versions[1];
        assert.deepEqual(relay.recordsFor(owners,pins(active)),active.map(row=>row.record));
        assert.deepEqual(floors(),[[2,112],[2,112]]);
        active = versions[0];
        assert.throws(()=>relay.registryGet(owners[0]),scanRefusal);
    } finally { reopened.close(); }
});

test("changing read keys across restart preserves poll and ACK receipts and pending delivery", t => {
    const dir = mkdtempSync(join(tmpdir(),"registered-replay-"));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const path = join(dir,"relay.sqlite");
    const lookupRegistered = directory(first);
    const binding = generation => signScanBinding(lookupRegistered(first.owner),
        {...alice,...syntheticScanKeys(generation)}, {...policy,generation});
    const old = binding(1), next = binding(2);
    const open = (database,publication) => {
        const options = {database,audience,lookupRegistered};
        const registry = scanDirectory({database,lookupRegistered,now:()=>110,
            readRecord:()=>publication.record,approvedPin:()=>publication.pin});
        assert.equal(registry.registryGet(first.owner).generation,publication.pin.generation);
        return {box:makeMailbox(options), accept:makeReceiver(options)};
    };
    const poll = () => JSON.stringify(signMailboxAction(alice,"poll",audience));
    const ack = f => JSON.stringify(signMailboxAction(alice,"ack",audience,[[f.id,f.epoch,f.token]]));
    const request = poll();
    let receipt, pending;
    const db = new DatabaseSync(path);
    try {
        const {box} = open(db,old);
        for (const epoch of [1,2]) box.enqueue(first.owner,epoch,new Uint8Array(WIRE_TARGET_BYTES));
        const [delivered,remaining] = box.handle("/v2/poll",request).frames;
        pending = remaining;
        receipt = ack(delivered);
        assert.equal(box.handle("/v2/ack",receipt).acknowledged,1);
    } finally { db.close(); }
    const restored = new DatabaseSync(path);
    try {
        const {box,accept} = open(restored,next);
        // Check the nonce independently of whether the frame still exists.
        assert.throws(()=>accept("ack",receipt),/mailbox request refused/);
        assert.throws(()=>box.handle("/v2/poll",request),/mailbox request refused/);
        assert.throws(()=>open(restored,old),scanRefusal);
        assert.equal(box.handle("/v2/ack",ack(pending)).acknowledged,1);
        assert.deepEqual(box.handle("/v2/poll",poll()).frames,[]);
    } finally { restored.close(); }
});
