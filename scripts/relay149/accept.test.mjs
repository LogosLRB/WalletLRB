// Isolated receiver qualification with the real v2 signer and padding, no network.
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { ed25519 } from "@noble/curves/ed25519";
import { keygen } from "../../src/crypto/ml_dsa.js";
import { signMailboxAction } from "../../src/messenger/auth.js";
import { padJson } from "../../src/messenger/padding.js";
import { makeReceiver } from "./authorize.mjs";

const audience = "https://synthetic.invalid/relay";
const ed25519Seed = new Uint8Array(32).fill(85);
const pq = keygen(new Uint8Array(32).fill(91));
const identity = { ed25519Seed, ed25519Pub:ed25519.getPublicKey(ed25519Seed),
    mlDsaSk:pq.secretKey, mlDsaPk:pq.publicKey };
const directory = () => ({ed:identity.ed25519Pub, pq:pq.publicKey});
const refs = [["alpha",2,"test-ack-token"]];
const issue = action => signMailboxAction(identity, action, audience, action === "poll" ? [] : refs);

test("poll and ack are authenticated and consumed exactly once, including after a restart", t => {
    const dir = mkdtempSync(join(tmpdir(),"logos-mailbox-"));
    t.after(() => rmSync(dir,{recursive:true,force:true}));
    const path = join(dir, "test.sqlite");
    const open = () => {
        const db = new DatabaseSync(path);
        const accept = makeReceiver({audience, database:db, lookupRegistered:directory});
        return {db,accept};
    };
    const a = open(), b = open();
    const poll = issue("poll"), ack = issue("ack");
    try {
        const result = a.accept("poll", padJson(poll));
        assert.deepEqual(result,{owner:poll.auth.owner,action:"poll",references:[]});
        assert.throws(() => b.accept("poll", padJson(poll)));
        const receipt = b.accept("ack", padJson(ack));
        assert.deepEqual(receipt.references,refs);
        assert(Object.isFrozen(receipt) && Object.isFrozen(receipt.references[0]));
        assert.equal(a.db.prepare("SELECT count(*) n FROM mb2_receipts").get().n,2);
    } finally { a.db.close(); b.db.close(); }
    const restored = open();
    try {
        assert.throws(() => restored.accept("ack",padJson(ack)));
        assert.throws(() => restored.accept("poll",padJson(poll)));
        assert.equal(restored.accept("poll",padJson(issue("poll"))).action,"poll");
    } finally { restored.db.close(); }
});

test("requires both registered public keys and an exact match to the signed action, audience and references", () => {
    const db = new DatabaseSync(":memory:");
    try {
        const conf = {database:db,audience,lookupRegistered:directory};
        const accept = makeReceiver(conf);
        const ack = issue("ack"), body = padJson(ack);
        assert.throws(() => accept("poll",body));
        assert.throws(() => accept("ack",padJson({...ack,references:[["beta",2,"test-ack-token"]]})));
        for (const field of ["ed","pq"]) {
            const auth = {...ack.auth, [field]:issue("ack").auth[field]};
            assert.throws(() => accept("ack",padJson({...ack,auth})));
        }
        for (const override of [
            {audience:"https://another.invalid/relay"},
            {lookupRegistered:() => null},
            {lookupRegistered:() => ({...directory(), pq:keygen(new Uint8Array(32).fill(99)).publicKey})},
        ]) assert.throws(() => makeReceiver({...conf,...override})("ack", body));
        assert.throws(() => accept("ack",JSON.stringify({references:refs})));
        assert.equal(db.prepare("SELECT count(*) n FROM mb2_receipts").get().n,0);
        assert.equal(accept("ack",body).owner,ack.auth.owner);
    } finally { db.close(); }
});

test("the 60 second time window, rollback and transaction ordering are checked", () => {
    const db = new DatabaseSync(":memory:");
    try {
        const req = issue("poll"), body = padJson(req);
        let now = req.auth.issued - 1;
        const accept = makeReceiver({audience,database:db,lookupRegistered:directory,now:() => now});
        assert.throws(() => accept("poll",body));
        now = req.auth.expires;
        assert.throws(() => accept("poll",body));
        now -= 1;
        assert.equal(accept("poll",body).action,"poll");
        now -= 1;
        assert.throws(() => accept("poll",padJson(issue("poll"))));
        assert.equal(db.prepare("SELECT count(*) n FROM mb2_receipts").get().n,1);
    } finally { db.close(); }
});
