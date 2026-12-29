// Exercise the release candidate handler with synthetic request/response
// objects. No sockets, TLS negotiation, registration service or live accounts.
import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { DatabaseSync } from "node:sqlite";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { keygen } from "../src/crypto/ml_dsa.js";
import { WIRE_TARGET_BYTES } from "../src/messenger/sealed.js";
import { pollBatch, ackFrames } from "../src/messenger/mailbox.js";
import { makeMailboxHTTPS } from "../scripts/relay149/https.mjs";

test("fixed-slot adapter pads empty, one and four deliveries and consumes ACKs once", async t => {
    const audience = "https://relay.example.test/mail";
    const ed25519Seed = new Uint8Array(32).fill(17);
    const ed = ed25519.getPublicKey(ed25519Seed);
    const pq = keygen(new Uint8Array(32).fill(24));
    const owner = bs58.encode(ed);
    const identity = {ed25519Seed,ed25519Pub:ed,mlDsaPk:pq.publicKey,mlDsaSk:pq.secretKey};
    const database = new DatabaseSync(":memory:");
    t.after(() => database.close());
    const relay = makeMailboxHTTPS({audience,database,
        lookupRegistered:rid => rid === owner ? {ed,pq:pq.publicKey} : null});
    const traffic = [];
    async function request(url, opts) {
        const {host, pathname} = new URL(url);
        const req = Object.assign(Readable.from([Buffer.from(opts.body)]), {
            method:opts.method, headers:{host,"content-type":"application/json"},
            socket:{encrypted:true}, url:pathname, complete:true,
        });
        let response;
        await relay.request(req, {
            writeHead(status, headers) { this.status = status; this.headers = headers; },
            end(bytes) {
                traffic.push([pathname,Buffer.byteLength(opts.body),bytes.length,opts]);
                response = new Response(bytes,{status:this.status,headers:this.headers});
            },
        });
        return response;
    }
    t.mock.method(globalThis,"fetch",request);
    for (const n of [0,1,4]) {
        for (let i=0;i<n;++i) relay.enqueue(owner,1,new Uint8Array(WIRE_TARGET_BYTES).fill(i));
        const frames = await pollBatch(identity,audience);
        assert.equal(frames.length,n);
        if (n) assert.equal((await ackFrames(identity,frames,audience)).acknowledged,n);
        assert.deepEqual(traffic.splice(0,1)[0].slice(0,3),["/mail/v2/poll",11264,45056]);
        const [path,length,size,opts] = traffic.shift();
        assert.deepEqual([path,length,size],[n ? "/mail/v2/ack" : "/mail/v2/pad",11264,256]);
        assert.equal(traffic.length,0);
        const replay = await request(new URL(path,audience),opts);
        assert.equal(replay.status,403);
        traffic.length = 0;
    }
});
