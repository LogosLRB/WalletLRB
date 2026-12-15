// Isolated transport test. All identities, certificates and frames are synthetic.
import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { keygen } from "../../src/crypto/ml_dsa.js";
import { signMailboxAction } from "../../src/messenger/auth.js";
import { pollBatch, ackFrames } from "../../src/messenger/mailbox.js";
import { WIRE_TARGET_BYTES } from "../../src/messenger/sealed.js";
import { makeMailboxHTTPS } from "./https.mjs";

const run = promisify(execFile);
const sealed = byte => new Uint8Array(WIRE_TARGET_BYTES).fill(byte);

function identity(seed) {
    const ed25519Seed = new Uint8Array(32).fill(seed);
    const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
    const pq = keygen(new Uint8Array(32).fill(seed+1));
    return {owner:bs58.encode(ed25519Pub),ed25519Seed,ed25519Pub,
        mlDsaSk:pq.secretKey,mlDsaPk:pq.publicKey};
}

async function certificates(cwd) {
    const openssl = (...args) => run("openssl",args,{cwd,timeout:10000});
    const key = ["-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes"];
    await openssl("req","-x509",...key,"-keyout","ca.key","-out","ca.pem","-days","1",
        "-subj","/CN=LOGOS isolated mailbox test CA",
        "-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext","keyUsage=critical,keyCertSign,cRLSign");
    await openssl("req","-new",...key,"-keyout","leaf.key","-out","leaf.csr",
        "-subj","/CN=127.0.0.1");
    writeFileSync(join(cwd,"extensions"),[
        "basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
        "extendedKeyUsage=serverAuth", "subjectAltName=IP:127.0.0.1", "",
    ].join("\n"));
    await openssl("x509","-req","-in","leaf.csr","-CA","ca.pem","-CAkey","ca.key",
        "-CAcreateserial","-days","1","-extfile","extensions","-out","leaf.pem");
    return {key:readFileSync(join(cwd,"leaf.key")),cert:readFileSync(join(cwd,"leaf.pem"))};
}

async function exercise(audience) {
    assert.match(audience,/^https:\/\/127\.0\.0\.1:[0-9]+\/messenger-api$/);
    const alice = identity(61), bob = identity(71), unregistered = identity(81);
    // Measure bytes consumed at the client. Never log any frame or request body.
    const wire = [], send = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
        const response = await send(url,opts);
        if (response.ok) {
            const size = (await response.clone().arrayBuffer()).byteLength;
            assert.equal(Number(response.headers.get("content-length")),size);
            wire.push([url.slice(audience.length),Buffer.byteLength(opts.body),size]);
        }
        return response;
    };
    const post = (body, path="/v2/poll") => fetch(audience+path,{
        method:"POST", headers:{"Content-Type":"application/json"},
        body, redirect:"error", signal:AbortSignal.timeout(5000),
    });
    const refused = async (body, status=403, path) => {
        const response = await post(body,path);
        assert.equal(response.status,status);
        assert.equal(response.headers.get("cache-control"),"no-store");
        assert.deepEqual(await response.json(),{error:"mailbox request refused"});
    };
    await refused("{}");
    await refused("{}",403,"/v2/ack");
    await refused("{}",404,"/poll");
    await refused(" ".repeat(65537),413);
    await refused(JSON.stringify(signMailboxAction(alice,"poll",audience+"/other")));
    await assert.rejects(pollBatch(unregistered,audience),/HTTP 403/);
    const idle = JSON.stringify(signMailboxAction(alice,"pad",audience));
    await refused(idle,403,"/v2/ack");
    await refused(idle,403,"/v2/poll");
    await refused(JSON.stringify(signMailboxAction(alice,"pad",audience,[["x",0,"x"]])),403,"/v2/pad");
    assert.deepEqual(await (await post(idle,"/v2/pad")).json(),{ok:true,acknowledged:0});
    await refused(idle,403,"/v2/pad");
    const signed = JSON.stringify(signMailboxAction(alice,"poll",audience));
    const first = await post(signed);
    assert.equal(first.status,200);
    assert.equal(first.headers.get("cache-control"),"no-store, no-transform");
    assert.equal(first.headers.get("content-length"),"45056");
    const [previous] = (await first.json()).frames;
    await refused(signed);

    // Both client entry points below use the original fetch and signing code.
    const frames = await pollBatch(alice,audience);
    assert.equal(frames.length,1);
    assert.equal(frames[0].id,previous.id);
    assert.equal(frames[0].epoch,17);
    assert.deepEqual(frames[0].payload,sealed(11));
    await assert.rejects(ackFrames(alice,[previous],audience),/HTTP 403/);
    await assert.rejects(ackFrames(bob,frames,audience),/HTTP 403/);
    assert.deepEqual(await ackFrames(alice,frames,audience),{ok:true,acknowledged:1});
    assert.deepEqual(await pollBatch(alice,audience),[]);
    const remaining = await pollBatch(bob,audience);

    assert.deepEqual(remaining[0].payload,sealed(22));
    // Exercise maximal epoch length and the next chunk without losing an extra frame.
    assert.equal(remaining.length,4);
    assert.deepEqual(await ackFrames(bob,remaining,audience),{ok:true,acknowledged:4});
    const last = await pollBatch(bob,audience);
    assert.equal(last.length,1);
    assert.deepEqual(last[0].payload,sealed(26));
    assert.deepEqual(wire.slice(-6),[
        ["/v2/ack",11264,256], ["/v2/poll",11264,45056], ["/v2/pad",11264,256],
        ["/v2/poll",11264,45056], ["/v2/ack",11264,256], ["/v2/poll",11264,45056],
    ]);
}

if (process.argv[2] === "--exercise-loopback") {
    await exercise(process.argv[3]);
} else {
    test("wallet poll and ack over authenticated loopback TLS preserve mailbox ownership",
        {timeout:60000},async t => {
            const dir = mkdtempSync(join(tmpdir(),"logos-mailbox-tls-"));
            t.after(()=>rmSync(dir,{recursive:true,force:true}));
            const tls = await certificates(dir);
            const db = new DatabaseSync(":memory:");
            t.after(()=>db.close());
            const alice = identity(61), bob = identity(71);
            const lookupRegistered = owner => {
                const u = [alice,bob].find(u=>u.owner===owner);
                return u && {ed:u.ed25519Pub,pq:u.mlDsaPk};
            };
            const server = createServer({...tls,minVersion:"TLSv1.3",requestTimeout:10000});
            server.listen(0,"127.0.0.1");
            await once(server,"listening");
            t.after(()=>new Promise(resolve=>{
                server.close(resolve);
                server.closeAllConnections();
            }));
            const audience = "https://127.0.0.1:"+server.address().port+"/messenger-api";
            const relay = makeMailboxHTTPS({audience,database:db,lookupRegistered});
            server.on("request",relay.request);
            relay.enqueue(alice.owner,17,sealed(11));
            for(let i=22;i<26;i++) relay.enqueue(bob.owner,Number.MAX_SAFE_INTEGER,sealed(i));
            const keep = relay.enqueue(bob.owner,17,sealed(26));

            // NODE_EXTRA_CA_CERTS is evaluated at process startup. Trust the
            // temporary CA only in the child running the actual wallet client.
            await run(process.execPath,[fileURLToPath(import.meta.url),"--exercise-loopback",audience],{
                env:{NODE_EXTRA_CA_CERTS:join(dir,"ca.pem")},timeout:25000,
            });
            console.log("PASS empty, one and four frames: poll 11264/45056 bytes, signed idle and ACK 11264/256 bytes");
            const rows = db.prepare("SELECT id,owner FROM mb2_frames").all();
            assert.equal(rows.length,1);
            assert.equal(rows[0].id,keep);
            assert.equal(rows[0].owner,bob.owner);
        });
}
