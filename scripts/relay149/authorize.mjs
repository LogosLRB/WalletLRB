// Receiver-side contract for the existing HTTP v2 client. No listener or signing keys.
// This module is for a trusted relay process. Its caller owns the verified key
// directory, one durable database and the configured public service URL.
// makeReceiver checks signed actions only. Use makeMailbox for data access.
import { createHash, randomBytes } from "node:crypto";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { verify } from "../../src/crypto/ml_dsa.js";
import { PQ_PK_BYTES, PQ_SIG_BYTES } from "../../src/crypto/constants.js";
import { WIRE_TARGET_BYTES } from "../../src/messenger/sealed.js";

function ensure(value) {
    if (!value) throw new Error("mailbox request refused");
}
function exactFields(obj, allowed) {
    ensure(obj && Object.getPrototypeOf(obj) === Object.prototype);
    const keys = Object.keys(obj);
    ensure(keys.length === allowed.length && allowed.every(k => Object.hasOwn(obj,k)));
}
function signature(text, length) {
    ensure(typeof text === "string" && text.length === 4*Math.ceil(length/3));
    const raw = Buffer.from(text, "base64");
    ensure(raw.length === length && raw.toString("base64") === text);
    return new Uint8Array(raw);
}
const validText = s => typeof s === "string" && s.length > 0 && s.length <= 512;
const natural = n => Number.isSafeInteger(n) && n >= 0;

export function makeReceiver(options) {
    return withReceipt(options, request => request);
}

// Only the two synchronous operations below can participate in a receipt.
// The caller of authorize never receives a successful result before commit.
function withReceipt({audience, database, lookupRegistered, now = () => Math.floor(Date.now()/1000)}, apply, fixedSlots = false) {
    const url = new URL(audience);
    ensure(typeof lookupRegistered === "function" && url.protocol === "https:" &&
        !url.username && !url.password && !url.search && !url.hash &&
        audience === url.origin + url.pathname.replace(/\/+$/, ""));
    // Persist only a digest of a short-lived request scope, never frame tokens or signed bodies.
    // The watermark prevents expired requests becoming current again across clock rollbacks.
    database.exec(
        "CREATE TABLE IF NOT EXISTS mb2_receipts (tag BLOB PRIMARY KEY, expires INTEGER NOT NULL) WITHOUT ROWID;" +
        "CREATE INDEX IF NOT EXISTS mb2_expiry ON mb2_receipts(expires);" +
        "CREATE TABLE IF NOT EXISTS mb2_clock (slot INTEGER PRIMARY KEY CHECK(slot=1), t INTEGER NOT NULL);" +
        "INSERT OR IGNORE INTO mb2_clock VALUES(1,0);"
    );
    const advance = database.prepare("UPDATE mb2_clock SET t=? WHERE slot=1 AND t<=?");
    const prune = database.prepare("DELETE FROM mb2_receipts WHERE expires<=?");
    const claim = database.prepare("INSERT INTO mb2_receipts VALUES(?,?) ON CONFLICT(tag) DO NOTHING");
    return function authorize(action, body) {
        ensure(action === "poll" || action === "ack" || (fixedSlots && action === "pad"));
        ensure(typeof body === "string" && Buffer.byteLength(body) <= 65536);
        const packet = JSON.parse(body);
        exactFields(packet, Object.hasOwn(packet,"_p") ? ["auth","references","_p"] : ["auth","references"]);
        if (Object.hasOwn(packet,"_p")) ensure(typeof packet._p === "string" && /^[A-Za-z0-9_-]*$/.test(packet._p));
        const {auth:a, references:refs} = packet;
        exactFields(a, ["version","audience","owner","issued","expires","nonce","ed","pq"]);
        ensure(a.version === 2 && a.audience === audience && typeof a.owner === "string" &&
            a.owner.length >= 32 && a.owner.length <= 44 && typeof a.nonce === "string" &&
            /^[a-f0-9]{32}$/.test(a.nonce) && natural(a.issued) && natural(a.expires) &&
            a.expires === a.issued + 60);
        ensure(Array.isArray(refs) && (action === "ack" ? refs.length > 0 : refs.length === 0));
        const seen = new Set();
        for (const ref of refs) {
            ensure(Array.isArray(ref) && ref.length === 3);
            const [id, epoch, token] = ref;
            ensure((validText(id) || natural(id)) && natural(epoch) && validText(token));
            const unique = JSON.stringify([id, epoch]);
            ensure(!seen.has(unique));
            seen.add(unique);
            Object.freeze(ref);
        }
        Object.freeze(refs);
        const timeOK = t => natural(t) && a.issued <= t && t < a.expires;
        ensure(timeOK(now()));
        const ed = signature(a.ed,64), pq = signature(a.pq,PQ_SIG_BYTES);
        // Never accept a key from the envelope as a directory entry.
        const k = lookupRegistered(a.owner);
        ensure(k?.ed instanceof Uint8Array && k.ed.length === 32 && bs58.encode(k.ed) === a.owner &&
            k.pq instanceof Uint8Array && k.pq.length === PQ_PK_BYTES);
        const message = new TextEncoder().encode(JSON.stringify([
            "LOGOS:MESSENGER:MAILBOX", 2, audience, a.owner, action, a.issued, a.expires, a.nonce, refs,
        ]));
        ensure(ed25519.verify(ed, message, k.ed, {zip215:false}) && verify(pq, message, k.pq));
        const tag = createHash("sha256").update(JSON.stringify([audience,a.owner,a.nonce])).digest();
        database.exec("BEGIN IMMEDIATE");
        try {
            const t = now();
            ensure(timeOK(t) && advance.run(t,t).changes === 1);
            prune.run(t);
            ensure(claim.run(tag,a.expires).changes === 1);
            const result = apply(Object.freeze({action, owner:a.owner, references:refs}));
            database.exec("COMMIT");
            return result;
        } catch (error) {
            database.exec("ROLLBACK");
            throw error;
        }
    };
}

// Trusted, post-admission queue for current sealed frames. Only handle() is
// intended for client routes. enqueue() is never a network action.
// Unacknowledged frames are redelivered. A new delivery supersedes any
// previous token for that frame, including after a transport interruption.
const batchSize = 32;
const tokenDigest = token => createHash("sha256").update(token, "ascii").digest();

export function makeMailbox({audience, database, lookupRegistered, now, fixedSlots = false}) {
    ensure(typeof fixedSlots === "boolean");
    const authorize = withReceipt({audience, database, lookupRegistered, now}, apply, fixedSlots);
    database.exec(`
        CREATE TABLE IF NOT EXISTS mb2_frames (
            audience TEXT NOT NULL, owner TEXT NOT NULL, id TEXT NOT NULL,
            epoch INTEGER NOT NULL, sealed BLOB NOT NULL,
            deliveries INTEGER NOT NULL DEFAULT 0, token_digest BLOB,
            PRIMARY KEY (audience, owner, id)
        );
        CREATE INDEX IF NOT EXISTS mb2_delivery_order ON mb2_frames(audience,owner,deliveries);
    `);
    const insert = database.prepare(
        "INSERT INTO mb2_frames(audience,owner,id,epoch,sealed) VALUES(?,?,?,?,?)");
    // Prioritize never delivered frames, so an unreadable batch cannot stall a mailbox.
    const pending = database.prepare(
        "SELECT id,epoch,sealed FROM mb2_frames WHERE audience=? AND owner=? ORDER BY deliveries,rowid LIMIT ?");
    const deliver = database.prepare(
        "UPDATE mb2_frames SET deliveries=deliveries+1,token_digest=? WHERE audience=? AND owner=? AND id=? AND epoch=?");
    const remove = database.prepare(
        "DELETE FROM mb2_frames WHERE audience=? AND owner=? AND id=? AND epoch=? AND token_digest=?");

    function enqueue(owner, epoch, sealed) {
        ensure(typeof owner === "string" && owner.length >= 32 && owner.length <= 44 &&
            bs58.decode(owner).length === 32 && natural(epoch) &&
            sealed instanceof Uint8Array && sealed.length === WIRE_TARGET_BYTES);
        const id = randomBytes(16).toString("hex");
        ensure(insert.run(audience,owner,id,epoch,sealed).changes === 1);
        return id;
    }

    function apply({action, owner, references}) {
        if (action === "poll") {
            const frames = pending.all(audience,owner,fixedSlots ? 4 : batchSize).map(({id,epoch,sealed}) => {
                ensure(sealed instanceof Uint8Array && sealed.length === WIRE_TARGET_BYTES);
                const token = randomBytes(32).toString("hex");
                ensure(deliver.run(tokenDigest(token),audience,owner,id,epoch).changes === 1);
                return {id,epoch,token,cover:false,payload:Buffer.from(sealed).toString("base64")};
            });
            return fixedSlots ? {frames,slots:"fixed4-v1"} : {frames};
        }
        // This distinct signature domain never enters the deletion path.
        if (fixedSlots && action === "pad") return {ok:true,acknowledged:0};
        ensure(action === "ack" && references.length <= batchSize);
        // A missing, foreign, stale or already acknowledged reference rolls
        // back the entire signed batch, including its replay receipt.
        for (const [id,epoch,token] of references) {
            ensure(typeof id === "string" && /^[a-f0-9]{32}$/.test(id) && /^[a-f0-9]{64}$/.test(token));
            ensure(remove.run(audience,owner,id,epoch,tokenDigest(token)).changes === 1);
        }
        return {ok:true,acknowledged:references.length};
    }

    function handle(path, body) {
        try {
            if (fixedSlots && path === "/v2/pad") return authorize("pad",body);
            ensure(path === "/v2/poll" || path === "/v2/ack");
            return authorize(path === "/v2/poll" ? "poll" : "ack",body);
        } catch {
            // Never disclose whether an object exists or belongs to a different owner.
            throw new Error("mailbox request refused");
        }
    }
    return Object.freeze({enqueue,handle});
}
