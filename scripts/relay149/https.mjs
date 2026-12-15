// Node HTTPS adapter. Four sealed frames per poll plus an idle receipt.
// The trusted caller supplies the public service URL and a registered key
// lookup. Neither request headers nor the signed envelope select a directory.
import { makeMailbox } from "./authorize.mjs";

const limit = 65536;
const jsonType = /^application\/json(?:\s*;\s*charset=utf-8)?$/i;

function reply(res, status, result = {error:"mailbox request refused"}) {
    if (res.destroyed || res.writableEnded) return;
    if (status !== 200) res.shouldKeepAlive = false;
    const json = JSON.stringify(result);
    // Responses contain ASCII only. Tail whitespace is part of the JSON body.
    // 4 * (base64(8192) + frame headers) fits. No proxy compression assumed.
    const size = status === 200 ? (result.frames ? 45056 : 256) : json.length;
    const bytes = Buffer.from(json.padEnd(size, " "), "utf8");
    res.writeHead(status, {
        "Content-Length":bytes.length,
        "Content-Type":"application/json; charset=utf-8",
        "Cache-Control":status === 200 ? "no-store, no-transform" : "no-store",
        "X-Content-Type-Options":"nosniff",
    });
    res.end(bytes);
}

export function makeMailboxHTTPS(options) {
    const box = makeMailbox({...options,fixedSlots:true});
    const service = new URL(options.audience);
    const prefix = service.pathname.replace(/\/+$/, "");
    const routes = new Map(["/v2/poll", "/v2/ack", "/v2/pad"].map(path => [prefix + path, path]));

    async function request(req, res) {
        if (req.socket.encrypted !== true || req.headers.host !== service.host) return reply(res, 403);
        const path = routes.get(req.url);
        if (!path) return reply(res, 404);
        if (req.method !== "POST") return reply(res, 405);
        if (!jsonType.test(req.headers["content-type"]) || req.headers["content-encoding"] !== undefined) {
            return reply(res, 415);
        }
        if (Number(req.headers["content-length"]) > limit) return reply(res, 413);
        try {
            const chunks = [];
            let size = 0;
            // Count wire bytes even if no length is declared. Keep the socket
            // available long enough to send the refusal on excess input.
            for await (const chunk of req.iterator({destroyOnReturn:false})) {
                size += chunk.length;
                if (size > limit) return reply(res, 413);
                chunks.push(chunk);
            }
            if (!req.complete || res.destroyed) return reply(res, 400);
            const body = new TextDecoder("utf-8", {fatal:true}).decode(Buffer.concat(chunks, size));
            const result = box.handle(path, body);
            reply(res, 200, result);
        } catch {
            reply(res, 403);
        }
    }

    // No HTTP route for admitting messages. Only trusted local code can
    // enqueue a frame after the existing submission checks.
    return Object.freeze({enqueue:box.enqueue, request});
}
