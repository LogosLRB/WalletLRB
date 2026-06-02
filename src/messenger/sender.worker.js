// Web Worker — off-main-thread sealMessage + PoW + drop_frame.
// Keeps the UI responsive while we do heavy ML-DSA signing (~1-2s) and
// 22-bit SHA-256 PoW (~2-5s).
//
// Protocol with main thread (postMessage):
//   IN:  { type: "send", reqId, payload: { secrets, recipientPub, recipientRidRaw, plaintext, endpoint } }
//   OUT: { type: "result", reqId, ok, error?, server? }
//
// secrets fields are sent as raw Uint8Array; structured-clone handles them.

import { sealMessage } from "./sealed.js";
import { dropFrame, setEndpoint } from "./mailbox.js";

self.onmessage = async (e) => {
    const msg = e.data;
    if (!msg || msg.type !== "send") return;
    const { reqId, payload } = msg;
    try {
        if (payload.endpoint) setEndpoint(payload.endpoint);
        const wire = await sealMessage(
            payload.secrets,
            payload.senderRid,
            payload.recipientPub,
            payload.plaintext,
        );
        // Optional pre-computed PoW ticket from main thread (v585+).
        const dropOpts = payload.powTicket ? { ticket: payload.powTicket } : {};
        const server = await dropFrame(payload.recipientRidRaw, wire, dropOpts);
        self.postMessage({ type: "result", reqId, ok: true, server });
    } catch (e) {
        self.postMessage({
            type: "result", reqId, ok: false,
            error: e?.message ?? String(e),
        });
    }
};
