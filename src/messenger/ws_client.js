// src/messenger/ws_client.js — WebSocket-based push delivery (v584+)
// ──────────────────────────────────────────────────────────────────────
// Replaces the bulk of polling with a long-lived WebSocket that:
//   - server pushes frames as soon as they're dropped (zero-latency)
//   - server pushes cover frames every 25s (defeats CF traffic analysis on
//     the WS leg + keeps proxy from closing idle connections)
//   - client batches acks and sends via WS (no extra HTTP round-trip)
//
// Auth: on connect, server sends {type:"challenge", nonce:"<hex>"}.
// Client signs (DOMAIN || nonce_hex || rid_bytes) with the wallet's Ed25519
// seed and replies {type:"auth", rid:"<b58>", sig_hex:"..."}.
// Server verifies the binding → only the rid's true holder can subscribe.
//
// Reconnect: exponential backoff (1s, 2s, 4s, ..., max 30s). If WS fails
// 5× in a row, give up — caller (poll_service) will fall back to polling.

import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";

const WS_AUTH_DOMAIN = "LOGOS:MSG:WS:AUTH:v1";
const MAX_BACKOFF_MS = 30_000;
const FAIL_BUDGET = 5;
const PING_INTERVAL_MS = 90_000;

function _wsUrl() {
    // Match the endpoint user picked for HTTP messenger-api.
    // Browser fetch base "/messenger-api" → ws path: ws(s)://host/messenger-api/ws
    // Onion override (set via mailbox.setEndpoint) → derive same way.
    const httpBase = (() => {
        try {
            return localStorage.getItem("logos.messenger.endpoint.v1") || "/messenger-api";
        } catch { return "/messenger-api"; }
    })();
    // Resolve to absolute URL
    let abs;
    try {
        if (httpBase.startsWith("http://") || httpBase.startsWith("https://")) {
            abs = httpBase + "/ws";
        } else if (typeof location !== "undefined") {
            abs = `${location.protocol}//${location.host}${httpBase}/ws`;
        } else {
            return null;   // Node: no WS endpoint
        }
    } catch { return null; }
    return abs.replace(/^http:/, "ws:").replace(/^https:/, "wss:");
}

/**
 * @param {object} opts
 * @param {object} opts.session  — wallet session (needs secrets.ed25519Seed, ed25519Pub)
 * @param {Function} opts.onFrame — called with { id, epoch, token, payload(Uint8Array) }
 * @param {Function} [opts.onReady] — called once after auth succeeds
 * @param {Function} [opts.onClose] — called when WS gives up (use poll fallback)
 */
export function createMessengerWs(opts) {
    if (!opts?.session?.secrets?.ed25519Seed || !opts?.session?.secrets?.ed25519Pub) {
        throw new TypeError("createMessengerWs: session.secrets.ed25519Seed/Pub required");
    }
    const session = opts.session;
    // Reconnect only to the endpoint for which this reader was elected.
    const url = _wsUrl();
    const onFrame = opts.onFrame || (() => {});
    const onReady = opts.onReady || (() => {});
    const onClose = opts.onClose || (() => {});

    const rid_b58 = bs58.encode(session.secrets.ed25519Pub);
    const rid_bytes = session.secrets.ed25519Pub;

    let ws = null;
    let stopped = false;
    let consecutiveFails = 0;
    let reconnectTimer = null;
    let pingTimer = null;
    let ackQueue = [];
    let ackFlushTimer = null;

    function _scheduleReconnect() {
        if (stopped) return;
        consecutiveFails += 1;
        if (consecutiveFails > FAIL_BUDGET) {
            try { onClose({ reason: "gave_up_after_fails", fails: consecutiveFails }); } catch {}
            return;
        }
        const backoff = Math.min(MAX_BACKOFF_MS, 500 * Math.pow(2, consecutiveFails));
        const jitter = Math.floor(Math.random() * 1000);
        reconnectTimer = setTimeout(_connect, backoff + jitter);
    }

    function _flushAcks() {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        if (ackQueue.length === 0) return;
        try {
            ws.send(JSON.stringify({ type: "ack", acks: ackQueue }));
            ackQueue = [];
        } catch {}
    }

    function _scheduleAckFlush() {
        if (ackFlushTimer) return;
        ackFlushTimer = setTimeout(() => {
            ackFlushTimer = null;
            _flushAcks();
        }, 200);   // batch up to 200ms
    }

    function _connect() {
        if (stopped) return;
        if (!url) {
            try { onClose({ reason: "no_ws_url" }); } catch {}
            return;
        }
        try {
            ws = new WebSocket(url);
        } catch (e) {
            _scheduleReconnect();
            return;
        }
        ws.binaryType = "arraybuffer";

        let authed = false;
        const _authTimer = setTimeout(() => {
            if (!authed) {
                try { ws.close(); } catch {}
            }
        }, 15_000);

        ws.onmessage = async (ev) => {
            if (stopped) return;
            let msg;
            try { msg = JSON.parse(ev.data); } catch { return; }
            if (!msg || typeof msg !== "object") return;

            if (msg.type === "challenge") {
                // Sign and send auth
                try {
                    const nonceHex = String(msg.nonce || "");
                    const blob = new Uint8Array(WS_AUTH_DOMAIN.length + nonceHex.length + rid_bytes.length);
                    const enc = new TextEncoder();
                    blob.set(enc.encode(WS_AUTH_DOMAIN), 0);
                    blob.set(enc.encode(nonceHex), WS_AUTH_DOMAIN.length);
                    blob.set(rid_bytes, WS_AUTH_DOMAIN.length + nonceHex.length);
                    const sig = ed25519.sign(blob, session.secrets.ed25519Seed);
                    let sigHex = "";
                    for (let i = 0; i < sig.length; i++) sigHex += sig[i].toString(16).padStart(2, "0");
                    ws.send(JSON.stringify({ type: "auth", rid: rid_b58, sig_hex: sigHex }));
                } catch {
                    try { ws.close(); } catch {}
                }
                return;
            }
            if (msg.type === "ready") {
                authed = true;
                clearTimeout(_authTimer);
                consecutiveFails = 0;
                _startPingTimer();
                try { onReady(); } catch {}
                return;
            }
            if (msg.type === "frame") {
                try {
                    // Decode base64 payload to Uint8Array
                    const bin = atob(String(msg.payload || ""));
                    const u8 = new Uint8Array(bin.length);
                    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
                    await onFrame({
                        id: msg.id,
                        epoch: msg.epoch,
                        token: msg.token,
                        payload: u8,
                    });
                } catch {}
                return;
            }
            if (msg.type === "pong") return;
        };

        ws.onclose = (ev) => {
            clearTimeout(_authTimer);
            _stopPingTimer();
            if (stopped) return;
            // Common close codes: 1008 = balance gate (won't recover by retry),
            // 1013 = server overload (back off), normal disconnect — reconnect.
            if (ev.code === 1008) {
                // Permanent — caller knows balance is < threshold
                try { onClose({ reason: "balance_gate", code: 1008 }); } catch {}
                return;
            }
            _scheduleReconnect();
        };
        ws.onerror = () => { /* onclose will fire */ };
    }

    function _startPingTimer() {
        _stopPingTimer();
        pingTimer = setInterval(() => {
            try {
                if (ws && ws.readyState === WebSocket.OPEN) {
                    ws.send(JSON.stringify({ type: "ping" }));
                }
            } catch {}
        }, PING_INTERVAL_MS);
    }
    function _stopPingTimer() {
        if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    }

    /** Public: enqueue ack for a received frame (will batch-send within 200ms). */
    function ack(id, epoch, token) {
        if (!id || !token) return;
        ackQueue.push({ id, epoch, token });
        _scheduleAckFlush();
    }

    function start() {
        if (stopped) return;
        _connect();
    }

    function stop() {
        stopped = true;
        if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
        _stopPingTimer();
        if (ackFlushTimer) { clearTimeout(ackFlushTimer); ackFlushTimer = null; }
        if (ws) {
            try { ws.close(); } catch {}
            ws = null;
        }
    }

    function isOpen() {
        return ws && ws.readyState === WebSocket.OPEN;
    }

    return { start, stop, ack, isOpen, get rid() { return rid_b58; } };
}
