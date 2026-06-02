// src/messenger/poll_service.js — hybrid WS-first + poll-fallback delivery
// ──────────────────────────────────────────────────────────────────────
// Strategy (v584+):
//   1. Try to open a WebSocket — zero-latency push from server.
//   2. While WS is alive, no polling needed; server pushes everything + cover.
//   3. If WS fails (network, server overload, balance gate) → fall back to
//      slow polling (every 30s) as a safety net.
//   4. Periodically attempt to re-open WS in background (every 60s) when
//      polling — so transient WS issues self-heal.
//
// CRITICAL: legacy v583 polling lived only on /messenger screen. v584 service
// runs at App.js level — works whether user is on /dashboard or /messenger.

import { pollAndDecrypt, flushOutbox, ingestPushedFrame, createMessengerWs } from "./index.js";

let _inflight = false;

export async function pollOnceShared(session, chain) {
    if (_inflight) return { skipped: true };
    _inflight = true;
    try {
        const r = await pollAndDecrypt(session, chain);
        const f = await flushOutbox(session, chain);
        return { ...r, outbox: f };
    } finally {
        _inflight = false;
    }
}

const POLL_BACKUP_MS_MIN = 20_000;
const POLL_BACKUP_MS_MAX = 40_000;
const WS_REOPEN_AFTER_FAIL_MS = 60_000;

export function createMessengerPollService({ session, chain, onResult } = {}) {
    let stopped = false;
    let pollTimer = null;
    let wsReopenTimer = null;
    let ws = null;
    let wsAlive = false;

    const _emit = (r) => { if (onResult) { try { onResult(r); } catch {} } };

    function _openWs() {
        if (stopped) return;
        try {
            ws = createMessengerWs({
                session,
                onFrame: async (f) => {
                    await ingestPushedFrame(session, f, (id, ep, tok) => ws.ack(id, ep, tok));
                    _emit({ source: "ws", decoded: 1, failed: 0 });
                },
                onReady: () => {
                    wsAlive = true;
                    _emit({ source: "ws", event: "ready" });
                    // While WS is up, flush any pending outbox once.
                    flushOutbox(session, chain).then((f) => _emit({ source: "ws-flush", outbox: f })).catch(() => {});
                    // Slow down the polling timer dramatically — only fire if WS dies.
                    _scheduleBackupPoll(true);
                },
                onClose: ({ reason, code }) => {
                    wsAlive = false;
                    ws = null;
                    if (reason === "balance_gate") {
                        // Permanent — no point retrying. Caller can show a message.
                        _emit({ source: "ws", event: "balance_gate" });
                        return;
                    }
                    _emit({ source: "ws", event: "closed", reason, code });
                    // Schedule a re-open attempt + start more aggressive polling fallback.
                    _scheduleBackupPoll(false);
                    if (!wsReopenTimer && !stopped) {
                        wsReopenTimer = setTimeout(() => {
                            wsReopenTimer = null;
                            _openWs();
                        }, WS_REOPEN_AFTER_FAIL_MS);
                    }
                },
            });
            ws.start();
        } catch (e) {
            // WebSocket unavailable (Node, very old browser) — pure poll mode.
            wsAlive = false;
            ws = null;
            _scheduleBackupPoll(false);
        }
    }

    /** Schedule the next backup poll. While WS is alive we still poll slowly as
     *  a safety net (catches anything WS push missed during transient drops). */
    function _scheduleBackupPoll(wsIsAlive) {
        if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
        if (stopped) return;
        const base = wsIsAlive ? 60_000 : (POLL_BACKUP_MS_MIN + Math.floor(Math.random() * (POLL_BACKUP_MS_MAX - POLL_BACKUP_MS_MIN)));
        pollTimer = setTimeout(async () => {
            pollTimer = null;
            if (stopped) return;
            try {
                const r = await pollOnceShared(session, chain);
                _emit({ source: "poll", ...r });
            } catch {}
            _scheduleBackupPoll(wsAlive);
        }, base);
    }

    return {
        start() {
            if (stopped) return;
            // Try WS first; backup poll scheduled by ws callbacks.
            Promise.resolve().then(_openWs);
            // Also schedule immediate first poll in case WS handshake takes time
            // (catches anything pending before WS is ready).
            Promise.resolve().then(async () => {
                try {
                    const r = await pollOnceShared(session, chain);
                    _emit({ source: "poll-first", ...r });
                } catch {}
            });
        },
        stop() {
            stopped = true;
            if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
            if (wsReopenTimer) { clearTimeout(wsReopenTimer); wsReopenTimer = null; }
            if (ws) { try { ws.stop(); } catch {} ws = null; }
        },
        isWsAlive() { return wsAlive; },
    };
}
