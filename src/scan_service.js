// Background stealth-output scan loop.
//
// ## What it does
//
// Polls `GET /head`. When the chain has advanced past the wallet's
// last-scanned cursor, fetches the new block range via
// `chain.publicBlocks(from, limit)` and runs `scanBlock` on each.
// Recovered outputs are deduped (by tx_id) and persisted to the
// wallet-state inbox. Cursor advances after each batch so a crash
// mid-sweep resumes correctly.
//
// ## Why a service object (not a generator)
//
// The wallet UI needs three things the generator API can't give it:
//   1. Cancel mid-flight (when the user locks the wallet).
//   2. A status field rendered in the UI ("scanning…", "synced @ h").
//   3. A `runOnce()` for an immediate sweep on demand (settings →
//      "Re-scan" button) that doesn't disturb the timer.
//
// `scanFromHeight` (in stealth_scan.js) is still the underlying
// engine; this module composes it with persistence + scheduling.
//
// ## Cursor semantics
//
// The cursor is the LAST height fully processed for this RID. Next
// sweep starts at `cursor + 1`. If the cursor is missing or 0, we
// start at 1 (the chain's first block). The scan service writes the
// cursor AFTER all outputs in a batch have been appended, so a
// power-loss between batches re-scans the partial batch on resume —
// the inbox dedupe (by tx_id) makes that a no-op.

import { scanBlock } from "./stealth_scan.js";
import {
    appendList,
    getState,
    setScanCursor,
} from "./wallet_store.js";

const MIN_INTERVAL_MS = 1_000; // 1 RPS lower bound — node /public/* is 2 RPS
const MAX_INTERVAL_MS = 60_000;
const DEFAULT_INTERVAL_MS = 5_000;
const DEFAULT_BATCH = 50; // matches MAX_PUBLIC_BLOCKS_LIMIT

/**
 * Snapshot of scan-loop state — read by the UI for the "synced @ h"
 * banner.
 */
function emptyStatus(rid) {
    return {
        rid,
        running: false,
        lastTickAt: 0,
        lastError: null,
        cursorHeight: 0,
        peerHeight: 0,
        recoveredThisSession: 0,
    };
}

/**
 * Create a scan service for `rid`. The service does NOT auto-start —
 * caller must invoke `service.start()`.
 *
 * @param {object} args
 * @param {ChainClient} args.chain
 * @param {{scan_sk_x25519: Uint8Array, scan_sk_mlkem: Uint8Array}} args.secrets
 * @param {string} args.rid              — owner RID for cursor namespace
 * @param {number} [args.intervalMs=5000]
 * @param {number} [args.batch=50]
 * @param {string} [args.sigma]          — defaults to wallet empty-sigma convention
 * @param {(out) => void} [args.onRecovered] — synchronous callback per output
 * @param {(status) => void} [args.onStatus] — synchronous callback on every tick
 *
 * @returns {{
 *   start(): void,
 *   stop(): void,
 *   runOnce(): Promise<void>,
 *   getStatus(): object,
 * }}
 */
export function createScanService(args) {
    if (!args || typeof args !== "object") {
        throw new TypeError("createScanService: args required");
    }
    const { chain, secrets, rid, onRecovered, onStatus, sigma } = args;
    if (!chain || typeof chain.head !== "function" || typeof chain.publicBlocks !== "function") {
        throw new TypeError("createScanService: chain must expose head() and publicBlocks()");
    }
    if (!secrets?.scan_sk_x25519 || !secrets?.scan_sk_mlkem) {
        throw new TypeError("createScanService: secrets.scan_sk_x25519 + .scan_sk_mlkem required");
    }
    if (typeof rid !== "string" || rid.length === 0) {
        throw new TypeError("createScanService: rid required");
    }
    const intervalMs = Math.max(
        MIN_INTERVAL_MS,
        Math.min(MAX_INTERVAL_MS, Number(args.intervalMs ?? DEFAULT_INTERVAL_MS)),
    );
    const batch = Math.max(1, Math.min(50, Number(args.batch ?? DEFAULT_BATCH)));

    let timer = null;
    let inFlight = null;
    let stopped = false;
    const status = emptyStatus(rid);

    function fireStatus() {
        if (typeof onStatus === "function") {
            try {
                onStatus({ ...status });
            } catch {
                /* user callback errors must not crash the loop */
            }
        }
    }

    /**
     * Run one sweep. Re-entrant: if a sweep is already in flight,
     * returns the same promise. Used both by the timer tick and by
     * the UI's "rescan now" affordance.
     */
    async function runOnce() {
        if (inFlight) return inFlight;
        inFlight = (async () => {
            try {
                status.running = true;
                fireStatus();

                const head = await chain.head();
                status.peerHeight = Number(head.height) || 0;

                const state = await getState();
                const cursor = Number(state.scanCursor?.[rid] ?? 0);
                let from = Math.max(1, cursor + 1);

                if (from > status.peerHeight) {
                    status.cursorHeight = cursor;
                    status.lastTickAt = Date.now();
                    status.lastError = null;
                    return;
                }

                while (from <= status.peerHeight) {
                    if (stopped) return;
                    const range = await chain.publicBlocks(from, batch);
                    const blocks = Array.isArray(range?.blocks) ? range.blocks : [];
                    if (blocks.length === 0) break;
                    for (const block of blocks) {
                        for (const recovered of scanBlock(block, secrets, sigma)) {
                            await appendList(
                                "inbox",
                                {
                                    tx_id: recovered.tx_id,
                                    stealth_rid: recovered.stealth_rid,
                                    amount: recovered.amount,
                                    block_height: recovered.block_height,
                                    spend_seed_hex: bytesToHex(recovered.spend_seed),
                                    recovered_at_unix: Math.floor(Date.now() / 1000),
                                    spent: false,
                                },
                                { dedupeBy: (x) => x.tx_id },
                            );
                            await appendList(
                                "activity",
                                {
                                    kind: "receive",
                                    txid: recovered.tx_id,
                                    amount: recovered.amount,
                                    block_height: recovered.block_height,
                                    ts: Math.floor(Date.now() / 1000),
                                },
                                { dedupeBy: (x) => x.kind + ":" + x.txid },
                            );
                            status.recoveredThisSession += 1;
                            if (typeof onRecovered === "function") {
                                try {
                                    onRecovered({ ...recovered });
                                } catch {
                                    /* */
                                }
                            }
                        }
                    }
                    const lastBlockHeight = blocks[blocks.length - 1].height ?? from;
                    await setScanCursor(rid, lastBlockHeight);
                    status.cursorHeight = lastBlockHeight;
                    fireStatus();
                    from = lastBlockHeight + 1;
                    // Throttle between batches — node's /public/blocks is
                    // 2 RPS per IP. 600 ms ≈ 1.67 RPS, under the limit
                    // with margin. Without this, a fresh wallet sweeping
                    // from cursor=0 bursts ~33k calls and trips 429.
                    if (from <= status.peerHeight) {
                        await new Promise((r) => setTimeout(r, 600));
                    }
                }
                status.lastError = null;
            } catch (e) {
                status.lastError = e?.message ?? String(e);
            } finally {
                status.running = false;
                status.lastTickAt = Date.now();
                fireStatus();
                inFlight = null;
            }
        })();
        return inFlight;
    }

    function start() {
        if (stopped) {
            throw new Error("scan_service: cannot restart after stop()");
        }
        if (timer != null) return;
        // Fire one sweep immediately so the UI doesn't sit at "synced @ 0"
        // until the first interval elapses.
        runOnce();
        timer = setInterval(() => {
            // Don't pile up — if last tick is still running, skip.
            if (!inFlight) runOnce();
        }, intervalMs);
        // Best-effort node-side `unref` so the service doesn't keep
        // a smoke runner alive when it's the only handle. In browsers
        // setInterval doesn't have unref; ignore.
        timer.unref?.();
    }

    function stop() {
        stopped = true;
        if (timer != null) {
            clearInterval(timer);
            timer = null;
        }
    }

    function getStatus() {
        return { ...status };
    }

    return { start, stop, runOnce, getStatus };
}

function bytesToHex(b) {
    if (!(b instanceof Uint8Array)) return "";
    let s = "";
    for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
    return s;
}
