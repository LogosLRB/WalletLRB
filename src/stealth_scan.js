// Receiver-side stealth scan — per-block recovery + multi-block range
// generator. The wallet's "incoming Tx" detector.
//
// The scan loop is silent: most Tx in a block are not for us, and
// `recoverStealthSpendKey` returns `null` for them. The function MUST
// NOT throw on tampered or malformed `stealth_meta` — the loop has to
// keep going. `recoverStealthSpendKey` already handles that defensively
// (catches all internal exceptions, returns null).
//
// Block shape — verified against `node/src/sync.rs`:
//   {
//     blocks: [
//       {
//         height: u64,
//         txs: [Tx, ...],          // each Tx has optional stealth_meta
//         sigma: hex string,        // block sigma — NOT used for stealth seed
//                                   // derivation (see DEFAULT_WALLET_STEALTH_SIGMA
//                                   // in stealth.js); kept here in case a future
//                                   // sigma policy switches to per-block.
//         ...
//       },
//     ],
//     has_more: bool,
//     peer_height: u64,
//   }

import { recoverStealthSpendKey, DEFAULT_WALLET_STEALTH_SIGMA } from "./stealth.js";

/**
 * Scan a single block. Returns an array of recovered outputs, possibly
 * empty. `secrets` is `{scan_sk_x25519, scan_sk_mlkem}`.
 *
 * The optional `sigma` argument overrides the wallet's default empty
 * sigma — pass it only if the sender used a non-default value.
 *
 * @param {object} block       — { height, txs: Tx[], sigma?, ... }
 * @param {object} secrets     — { scan_sk_x25519, scan_sk_mlkem }
 * @param {string} [sigma]     — recovery sigma (default empty)
 * @returns {Array<{
 *   block_height: number,
 *   tx_id: string,
 *   stealth_rid: string,    // = tx.to (we matched it)
 *   spend_seed: Uint8Array, // 32 bytes — derive Ed25519 keypair to spend
 *   amount: number | string,
 *   tx: object,              // full Tx for downstream inspection
 * }>}
 */
export function scanBlock(block, secrets, sigma = DEFAULT_WALLET_STEALTH_SIGMA) {
    if (block == null || typeof block !== "object") return [];
    const txs = Array.isArray(block.txs) ? block.txs : [];
    if (!secrets?.scan_sk_x25519 || !secrets?.scan_sk_mlkem) {
        throw new TypeError("scanBlock: secrets.scan_sk_x25519 and .scan_sk_mlkem required");
    }
    const out = [];
    for (const tx of txs) {
        const meta = tx?.stealth_meta;
        if (!meta) continue;
        const recovered = recoverStealthSpendKey({
            version: meta.version,
            spend_pub: secrets.spend_pub,
            scan_sk_x25519: secrets.scan_sk_x25519,
            scan_sk_mlkem: secrets.scan_sk_mlkem,
            ephemeral_x25519: meta.ephemeral_x25519,
            mlkem_ct: meta.mlkem_ct,
            sigma,
            candidate_rid: tx.to,
        });
        if (recovered != null) {
            out.push({
                block_height: block.height,
                tx_id: tx.id,
                ...recovered,
                amount: tx.amount,
                tx,
            });
        }
    }
    return out;
}

/**
 * Walk blocks from `start_height` toward chain head (or `end_height`
 * if specified) and yield recovered outputs as they're found.
 *
 * Async generator — caller can break out of the loop early.
 *
 * By default (S1d), pagination uses `chain.publicBlocks(from, limit)`
 * — the unauthenticated `/public/blocks` endpoint. Pass
 * `opts.via = "sync"` to use the bridge-keyed `/sync/blocks` path
 * instead (the S1c smoke runner sets this). Both endpoints return
 * `{blocks, has_more, peer_height}` with the same `Block` shape, so
 * the rest of the loop is path-agnostic.
 *
 * The /public/blocks cap is 50 blocks/request (silently enforced by
 * the node); we mirror that as the default `batch`.
 *
 * @param {ChainClient} chain
 * @param {object} secrets - {scan_sk_x25519, scan_sk_mlkem}
 * @param {object} [opts]
 * @param {number} [opts.start_height=1]
 * @param {number} [opts.end_height]   - inclusive; default = chain head
 * @param {number} [opts.batch=50]
 * @param {string} [opts.sigma=""]
 * @param {"public"|"sync"} [opts.via="public"]
 * @yields {ScanResult}
 */
export async function* scanFromHeight(chain, secrets, opts = {}) {
    const start = Math.max(1, Number(opts.start_height ?? 1));
    const endHeight = opts.end_height != null ? Number(opts.end_height) : null;
    const batch = Math.max(1, Math.min(233, Number(opts.batch ?? 50)));
    const sigma = opts.sigma ?? DEFAULT_WALLET_STEALTH_SIGMA;
    const via = opts.via ?? "public";

    const fetchRange =
        via === "sync"
            ? (from, limit) => chain.syncBlocks(from, limit)
            : (from, limit) => chain.publicBlocks(from, limit);

    let h = start;
    while (true) {
        if (endHeight != null && h > endHeight) return;
        const head = await chain.head();
        if (h > head.height) return;
        const remaining = endHeight != null ? endHeight - h + 1 : Infinity;
        const limit = Math.min(batch, remaining);
        const range = await fetchRange(h, limit);
        const blocks = Array.isArray(range?.blocks) ? range.blocks : [];
        if (blocks.length === 0) return;
        for (const block of blocks) {
            for (const recovered of scanBlock(block, secrets, sigma)) {
                yield recovered;
            }
        }
        h = (blocks[blocks.length - 1].height ?? h) + 1;
    }
}
