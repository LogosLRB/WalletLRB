import { MAX_ROUND_BYTES } from "./shielded_format.js";
import { recordFromHeight } from "./stealth27.js";
import { checkReleaseReceipt } from "./round_finality.js";
import { isBoundPaymentRid } from "./tx.js";

// The index supplies a location, not evidence. Fetch the entire height, never
// the account or TXID, and compare the selected signed transfer with the row.
export async function verifyHistory(chain, head, owner, row, current) {
    const valid = () => current() && chain.paymentNetworkDomain === head.payment_network_domain &&
        head.chain_id === import.meta.env?.VITE_BOUND_PAYMENT_CHAIN_ID;
    const h = row.height;
    if (!valid() || !Number.isSafeInteger(h) || h < 1 || h > head.finalized ||
        !(row.from === owner || row.to === owner) || !/^[a-f0-9]{64}$/.test(row.txid)) return null;
    const envelope = await chain.blockProof(h);
    if (!valid() || envelope?.height !== h || typeof envelope.proof?.value !== "string" ||
        envelope.proof.value.length > MAX_ROUND_BYTES) return null;
    const { block } = JSON.parse(envelope.proof.value);
    const tx = block?.txs?.find(t => t.id === row.txid);
    if (!tx) return null;
    const record = recordFromHeight(envelope, block, tx);
    const result = checkReleaseReceipt(record, row.txid, h, head.payment_network_domain);
    return result.verified && result.from === row.from && result.to === row.to &&
        result.amount === row.amount && result.nonce === row.nonce && valid() ? { ...result, record } : null;
}

// History is an unverified index. Keep only the requested window even if
// a legacy handler ignores limit. Never infer completeness from a short list.
const hash = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const related = (row, owner) => row?.from === owner || row?.to === owner;

const validEndpoints = (row, domain) => row.from !== row.to &&
    isBoundPaymentRid(row.from, domain) && isBoundPaymentRid(row.to, domain);

export function recentPayments(rows, owner, domain) {
    if (!Array.isArray(rows) || rows.length > 89) return null;
    const ids = new Set();
    for (const row of rows) {
        if (!related(row, owner) || !validEndpoints(row, domain) || !hash(row.txid) || ids.has(row.txid) ||
            !positive(row.amount) || !positive(row.height) || !positive(row.nonce)) return null;
        ids.add(row.txid);
    }
    return [...rows].sort((a,b) => b.height - a.height).slice(0,20);
}

// F4 has no account cursor. Start inclusively at the oldest displayed
// height to avoid losing other payments in the same block. Only one page
// is held at a time. Receipt verification remains a separate user action.
export const ACTIVITY_BLOCKS = 10;
export async function activityPage(view, end, current, expectedHash) {
    const { chain, head, rid, history } = view;
    const valid = () => current() && chain.paymentNetworkDomain === head.payment_network_domain;
    if (!positive(end) || !positive(head.finalized) || end > head.finalized || !valid())
        throw Error("Invalid history range");
    const start = Math.max(1, end - ACTIVITY_BLOCKS + 1);
    const count = end - start + 1;
    const {blocks} = await chain.publicBlocks(start, count);
    if (!valid() || !Array.isArray(blocks) || blocks.length !== count ||
        (expectedHash !== undefined && blocks.at(-1)?.block_hash !== expectedHash))
        throw Error("Incomplete history range");
    const recent = new Set(history?.map(row => row.txid));
    const seen = new Set(), items = [];
    for (const [i, block] of blocks.entries()) {
        if (block?.height !== start + i || !hash(block.block_hash) ||
            (block.height > 1 && !hash(block.prev_hash)) || (i && block.prev_hash !== blocks[i-1].block_hash) ||
            !Array.isArray(block.txs) || block.txs.length > 32) throw Error("Invalid history block");
        for (const tx of block.txs) {
            if (!hash(tx?.id) || seen.has(tx.id)) throw Error("Invalid history transaction");
            seen.add(tx.id);
            if (!related(tx, rid) || recent.has(tx.id)) continue;
            if (tx.network_domain !== head.payment_network_domain || !positive(tx.amount) || !positive(tx.nonce) ||
                !validEndpoints(tx, head.payment_network_domain))
                throw Error("Invalid history payment");
            items.push({txid:tx.id, height:block.height, from:tx.from, to:tx.to, amount:tx.amount, nonce:tx.nonce});
        }
    }
    return {start, end, items:items.reverse(), previousHash:blocks[0].prev_hash};
}
