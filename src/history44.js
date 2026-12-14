import { recordFromHeight } from "./stealth27.js";
import { checkReleaseReceipt } from "./round_finality.js";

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
        envelope.proof.value.length > 512 * 1024) return null;
    const { block } = JSON.parse(envelope.proof.value);
    const tx = block?.txs?.find(t => t.id === row.txid);
    if (!tx) return null;
    const record = recordFromHeight(envelope, block, tx);
    const result = checkReleaseReceipt(record, row.txid, h, head.payment_network_domain);
    return result.verified && result.from === row.from && result.to === row.to &&
        result.amount === row.amount && result.nonce === row.nonce && valid() ? { ...result, record } : null;
}
