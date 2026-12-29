// Testnet D. Locate a submitted transfer using only public heights. The
// admission response and the public index are not finality certificates.
import { recordFromHeight, isCertifiedRotation } from "./stealth27.js";
import { checkReleaseReceipt } from "./round_finality.js";

const requireView = value => { if (!value) throw new Error("Unconfirmed public block"); };
const pace = n => new Promise(resolve => setTimeout(resolve, n));

export async function confirmedByHeight35(chain, ticket, current, wait = pace) {
    const { id, domain, height, from, to, amount, chainId } = ticket;
    requireView(Number.isSafeInteger(height) && height > 0 && /^[a-f0-9]{64}$/.test(id)
        && domain === chain.paymentNetworkDomain && typeof chainId === "string");
    let next = height + 1;
    // The limit is a waiting window. Reaching it never authorizes a retry.
    for (let poll = 0; poll < 32; poll++) {
        await wait(poll === 0 ? 900 : 1900);
        requireView(current());
        const head = await chain.head();
        requireView(current() && head.payment_network_domain === domain && head.chain_id === chainId &&
            head.synthetic_only === true && head.testnet === true && head.threshold === 3 &&
            Number.isSafeInteger(head.finalized) && head.finalized >= next - 1 &&
            head.finalized === head.height && head.signed_blocks === head.height);
        if (head.finalized < next) continue;
        const count = Math.min(head.finalized - next + 1, 16);
        await wait(550);
        requireView(current());
        const page = await chain.publicBlocks(next, count);
        requireView(current() && Array.isArray(page?.blocks) && page.blocks.length === count);
        let receipt = null;
        for (const block of page.blocks) {
            requireView(current() && block.height === next++ && Array.isArray(block.txs));
            if (block.txs.length === 0) continue;
            // Do the same proof request for every populated block on this page.
            await wait(550);
            requireView(current());
            const envelope = await chain.blockProof(block.height);
            requireView(current() && envelope?.height === block.height);
            if (block.txs.some(t => t.payload !== undefined)) {
                requireView(import.meta.env?.VITE_LOGOS_TESTNET21 === "1" &&
                    domain === import.meta.env.VITE_BOUND_PAYMENT_DOMAIN &&
                    chainId === import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID &&
                    import.meta.env.VITE_LOGOS_SEAT25_PIN === undefined &&
                    import.meta.env.VITE_LOGOS_SEAT25_ACTIVATION === undefined &&
                    isCertifiedRotation(envelope, block, {chain:chainId,domain}));
                continue;
            }
            for (const tx of block.txs) {
                requireView(current());
                const record = recordFromHeight(envelope, block, tx);
                const q = checkReleaseReceipt(record, tx.id, block.height, domain);
                requireView(q.verified && q.block === block.block_hash);
                if (q.txid !== id) continue;
                requireView(!receipt && q.from === from && q.to === to && q.amount === amount);
                receipt = { state:"verified", terminal:true, count:q.voters.length, height:q.height, record };
            }
        }
        if (receipt) return receipt;
    }
    throw new Error("No matching certificate in the observed interval");
}
