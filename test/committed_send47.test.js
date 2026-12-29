import "fake-indexeddb/auto";
import { expect, it, vi, afterEach } from "vitest";
import { generateMnemonic, secretsFromMnemonic } from "../src/derive.js";
import { committedPaymentRid, ridFromEd25519Pub } from "../src/tx.js";
import { address27 } from "../src/stealth27.js";
import { receipt51 } from "../src/receipt51.js";
import { stealthRid, readStealthRid } from "../src/once44.js";
import { checkSignedPayment } from "../src/payment_policy.js";
import { computeTxId } from "../src/canonical.js";
import { sendStealthValue, sendCommittedValue } from "../src/stealth_send.js";
import { sendLegacyRegistryValue } from "../src/legacy_registry_send.js";

const sender = secretsFromMnemonic(generateMnemonic()), receiver = secretsFromMnemonic(generateMnemonic());
const domain = "ec".repeat(32), id = "logos-lrb21-test-" + "aa".repeat(16);
const from = committedPaymentRid(sender.ed25519Pub, sender.mlDsaPk);
const address = i => address27(receiver, domain, i);
const params = i => ({ recipient_rid: stealthRid(address(i), domain), amount: 1000000 });
afterEach(() => vi.unstubAllEnvs());
function rpc() {
    vi.stubEnv("VITE_LOGOS_TESTNET21", "1");
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID", id);
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", domain);
    const head = { chain_id:id, committed_payment_addresses:true, payment_network_domain:domain,
        testnet:true, synthetic_only:true, threshold:3, operations:["hybrid_payment"],
        height:20, signed_blocks:20, finalized:20 };
    return { paymentNetworkDomain:domain, head:vi.fn(async () => head),
        balance:vi.fn(async rid => ({ rid, nonce:4, balance:100000000 })),
        submitTxFull:vi.fn(async body => ({ ok:true, txid:computeTxId({ ...body, pq_public_key:sender.mlDsaPk }) })),
        registryGet:vi.fn(), submitTx:vi.fn() };
}
it("keeps a RID bound to one public address while two recipient-issued indices are distinct", () => {
    const first = params(11).recipient_rid, second = params(12).recipient_rid;
    const main = committedPaymentRid(receiver.ed25519Pub, receiver.mlDsaPk);
    expect(params(11).recipient_rid).toBe(first);
    expect(readStealthRid(first, domain)?.address).toBe(address(11));
    expect(readStealthRid(second, domain)?.address).toBe(address(12));
    expect(new Set([main, address(11), address(12)]).size).toBe(3);
});
it("sends a recipient-issued RID from the funded committed account with both verified signatures", async () => {
    const chain = rpc(), options = params(1);
    const result = await sendStealthValue(chain, sender, options);
    expect(result.stealth_rid).toBe(address(1));
    expect(chain.balance).toHaveBeenCalledWith(from);
    expect(chain.balance).not.toHaveBeenCalledWith(ridFromEd25519Pub(sender.ed25519Pub));
    const body = chain.submitTxFull.mock.calls[0][0];
    checkSignedPayment(body, { from, to:address(1), amount:options.amount, nonce:5, fee:783 }, domain);
    expect(body.stealth_meta ?? null).toBeNull();
    expect(JSON.stringify(body)).not.toContain("lrbs1_");
    expect(chain.registryGet).not.toHaveBeenCalled();
    expect(chain.submitTx).not.toHaveBeenCalled();
    await expect(sendStealthValue(chain, sender, options)).rejects.toThrow();
    expect(chain.submitTxFull).toHaveBeenCalledTimes(1);
});
it("sends to a network-bound KHE recipient through the committed Send path", async () => {
    const chain = rpc(), to = receipt51(receiver, domain, 51);
    const strict = { from, amount: 1000000, confirmedDomain: domain, requireSingleCredit: true };
    await expect(sendCommittedValue(chain, sender, { ...strict, to: address(6) })).rejects.toThrow("KHE");
    await expect(sendStealthValue(chain, sender, { ...strict, ...params(6) })).rejects.toThrow("KHE");
    await expect(sendCommittedValue(chain, sender, { ...strict, to: receipt51(receiver, "aa".repeat(32), 51) })).rejects.toThrow();
    expect(chain.submitTxFull).not.toHaveBeenCalled();
    await sendCommittedValue(chain, sender, { ...strict, to });
    const body = chain.submitTxFull.mock.calls[0][0];
    expect(body.to).toBe(to);
    checkSignedPayment(body, { from, to, amount:1000000, nonce:5, fee:783 }, domain);
    await expect(sendCommittedValue(chain, sender, {
        from, to, amount: 1, confirmedDomain: "ee".repeat(32),
    })).rejects.toThrow();
});
it("never falls back to legacy addresses, registry or another network", async () => {
    const chain = rpc(), opts = params(2);
    for (const bad of [{to:address(3)}, {recipient_rid:from}, {hybrid:false},
        {from:ridFromEd25519Pub(sender.ed25519Pub)}, {fee:1}, {confirmedDomain:"00".repeat(32)}]) {
        await expect(sendStealthValue(chain, sender, { ...opts, ...bad })).rejects.toThrow();
    }
    await expect(sendLegacyRegistryValue(chain, sender, opts)).rejects.toThrow();
    await expect(sendStealthValue(chain, {...sender,mlDsaSk:null}, opts)).rejects.toThrow();
    (await chain.head()).chain_id += "0";
    await expect(sendStealthValue(chain, sender, opts)).rejects.toThrow();
    expect(chain.submitTxFull).not.toHaveBeenCalled();
    expect(chain.registryGet).not.toHaveBeenCalled();
});
it("blocks an ambiguous retry and checks the ordinary path's txid", async () => {
    const chain = rpc(), opts=params(4);
    chain.submitTxFull.mockResolvedValue({ok:true, txid:"00".repeat(32)});
    await expect(sendStealthValue(chain, sender, opts)).rejects.toMatchObject({wrongId:true});
    await expect(sendStealthValue(chain, sender, opts)).rejects.toThrow();
    expect(chain.submitTxFull).toHaveBeenCalledTimes(1);
    await expect(sendCommittedValue(chain, sender, { from, to:address(5), amount:120, confirmedDomain:domain })).rejects.toMatchObject({wrongId:true});
});
it("waits until the dispatch is saved before sending; a failed save sends nothing (v50.4, fourth review)", async () => {
    const chain = rpc(), order = [];
    chain.submitTxFull.mockImplementation(async body => { order.push("submit"); return { ok:true, txid:computeTxId({ ...body, pq_public_key:sender.mlDsaPk }) }; });
    await sendCommittedValue(chain, sender, { from, to:address(6), amount:120, confirmedDomain:domain,
        onDispatch: async () => { await new Promise(r => setTimeout(r, 20)); order.push("saved"); } });
    expect(order).toEqual(["saved", "submit"]);
    await expect(sendCommittedValue(chain, sender, { from, to:address(7), amount:120, confirmedDomain:domain,
        onDispatch: async () => { throw new Error("quota"); } })).rejects.toThrow("quota");
    expect(chain.submitTxFull).toHaveBeenCalledTimes(1);
});
it("retains a browser reservation across senders even after an unknown transport outcome", async () => {
    const chain=rpc(), opts=params(930);
    chain.submitTxFull.mockRejectedValueOnce(Error("no receipt"));
    await expect(sendStealthValue(chain,sender,opts)).rejects.toThrow("no receipt");
    const another=secretsFromMnemonic(generateMnemonic());
    await expect(sendStealthValue(chain,another,opts)).rejects.toThrow("попытка отправки");
    expect(chain.submitTxFull).toHaveBeenCalledTimes(1);
    for(const [rid] of chain.balance.mock.calls)expect(rid).not.toBe(address(930));
});
