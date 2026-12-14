import { it, expect, vi } from "vitest";
import { keygen as ed } from "../src/crypto/ed25519.js";
import { keygen as pq } from "../src/crypto/ml_dsa.js";
import { committedPaymentRid } from "../src/tx.js";
import { registrationOffer, registerNewAccount } from "../src/registration33.js";

// Synthetic in-memory account and injected RPC only.
const a = ed(), b = pq();
const keys = { ed25519Pub: a.publicKey, ed25519Seed: a.secretKey, mlDsaPk: b.publicKey, mlDsaSk: b.secretKey };
const domain = "12".repeat(32);
const rid = committedPaymentRid(a.publicKey, b.publicKey);
const policy = { address: rid, domain };
const empty = { rid, balance: 0, nonce: 0 };
const head = issued => ({
    payment_network_domain: domain, committed_payment_addresses: true,
    testnet: true, synthetic_only: true, threshold: 3, burned: 0,
    height: 1000, signed_blocks: 1000, finalized: 1000,
    operations: ["hybrid_payment", "test_registration33"],
    supply: 40010000000 + 100000000 * issued,
    distribution: { campaign: "LOGOS-D-33", micro: 100000000, limit: 500, issued },
});
const rpc = () => ({
    balance: vi.fn().mockResolvedValue(empty),
    register33: vi.fn().mockResolvedValue({ status: "pending" }),
    registrationProof33: vi.fn().mockResolvedValue({}),
});
const current = () => true;
const auto = () => ({ autoGrant33: true, secrets: keys });
const manual = () => ({ requestGrant33: { rid, domain }, secrets: keys });

it("offers explicit public registration to an empty restored account without submitting", async () => {
    const client = rpc();
    expect(await registerNewAccount(client, {}, head(0), policy, current)).toBeNull();
    expect(client.register33).not.toHaveBeenCalled();
    const offer = registrationOffer(head(0), { rid, balance: "0", nonce: "0" }, policy);
    expect(offer.request).toBe(true);
    expect(offer.text).toContain("публичными");
    for (const changes of [{ balance: 1 }, { nonce: 1 }, { rid: "other" }])
        expect(registrationOffer(head(0), { ...empty, ...changes }, policy)).toBeNull();
    expect(registrationOffer(head(500), empty, policy).text).toContain("500");
    expect(registrationOffer(head(0), empty, { ...policy, domain: "other" })).toBeNull();
});

it("checks consent, the campaign and the exact account again before manual submission", async () => {
    const client = rpc();
    for (const changes of [{ domain: "other" }, { rid: "other" }]) {
        const session = manual();
        Object.assign(session.requestGrant33, changes);
        expect(await registerNewAccount(client, session, head(0), policy, current)).toBeNull();
    }
    const inactive = { ...head(0), distribution: undefined };
    expect((await registerNewAccount(client, manual(), inactive, policy, current)).wait).toBe(true);
    client.balance.mockResolvedValueOnce({ ...empty, balance: 17 });
    expect((await registerNewAccount(client, manual(), head(0), policy, current)).text).toContain("новому");
    expect((await registerNewAccount(client, manual(), head(500), policy, current)).text).toContain("500");
    expect(client.register33).not.toHaveBeenCalled();
});

it("does not sign after a change of session or lock during the balance read", async () => {
    const client = rpc();
    let live = true;
    const session = { requestGrant33: { rid, domain }, get secrets() { throw Error("stale"); } };
    client.balance.mockImplementationOnce(async () => { live = false; return empty; });
    expect(await registerNewAccount(client, session, head(0), policy, () => live)).toBeNull();
    expect(await registerNewAccount(client, { locked: true, autoGrant33: true }, head(0), policy, current)).toBeNull();
    expect(client.register33).not.toHaveBeenCalled();
});

it("submits on explicit consent and keeps polling until the proof is available", async () => {
    const client = rpc(), session = manual();
    const step = issued => registerNewAccount(client, session, head(issued), policy, current);
    expect((await step(0)).wait).toBe(true);
    expect(client.register33).toHaveBeenCalledWith(expect.objectContaining({ rid, domain }));
    client.register33.mockResolvedValue({ status: "confirmed", height: 979, micro: 100000000 });
    expect((await step(0)).wait).toBe(true);
    expect(client.registrationProof33).not.toHaveBeenCalled();
    expect((await step(1)).text).toContain("подписи");
    expect(client.registrationProof33).toHaveBeenCalledWith(979);
    expect(session.grant33).toBeUndefined();
});

it("allows automatic creation and shares a single in-flight submission across views", async () => {
    const client = rpc(), session = auto();
    const step = () => registerNewAccount(client, session, head(0), policy, current);
    const results = await Promise.all([step(), step()]);
    expect(client.register33).toHaveBeenCalledTimes(1);
    expect(results.every(result => result.wait && !result.height)).toBe(true);
});

it("keeps gateway errors safe, permits a retry and respects a final 409", async () => {
    const client = rpc(), session = auto();
    const step = () => registerNewAccount(client, session, head(0), policy, current);
    client.register33.mockRejectedValueOnce({ status: 503, body: "NEVER_DISPLAY" });
    const error = await step();
    expect(error.text).toContain("503");
    expect(error.text).not.toContain("NEVER_DISPLAY");
    expect(error.retry && error.wait).toBe(true);
    client.register33.mockRejectedValueOnce({ status: 409, body: { status: "full" } });
    expect((await step()).text).toBe("Все 500 выдач завершены.");
    expect((await step()).wait).toBeFalsy();
    expect(client.register33).toHaveBeenCalledTimes(2);
});
