import { expect, it, vi, afterEach } from "vitest";
import { IDBFactory } from "fake-indexeddb";
import { receipt51, issue51, readReceipt51, debit51, recover51 } from "../src/receipt51.js";
import { keygen } from "../src/crypto/ml_dsa.js";
import { publicKeyFromSeed } from "../src/crypto/ed25519.js";
import { committedPaymentRid, isCommittedPaymentRid } from "../src/tx.js";
import { lastIssued27 } from "../src/stealth27.js";
import { FEE_STANDARD } from "../src/fees.js";

const domain = "5b".repeat(32);

function keys(n) {
    const seed = new Uint8Array(32).fill(n);
    const ml = keygen(new Uint8Array(32).fill(n + 12));
    return {
        ed25519Seed: seed,
        ed25519Pub: publicKeyFromSeed(seed),
        mlDsaPk: ml.publicKey,
        mlDsaSk: ml.secretKey,
    };
}

afterEach(() => vi.unstubAllGlobals());

it("derives one-time addresses and signs with per-index keys, never root keys", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const root = keys(17);
    const [a, b] = await Promise.all([issue51(root, domain), issue51(root, domain)]);
    expect(a.address).not.toBe(b.address);
    expect(receipt51(root, domain, a.index)).toBe(a.address);
    expect(isCommittedPaymentRid(a.address)).toBe(false);
    expect(readReceipt51(a.address, domain)).toBe(a.address);
    expect(() => readReceipt51(a.address, "ce".repeat(32))).toThrow();
    expect(() => readReceipt51(a.address.slice(0, -1) + "0", domain)).toThrow();

    const to = committedPaymentRid(root.ed25519Pub, root.mlDsaPk);
    const fields = { from: a.address, to, amount: 100000, nonce: 1, fee: FEE_STANDARD };
    expect(() => debit51(root, domain, b.index, fields)).toThrow();
    expect(() => debit51(root, "cd".repeat(32), a.index, fields)).toThrow();

    const body = debit51(root, domain, a.index, fields);
    expect(body).toMatchObject({ ...fields, network_domain: domain });
    expect(body.sig_hex.length).toBe(128);
    expect(body.pq_sig_hex.length).toBe(6618);
    expect(body.ed_pk_hex).not.toBe(Buffer.from(root.ed25519Pub).toString("hex"));
    expect(body.pq_pk_hex).not.toBe(Buffer.from(root.mlDsaPk).toString("hex"));
});

it("recovers an issued index and advances the high-water mark without rewinding", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const root = keys(23);
    const { address, index } = await issue51(root, domain, 6);
    expect(index).toBe(7);
    const match = await recover51(root, domain, address, { first: 6, last: 8, through: 90 });
    expect(match).toEqual({ address, index: 7, lastIssued: 90 });
    expect(await lastIssued27(root, domain)).toBe(90);
    expect((await issue51(root, domain)).index).toBe(91);

    // A fresh device has no counter before restoring an address from backup.
    // Persisting through recover51 means its first post-reload issue is new.
    const freshRoot = keys(24), restored = receipt51(freshRoot, domain, 42);
    expect(await lastIssued27(freshRoot, domain)).toBe(0);
    await expect(recover51(freshRoot, domain, restored, { first: 42, last: 42, through: 42 }))
        .resolves.toMatchObject({ index: 42, lastIssued: 42 });
    expect(await lastIssued27(freshRoot, domain)).toBe(42);
    expect((await issue51(freshRoot, domain)).index).toBe(43);
});
