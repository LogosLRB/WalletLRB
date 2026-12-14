// LRB50 candidate: wallet-side shielded notes against the node's own statement code (WASM).
// A local "pool" is simulated from the operations exactly as the node stores leaves.
import { describe, it, expect, beforeAll } from "vitest";
import { sha512 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import * as sig from "../src/crypto/ml_dsa.js";
import { isCommittedPaymentRid } from "../src/tx.js";
import {
    keys50, parseAddress50, seal50, open50, scan50, call50, prepareShield50, prepareTransfer50,
    prepareUnshield50, prepareMerge50, selectNotes50, randomDigest50, FEE50, PREFIX50,
} from "../src/shielded50.js";

const domain = "ab".repeat(32);
const root = tag => {
    const seed = sha512(new TextEncoder().encode("seed " + tag)).slice(0, 32);
    return { ed25519Seed: seed, mlDsaSk: sig.keygen(sha512(new TextEncoder().encode("ml " + tag)).slice(0, 32)).secretKey };
};
// Minimal in-memory pool: leaves and nullifiers exactly as stored by the node.
function pool() {
    const leaves = [], nfs = new Set();
    const chain = {
        async shieldedState() {
            const { root } = await call50(5, { leaves: leaves.map(l => l.cm) });
            return { enabled: true, count: leaves.length, root, fee: FEE50 };
        },
        async shieldedLeaves(from, limit) { return { from, leaves: leaves.slice(from, from + limit) }; },
    };
    const apply = async op => {
        const v = await call50(7, { network: domain, op });
        if (!v.ok) throw Error(v.reason);
        for (const n of op.nf) { if (nfs.has(n)) throw Error("double spend"); nfs.add(n); }
        for (let j = 0; j < 2; j++) leaves.push({ index: leaves.length, cm: op.cm[j], enc: op.enc[j], nf: op.nf, j, height: 1 });
        return v;
    };
    return { chain, apply, leaves };
}

describe("shielded50", () => {
    let alice, bob;
    beforeAll(async () => { alice = await keys50(root("alice"), domain); bob = await keys50(root("bob"), domain); });

    it("derives deterministic keys and a checked address", async () => {
        const again = await keys50(root("alice"), domain);
        expect(again.address).toBe(alice.address);
        expect(again.sk).toBe(alice.sk);
        expect(alice.address.startsWith(PREFIX50)).toBe(true);
        expect(parseAddress50(alice.address).apk).toBe(alice.apk);
        const other = await keys50(root("alice"), "cd".repeat(32));
        expect(other.address).not.toBe(alice.address);
        const broken = alice.address.slice(0, 20) + (alice.address[20] === "A" ? "B" : "A") + alice.address.slice(21);
        expect(() => parseAddress50(broken)).toThrow();
    });

    it("encrypts a note only for its recipient and binds it to the commitment", async () => {
        const cm = randomDigest50(), rcm = randomDigest50();
        const enc = await seal50(bob.address, 123456, rcm, cm, domain, "чай");
        expect((await open50(bob, enc, cm, domain))).toEqual({ value: 123456, rcm, memo: "чай" });
        expect(await open50(alice, enc, cm, domain)).toBeNull();
        expect(await open50(bob, enc, randomDigest50(), domain)).toBeNull();
        expect(await open50(bob, enc, cm, "cd".repeat(32))).toBeNull();
    });

    it("shields, transfers, merges and unshields with proofs the node accepts", async () => {
        const p = pool();
        let view = await scan50(p.chain, alice);
        expect(view.balance).toBe(0);
        const shield = await prepareShield50(alice, view, 1_000_000);
        expect(shield.kind).toBe("shield");
        expect(isCommittedPaymentRid(shield.deposit)).toBe(true);
        const checked = await p.apply(shield.op);
        expect(checked.deposit).toBe(shield.deposit);
        view = await scan50(p.chain, alice);
        expect(view.balance).toBe(1_000_000 - FEE50);
        expect(view.notes.length).toBe(2);
        await expect(p.apply(shield.op)).rejects.toThrow("double spend");

        const t = await prepareTransfer50(alice, view, view.notes, bob.address, 400_000, "за обед");
        const tamper = { ...t.op, fee: 0 };
        expect((await call50(7, { network: domain, op: tamper })).ok).toBe(false);
        await p.apply(t.op);
        const vb = await scan50(p.chain, bob);
        expect(vb.balance).toBe(400_000);
        expect(vb.notes.find(n => n.value === 400_000).memo).toBe("за обед");
        view = await scan50(p.chain, alice);
        expect(view.balance).toBe(1_000_000 - FEE50 - 400_000 - FEE50);
        expect(view.notes.filter(n => n.spent).length).toBe(1);

        const s2 = await prepareShield50(alice, view, 50_000);
        await p.apply(s2.op);
        view = await scan50(p.chain, alice);
        const m = await prepareMerge50(alice, view, view.notes);
        await p.apply(m.op);
        view = await scan50(p.chain, alice);
        const free = view.notes.filter(n => !n.spent && n.value > 0);
        expect(free.length).toBe(1);

        const rid = "lrbpq2_" + "1".repeat(10);
        await expect(prepareUnshield50(alice, view, view.notes, "lrbpq1_x", 10)).rejects.toThrow();
        const target = shield.deposit; // any valid committed address
        const u = await prepareUnshield50(alice, view, view.notes, target, 100_000);
        expect(u.kind).toBe("unshield");
        const redirected = { ...u.op, recipient: s2.deposit };
        expect((await call50(7, { network: domain, op: redirected })).ok).toBe(false);
        await p.apply(u.op);
        view = await scan50(p.chain, alice);
        expect(view.balance).toBe(1_000_000 - FEE50 - 400_000 - FEE50 + 50_000 - FEE50 - FEE50 - 100_000 - FEE50);
        expect(rid).toBeTruthy();
    }, 120_000);

    it("selects the smallest sufficient note, else two", () => {
        const n = v => ({ value: v, spent: false });
        expect(selectNotes50([n(5), n(9), n(20)], 8)[0].value).toBe(9);
        expect(selectNotes50([n(5), n(9)], 12).map(x => x.value)).toEqual([9, 5]);
        expect(selectNotes50([n(5), n(9)], 15)).toBeNull();
    });
});
