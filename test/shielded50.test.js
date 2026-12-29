// LRB50 candidate: wallet-side shielded notes against the node's own statement code (WASM).
// A local "pool" is simulated from the operations exactly as the node stores leaves.
import { ChainClient } from "../src/rpc.js";
import { shieldedWire } from "../src/shielded_wire.js";
import { describe, it, expect, beforeAll, vi } from "vitest";
import { sha512 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import * as sig from "../src/crypto/ml_dsa.js";
import { isCommittedPaymentRid } from "../src/tx.js";
import {
    keys50, dispose50, parseAddress50, seal50, open50, scan50, call50, prepareShield50, prepareTransfer50,
    prepareUnshield50, prepareMerge50, selectNotes50, randomDigest50, assertPlan50, FEE50, PREFIX50,
} from "../src/shielded50.js";

const domain = "ab".repeat(32);
const root = tag => {
    const seed = sha512(new TextEncoder().encode("seed " + tag)).slice(0, 32);
    return { ed25519Seed: seed, mlDsaSk: sig.keygen(sha512(new TextEncoder().encode("ml " + tag)).slice(0, 32)).secretKey };
};
// Minimal in-memory pool: leaves and nullifiers exactly as stored by the node.
function pool(domainOverride = domain) {
    const domain = domainOverride;
    const leaves = [], nfs = new Set();
    const chain = {
        paymentNetworkDomain: domain,
        async shieldedState() {
            const { root } = await call50(5, { leaves: leaves.map(l => l.cm) });
            return { enabled: true, count: leaves.length, root, fee: FEE50 };
        },
        async shieldedLeaves(from, limit) { return { from, leaves: leaves.slice(from, from + limit) }; },
    };
    const apply = async op => {
        expect(shieldedWire(op)).toEqual(op);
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

    // Keep spending keys and rho identical across domains (shielded/tests/network_nf.rs).
    // A prover verifying its own proofs would miss a stale WASM spent-index rule.
    const limb = i => (i.toString(16).padStart(2, "0") + "000000").repeat(8);
    const spends = [3, 7].map(i => ({ sk: limb(i), value: 0, rho: limb(i + 1), rcm: limb(i + 2) }));
    const vectors = [
        ["D", "3f89ce7aa5bc51913a2bf2b5437f2af0694bab4ca6fba9fb52dd90827fe56ad6",
            "2ae26134dced14310ce0772b4c31873c5c12bd5869826a579029e95851179c76",
            "d4dcdd0b3b7b94236e0f5765884aba7a56f8316da350a24b93d6206d5749da5e"],
        ["A", bytesToHex(new TextEncoder().encode("LOGOS/LRB51/lab-genesis-00000001")),
            "f993cc6ad1dcb9084d37c33641108b3f8fa0ad3651d71a1d3fc69c4672b7b63b",
            "5e3474651a87415c1ea6615883718b754c720c227c3c900d267b396af40d8802"],
        ["B", "93".repeat(32),
            "c98552256d046a0446564f153463307baab9c40dd3557f6cf0a59a13e050703a",
            "a92e7c631828ca04fb46226a2281ae1f98f87442b5c30b0b07e6fa6d6e6a2928"],
        ["DCM", "1b".repeat(32),
            "d2aa662fe0f68d151a8269790f9d442e7a48ca63b86a9b64dabc0055cf5f806b",
            "5d9e181446f32e344550ba73385c75298123c419442f766202eb3d38e6316f02"],
    ];
    it.each(vectors)("matches native nullifiers on %s and recovers both outputs", async (_, network, first, second) => {
        const { sk, apk } = await call50(1, { seed: limb(91) });
        const outs = [1_000_000 - FEE50, 0].map(value => ({ apk, value, rcm: limb(1) }));
        const plan = await call50(3, { network, spends, outs });
        expect(plan.nf).toEqual([first, second]);
        const next = [], recovered = [];
        for (const [j, { value, rcm }] of outs.entries()) {
            const note = await call50(2, { network, sk, value, rcm, nf: plan.nf, j, cm: plan.cm[j] });
            expect(note).toMatchObject({ ok: true, rho: plan.rho[j] });
            next.push({ sk, value, rcm, index: j, rho: note.rho });
            recovered.push(note.nf);
        }
        expect((await call50(3, { network, spends: next, outs })).nf).toEqual(recovered);
    });

    it("requires a 32-byte network for planning and recovery", async () => {
        const outs = [1, 0].map(value => ({ apk: alice.apk, value, rcm: limb(1) }));
        const { cm, nf } = await call50(3, { network: domain, spends, outs });
        for (const network of [undefined, null, "00".repeat(31), "zz".repeat(32)]) {
            await expect(call50(3, { network, spends, outs })).rejects.toThrow();
            await expect(call50(2, { network, sk: alice.sk, value: 1, rcm: limb(1), nf, j: 0, cm: cm[0] })).rejects.toThrow();
        }
    });

    it("rejects mismatches in either position of the assembled nullifiers or commitments", () => {
        const plan = { nf: [limb(1), limb(2)], cm: [limb(3), limb(4)] };
        expect(() => assertPlan50(plan, structuredClone(plan))).not.toThrow();
        for (const field of ["nf", "cm"]) {
            for (const pair of [[limb(5), plan[field][1]], [plan[field][0], limb(5)], [...plan[field]].reverse(), []]) {
                expect(() => assertPlan50(plan, { ...plan, [field]: pair })).toThrow(/планом/);
            }
        }
    });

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

    it("recovers a note's spend marker on its network and separates wallet-derived keys for equal rho", async () => {
        const restored = await keys50(root("alice"), domain);
        const other = await keys50(root("alice"), "cd".repeat(32));
        try {
            // Hold the parent nullifiers and output index fixed to isolate note recovery.
            const zero = "00".repeat(32), one = "01" + "00".repeat(31);
            const spends = [zero, one].map(rho => ({ sk: alice.sk, value: 0, rho, rcm: zero }));
            const inspect = async (k, network = k.domain) => {
                const outs = [1234, 0].map(value => ({ apk: k.apk, value, rcm: one }));
                const { cm, nf } = await call50(3, { network: domain, spends, outs });
                const n = await call50(2, { network, sk: k.sk, value: 1234, rcm: one, nf, j: 0, cm: cm[0] });
                expect(n.ok).toBe(true);
                return { cm: cm[0], rho: n.rho, nf: n.nf };
            };
            const original = await inspect(alice);
            expect(await inspect(restored)).toEqual(original);
            const separate = await inspect(other);
            expect(separate.rho).toBe(original.rho);
            expect(separate.nf).not.toBe(original.nf);
            expect(separate.cm).not.toBe(original.cm);
            expect((await inspect(alice, other.domain)).nf).not.toBe(original.nf);
        } finally {
            dispose50(restored);
            dispose50(other);
        }
    });

    it.each(vectors)("carries network %s through proof, scan, spent selection and restart", async (_, net) => {
        const p = pool(net);
        const a = await keys50(root("owner"), net), b = await keys50(root("second"), net);
        let restored;
        try {
            const shield = await prepareShield50(a, await scan50(p.chain, a), 1_000_000);
            await p.apply(shield.op);
            const view = await scan50(p.chain, a), owned = view.notes.find(n => n.value > 0);
            const pay = await prepareTransfer50(a, view, view.notes, b.address, 612_347, "private memo");
            expect(pay.op.nf).toContain(owned.nf);
            expect((await call50(7, { network: domain, op: pay.op })).ok).toBe(false);
            await p.apply(pay.op);
            dispose50(a);
            restored = await keys50(root("owner"), net);
            const fresh = await scan50(p.chain, restored);
            expect(fresh.notes.find(n => n.cm === owned.cm)).toMatchObject({nf:owned.nf, spent:true});
            expect(fresh.balance).toBe(1_000_000 - 2*FEE50 - 612_347);
            expect((await scan50(p.chain, b)).balance).toBe(612_347);
            await expect(p.apply(pay.op)).rejects.toThrow("double spend");
        } finally {
            if (restored) dispose50(restored);
            dispose50(b);
        }
    }, 30000);

    it("encrypts a note only for its recipient and binds it to the commitment", async () => {
        const cm = randomDigest50(), rcm = randomDigest50();
        const enc = await seal50(bob.address, 123456, rcm, cm, domain, "чай");
        expect((await open50(bob, enc, cm, domain))).toEqual({ value: 123456, rcm, memo: "чай" });
        expect(await open50(alice, enc, cm, domain)).toBeNull();
        expect(await open50(bob, enc, randomDigest50(), domain)).toBeNull();
        expect(await open50(bob, enc, cm, "cd".repeat(32))).toBeNull();
        for (const metadata of [undefined, "cd".repeat(32)]) {
            expect(await open50({ ...bob, domain: metadata }, enc, cm, domain)).toBeNull();
        }
        expect(await open50(bob, enc, cm, undefined)).toBeNull();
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
        const client = new ChainClient("https://logos.invalid/api");
        const transport = vi.fn(async () => new Response('{"ok":true}', {status:200}));
        vi.stubGlobal("fetch", transport);
        try {
            // Refuse to transmit a record that includes any local wallet fields.
            for (const extra of [{memo:"за обед"}, {amount:400000}, {recipient:alice.address},
                {public_key:"sample"}, {pq_public_key:"sample"}, {sender:bob.address}, {sk:"sample"},
                {toJSON:()=>({unexpected:true})}, {enc:[{memo:"local"},t.op.enc[1]]}]) {
                await expect(client.shieldedSubmit({...t.op,...extra})).rejects.toThrow(/поля операции/);
            }
            expect(transport).not.toHaveBeenCalled();
            await client.shieldedSubmit(t.op);
            expect(transport).toHaveBeenCalledTimes(1);
            const [url, request] = transport.mock.calls[0];
            expect(url).toBe("https://logos.invalid/api/shielded/submit");
            const sent = JSON.parse(request.body);
            expect(sent).toEqual(t.op);
            expect(Object.keys(sent).sort()).toEqual(["anchor","cm","enc","fee","nf","proof","pub_in","pub_out"]);
            expect([sent.pub_in,sent.pub_out]).toEqual([0,0]);
            for (const text of [alice.address,bob.address,alice.sk,bob.sk,alice.apk,bob.apk,"за обед"])
                expect(request.body.includes(text)).toBe(false);
        } finally { vi.unstubAllGlobals(); }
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
