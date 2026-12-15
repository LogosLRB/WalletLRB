// Testnet D v50.4: one Send screen — recipient detection, fee totals, payment planning, what a payment reveals,
// and the one-step top-up + anonymous transfer against the node's own statement code (WASM, real proofs).
import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { sha512 } from "@noble/hashes/sha2";
import * as sig from "../src/crypto/ml_dsa.js";
import { committedPaymentRid } from "../src/tx.js";
import { stealthRid } from "../src/once44.js";
import {
    keys50, scan50, call50, fee50, buildable50, prepareShield50, prepareTransfer50, FEE50, PREFIX50,
    prepareUnshield50, remember50, mark50, pending50, status50, settle50, forget50,
} from "../src/shielded50.js";
import { isRound50, MIN_OPS50 } from "../src/privacy50.js";
import {
    recipient504, roundUp504, plan504, ordinaryPlan504, feeLine504, feeParts504, operations504, privacy504,
    visibility504, anonymousMax504, lgn, anonymousCheck504, refreshAfterJob504, same504, changed504,
} from "../src/send504.js";
import {
    run504, one504, reserved504, usable504, unresolved504, reconcile504, depositAction504, spendable504, scope504, adopt504,
    due504, payDeposit504, settleJob504, UNRESOLVED504,
} from "../src/anon504_run.js";
import { exits50 } from "../src/privacy50.js";

const domain = "ab".repeat(32);
const FEE = 783;
const enc = s => new TextEncoder().encode(s);
const root = tag => {
    const seed = sha512(enc("seed " + tag)).slice(0, 32);
    const pair = sig.keygen(sha512(enc("ml " + tag)).slice(0, 32));
    return { ed25519Seed: seed, mlDsaSk: pair.secretKey, mlDsaPk: pair.publicKey };
};
const note = (value, extra = {}) => ({ value, spent: false, height: 1, nf: "nf" + value + (extra.tag ?? ""), ...extra });

// localStorage for remember50/pending50 under node.
const store = new Map();
beforeAll(() => {
    globalThis.localStorage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
});
afterAll(() => { delete globalThis.localStorage; });

describe("send504 recipient detection", () => {
    let alice;
    beforeAll(async () => { alice = await keys50(root("alice"), domain); });
    it("tells the three address kinds apart", async () => {
        const { ed25519 } = await import("@noble/curves/ed25519");
        const r = root("bob");
        const rid = committedPaymentRid(ed25519.getPublicKey(r.ed25519Seed), r.mlDsaPk);
        expect(recipient504(rid, domain)).toEqual({ kind: "ordinary", address: rid });
        expect(recipient504("  " + rid + "\n", domain).kind).toBe("ordinary");
        const once = stealthRid(rid, domain);
        expect(recipient504(once, domain)).toEqual({ kind: "stealth", address: rid, raw: once });
        expect(recipient504(alice.address, domain)).toEqual({ kind: "anonymous", address: alice.address });
        expect(recipient504("", domain)).toEqual({ kind: "empty" });
        expect(recipient504(undefined, domain)).toEqual({ kind: "empty" });
    });
    it("explains broken or foreign input in plain words", async () => {
        const bad = alice.address.slice(0, 40) + (alice.address[40] === "A" ? "B" : "A") + alice.address.slice(41);
        const z = recipient504(bad, domain);
        expect(z.kind).toBe("invalid");
        expect(z.error).toMatch(/Скопируйте адрес целиком/);
        expect(recipient504(alice.address.slice(0, 100), domain).kind).toBe("invalid");
        expect(recipient504("lrbpq2_abc", domain)).toMatchObject({ kind: "invalid", error: expect.stringMatching(/lrbpq2_ повреждён/) });
        const { ed25519 } = await import("@noble/curves/ed25519");
        const r = root("carol");
        const rid = committedPaymentRid(ed25519.getPublicKey(r.ed25519Seed), r.mlDsaPk);
        const foreign = stealthRid(rid, "cd".repeat(32));
        expect(recipient504(foreign, domain)).toMatchObject({ kind: "invalid", error: expect.stringMatching(/Стелс-RID повреждён/) });
        expect(recipient504("hello", domain)).toMatchObject({ kind: "invalid", error: expect.stringMatching(/lrbz50\./) });
    });
    it("describes what each kind shows publicly", () => {
        expect(visibility504("anonymous", true)).toMatch(/не будут видны/);
        expect(visibility504("ordinary", false)).toMatch(/оба адреса будут видны/);
        expect(visibility504("ordinary", true)).toMatch(/ваш адрес не будет виден, сумма и получатель — будут/);
        expect(visibility504("stealth", false)).toMatch(/видны в блоке/);
        expect(visibility504("empty", false)).toMatch(/lrbpq2_.*lrbz50.*lrbs1_/);
    });
});

describe("send504 amounts and fees", () => {
    it("rounds a top-up up to two significant digits", () => {
        expect(roundUp504(501_566)).toBe(510_000);
        expect(roundUp504(2_001_566)).toBe(2_100_000);
        expect(roundUp504(99)).toBe(99);
        expect(roundUp504(101)).toBe(110);
        expect(roundUp504(510_000)).toBe(510_000);
        expect(roundUp504(0)).toBe(null);
        for (const v of [1, 7, 123, 4567, 98_765, 1_234_567, 9_999_999, 2 ** 40 + 3]) {
            const r = roundUp504(v);
            expect(isRound50(r)).toBe(true);
            expect(r).toBeGreaterThanOrEqual(v);
            expect(r - 10 ** Math.max(0, String(r).length - 2)).toBeLessThan(v); // the smallest round amount above
        }
    });
    it("reads the shielded fee from the network state and refuses to build for another fee", () => {
        expect(fee50({ fee: 783 })).toBe(783);
        expect(fee50({ fee: 7830 })).toBe(7830);
        for (const f of [0, -1, 1.5, "783", null, 2_000_000]) expect(fee50({ fee: f })).toBe(null);
        expect(buildable50({ state: { fee: FEE50 } })).toBe(null);
        expect(buildable50({ state: { fee: 7830 } })).toMatch(/0,00783 LGN.*0,000783 LGN.*обновления кошелька/);
        expect(buildable50({ state: {} })).toMatch(/не сообщила комиссию/);
    });
    it("plans an ordinary payment", () => {
        const p = ordinaryPlan504({ amount: 1_000_000, openBalance: 2_000_000, fee: FEE });
        expect(p).toMatchObject({ ok: true, fromOpen: 1_000_783, fee: { total: FEE } });
        expect(feeLine504(p)).toBe("Комиссия 0,000783 LGN");
        expect(feeParts504(p)).toEqual(["обычный перевод: 0,000783 LGN"]);
        expect(ordinaryPlan504({ amount: 1_000_000, openBalance: 1_000_000, fee: FEE }).ok).toBe(false);
    });
});

describe("send504 anonymous plans", () => {
    const base = { ordinaryFee: FEE, shieldedFee: FEE, openBalance: 10_000_000 };
    it("pays from the anonymous balance in one operation when it can", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(1_999_217)] });
        expect(p).toMatchObject({ ok: true, steps: [{ kind: "transfer" }], topUp: 0, fromOpen: 0,
            fromAnonymous: 500_783, anonymousAfter: 1_498_434, fee: { ordinary: 0, shielded: FEE, total: FEE } });
        expect(operations504(p)).toBe(1);
        expect(feeLine504(p)).toBe("Комиссия 0,000783 LGN");
        const two = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(300_000), note(300_000, { tag: "b" })] });
        expect(two.steps).toEqual([{ kind: "transfer" }]);
        expect(two.anonymousAfter).toBe(600_000 - 500_783);
    });
    it("merges once when the balance is enough but in more than two parts", () => {
        const notes = [note(300_000, { tag: "a" }), note(300_000, { tag: "b" }), note(300_000, { tag: "c" })];
        const p = plan504({ ...base, final: "transfer", amount: 700_000, notes });
        expect(p.steps).toEqual([{ kind: "merge" }, { kind: "transfer" }]);
        expect(p).toMatchObject({ topUp: 0, fromOpen: 0, fee: { ordinary: 0, shielded: 2 * FEE, total: 2 * FEE },
            anonymousAfter: 900_000 - 700_000 - 2 * FEE, fromAnonymous: 700_000 + 2 * FEE });
        expect(feeLine504(p)).toBe("Комиссия 0,001566 LGN (2 операции)");
    });
    it("tops up from the open balance with a round public amount, in one plan", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [] });
        expect(p).toMatchObject({ ok: true, steps: [{ kind: "shield", value: 510_000 }, { kind: "transfer" }], topUp: 510_000,
            fromOpen: 510_783, fromAnonymous: 0, anonymousAfter: 8_434, fee: { ordinary: FEE, shielded: 2 * FEE, total: 3 * FEE } });
        expect(operations504(p)).toBe(3);
        expect(feeLine504(p)).toBe("Комиссия 0,002349 LGN (3 операции)");
        expect(feeParts504(p)).toEqual([
            "перевод 0,51 LGN с открытого баланса в анонимный пул: 0,000783 LGN",
            "зачисление на анонимный баланс: 0,000783 LGN",
            "анонимный перевод: 0,000783 LGN",
        ]);
        // paired with the largest anonymous part: only the shortfall is topped up
        const q = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(300_000)] });
        // mixed funding (review #8): both balances pay a share, and the shares add up to amount + fees
        expect(q).toMatchObject({ fromOpen: 210_783, fromAnonymous: 291_566 });
        expect(q.fromOpen + q.fromAnonymous).toBe(q.amount + q.fee.total);
        expect(q.steps[0]).toEqual({ kind: "shield", value: 210_000 });
        expect(q.anonymousAfter).toBe(300_000 + 210_000 - 500_000 - 2 * FEE);
    });
    it("falls back to the exact top-up when the round one does not fit, and refuses when nothing fits", () => {
        const exact = 500_000 + 2 * FEE;
        const p = plan504({ ...base, openBalance: exact + FEE, final: "transfer", amount: 500_000, notes: [] });
        expect(p.steps[0]).toEqual({ kind: "shield", value: exact });
        expect(p.anonymousAfter).toBe(0);
        const no = plan504({ ...base, openBalance: exact + FEE - 1, final: "transfer", amount: 500_000, notes: [] });
        expect(no).toMatchObject({ ok: false, reason: "open" });
        expect(no.message).toMatch(/Не хватает средств/);
        expect(plan504({ ...base, final: "transfer", amount: 0, notes: [] })).toMatchObject({ ok: false, reason: "amount" });
        expect(plan504({ ...base, openBalance: null, final: "transfer", amount: 5, notes: [] })).toMatchObject({ ok: false, reason: "open-unknown" });
        // the open balance is not needed when the anonymous balance is enough
        expect(plan504({ ...base, openBalance: null, final: "transfer", amount: 5, notes: [note(1000)] }).ok).toBe(true);
        expect(plan504({ ...base, shieldedFee: null, final: "transfer", amount: 5, notes: [] })).toMatchObject({ ok: false, reason: "fee" });
    });
    it("follows a changed network fee (LRB51 plans 10x) without code changes", () => {
        const f = 7830;
        const direct = plan504({ ...base, shieldedFee: f, final: "transfer", amount: 500_000, notes: [note(1_000_000)] });
        expect(direct.fee.total).toBe(f);
        expect(direct.fromAnonymous).toBe(500_000 + f);
        const top = plan504({ ...base, shieldedFee: f, final: "unshield", amount: 500_000, notes: [] });
        expect(top.fee).toEqual({ ordinary: FEE, shielded: 2 * f, total: FEE + 2 * f });
        expect(top.steps[0].value).toBe(roundUp504(500_000 + 2 * f));
        expect(feeLine504(top)).toBe("Комиссия 0,016443 LGN (3 операции)");
        expect(anonymousMax504([note(100_000), note(50_000, { tag: "x" }), note(10)], f)).toBe(150_000 - f);
    });
    it("plans a withdrawal to an ordinary address the same way", () => {
        const p = plan504({ ...base, final: "unshield", amount: 200_000, notes: [note(500_000)] });
        expect(p.steps).toEqual([{ kind: "unshield" }]);
        expect(feeParts504(p)).toEqual(["перевод из анонимного пула на обычный адрес: 0,000783 LGN"]);
    });
    it("leaves parts out that a kept operation already spends", () => {
        store.clear();
        store.set("logos-shielded50-pending", JSON.stringify([{ domain, op: { nf: ["nf1000000", "x"] }, kind: "transfer", at: 1 }]));
        const view = { notes: [note(1_000_000), note(400_000)], balance: 1_400_000 };
        const usable = usable504(view, reserved504(domain));
        expect(usable.balance).toBe(400_000);
        expect(usable.notes.find(n => n.value === 1_000_000)).toMatchObject({ spent: true, reserved: true });
        store.clear();
    });
});

describe("send504 privacy lines", () => {
    const big = { ops: MIN_OPS50 + 1, fee: FEE };
    const base = { ordinaryFee: FEE, shieldedFee: FEE, openBalance: 10_000_000 };
    it("says nothing extra for an anonymous transfer from the anonymous balance in a large pool", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(2_000_000)] });
        expect(privacy504(p, { state: big })).toEqual({ line: null, details: [], linkable: false,
            visible: "Сумма, отправитель и получатель не будут видны в блокчейне." });
    });
    it("mentions a small pool only under 'подробнее', with correct plurals", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(2_000_000)] });
        const r = privacy504(p, { state: { ops: 3, fee: FEE } });
        expect(r.line).toBe(null);
        expect(r.details.join(" ")).toMatch(/пока 3 операции\./);
    });
    it("flags a top-up followed by the transfer as linkable by time and offers the delay", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [] });
        const now = privacy504(p, { state: big });
        expect(now.linkable).toBe(true);
        expect(now.line).toBe("Пополнение видно всем: перевод сразу после него можно связать с вами по времени.");
        expect(now.details.join(" ")).toMatch(/заранее/);
        const later = privacy504(p, { state: big, delay: true });
        expect(later.linkable).toBe(false);
        expect(later.line).toMatch(/1–15 минут/);
        // the round top-up of 0,51 LGN raises no amount warning; an exact one does
        expect(now.details.join(" ")).not.toMatch(/Сумма пополнения/);
        const exact = plan504({ ...base, openBalance: 501_566 + FEE, final: "transfer", amount: 500_000, notes: [] });
        expect(privacy504(exact, { state: big }).details.join(" ")).toMatch(/Сумма пополнения 0,501566 LGN видна всем/);
    });
    it("says plainly that a withdrawal shows amount and recipient, with the v50.3 checks under 'подробнее'", () => {
        const p = plan504({ ...base, final: "unshield", amount: 123_457, notes: [note(500_000, { height: 995 })] });
        const r = privacy504(p, { state: big, height: 1000, notes: [note(500_000, { height: 995 })], recipient: "lrbpq2_x", mainAddress: "lrbpq2_me" });
        // the form already says it in the recipient line: one sentence for the dialog, no extra warning line
        expect(r.line).toBe(null);
        expect(r.visible).toBe("Сумма и получатель будут видны всем, ваш адрес — нет.");
        const withTopUp = privacy504(plan504({ ...base, final: "unshield", amount: 200_000, notes: [] }), { state: big });
        expect(withTopUp).toMatchObject({ linkable: true, visible: "Сумма и получатель будут видны всем, ваш адрес — нет.",
            line: "Пополнение видно всем: перевод сразу после него можно связать с вами по времени." });
        const text = r.details.join(" ");
        expect(text).toMatch(/необычная/);
        expect(text).toMatch(/5 блоков назад/);
        expect(text).not.toMatch(/Адрес получателя виден всем/);
        const own = privacy504(p, { state: big, height: 1000, notes: [note(500_000, { height: 995 })], recipient: "lrbpq2_me", mainAddress: "lrbpq2_me" });
        expect(own.details.join(" ")).toMatch(/основной адрес/);
    });
    it("formats amounts with a decimal comma", () => {
        expect(lgn(510_000)).toBe("0,51 LGN");
        expect(lgn(2_000_000)).toBe("2 LGN");
        expect(lgn(783)).toBe("0,000783 LGN");
    });
});

describe("send504 checks before confirmation (review #3, #5, #11)", () => {
    const target = { kind: "ordinary", address: "lrbpq2_other" };
    const plan = { ok: true };
    it("refuses a recipient that differs from the selected verified contact", () => {
        const e = anonymousCheck504({ target, fromRid: "lrbpq2_me", amount: 5, plan, contactSelected: true,
            contactError: "Адрес отличается от полного адреса сохранённого контакта." });
        expect(e).toMatch(/отличается от полного адреса сохранённого контакта\. Снимите выбор контакта/);
        expect(anonymousCheck504({ target, fromRid: "lrbpq2_me", amount: 5, plan, contactSelected: true, contactError: null })).toBe(null);
    });
    it("refuses a new anonymous payment while an earlier one has an unknown outcome", () => {
        expect(anonymousCheck504({ target, fromRid: "lrbpq2_me", amount: 5, plan, unresolved: 1 })).toMatch(/не заплатить дважды/);
    });
    it("reads the open balance again only after a public deposit was sent", () => {
        expect(refreshAfterJob504({ running: false, done: {}, depositSent: false })).toBe(false);
        expect(refreshAfterJob504({ running: false, error: "x", depositSent: false })).toBe(false);
        expect(refreshAfterJob504({ running: true, depositSent: true })).toBe(false);
        expect(refreshAfterJob504({ running: false, done: {}, depositSent: true })).toBe(true);
        // review 2 #11: right after the top-up step, before the delay of the anonymous step
        expect(refreshAfterJob504({ running: true, depositSent: true, topUpDone: true })).toBe(true);
        expect(refreshAfterJob504({ running: true, depositSent: false, topUpDone: true })).toBe(false);
    });
    it("compares plans by what they move", () => {
        const base = { ordinaryFee: FEE, shieldedFee: FEE, openBalance: 10_000_000, final: "transfer", amount: 500_000 };
        expect(same504(plan504({ ...base, notes: [] }), plan504({ ...base, notes: [] }))).toBe(true);
        expect(same504(plan504({ ...base, notes: [] }), plan504({ ...base, notes: [note(300_000)] }))).toBe(false);
        expect(same504(plan504({ ...base, notes: [note(900_000)] }), plan504({ ...base, notes: [note(900_000), note(5)] }))).toBe(true);
        // review 2 #12: another part chosen (e.g. a newly received exact-value part) is a different plan
        const old = plan504({ ...base, notes: [note(1_000_000)] }), fresh = plan504({ ...base, notes: [note(1_000_000), note(500_783)] });
        expect(old.spends).toEqual(["nf1000000"]);
        expect(fresh.spends).toEqual(["nf500783"]);
        expect(same504(old, fresh)).toBe(false);
        expect(changed504(old, fresh)).toMatch(/другие его части/);
    });
    it("tells a retry of a kept shield what to do about its deposit (review #7)", () => {
        const r = { kind: "shield", op: { pub_in: 510_000 } };
        expect(depositAction504(r, { status: "queued", deposit_balance: "0" })).toBe("pay");
        expect(depositAction504({ ...r, depositTx: "ab" }, { status: "queued", deposit_balance: "0" })).toBe("wait");
        expect(depositAction504(r, { status: "queued", deposit_balance: "510000" })).toBe("none");
        expect(depositAction504(r, { status: "spent" })).toBe("none");
        // review 2 #4: a v50.3 record may have been paid: never "pay" on the absence of depositTx alone
        expect(depositAction504({ ...r, legacy: true }, { status: "queued", deposit_balance: "0" })).toBe("unknown");
    });
    it("never pays more than the confirmed deposit (review 2 #1)", () => {
        const op = { pub_in: 510_000 };
        expect(due504(op, { deposit_balance: "0" })).toBe(510_000n);
        expect(due504(op, { deposit_balance: "10000" })).toBe(500_000n);
        expect(due504(op, { deposit_balance: "900000" })).toBe(0n);
        expect(due504(op, {})).toBe(510_000n);   // no balance reported: at most the confirmed amount
        for (const bad of ["-100000", "1e5", "", " 1", -1, 1.5, "18446744073709551616", {}])
            expect(() => due504(op, { deposit_balance: bad }), String(bad)).toThrow(/неверный баланс депозита/);
        expect(() => depositAction504({ kind: "shield", op }, { status: "queued", deposit_balance: "-100000" })).toThrow(/неверный баланс/);
    });
});

// In-memory node: leaves and nullifiers as stored by the node; a shield waits for its public deposit.
// mode: "ok" | "refuse" (422 for non-shield ops) | "lose" (included, but the answer is lost) | "busy" (503, not included).
function lab(fee = FEE50) {
    const leaves = [], nfs = new Map(), queued = new Map(), posts = [], replies = [];
    let height = 10;
    const node = { mode: "ok", hook: null, leavesFail: false, balanceReads: 0 };
    // appends a (verified) operation to the tree at once
    const append = op => {
        if (op.nf.some(n => nfs.has(n))) throw Object.assign(new Error("spent"), { status: 409, body: { status: "spent" } });
        height++;
        for (const n of op.nf) nfs.set(n, height);
        for (let j = 0; j < 2; j++) leaves.push({ index: leaves.length, cm: op.cm[j], enc: op.enc[j], nf: op.nf, j, height });
    };
    const include = async op => {
        const v = await call50(7, { network: domain, op });
        if (!v.ok) throw Object.assign(new Error(v.reason), { status: 422, body: { status: "invalid", reason: v.reason } });
        append(op);
        return v;
    };
    const chain = {
        async shieldedState() {
            const { root } = await call50(5, { leaves: leaves.map(l => l.cm) });
            return { enabled: true, count: leaves.length, root, fee, ops: Math.floor(leaves.length / 2) };
        },
        async shieldedLeaves(from, limit) {
            if (node.leavesFail) throw Object.assign(new Error("connection reset"), { status: undefined });
            return { from, leaves: leaves.slice(from, from + limit) };
        },
        async shieldedNullifier(nf) { return { spent: nfs.get(nf) ?? null }; },
        async balance() { node.balanceReads++; return { balance: "0" }; },
        async shieldedSubmit(op) {
            posts.push(op);
            if (node.hook) await node.hook(op);
            const v = await call50(7, { network: domain, op });
            if (!v.ok) throw Object.assign(new Error(v.reason), { status: 422, body: { status: "invalid", reason: v.reason } });
            if (v.kind === "shield") {
                queued.set(v.deposit, op);
                replies.push({ status: "queued", deposit: v.deposit, deposit_balance: "0", kind: "shield" });
                return replies.at(-1);
            }
            if (node.mode === "refuse") throw Object.assign(new Error("invalid"), { status: 422, body: { status: "invalid", reason: "anchor" } });
            if (node.mode === "busy") throw Object.assign(new Error("busy"), { status: 503, body: { status: "busy" } });
            await include(op);
            if (node.mode === "lose") throw new TypeError("Failed to fetch");
            return { status: "queued", deposit: null, kind: v.kind };
        },
    };
    // pays a queued shield's deposit; "lose" pays it but loses the answer; "fail" fails before dispatch
    const pay = async (deposit, amount, { onDispatch } = {}) => {
        if (node.payMode === "fail") throw new Error("Недостаточно средств с учётом комиссии.");
        const op = queued.get(deposit);
        if (!op || BigInt(op.pub_in) !== amount) throw new Error("wrong deposit");
        onDispatch?.("ab".repeat(32));
        queued.delete(deposit);
        await include(op);
        if (node.payMode === "lose") throw new Error("Failed to fetch");
        return "txid";
    };
    return Object.assign(node, { chain, pay, posts, replies, leaves, include, append });
}

const fast = { settleOptions: { everyMs: 5 }, unknownWaitMs: 400 };
const planFor = (view, extra) => plan504({ final: "transfer", amount: 300_000, notes: view.notes, openBalance: 5_000_000,
    ordinaryFee: FEE, shieldedFee: view.fee, ...extra });
// Gives `keys` one anonymous part of `value - fee` on the node (shield + deposit), outside the executor.
async function fund(node, keys, value) {
    const v = await scan50(node.chain, keys);
    const b = await prepareShield50(keys, v, value);
    await node.include(b.op);
    return scan50(node.chain, keys);
}

describe("send504 executor against the node's statement code (real proofs)", () => {
    let alice, bob, carolRid, A;
    beforeAll(async () => {
        alice = await keys50(root("alice"), domain); bob = await keys50(root("bob"), domain);
        A = scope504(alice);
        const { ed25519 } = await import("@noble/curves/ed25519");
        const r = root("carol");
        carolRid = committedPaymentRid(ed25519.getPublicKey(r.ed25519Seed), r.mlDsaPk);
    });

    it("tops up and transfers with one plan; the random delay comes before the transfer is built", async () => {
        store.clear();
        const node = lab();
        const view = await scan50(node.chain, alice);
        expect(view.fee).toBe(FEE50);
        const plan = planFor(view);
        expect(plan.steps).toEqual([{ kind: "shield", value: 310_000 }, { kind: "transfer" }]);
        const paid = [], progress = [], deposits = [];
        let rootAtDelay = null;
        const r = await run504({ chain: node.chain, keys: alice, plan, to: bob.address, memo: "за чай", delay: true, delayMs: () => 1200,
            pay: async (d, a, o) => { paid.push([d, a]); return node.pay(d, a, o); }, onDeposit: id => deposits.push(id),
            onProgress: p => { progress.push(p); if (!rootAtDelay && p.text.includes("случайная задержка")) rootAtDelay = node.posts.length; },
            ...fast });
        expect(r.heights.length).toBe(2);
        expect(r.heights[1]).toBeGreaterThan(r.heights[0]);
        expect(paid).toEqual([[node.replies[0].deposit, 310_000n]]);
        expect(deposits).toEqual(["ab".repeat(32)]);
        expect(node.posts.length).toBe(2);
        // nothing of the transfer existed when the delay started (it is built after the delay)
        expect(rootAtDelay).toBe(1);
        const texts = progress.map(p => p.text);
        expect(texts[0]).toMatch(/^Шаг 1 из 2: /);
        expect(texts.some(t => t.startsWith("Шаг 1 из 2: переводим 0,31 LGN с открытого баланса"))).toBe(true);
        const delayAt = texts.findIndex(t => /^Шаг 2 из 2: случайная задержка: операция будет подготовлена и отправлена через \d+ с\./.test(t));
        expect(delayAt).toBeGreaterThan(0);
        expect(texts.slice(0, delayAt).some(t => t.includes("ждём включения пополнения"))).toBe(true);
        expect(texts.slice(delayAt).findIndex(t => t.includes("готовим анонимный перевод"))).toBeGreaterThan(0);
        expect(r.view.balance).toBe(plan.anonymousAfter);
        const vb = await scan50(node.chain, bob);
        expect(vb.balance).toBe(300_000);
        expect(vb.notes[0].memo).toBe("за чай");
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("builds the delayed operation on the pool as it is after the delay (review #4)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const other = await prepareShield50(bob, await scan50(node.chain, bob), 200_000);
        expect((await call50(7, { network: domain, op: other.op })).ok).toBe(true);
        const before = (await node.chain.shieldedState()).root;
        let pushed = false;
        await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, delay: true, delayMs: () => 600,
            onProgress: p => { if (!pushed && p.text.includes("случайная задержка")) { pushed = true; node.append(other.op); } }, ...fast });
        expect(pushed).toBe(true);
        const after = (await node.chain.shieldedState()).root;
        const sent = node.posts.at(-1);
        expect(sent.anchor).not.toBe(before);
        expect(node.leaves.some(l => l.cm === other.op.cm[0])).toBe(true);
        // the transfer's anchor is the root that includes the operation added during the delay
        const { root: withOther } = await call50(5, { leaves: node.leaves.slice(0, -2).map(l => l.cm) });
        expect(sent.anchor).toBe(withOther);
        expect(after).not.toBe(withOther);
    }, 180_000);

    it("stops without sending when the wallet locks during the final delay (review #9)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        let live = true;
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, delay: true,
            delayMs: () => 1500, stillCurrent: () => live,
            onProgress: p => { if (p.text.includes("случайная задержка")) setTimeout(() => { live = false; }, 1100); }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/Сеанс изменился/) });
        expect(node.posts.length).toBe(0);
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("says the top-up is done and the transfer was not sent when the node refuses it", async () => {
        store.clear();
        const node = lab();
        const view = await scan50(node.chain, alice);
        const plan = planFor(view, { amount: 100_000 });
        expect(plan.steps[0]).toEqual({ kind: "shield", value: 110_000 });
        node.mode = "refuse";
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent",
                message: expect.stringMatching(/^Пополнение выполнено: 0,109217 LGN теперь на анонимном балансе\. Перевод не отправлен: Узел не принял операцию: anchor\. Средства не списаны\. Его можно отправить заново\.$/) });
        expect((await scan50(node.chain, alice)).balance).toBe(110_000 - FEE50);
        expect(pending50(A)).toEqual([]);   // a refused operation is never included: its parts are free again
    }, 180_000);

    it("reports success when the answer to an included transfer is lost (review #1)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "lose";
        const r = await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast });
        expect(r.heights.length).toBe(1);
        expect((await scan50(node.chain, bob)).balance).toBe(300_000);
        expect(node.posts.length).toBe(1);
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("reports success when the answer to a paid deposit is lost (review #1)", async () => {
        store.clear();
        const node = lab();
        node.payMode = "lose";
        const r = await run504({ chain: node.chain, keys: alice, plan: planFor(await scan50(node.chain, alice)), to: bob.address,
            pay: node.pay, ...fast });
        expect(r.heights.length).toBe(2);
        expect((await scan50(node.chain, bob)).balance).toBe(300_000);
    }, 180_000);

    it("keeps an unknown outcome unknown: no success, no 'send again', parts stay reserved (review #1)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "busy";
        const e = await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }).catch(x => x);
        expect(e.outcome).toBe("unknown");
        expect(e.message).toMatch(/Не отправляйте перевод заново/);
        expect(unresolved504(A).length).toBe(1);
        expect(spendable504(view, A).balance).toBe(0);
        expect(anonymousCheck504({ target: { kind: "anonymous" }, amount: 5, plan: { ok: true }, unresolved: unresolved504(A).length }))
            .toMatch(/не заплатить дважды/);
    }, 180_000);

    it("reports a conflict, not success, when another operation spends the same part (review #2)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const rival = await prepareUnshield50(alice, view, view.notes, carolRid, 100_000);
        node.hook = async op => { if (op.pub_in === 0 && op.nf[0] === rival.op.nf[0] && op !== rival.op) { node.hook = null; await node.include(rival.op); } };
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "conflict", message: expect.stringMatching(/потрачены другой операцией/) });
        expect((await scan50(node.chain, bob)).balance).toBe(0);
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("re-plans from a fresh scan and moves nothing when the balance changed (review #6)", async () => {
        store.clear();
        const node = lab();
        // confirmed with an anonymous part that is gone now: would need a top-up instead
        const ghost = planFor({ notes: [note(1_000_000)], fee: FEE50 });
        await expect(run504({ chain: node.chain, keys: alice, plan: ghost, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/изменился после подтверждения: теперь пополнение 0,31 LGN.*Ничего не отправлено/) });
        // confirmed with a top-up, but a part arrived meanwhile: no public deposit is made
        const topUp = planFor({ notes: [], fee: FEE50 });
        await fund(node, alice, 1_000_000);
        await expect(run504({ chain: node.chain, keys: alice, plan: topUp, to: bob.address, pay: async () => { throw new Error("paid"); }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/теперь без пополнения/) });
        expect(node.posts.length).toBe(0);
    }, 180_000);

    it("keeps the record of an unfunded top-up and does not pay twice on retry (review #7)", async () => {
        store.clear();
        const node = lab();
        node.payMode = "fail";
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(await scan50(node.chain, alice)), to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/^Пополнение не оплачено: .*Средства не списаны\.$/) });
        const [kept] = pending50(A);
        expect(kept).toMatchObject({ kind: "shield", sent: true });
        expect(kept.depositTx).toBeUndefined();
        expect(unresolved504(A)).toEqual([]);   // an unfunded shield cannot be included: it blocks nothing
        expect(depositAction504(kept, node.replies[0])).toBe("pay");
        mark50(A, kept.op.nf[0], { depositTx: "cd".repeat(32) });
        expect(depositAction504(pending50(A)[0], node.replies[0])).toBe("wait");
    }, 180_000);

    it("marks the balance stale and keeps spent parts excluded when the final scan fails (review #10)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.hook = async () => { node.leavesFail = true; };   // the scan before building works, the one after inclusion fails
        const e = await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }).catch(x => x);
        expect(e).toMatchObject({ outcome: "unknown", stale: true });
        expect(spendable504(view, A).balance).toBe(0);
        node.leavesFail = false;
        const fresh = await scan50(node.chain, alice);
        const r = reconcile504(A, fresh);
        expect(r.done.length).toBe(1);
        expect(pending50(A)).toEqual([]);
        expect(fresh.balance).toBe(1_000_000 - FEE50 - 300_000 - FEE50);
    }, 180_000);

    it("leaves kept parts out on both screens and reconciles kept operations with the chain (review #2)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const merge = await prepareTransfer50(alice, view, view.notes, bob.address, 100_000);
        remember50(A, merge, { sent: true });
        expect(spendable504(view, A).balance).toBe(0);
        expect(spendable504(view, A).notes.find(n => n.value > 0)).toMatchObject({ spent: true, reserved: true });
        expect(status50(view, merge.op).state).toBe("absent");
        const rival = await prepareUnshield50(alice, view, view.notes, carolRid, 100_000);
        await node.include(rival.op);
        const after = await scan50(node.chain, alice);
        expect(status50(after, merge.op).state).toBe("conflict");
        expect(status50(after, rival.op)).toMatchObject({ state: "included" });
        expect(reconcile504(A, after).conflicts.length).toBe(1);
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("refuses a negative deposit balance from the node and pays nothing (review 2 #1)", async () => {
        store.clear();
        const node = lab();
        const real = node.chain.shieldedSubmit;
        node.chain.shieldedSubmit = async op => { const r = await real(op); return r.deposit ? { ...r, deposit_balance: "-100000" } : r; };
        let paid = 0;
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(await scan50(node.chain, alice)), to: bob.address,
            pay: async () => { paid++; }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/неверный баланс депозита/) });
        expect(paid).toBe(0);
    }, 180_000);

    it("keeps kept operations per wallet: another wallet neither sees, adopts nor pays them (review 2 #2)", async () => {
        store.clear();
        const node = lab();
        const B = scope504(bob);
        expect(A).not.toBe(B);
        const shield = await prepareShield50(alice, await scan50(node.chain, alice), 200_000);
        const other = await prepareShield50(bob, await scan50(node.chain, bob), 300_000);
        remember50(A, shield, { sent: true });
        remember50(B, other, { sent: true });
        expect(pending50(A).map(p => p.op.nf[0])).toEqual([shield.op.nf[0]]);   // writing B's record kept A's
        expect(pending50(B).map(p => p.op.nf[0])).toEqual([other.op.nf[0]]);
        // a v50.3 record (network only) of alice: bob's keys do not open it, alice's do
        forget50(A, shield.op.nf[0]);
        remember50(domain, shield);
        await adopt504(bob);
        expect(pending50(B).length).toBe(1);
        expect(pending50(domain).length).toBe(1);
        await adopt504(alice);
        expect(pending50(domain)).toEqual([]);
        expect(pending50(A)[0]).toMatchObject({ legacy: true, kind: "shield" });
        expect(await payDeposit504({ scope: B, nf: shield.op.nf[0], due: 200_000n, pay: async () => { throw new Error("paid"); } }))
            .toEqual({ state: "gone" });
    }, 180_000);

    it("pays one deposit once when two tabs confirm at the same time (review 2 #3)", async () => {
        store.clear();
        const node = lab();
        const shield = await prepareShield50(alice, await scan50(node.chain, alice), 200_000);
        remember50(A, shield, { sent: true });
        const pays = [];
        const pay = async (deposit, amount, { onDispatch }) => { pays.push(amount); onDispatch("ef".repeat(32)); return "ef".repeat(32); };
        const tabs = await Promise.all([1, 2, 3].map(() => payDeposit504({ scope: A, nf: shield.op.nf[0], due: 200_000n, pay })));
        expect(pays).toEqual([200_000n]);
        expect(tabs.map(t => t.state).sort()).toEqual(["busy", "busy", "sent"]);
        expect(pending50(A)[0].depositTx).toBe("ef".repeat(32));
        expect(await payDeposit504({ scope: A, nf: shield.op.nf[0], due: 200_000n, pay })).toMatchObject({ state: "wait" });
        expect(pays.length).toBe(1);
    }, 180_000);

    it("frees the next deposit attempt only after a certain refusal (review 2 #9)", async () => {
        store.clear();
        const node = lab();
        const shield = await prepareShield50(alice, await scan50(node.chain, alice), 200_000);
        remember50(A, shield, { sent: true });
        const nf = shield.op.nf[0];
        const refuse = async (d, a, { onDispatch }) => { onDispatch("aa".repeat(32)); throw Object.assign(new Error("Перевод отклонён."), { refused: true }); };
        await expect(payDeposit504({ scope: A, nf, due: 200_000n, pay: refuse })).rejects.toMatchObject({ outcome: "not-sent" });
        expect(pending50(A)[0].depositTx).toBe(null);
        expect(depositAction504(pending50(A)[0], { status: "queued", deposit_balance: "0" })).toBe("pay");
        const lost = async (d, a, { onDispatch }) => { onDispatch("bb".repeat(32)); throw new Error("Failed to fetch"); };
        await expect(payDeposit504({ scope: A, nf, due: 200_000n, pay: lost })).rejects.toMatchObject({ outcome: "unknown" });
        expect(depositAction504(pending50(A)[0], { status: "queued", deposit_balance: "0" })).toBe("wait");
        expect(unresolved504(A)).toEqual([]);   // a top-up never blocks anonymous sends
    }, 180_000);

    it("treats a v50.3 transfer as unresolved on both screens (review 2 #4, #6)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 2_000_000);
        await fund(node, alice, 2_000_000);
        const v = await scan50(node.chain, alice);
        const old = await prepareUnshield50(alice, v, v.notes, carolRid, 100_000);
        remember50(domain, old);   // v50.3 format: no owner, no dispatch state
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: UNRESOLVED504 });
        expect(pending50(A)[0]).toMatchObject({ legacy: true });
        expect(unresolved504(A).length).toBe(1);
        // the Shielded screen path: another note would be enough, but no second withdrawal is built
        await expect(one504({ chain: node.chain, keys: alice, kind: "unshield", build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000), ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: UNRESOLVED504 });
        expect(node.posts.length).toBe(0);
        // once the chain shows it, it is done and the guard opens
        await node.include(old.op);
        const r = reconcile504(A, await scan50(node.chain, alice));
        expect(r.done.map(p => p.legacy)).toEqual([true]);
        expect(unresolved504(A)).toEqual([]);
    }, 180_000);

    it("settles a job whose answer was lost when a later scan shows the operation (review 2 #5)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "busy";
        const plan = planFor(view);
        let job = { running: true, of: 1, plan, heights: [], await: null };
        const e = await run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast,
            onSent: ({ step, kind, op }) => { job = { ...job, await: { step, kind, op: { nf: op.nf, cm: op.cm } } }; } }).catch(x => x);
        job = { ...job, running: false, outcome: e.outcome, error: e.message };
        expect(job.outcome).toBe("unknown");
        expect(settleJob504(job, await scan50(node.chain, alice))).toBe(job);      // not in the chain yet: still unknown
        await node.include(node.posts.at(-1));                                      // late inclusion
        const later = await scan50(node.chain, alice);
        const settled = settleJob504(job, later);
        expect(settled).toMatchObject({ outcome: "done", error: "", done: { heights: [later.ops.get(node.posts.at(-1).nf[0]).height] } });
        expect(reconcile504(A, later).done.length).toBe(1);
        expect(unresolved504(A)).toEqual([]);
        // an intermediate top-up found later: the transfer is reported as not sent; a conflict as not done
        const mid = settleJob504({ ...job, of: 2, plan: { topUp: 310_000, shieldedFee: FEE50 } }, later);
        expect(mid).toMatchObject({ outcome: "not-sent" });
        expect(mid.error).toMatch(/^Пополнение выполнено \(блок \d+\): 0,309217 LGN на анонимном балансе\. Перевод не отправлен/);
        const conflict = settleJob504({ ...job, await: { ...job.await, op: { nf: job.await.op.nf, cm: ["00".repeat(32), "11".repeat(32)] } } }, later);
        expect(conflict).toMatchObject({ outcome: "conflict" });
    }, 180_000);

    it("returns the verified view, so no second scan is needed after success (review 2 #7)", async () => {
        store.clear();
        const node = lab();
        await fund(node, alice, 1_000_000);
        const r = await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast,
            build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) });
        node.leavesFail = true;   // a later refresh would fail: the result does not depend on it
        expect(status50(r.view, r.built.op).state).toBe("included");
        expect(r.view.balance).toBe(1_000_000 - FEE50 - 100_000 - FEE50);
        expect(pending50(A)).toEqual([]);
    }, 180_000);

    it("records a fresh exit account when its withdrawal is found included later (review 2 #8)", async () => {
        store.clear();
        const node = lab();
        await fund(node, alice, 1_000_000);
        node.mode = "busy";
        const exit = { domain, index: 6, number: 6, address: carolRid, amount: 100_000 };
        await expect(one504({ chain: node.chain, keys: alice, kind: "unshield", extra: { exit }, ...fast,
            build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })).rejects.toMatchObject({ outcome: "unknown" });
        expect(pending50(A)[0].exit).toEqual(exit);
        expect(exits50(domain)).toEqual([]);
        await node.include(node.posts.at(-1));
        reconcile504(A, await scan50(node.chain, alice));
        expect(exits50(domain)).toEqual([expect.objectContaining({ index: 6, address: carolRid, amount: 100_000, height: expect.any(Number) })]);
    }, 180_000);

    it("does not resubmit after the wallet locks during settlement (review 2 #10)", async () => {
        let live = true, now = 0, submits = 0;
        const spy = vi.spyOn(Date, "now").mockImplementation(() => now);
        try {
            const chain = {
                async shieldedNullifier() { now += 130_000; live = false; return { spent: null }; },
                async shieldedSubmit() { submits++; return { status: "queued", deposit: null }; },
            };
            await expect(settle50(chain, { op: { nf: ["aa".repeat(32), "bb".repeat(32)] } }, { stillCurrent: () => live, everyMs: 1 }))
                .rejects.toThrow(/Сеанс изменился/);
            expect(submits).toBe(0);
        } finally { spy.mockRestore(); }
    });

    it("asks again when the confirmed payment would now spend another part (review 2 #12)", async () => {
        store.clear();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const plan = planFor(view);
        expect(plan.spends.length).toBe(1);
        await fund(node, alice, 400_000);   // a newer part that is just enough: the fresh choice differs
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/другие его части.*Ничего не отправлено/) });
        expect(node.posts.length).toBe(0);
    }, 180_000);

    it("keeps a stale balance hidden while its refresh runs (review 2 #13)", async () => {
        store.clear();
        const { anonSnapshot504 } = await import("../src/ui/anon504.js");
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const base = { session: {}, chain: {}, keys: alice, view, error: "connection reset", conn: null, job: null };
        expect(anonSnapshot504({ ...base, status: "ready", stale: false }).balance).toBe(view.balance);
        for (const status of ["stale", "refreshing", "ready"])
            expect(anonSnapshot504({ ...base, status, stale: true })).toMatchObject({ status: "stale", view: null, balance: null });
    }, 60_000);

    it("reads a pool with another fee, shows it, and builds nothing for it", async () => {
        const node = lab(7830);
        const view = await scan50(node.chain, alice);
        expect(view.fee).toBe(7830);
        expect(buildable50(view)).toMatch(/0,00783 LGN/);
        await expect(prepareShield50(alice, view, 1_000_000)).rejects.toThrow(/обновления кошелька/);
        await expect(prepareTransfer50(alice, view, [], bob.address, 5)).rejects.toThrow(/обновления кошелька/);
        expect(PREFIX50).toBe("lrbz50.");
    }, 60_000);
});
