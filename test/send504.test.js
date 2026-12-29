// Testnet D v50.4: one Send screen — recipient detection, fee totals, payment planning, what a payment reveals,
// and the one-step top-up + anonymous transfer against the node's own statement code (WASM, real proofs).
import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { sha512 } from "@noble/hashes/sha2";
import * as sig from "../src/crypto/ml_dsa.js";
import { committedPaymentRid } from "../src/tx.js";
import { stealthRid } from "../src/once44.js";
import {
    keys50, scan50, call50, fee50, buildable50, prepareShield50, prepareTransfer50, FEE50, PREFIX50,
    prepareUnshield50, status50, settle50, prepareMerge50,
} from "../src/shielded50.js";
import {
    remember504, mark504, archived504, KEEP504, clear504, load504, LEGACY_KEY50, legacyState504, legacyHash504, markLegacy504,
} from "../src/store504.js";
import { isRound50, MIN_OPS50 } from "../src/privacy50.js";
import {
    confirmedFunding504, recipient504, roundUp504, plan504, ordinaryPlan504, feeLine504, feeParts504, operations504, privacy504,
    visibility504, anonymousMax504, lgn, anonymousCheck504, refreshAfterJob504, same504, changed504,
} from "../src/send504.js";
import {
    run504, one504, retry504, reserved504, usable504, unresolved504, reconcile504, spendable504, scope504, guard504,
    due504, reserveDeposit504, settleJob504, terminal504, migrateExits504, expiresAt504, EXPIRY504, selection504,
    pending504, scan504, legacy504, owner504, outstanding504, OUTSTANDING504, conflict504, markConflict504, resubmitLegacy504,
    legacyShieldMine504,
} from "../src/anon504_run.js";
import { poolDisclosure50, exits50, keepExit50, recoverExits50, EXIT_CAP50, RECOVERY_GAP50, exitWarnings50 } from "../src/privacy50.js";
import { acquire504, reset504, write504, OTHER_TAB504 } from "../src/anon504_lock.js";

const domain = "ab".repeat(32);
const FEE = 783;
const enc = s => new TextEncoder().encode(s);
const root = tag => {
    const seed = sha512(enc("seed " + tag)).slice(0, 32);
    const pair = sig.keygen(sha512(enc("ml " + tag)).slice(0, 32));
    return { ed25519Seed: seed, mlDsaSk: pair.secretKey, mlDsaPk: pair.publicKey };
};
const note = (value, extra = {}) => ({ value, spent: false, height: 1, nf: "nf" + value + (extra.tag ?? ""), ...extra });

// A LockManager like navigator.locks (exclusive, ifAvailable), shared by the "tabs" of one browser profile.
function lockManager() {
    const held = new Set();
    return { held, request(name, opts, cb) {
        if (held.has(name)) return Promise.resolve(cb(null));
        held.add(name);
        return Promise.resolve(cb({ name }));
    } };
}
const browser = lockManager();

// localStorage under node: v50.3 records (read-only for v50.4) and the exit list; v50.4 keeps its own in IndexedDB.
const store = new Map();
const wipe = async () => { store.clear(); await clear504(); };
// What a v50.3 tab does when it keeps an operation (84762e13 remember50): only its network's records, the last six.
const v503keep = (net, built, at = Date.now()) => {
    const list = JSON.parse(store.get(LEGACY_KEY50) || "[]").filter(p => p?.domain === net && p.op.nf[0] !== built.op.nf[0]);
    list.push({ domain: net, op: built.op, deposit: built.deposit ?? null, kind: built.kind, at });
    store.set(LEGACY_KEY50, JSON.stringify(list.slice(-6)));
};
beforeAll(async () => {
    expect(await acquire504({ locks: browser })).toEqual({ held: true });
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
        expect(visibility504("anonymous", true)).toMatch(/Внутри пула сумма и адреса сторон скрыты.*Время и комиссия видны.*не гарантируется/);
        expect(visibility504("ordinary", false)).toMatch(/Сумма, оба адреса и время видны в блоке/);
        expect(visibility504("ordinary", true)).toMatch(/При выводе сумма и адрес получателя видны всем.*сопоставить/);
        expect(visibility504("stealth", false)).toMatch(/Публичный перевод.*оба адреса и время видны в блоке.*Один RID всегда ведёт на один адрес/);
        expect(visibility504("stealth", false)).toMatch(/lrbs1_ многоразовый.*браузер/);
        expect(visibility504("khe", false)).toMatch(/lrbpq2_once_.*одно зачисление/);
        expect(visibility504("ordinary", false)).toMatch(/многоразовый адрес lrbpq2_/);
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
    it("leaves parts out that a kept operation already spends", async () => {
        await wipe();
        store.set("logos-shielded50-pending", JSON.stringify([{ domain, op: { nf: ["nf1000000", "x"] }, kind: "transfer", at: 1 }]));
        const view = { notes: [note(1_000_000), note(400_000)], balance: 1_400_000 };
        const usable = usable504(view, reserved504(domain));
        expect(usable.balance).toBe(400_000);
        expect(usable.notes.find(n => n.value === 1_000_000)).toMatchObject({ spent: true, reserved: true });
        await wipe();
    });
});

describe("send504 privacy lines", () => {
    const big = { ops: MIN_OPS50 + 1, fee: FEE };
    const base = { ordinaryFee: FEE, shieldedFee: FEE, openBalance: 10_000_000 };
    it("discloses public funding even during a standalone deposit and warns on fresh exits", () => {
        expect(poolDisclosure50("shield")).toMatch(/напрямую связать.*открытым адресом.*суммой пополнения.*Ed25519 и ML-DSA-65/);
        expect(poolDisclosure50("unshield")).toMatch(/сумма и адрес получателя видны всем/);
        expect(poolDisclosure50("transfer")).not.toMatch(/Ed25519/);
        expect(poolDisclosure50("merge")).toBeNull();
    });
    it("limits the privacy claim to the transfer itself even in a large pool", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(2_000_000)] });
        expect(privacy504(p, { state: big })).toEqual({ line: null, details: [], linkable: false,
            visible: "Внутри пула сумма и адреса сторон скрыты. Время и комиссия видны. Полная анонимность не гарантируется." });
    });
    it("mentions a small pool only under 'подробнее', with correct plurals", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [note(2_000_000)] });
        const r = privacy504(p, { state: { ops: 3, fee: FEE } });
        expect(r.line).toBe(null);
        expect(r.details.join(" ")).toMatch(/пока 3 операции\./);
    });
    it("distinguishes direct funding disclosure from timing correlation even with delay", () => {
        const p = plan504({ ...base, final: "transfer", amount: 500_000, notes: [] });
        const now = privacy504(p, { state: big });
        expect(now.linkable).toBe(true);
        expect(now.line).toMatch(/Пополнение видно всем.*напрямую связать.*открытым адресом.*суммой пополнения.*по времени/);
        expect(now.details.join(" ")).toMatch(/заранее/);
        const later = privacy504(p, { state: big, delay: true });
        expect(later.linkable).toBe(true);
        expect(later.line).toMatch(/напрямую связать.*1–15 минут не скрывает эту связь/);
        expect(later.line.startsWith(poolDisclosure50("shield"))).toBe(true);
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
        expect(r.visible).toBe("При выводе сумма и адрес получателя видны всем. Вход и выход можно сопоставить по сумме и времени.");
        const withTopUp = privacy504(plan504({ ...base, final: "unshield", amount: 200_000, notes: [] }), { state: big });
        expect(withTopUp).toMatchObject({ linkable: true, visible: r.visible,
            line: expect.stringMatching(/напрямую связать.*открытым адресом.*по времени/) });
        expect(withTopUp.visible).not.toMatch(/ваш адрес.*нет/);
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
    it("pays a deposit only from a fresh 'queued' answer that states its balance, never more than confirmed", () => {
        const op = { pub_in: 510_000 };
        expect(due504(op, { status: "queued", deposit_balance: "0" })).toBe(510_000n);
        expect(due504(op, { status: "queued", deposit_balance: "10000" })).toBe(500_000n);
        expect(due504(op, { status: "queued", deposit_balance: "900000" })).toBe(0n);
        // review 3 #2: "spent" (or anything not queued) never leads to a payment; a missing balance is refused
        for (const bad of [{ status: "spent", height: 123 }, { status: "queued" }, {}, null])
            expect(() => due504(op, bad)).toThrow(/не поставил|неверный баланс/);
        for (const bad of ["-100000", "1e5", "", " 1", -1, 1.5, "18446744073709551616", {}, null])
            expect(() => due504(op, { status: "queued", deposit_balance: bad }), String(bad)).toThrow(/неверный баланс депозита/);
    });
    it("clears a job only after a terminal outcome (review 3 #11)", () => {
        expect(terminal504({ running: false, outcome: "unknown" })).toBe(false);
        expect(terminal504({ running: true })).toBe(false);
        expect(terminal504({ running: false, outcome: "done" })).toBe(true);
        expect(terminal504({ running: false, outcome: "not-sent" })).toBe(true);
    });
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
});

// In-memory node: leaves and nullifiers as stored by the node; a shield waits for its public deposit.
// mode: "ok" | "refuse" (422 for non-shield ops) | "lose" (included, but the answer is lost) | "busy" (503, not included).
function lab(fee = FEE50) {
    const leaves = [], nfs = new Map(), queued = new Map(), posts = [], replies = [], txs = new Map(), deposits = new Map();
    let height = 10, payments = 0;
    const node = { mode: "ok", hook: null, leavesFail: false, balanceReads: 0, nullifierReads: 0 };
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
        paymentNetworkDomain: domain,
        async shieldedState() {
            const { root } = await call50(5, { leaves: leaves.map(l => l.cm) });
            return { enabled: true, count: leaves.length, root, fee, ops: Math.floor(leaves.length / 2) };
        },
        async shieldedLeaves(from, limit) {
            if (node.leavesFail) throw Object.assign(new Error("connection reset"), { status: undefined });
            return { from, leaves: leaves.slice(from, from + limit) };
        },
        async shieldedNullifier(nf) { node.nullifierReads++; return { spent: nfs.get(nf) ?? null }; },
        async head() { return { height, finalized: height, payment_network_domain: domain, committed_payment_addresses: true }; },
        async txStatus(id) {
            const r = txs.get(id);
            if (!r) throw Object.assign(new Error("rpc http 404"), { status: 404, body: { error: "unknown transaction" } });
            return { txid: id, ...r };
        },
        async balance() { node.balanceReads++; return { balance: "0" }; },
        async shieldedSubmit(op) {
            posts.push(op);
            if (node.hook) await node.hook(op);
            const v = await call50(7, { network: domain, op });
            if (!v.ok) throw Object.assign(new Error(v.reason), { status: 422, body: { status: "invalid", reason: v.reason } });
            if (v.kind === "shield") {
                // a deposit already paid in full (deposits): the node includes the shield at once
                const have = deposits.get(v.deposit) ?? 0n;
                replies.push({ status: "queued", deposit: v.deposit, deposit_balance: String(have), kind: "shield" });
                if (have >= BigInt(op.pub_in)) await include(op); else queued.set(v.deposit, op);
                return replies.at(-1);
            }
            if (node.mode === "refuse") throw Object.assign(new Error("invalid"), { status: 422, body: { status: "invalid", reason: "anchor" } });
            if (node.mode === "busy") throw Object.assign(new Error("busy"), { status: 503, body: { status: "busy" } });
            await include(op);
            if (node.mode === "lose") throw new TypeError("Failed to fetch");
            return { status: "queued", deposit: null, kind: v.kind };
        },
    };
    // pays a queued shield's deposit; "lose" pays it but loses the answer; "fail" fails before dispatch;
    // "refuse" is refused after dispatch (HTTP 422, as RpcHttpError); "hang": dispatched, no answer, not included
    const pay = async (deposit, amount, { onDispatch } = {}) => {
        if (node.payMode === "fail") throw new Error("Недостаточно средств с учётом комиссии.");
        const op = queued.get(deposit);
        if (!op || BigInt(op.pub_in) !== amount) throw new Error("wrong deposit");
        const id = (++payments).toString(16).padStart(64, "0");
        node.paid = [...(node.paid ?? []), id];
        await onDispatch?.(id);
        if (node.payMode === "refuse") { txs.set(id, { status: "rejected" }); throw Object.assign(new Error("rpc http 422"), { status: 422, body: { ok: false } }); }
        if (node.payMode === "hang") { txs.set(id, { status: "pending" }); throw new TypeError("Failed to fetch"); }
        queued.delete(deposit);
        await include(op);
        txs.set(id, { status: "finalized", height });
        if (node.payMode === "lose") throw new Error("Failed to fetch");
        return id;
    };
    return Object.assign(node, { chain, pay, posts, replies, leaves, include, append, txs, deposits, queued });
}

const fast = { settleOptions: { everyMs: 5 }, unknownWaitMs: 400 };
const planFor = (view, extra) => plan504({ final: "transfer", amount: 300_000, notes: view.notes, openBalance: 5_000_000,
    ordinaryFee: FEE, shieldedFee: view.fee, ...extra });
// Gives `keys` one anonymous part of `value - fee` on the node (shield + deposit), outside the executor.
async function fund(node, keys, value) {
    const v = await scan504(node.chain, keys);
    const b = await prepareShield50(keys, v, value);
    await node.include(b.op);
    return scan504(node.chain, keys);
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

    it("binds one explicit deposit, then makes the next transfer exclusively from the pool", async () => {
        await wipe();
        const node = lab();
        const view = await scan504(node.chain, alice);
        const plan = planFor(view);
        expect(() => confirmedFunding504({ plan, pay: node.pay })).toThrow();
        expect(node.posts).toHaveLength(0);
        const pay = confirmedFunding504({ plan, pay: node.pay, approvedPublicDebit: plan.fromOpen });
        const first = await run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay, ...fast });
        expect(first.heights).toHaveLength(2);
        expect(node.paid).toHaveLength(1);
        expect((await scan504(node.chain, bob)).balance).toBe(300_000);
        await wipe();
        const secondPlan = planFor(await scan504(node.chain, bob), { amount: 50_000 });
        expect(secondPlan.fromOpen).toBe(0);
        const poolOnly = confirmedFunding504({plan:secondPlan});
        expect(poolOnly).toBeNull();
        const second = await run504({chain:node.chain,keys:bob,plan:secondPlan,to:alice.address,pay:poolOnly,...fast});
        expect(second.heights).toHaveLength(1);
        expect(node.paid).toHaveLength(1);
        expect(node.posts.map(op=>BigInt(op.pub_in))).toEqual([BigInt(plan.topUp),0n,0n]);
        const finalA=(await scan504(node.chain,alice)).balance;
        const finalB=(await scan504(node.chain,bob)).balance;
        expect(finalA).toBe(first.view.balance+50_000);
        expect(finalB).toBe(250_000-FEE50);
        expect(finalA+finalB+3*FEE50).toBe(plan.topUp);
    },180_000);

    it("refuses a change of chain after proof construction without posting or debiting", async () => {
        await wipe();
        const node = lab();
        const plan = planFor(await scan504(node.chain,alice));
        const id="logos-lrb21-test-"+"aa".repeat(16);
        const url="https://synthetic.invalid/api";
        const original=node.chain.head;
        let reads=0;
        node.chain.baseUrl=url;
        node.chain.head=async()=>({...await original(),chain_id:++reads===1?id:id.slice(0,-1)+"b",
            testnet:true,synthetic_only:true,threshold:3,signed_blocks:10,operations:["hybrid_payment"]});
        vi.stubEnv("VITE_LOGOS_TESTNET21","1");
        vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",id);
        vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
        vi.stubEnv("VITE_BOUND_PAYMENT_RPC_URL",url);
        try {
            const debit = vi.fn(node.pay);
            const pay=confirmedFunding504({plan,approvedPublicDebit:plan.fromOpen,pay:debit});
            await expect(run504({chain:node.chain,keys:alice,plan,to:bob.address,pay,...fast}))
                .rejects.toMatchObject({outcome:"not-sent",message:expect.stringMatching(/Сеть операции/)});
            expect(reads).toBe(2);
            expect(node.posts).toHaveLength(0);
            expect(debit).not.toHaveBeenCalled();
            expect(node.deposits.size).toBe(0);
            expect(pending504(A)).toHaveLength(0);
        } finally { vi.unstubAllEnvs(); }
    },180_000);

    it("tops up and transfers with one plan; the random delay comes before the transfer is built", async () => {
        await wipe();
        const node = lab();
        const view = await scan504(node.chain, alice);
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
        expect(deposits).toEqual(node.paid);
        expect(deposits[0]).toMatch(/^[0-9a-f]{64}$/);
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
        const vb = await scan504(node.chain, bob);
        expect(vb.balance).toBe(300_000);
        expect(vb.notes[0].memo).toBe("за чай");
        expect(pending504(A)).toEqual([]);
    }, 180_000);

    it("builds the delayed operation on the pool as it is after the delay (review #4)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const other = await prepareShield50(bob, await scan504(node.chain, bob), 200_000);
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
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        let live = true;
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, delay: true,
            delayMs: () => 1500, stillCurrent: () => live,
            onProgress: p => { if (p.text.includes("случайная задержка")) setTimeout(() => { live = false; }, 1100); }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/Сеанс изменился/) });
        expect(node.posts.length).toBe(0);
        expect(pending504(A)).toEqual([]);
    }, 180_000);

    it("says the top-up is done and the transfer was not sent when the node refuses it", async () => {
        await wipe();
        const node = lab();
        const view = await scan504(node.chain, alice);
        const plan = planFor(view, { amount: 100_000 });
        expect(plan.steps[0]).toEqual({ kind: "shield", value: 110_000 });
        node.mode = "refuse";
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent",
                message: expect.stringMatching(/^Пополнение выполнено: 0,109217 LGN теперь на анонимном балансе\. Перевод не отправлен: Узел не принял операцию: anchor\. Средства не списаны\. Его можно отправить заново\.$/) });
        expect((await scan504(node.chain, alice)).balance).toBe(110_000 - FEE50);
        expect(pending504(A)).toEqual([]);   // a refused operation is never included: its parts are free again
    }, 180_000);

    it("reports success when the answer to an included transfer is lost (review #1)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "lose";
        const r = await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast });
        expect(r.heights.length).toBe(1);
        expect((await scan504(node.chain, bob)).balance).toBe(300_000);
        expect(node.posts.length).toBe(1);
        expect(pending504(A)).toEqual([]);
    }, 180_000);

    it("reports success when the answer to a paid deposit is lost (review #1)", async () => {
        await wipe();
        const node = lab();
        node.payMode = "lose";
        const r = await run504({ chain: node.chain, keys: alice, plan: planFor(await scan504(node.chain, alice)), to: bob.address,
            pay: node.pay, ...fast });
        expect(r.heights.length).toBe(2);
        expect((await scan504(node.chain, bob)).balance).toBe(300_000);
    }, 180_000);

    it("keeps an unknown outcome unknown: no success, no 'send again', parts stay reserved (review #1)", async () => {
        await wipe();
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

    it("re-plans from a fresh scan and moves nothing when the balance changed (review #6)", async () => {
        await wipe();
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

    it("marks the balance stale and keeps spent parts excluded when the final scan fails (review #10)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.hook = async () => { node.leavesFail = true; };   // the scan before building works, the one after inclusion fails
        const e = await run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }).catch(x => x);
        expect(e).toMatchObject({ outcome: "unknown", stale: true });
        expect(spendable504(view, A).balance).toBe(0);
        node.leavesFail = false;
        const fresh = await scan504(node.chain, alice);
        const r = await reconcile504(A, fresh, { chain: node.chain });
        expect(r.done.length).toBe(1);
        expect(pending504(A)).toEqual([]);
        expect(fresh.balance).toBe(1_000_000 - FEE50 - 300_000 - FEE50);
    }, 180_000);

    it("refuses a negative deposit balance from the node and pays nothing (review 2 #1)", async () => {
        await wipe();
        const node = lab();
        const real = node.chain.shieldedSubmit;
        node.chain.shieldedSubmit = async op => { const r = await real(op); return r.deposit ? { ...r, deposit_balance: "-100000" } : r; };
        let paid = 0;
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(await scan504(node.chain, alice)), to: bob.address,
            pay: async () => { paid++; }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/неверный баланс депозита/) });
        expect(paid).toBe(0);
    }, 180_000);

    it("returns the verified view, so no second scan is needed after success (review 2 #7)", async () => {
        await wipe();
        const node = lab();
        await fund(node, alice, 1_000_000);
        const r = await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast,
            build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) });
        node.leavesFail = true;   // a later refresh would fail: the result does not depend on it
        expect(status50(r.view, r.built.op).state).toBe("included");
        expect(r.view.balance).toBe(1_000_000 - FEE50 - 100_000 - FEE50);
        expect(pending504(A)).toEqual([]);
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
        await wipe();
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
        await wipe();
        const { anonSnapshot504 } = await import("../src/ui/anon504.js");
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const base = { session: {}, chain: {}, keys: alice, view, error: "connection reset", conn: null, job: null };
        expect(anonSnapshot504({ ...base, status: "ready", stale: false }).balance).toBe(view.balance);
        for (const status of ["stale", "refreshing", "ready"])
            expect(anonSnapshot504({ ...base, status, stale: true })).toMatchObject({ status: "stale", view: null, balance: null });
    }, 60_000);

    it("one writer per browser: a second tab gets no lock, and nothing runs without it (review 3 #1, #4)", async () => {
        await wipe();
        const node = lab();
        // the second tab of the same browser profile: the manager refuses the lock while the first tab holds it
        let second = null;
        await browser.request("logos-anon504", { mode: "exclusive", ifAvailable: true }, l => { second = l; });
        expect(second).toBe(null);
        expect(await acquire504({ locks: undefined })).toEqual({ held: true });   // this tab keeps its lock
        reset504();
        expect(await acquire504({ locks: lockManager() })).toEqual({ held: true });
        reset504();
        expect(await acquire504({ locks: browser })).toMatchObject({ held: false, reason: OTHER_TAB504 });
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(await scan504(node.chain, alice)), to: bob.address,
            pay: node.pay, ...fast })).rejects.toMatchObject({ outcome: "not-sent", message: OTHER_TAB504 });
        await expect(write504(async () => 1)).rejects.toThrow(OTHER_TAB504);
        expect(node.posts.length).toBe(0);
        reset504();
        browser.held.clear();
        expect(await acquire504({ locks: browser })).toEqual({ held: true });
        // inside the tab every change runs in turn
        const order = [];
        await Promise.all([1, 2, 3].map(i => write504(async () => { order.push("start" + i); await new Promise(r => setTimeout(r, 5)); order.push("end" + i); })));
        expect(order).toEqual(["start1", "end1", "start2", "end2", "start3", "end3"]);
        await new Promise(r => setTimeout(r, 0));
        expect(await write504(async () => 1, { wait: false })).toBe(1);
    });

    it("reserves one deposit once, also for a staggered second attempt (review 3 #1)", async () => {
        const deposit = "lrbpq2_deposit_" + Date.now();
        expect(await reserveDeposit504(A, deposit)).toBe(true);
        expect(await reserveDeposit504(A, deposit)).toBe(false);
        expect((await Promise.all([1, 2, 3].map(() => reserveDeposit504(A, deposit + "x")))).filter(Boolean).length).toBe(1);
    });

    it("never deletes on a conflict: another operation spending the part leaves the outcome unknown (review 3 #6)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const rival = await prepareUnshield50(alice, view, view.notes, carolRid, 100_000);
        node.hook = async op => { if (op.pub_in === 0 && op.nf[0] === rival.op.nf[0] && op !== rival.op) { node.hook = null; await node.include(rival.op); } };
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "unknown" });
        expect((await scan504(node.chain, alice)).ops.has(rival.op.nf[0])).toBe(true);
        expect((await scan504(node.chain, bob)).balance).toBe(0);
        const [kept] = pending504(A);
        expect(status50(await scan504(node.chain, alice), kept.op).state).toBe("unknown");
        // past the window too: a spent nullifier that is not its own pair never expires and never counts as done
        await mark504(A, kept.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 60_000 });
        const r = await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        expect(r).toEqual({ done: [], expired: [] });
        expect(unresolved504(A).length).toBe(1);
        expect(guard504(A)).toMatch(/дождитесь её включения/);
    }, 180_000);

    it("treats inconsistent leaf metadata as unknown, never as done or conflict (review 3 #6)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "busy";
        await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast, build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })
            .catch(() => {});
        const op = node.posts.at(-1);
        await node.include(op);
        node.leaves.at(-1).j = 0;          // the node relabels the second leaf: the root still verifies
        const v = await scan504(node.chain, alice);
        expect(v.ops.has(op.nf[0])).toBe(false);
        expect(status50(v, op).state).toBe("unknown");
        expect(await reconcile504(A, v, { chain: node.chain })).toEqual({ done: [], expired: [] });
        expect(pending504(A).length).toBe(1);
        node.leaves.at(-1).j = 1;
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).done.length).toBe(1);
    }, 180_000);

    it("keeps an unknown record when a later resubmission is refused; 'spent' on retry reconciles and pays nothing (review 3 #7, #2)", async () => {
        await wipe();
        const node = lab();
        await fund(node, alice, 1_000_000);
        node.mode = "busy";
        await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast, build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })
            .catch(() => {});
        const nf = pending504(A)[0].op.nf[0];
        node.mode = "refuse";
        expect(await retry504({ chain: node.chain, keys: alice, nf })).toMatchObject({ state: "rejected" });
        expect(pending504(A).length).toBe(1);
        // the earlier submission was included after all: the retry sees "spent", checks the chain and is done
        await node.include(node.posts.at(-1));
        node.mode = "ok";
        expect(await retry504({ chain: node.chain, keys: alice, nf, settleOptions: { everyMs: 5 } })).toMatchObject({ state: "included" });
        expect(pending504(A)).toEqual([]);
        // a kept unfunded shield: the retry never pays
        const shield = await prepareShield50(alice, await scan504(node.chain, alice), 200_000);
        await remember504(A, shield, { sent: true });
        let paid = 0;
        expect(await retry504({ chain: node.chain, keys: alice, nf: shield.op.nf[0], pay: () => paid++ })).toMatchObject({ state: "unpaid" });
        expect(paid).toBe(0);
    }, 180_000);

    it("stops after the deposit reservation when the session changed, and before a retry submission (review 3 #9)", async () => {
        await wipe();
        const node = lab();
        let live = true, paid = 0;
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(await scan504(node.chain, alice)), to: bob.address,
            pay: async () => { paid++; }, stillCurrent: () => live,
            onProgress: p => { if (p.text.includes("переводим")) live = false; }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/Сеанс изменился/) });
        expect(paid).toBe(0);
        expect(pending504(A)[0].dep).toEqual({ state: "reserved" });
        const posts = node.posts.length;
        await expect(retry504({ chain: node.chain, keys: alice, nf: pending504(A)[0].op.nf[0], stillCurrent: () => false }))
            .rejects.toMatchObject({ outcome: "not-sent" });
        expect(node.posts.length).toBe(posts);
    }, 180_000);

    it("never evicts a kept operation: the seventh is refused (review 3 #5)", async () => {
        await wipe();
        const node = lab();
        const v = await scan504(node.chain, alice);
        for (let i = 0; i < KEEP504; i++) await remember504(A, await prepareShield50(alice, v, 100_000 + i), { sent: true });
        const first = pending504(A)[0].op.nf[0];
        await expect(prepareShield50(alice, v, 200_000).then(b => remember504(A, b))).rejects.toThrow(/уже 6 неподтверждённых/);
        expect(pending504(A).length).toBe(KEEP504);
        expect(pending504(A)[0].op.nf[0]).toBe(first);
    }, 180_000);

    it("never takes over a v50.3 record: it blocks the wallet whose parts it spends until it expires (review 3 #3, #4; review 4 #5)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const old = await prepareTransfer50(alice, view, view.notes, bob.address, 100_000);
        v503keep(domain, old);                       // v50.3 format: network only, no dispatch state
        const B = scope504(bob);
        expect(pending504(A)).toEqual([]);
        expect(pending504(B)).toEqual([]);
        const [rec] = legacy504(domain);
        // the owner shows only in a scan: before it the block comes with a plain message; after it, only alice is blocked
        expect(owner504(rec, null)).toBe("unknown");
        expect(guard504(A)).toMatch(/прежней версией кошелька.*Чья она, станет ясно после проверки/);
        expect(guard504(A, view)).toMatch(/прежней версией кошелька, тратит части вашего анонимного баланса.*примерно до \d\d:\d\d/);
        const bobView = await scan504(node.chain, bob);
        expect(owner504(rec, bobView)).toBe("other");
        expect(guard504(B, bobView)).toBe(null);
        await expect(run504({ chain: node.chain, keys: alice, plan: planFor(view), to: bob.address, pay: node.pay, view, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/прежней версией/) });
        // inside the window (counted from the first time v50.4 saw it) nothing changes; after it, both nullifiers
        // absent from the snapshot: archived for the network, the block lifts; the v50.3 key itself is never written
        const before = store.get(LEGACY_KEY50);
        expect(await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).toEqual({ done: [], expired: [] });
        expect(legacyState504(rec.hash).firstSeenBy504At).toBeGreaterThan(Date.now() - 60_000);
        await markLegacy504(rec.hash, { firstSeenBy504At: Date.now() - EXPIRY504 - 1000 });
        // created a moment ago (at): still inside the window
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired).toEqual([]);
        // review 4 #2: an old record (at two windows ago) that a v50.3 tab rewrites (e.g. resubmitted it just now) is a
        // new observation: its window starts again when v50.4 first sees it
        store.set(LEGACY_KEY50, JSON.stringify(JSON.parse(store.get(LEGACY_KEY50)).map(p => ({ ...p, at: Date.now() - 2 * EXPIRY504 }))));
        const [aged] = legacy504(domain);
        expect(aged.hash).not.toBe(rec.hash);
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired).toEqual([]);
        expect(legacyState504(aged.hash).firstSeenBy504At).toBeGreaterThan(Date.now() - 60_000);
        await markLegacy504(aged.hash, { firstSeenBy504At: Date.now() - EXPIRY504 - 1000 });
        const later = await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        expect(later.expired.length).toBe(1);
        expect(legacy504(domain)).toEqual([]);
        expect(guard504(A, view)).toBe(null);
        expect(archived504(domain)[0]).toMatchObject({ reason: "expired", kind: "transfer", legacy: true });
        expect(JSON.parse(store.get(LEGACY_KEY50)).length).toBe(1);
        expect(before).not.toBe(undefined);
    }, 180_000);

    it("expires an own unknown operation only after the window and with both nullifiers unspent; a resubmission restarts the clock", async () => {
        await wipe();
        const node = lab();
        await fund(node, alice, 1_000_000);
        node.mode = "busy";
        await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast, build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })
            .catch(() => {});
        const [kept] = pending504(A);
        expect(kept.lastSubmitAt).toBeGreaterThan(Date.now() - 60_000);
        expect(expiresAt504(kept)).toBe(kept.lastSubmitAt + EXPIRY504);
        const scanNow = () => scan504(node.chain, alice);
        expect(await reconcile504(A, await scanNow(), { chain: node.chain })).toEqual({ done: [], expired: [] });
        // past the window, but a resubmission (retry) restarts the clock: still kept
        await mark504(A, kept.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        await retry504({ chain: node.chain, keys: alice, nf: kept.op.nf[0], settleOptions: { everyMs: 5, timeoutMs: 50 } });
        expect(pending504(A)[0].lastSubmitAt).toBeGreaterThan(Date.now() - 60_000);
        expect((await reconcile504(A, await scanNow(), { chain: node.chain })).expired).toEqual([]);
        // the automatic resubmission of settle50 restarts it too
        let resubmits = 0;
        const spy = vi.spyOn(Date, "now");
        let t = Date.now();
        spy.mockImplementation(() => (t += 70_000));
        try {
            await settle50(node.chain, kept, { everyMs: 1, timeoutMs: 300_000, onResubmit: () => resubmits++ }).catch(() => {});
        } finally { spy.mockRestore(); }
        expect(resubmits).toBeGreaterThan(0);
        // past the window with both nullifiers unspent: "не отправлена (истекла)", archived, guard released
        await mark504(A, kept.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        const r = await reconcile504(A, await scanNow(), { chain: node.chain });
        expect(r.expired.map(p => p.op.nf[0])).toEqual([kept.op.nf[0]]);
        expect(pending504(A)).toEqual([]);
        expect(guard504(A)).toBe(null);
        expect(archived504(A)[0]).toMatchObject({ reason: "expired", kind: "unshield" });
        // the job of the Send screen that waited for it ends as not sent
        const job = { running: false, outcome: "unknown", of: 1, await: { step: 1, op: { nf: kept.op.nf, cm: kept.op.cm } } };
        expect(settleJob504(job, await scanNow(), [kept.op.nf[0]])).toMatchObject({ outcome: "not-sent", error: expect.stringMatching(/истекла/) });
    }, 180_000);

    it("settles a job whose answer was lost when a later scan shows the operation; a blocked new payment keeps it (review 3 #11)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        node.mode = "busy";
        const plan = planFor(view);
        let job = { running: true, of: 1, plan, heights: [], await: null };
        const e = await run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast,
            onSent: ({ step, kind, op }) => { job = { ...job, await: { step, kind, op: { nf: op.nf, cm: op.cm } } }; } }).catch(x => x);
        job = { ...job, running: false, outcome: e.outcome, error: e.message };
        expect(job.outcome).toBe("unknown");
        expect(terminal504(job)).toBe(false);
        // the user tries again: blocked, nothing sent, the job stays
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/не заплатить дважды/) });
        expect(settleJob504(job, await scan504(node.chain, alice))).toBe(job);
        await node.include(node.posts.at(-1));
        const later = await scan504(node.chain, alice);
        expect(settleJob504(job, later)).toMatchObject({ outcome: "done", error: "", done: { late: true } });
        expect((await reconcile504(A, later, { chain: node.chain })).done.length).toBe(1);
        const mid = settleJob504({ ...job, of: 2, plan: { topUp: 310_000, shieldedFee: FEE50 } }, later);
        expect(mid.error).toMatch(/^Пополнение выполнено \(блок \d+\): 0,309217 LGN на анонимном балансе\. Перевод не отправлен/);
    }, 180_000);

    it("binds the parts of the final step after the top-up and asks again when another part arrives during the delay (review 3 #8)", async () => {
        await wipe();
        const node = lab();
        const plan = planFor(await scan504(node.chain, alice));
        expect(plan.steps[0]).toEqual({ kind: "shield", value: 310_000 });
        const arriving = await prepareShield50(alice, await scan504(node.chain, alice), 302_000);   // a 301 217 part
        let appended = false;
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, delay: true, delayMs: () => 600,
            onProgress: p => { if (!appended && p.text.includes("случайная задержка")) { appended = true; node.append(arriving.op); } }, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/^Пополнение выполнено.*не те части, что вы подтвердили.*Подтвердите перевод заново/) });
        expect(appended).toBe(true);
        expect((await scan504(node.chain, bob)).balance).toBe(0);
    }, 180_000);

    it("keeps exit records per wallet; migrates an old entry only when this wallet derives its address (review 3 #10)", async () => {
        await wipe();
        const node = lab();
        const B = scope504(bob);
        keepExit50({ domain: A, index: 1001, number: 1, address: "lrbpq2_alice_exit", amount: 5 });
        keepExit50({ domain: B, index: 1001, number: 1, address: "lrbpq2_bob_exit", amount: 7 });
        expect(exits50(A).map(e => e.address)).toEqual(["lrbpq2_alice_exit"]);
        expect(exits50(B).map(e => e.address)).toEqual(["lrbpq2_bob_exit"]);
        keepExit50({ domain, index: 1002, number: 2, address: "lrbpq2_old_alice", amount: 1 });
        keepExit50({ domain, index: 1003, number: 3, address: "lrbpq2_old_other", amount: 1 });
        migrateExits504(A, domain, i => i === 1002 ? "lrbpq2_old_alice" : "lrbpq2_something_else");
        expect(exits50(A).map(e => e.address).sort()).toEqual(["lrbpq2_alice_exit", "lrbpq2_old_alice"]);
        // a withdrawal to a fresh exit whose inclusion is only found later still reaches this wallet's list
        await fund(node, alice, 1_000_000);
        node.mode = "busy";
        const exit = { domain: A, index: 1006, number: 6, address: carolRid, amount: 100_000 };
        await expect(one504({ chain: node.chain, keys: alice, kind: "unshield", extra: { exit }, ...fast,
            build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })).rejects.toMatchObject({ outcome: "unknown" });
        await node.include(node.posts.at(-1));
        await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        expect(exits50(A).find(e => e.index === 1006)).toMatchObject({ address: carolRid, height: expect.any(Number) });
        expect(exits50(B).some(e => e.index === 1006)).toBe(false);
    }, 180_000);

    it("reads a pool with another fee, shows it, and builds nothing for it", async () => {
        const node = lab(7830);
        const view = await scan504(node.chain, alice);
        expect(view.fee).toBe(7830);
        expect(buildable50(view)).toMatch(/0,00783 LGN/);
        await expect(prepareShield50(alice, view, 1_000_000)).rejects.toThrow(/обновления кошелька/);
        await expect(prepareTransfer50(alice, view, [], bob.address, 5)).rejects.toThrow(/обновления кошелька/);
        expect(PREFIX50).toBe("lrbz50.");
    }, 60_000);
});

describe("send504 fourth review (Codex 20261215T083454Z): storage, expiry, recovery, deposits, conflicts, exits, binding", () => {
    let alice, bob, carolRid, A, B;
    beforeAll(async () => {
        alice = await keys50(root("alice"), domain); bob = await keys50(root("bob"), domain);
        A = scope504(alice); B = scope504(bob);
        const { ed25519 } = await import("@noble/curves/ed25519");
        const r = root("carol");
        carolRid = committedPaymentRid(ed25519.getPublicKey(r.ed25519Seed), r.mlDsaPk);
    });
    // an unshield of 100 000 whose answer is lost (node busy): kept, sent, outcome unknown
    const keptUnshield = async node => {
        node.mode = "busy";
        await one504({ chain: node.chain, keys: alice, kind: "unshield", ...fast, build: w => prepareUnshield50(alice, w, w.notes, carolRid, 100_000) })
            .catch(() => {});
        node.mode = "ok";
        return pending504(A)[0];
    };

    it("#1: a v50.3 tab rewriting its key never erases v50.4 records, and v50.4 never writes that key", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const kept = await keptUnshield(node);
        expect(kept).toBeTruthy();
        expect(store.has(LEGACY_KEY50)).toBe(false);
        // an already open v50.3 tab keeps another operation: it rewrites its key with its own network's records only
        const other = await prepareShield50(bob, await scan504(node.chain, bob), 200_000);
        v503keep(domain, other);
        expect(JSON.parse(store.get(LEGACY_KEY50)).length).toBe(1);
        await load504();
        expect(pending504(A).map(p => p.op.nf[0])).toEqual([kept.op.nf[0]]);
        expect(spendable504(view, A).balance).toBe(0);
        // a full run of v50.4 leaves the v50.3 key exactly as v50.3 wrote it
        const before = store.get(LEGACY_KEY50);
        await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        await remember504(A, await prepareShield50(alice, view, 300_000), { sent: false });
        expect(store.get(LEGACY_KEY50)).toBe(before);
    }, 180_000);

    it("#2: an hour-old v50.3 record seen for the first time is not expired at once; a v50.4 resubmission restarts it", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const old = await prepareTransfer50(alice, view, view.notes, bob.address, 100_000);
        v503keep(domain, old, Date.now() - 2 * EXPIRY504);   // created two windows ago, maybe retried by v50.3 just now
        const r = await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        expect(r.expired).toEqual([]);
        const [rec] = legacy504(domain);
        expect(rec.seen.firstSeenBy504At).toBeGreaterThan(Date.now() - 60_000);
        expect(expiresAt504(rec)).toBeGreaterThanOrEqual(rec.seen.firstSeenBy504At + EXPIRY504);
        // a resubmission by v50.4 (lastSubmitAt in the v50.4 store) also moves it
        await markLegacy504(rec.hash, { firstSeenBy504At: Date.now() - EXPIRY504 - 5000, lastSubmitAt: Date.now() });
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired).toEqual([]);
        await markLegacy504(rec.hash, { lastSubmitAt: Date.now() - EXPIRY504 - 5000 });
        // a snapshot whose head was read before the moment never releases it
        const early = await scan504(node.chain, alice);
        early.headAt = expiresAt504(legacy504(domain)[0]) - 1;
        expect((await reconcile504(A, early, { chain: node.chain })).expired).toEqual([]);
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired.length).toBe(1);
    }, 180_000);

    it("#3: resubmits the exact stored v50.3 shield of this wallet, never pays, refuses another wallet's", async () => {
        await wipe();
        const node = lab();
        const shield = await prepareShield50(alice, await scan504(node.chain, alice), 500_000);
        v503keep(domain, shield, Date.now() - 3600_000);
        const [rec] = legacy504(domain);
        expect(await legacyShieldMine504(alice, rec)).toBe(true);
        expect(await legacyShieldMine504(bob, rec)).toBe(false);
        // bob's wallet in the same browser cannot resubmit (or adopt) it
        await expect(resubmitLegacy504({ chain: node.chain, keys: bob, hash: rec.hash }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/не принадлежит этому кошельку/) });
        expect(node.posts.length).toBe(0);
        // the deposit has not arrived: the same proof goes to the node, nothing is paid
        let paid = 0;
        const r = await resubmitLegacy504({ chain: node.chain, keys: alice, hash: rec.hash, pay: () => paid++ });
        expect(r).toMatchObject({ state: "unpaid" });
        expect(paid).toBe(0);
        expect(node.posts.at(-1)).toEqual(rec.op);
        expect(legacyState504(rec.hash).lastSubmitAt).toBeGreaterThan(Date.now() - 60_000);
        // the v50.3 deposit payment did arrive (the node had lost the proof): the resubmission credits the wallet
        node.deposits.set(rec.deposit, BigInt(rec.op.pub_in));
        node.queued.clear();
        const done = await resubmitLegacy504({ chain: node.chain, keys: alice, hash: rec.hash, settleOptions: { everyMs: 5 } });
        expect(done).toMatchObject({ state: "included" });
        expect((await scan504(node.chain, alice)).balance).toBe(500_000 - FEE50);
        expect(legacy504(domain)).toEqual([]);
        expect(pending504(A)).toEqual([]);
        expect(JSON.parse(store.get(LEGACY_KEY50)).length).toBe(1);   // still as v50.3 wrote it
    }, 180_000);

    it("#4: a deposit refused after dispatch (HTTP 422) is refused, never 'paid', and expires; an unknown one follows its receipt", async () => {
        await wipe();
        const node = lab();
        node.payMode = "refuse";
        const view = await scan504(node.chain, alice);
        await expect(one504({ chain: node.chain, keys: alice, kind: "shield", pay: node.pay, ...fast, build: w => prepareShield50(alice, w, 200_000) }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/отклонил платёж депозита.*Средства не списаны/) });
        const [refused] = pending504(A);
        expect(refused.dep).toMatchObject({ state: "refused", tx: expect.stringMatching(/^[0-9a-f]{64}$/) });
        expect(outstanding504(A)).toEqual([]);
        const again = await retry504({ chain: node.chain, keys: alice, nf: refused.op.nf[0] });
        expect(again).toMatchObject({ state: "unpaid" });
        expect(again.message).not.toMatch(/оплачен/);
        await mark504(A, refused.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired.length).toBe(1);
        expect(pending504(A)).toEqual([]);
        // six refused top-ups do not exhaust the slots forever: each expires after its window
        expect(view.balance).toBe(0);
        // dispatched, no answer: unknown; a retry says it is not confirmed (never "paid") until the receipt is final
        node.payMode = "hang";
        await expect(one504({ chain: node.chain, keys: alice, kind: "shield", pay: node.pay, ...fast, build: w => prepareShield50(alice, w, 300_000) }))
            .rejects.toMatchObject({ outcome: "unknown" });
        const [hung] = pending504(A);
        expect(hung.dep.state).toBe("dispatched");
        expect(outstanding504(A).length).toBe(1);
        const w = await retry504({ chain: node.chain, keys: alice, nf: hung.op.nf[0] });
        expect(w).toMatchObject({ state: "waiting", message: expect.stringMatching(/ещё не подтверждён/) });
        // past its window it is kept while the receipt is pending; an expired receipt releases it
        await mark504(A, hung.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired).toEqual([]);
        node.txs.set(hung.dep.tx, { status: "expired" });
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired.length).toBe(1);
        // a final receipt: "paid" (confirmed), and it never expires (the deposit waits at its address)
        node.payMode = "hang";
        await one504({ chain: node.chain, keys: alice, kind: "shield", pay: node.pay, ...fast, build: w => prepareShield50(alice, w, 400_000) }).catch(() => {});
        const [third] = pending504(A);
        node.txs.set(third.dep.tx, { status: "finalized", height: 10 });
        expect(await retry504({ chain: node.chain, keys: alice, nf: third.op.nf[0] })).toMatchObject({ state: "waiting",
            message: expect.stringMatching(/подтверждён \(блок 10\)/) });
        await mark504(A, third.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        expect((await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain })).expired).toEqual([]);
        expect(pending504(A)[0].dep).toMatchObject({ state: "paid", height: 10 });
    }, 240_000);

    it("#5: a conflict is released only by the user, with evidence from a finalized snapshot past the window", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 1_000_000);
        const rival = await prepareUnshield50(alice, view, view.notes, carolRid, 50_000);
        const kept = await keptUnshield(node);
        expect(kept.op.nf).toContain(rival.op.nf[0]);
        // another device spends the same part (the kept operation can never be included)
        await node.include(rival.op);
        const snap = await scan504(node.chain, alice);
        expect(status50(snap, kept.op).state).toBe("unknown");
        expect(conflict504(kept, snap)).toBe(null);            // inside its window: no evidence yet
        await expect(markConflict504(A, { nf: kept.op.nf[0] }, snap)).rejects.toMatchObject({ outcome: "not-sent" });
        await mark504(A, kept.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        const late = await scan504(node.chain, alice);
        expect((await reconcile504(A, late, { chain: node.chain }))).toEqual({ done: [], expired: [] });   // never automatic
        const ev = conflict504(pending504(A)[0], late);
        expect(ev).toMatchObject({ nf: rival.op.nf[0], finalized: late.finalized });
        expect(ev.leaves.map(l => l.cm).sort()).toEqual([...rival.op.cm].sort());
        expect(guard504(A, late)).toMatch(/дождитесь её включения/);
        const r = await markConflict504(A, { nf: kept.op.nf[0] }, late);
        expect(r.state).toBe("conflict");
        expect(pending504(A)).toEqual([]);
        expect(guard504(A, late)).toBe(null);
        expect(archived504(A)[0]).toMatchObject({ reason: "conflict", evidence: { nf: rival.op.nf[0] } });
        // the job of the Send screen that waited for it ends as not sent
        const job = { running: false, outcome: "unknown", of: 1, await: { step: 1, op: { nf: kept.op.nf, cm: kept.op.cm } } };
        expect(settleJob504(job, late, [], lgn, [kept.op.nf[0]])).toMatchObject({ outcome: "not-sent", error: expect.stringMatching(/конфликт/) });
        // a v50.3 record whose part was spent elsewhere: same flow, released for the network
        const v2 = await fund(node, alice, 700_000);
        const part = v2.notes.find(n => !n.spent && n.value === 700_000 - FEE50);
        const legacyOp = await prepareTransfer50(alice, v2, [part], bob.address, 10_000);
        const spender = await prepareUnshield50(alice, v2, [part], carolRid, 20_000);
        v503keep(domain, legacyOp, Date.now() - 2 * EXPIRY504);
        await node.include(spender.op);
        await reconcile504(A, await scan504(node.chain, alice), { chain: node.chain });
        const [lrec] = legacy504(domain);
        await markLegacy504(lrec.hash, { firstSeenBy504At: Date.now() - EXPIRY504 - 1000 });
        const s2 = await scan504(node.chain, alice);
        expect(guard504(A, s2)).toMatch(/прежней версией/);
        expect(conflict504(legacy504(domain)[0], s2)).toBeTruthy();
        await markConflict504(A, { hash: lrec.hash }, s2);
        expect(legacy504(domain)).toEqual([]);
        expect(guard504(A, s2)).toBe(null);
        expect(archived504(domain)[0]).toMatchObject({ reason: "conflict", legacy: true });
    }, 240_000);

    it("#6: exit migration replaces entries in place and never evicts another wallet's; each wallet has its own cap", async () => {
        await wipe();
        keepExit50({ domain: B, index: 1006, number: 6, address: "lrbpq2_bob_only", amount: 7, at: 1 });
        for (let i = 0; i < 63; i++) keepExit50({ domain, index: 2000 + i, number: i, address: "lrbpq2_a" + i, amount: 1, at: 2 + i });
        const order = JSON.parse(store.get("logos-shielded50-exits")).map(e => e.index);
        migrateExits504(A, domain, i => "lrbpq2_a" + (i - 2000));
        const after = JSON.parse(store.get("logos-shielded50-exits"));
        expect(after.map(e => e.index)).toEqual(order);                         // same entries, same places
        expect(after.filter(e => e.domain === A).length).toBe(63);
        expect(exits50(B).map(e => e.address)).toEqual(["lrbpq2_bob_only"]);
        for (let i = 0; i < EXIT_CAP50 + 10; i++) keepExit50({ domain: A, index: 3000 + i, number: i, address: "x" + i, amount: 1, at: 100 + i });
        expect(exits50(A).length).toBe(EXIT_CAP50);
        expect(exits50(B).map(e => e.address)).toEqual(["lrbpq2_bob_only"]);
        // only the writer migrates
        reset504();
        expect(() => migrateExits504(A, domain, () => "")).toThrow(OTHER_TAB504);
        browser.held.clear();
        expect(await acquire504({ locks: browser })).toEqual({ held: true });
    });

    it("#7: a new top-up while an earlier deposit is outstanding needs the user's acknowledgement", async () => {
        await wipe();
        const node = lab();
        node.payMode = "hang";
        await one504({ chain: node.chain, keys: alice, kind: "shield", pay: node.pay, ...fast, build: w => prepareShield50(alice, w, 300_000) }).catch(() => {});
        expect(outstanding504(A).length).toBe(1);
        node.payMode = undefined;
        const plan = planFor(await scan504(node.chain, alice));
        expect(plan.topUp).toBeGreaterThan(0);
        const paidBefore = node.paid.length;
        await expect(run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: OUTSTANDING504 });
        expect(node.paid.length).toBe(paidBefore);
        const r = await run504({ chain: node.chain, keys: alice, plan, to: bob.address, pay: node.pay, ackOutstanding: true, ...fast });
        expect(r.heights.length).toBe(2);
        expect(node.paid.length).toBe(paidBefore + 1);
        // the Send screen never replaces a job whose outcome is unknown
        expect(terminal504({ running: false, outcome: "unknown" })).toBe(false);
    }, 240_000);

    it("#8: the final step may spend only the confirmed parts plus the part the top-up created (before the delay too)", async () => {
        await wipe();
        const node = lab();
        const view = await fund(node, alice, 40_783);                          // one 40 000 part
        const plan = plan504({ final: "unshield", amount: 100_000, notes: view.notes, openBalance: 5_000_000, ordinaryFee: FEE, shieldedFee: FEE50 });
        expect(plan.steps[0]).toEqual({ kind: "shield", value: 62_000 });
        expect(plan.finalSpends).toEqual(["@out", view.notes[0].nf].sort());
        // an exact-value 100 783 part arrives while the top-up settles
        const exact = await prepareShield50(alice, view, 101_566);
        let arrived = false;
        await expect(run504({ chain: node.chain, keys: alice, plan, to: carolRid, pay: async (d, a, o) => {
            const id = await node.pay(d, a, o);
            if (!arrived) { arrived = true; node.append(exact.op); }
            return id;
        }, delay: true, delayMs: () => 600, ...fast }))
            .rejects.toMatchObject({ outcome: "not-sent", message: expect.stringMatching(/после подготовки: перевод потратил бы не те части/) });
        expect(arrived).toBe(true);
        expect(node.posts.filter(op => op.pub_out !== 0 && op.pub_out !== "0").length).toBe(0);   // no withdrawal reached the node
    }, 240_000);

    it("#9: recovery walks past a long run of unused exit indices", async () => {
        const used = new Set([0x40000000 + 3, 0x40000000 + 3 + RECOVERY_GAP50 - 1]);
        const found = await recoverExits50({ address: i => "a" + i, lookup: async a => used.has(Number(a.slice(1))) ? { balance: "5", nonce: "0" } : { balance: "0", nonce: "0" } });
        expect(RECOVERY_GAP50).toBeGreaterThanOrEqual(20);
        expect(found.map(f => f.n)).toEqual([3, 3 + RECOVERY_GAP50 - 1]);
    });

    it("#10: expiry and reconciliation read the full snapshot only: no request about a particular nullifier", async () => {
        await wipe();
        const node = lab();
        await fund(node, alice, 1_000_000);
        const kept = await keptUnshield(node);
        const view = await fund(node, bob, 10_000);
        expect(view).toBeTruthy();
        await mark504(A, kept.op.nf[0], { lastSubmitAt: Date.now() - EXPIRY504 - 1000 });
        node.nullifierReads = 0;
        const snap = await scan504(node.chain, alice);
        expect(snap).toMatchObject({ headAt: expect.any(Number), finalized: expect.any(Number) });
        expect((await reconcile504(A, snap, { chain: node.chain })).expired.map(p => p.op.nf[0])).toEqual([kept.op.nf[0]]);
        expect(node.nullifierReads).toBe(0);
    }, 180_000);

    it("#11: a two-step withdrawal warns from the parts the withdrawal itself will spend, the new part included", () => {
        const big = { ops: 1000, fee: FEE50 };
        const notes = [note(40_000, { height: 10 }), note(32_000, { height: 10 }), note(29_566, { height: 10 })];
        const plan = plan504({ final: "unshield", amount: 100_000, notes, openBalance: null, ordinaryFee: FEE, shieldedFee: FEE50 });
        expect(plan.steps.map(s => s.kind)).toEqual(["merge", "unshield"]);
        expect(plan.finalInputs.map(n => n.nf).sort()).toEqual(["@out", "nf29566"]);
        const r = privacy504(plan, { state: big, height: 5000, notes, recipient: carolRid, mainAddress: "lrbpq2_me" });
        const all = r.details.join(" ");
        expect(all).toMatch(/выводите ноту целиком/);
        expect(all).toMatch(/Нота пришла только что/);
        const topUp = plan504({ final: "unshield", amount: 100_000, notes: [], openBalance: 5_000_000, ordinaryFee: FEE, shieldedFee: FEE50 });
        expect(privacy504(topUp, { state: big, height: 5000, notes: [], recipient: carolRid }).details.join(" ")).toMatch(/только что/);
        expect(exitWarnings50).toBeTypeOf("function");
    });
});
