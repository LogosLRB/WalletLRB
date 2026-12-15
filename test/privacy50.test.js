// LRB50 candidate: wallet guidance against linking pool entries and exits.
import { describe, it, expect, vi, afterEach } from "vitest";
import {
    isRound50, roundDown50, shieldWarnings50, exitWarnings50, randomDelay50, wait50, parseTrace50,
    connection50, wasmAvailable50, MIN_OPS50, MIN_AGE50, DELAY50,
    plural50, freshExit50, recoverExits50, reserveExit50, exitNumber50, EXIT_BASE50,
} from "../src/privacy50.js";
import { FEE50 } from "../src/shielded50.js";
import { RECOVERY_GAP50 } from "../src/privacy50.js";

const big = { ops: MIN_OPS50 + 10 };

describe("privacy50 amounts", () => {
    it("treats amounts with at most two significant digits as round", () => {
        for (const v of [1, 10, 9000, 10000, 50000, 120000, 1_500_000, 2_000_000]) expect(isRound50(v)).toBe(true);
        for (const v of [9217, 2217, 2434, 123, 1_234_567]) expect(isRound50(v)).toBe(false);
        for (const v of [0, -5, 1.5, NaN]) expect(isRound50(v)).toBe(false);
    });
    it("rounds down to two significant digits", () => {
        expect(roundDown50(9217)).toBe(9200);
        expect(roundDown50(2217)).toBe(2200);
        expect(roundDown50(99)).toBe(99);
        expect(roundDown50(1_234_567)).toBe(1_200_000);
        expect(roundDown50(0)).toBe(null);
        for (const v of [9217, 2217, 1_234_567]) expect(isRound50(roundDown50(v))).toBe(true);
    });
});

describe("privacy50 shield warnings", () => {
    it("warns about a small pool and a non-round public amount", () => {
        const w = shieldWarnings50({ state: { ops: 3 }, amount: 9217 });
        expect(w.join(" ")).toMatch(/всего 3 операции\./);
        expect(w.join(" ")).toMatch(/0,0092 LGN/);
    });
    it("is silent for a round amount in a large pool", () => {
        expect(shieldWarnings50({ state: big, amount: 10000 })).toEqual([]);
    });
    it("warns when the pool size is unknown", () => {
        expect(shieldWarnings50({ state: {}, amount: 10000 }).join(" ")).toMatch(/неизвестен/);
    });
});

describe("privacy50 exit warnings", () => {
    const note = (value, height) => ({ value, height });
    const base = { state: big, height: 10_000, mainAddress: "lrbpq2_main" };
    it("is silent for a round partial exit of an old note to a fresh account", () => {
        expect(exitWarnings50({ ...base, spends: [note(50_000, 1000)], amount: 20_000, recipient: "lrbpq2_new", fresh: true })).toEqual([]);
    });
    it("flags the depositor's own main address", () => {
        const w = exitWarnings50({ ...base, spends: [note(50_000, 1000)], amount: 20_000, recipient: "lrbpq2_main", fresh: false });
        expect(w.join(" ")).toMatch(/основной адрес/);
    });
    it("flags any non-fresh recipient", () => {
        const w = exitWarnings50({ ...base, spends: [note(50_000, 1000)], amount: 20_000, recipient: "lrbpq2_other", fresh: false });
        expect(w.join(" ")).toMatch(/виден всем/);
    });
    it("flags a whole-note exit, a non-round amount and a young note", () => {
        const w = exitWarnings50({ ...base, spends: [note(2217 + FEE50, base.height - 10)], amount: 2217, recipient: "lrbpq2_new", fresh: true });
        const text = w.join(" ");
        expect(text).toMatch(/ноту целиком/);
        expect(text).toMatch(/необычная/);
        expect(text).toMatch(/10 блоков назад/);
    });
    it("uses the youngest spent note for the age", () => {
        const w = exitWarnings50({ ...base, spends: [note(40_000, 1), note(40_000, base.height - MIN_AGE50 + 1)], amount: 50_000, recipient: "x", fresh: true });
        expect(w.join(" ")).toMatch(new RegExp(`${MIN_AGE50 - 1} блоков назад`));
    });
    it("skips the age check when the height is unknown", () => {
        expect(exitWarnings50({ ...base, height: null, spends: [note(50_000, 9999)], amount: 20_000, recipient: "x", fresh: true })).toEqual([]);
    });
});

describe("privacy50 delay", () => {
    it("stays inside the advertised window", () => {
        for (let i = 0; i < 500; i++) {
            const d = randomDelay50();
            expect(d).toBeGreaterThanOrEqual(DELAY50.min);
            expect(d).toBeLessThan(DELAY50.max);
        }
    });
    it("waits and stops when the session changes", async () => {
        vi.useFakeTimers();
        try {
            let live = true;
            const p = wait50(5000, { stillCurrent: () => live });
            const done = expect(p).rejects.toThrow(/не отправлена/);
            await vi.advanceTimersByTimeAsync(2000);
            live = false;
            await vi.advanceTimersByTimeAsync(2000);
            await done;
            const ticks = [];
            const q = wait50(3000, { onTick: s => ticks.push(s) });
            await vi.advanceTimersByTimeAsync(3500);
            await q;
            expect(ticks[0]).toBe(3);
        } finally { vi.useRealTimers(); }
    });
});

describe("privacy50 connection", () => {
    afterEach(() => vi.unstubAllGlobals());
    it("parses the key exchange from the trace", () => {
        expect(parseTrace50("fl=1\nh=x\ntls=TLSv1.3\nkex=X25519MLKEM768\n")).toEqual({ kex: "X25519MLKEM768", tls: "TLSv1.3", pq: true });
        expect(parseTrace50("tls=TLSv1.3\nkex=X25519\n")).toEqual({ kex: "X25519", tls: "TLSv1.3", pq: false });
        expect(parseTrace50("tls=TLSv1.3\n")).toEqual({ kex: null, tls: "TLSv1.3", pq: null });
        expect(parseTrace50("kex=X25519MLKEM768;evil\n").kex).toBe(null);
    });
    it("asks only the same origin and degrades to unknown", async () => {
        const calls = [];
        vi.stubGlobal("fetch", async (url, opts) => { calls.push([url, opts]); return new Response("kex=X25519MLKEM768\ntls=TLSv1.3\n"); });
        expect((await connection50()).pq).toBe(true);
        expect(calls[0][0]).toBe("/cdn-cgi/trace");
        expect(calls[0][1]).toMatchObject({ mode: "same-origin", credentials: "omit", redirect: "error" });
        vi.stubGlobal("fetch", async () => new Response("", { status: 404 }));
        expect((await connection50()).pq).toBe(null);
        vi.stubGlobal("fetch", async () => { throw new TypeError("offline"); });
        expect((await connection50()).pq).toBe(null);
    });
    it("detects WebAssembly", () => {
        expect(wasmAvailable50()).toBe(true);
        vi.stubGlobal("WebAssembly", undefined);
        expect(wasmAvailable50()).toBe(false);
    });
});

describe("privacy50 Russian plurals", () => {
    it("picks the right form", () => {
        const f = ["операция", "операции", "операций"];
        expect([0, 1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 111].map(n => plural50(n, f))).toEqual(
            ["операций", "операция", "операции", "операции", "операций", "операций", "операций", "операций", "операция", "операции", "операций", "операция", "операций"]);
    });
    it("says 'только что' for a note from the last block", () => {
        const w = exitWarnings50({ state: big, height: 100, spends: [{ value: 5_000_000, height: 100 }], amount: 1_000_000, fresh: true });
        expect(w.join(" ")).toMatch(/Нота пришла только что/);
        const one = exitWarnings50({ state: big, height: 101, spends: [{ value: 5_000_000, height: 100 }], amount: 1_000_000, fresh: true });
        expect(one.join(" ")).toMatch(/1 блок назад/);
    });
});

describe("privacy50 exit accounts", () => {
    const addr = i => "lrbpq2_" + i;
    it("never reuses an account the chain has seen, even with a fresh local counter", async () => {
        const used = new Set([addr(EXIT_BASE50 + 1), addr(EXIT_BASE50 + 2)]);
        let last = 0;
        const afters = [];
        const reserve = async after => { afters.push(after); last = Math.max(last, after) + 1; return last; };
        const lookup = async a => used.has(a) ? { balance: a.endsWith("1") ? "0" : "5", nonce: a.endsWith("1") ? "3" : "0" } : { balance: "0", nonce: "0" };
        const r = await freshExit50({ reserve, address: addr, lookup });
        expect(r).toEqual({ n: 3, index: EXIT_BASE50 + 3, address: addr(EXIT_BASE50 + 3), skipped: 2 });
        expect(afters).toEqual([0, 1, 2]);
    });
    it("refuses after too many used accounts in a row and on a broken counter", async () => {
        let last = 0;
        const reserve = async after => (last = Math.max(last, after) + 1);
        await expect(freshExit50({ reserve, address: addr, lookup: async () => ({ balance: "1", nonce: "0" }), limit: 4 }))
            .rejects.toThrow(/Подряд 4/);
        await expect(freshExit50({ reserve: async () => 0, address: addr, lookup: async () => ({ balance: "0", nonce: "0" }) }))
            .rejects.toThrow(/вне диапазона/);
        await expect(freshExit50({ reserve: async () => 1, address: addr, lookup: async () => ({}) , limit: 2 }))
            .rejects.toThrow();
    });
    it("keeps exit accounts apart from stealth indices", () => {
        expect(EXIT_BASE50).toBe(0x40000000);
        expect(exitNumber50(EXIT_BASE50 + 7)).toBe(7);
        expect(exitNumber50(5)).toBe(5);
    });
    it("recovers used exit accounts until RECOVERY_GAP50 (20, review 4 #9) unused in a row", async () => {
        const used = new Set([1, 2, 4, 9].map(n => addr(EXIT_BASE50 + n)));
        const asked = [];
        const lookup = async a => { asked.push(a); return used.has(a) ? { balance: "10", nonce: "0" } : { balance: "0", nonce: "0" }; };
        const found = await recoverExits50({ address: addr, lookup });
        expect(found.map(f => f.n)).toEqual([1, 2, 4, 9]);
        expect(RECOVERY_GAP50).toBe(20);
        expect(asked.length).toBe(9 + RECOVERY_GAP50);
        expect((await recoverExits50({ address: addr, lookup, gap: 5 })).map(f => f.n)).toEqual([1, 2, 4, 9]);
    });
    it("reserves exit numbers from a local counter per wallet and network", async () => {
        await import("fake-indexeddb/auto");
        const root = { ed25519Pub: new Uint8Array(32).fill(1), mlDsaPk: new Uint8Array(1952).fill(2) };
        const other = { ed25519Pub: new Uint8Array(32).fill(3), mlDsaPk: new Uint8Array(1952).fill(2) };
        const d = "ab".repeat(32), e = "cd".repeat(32);
        expect(await reserveExit50(root, d)).toBe(1);
        expect(await reserveExit50(root, d)).toBe(2);
        expect(await reserveExit50(root, d, 10)).toBe(11);
        expect(await reserveExit50(root, d, 3)).toBe(12);
        expect(await reserveExit50(root, e)).toBe(1);
        expect(await reserveExit50(other, d)).toBe(1);
        await expect(reserveExit50(root, "zz")).rejects.toThrow(/Сеть/);
        await expect(reserveExit50(root, d, -1)).rejects.toThrow(/диапазона/);
    });
});
