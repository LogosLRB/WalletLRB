// LRB50 candidate: wallet guidance against linking pool entries and exits.
import { describe, it, expect, vi, afterEach } from "vitest";
import {
    isRound50, roundDown50, shieldWarnings50, exitWarnings50, randomDelay50, wait50, parseTrace50,
    connection50, wasmAvailable50, MIN_OPS50, MIN_AGE50, DELAY50,
} from "../src/privacy50.js";
import { FEE50 } from "../src/shielded50.js";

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
        expect(w.join(" ")).toMatch(/всего 3 операций/);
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
