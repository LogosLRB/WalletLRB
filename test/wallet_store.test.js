// wallet_store coverage — defaults, atomic update, list append +
// dedupe + bound, scan cursor, destroy.

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
    appendList,
    defaultState,
    destroyState,
    getState,
    markInboxSpent,
    putState,
    setScanCursor,
    update,
} from "../src/wallet_store.js";

beforeEach(async () => destroyState());
afterEach(async () => destroyState());

describe("wallet_store defaults", () => {
    it("getState returns defaults when no record exists", async () => {
        const s = await getState();
        expect(s.theme).toBe("dark");
        expect(s.rpcUrl).toBe("");
        expect(s.inbox).toEqual([]);
        expect(s.activity).toEqual([]);
        expect(s.scanCursor).toEqual({});
        expect(s.registryStatus).toBe("unknown");
    });

    it("defaultState() shape is JSON-serializable", () => {
        const s = defaultState();
        expect(JSON.parse(JSON.stringify(s))).toEqual(s);
    });
});

describe("update() — atomic merge", () => {
    it("merges a patch onto the current record", async () => {
        await update({ rpcUrl: "http://example:8080", theme: "dark" });
        const s = await getState();
        expect(s.rpcUrl).toBe("http://example:8080");
        expect(s.theme).toBe("dark");
        // unrelated defaults preserved
        expect(s.inbox).toEqual([]);
    });

    it("two sequential updates compose", async () => {
        await update({ rpcUrl: "u1" });
        await update({ theme: "light" });
        const s = await getState();
        expect(s.rpcUrl).toBe("u1");
        expect(s.theme).toBe("light");
    });

    it("rejects non-object patch", async () => {
        await expect(update(null)).rejects.toThrow();
        await expect(update("nope")).rejects.toThrow();
    });
});

describe("appendList — inbox + activity", () => {
    it("appends to inbox", async () => {
        await appendList("inbox", { tx_id: "t1", amount: 100 });
        await appendList("inbox", { tx_id: "t2", amount: 200 });
        const s = await getState();
        expect(s.inbox.length).toBe(2);
        expect(s.inbox.map((x) => x.tx_id)).toEqual(["t1", "t2"]);
    });

    it("appends to activity", async () => {
        await appendList("activity", { kind: "send", txid: "t1", amount: 100, ts: 1 });
        await appendList("activity", { kind: "receive", txid: "t2", amount: 200, ts: 2 });
        const s = await getState();
        expect(s.activity.length).toBe(2);
        expect(s.activity[0].kind).toBe("send");
    });

    it("dedupeBy short-circuits on key collision", async () => {
        const dedupeBy = (x) => x.tx_id;
        const r1 = await appendList("inbox", { tx_id: "t1", amount: 100 }, { dedupeBy });
        const r2 = await appendList("inbox", { tx_id: "t1", amount: 999 }, { dedupeBy });
        expect(r1).toEqual({ duplicate: false });
        expect(r2).toEqual({ duplicate: true });
        const s = await getState();
        expect(s.inbox.length).toBe(1);
        expect(s.inbox[0].amount).toBe(100); // first won, second dropped
    });

    it("maxItems trims from the head", async () => {
        for (let i = 0; i < 5; i++) {
            await appendList("activity", { kind: "send", ts: i }, { maxItems: 3 });
        }
        const s = await getState();
        expect(s.activity.length).toBe(3);
        expect(s.activity.map((x) => x.ts)).toEqual([2, 3, 4]);
    });

    it("rejects unknown field", async () => {
        await expect(appendList("garbage", {})).rejects.toThrow(/unsupported field/);
    });
});

describe("markInboxSpent", () => {
    it("flags spent=true for the matching tx_id", async () => {
        await appendList("inbox", { tx_id: "t1", amount: 100, spent: false });
        await appendList("inbox", { tx_id: "t2", amount: 200, spent: false });
        await markInboxSpent("t1");
        const s = await getState();
        expect(s.inbox.find((x) => x.tx_id === "t1").spent).toBe(true);
        expect(s.inbox.find((x) => x.tx_id === "t2").spent).toBe(false);
    });
    it("no-op when tx_id missing", async () => {
        await appendList("inbox", { tx_id: "t1", amount: 100 });
        await markInboxSpent("doesnt_exist");
        const s = await getState();
        expect(s.inbox[0].spent).toBeUndefined();
    });
});

describe("setScanCursor", () => {
    it("sets and gets back the cursor", async () => {
        await setScanCursor("ALICE_RID", 100);
        await setScanCursor("BOB_RID", 250);
        const s = await getState();
        expect(s.scanCursor).toEqual({ ALICE_RID: 100, BOB_RID: 250 });
    });
    it("setting same rid overwrites", async () => {
        await setScanCursor("ALICE_RID", 100);
        await setScanCursor("ALICE_RID", 200);
        const s = await getState();
        expect(s.scanCursor.ALICE_RID).toBe(200);
    });
    it("rejects bad inputs", async () => {
        await expect(setScanCursor("", 1)).rejects.toThrow();
        await expect(setScanCursor("OK", -1)).rejects.toThrow();
        await expect(setScanCursor("OK", NaN)).rejects.toThrow();
    });
});

describe("putState", () => {
    it("overwrites the entire record", async () => {
        const s0 = defaultState();
        s0.rpcUrl = "http://x";
        s0.theme = "light";
        s0.inbox = [{ tx_id: "tA" }];
        await putState(s0);
        const s1 = await getState();
        expect(s1.rpcUrl).toBe("http://x");
        expect(s1.inbox.length).toBe(1);
    });
});

describe("destroyState", () => {
    it("wipes the record so getState returns defaults again", async () => {
        await update({ rpcUrl: "http://x" });
        await destroyState();
        const s = await getState();
        expect(s.rpcUrl).toBe("");
    });
});
