// test/dashboard_cards.test.js — Sprint S5: Активы tab cards.
//
// What's covered:
//   1. ChainClient.history(rid) builds /history/<rid> and parses the
//      array response shape captured from production:
//        [{txid, height, from, to, amount, nonce, ts}, ...]
//   2. ChainClient.history(rid, {limit:50}) appends ?limit=50.
//   3. ChainClient.bridgeBalances(rid) returns the external-balances
//      shape Dashboard consumes (balances.ETH / balances.USDT_ERC20).
//   4. formatLgn pinning — exact strings for boundary cases:
//        null → "—",  0 → "0 LGN",  1_000_000 → "1 LGN",
//        5_631_854_960_000 → "5631854.96 LGN" (operator's balance),
//        5_631_854_960_613 → "5631854.960613 LGN" (full 6-frac).
//   5. classifyHistoryDirection — from===rid → "out",
//      to===rid → "in", neither → "other".
//   6. shortRid — deterministic for fixed input (head/tail/ellipsis).
//   7. External balances fallback — bridgeBalances throws → Dashboard
//      *helper logic* surfaces "bridge_unavailable" (we test the
//      decision logic without mounting the full screen).
//   8. Empty history array → render check via helper: an empty `[]`
//      means "История пуста" branch fires (logic-level test, no DOM).
//   9. formatTsRu — "" for null/0/NaN; non-empty for valid unix sec.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ChainClient } from "../src/rpc.js";
import {
    classifyHistoryDirection,
    formatLgn,
    formatTsRu,
    shortRid,
} from "../src/ui/components.js";

const TEST_RID = "3BM12RB7UZbRkqHMRbaxyv9SsLVBntu6qRQAY3NojGKZ";

// Captured fixture — first 3 rows of production response 2026-05-18
// (`GET /api/history/3BM12.../?limit=5`). Used to verify the parser
// accepts the real wire shape verbatim.
const HISTORY_FIXTURE = [
    {
        txid: "9f92cc6841c9574ea4156bb554214b8d4712fce27c6e6ee178c44059089f0475",
        height: 105484,
        from: TEST_RID,
        to: "8KUgvKaypPKdJyzBqBA9GVbTKwfwSW1nCFWY5SaWDWou",
        amount: 2500000000,
        nonce: 1,
        ts: 1777700180,
    },
    {
        txid: "69a2c926c476da19f39048c42be4bda3ec48fcafc148169e29086fcd44d8b245",
        height: 119275,
        from: TEST_RID,
        to: "4zbXiX5ZvtE1LB359biGRw16S6WTqr3QhWFvAmkUWE6X",
        amount: 2500000000,
        nonce: 2,
        ts: 1777732883,
    },
    {
        txid: "9813cbc6d7fb7f922e98dbb26b00909b1b8cf85351d0261622513fb8827cac20",
        height: 147853,
        from: TEST_RID,
        to: "4zbXiX5ZvtE1LB359biGRw16S6WTqr3QhWFvAmkUWE6X",
        amount: 1000000,
        nonce: 3,
        ts: 1777827281,
    },
];

// ─── ChainClient URL building ───────────────────────────────────

describe("dashboard cards — ChainClient.history", () => {
    let originalFetch;
    beforeEach(() => {
        originalFetch = globalThis.fetch;
    });
    afterEach(() => {
        globalThis.fetch = originalFetch;
    });

    function mockFetchOk(jsonBody) {
        const captured = { calls: [] };
        globalThis.fetch = vi.fn(async (url, init) => {
            captured.calls.push({ url: String(url), init: init ?? {} });
            return {
                ok: true,
                status: 200,
                text: async () => JSON.stringify(jsonBody),
            };
        });
        return captured;
    }

    it("builds /api/history/<rid> (no limit) and parses the array response", async () => {
        const captured = mockFetchOk(HISTORY_FIXTURE);
        const chain = new ChainClient("https://example.test/api");
        const out = await chain.history(TEST_RID);

        expect(Array.isArray(out)).toBe(true);
        expect(out.length).toBe(3);
        expect(out[0].txid).toBe(HISTORY_FIXTURE[0].txid);
        expect(out[0].amount).toBe(2500000000);
        expect(out[0].ts).toBe(1777700180);

        expect(captured.calls.length).toBe(1);
        expect(captured.calls[0].init.method).toBe("GET");
        expect(captured.calls[0].url).toBe(
            `https://example.test/api/history/${TEST_RID}`,
        );
    });

    it("appends ?limit=N when opts.limit is supplied", async () => {
        const captured = mockFetchOk([]);
        const chain = new ChainClient("https://example.test/api");
        await chain.history(TEST_RID, { limit: 50 });
        expect(captured.calls[0].url).toBe(
            `https://example.test/api/history/${TEST_RID}?limit=50`,
        );
    });

    it("bridgeBalances returns the shape Dashboard reads (balances.ETH / USDT_ERC20)", async () => {
        const fixture = {
            rid: TEST_RID,
            addresses: { ETH: "0xabc", USDT_ERC20: "0xabc" },
            balances: { ETH: "0.123", USDT_ERC20: "1500.00" },
        };
        const captured = mockFetchOk(fixture);
        const chain = new ChainClient("https://example.test/api");
        const out = await chain.bridgeBalances(TEST_RID);
        expect(out.balances.ETH).toBe("0.123");
        expect(out.balances.USDT_ERC20).toBe("1500.00");
        expect(captured.calls[0].url).toBe(
            `https://example.test/wallet-api/v1/balances/${TEST_RID}`,
        );
    });

    it("history(rid) rejects empty rid up-front with TypeError", async () => {
        const chain = new ChainClient("https://example.test/api");
        await expect(chain.history("")).rejects.toBeInstanceOf(TypeError);
    });
});

// ─── formatLgn pinning ──────────────────────────────────────────

describe("dashboard cards — formatLgn", () => {
    it("null / undefined → em-dash", () => {
        expect(formatLgn(null)).toBe("—");
        expect(formatLgn(undefined)).toBe("—");
    });

    it("0 → '0 LGN'", () => {
        expect(formatLgn(0)).toBe("0 LGN");
        expect(formatLgn(0n)).toBe("0 LGN");
    });

    it("1_000_000 (= 1 LGN) → '1 LGN'", () => {
        expect(formatLgn(1_000_000)).toBe("1 LGN");
    });

    it("operator's balance 5_631_854_960_000 → '5631854.96 LGN'", () => {
        expect(formatLgn(5_631_854_960_000n)).toBe("5631854.96 LGN");
    });

    it("full-6-frac 5_631_854_960_613 → '5631854.960613 LGN'", () => {
        expect(formatLgn(5_631_854_960_613n)).toBe("5631854.960613 LGN");
    });
});

// ─── helpers ─────────────────────────────────────────────────────

describe("dashboard cards — classifyHistoryDirection", () => {
    it("from===rid → out, to===rid → in, neither → other", () => {
        expect(classifyHistoryDirection({ from: "R", to: "X" }, "R")).toBe("out");
        expect(classifyHistoryDirection({ from: "X", to: "R" }, "R")).toBe("in");
        expect(classifyHistoryDirection({ from: "X", to: "Y" }, "R")).toBe("other");
    });

    it("self-transfer (from === to === rid) classifies as out", () => {
        expect(classifyHistoryDirection({ from: "R", to: "R" }, "R")).toBe("out");
    });

    it("null/undefined item safe-classifies as other", () => {
        expect(classifyHistoryDirection(null, "R")).toBe("other");
        expect(classifyHistoryDirection(undefined, "R")).toBe("other");
        expect(classifyHistoryDirection({}, "R")).toBe("other");
    });

    it("works on the captured fixture (rid is sender on all 3 rows)", () => {
        for (const row of HISTORY_FIXTURE) {
            expect(classifyHistoryDirection(row, TEST_RID)).toBe("out");
        }
    });
});

describe("dashboard cards — shortRid", () => {
    it("is deterministic and uses head/tail/ellipsis", () => {
        // Default head=6 tail=6: "3BM12R…NojGKZ"
        expect(shortRid(TEST_RID)).toBe("3BM12R…NojGKZ");
        expect(shortRid(TEST_RID, 8, 8)).toBe("3BM12RB7…Y3NojGKZ");
        // Short input: passthrough.
        expect(shortRid("abc")).toBe("abc");
        expect(shortRid("")).toBe("");
        expect(shortRid(null)).toBe("");
    });
});

// ─── External balances fallback decision ────────────────────────

describe("dashboard cards — external balances fallback decision", () => {
    // Mirror the screen-level logic without mounting Preact:
    // bridgeBalances throws → state goes to "bridge_unavailable".
    async function deriveExtState(chainStub, rid) {
        try {
            const data = await chainStub.bridgeBalances(rid);
            return { data, err: null };
        } catch {
            return { data: null, err: "bridge_unavailable" };
        }
    }

    it("happy path → returns the data, err=null", async () => {
        const chain = {
            async bridgeBalances() {
                return {
                    balances: { ETH: "0.1", USDT_ERC20: "100" },
                };
            },
        };
        const { data, err } = await deriveExtState(chain, TEST_RID);
        expect(err).toBe(null);
        expect(data.balances.ETH).toBe("0.1");
    });

    it("RPC throws → err=bridge_unavailable (no crash, no propagation)", async () => {
        const chain = {
            async bridgeBalances() {
                throw new Error("ECONNRESET");
            },
        };
        const { data, err } = await deriveExtState(chain, TEST_RID);
        expect(data).toBe(null);
        expect(err).toBe("bridge_unavailable");
    });
});

// ─── Empty history branch decision ──────────────────────────────

describe("dashboard cards — empty history branch decision", () => {
    // Mirror the JSX-level branch: when `history != null && length===0`
    // the screen renders the "История пуста" notice. We assert the
    // exact decision tree here with a small helper.
    function emptyNoticeShown(history, err) {
        return !err && history != null && history.length === 0;
    }

    it("[] with no error → empty-notice TRUE", () => {
        expect(emptyNoticeShown([], null)).toBe(true);
    });

    it("null (not-yet-loaded) → empty-notice FALSE", () => {
        expect(emptyNoticeShown(null, null)).toBe(false);
    });

    it("non-empty → empty-notice FALSE", () => {
        expect(emptyNoticeShown(HISTORY_FIXTURE, null)).toBe(false);
    });

    it("[] but error set → empty-notice suppressed in favour of error notice", () => {
        expect(emptyNoticeShown([], "boom")).toBe(false);
    });
});

// ─── formatTsRu safety ──────────────────────────────────────────

describe("dashboard cards — formatTsRu", () => {
    it("null / undefined / 0 / NaN → empty string", () => {
        expect(formatTsRu(null)).toBe("");
        expect(formatTsRu(undefined)).toBe("");
        expect(formatTsRu(0)).toBe("");
        expect(formatTsRu(NaN)).toBe("");
    });

    it("valid unix seconds → non-empty string with digits", () => {
        const out = formatTsRu(1777700180);
        expect(typeof out).toBe("string");
        expect(out.length).toBeGreaterThan(0);
        expect(/\d/.test(out)).toBe(true);
    });
});
