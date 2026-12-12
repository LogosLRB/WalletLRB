import { afterEach, describe, expect, it, vi } from "vitest";
import { ChainClient, RpcParseError } from "../src/rpc.js";

afterEach(() => vi.unstubAllGlobals());

describe("finalized history client", () => {
    it("round-trips an opaque cursor and preserves exact monetary values", async () => {
        const page = { items: [{ amount: "18446744073709551615" }], has_more: true, next_cursor: "abcd", snapshot_height: 90, snapshot_hash: "a".repeat(64) };
        const fetch = vi.fn(async () => Response.json(page));
        vi.stubGlobal("fetch", fetch);
        const chain = new ChainClient("http://127.0.0.1:8123");
        expect(await chain.finalizedHistory("synthetic", { limit: 89, cursor: "efab" })).toEqual(page);
        expect(fetch.mock.calls[0][0]).toBe("http://127.0.0.1:8123/archive/finalized/history/synthetic?limit=89&cursor=efab");
    });

    it("refuses a response with contradictory continuation fields", async () => {
        vi.stubGlobal("fetch", async () => Response.json({ items: [], has_more: true, next_cursor: null, snapshot_height: 90, snapshot_hash: "a".repeat(64) }));
        const chain = new ChainClient("http://127.0.0.1:8123");
        await expect(chain.finalizedHistory("synthetic")).rejects.toBeInstanceOf(RpcParseError);
    });
});
