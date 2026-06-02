// test/bridge.test.js — Sprint S4: USDT-on-ETH bridge.
//
// What's covered:
//   1.  withdrawCanonical returns a 32-byte Uint8Array matching a
//       hardcoded SHA-256 of the v1 wire string, computed independently
//       via `shasum`:
//         printf 'LOGOS:WITHDRAW:v1|<rid>|<amount>|<to>|<req>' | sha256sum
//   2.  signWithdraw returns deterministic 128-char hex sig that
//       verifies under the seed's pub key (round-trip).
//   3.  Different `amount` → different canonical hash.
//   4.  Different `request_id` → different canonical hash (replay).
//   5.  validateEthAddress: accepts 0x+40hex; rejects no-prefix /
//       short / non-hex.
//   6.  validateAmount: accepts "100.5" / "1"; rejects "0" / "" /
//       "-1" / "abc" / exponent.
//   7.  getQuote enforces direction ∈ {lgn_to_usdt, usdt_to_lgn}.
//   8.  submitWithdraw stub flow: chain.bridgeWithdraw receives the
//       correct body shape (rid, network=ETH, token=USDT, amount,
//       to_address, request_id, sig_hex, basic_auth_password) and
//       activity is recorded.
//   9.  Chain HTTP 401 → BridgeAuthError typed surface.
//  10.  Quote URL building (integration-level): a stubbed `fetch`
//       captures `/wallet-api/v1/quote?amount=100&direction=lgn_to_usdt`
//       — confirms ChainClient builds the GET-with-query shape (NOT
//       the v559 POST-with-ignored-body bug).
//  11.  bridgeWithdraw builds `Authorization: Basic <base64(rid:pw)>`
//       header but never echoes the password into the body or stores
//       it on `this`.
//  12.  BRIDGE_NETWORKS shape pinned to USDT/ETH.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";

import {
    BRIDGE_NETWORKS,
    BridgeAuthError,
    BridgeError,
    BridgeQuoteError,
    BridgeWithdrawError,
    WITHDRAW_SIG_VERSION,
    getQuote,
    signWithdraw,
    submitWithdraw,
    validateAmount,
    validateEthAddress,
    withdrawCanonical,
} from "../src/bridge.js";
import { ChainClient } from "../src/rpc.js";

// ─── helpers ────────────────────────────────────────────────────

const TEST_RID = "3BM12RB7UZbRkqHMRbaxyv9SsLVBntu6qRQAY3NojGKZ";
const TEST_AMOUNT = "100.5";
const TEST_TO = "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb1";
const TEST_REQ = "req-001";

function hex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
}

function makeStubChain({ withdrawResp = null, withdrawThrow = null } = {}) {
    const calls = [];
    return {
        calls,
        async bridgeBalances(rid) {
            calls.push(["bridgeBalances", rid]);
            return { rid, addresses: {}, balances: {} };
        },
        async bridgeQuote(args) {
            calls.push(["bridgeQuote", args]);
            return {
                direction: args.direction,
                input_amount: args.amount,
                rate: "1.0",
                fee_pct: "0.5",
                fee: "0.5",
                output_amount: "99.5",
            };
        },
        async bridgeTopupRequest(body) {
            calls.push(["bridgeTopupRequest", body]);
            return {
                address: "0xdeadbeef" + "0".repeat(32),
                token: body.token,
                network: body.network,
                rid: body.rid,
            };
        },
        async bridgeWithdraw(body) {
            calls.push(["bridgeWithdraw", body]);
            if (withdrawThrow) throw withdrawThrow;
            return withdrawResp ?? {
                ok: true,
                request_id: body.request_id,
                txid: "0xabc",
                status: "broadcasted",
            };
        },
        async bridgeWithdrawStatus(rid) {
            calls.push(["bridgeWithdrawStatus", rid]);
            return { request_id: rid, status: "broadcasted", txid: "0xabc" };
        },
    };
}

function makeStubSession() {
    const ed25519Seed = new Uint8Array(32).fill(7);
    const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
    return { secrets: { ed25519Seed, ed25519Pub } };
}

// ─── tests ──────────────────────────────────────────────────────

describe("bridge — canonical bytes v1", () => {
    it("hardcoded SHA-256 of v1 wire string (rid=…/amount=100.5/to=0x…/req=req-001)", () => {
        // printf 'LOGOS:WITHDRAW:v1|3BM12RB7UZbRkqHMRbaxyv9SsLVBntu6qRQAY3NojGKZ|100.5|0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb1|req-001' | sha256sum
        // → 8fcd8c425c29e1a6184420141abb0a1b02447f041bc33fccbf1fcc4215b4f427
        const got = withdrawCanonical({
            rid: TEST_RID,
            amount: TEST_AMOUNT,
            to_address: TEST_TO,
            request_id: TEST_REQ,
        });
        expect(got).toBeInstanceOf(Uint8Array);
        expect(got.length).toBe(32);
        expect(hex(got)).toBe(
            "8fcd8c425c29e1a6184420141abb0a1b02447f041bc33fccbf1fcc4215b4f427",
        );
    });

    it("WITHDRAW_SIG_VERSION pinned at v1 and BRIDGE_NETWORKS only USDT/ETH", () => {
        expect(WITHDRAW_SIG_VERSION).toBe("v1");
        expect(BRIDGE_NETWORKS.length).toBe(1);
        expect(BRIDGE_NETWORKS[0].network).toBe("ETH");
        expect(BRIDGE_NETWORKS[0].token).toBe("USDT");
    });

    it("different amount → different hash", () => {
        const h1 = hex(withdrawCanonical({
            rid: TEST_RID, amount: TEST_AMOUNT, to_address: TEST_TO, request_id: TEST_REQ,
        }));
        const h2 = hex(withdrawCanonical({
            rid: TEST_RID, amount: "200.0", to_address: TEST_TO, request_id: TEST_REQ,
        }));
        expect(h1).not.toBe(h2);
        expect(h2).toBe(
            "271cfed13e488e146e97c24e64b96a96bd140250433393d184323890c0903177",
        );
    });

    it("different request_id → different hash (replay protection)", () => {
        const h1 = hex(withdrawCanonical({
            rid: TEST_RID, amount: TEST_AMOUNT, to_address: TEST_TO, request_id: TEST_REQ,
        }));
        const h2 = hex(withdrawCanonical({
            rid: TEST_RID, amount: TEST_AMOUNT, to_address: TEST_TO, request_id: "req-002",
        }));
        expect(h1).not.toBe(h2);
        expect(h2).toBe(
            "da3fd0db4368f64f0e8b6c53ea0c88b50c96719bed051fe64c82302fa91e137c",
        );
    });
});

describe("bridge — signWithdraw", () => {
    it("deterministic 128-char hex sig that verifies under the seed's pub key", () => {
        const seed = new Uint8Array(32).fill(7);
        const args = {
            rid: TEST_RID,
            amount: TEST_AMOUNT,
            to_address: TEST_TO,
            request_id: TEST_REQ,
        };
        const sig_hex = signWithdraw(args, seed);
        expect(typeof sig_hex).toBe("string");
        expect(sig_hex).toMatch(/^[0-9a-f]{128}$/);

        // Round-trip.
        const pub = ed25519.getPublicKey(seed);
        const sig = Uint8Array.from(sig_hex.match(/.{2}/g).map((b) => parseInt(b, 16)));
        const hash = withdrawCanonical(args);
        expect(ed25519.verify(sig, hash, pub)).toBe(true);

        // Tamper detection.
        const tamper = withdrawCanonical({ ...args, amount: "999.9" });
        expect(ed25519.verify(sig, tamper, pub)).toBe(false);
    });

    it("throws TypeError on bad seed shape", () => {
        const args = {
            rid: TEST_RID, amount: TEST_AMOUNT, to_address: TEST_TO, request_id: TEST_REQ,
        };
        expect(() => signWithdraw(args, new Uint8Array(31))).toThrow(TypeError);
        expect(() => signWithdraw(args, "not-a-buffer")).toThrow(TypeError);
    });
});

describe("bridge — validation", () => {
    it("validateEthAddress accepts 0x+40hex, rejects everything else", () => {
        expect(() => validateEthAddress(TEST_TO)).not.toThrow();
        expect(() => validateEthAddress("742d35Cc6634C0532925a3b844Bc9e7595f0bEb1"))
            .toThrow(BridgeWithdrawError); // no 0x prefix
        expect(() => validateEthAddress("0x123")).toThrow(BridgeWithdrawError); // too short
        expect(() => validateEthAddress("0xZZ" + "z".repeat(38)))
            .toThrow(BridgeWithdrawError); // non-hex
        expect(() => validateEthAddress("")).toThrow(BridgeWithdrawError);
        expect(() => validateEthAddress(null)).toThrow(BridgeWithdrawError);
    });

    it("validateAmount accepts positive decimals, rejects 0/empty/garbage", () => {
        expect(() => validateAmount("100.5")).not.toThrow();
        expect(() => validateAmount("1")).not.toThrow();
        expect(() => validateAmount("0.000001")).not.toThrow();

        expect(() => validateAmount("0")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("0.0")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("-1")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("abc")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("1e5")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("1.")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount(".5")).toThrow(BridgeWithdrawError);
        expect(() => validateAmount("1".repeat(101))).toThrow(BridgeWithdrawError);
    });

    it("getQuote rejects unknown direction with BridgeQuoteError", async () => {
        const chain = makeStubChain();
        await expect(
            getQuote(chain, { amount: "1", direction: "bad_dir" }),
        ).rejects.toBeInstanceOf(BridgeQuoteError);
        expect(chain.calls.length).toBe(0);
    });
});

describe("bridge — submitWithdraw (stub chain)", () => {
    it("posts the expected v1 body with network=ETH/token=USDT + Basic-Auth password passthrough", async () => {
        const chain = makeStubChain();
        const session = makeStubSession();

        const resp = await submitWithdraw(chain, session, {
            amount: TEST_AMOUNT,
            to_address: TEST_TO,
            password: "hunter2",
            request_id: TEST_REQ,
        });
        expect(resp.ok).toBe(true);
        expect(resp.request_id).toBe(TEST_REQ);

        expect(chain.calls.length).toBe(1);
        expect(chain.calls[0][0]).toBe("bridgeWithdraw");
        const body = chain.calls[0][1];

        // RID derived from session pub.
        const expectedRid = bs58.encode(session.secrets.ed25519Pub);
        expect(body.rid).toBe(expectedRid);

        // Pair pinned.
        expect(body.network).toBe("ETH");
        expect(body.token).toBe("USDT");

        // Wire fields.
        expect(body.amount).toBe(TEST_AMOUNT);
        expect(body.to_address).toBe(TEST_TO);
        expect(body.request_id).toBe(TEST_REQ);
        expect(body.sig_hex).toMatch(/^[0-9a-f]{128}$/);

        // Critical: the password must reach the client method, where it
        // becomes a header. It is NOT a body field.
        expect(body.basic_auth_password).toBe("hunter2");
    });

    it("rejects bad password / amount / to_address up front (no chain call)", async () => {
        const chain = makeStubChain();
        const session = makeStubSession();

        await expect(
            submitWithdraw(chain, session, {
                amount: TEST_AMOUNT,
                to_address: TEST_TO,
                password: "", // empty
            }),
        ).rejects.toBeInstanceOf(BridgeAuthError);

        await expect(
            submitWithdraw(chain, session, {
                amount: "0",
                to_address: TEST_TO,
                password: "pw",
            }),
        ).rejects.toBeInstanceOf(BridgeWithdrawError);

        await expect(
            submitWithdraw(chain, session, {
                amount: TEST_AMOUNT,
                to_address: "0xdeadbeef",
                password: "pw",
            }),
        ).rejects.toBeInstanceOf(BridgeWithdrawError);

        expect(chain.calls.length).toBe(0);
    });

    it("chain HTTP 401 → BridgeAuthError typed surface", async () => {
        const httpErr = Object.assign(new Error("HTTP 401"), {
            status: 401,
            body: { detail: "bad credentials" },
        });
        const chain = makeStubChain({ withdrawThrow: httpErr });
        const session = makeStubSession();

        await expect(
            submitWithdraw(chain, session, {
                amount: TEST_AMOUNT,
                to_address: TEST_TO,
                password: "wrong",
            }),
        ).rejects.toBeInstanceOf(BridgeAuthError);
    });
});

describe("bridge — ChainClient URL building (integration)", () => {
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

    it("bridgeQuote builds GET with ?amount=&direction= (not POST)", async () => {
        const captured = mockFetchOk({
            direction: "lgn_to_usdt", input_amount: "100", rate: "1",
            fee_pct: "0", fee: "0", output_amount: "100",
        });
        const chain = new ChainClient("https://example.test/api");
        const q = await chain.bridgeQuote({
            amount: "100",
            direction: "lgn_to_usdt",
        });
        expect(q.output_amount).toBe("100");

        expect(captured.calls.length).toBe(1);
        const c = captured.calls[0];
        expect(c.init.method).toBe("GET");
        expect(c.url).toBe(
            "https://example.test/wallet-api/v1/quote?amount=100&direction=lgn_to_usdt",
        );
    });

    it("bridgeWithdraw sets Authorization: Basic <base64(rid:pw)> + no password in body", async () => {
        const captured = mockFetchOk({
            ok: true, request_id: "rq", txid: "0xabc", status: "broadcasted",
        });
        const chain = new ChainClient("https://example.test/api");
        await chain.bridgeWithdraw({
            rid: TEST_RID,
            network: "ETH",
            token: "USDT",
            amount: TEST_AMOUNT,
            to_address: TEST_TO,
            request_id: "rq",
            sig_hex: "ff".repeat(64),
            basic_auth_password: "hunter2",
        });
        const c = captured.calls[0];
        expect(c.init.method).toBe("POST");
        expect(c.url).toBe("https://example.test/wallet-api/v1/withdraw");

        // Auth header present.
        const expectedAuth =
            "Basic " + Buffer.from(`${TEST_RID}:hunter2`, "utf-8").toString("base64");
        expect(c.init.headers.Authorization).toBe(expectedAuth);

        // Password NOT in body.
        const sent = JSON.parse(c.init.body);
        expect(sent.basic_auth_password).toBeUndefined();
        expect(sent.password).toBeUndefined();
        expect(sent.rid).toBe(TEST_RID);
        expect(sent.network).toBe("ETH");
        expect(sent.token).toBe("USDT");

        // No client-side storage either.
        expect(JSON.stringify(chain)).not.toContain("hunter2");
    });
});
