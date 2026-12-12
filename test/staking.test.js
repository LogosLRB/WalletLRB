// test/staking.test.js — Sprint S3: v559 parity for Stake actions.
//
// What's covered:
//   1.  stakeCanonicalV2 returns 32-byte Uint8Array matching a
//       hardcoded SHA-256 of the v2 wire string. Hash computed
//       independently of staking.js via `shasum`:
//         printf "LOGOS:STAKE:v2|delegate|TEST_RID|TEST_VALIDATOR|1000000|1" | sha256sum
//   2.  stakeCanonicalV2 throws TypeError on an unknown action.
//   3.  STAKE_COOLDOWN_BLOCKS pinned at 6765 (chain constant; UI uses it).
//   4.  signStakeAction returns deterministic 128-char hex (Ed25519,
//       64-byte sig) and the signature verifies under the public key
//       derived from the same seed.
//   5.  Cross-action replay protection: same rid/validator/amount/nonce
//       but different `action` → different canonical hash.
//   6.  Within-action replay protection: bumping `stake_nonce` alone
//       changes the canonical hash.
//   7.  amount=0 is a valid canonical for claim/harvest/undelegate
//       (no throw, hash differs per action).
//   8.  validateValidatorRid throws StakeBadValidator on bad input
//       (empty / non-base58 / wrong decoded length).
//   9.  delegate(stubChain, stubSession, …) makes the right two RPCs
//       (stakeNonce → stakeDelegate) and forms the body with version:"v2",
//       the freshly-fetched stake_nonce, and a non-empty sig_hex.
//   10. Chain 409 → submitStakeAction surfaces StakeNonceConflict
//       (typed) so the UI can render a friendly retry message.
//   11. signStakeAction throws on bad seed shape (architectural sanity).

import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2";
import { ed25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";

import {
    STAKE_ACTIONS,
    STAKE_COOLDOWN_BLOCKS,
    STAKE_SIG_VERSION,
    StakeBadValidator,
    StakeNonceConflict,
    StakeError,
    claim,
    delegate,
    harvest,
    signStakeAction,
    stakeCanonicalV2,
    undelegate,
    validateValidatorRid,
} from "../src/staking.js";

// ─── helpers ────────────────────────────────────────────────────

function hex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
}

function makeValidatorRid(fillByte = 0x42) {
    return bs58.encode(new Uint8Array(32).fill(fillByte));
}

function makeStubChain({ nonce = 1, ok = true, deleg = null, throwOnDeleg = null } = {}) {
    const calls = [];
    return {
        calls,
        async stakeNonce(rid) {
            calls.push(["stakeNonce", rid]);
            return { ok: true, next: nonce };
        },
        async stakeDelegate(body) {
            calls.push(["stakeDelegate", body]);
            if (throwOnDeleg) throw throwOnDeleg;
            return deleg ?? { ok, delegated: body.amount, harvested: 0 };
        },
        async stakeUndelegate(body) {
            calls.push(["stakeUndelegate", body]);
            return { ok };
        },
        async stakeClaim(body) {
            calls.push(["stakeClaim", body]);
            return { ok };
        },
        async stakeHarvest(body) {
            calls.push(["stakeHarvest", body]);
            return { ok, reward: 0 };
        },
    };
}

function makeStubSession() {
    // Deterministic Ed25519 seed; derive the matching pub key via @noble.
    const ed25519Seed = new Uint8Array(32).fill(7);
    const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
    return {
        secrets: { ed25519Seed, ed25519Pub },
    };
}

// ─── tests ──────────────────────────────────────────────────────

describe("staking — canonical bytes v2", () => {
    it("hardcoded SHA-256 of v2 wire string (delegate / amount=1_000_000 / nonce=1)", () => {
        // Independently computed via:
        //   printf 'LOGOS:STAKE:v2|delegate|TEST_RID|TEST_VALIDATOR|1000000|1' | sha256sum
        // → 419b620a4f80f128d10943449713433984f4c0ca898aa4d9da45aae68c965ed8
        const got = stakeCanonicalV2({
            action: "delegate",
            rid: "TEST_RID",
            validator: "TEST_VALIDATOR",
            amount: 1_000_000n,
            stake_nonce: 1,
        });
        expect(got).toBeInstanceOf(Uint8Array);
        expect(got.length).toBe(32);
        expect(hex(got)).toBe(
            "419b620a4f80f128d10943449713433984f4c0ca898aa4d9da45aae68c965ed8",
        );
    });

    it("throws TypeError on unknown action", () => {
        expect(() =>
            stakeCanonicalV2({
                action: "burn", // not in STAKE_ACTIONS
                rid: "TEST_RID",
                validator: "TEST_VALIDATOR",
                amount: 0n,
                stake_nonce: 1,
            }),
        ).toThrow(TypeError);
    });

    it("STAKE_COOLDOWN_BLOCKS is pinned at 6765 (chain constant)", () => {
        expect(STAKE_COOLDOWN_BLOCKS).toBe(6765);
        expect(STAKE_SIG_VERSION).toBe("v2");
        expect(STAKE_ACTIONS).toEqual(["delegate", "undelegate", "claim", "harvest"]);
    });

    it("cross-action replay: same {rid,validator,amount,nonce}, different action → different hash", () => {
        const base = {
            rid: "TEST_RID",
            validator: "TEST_VALIDATOR",
            amount: 1_000_000n,
            stake_nonce: 1,
        };
        const h_del = hex(stakeCanonicalV2({ ...base, action: "delegate" }));
        const h_und = hex(stakeCanonicalV2({ ...base, action: "undelegate" }));
        const h_clm = hex(stakeCanonicalV2({ ...base, action: "claim" }));
        const h_hrv = hex(stakeCanonicalV2({ ...base, action: "harvest" }));
        const all = new Set([h_del, h_und, h_clm, h_hrv]);
        expect(all.size).toBe(4); // all distinct
        // Pin one cross-class reference too (undelegate variant).
        expect(h_und).toBe(
            "a5968e94db8c4766117e31c943c0b50ae0e6cb63b8104cd8004637a71bfbf197",
        );
    });

    it("within-action replay: bumping stake_nonce alone changes hash", () => {
        const base = {
            action: "delegate",
            rid: "TEST_RID",
            validator: "TEST_VALIDATOR",
            amount: 1_000_000n,
        };
        const h_n1 = hex(stakeCanonicalV2({ ...base, stake_nonce: 1 }));
        const h_n2 = hex(stakeCanonicalV2({ ...base, stake_nonce: 2 }));
        expect(h_n1).not.toBe(h_n2);
        expect(h_n2).toBe(
            "771dec3e19912631bb29c7a0adc1e2b5a1d67b77eedd648d8705ddb57c69cac2",
        );
    });

    it("amount=0 valid canonical for claim/harvest/undelegate", () => {
        for (const action of ["claim", "harvest", "undelegate"]) {
            const got = stakeCanonicalV2({
                action,
                rid: "TEST_RID",
                validator: "TEST_VALIDATOR",
                amount: 0n,
                stake_nonce: 5,
            });
            expect(got.length).toBe(32);
        }
        // Pin claim/amount=0/nonce=5.
        expect(
            hex(
                stakeCanonicalV2({
                    action: "claim",
                    rid: "TEST_RID",
                    validator: "TEST_VALIDATOR",
                    amount: 0n,
                    stake_nonce: 5,
                }),
            ),
        ).toBe(
            "de8936a0a1e19277d3dc5f3ebab8b935d376f190d0e8df3477ac82e2a86e3df5",
        );
    });
});

describe("staking — signStakeAction", () => {
    it("returns deterministic 128-char hex sig that verifies under the seed's pub key", () => {
        const seed = new Uint8Array(32).fill(7);
        const args = {
            action: "delegate",
            rid: "TEST_RID",
            validator: "TEST_VALIDATOR",
            amount: 1_000_000n,
            stake_nonce: 1,
        };
        const sig_hex = signStakeAction(args, seed);
        expect(typeof sig_hex).toBe("string");
        expect(sig_hex).toMatch(/^[0-9a-f]{128}$/);

        // Round-trip: derive pub key + verify with @noble.
        const pub = ed25519.getPublicKey(seed);
        const sig = Uint8Array.from(
            sig_hex.match(/.{2}/g).map((b) => parseInt(b, 16)),
        );
        const hash = stakeCanonicalV2(args);
        expect(ed25519.verify(sig, hash, pub)).toBe(true);

        // Tamper: flipping one byte of `args.amount` invalidates the sig.
        const tamperedHash = stakeCanonicalV2({ ...args, amount: 2_000_000n });
        expect(ed25519.verify(sig, tamperedHash, pub)).toBe(false);
    });

    it("throws TypeError on bad seed shape", () => {
        const args = {
            action: "delegate",
            rid: "R",
            validator: "V",
            amount: 0n,
            stake_nonce: 1,
        };
        expect(() => signStakeAction(args, new Uint8Array(31))).toThrow(TypeError);
        expect(() => signStakeAction(args, "not-a-buffer")).toThrow(TypeError);
    });
});

describe("staking — validateValidatorRid", () => {
    it("accepts a valid base58 32-byte RID", () => {
        expect(() => validateValidatorRid(makeValidatorRid())).not.toThrow();
    });

    it("rejects empty / non-base58 / wrong-length RID with StakeBadValidator", () => {
        expect(() => validateValidatorRid("")).toThrow(StakeBadValidator);
        expect(() => validateValidatorRid("0OIl")).toThrow(StakeBadValidator); // banned chars in base58
        // 31-byte buffer encoded → decoded length 31, not 32 → throws.
        const short = bs58.encode(new Uint8Array(31).fill(1));
        expect(() => validateValidatorRid(short)).toThrow(StakeBadValidator);
    });
});

describe("staking — high-level helpers (stub chain)", () => {
    it("delegate() calls stakeNonce → stakeDelegate with v2 body shape", async () => {
        const chain = makeStubChain({ nonce: 17 });
        const session = makeStubSession();
        const validator = makeValidatorRid(0x33);

        const resp = await delegate(chain, session, {
            validator,
            amount_micro: 2_500_000n,
        });
        expect(resp.ok).toBe(true);

        // Two RPC calls, in order.
        expect(chain.calls.length).toBe(2);
        expect(chain.calls[0][0]).toBe("stakeNonce");
        expect(chain.calls[1][0]).toBe("stakeDelegate");

        const body = chain.calls[1][1];
        expect(body.version).toBe("v2");
        expect(body.stake_nonce).toBe(17);
        expect(body.validator).toBe(validator);
        expect(typeof body.rid).toBe("string");
        expect(body.rid.length).toBeGreaterThan(0);
        expect(body.amount).toBe(2_500_000);
        expect(body.sig_hex).toMatch(/^[0-9a-f]{128}$/);
    });

    it("rejects delegate(amount=0) with StakeError before any RPC", async () => {
        const chain = makeStubChain();
        const session = makeStubSession();
        await expect(
            delegate(chain, session, { validator: makeValidatorRid(), amount_micro: 0n }),
        ).rejects.toThrow(StakeError);
        expect(chain.calls.length).toBe(0); // no network touched
    });

    it("rejects bad validator with StakeBadValidator before any RPC", async () => {
        const chain = makeStubChain();
        const session = makeStubSession();
        await expect(
            delegate(chain, session, { validator: "0OIl", amount_micro: 1_000_000n }),
        ).rejects.toThrow(StakeBadValidator);
        expect(chain.calls.length).toBe(0);
    });

    it("chain HTTP 409 → propagates as StakeNonceConflict (typed)", async () => {
        const httpErr = Object.assign(new Error("HTTP 409"), {
            status: 409,
            body: { info: "stake_nonce_race" },
        });
        const chain = makeStubChain({ nonce: 1, throwOnDeleg: httpErr });
        const session = makeStubSession();
        await expect(
            delegate(chain, session, {
                validator: makeValidatorRid(),
                amount_micro: 100n,
            }),
        ).rejects.toBeInstanceOf(StakeNonceConflict);
    });

    it("rejects a partial withdrawal before requesting a nonce", async () => {
        const chain = makeStubChain();
        await expect(undelegate(chain, makeStubSession(), {
            validator: makeValidatorRid(), amount_micro: 10000n,
        })).rejects.toBeInstanceOf(StakeError);
        expect(chain.calls).toEqual([]);
    });

    it("undelegate(0) / claim() / harvest() route to the correct RPC method", async () => {
        const chain = makeStubChain({ nonce: 3 });
        const session = makeStubSession();
        const v = makeValidatorRid(0x77);

        await undelegate(chain, session, { validator: v });
        await claim(chain, session, { validator: v });
        await harvest(chain, session, { validator: v });

        const methods = chain.calls.map(([m]) => m);
        // Each action makes (nonce, action) → 2 calls × 3 actions = 6.
        expect(methods).toEqual([
            "stakeNonce", "stakeUndelegate",
            "stakeNonce", "stakeClaim",
            "stakeNonce", "stakeHarvest",
        ]);

        // claim/harvest send amount=0 in the body.
        const claimBody = chain.calls[3][1];
        const harvestBody = chain.calls[5][1];
        expect(claimBody.amount).toBe(0);
        expect(harvestBody.amount).toBe(0);
        expect(claimBody.version).toBe("v2");
        expect(harvestBody.version).toBe("v2");
    });
});
