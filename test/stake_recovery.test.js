import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";
import { ChainClient } from "../src/rpc.js";
import { STAKE_COOLDOWN_BLOCKS } from "../src/staking.js";
import { confirmStakeOperation, pendingStakeRecovery, reconcileStakeRecovery,
    stakeClaimable } from "../src/stake_recovery.js";
import { destroyState, getState } from "../src/wallet_store.js";

const url = "http://staking.example.test";
const ed25519Seed = new Uint8Array(32).fill(11);
const ed25519Pub = ed25519.getPublicKey(ed25519Seed);
const session = { secrets: { ed25519Pub, ed25519Seed } };
const rid = bs58.encode(ed25519Pub);
const validator = bs58.encode(new Uint8Array(32).fill(21));
const producer = bs58.encode(new Uint8Array(32).fill(23));
const principal = 1234567;
const exitHeight = 102;
const unlockHeight = exitHeight + STAKE_COOLDOWN_BLOCKS;
const exit = { action: "undelegate", validator };
const claim = { action: "claim", validator };
const json = (body, status = 200) => Response.json(body, { status });
const blockHash = height => height.toString(16).padStart(64, "0");

// Exercise the real RPC parser and IndexedDB journal against a service-path fixture.
function nodeFixture() {
    const node = {
        height: exitHeight - 1,
        finalized: exitHeight - 1,
        nonce: 1,
        position: { rid, validator, amount: principal, height: 85, undelegating: false, undelegate_height: null },
        transactions: new Map(),
        posts: [],
        payouts: 0,
        balance: 0,
        reply: "success",
    };
    vi.stubGlobal("fetch", async (input, request) => {
        const { pathname, searchParams } = new URL(input);
        if (pathname === "/head") return json({ height: node.height, finalized: node.finalized });
        if (pathname === `/stake/my/${rid}`) return json({ delegations: node.position ? [node.position] : [] });
        if (pathname === `/stake/nonce/${rid}`) return json({ rid, current: node.nonce, next: node.nonce + 1 });
        if (pathname.startsWith("/tx_status/")) {
            const txid = pathname.split("/").at(-1);
            const entry = [...node.transactions].find(([, tx]) => tx.id === txid);
            if (!entry) return json({ error: "unknown" }, 404);
            const [height] = entry;
            return json({ txid, height, status: height <= node.finalized && !node.reportIncluded ? "finalized" : "included" });
        }
        if (pathname === "/public/blocks") {
            const first = Number(searchParams.get("from"));
            const limit = Number(searchParams.get("limit"));
            return json({ blocks: Array.from({ length: limit }, (_, i) => {
                const height = first + i;
                const tx = node.transactions.get(height);
                return { height, block_hash: blockHash(height), prev_hash: blockHash(height - 1), txs: tx ? [tx] : [] };
            }) });
        }

        const action = pathname.split("/").at(-1);
        if (request.method !== "POST" || !["undelegate", "claim"].includes(action)) {
            throw new Error(`Unexpected request ${pathname}`);
        }
        const body = JSON.parse(request.body);
        const state = await getState();
        node.posts.push({ action, body, pending: Object.values(state.stakeRecovery ?? {}) });
        if (node.holdSubmit) await node.holdSubmit();
        if (node.reply === "refused") return json({ error: "inactive_route" }, 403);
        if (node.reply === "unavailable") return json({ error: "submit unavailable" }, 503);
        if (body.stake_nonce !== node.nonce + 1 || !node.position) return json({ error: "invalid order" }, 409);
        if (action === "claim" && !stakeClaimable(node.position, node.finalized)) {
            return json({ error: "claim cooldown" }, 503);
        }

        node.nonce += 1;
        node.height += 1;
        const id = (action === "claim" ? "c" : "e").repeat(64);
        const payload = { kind: action === "claim" ? "StakeClaim" : "StakeUndelegate",
            user_rid: body.rid, validator: body.validator, stake_nonce: body.stake_nonce, user_sig_hex: body.sig_hex };
        node.transactions.set(node.height, { id, from: producer, to: producer, amount: 0, fee: 0, payload });
        if (action === "undelegate") {
            node.position = { ...node.position, undelegating: true, undelegate_height: node.height };
        } else {
            node.balance += node.position.amount;
            node.position = null;
            node.payouts += 1;
        }
        if (node.holdReply) await node.holdReply();
        if (node.reply === "503") return json({ error: "upstream unavailable" }, 503);
        if (node.reply === "dropped") throw new TypeError("connection closed after request");
        if (node.reply === "incomplete 202") return new Response('{"ok":false,"status":"pending",', { status: 202 });
        return json({ ok: true, txid: id });
    });
    return node;
}

async function reopen(chain) {
    return reconcileStakeRecovery(chain, rid, { mine: await chain.stakeMy(rid) });
}

beforeEach(destroyState);
afterEach(() => vi.unstubAllGlobals());

describe("service staking recovery", () => {
    it("never converts a nonzero request into a signed full exit or claim", async () => {
        const node = nodeFixture();
        const confirm = vi.fn(async () => true);
        for (const action of [exit, claim]) {
            for (const field of ["amount", "amount_micro"]) {
                await expect(confirmStakeOperation(new ChainClient(url), session,
                    { ...action, [field]: principal }, confirm)).rejects.toMatchObject({kind:"bad_amount"});
            }
        }
        expect(confirm).not.toHaveBeenCalled();
        expect(node.posts).toHaveLength(0);
    });

    it("shows the exact position and cancels without a durable order or POST", async () => {
        const node = nodeFixture();
        const chain = new ChainClient(url);
        const confirm = vi.fn(async () => false);
        expect(await confirmStakeOperation(chain, session, exit, confirm)).toBeNull();
        expect(confirm).toHaveBeenCalledExactlyOnceWith({ rid, validator, nonce: 2,
            amount: principal, createdAt: 85, unlockAt: null });
        expect(await pendingStakeRecovery(chain, rid)).toBeUndefined();
        expect(node.posts).toHaveLength(0);
    });

    it.each(["amount", "height", "nonce"])("requires a fresh confirmation if %s changes", async key => {
        const node = nodeFixture();
        const chain = new ChainClient(url);
        await expect(confirmStakeOperation(chain, session, exit, async () => {
            if (key === "nonce") node.nonce += 1;
            else node.position[key] += 1;
            return true;
        })).rejects.toMatchObject({ kind: "position_changed" });
        expect(await pendingStakeRecovery(chain, rid)).toBeUndefined();
        expect(node.posts).toHaveLength(0);
    });

    it("does not dispatch when the journal cannot commit the reservation", async () => {
        const node = nodeFixture();
        const transaction = IDBDatabase.prototype.transaction;
        const storage = vi.spyOn(IDBDatabase.prototype, "transaction").mockImplementation(function (stores, mode, options) {
            if (mode === "readwrite" && options?.durability === "strict") throw new Error("storage unavailable");
            return transaction.call(this, stores, mode, options);
        });
        try {
            await expect(confirmStakeOperation(new ChainClient(url), session, exit, async () => true))
                .rejects.toThrow("storage unavailable");
            expect(node.posts).toHaveLength(0);
        } finally {
            storage.mockRestore();
        }
    });

    it.each(["503", "dropped", "incomplete 202"])("recovers after %s and two reloads, with one exit and one payout", async reply => {
        const node = nodeFixture();
        node.reply = reply;
        const pending = await confirmStakeOperation(new ChainClient(url), session, exit, async () => true);
        expect(node.posts).toHaveLength(1);
        expect(node.posts[0].pending).toEqual([pending]);
        expect(node.posts[0].body).toMatchObject({ amount: 0, stake_nonce: 2, rid, validator });
        expect(JSON.stringify(pending)).not.toContain(node.posts[0].body.sig_hex);

        const firstReload = new ChainClient(url);
        expect(await reopen(firstReload)).toEqual({ pending });
        expect((await getState()).activity).toEqual([]);
        const repeat = vi.fn(async () => true);
        await expect(confirmStakeOperation(firstReload, session, exit, repeat)).rejects.toMatchObject({ kind: "stake_pending" });
        expect(repeat).not.toHaveBeenCalled();

        node.finalized = exitHeight;
        const secondReload = new ChainClient(url);
        expect(await reopen(secondReload)).toMatchObject({ receipt: { kind: "stake_undelegate", block_height: exitHeight } });
        expect(await reopen(secondReload)).toEqual({});
        expect((await getState()).activity).toHaveLength(1);
        expect(node.posts).toHaveLength(1);

        node.height = unlockHeight;
        node.finalized = unlockHeight - 1;
        expect(stakeClaimable(node.position, node.finalized)).toBe(false);
        await expect(confirmStakeOperation(secondReload, session, claim, repeat)).rejects.toMatchObject({ kind: "cooldown_active" });
        expect(repeat).not.toHaveBeenCalled();
        expect(node.payouts).toBe(0);

        node.finalized = unlockHeight;
        expect(stakeClaimable(node.position, node.finalized)).toBe(true);
        await confirmStakeOperation(secondReload, session, claim, async () => true);
        node.finalized = node.height;
        const afterClaim = new ChainClient(url);
        expect(await reopen(afterClaim)).toMatchObject({ receipt: { kind: "stake_claim", amount: principal } });
        expect(await reopen(afterClaim)).toEqual({});
        await expect(confirmStakeOperation(afterClaim, session, claim, repeat)).rejects.toMatchObject({ kind: "position_unavailable" });
        expect(node.posts.map(post => post.action)).toEqual(["undelegate", "claim"]);
        expect(node.payouts).toBe(1);
        expect(node.balance).toBe(principal);
        expect((await getState()).activity.map(row => row.kind)).toEqual(["stake_undelegate", "stake_claim"]);
    });

    it("keeps the identity when the node reports inclusion without finality", async () => {
        const node = nodeFixture();
        const chain = new ChainClient(url);
        const pending = await confirmStakeOperation(chain, session, exit, async () => true);
        node.finalized = node.height;
        node.reportIncluded = true;
        expect(await reopen(chain)).toEqual({ pending });
        expect((await getState()).activity).toEqual([]);
        node.reportIncluded = false;
        expect(await reopen(chain)).toMatchObject({ receipt: { kind: "stake_undelegate" } });
    });

    it("keeps recovery pending if the receipt has the same position and nonce but a different signature", async () => {
        const node = nodeFixture();
        await confirmStakeOperation(new ChainClient(url), session, exit, async () => true);
        node.finalized = node.height;
        node.transactions.get(node.height).payload.user_sig_hex = "1".repeat(128);
        expect(await reopen(new ChainClient(url))).toHaveProperty("pending");
        expect((await getState()).activity).toEqual([]);
    });

    it("finalizes while the original request is open and ignores its late response", async () => {
        const node = nodeFixture();
        let respond;
        const dispatched = new Promise(resolve => {
            node.holdReply = () => {
                resolve();
                return new Promise(release => { respond = release; });
            };
        });
        const firstPage = confirmStakeOperation(new ChainClient(url), session, exit, async () => true);
        await dispatched;
        try {
            node.finalized = node.height;
            expect(await reopen(new ChainClient(url))).toMatchObject({ receipt: { kind: "stake_undelegate" } });
        } finally {
            respond();
            await firstPage;
        }
        expect(await reopen(new ChainClient(url))).toEqual({});
        expect(node.posts).toHaveLength(1);
        expect((await getState()).activity).toHaveLength(1);
    });

    it("leaves a 503 with no observed order pending and clears an explicit pre-submit refusal", async () => {
        const node = nodeFixture();
        const chain = new ChainClient(url);
        node.reply = "refused";
        await expect(confirmStakeOperation(chain, session, exit, async () => true)).rejects.toMatchObject({ status: 403 });
        expect(await pendingStakeRecovery(chain, rid)).toBeUndefined();
        node.reply = "unavailable";
        const pending = await confirmStakeOperation(chain, session, exit, async () => true);
        expect(await reopen(chain)).toEqual({ pending });
        expect((await getState()).activity).toEqual([]);
    });

    it("reserves once across tabs and recovers without the position read", async () => {
        const node = nodeFixture();
        const chain = new ChainClient(url);
        const tab = new ChainClient(url);
        let approve;
        let reviewed;
        const confirmation = new Promise(resolve => { reviewed = resolve; });
        const first = confirmStakeOperation(chain, session, exit, () => {
            reviewed();
            return new Promise(resolve => { approve = resolve; });
        });
        await confirmation;
        let submit;
        const dispatched = new Promise(resolve => {
            node.holdSubmit = () => {
                resolve();
                return new Promise(release => { submit = release; });
            };
        });
        const second = confirmStakeOperation(tab, session, exit, async () => true);
        await dispatched;
        try {
            approve(true);
            await expect(first).rejects.toMatchObject({ kind: "stake_pending" });
        } finally {
            submit();
            await second;
        }
        expect(node.posts).toHaveLength(1);
        node.finalized = node.height;
        expect(await reconcileStakeRecovery(new ChainClient(url), rid)).toMatchObject({ receipt: { kind: "stake_undelegate" } });
    });
});
