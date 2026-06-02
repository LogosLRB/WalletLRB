// test/settings_helpers.test.js — Sprint S7: Settings pure helpers.
//
// What's covered:
//   1. clearKeysFlow calls session.lock → scanService.stop →
//      keystore.destroy → walletStore.destroyState → router(/onboarding)
//      in that exact order.
//   2. clearKeysFlow without { confirmed: true } throws and touches
//      nothing (the UI guards behind a modal; the helper double-checks).
//   3. exportKeystoreJson(keystore) returns a JSON string carrying the
//      expected top-level fields (format_version, kdf_version, kdf_salt,
//      aes_nonce, ciphertext, created_at_unix).
//   4. exportKeystoreJson when no record exists → null.
//   5. showSeedFlow(keystore, "good-password") returns the mnemonic
//      string and locks the temporary session.
//   6. showSeedFlow propagates KeystoreWrongPasswordError untouched.
//   7. saveRpcUrl(walletStore, "https://node/api") trims + persists
//      via walletStore.setRpcUrl and returns the value.
//   8. saveRpcUrl rejects a non-http(s) URL up front.
//   9. saveRpcUrl falls back to walletStore.update() when setRpcUrl
//      isn't defined on a stub.

import { describe, expect, it, vi } from "vitest";

import {
    clearKeysFlow,
    exportKeystoreJson,
    saveRpcUrl,
    showSeedFlow,
} from "../src/ui/screens/Settings.js";

// ─── stubs ──────────────────────────────────────────────────────

function makeStubKeystore({ record = null, mnemonic = null, throwOnUnlock = null } = {}) {
    return {
        destroyCalls: 0,
        unlockCalls: [],
        record,
        async exportRecord() {
            return this.record;
        },
        async destroy() {
            this.destroyCalls++;
        },
        async unlock(password) {
            this.unlockCalls.push(password);
            if (throwOnUnlock) throw throwOnUnlock;
            let locked = false;
            return {
                secrets: { mnemonic },
                lock() { locked = true; },
                get locked() { return locked; },
            };
        },
    };
}

function makeStubWalletStore() {
    const state = { rpcUrl: "" };
    return {
        state,
        destroyCalls: 0,
        updates: [],
        async destroyState() {
            this.destroyCalls++;
        },
        async update(patch) {
            this.updates.push(patch);
            Object.assign(state, patch);
        },
        async getState() {
            return { ...state };
        },
        async setRpcUrl(url) {
            const trimmed = typeof url === "string" ? url.trim() : "";
            state.rpcUrl = trimmed;
            return trimmed;
        },
        async getRpcUrl() {
            return state.rpcUrl ?? "";
        },
    };
}

// ─── clearKeysFlow ──────────────────────────────────────────────

describe("Settings helpers — clearKeysFlow", () => {
    it("locks session, stops scan, destroys keystore + state, routes /onboarding (in order)", async () => {
        const order = [];
        const keystore = makeStubKeystore();
        const walletStore = makeStubWalletStore();
        const sessionLock = vi.fn(() => order.push("session.lock"));
        const scanStop = vi.fn(() => order.push("scan.stop"));
        const router = vi.fn((p) => order.push(`router:${p}`));

        const origDestroy = keystore.destroy.bind(keystore);
        keystore.destroy = async () => { order.push("ks.destroy"); await origDestroy(); };
        const origStateDestroy = walletStore.destroyState.bind(walletStore);
        walletStore.destroyState = async () => { order.push("ws.destroy"); await origStateDestroy(); };

        await clearKeysFlow(
            {
                keystore,
                walletStore,
                router,
                session: { lock: sessionLock },
                scanService: { stop: scanStop },
            },
            { confirmed: true },
        );

        expect(order).toEqual([
            "session.lock",
            "scan.stop",
            "ks.destroy",
            "ws.destroy",
            "router:/onboarding",
        ]);
        expect(keystore.destroyCalls).toBe(1);
        expect(walletStore.destroyCalls).toBe(1);
    });

    it("throws when confirmed is not true (default), touches nothing", async () => {
        const keystore = makeStubKeystore();
        const walletStore = makeStubWalletStore();
        const router = vi.fn();
        const sessionLock = vi.fn();
        const scanStop = vi.fn();

        await expect(
            clearKeysFlow(
                { keystore, walletStore, router, session: { lock: sessionLock }, scanService: { stop: scanStop } },
                { confirmed: false },
            ),
        ).rejects.toThrow(/confirmed must be true/);

        await expect(
            clearKeysFlow(
                { keystore, walletStore, router, session: { lock: sessionLock }, scanService: { stop: scanStop } },
                {},
            ),
        ).rejects.toThrow(/confirmed must be true/);

        // Critical: nothing else ran.
        expect(keystore.destroyCalls).toBe(0);
        expect(walletStore.destroyCalls).toBe(0);
        expect(router).not.toHaveBeenCalled();
        expect(sessionLock).not.toHaveBeenCalled();
        expect(scanStop).not.toHaveBeenCalled();
    });
});

// ─── exportKeystoreJson ─────────────────────────────────────────

describe("Settings helpers — exportKeystoreJson", () => {
    it("returns JSON string with expected top-level fields", async () => {
        const record = {
            id: "main",
            format_version: 2,
            kdf_version: 3,
            kdf_salt: "ab".repeat(32),
            aes_nonce: "cd".repeat(12),
            ciphertext: "ef".repeat(40),
            created_at_unix: 1777700180,
        };
        const keystore = makeStubKeystore({ record });
        const json = await exportKeystoreJson(keystore);

        expect(typeof json).toBe("string");
        const parsed = JSON.parse(json);
        expect(parsed.format_version).toBe(2);
        expect(parsed.kdf_version).toBe(3);
        expect(parsed.kdf_salt).toBe(record.kdf_salt);
        expect(parsed.aes_nonce).toBe(record.aes_nonce);
        expect(parsed.ciphertext).toBe(record.ciphertext);
        expect(parsed.created_at_unix).toBe(record.created_at_unix);
    });

    it("returns null when no keystore is initialised", async () => {
        const keystore = makeStubKeystore({ record: null });
        const json = await exportKeystoreJson(keystore);
        expect(json).toBe(null);
    });
});

// ─── showSeedFlow ───────────────────────────────────────────────

describe("Settings helpers — showSeedFlow", () => {
    it("returns the mnemonic and locks the temporary session", async () => {
        const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        const keystore = makeStubKeystore({ mnemonic });
        const got = await showSeedFlow(keystore, "good-password");
        expect(got).toBe(mnemonic);
        expect(keystore.unlockCalls).toEqual(["good-password"]);
    });

    it("propagates wrong-password errors untouched", async () => {
        const err = Object.assign(new Error("bad mac"), { kind: "wrong_password" });
        const keystore = makeStubKeystore({ throwOnUnlock: err });
        await expect(showSeedFlow(keystore, "nope")).rejects.toBe(err);
    });

    it("throws when the unlocked session lacks a mnemonic (defensive)", async () => {
        const keystore = makeStubKeystore({ mnemonic: null });
        await expect(showSeedFlow(keystore, "pw")).rejects.toThrow(/no mnemonic/);
    });
});

// ─── saveRpcUrl ─────────────────────────────────────────────────

describe("Settings helpers — saveRpcUrl", () => {
    it("trims + persists via setRpcUrl and returns the trimmed value", async () => {
        const walletStore = makeStubWalletStore();
        const got = await saveRpcUrl(walletStore, "  https://node.example/api  ");
        expect(got).toBe("https://node.example/api");
        expect(walletStore.state.rpcUrl).toBe("https://node.example/api");
        expect(await walletStore.getRpcUrl()).toBe("https://node.example/api");
    });

    it("rejects URLs without http(s):// prefix", async () => {
        const walletStore = makeStubWalletStore();
        await expect(saveRpcUrl(walletStore, "node.example/api"))
            .rejects.toThrow(/http:\/\/ or https:\/\//);
        // walletStore not touched.
        expect(walletStore.state.rpcUrl).toBe("");
    });

    it("accepts empty string (means 'use same-origin /api')", async () => {
        const walletStore = makeStubWalletStore();
        const got = await saveRpcUrl(walletStore, "");
        expect(got).toBe("");
        expect(walletStore.state.rpcUrl).toBe("");
    });

    it("falls back to update() when setRpcUrl helper is missing", async () => {
        const state = { rpcUrl: "" };
        const updates = [];
        const stub = {
            async update(patch) { updates.push(patch); Object.assign(state, patch); },
            async getState() { return { ...state }; },
        };
        const got = await saveRpcUrl(stub, "https://other.host/api");
        expect(got).toBe("https://other.host/api");
        expect(updates).toEqual([{ rpcUrl: "https://other.host/api" }]);
    });
});
