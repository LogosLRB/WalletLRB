import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as keystore from "../../src/keystore/index.js";
import {
    KeystoreAlreadyExistsError,
    KeystoreLockedError,
    KeystoreNotInitializedError,
    KeystoreWrongPasswordError,
} from "../../src/keystore/errors.js";

beforeEach(async () => {
    if (await keystore.exists()) await keystore.destroy();
});
afterEach(async () => {
    if (await keystore.exists()) await keystore.destroy();
});

describe("keystore lifecycle", () => {
    const PASSWORD = "correct horse battery staple";

    it("create + exists + unlock + lock", async () => {
        expect(await keystore.exists()).toBe(false);
        await keystore.create({ password: PASSWORD });
        expect(await keystore.exists()).toBe(true);

        const session = await keystore.unlock(PASSWORD);
        expect(session.locked).toBe(false);

        const s = session.secrets;
        expect(s.ed25519Seed).toBeInstanceOf(Uint8Array);
        expect(s.ed25519Seed.length).toBe(32);
        expect(s.mlDsaSk.length).toBe(4032);
        expect(s.x25519ScanSecret.length).toBe(32);
        expect(s.mlKemSk.length).toBe(2400);

        // Public keys are surfaced for convenience too.
        expect(s.ed25519Pub.length).toBe(32);
        expect(s.x25519ScanPub.length).toBe(32);

        session.lock();
        expect(session.locked).toBe(true);
        expect(() => session.secrets).toThrow(KeystoreLockedError);
    });

    it("create-twice rejects with KeystoreAlreadyExistsError", async () => {
        await keystore.create({ password: PASSWORD });
        await expect(keystore.create({ password: PASSWORD })).rejects.toBeInstanceOf(
            KeystoreAlreadyExistsError,
        );
    });

    it("unlock with wrong password rejects with KeystoreWrongPasswordError (NOT a generic AES error)", async () => {
        await keystore.create({ password: PASSWORD });
        await expect(keystore.unlock("nope")).rejects.toBeInstanceOf(
            KeystoreWrongPasswordError,
        );
    });

    it("unlock without create rejects with KeystoreNotInitializedError", async () => {
        await expect(keystore.unlock(PASSWORD)).rejects.toBeInstanceOf(
            KeystoreNotInitializedError,
        );
    });

    it("lock zeros secret bytes in place (memory-zeroing semantics)", async () => {
        await keystore.create({ password: PASSWORD });
        const session = await keystore.unlock(PASSWORD);

        // Capture references BEFORE lock so we can inspect the buffers
        // afterwards. The session.lock() must overwrite the underlying
        // bytes — observable through the still-held reference.
        const seedRef = session.secrets.ed25519Seed;
        const mlDsaRef = session.secrets.mlDsaSk;

        // Sanity: at least one byte is non-zero before lock.
        const seedHadNonZero = seedRef.some((b) => b !== 0);
        const mlDsaHadNonZero = mlDsaRef.some((b) => b !== 0);
        expect(seedHadNonZero).toBe(true);
        expect(mlDsaHadNonZero).toBe(true);

        session.lock();

        expect(seedRef.every((b) => b === 0)).toBe(true);
        expect(mlDsaRef.every((b) => b === 0)).toBe(true);
    });

    it("create → unlock → re-unlock yields the same secrets (persistence)", async () => {
        await keystore.create({ password: PASSWORD });
        const s1 = await keystore.unlock(PASSWORD);
        const seed1 = Array.from(s1.secrets.ed25519Seed);
        s1.lock();

        const s2 = await keystore.unlock(PASSWORD);
        const seed2 = Array.from(s2.secrets.ed25519Seed);
        expect(seed2).toEqual(seed1);
        s2.lock();
    });

    it("create rejects empty password", async () => {
        await expect(keystore.create({ password: "" })).rejects.toThrow();
    });

    it("unlock rejects empty password", async () => {
        await keystore.create({ password: PASSWORD });
        await expect(keystore.unlock("")).rejects.toThrow();
    });
});

it("concurrent saves have one winner and one typed conflict", async () => {
    const passwords = [crypto.randomUUID(), crypto.randomUUID()];
    const results = await Promise.allSettled(passwords.map(password => keystore.create({ password })));
    const winner = results.findIndex(r => r.status === "fulfilled");
    expect(results.filter(r => r.status === "fulfilled")).toHaveLength(1);
    expect(results[1 - winner].reason).toBeInstanceOf(KeystoreAlreadyExistsError);
    const session = await keystore.unlock(passwords[winner]);
    try {
        expect(session.secrets.mnemonic === results[winner].value.mnemonic).toBe(true);
    } finally {
        session.lock();
    }
});
