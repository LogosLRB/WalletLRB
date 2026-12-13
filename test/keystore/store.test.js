import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as store from "../../src/keystore/store.js";

async function reset() {
    const db = await store.openDatabase();
    try {
        await store.deleteRecord(db);
    } finally {
        db.close();
    }
}

describe("keystore/store (raw IDB layer)", () => {
    beforeEach(reset);
    afterEach(reset);

    it("openDatabase succeeds + record initially absent", async () => {
        const db = await store.openDatabase();
        try {
            const r = await store.getRecord(db);
            expect(r).toBeNull();
            expect(await store.recordExists(db)).toBe(false);
        } finally {
            db.close();
        }
    });

    it("put / get / delete roundtrip the single record", async () => {
        const db = await store.openDatabase();
        try {
            const rec = {
                id: "main",
                format_version: 1,
                kdf_version: 3,
                kdf_salt: "00".repeat(32),
                aes_nonce: "00".repeat(12),
                ciphertext: "ab".repeat(16),
                created_at_unix: 1700000000,
            };
            await store.putRecord(db, rec);
            const back = await store.getRecord(db);
            expect(back).toEqual(rec);
            expect(await store.recordExists(db)).toBe(true);

            await store.deleteRecord(db);
            expect(await store.recordExists(db)).toBe(false);
        } finally {
            db.close();
        }
    });

    it("put overwrites the existing record (same id)", async () => {
        const db = await store.openDatabase();
        try {
            await store.putRecord(db, { id: "main", format_version: 1, marker: "first" });
            await store.putRecord(db, { id: "main", format_version: 1, marker: "second" });
            const back = await store.getRecord(db);
            expect(back?.marker).toBe("second");
        } finally {
            db.close();
        }
    });
});

it("insertion from a second tab cannot replace an encrypted record", async () => {
    await reset();
    const a = await store.openDatabase();
    const b = await store.openDatabase();
    const original = { id: store.RECORD_KEY, ciphertext: "fixture-a" };
    try {
        await store.insertRecord(a, original);
        await expect(store.insertRecord(b, { id: store.RECORD_KEY, ciphertext: "fixture-b" }))
            .rejects.toMatchObject({ name: "ConstraintError" });
        expect(await store.getRecord(b)).toEqual(original);
    } finally {
        a.close();
        b.close();
        await reset();
    }
});
