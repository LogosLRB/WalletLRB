import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as vault from "../../src/keystore/index.js";
import * as store from "../../src/keystore/store.js";
import { passwordError } from "../../src/keystore/password.js";
import { importKey, seal, generateNonce } from "../../src/crypto/aes_gcm.js";
import { deriveKeyV2 } from "../../src/crypto/argon2.js";

const random = n => crypto.getRandomValues(new Uint8Array(n));
const hex = b => Buffer.from(b).toString("hex");
async function usingStore(op) {
    const db = await store.openDatabase();
    try { return await op(db); } finally { db.close(); }
}
async function legacy() {
    // Random fixture, format 2, prior Argon2id KDF, password shorter than today's minimum.
    const password = crypto.randomUUID().slice(0, 9);
    const salt = random(32), iv = generateNonce(), plaintext = Uint8Array.of(2, 32, ...random(32));
    const raw = await deriveKeyV2(password, salt);
    const key = await importKey(raw);
    raw.fill(0);
    expect(key.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", key)).rejects.toThrow();
    const blob = await seal(key, iv, plaintext, new TextEncoder().encode("LOGOS:WALLET:KEYSTORE:V1"));
    const expected = plaintext.slice(2);
    plaintext.fill(0);
    const row = { id:"main", format_version:2, kdf_version:2, kdf_salt:hex(salt),
        aes_nonce:hex(iv), ciphertext:hex(blob), created_at_unix:1, registration33:"fixture" };
    await usingStore(db => store.insertRecord(db, row));
    return { password, row, expected };
}
beforeEach(async () => { await vault.destroy(); });
afterEach(async () => { vi.restoreAllMocks(); await vault.destroy(); });

it("applies the P0-1.4 policy to new vaults before storage", async () => {
    for (const pw of ["", "Welcome2024", "password1234", "PASSWORD1234", "a".repeat(12),
        "123456789012", "abcdefghijkl", "qwertyuiopas", "a1".repeat(129),
        " ".repeat(20) + "a1", "🍏".repeat(10), "a1".repeat(8) + "\ud800"]) {
        expect(!!passwordError(pw)).toBe(true);
        await expect(vault.create({ password: pw })).rejects.toThrow(TypeError);
    }
    expect(await vault.exists()).toBe(false);
    expect(passwordError(crypto.randomUUID())).toBeNull();
    expect(passwordError("Слова для теста")).toBeNull();
    expect(passwordError("ТолькоБуквыКириллицы")).toBeTruthy();
});

it("authenticates, upgrades once, keeps the same entropy and registration marker across reopens", async () => {
    const { password, row, expected } = await legacy();
    await expect(vault.unlock(crypto.randomUUID())).rejects.toBeInstanceOf(vault.KeystoreWrongPasswordError);
    expect(await vault.exportRecord()).toEqual(row);
    for (let i=0; i<2; i++) {
        const session = await vault.unlock(password);
        try {
            expect(session.secrets.entropy.every((b, j) => b === expected[j])).toBe(true);
        } finally { session.lock(); }
        const now = await vault.exportRecord();
        expect(now.kdf_version).toBe(3);
        expect(now.registration33).toBe("fixture");
        expect(now.created_at_unix).toBe(1);
        for (const key of ["ciphertext","aes_nonce","kdf_salt"]) expect(row[key] !== now[key]).toBe(true);
        if (!i) row.next = now;
        else expect(row.next).toEqual(now);
    }
    expected.fill(0);
});

it("interrupted write aborts, preserves the old blob and can be retried", async () => {
    const { password, row, expected } = await legacy();
    expected.fill(0);
    const real = IDBObjectStore.prototype.put;
    const spy = vi.spyOn(IDBObjectStore.prototype,"put").mockImplementationOnce(function(...args) {
        const request = real.apply(this,args);
        this.transaction.abort();
        return request;
    });
    try { await expect(vault.unlock(password)).rejects.toThrow("Не удалось обновить"); }
    finally { spy.mockRestore(); }
    expect(await vault.exportRecord()).toEqual(row);
    const session = await vault.unlock(password);
    session.lock();
    expect((await vault.exportRecord()).kdf_version).toBe(3);
});

it("migration cannot restore a deleted record or overwrite a concurrent replacement", async () => {
    const { row, expected } = await legacy();
    expected.fill(0);
    await usingStore(async db => {
        await store.deleteRecord(db);
        expect(await store.upgradeRecord(db,row,row)).toBe(false);
        expect(await store.getRecord(db)).toBeNull();
        const replacement = { ...row, ciphertext:hex(random(50)) };
        await store.insertRecord(db,replacement);
        expect(await store.upgradeRecord(db,row,row)).toBe(false);
        expect(await store.getRecord(db)).toEqual(replacement);
    });
});
