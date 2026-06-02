import { describe, expect, it } from "vitest";

import { ARGON2_PARAMS_V2, ARGON2_PARAMS_V3, KDF_DOMAIN } from "../../src/crypto/constants.js";
import * as argon2 from "../../src/crypto/argon2.js";

describe("argon2id", () => {
    it("v3 parameters EXACTLY match Rust stealth.rs withdrawal_kdf v3", () => {
        // VERIFIED BY READING lrb_core/src/stealth.rs:49-58 (constants) +
        // 368-394 (function body). Drift here = chain interop break.
        expect(ARGON2_PARAMS_V3).toEqual({
            memorySize: 16180,
            iterations: 8,
            parallelism: 1,
            hashLength: 32,
        });
        expect(ARGON2_PARAMS_V2).toEqual({
            memorySize: 1618,
            iterations: 7,
            parallelism: 1,
            hashLength: 32,
        });
        expect(KDF_DOMAIN).toBe("LOGOS:KDF:ARGON2:SCHUMANN=7.83");

        // The wrapper module exposes them on its public surface too.
        expect(argon2.PARAMETERS_V3).toEqual(ARGON2_PARAMS_V3);
        expect(argon2.PARAMETERS_V2).toEqual(ARGON2_PARAMS_V2);
        expect(argon2.DOMAIN).toBe(KDF_DOMAIN);
    });

    it("v3 derives a 32-byte key deterministically for a fixed (password, salt)", async () => {
        const salt = new Uint8Array(32);
        for (let i = 0; i < 32; i++) salt[i] = i;
        const a = await argon2.deriveKeyV3("hunter2", salt);
        const b = await argon2.deriveKeyV3("hunter2", salt);
        expect(a.length).toBe(32);
        expect(Array.from(a)).toEqual(Array.from(b));
    });

    it("different password yields different key (same salt)", async () => {
        const salt = new Uint8Array(32).fill(1);
        const a = await argon2.deriveKeyV3("hunter2", salt);
        const b = await argon2.deriveKeyV3("hunter3", salt);
        expect(Array.from(a)).not.toEqual(Array.from(b));
    });

    it("v3 and v2 yield different keys (different params and domain prefix already mirrors)", async () => {
        const salt = new Uint8Array(32).fill(2);
        const v3 = await argon2.deriveKeyV3("witness", salt);
        const v2 = await argon2.deriveKeyV2("witness", salt);
        expect(Array.from(v3)).not.toEqual(Array.from(v2));
    });

    it("rejects malformed salt", async () => {
        const tooShort = new Uint8Array(31);
        await expect(argon2.deriveKeyV3("x", tooShort)).rejects.toThrow();
    });

    it("rejects non-string passwords", async () => {
        const salt = new Uint8Array(32);
        await expect(argon2.deriveKeyV3(123, salt)).rejects.toThrow();
        await expect(argon2.deriveKeyV3(null, salt)).rejects.toThrow();
    });
});
