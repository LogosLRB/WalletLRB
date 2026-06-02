// Argon2id — password-based KDF.
//
// Mirrors the Rust `stealth.rs::withdrawal_kdf_versioned` v3 path EXACTLY:
//
//   ```rust
//   let pwd_with_domain = format!("{}:{}", String::from_utf8_lossy(KDF_DOMAIN), password);
//   argon2.hash_password_into(pwd_with_domain.as_bytes(), salt, &mut output);
//   ```
//
// Backed by `hash-wasm` (WASM bundle, ~50 KB base64 → instantiated
// synchronously without a network fetch). The wallet's CSP carries a
// directive that permits WebAssembly instantiation (see index.html and
// README.md) so this dependency runs under the same locked-down policy.
//
// Why hash-wasm and not argon2-browser:
//   * argon2-browser ships its WASM as a separate file fetched at runtime,
//     which conflicts with the single-bundle requirement and adds a
//     network step inside a security path.
//   * hash-wasm inlines the WASM as base64 inside its JS, so the bundle
//     contains all the bytes it needs.
//   * hash-wasm's API surface accepts the parameter shape we need
//     (memorySize/iterations/parallelism/hashLength) without translation.

import { argon2id } from "hash-wasm";

import {
    ARGON2_PARAMS_V2,
    ARGON2_PARAMS_V3,
    KDF_DOMAIN,
} from "./constants.js";

const TEXT_ENCODER = new TextEncoder();

/**
 * Compute the v3 keystore key. Output is always 32 bytes.
 *
 * @param password  utf-8 string — the user-provided password
 * @param salt      Uint8Array(32) — random per-keystore-record salt
 * @returns Uint8Array(32)
 */
export async function deriveKeyV3(password, salt) {
    return derive(password, salt, ARGON2_PARAMS_V3);
}

/**
 * Compute the v2 (legacy) keystore key. Used during migration of pre-v3
 * keystore records. Same domain-prefixed password as v3.
 */
export async function deriveKeyV2(password, salt) {
    return derive(password, salt, ARGON2_PARAMS_V2);
}

async function derive(password, salt, params) {
    if (typeof password !== "string") {
        throw new TypeError("argon2 password must be a string");
    }
    if (!(salt instanceof Uint8Array) || salt.length !== 32) {
        throw new TypeError("argon2 salt must be 32 bytes");
    }

    // Mirror the Rust prefixed-password convention exactly:
    //   pwd_with_domain = `${KDF_DOMAIN}:${password}` as UTF-8 bytes
    const pwdWithDomain = TEXT_ENCODER.encode(`${KDF_DOMAIN}:${password}`);

    const out = await argon2id({
        password: pwdWithDomain,
        salt,
        parallelism: params.parallelism,
        iterations: params.iterations,
        memorySize: params.memorySize,
        hashLength: params.hashLength,
        outputType: "binary",
    });
    if (!(out instanceof Uint8Array) || out.length !== params.hashLength) {
        throw new Error(`argon2id unexpected output: len=${out?.length}`);
    }
    return out;
}

// Expose the locked-in parameter snapshot for tests / diagnostics.
export const PARAMETERS_V3 = ARGON2_PARAMS_V3;
export const PARAMETERS_V2 = ARGON2_PARAMS_V2;
export const DOMAIN = KDF_DOMAIN;
