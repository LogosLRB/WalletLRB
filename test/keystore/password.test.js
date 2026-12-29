// Run the same assertions in the package suite and in a standalone offline Node check.
const { test } = process.env.VITEST ? await import("vitest") : await import("node:test");
import assert from "node:assert/strict";
import { passwordError } from "../../src/keystore/password.js";

// Deterministic stand-in for a generated secret: long enough, mixed character
// classes, stable across runs so failures are reproducible (no randomUUID).
const GENERATED = "MN-4711-grass-hopper-vault-9";

test("applies the P0-1.4 policy to new vaults", () => {
    for (const pw of ["", "Welcome2024", "password1234", "PASSWORD1234",
        "a".repeat(12), "123456789012", "abcdefghijkl", "qwertyuiopas",
        "a1".repeat(129), " ".repeat(20) + "a1", "🍏".repeat(10),
        "a1".repeat(8) + "\ud800"]) {
        assert.ok(!!passwordError(pw), `expected rejection: ${JSON.stringify(pw)}`);
    }
    assert.equal(passwordError(GENERATED), null);
    assert.equal(passwordError("Слова для теста"), null);
    assert.ok(!!passwordError("ТолькоБуквыКириллицы"));
});

test("policy boundaries", () => {
    // length floor and ceiling in code points (run-free patterns, so only
    // the length rule can fire)
    assert.equal(passwordError("Ab1 " + "xy".repeat(4)), null); // 12
    assert.ok(!!passwordError("Ab1 " + "xy".repeat(3) + "x")); // 11
    assert.equal(passwordError("Ab1 " + "xy".repeat(62)), null); // 128
    assert.ok(!!passwordError("Ab1 " + "xy".repeat(62) + "z")); // 129
    // mixed-case 'password' is banned anywhere in the string
    assert.ok(!!passwordError("correct horse battery PASSWORD 42"));
    // run limit: exactly 4 identical characters pass, 5 fail at a valid
    // overall length (12 code points each)
    assert.equal(passwordError("Ab1 " + "ё".repeat(4) + "?!?!"), null);
    assert.ok(!!passwordError("Ab1 " + "ё".repeat(5) + "!?!"));
});

test("returns a non-empty reason string on rejection and null on success", () => {
    const reason = passwordError("Welcome2024");
    assert.equal(typeof reason, "string");
    assert.ok(reason.length > 0);
    assert.equal(passwordError("Слова для теста"), null);
});
