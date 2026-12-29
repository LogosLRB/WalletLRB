import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { hkdfSync } from "node:crypto";
import { claimNoteCommitment, claimOutputRho } from "../src/dcm_note.js";

const nullifier = "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0";
const limb = n => (n.toString(16).padStart(2, "0") + "000000").repeat(8);

test("DCM output matches pinned KoalaBear compression with the claim tags and u16 nullifier limbs", () => {
    // Reference vector from the pinned WASM's Rust compress function, using the
    // layouts in dcm/claim.rs and Note::commitment. All source u32 words exceed p.
    const rho = claimOutputRho(nullifier);
    assert.equal(rho, "b61831778cbe65757a862574eaf6fe6702c11a358c41e14b7f20fd4c531ae93f");
    assert.equal(claimNoteCommitment(1_000_000_000, limb(7), rho, limb(9)),
        "a900bf17cd4ddc21d2d1614c703c4b48c208e049bf3603376ba2ce6490011073");
    for (let i = 0; i < 32; i++) {
        const mutated = Buffer.from(nullifier, "hex");
        mutated[i] ^= 1;
        assert.notEqual(claimOutputRho(mutated.toString("hex")), rho);
    }
});

async function walletCore() {
    const bytes = await readFile(new URL("../src/shielded50.wasm", import.meta.url));
    const { instance: { exports: wasm } } = await WebAssembly.instantiate(bytes, {});
    function call(op, request) {
        const input = Buffer.from(JSON.stringify(request));
        const ptr = wasm.alloc(input.length);
        try {
            new Uint8Array(wasm.memory.buffer, ptr, input.length).set(input);
            const result = wasm.call(op, ptr, input.length);
            const output = JSON.parse(Buffer.from(wasm.memory.buffer, wasm.out_ptr(), wasm.out_len()));
            assert.equal(result, 0, output.error);
            return output;
        } finally { wasm.release(ptr, input.length); }
    }

    return call;
}

test("the pinned ordinary prover spends a claim-derived opening at its commitment position", async () => {
    const call = await walletCore();
    const network = "1b".repeat(32);
    const { sk, apk } = call(1, { seed: "42".repeat(32) });
    const value = 1_000_000;
    const rho = claimOutputRho(nullifier);
    const rcm = limb(9);
    const cm = claimNoteCommitment(value, apk, rho, rcm);
    const leaves = [limb(3), cm, limb(4)];
    const { root } = call(5, { leaves });
    const spends = [{ sk, value, rho, rcm, index: 1 }, { sk: limb(5), rho: limb(6), rcm: limb(7), value: 0 }];
    const outs = [{ apk, value: value - 783, rcm: limb(10) }, { apk, value: 0, rcm: limb(11) }];
    // The test checks the ordinary proof boundary against synthetic history.
    const enc = [1, 2].map(n => Buffer.alloc(1228, n).toString("base64"));
    const { op, binding } = call(4, { network, root, leaves, spends, outs, pub_in: 0, pub_out: 0, enc, seed: "25".repeat(32) });
    assert.notEqual(op.nf[0], nullifier);
    assert.deepEqual(call(7, { network, op }), { ok: true, kind: "transfer", deposit: null, binding });
});

test("mixed lab delivery and v2 transfer match the three-leaf acceptance vector", async () => {
    const fixture = JSON.parse(await readFile(new URL("../../core/source/node/tests/fixtures/dcm_delivery.json",
        import.meta.url), "utf8"));
    const call = await walletCore();
    const { domain: network, row, root } = fixture;
    const seed = Buffer.from(hkdfSync("sha512", Buffer.alloc(32, 1), Buffer.from(network, "hex"),
        "LOGOS/TESTNET/D/SHIELDED/50/v1/spending\0", 32)).toString("hex");
    const { sk, apk } = call(1, { seed });
    assert.equal(apk, fixture.apk);
    const value = row.denomination, rho = claimOutputRho(row.nullifier), rcm = limb(63);
    assert.equal(claimNoteCommitment(value, apk, rho, rcm), row.cm);
    const recipient = call(1, { seed: "16".repeat(32) }).apk;
    const spends = [{ sk, value, rho, rcm, index: 0 }, { sk: limb(7), value: 0, rho: limb(7), rcm: limb(7) }];
    const outs = [value - 7830, 0].map(value => ({ apk: recipient, value, rcm: limb(7) }));
    const enc = Array(2).fill(Buffer.alloc(1228).toString("base64"));
    const { op, binding } = call(4, { network, root, leaves: [row.cm], format: "shielded51-v2",
        spends, outs, pub_in: 0, pub_out: 0, enc, seed: "17".repeat(32) });
    assert.deepEqual(call(7, { network, op }), { ok: true, kind: "transfer", deposit: null, binding });
    assert.deepEqual(call(5, { leaves: [row.cm, ...op.cm] }), {
        count: 3, root: "9471096d54abbd303ecefe5e5b50d210d21ef41c48c3cb481845c30d1754c11b",
    });
});
