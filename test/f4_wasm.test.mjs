import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { V2, FEE51 } from "../src/shielded_format.js";
import { WASM_SHA256 } from "../src/shielded50_pin.js";

test("the pinned wallet WASM proves and verifies a v2 shield, transfer and unshield", async t => {
    const bytes = await readFile(new URL("../src/shielded50.wasm", import.meta.url));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), WASM_SHA256);
    const { instance: { exports: wasm } } = await WebAssembly.instantiate(bytes, {});
    function call(method, request) {
        const input = Buffer.from(JSON.stringify(request));
        const ptr = wasm.alloc(input.length);
        new Uint8Array(wasm.memory.buffer, ptr, input.length).set(input);
        const status = wasm.call(method, ptr, input.length);
        wasm.release(ptr, input.length);
        const result = JSON.parse(new TextDecoder().decode(
            new Uint8Array(wasm.memory.buffer, wasm.out_ptr(), wasm.out_len())));
        assert.equal(status, 0, result.error);
        return result;
    }

    const network = "51".repeat(32);
    const digest = n => n.toString(16).padStart(2, "0").repeat(32);
    const owner = call(1, {seed:digest(1)});
    const dummy = n => ({sk:owner.sk,value:0,rho:digest(n),rcm:digest(n + 1)});
    const enc = [Buffer.alloc(1228, 1).toString("base64"), Buffer.alloc(1228, 2).toString("base64")];
    const leaves = [];

    function prove(kind, n, spend, value, pub_in, pub_out, recipient) {
        const root = call(5, {leaves}).root;
        const outs = [{apk:owner.apk,value,rcm:digest(n)}, {apk:owner.apk,value:0,rcm:digest(n + 1)}];
        const {op,deposit} = call(4, {format:V2,network,leaves,root,spends:[spend,dummy(n + 2)],outs,
            pub_in,pub_out,recipient,enc,seed:digest(n + 4)});
        assert.equal(op.format, V2);
        assert.equal(op.fee, FEE51);
        const proofBytes = Buffer.from(op.proof, "base64").length;
        assert.ok(proofBytes > 0 && proofBytes <= 280000);
        const verified = call(7, {network,op});
        assert.equal(verified.ok, true, verified.reason);
        assert.equal(verified.kind, kind);
        t.diagnostic(`${kind} proof verified (${proofBytes} bytes)`);
        const {ok,rho} = call(2, {network,sk:owner.sk,value,rcm:outs[0].rcm,nf:op.nf,j:0,cm:op.cm[0]});
        assert.equal(ok, true);
        const nextSpend = {sk:owner.sk,value,rho,rcm:outs[0].rcm,index:leaves.length};
        leaves.push(...op.cm);
        return {deposit,spend:nextSpend};
    }

    const shield = prove("shield", 10, dummy(2), 100000 - FEE51, 100000, 0);
    const transfer = prove("transfer", 20, shield.spend, shield.spend.value - FEE51, 0, 0);
    prove("unshield", 30, transfer.spend, transfer.spend.value - FEE51 - 50000, 0, 50000, shield.deposit);
});
