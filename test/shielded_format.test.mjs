import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isBlockHeight, parseBlockHeight } from "../src/uint.js";
import {
    V1, V2, stateFormat, supportedFormat, buildable50, checkProverBalance, checkProverFormat, isRoundGenesis, roundRules,
} from "../src/shielded_format.js";

test("only explicit v2 permits fee 7830 and cached fee/format must match the scan", () => {
    assert.equal(stateFormat({fee:7830}), V1);
    assert.equal(buildable50({state:{fee:783}}), null);
    for (const [format,fee] of [[V1,783],[V2,7830]]) {
        assert.ok(supportedFormat(format));
        assert.equal(buildable50({state:{format,fee},fee,format}), null);
        assert.ok(buildable50({state:{format,fee},fee:fee+1}));
        assert.ok(buildable50({state:{format,fee},format:format === V1 ? V2 : V1}));
    }
    for (const state of [{format:V1,fee:7830},{format:V2,fee:783},{fee:7830},
        {format:null,fee:783},{format:"unknown",fee:783},{format:V2,fee:"7830"}])
        assert.ok(buildable50({state}));
});

test("shield, spend and withdrawal balance with exactly the selected fee", () => {
    const pair = (a,b) => [{value:a},{value:b}];
    for (const [format,fee] of [[V1,783],[V2,7830]]) {
        for (const data of [
            {pub_in:100000,pub_out:0,spends:pair(0,0),outs:pair(100000-fee,0)},
            {pub_in:0,pub_out:0,spends:pair(30000,70000),outs:pair(50000,50000-fee)},
            {pub_in:0,pub_out:90000,spends:pair(100000,0),outs:pair(10000-fee,0)},
        ]) {
            checkProverBalance({...data,format});
            assert.throws(() => checkProverBalance({...data,format:format === V1 ? V2 : V1}));
            assert.throws(() => checkProverBalance({...data,format,outs:pair(2**48,0)}), {code:"amount_out_of_range"});
        }
    }
});

test("a stale v1-only WASM cannot silently downgrade v2 or emit a tagged v1", () => {
    checkProverFormat({fee:783});
    checkProverFormat({fee:7830,format:V2},V2);
    assert.throws(() => checkProverFormat({fee:783},V2));
    assert.throws(() => checkProverFormat({fee:7830},V2));
    assert.throws(() => checkProverFormat({fee:783,format:V2},V2));
    assert.throws(() => checkProverFormat({fee:783,format:V1},V1));
});

test("only scheduled v3 changes authenticated round limits, with half-open grace", () => {
    const rules = (protocol,height) => roundRules([0,0,{protocol},0,0,0,0,0,8,0],height);
    const scheduled = {version:3,shielded_v2_from:50};
    for (const p of [undefined,{version:1},{version:2},{version:3}])
        assert.deepEqual(rules(p,9000),{format:V1,batch:8,bytes:524288,grace:false});
    assert.equal(rules(scheduled,49).format,V1);
    assert.deepEqual(rules(scheduled,50),{format:V2,batch:32,bytes:1048576,grace:true});
    assert.equal(rules(scheduled,50+6764).grace,true);
    assert.equal(rules(scheduled,50+6765).grace,false);
    for (const from of [null,"50"]) assert.throws(() => rules({version:3,shielded_v2_from:from},50));
    assert.throws(() => rules({...scheduled,version:2},50));
});

test("block lookups require canonical positive decimal heights through the safe integer limit", () => {
    for (const height of [1, 10 ** 15 - 1, 10 ** 15, Number.MAX_SAFE_INTEGER]) {
        assert.ok(isBlockHeight(height));
        assert.equal(parseBlockHeight(String(height)), height);
    }
    for (const value of ["", "0", "01", " 1", "+1", "1.5", "1e15", "9007199254740992", "9999999999999999"])
        assert.equal(parseBlockHeight(value), null);
    for (const height of [0, -1, 1.5, "1", Number.MAX_SAFE_INTEGER + 1])
        assert.equal(isBlockHeight(height), false);
});

test("schedule height bounds match Rust and the gateway", () => {
    const cases = JSON.parse(readFileSync(new URL(
        "../../core/source/lrb_core/tests/fixtures/f4_schedule_heights.json", import.meta.url), "utf8"));
    for (const {height:from,accepted} of cases) {
        const profile = [0,0,{protocol:{version:3,shielded_v2_from:from}},0,0,0,0,0,8,0];
        if (accepted) {
            assert.equal(roundRules(profile,from-1).format,V1,`before activation at ${from}`);
            assert.equal(roundRules(profile,from).format,V2,`activation at ${from}`);
        } else {
            assert.throws(() => roundRules(profile,1),{message:"Invalid round profile"},`schedule at ${from}`);
        }
    }
});

test("the node uses a normalized v2 domain preimage for versioned rounds", () => {
    const v1 = "LOGOS/TESTNET21/GENESIS/v1", v2 = "LOGOS/TESTNET21/GENESIS/v2";
    const protocol = {version:3,payment_domain:"00".repeat(32),committed_address_from:1,pq_required_from:1};
    assert.ok(isRoundGenesis([v1,null,{}]));
    assert.ok(isRoundGenesis([v2,null,{protocol}]));
    assert.ok(isRoundGenesis([v2,null,{protocol:{...protocol,shielded_v2_from:3}}]));
    assert.ok(!isRoundGenesis([v1,null,{protocol}]));
    assert.ok(!isRoundGenesis([v2,null,{}]));
    assert.ok(!isRoundGenesis([v2,null,{protocol:{...protocol,payment_domain:"12".repeat(32)}}]));
    assert.ok(!isRoundGenesis([v2,null,{protocol:{...protocol,version:2}}]));
    assert.ok(!isRoundGenesis([v2,null,{protocol:{...protocol,pq_required_from:2}}]));
});
