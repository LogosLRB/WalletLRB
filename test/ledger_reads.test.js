import { afterEach, expect, it, vi } from "vitest";
import { ChainClient, RpcHttpError, RpcParseError } from "../src/rpc.js";

const rpc = new ChainClient("http://127.0.0.1:8123");
const reply = (value,status=200) => vi.stubGlobal("fetch", async () => Response.json(value,{status}));
afterEach(() => vi.unstubAllGlobals());
const row = { rid:"synthetic", balance:0, nonce:0 };

it("distinguishes a new account from missing or inconsistent data", async () => {
    reply(row);
    expect(await rpc.balance(row.rid)).toEqual(row);
    for (const value of [null, {}, {...row,rid:"different"}, {...row,balance:null}, {rid:row.rid,balance:0}]) {
        reply(value);
        await expect(rpc.balance(row.rid)).rejects.toBeInstanceOf(RpcParseError);
    }
    reply({},503);
    await expect(rpc.balance(row.rid)).rejects.toBeInstanceOf(RpcHttpError);
});
it("allows decimal u64 without accepting rounded or out-of-range amounts or nonces", async () => {
    for (const key of ["balance","nonce"]) {
        for (const value of [-1,0.3,true,"1.5","",2**53,"18446744073709551616"]) {
            reply({...row,[key]:value});
            await expect(rpc.balance(row.rid)).rejects.toBeInstanceOf(RpcParseError);
        }
        const exact={...row,[key]:"18446744073709551615"};
        reply(exact);
        expect(await rpc.balance(row.rid)).toEqual(exact);
    }
});
it("requires ordered heights and preserves optional network controls",async()=>{
    for (const h of [null,{}, {height:4}, {height:2,finalized:3}, {height:4,finalized:-1},
        {height:3.1,finalized:2}, {height:2**53,finalized:2}, {height:4,finalized:"2"}]) {
        reply(h);
        await expect(rpc.head()).rejects.toBeInstanceOf(RpcParseError);
    }
    const genesis={height:0,finalized:0,committed_payment_addresses:false};
    reply(genesis);
    expect(await rpc.head()).toEqual(genesis);
});
