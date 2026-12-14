import {afterEach, expect, it, vi} from "vitest";
import {ChainClient, strictTransport45} from "../src/rpc.js";
import {recentWindow45, scan27} from "../src/stealth27.js";
import {secretsFromMnemonic, generateMnemonic} from "../src/derive.js";

const head = {height:91, finalized:91,
    peer_tls:{version:"1.3",strict:true,hybrid_group:"X25519MLKEM768",classical_peers_since_start:0},
    private_rpc_tls:{service:"private-rpc-26",tls:"1.3",group:"X25519MLKEM768",tls_required:true,http_connections:0}};
const client = new ChainClient("https://example.invalid/api");
afterEach(() => {vi.unstubAllEnvs();vi.unstubAllGlobals();});
it("requires both internal hybrid links to be reported for the D profile", async () => {
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    const mock = vi.fn();
    vi.stubGlobal("fetch", mock);
    expect(strictTransport45(head)).toBe(true);
    for(const [field, values] of [["peer_tls", ["1.2", false, "X25519", 1]],
        ["private_rpc_tls", ["other", "1.2", "X25519", false, 1]]]) {
        for(const [i,name] of Object.keys(head[field]).entries()) {
            for(const value of [undefined,values[i],null,String(values[i])]) {
                const report = {...head,[field]:{...head[field],[name]:value}};
                mock.mockResolvedValueOnce(Response.json(report));
                await expect(client.head()).rejects.toMatchObject({kind:"transport"});
            }
        }
        expect(strictTransport45({...head,[field]:null})).toBe(false);
    }
});
it("applies the same no-credentials, no-redirect policy to reads and submissions", async () => {
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    const mock = vi.fn(async () => Response.json(head));
    vi.stubGlobal("fetch",mock);
    expect(await client.head()).toEqual(head);
    await client.submitTxFull({});
    await client.blockProof(1);
    expect(mock.mock.calls.map(([,o])=>o.method)).toEqual(["GET","POST","GET"]);
    for(const [,o] of mock.mock.calls) expect(o).toMatchObject({
        credentials:"omit",mode:"same-origin",cache:"no-store",referrerPolicy:"no-referrer",redirect:"error"});
});
it("does not apply D-specific requirements to other builds", async () => {
    vi.stubEnv("VITE_LOGOS_TESTNET21","0");
    const h = {height:7,finalized:4};
    const mock = vi.fn(async () => Response.json(h));
    vi.stubGlobal("fetch",mock);
    expect(await client.head()).toEqual(h);
    expect(mock.mock.calls[0][1].mode).toBeUndefined();
});
it("paginates without gaps, overlap, genesis underflow or an unfinalized block", () => {
    expect(recentWindow45(38,65)).toEqual({first:7,last:38,from:34,to:65});
    expect(recentWindow45(1,68,34)).toEqual({first:1,last:1,from:2,to:33});
    expect(recentWindow45(1,68,2)).toEqual({first:1,last:1,from:1,to:1});
    for(const args of [[0,1],[1,0],[1,2,1],[1,2,4],[1,2,1.5],[1,Infinity],[2**31,32]])
        expect(()=>recentWindow45(...args)).toThrow();
});
it("never falls back to address or selected tx lookups on missing, incomplete or cancelled pages", async () => {
    const trace = [];
    let active = true;
    const input = {root:secretsFromMnemonic(generateMnemonic()),domain:"a1".repeat(32),
        chainId:"logos-lrb21-test-"+"2e".repeat(16),current:()=>active, ...recentWindow45(2,33)};
    const chain={publicBlocks:async (from,limit)=>{
        trace.push([from, limit]);
        return {blocks:[]};
    }};
    await expect(scan27({...input,chain})).rejects.toThrow();
    active=false;
    await expect(scan27({...input,chain})).rejects.toThrow();
    expect(trace).toEqual([[2,32]]);
});
