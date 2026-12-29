// Local synthetic fixtures only. No relay, balances, or broadcast.
import { afterEach, describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import { keygen, verify } from "../src/crypto/ml_dsa.js";
import { pollBatch, ackFrames } from "../src/messenger/mailbox.js";
import { call50, scan50, prepareShield50, prepareTransfer50, MAX50, buildable50 } from "../src/shielded50.js";
import { scan504 } from "../src/anon504_run.js";

const domain = "ab".repeat(32), other = "cd".repeat(32);
const zero = "00".repeat(32);
describe("shielded wallet safety and compatibility", () => {
    it("reports invalid amounts consistently, then continues on the same WASM module", async () => {
        const { sk, apk } = await call50(1, { seed: zero });
        const n = { network: domain, sk, rcm: zero, j: 0, nf: [zero, zero], cm: zero, value: MAX50 };
        const before = await call50(2, n);
        await expect(call50(2, { ...n, value: MAX50 + 1 }))
            .rejects.toMatchObject({ name: "RangeError", code: "amount_out_of_range" });
        const input = { sk, value: 0, rho: zero, rcm: zero };
        const output = { apk, value: 0, rcm: zero };
        await expect(call50(3, { network: domain, spends: [input, input], outs: [output, { ...output, value: MAX50 + 1 }] }))
            .rejects.toMatchObject({ name: "RangeError", code: "amount_out_of_range" });
        expect(await call50(2, n)).toEqual(before);
    });

    it("requires the wallet, pinned RPC and node head to refer to the same network", async () => {
        const keys = { domain };
        const chain = { paymentNetworkDomain: domain, shieldedState: vi.fn() };
        for (const value of [null, other, undefined]) {
            await expect(scan50({ ...chain, paymentNetworkDomain: value }, keys)).rejects.toThrow("сеть");
            await expect(scan504(chain, keys, undefined, { payment_network_domain: value }))
                .rejects.toThrow("сеть кошелька");
        }
        expect(chain.shieldedState).not.toHaveBeenCalled();
    });

    it("refuses to build with a snapshot or input note of another network", async () => {
        const k = { domain };
        const view = { domain: other, fee: 783, state: { fee: 783 } };
        await expect(prepareShield50(k, view, 5000)).rejects.toThrow("сетям");
        const { keys50, dispose50 } = await import("../src/shielded50.js");
        const keys = await keys50({ ed25519Seed: new Uint8Array(32), mlDsaSk: keygen(new Uint8Array(32)).secretKey }, domain);
        try {
            await expect(prepareTransfer50(keys, { ...view, domain },
                [{ domain: other, index: 0, value: 5000, spent: false }], keys.address, 1000))
                .rejects.toThrow("сетям");
        } finally { dispose50(keys); }
    });
});

describe("signed mailbox requests with an in-memory transport", () => {
    const endpoint = "https://mail.example.test/synthetic";
    const ed25519Seed = new Uint8Array(32).fill(7);
    const pair = keygen(new Uint8Array(32).fill(3));
    const identity = { ed25519Seed, ed25519Pub: ed25519.getPublicKey(ed25519Seed),
        mlDsaSk: pair.secretKey, mlDsaPk: pair.publicKey };
    const ack = { id: "local", epoch: 5, token: "fixture" };
    afterEach(() => vi.unstubAllGlobals());

    it("signs both actions, including the references, without falling back to unsigned HTTP", async () => {
        const transport = vi.fn(async url => Response.json(url.endsWith("/ack")
            ? {ok:true, acknowledged:1} : {frames:[]}));
        vi.stubGlobal("fetch", transport);
        expect(await pollBatch(identity, endpoint)).toEqual([]);
        await ackFrames(identity, [ack], endpoint);
        expect(transport).toHaveBeenCalledTimes(2);
        const nonces = new Set();
        for (const [i, action] of ["poll", "ack"].entries()) {
            const [url, options] = transport.mock.calls[i];
            expect(url).toBe(endpoint + "/v2/" + action);
            const { auth, references } = JSON.parse(options.body);
            expect(references).toEqual(i ? [[ack.id, ack.epoch, ack.token]] : []);
            expect(auth.expires - auth.issued).toBe(60);
            nonces.add(auth.nonce);
            const m = new TextEncoder().encode(JSON.stringify(["LOGOS:MESSENGER:MAILBOX", 2, endpoint,
                auth.owner, action, auth.issued, auth.expires, auth.nonce, references]));
            expect(ed25519.verify(Buffer.from(auth.ed, "base64"), m, identity.ed25519Pub)).toBe(true);
            expect(verify(Buffer.from(auth.pq, "base64"), m, pair.publicKey)).toBe(true);
        }
        expect(nonces.size).toBe(2);
    });

    it("does not start a request with an incomplete or inconsistent restored identity", async () => {
        const transport = vi.fn();
        vi.stubGlobal("fetch", transport);
        await expect(pollBatch({ ...identity, mlDsaPk: null }, endpoint)).rejects.toThrow();
        const unrelated = keygen(new Uint8Array(32).fill(41));
        await expect(ackFrames({ ...identity, mlDsaPk: unrelated.publicKey }, [ack], endpoint))
            .rejects.toThrow("do not match");
        expect(transport).not.toHaveBeenCalled();
    });
});

describe("same-domain release pin for a pool operation", () => {
    afterEach(()=>vi.unstubAllEnvs());
    it("requires the pinned chain, RPC, domain and confirmed height before scanning or resuming", async()=>{
        const {confirmPoolRoute}=await import("../src/payment_policy.js");
        const id="logos-lrb21-test-"+"aa".repeat(16);
        const url="https://synthetic.invalid/api";
        vi.stubEnv("VITE_LOGOS_TESTNET21","1");
        vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",id);
        vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
        vi.stubEnv("VITE_BOUND_PAYMENT_RPC_URL",url);
        const ok={payment_network_domain:domain,chain_id:id,threshold:3,testnet:true,synthetic_only:true,
            height:20,finalized:20,signed_blocks:20,operations:["hybrid_payment"],committed_payment_addresses:true};
        const chain={baseUrl:url,paymentNetworkDomain:domain,shieldedState:vi.fn(),head:vi.fn(async()=>ok)};
        await expect(confirmPoolRoute(chain,domain)).resolves.toBeUndefined();
        for(const patch of [{chain_id:id.slice(0,-1)+"b"},{chain_id:undefined},{finalized:18},{threshold:2},
                           {committed_payment_addresses:false},{synthetic_only:false},{payment_network_domain:other}]){
            const h={...ok,...patch};
            await expect(scan504(chain,{domain},undefined,h)).rejects.toMatchObject({outcome:"not-sent"});
            await expect(confirmPoolRoute({...chain,head:async()=>h},domain)).rejects.toThrow("Сеть");
        }
        expect(chain.shieldedState).not.toHaveBeenCalled();
        chain.head.mockClear();
        await expect(confirmPoolRoute({...chain,baseUrl:"https://other.invalid/api"},domain)).rejects.toThrow("Сеть");
        await expect(confirmPoolRoute(chain,other)).rejects.toThrow("Сеть");
        expect(chain.head).not.toHaveBeenCalled();
    });

    it("requires the pinned head and pool state to agree on the next proof format", async()=>{
        const {confirmPoolRoute}=await import("../src/payment_policy.js");
        const id="logos-lrb21-test-"+"aa".repeat(16), url="https://synthetic.invalid/api";
        vi.stubEnv("VITE_LOGOS_TESTNET21","1");
        vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",id);
        vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
        vi.stubEnv("VITE_BOUND_PAYMENT_RPC_URL",url);
        const format="shielded51-v2", {root}=await call50(5,{leaves:[]});
        const head={payment_network_domain:domain,chain_id:id,threshold:3,testnet:true,synthetic_only:true,
            height:20,finalized:20,signed_blocks:20,operations:["hybrid_payment"],committed_payment_addresses:true};
        const state={enabled:true,root,count:0,format,fee:7830};
        const chain={baseUrl:url,paymentNetworkDomain:domain,head:async()=>head,shieldedState:async()=>state};
        await expect(scan504(chain,{domain})).rejects.toThrow(/Формат/);
        head.shielded={format};
        const view=await scan504(chain,{domain});
        expect(view).toMatchObject({fee:7830,format});
        expect(buildable50(view)).toBeNull();
        await expect(prepareShield50({domain},view,7830)).rejects.toThrow(/больше комиссии/);
        await expect(confirmPoolRoute(chain,domain,format)).resolves.toBeUndefined();
        head.shielded.format="shielded50-v1";
        await expect(confirmPoolRoute(chain,domain,format)).rejects.toThrow(/Сеть/);
        await expect(scan504(chain,{domain})).rejects.toThrow(/Формат/);
    });
});
