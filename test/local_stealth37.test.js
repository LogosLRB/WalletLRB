import { afterEach, beforeEach, it, expect, vi } from "vitest";
import { keygen as ed } from "../src/crypto/ed25519.js";
import { keygen as ml } from "../src/crypto/ml_dsa.js";
import { localStealth37, liveHead37 } from "../src/local_stealth37.js";
import { address27, invite27, seal27, open27 } from "../src/stealth27.js";

const endpoint = "https://offline.invalid/api";
const domain = "ba".repeat(32), chainId = "logos-lrb21-test-" + "0a".repeat(16);
const a = ed(), b = ml();
const keys = { ed25519Seed:a.secretKey, ed25519Pub:a.publicKey, mlDsaSk:b.secretKey, mlDsaPk:b.publicKey };
const session = { secrets:keys, stealthOnly35:true };
const head = { chain_id:chainId, testnet:true, synthetic_only:true, threshold:3, signed_blocks:30, height:30,
    finalized:30, operations:["hybrid_payment"], payment_network_domain:domain, committed_payment_addresses:true };
const client = () => ({ baseUrl:endpoint, paymentNetworkDomain:domain, head:vi.fn(async () => head) });
beforeEach(() => {
    vi.stubEnv("VITE_LOGOS_TESTNET21", "1");
    vi.stubEnv("VITE_LOGOS_STEALTH27", "1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN", domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID", chainId);
    vi.stubEnv("VITE_BOUND_PAYMENT_RPC_URL", endpoint);
});
afterEach(() => vi.unstubAllEnvs());

it("uses build pins without a height or RPC for local issuing, recovery and encrypted exchange", async () => {
    const chain = client();
    const local = localStealth37(chain, keys);
    expect(local).toEqual({ chainId, domain });
    expect(Object.isFrozen(local)).toBe(true);
    const invitation = invite27(local.domain);
    const sealed = await seal27(keys, local.domain, 5, invitation.request);
    expect(await open27(local.domain, invitation, sealed)).toBe(address27(keys, domain, 5));
    expect(chain.head).not.toHaveBeenCalled();
});
it("requires both key pairs to match locally", () => {
    const chain = client();
    for (const field of Object.keys(keys))
        expect(() => localStealth37(chain, { ...keys, [field]:null })).toThrow();
    expect(() => localStealth37(chain, { ...keys, ed25519Pub:ed().publicKey })).toThrow();
    expect(() => localStealth37(chain, { ...keys, mlDsaPk:ml().publicKey })).toThrow();
    expect(chain.head).not.toHaveBeenCalled();
});
it("rejects foreign domain and endpoint without consulting a node", () => {
    const chain = client();
    for (const change of [{baseUrl:endpoint+"x"}, {paymentNetworkDomain:"a1".repeat(32)}])
        expect(() => localStealth37({...chain, ...change}, keys)).toThrow();
    expect(chain.head).not.toHaveBeenCalled();
});
it.each(["VITE_LOGOS_TESTNET21","VITE_LOGOS_STEALTH27","VITE_BOUND_PAYMENT_CHAIN_ID",
    "VITE_BOUND_PAYMENT_DOMAIN","VITE_BOUND_PAYMENT_RPC_URL"])("fails closed without %s", name => {
    vi.stubEnv(name, undefined);
    expect(() => localStealth37(client(), keys)).toThrow();
});
it("requires current node policy at each explicit network action", async () => {
    const chain = client();
    const valid = () => true;
    await expect(liveHead37(chain, session, valid)).resolves.toBe(head);
    for (const change of [{chain_id:"logos-lrb21-test-"+"2e".repeat(16)}, {synthetic_only:false},
        {payment_network_domain:"cf".repeat(32)}, {threshold:2}, {signed_blocks:25}, {operations:[]}]) {
        chain.head.mockResolvedValueOnce({...head, ...change});
        await expect(liveHead37(chain, session, valid)).rejects.toThrow();
    }
    await expect(liveHead37(chain, {...session, secrets:null}, valid)).rejects.toThrow();
    chain.head.mockRejectedValueOnce(Error("offline"));
    await expect(liveHead37(chain, session, valid)).rejects.toThrow();
    expect(localStealth37(chain, keys)).toEqual({ chainId, domain });
    expect(chain.head).toHaveBeenCalledTimes(9);
});
it("ignores a network response after the session changed", async () => {
    const chain = client();
    let current = true;
    chain.head.mockImplementationOnce(async () => { current = false; return head; });
    await expect(liveHead37(chain, session, () => current)).rejects.toThrow();
    await expect(liveHead37(chain, session, () => false)).rejects.toThrow();
    expect(chain.head).toHaveBeenCalledTimes(1);
});
