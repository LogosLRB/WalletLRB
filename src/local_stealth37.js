// Testnet D. A local context is a pair of immutable build identifiers. It has
// no block height, balance, grant policy or authorization to submit a transfer.
import { publicKeyFromSeed } from "./crypto/ed25519.js";
import { sign, verify } from "./crypto/ml_dsa.js";
import { PQ_PK_BYTES, PQ_SK_BYTES } from "./crypto/constants.js";
import { protectedAccount } from "./payment_policy.js";

const sized = (v, n) => v instanceof Uint8Array && v.length === n;

export function localStealth37(chain, keys) {
    const chainId = import.meta.env?.VITE_BOUND_PAYMENT_CHAIN_ID;
    const domain = import.meta.env?.VITE_BOUND_PAYMENT_DOMAIN;
    const rpc = import.meta.env?.VITE_BOUND_PAYMENT_RPC_URL;
    if (import.meta.env?.VITE_LOGOS_TESTNET21 !== "1" ||
        import.meta.env?.VITE_LOGOS_STEALTH27 !== "1" ||
        typeof chainId !== "string" || !/^logos-lrb21-test-[0-9a-f]{32}$/.test(chainId) ||
        typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain) ||
        typeof rpc !== "string" || !rpc || chain?.baseUrl !== rpc ||
        chain.paymentNetworkDomain !== domain) throw Error("Профиль Testnet не закреплён в сборке.");
    if (!sized(keys?.ed25519Seed, 32) || !sized(keys?.ed25519Pub, 32) ||
        !sized(keys?.mlDsaSk, PQ_SK_BYTES) || !sized(keys?.mlDsaPk, PQ_PK_BYTES) ||
        !publicKeyFromSeed(keys.ed25519Seed).every((v, i) => v === keys.ed25519Pub[i]))
        throw Error("Проверьте обе пары ключей.");
    // Internal pairwise consistency check over a fixed local-only message.
    const msg = new TextEncoder().encode("LOGOS/TESTNET/D/LOCAL-KEY-CHECK/37/v1\0" + chainId + "\0" + domain);
    const signature = sign(msg, keys.mlDsaSk);
    try {
        if (!verify(signature, msg, keys.mlDsaPk)) throw Error("Ключи ML-DSA не совпадают.");
    } finally { signature.fill(0); }
    return Object.freeze({ chainId, domain });
}

// User-initiated network actions always require the actual, current node
// profile. A failed check leaves the local context usable.
export async function liveHead37(chain, session, current) {
    const failure = () => Error("Не удалось подтвердить сеть Testnet. Сетевое действие отменено.");
    if (!current() || session.locked) throw failure();
    let head;
    try { head = await chain.head(); } catch (e) {
        if (e?.kind === "transport") throw e;
        throw failure();
    }
    if (!current() || session.locked ||
        !protectedAccount(head, chain.paymentNetworkDomain, session.secrets).address ||
        head.chain_id !== import.meta.env.VITE_BOUND_PAYMENT_CHAIN_ID ||
        !head.synthetic_only || head.threshold !== 3) throw failure();
    return head;
}
