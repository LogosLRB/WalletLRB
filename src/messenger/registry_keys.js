import bs58 from "bs58";
import { hexToBytes } from "@noble/hashes/utils";

export class UnsafeChatKeys extends Error {}

export function privateRegistryKeys(value) {
    if (value == null) return null;
    const record = value.identity ?? value;
    if (record.mode !== "Stealth" || record.transparent_scan_sk_x25519 != null ||
            record.transparent_scan_sk_mlkem != null) {
        throw new UnsafeChatKeys("Для защищённого чата нужен адрес с закрытыми ключами сканирования. Проверьте режим регистрации.");
    }
    const { scan_pub_x25519: x, scan_pub_mlkem: kem } = record;
    if (![1, 2].includes(record.version) || typeof x !== "string" || !/^[0-9a-f]{64}$/i.test(x) ||
            typeof kem !== "string" || !/^[0-9a-f]{2368}$/i.test(kem)) {
        throw new UnsafeChatKeys("Реестр вернул неподтверждённый формат ключей чата.");
    }
    return {version:record.version, x25519_pub:bs58.encode(hexToBytes(x)), mlkem_pub:bs58.encode(hexToBytes(kem))};
}

// Finalized V2 entries cannot change mode or scan keys. Scope the cache to this RPC client.
const verified = new WeakMap();
export async function readPrivateChatKeys(chain, rid) {
    if (!chain) throw new Error("Для проверки ключей чата требуется реестр.");
    // Signed external directories also use the V2 wire format, but must
    // revalidate the approved generation and expiry on every lookup.
    if (chain.requireFreshChatKeys === true) return privateRegistryKeys(await chain.registryGet(rid));
    let cached = verified.get(chain);
    if (!cached) { cached = new Map(); verified.set(chain, cached); }
    if (cached.has(rid)) return cached.get(rid);
    const keys = privateRegistryKeys(await chain.registryGet(rid));
    if (keys?.version === 2) cached.set(rid, Object.freeze(keys));
    return keys;
}

export function matchChatKeys(keys, x25519, mlkem) {
    if (!keys) throw new Error("Ключи чата ещё не подтверждены реестром.");
    if (keys.x25519_pub !== x25519 || keys.mlkem_pub !== mlkem) {
        throw new UnsafeChatKeys("Ключи чата отличаются от записи в реестре.");
    }
}
