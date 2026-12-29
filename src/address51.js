// Public address codec shared by signing, preview and offline certificate verification.
import bs58 from "bs58";
import { blake3 } from "@noble/hashes/blake3";
import { concatBytes, hexToBytes } from "@noble/hashes/utils";

export const oncePrefix = "lrbpq2_once_";
const keyContext = "LOGOS/ONCE/address/1";
const checkContext = "LOGOS/ONCE/checksum/1";

export function validDomain(domain) {
    return typeof domain === "string" && /^[0-9a-f]{64}$/.test(domain);
}
function network(domain) {
    if (!validDomain(domain)) throw Error("Проверьте сеть.");
    return hexToBytes(domain);
}
function check(ok) {
    if (!ok) throw Error("Проверьте сеть и разовый адрес.");
}

export function address51(ed25519Pub, mlDsaPk, domain) {
    const net = network(domain);
    check(ed25519Pub instanceof Uint8Array && ed25519Pub.length === 32 &&
          mlDsaPk instanceof Uint8Array && mlDsaPk.length === 1952);
    const digest = blake3(concatBytes(net, ed25519Pub, mlDsaPk), { context: keyContext });
    const raw = concatBytes(net, digest);
    const tag = blake3(raw, { context: checkContext }).subarray(0, 8);
    return oncePrefix + bs58.encode(concatBytes(raw, tag));
}

export function readReceipt51(address, domain) {
    check(typeof address === "string" && address.startsWith(oncePrefix));
    const text = address.slice(oncePrefix.length);
    check(text.length >= 72 && text.length <= 99);
    const b = bs58.decode(text);
    check(b.length === 72 && bs58.encode(b) === text);
    const net = network(domain);
    check(net.every((v, i) => v === b[i]));
    const tag = blake3(b.subarray(0, 64), { context: checkContext }).subarray(0, 8);
    check(tag.every((v, i) => v === b[i + 64]));
    return address;
}

// Keep callers that only need to decide whether an externally supplied
// recipient is usable from having to turn validation errors into policy.
export function isReceipt51(address, domain) {
    try {
        return readReceipt51(address, domain) === address;
    } catch {
        return false;
    }
}
