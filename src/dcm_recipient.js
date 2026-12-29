import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils";
import { keyedHash } from "./crypto/blake3.js";
import { ED25519_PK_BYTES, ED25519_SIG_BYTES } from "./crypto/constants.js";
import { ADDRESS50_BYTES, PREFIX50, b64, dispose50, keys50, parseAddress50, unb64 } from "./shielded50.js";

const PREFIX = "lrbdcm1.";
const DOMAIN_BYTES = 32;
const KEYS_OFFSET = DOMAIN_BYTES + ED25519_PK_BYTES;
const BODY_BYTES = KEYS_OFFSET + ADDRESS50_BYTES;
const ADDRESS_BYTES = BODY_BYTES + ED25519_SIG_BYTES;
const CONTEXT = new TextEncoder().encode("LOGOS/DCM/recipient/v1\0");

function requireDomain(domain) {
    if (typeof domain !== "string" || !/^[0-9a-f]{64}$/.test(domain) || domain === "00".repeat(DOMAIN_BYTES)) {
        throw new TypeError("Invalid DCM recipient network domain");
    }
}

/** Issue a DCM address from the recipient's wallet for the selected network. */
export async function createDcmRecipientAddress(root, domain) {
    requireDomain(domain);
    const seed = keyedHash(root?.ed25519Seed, `LOGOS/DCM/recipient/v1/signing-key/${domain}`);
    let keys;
    try {
        keys = await keys50(root, domain);
        const address = unb64(keys.address.slice(PREFIX50.length));
        const body = concatBytes(hexToBytes(domain), ed25519.getPublicKey(seed), address);
        const signature = ed25519.sign(concatBytes(CONTEXT, body), seed);
        return PREFIX + b64(concatBytes(body, signature));
    } finally {
        seed.fill(0);
        dispose50(keys);
    }
}

/** Validate a signed DCM address or an independently authenticated legacy address and domain. */
export function validateDcmRecipient(domain, address, { authenticatedLegacyRecipient } = {}) {
    requireDomain(domain);
    if (typeof address !== "string") throw new TypeError("Invalid DCM recipient address");
    if (address.startsWith(PREFIX50)) {
        if (authenticatedLegacyRecipient?.address !== address || authenticatedLegacyRecipient?.domain !== domain) {
            throw new Error("Legacy DCM recipient requires an authenticated address and network match");
        }
        return parseAddress50(address);
    }
    if (!address.startsWith(PREFIX) || address.length !== PREFIX.length + 4 * Math.ceil(ADDRESS_BYTES / 3)) {
        throw new TypeError("Invalid DCM recipient address");
    }
    const encoded = address.slice(PREFIX.length);
    let raw;
    try { raw = unb64(encoded); } catch { throw new TypeError("Invalid DCM recipient address"); }
    if (raw.length !== ADDRESS_BYTES || b64(raw) !== encoded) throw new TypeError("Invalid DCM recipient address");
    if (bytesToHex(raw.subarray(0, DOMAIN_BYTES)) !== domain) throw new Error("DCM recipient network mismatch");

    const body = raw.subarray(0, BODY_BYTES);
    const publicKey = body.subarray(DOMAIN_BYTES, KEYS_OFFSET);
    if (!ed25519.verify(raw.subarray(BODY_BYTES), concatBytes(CONTEXT, body), publicKey, { zip215: false })) {
        throw new Error("Invalid DCM recipient signature");
    }
    return parseAddress50(PREFIX50 + b64(body.subarray(KEYS_OFFSET)));
}
