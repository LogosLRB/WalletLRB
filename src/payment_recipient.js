import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";

import { committedAddressPrefix, isBoundPaymentRid } from "./tx.js";

const prefix = "lrbpq1_";
const base58 = /^[1-9A-HJ-NP-Za-km-z]+$/;

export function paymentAddress(input, { allowHybrid = true, allowCommitted = true, networkDomain } = {}) {
    if (typeof input !== "string") return null;
    const address = input.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
    if (address.startsWith(committedAddressPrefix)) {
        return allowCommitted && isBoundPaymentRid(address, networkDomain) ? { address, hybrid: true } : null;
    }
    const hybrid = address.startsWith(prefix);
    if (hybrid && !allowHybrid) return null;
    const encoded = hybrid ? address.slice(prefix.length) : address;
    if (encoded.length > (hybrid ? 88 : 44) || !base58.test(encoded)) return null;
    const bytes = bs58.decode(encoded);
    if (bytes.length !== (hybrid ? 64 : 32) || bs58.encode(bytes) !== encoded) return null;
    if (hybrid) {
        try {
            ed25519.ExtendedPoint.fromHex(bytes.subarray(0, 32));
        } catch {
            return null;
        }
    }
    return { address, hybrid };
}

/** A display-only check code. Independent of any embedded checksum. */
export function paymentAddressCode(address) {
    const data = new TextEncoder().encode("LOGOS:payment-address-check:v1\0" + address);
    const digest = blake3(data);
    return Array.from(digest.subarray(0, 5), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function checkedRecipient(input, contact, options) {
    const parsed = paymentAddress(input, options);
    if (contact && parsed?.address !== contact.address) {
        return { error: "Адрес отличается от полного адреса сохранённого контакта." };
    }
    if (!parsed) return { error: "Введите полный действительный адрес получателя для выбранного режима." };
    return { ...parsed, contact, code: paymentAddressCode(parsed.address) };
}
