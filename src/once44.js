// Testnet D. A compact, network-checked spelling of an existing recipient-
// issued address. This is a checksum, not a proof of ownership or anonymity.
import { blake3 } from "@noble/hashes/blake3";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { committedAddressPrefix, isCommittedPaymentRid } from "./tx.js";

const prefix = "lrbs1_";
const encode = s => new TextEncoder().encode(s);
const validDomain = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
export function stealthRid(address, domain) {
    if (!isCommittedPaymentRid(address) || !validDomain(domain)) throw Error("Проверьте адрес и сеть.");
    const tag = bytesToHex(blake3(encode("LOGOS/TestnetD/single-RID/v1\0" + domain + "\0" + address)).slice(0, 8));
    return prefix + address.slice(committedAddressPrefix.length) + "_" + tag;
}

export function readStealthRid(text, domain) {
    const raw = typeof text === "string" ? text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "") : "";
    if (!raw.startsWith(prefix)) return null;
    const match = /^lrbs1_([1-9A-HJ-NP-Za-km-z]{36,50})_[0-9a-f]{16}$/.exec(raw);
    const address = match && committedAddressPrefix + match[1];
    if (!validDomain(domain) || !isCommittedPaymentRid(address) || stealthRid(address, domain) !== raw)
        return { error: "Стелс-RID повреждён или выпущен для другой сети. Попросите получателя прислать его целиком." };
    return { address, raw };
}

// One reservation per sending wallet, browser profile and one-time destination.
// No address, wallet ID, amount or transaction ID is stored. The reservation
// precedes dispatch and survives an ambiguous network response.
export async function reserveSend44(root, domain, address) {
    if (!validDomain(domain) || !isCommittedPaymentRid(address) ||
        !(root?.ed25519Seed instanceof Uint8Array) || root.ed25519Seed.length !== 32)
        throw Error("Невозможно проверить стелс-RID.");
    const token = hkdf(sha256, root.ed25519Seed, hexToBytes(domain),
        encode("LOGOS/TestnetD/local-dispatch/v1\0" + address), 32);
    const key = bytesToHex(token);
    token.fill(0);
    const failure = () => Error("Не удалось сохранить отметку о разовом платеже. Отправка отменена.");
    return new Promise((resolve, reject) => {
        let open;
        try { open = indexedDB.open("logos-testnet-sends44", 1); }
        catch { reject(failure()); return; }
        let blocked = false;
        open.onupgradeneeded = () => open.result.createObjectStore("sent");
        open.onerror = open.onblocked = () => { blocked = true; reject(failure()); };
        open.onsuccess = () => {
            const db = open.result;
            if (blocked) { db.close(); return; }
            try {
                const tx = db.transaction("sent", "readwrite", {durability: "strict"});
                tx.oncomplete = () => { db.close(); resolve(); };
                tx.onabort = () => {
                    db.close();
                    reject(tx.error?.name === "ConstraintError"
                        ? Error("Для этого стелс-RID уже была попытка отправки. Проверьте историю. Для нового платежа нужен новый RID.")
                        : failure());
                };
                tx.objectStore("sent").add(1, key);
            } catch { db.close(); reject(failure()); }
        };
    });
}
