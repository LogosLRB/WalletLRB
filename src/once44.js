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

// Keep legacy per-wallet reservations and add a common one for this browser.
// A non-exportable WebCrypto key keeps the local index independent of the
// sender's wallet. Neither the address nor a wallet identifier is stored.
// The key and both reservation records live in the existing IndexedDB store.
const profileKey = "profile-v2";
async function profileTag44(db, domain, address) {
    const subtle = globalThis.crypto.subtle;
    // Generate outside the transaction. Concurrent first uses select the same
    // stored key via serialized read/write transactions across tabs.
    const candidate = await subtle.generateKey({name:"HMAC",hash:"SHA-256",length:256}, false, ["sign"]);
    const key = await new Promise((resolve, reject) => {
        const tx = db.transaction("sent", "readwrite", {durability:"strict"});
        const store = tx.objectStore("sent");
        let selected;
        tx.oncomplete = () => resolve(selected);
        tx.onabort = () => reject(tx.error);
        const q = store.get(profileKey);
        q.onsuccess = () => {
            try {
                selected = q.result;
                if (selected === undefined) {
                    selected = candidate;
                    store.add(selected,profileKey);
                }
            } catch { tx.abort(); }
        };
    });
    if (key?.extractable !== false || key.type !== "secret" || key.algorithm?.name !== "HMAC" ||
        key.algorithm?.hash?.name !== "SHA-256" || key.algorithm?.length !== 256)
        throw Error("Не удалось проверить локальную историю отправок по RID.");
    const tag = await subtle.sign("HMAC",key,encode("LOGOS/once44/profile/v2\0"+domain+"\0"+address));
    return "used-v2:" + bytesToHex(new Uint8Array(tag));
}

export async function reserveSend44(root, domain, address) {
    if (!validDomain(domain) || !isCommittedPaymentRid(address) ||
        !(root?.ed25519Seed instanceof Uint8Array) || root.ed25519Seed.length !== 32)
        throw Error("Невозможно проверить стелс-RID.");
    const token = hkdf(sha256, root.ed25519Seed, hexToBytes(domain),
        encode("LOGOS/TestnetD/local-dispatch/v1\0" + address), 32);
    const key = bytesToHex(token);
    token.fill(0);
    const failure = () => Error("Не удалось сохранить отметку о попытке отправки. Отправка отменена.");
    return new Promise((resolve, reject) => {
        let open;
        try { open = indexedDB.open("logos-testnet-sends44", 1); }
        catch { reject(failure()); return; }
        let blocked = false;
        open.onupgradeneeded = () => open.result.createObjectStore("sent");
        open.onerror = open.onblocked = () => { blocked = true; reject(failure()); };
        open.onsuccess = async () => {
            const db = open.result;
            if (blocked) { db.close(); return; }
            try {
                const profileTag = await profileTag44(db, domain, address);
                const tx = db.transaction("sent", "readwrite", {durability: "strict"});
                tx.oncomplete = () => { db.close(); resolve(); };
                tx.onabort = () => {
                    db.close();
                    reject(tx.error?.name === "ConstraintError"
                        ? Error("В этом браузере уже была попытка отправки по этому стелс-RID. Проверьте историю. Для нового платежа нужен новый RID.")
                        : failure());
                };
                const store = tx.objectStore("sent");
                try {
                    store.add(1, key);
                    store.add(1, profileTag);
                } catch { tx.abort(); }
            } catch { db.close(); reject(failure()); }
        };
    });
}
