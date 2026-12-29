import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex } from "@noble/hashes/utils";
import { sign as signMlDsa, verify as verifyMlDsa } from "../crypto/ml_dsa.js";

const actions = new Set(["poll", "ack", "pad", "subscribe", "status"]);
const encoder = new TextEncoder();
const version = 2;

export function relayAudience(endpoint) {
    const url = new URL(endpoint, globalThis.location?.href);
    if (url.username || url.password || url.search || url.hash) {
        throw new Error("Invalid relay address");
    }
    return url.origin + url.pathname.replace(/\/+$/, "");
}

export function signMailboxAction(secrets, action, endpoint, references = []) {
    if (!secrets?.ed25519Seed || !secrets.mlDsaSk || !secrets.mlDsaPk) {
        throw new Error("Unlock a hybrid mailbox identity");
    }
    if (!actions.has(action) || !Array.isArray(references)) {
        throw new Error("Unknown mailbox action");
    }
    const owner = bs58.encode(ed25519.getPublicKey(secrets.ed25519Seed));
    if (owner !== bs58.encode(secrets.ed25519Pub)) {
        throw new Error("Recipient identity mismatch");
    }
    const issued = Math.floor(Date.now() / 1000);
    const auth = {
        version,
        audience: relayAudience(endpoint),
        owner,
        issued,
        expires: issued + 60,
        nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
    };
    const message = encoder.encode(JSON.stringify([
        "LOGOS:MESSENGER:MAILBOX", version, auth.audience, owner, action,
        issued, auth.expires, auth.nonce, references,
    ]));
    auth.ed = btoa(String.fromCharCode(...ed25519.sign(message, secrets.ed25519Seed)));
    // Fail before dispatch if the local mailbox identity was restored incompletely.
    // The relay must still verify both signatures and enforce expiry and nonce use.
    const signature = signMlDsa(message, secrets.mlDsaSk);
    if (!verifyMlDsa(signature, message, secrets.mlDsaPk)) {
        throw new Error("Mailbox signing keys do not match");
    }
    auth.pq = btoa(String.fromCharCode(...signature));
    return { auth, references };
}
