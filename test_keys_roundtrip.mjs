// Quick debug script: probe how the chain registry returns identity bytes
// and how the wallet decodes them.
//
// Usage:
//   LOGOS_CHAIN_URL=http://127.0.0.1:8080 \
//   TEST_RIDS="rid1,rid2,..." \
//     node test_keys_roundtrip.mjs
//
// If TEST_RIDS is empty, the script does nothing (so a CI run on a clean
// checkout doesn't fail).

import { fetchContactKeysFromRegistry } from "./src/messenger/contacts.js";
import { ChainClient } from "./src/rpc.js";
import bs58 from "bs58";

const chainUrl = process.env.LOGOS_CHAIN_URL || "http://127.0.0.1:8080";
const chain = new ChainClient(chainUrl);

const ridList = (process.env.TEST_RIDS || "").split(",").map((s) => s.trim()).filter(Boolean);
if (ridList.length === 0) {
    console.log("Set TEST_RIDS=rid1,rid2,... to probe specific identities.");
    process.exit(0);
}

for (const rid of ridList) {
    console.log("=== " + rid + " ===");
    const r = await chain.registryGet(rid);
    if (!r) { console.log("  NOT REGISTERED"); continue; }
    console.log("  chain returns:");
    console.log("    scan_pub_x25519 hex:", r.scan_pub_x25519?.length, "chars");
    console.log("    scan_pub_mlkem hex:", r.scan_pub_mlkem?.length, "chars");
    const keys = await fetchContactKeysFromRegistry(chain, rid);
    console.log("  fetchContactKeysFromRegistry returned:");
    console.log("    x25519_pub b58:", keys?.x25519_pub);
    console.log("    x25519_pub bytes after bs58.decode:", keys?.x25519_pub ? bs58.decode(keys.x25519_pub).length : "null");
    console.log("    mlkem_pub b58 len:", keys?.mlkem_pub?.length);
    console.log("    mlkem_pub bytes after bs58.decode:", keys?.mlkem_pub ? bs58.decode(keys.mlkem_pub).length : "null");
}
