// Wallet v560 entry point — Sprint S1d.
//
// Mounts the Preact app into `#app`. The S1a foundation handle
// (`globalThis.LOGOS_WALLET`) is preserved for devtools / smoke
// scripts; production builds use the UI exclusively.

import { render } from "preact";

import * as cryptoLib from "./crypto/index.js";
import * as keystore from "./keystore/index.js";
import * as derive from "./derive.js";
import { App } from "./ui/app.js";
import { html } from "./ui/htm.js";

if (import.meta.env?.DEV) {
    // Diagnostic entry points are for local development only.
    const version = typeof __WALLET_VERSION__ !== "undefined" ? __WALLET_VERSION__ : "v560";
    globalThis.LOGOS_WALLET = Object.freeze({version, crypto: cryptoLib, keystore, derive});
    console.info(`LOGOS Wallet ${version} — UI mounted`);
}

const root = document.getElementById("app");
if (!root) {
    throw new Error("LOGOS Wallet: #app root element missing");
}
render(html`<${App} />`, root);
