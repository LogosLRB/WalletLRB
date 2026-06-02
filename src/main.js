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

const VERSION = typeof __WALLET_VERSION__ !== "undefined" ? __WALLET_VERSION__ : "v560";

// Devtools handle — preserved across S1a-d. Smoke scripts and dev
// inspectors still rely on `window.LOGOS_WALLET.crypto / keystore /
// derive`.
const handle = Object.freeze({
    version: VERSION,
    crypto: cryptoLib,
    keystore,
    derive,
});

// eslint-disable-next-line no-undef
globalThis.LOGOS_WALLET = handle;

export const LOGOS_WALLET = handle;
export { cryptoLib as crypto, keystore, derive };

if (import.meta.env?.DEV) {
    // eslint-disable-next-line no-console
    console.info(`LOGOS Wallet ${VERSION} — UI mounted`);
}

const root = document.getElementById("app");
if (!root) {
    throw new Error("LOGOS Wallet: #app root element missing");
}
render(html`<${App} />`, root);
