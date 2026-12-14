#!/usr/bin/env node
// Post-build: compute SRI hashes for dist/*.js and dist/*.css,
// inject integrity="sha384-..." crossorigin="anonymous" into dist/index.html.
//
// Why: defends against the case where a compromised CDN/CA serves a different
// app.js to a specific user. Browser will refuse to run the file if hash mismatches.

import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { WALLET_RELEASE } from "../src/release.js";

const DIST = "dist";

function sriHash(buf) {
    const h = createHash("sha384").update(buf).digest("base64");
    return "sha384-" + h;
}

// Fail the release if the registry transfer builder from older networks
// leaks back into the single-file Testnet D client.
if (process.env.VITE_LOGOS_TESTNET21 === "1") {
    const app = readFileSync(join(DIST, "app.js"), "utf8");
    for (const marker of ["generateStealthOutput failed:", "senderSecrets.ed25519Seed required",
            "hybrid=true requires mlDsaPk", "has not published a StealthIdentity"]) {
        if (app.includes(marker)) throw Error("Legacy registry sender present in Testnet D");
    }
    for (const marker of [WALLET_RELEASE, "network_domain", "ed_pk_hex", "pq_sig_hex", "lrbs1_", "lrbpq2_"]) {
        if (!app.includes(marker)) throw Error("Missing Testnet D release field " + marker);
    }
}

const indexPath = join(DIST, "index.html");
let html = readFileSync(indexPath, "utf-8");

// Compute hashes for every .js and .css in dist/
const assets = readdirSync(DIST).filter(
    (f) => f.endsWith(".js") || f.endsWith(".css"),
);

let count = 0;
for (const asset of assets) {
    const buf = readFileSync(join(DIST, asset));
    const hash = sriHash(buf);

    // Match <script src="..."> or <link href="...">
    const scriptRe = new RegExp(
        `(<script[^>]*\\bsrc=["'][^"']*${asset}["'])([^>]*)>`,
        "g",
    );
    const linkRe = new RegExp(
        `(<link[^>]*\\bhref=["'][^"']*${asset}["'])([^>]*)>`,
        "g",
    );

    let modified = false;
    html = html.replace(scriptRe, (m, tagStart, rest) => {
        modified = true;
        return `${tagStart.replace(/\s+crossorigin(?=\s)/g, "")} integrity="${hash}" crossorigin="anonymous"${rest}>`;
    });
    html = html.replace(linkRe, (m, tagStart, rest) => {
        modified = true;
        return `${tagStart.replace(/\s+crossorigin(?=\s)/g, "")} integrity="${hash}" crossorigin="anonymous"${rest}>`;
    });

    if (modified) {
        count++;
        console.log(`  injected SRI: ${asset}  ${hash.slice(0, 32)}...`);
    } else {
        console.log(`  WARN: no <script>/<link> reference found for ${asset}`);
    }
}

// Keep the app and style URLs distinct from older cached, unversioned assets.
// The hash covers the unchanged resource bytes, never the URL.
if (count !== assets.length || !assets.includes("app.js")) {
    throw new Error("Missing wallet integrity attributes");
}
for (const name of assets) {
    if (!html.includes(`"./${name}"`)) throw new Error("Unexpected asset path");
    html = html.replaceAll(`"./${name}"`, `"./${name}?v=${WALLET_RELEASE}"`);
}
html = html.replace("</head>", `<meta name="logos-wallet-version" content="${WALLET_RELEASE}" />\n    </head>`);
writeFileSync(indexPath, html);
console.log(`SRI injected for ${count} asset(s) into ${indexPath}`);
