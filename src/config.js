// src/config.js — deployment configuration
// ──────────────────────────────────────────────────────────────────────
// Centralised config so forks can change endpoints without grepping
// across the codebase. Override at BUILD TIME via Vite `define`:
//
//   # build with custom endpoints:
//   LOGOS_CHAIN_URL=https://my.chain.example \
//   LOGOS_MSG_URL=https://my.msg.example/messenger-api \
//   LOGOS_ONION_URL=http://abc123...onion/messenger-api \
//     npm run build
//
// Defaults below are the canonical LOGOS-LRB production deployment.

// Vite statically replaces these at build time (see vite.config.js).
const _envOr = (val, fallback) => (val && val.length > 0 ? val : fallback);

/** Main chain RPC + messenger via Cloudflare (mass-market entry point) */
export const CHAIN_BASE_URL = _envOr(
    typeof __LOGOS_CHAIN_URL__ !== "undefined" ? __LOGOS_CHAIN_URL__ : null,
    "https://logosblockchain.com",
);

/** Direct-to-FR endpoint without CF (medium anonymity) */
export const MSG_DIRECT_URL = _envOr(
    typeof __LOGOS_MSG_URL__ !== "undefined" ? __LOGOS_MSG_URL__ : null,
    "https://msg.logosblockchain.com/messenger-api",
);

/** Tor onion endpoint (max anonymity, requires Tor Browser) */
export const MSG_ONION_URL = _envOr(
    typeof __LOGOS_ONION_URL__ !== "undefined" ? __LOGOS_ONION_URL__ : null,
    "http://qm7pw5jcygfylwytff6qts23g75cdmvy2vklhw73cxpm5nd2bj3uv2ad.onion/messenger-api",
);

/** Same-origin messenger path (when wallet loaded from CHAIN_BASE_URL) */
export const MSG_SAME_ORIGIN_PATH = "/messenger-api";

/** Default chain RPC fallback (node test) */
export const CHAIN_RPC_NODE_FALLBACK = "http://127.0.0.1:8080";
