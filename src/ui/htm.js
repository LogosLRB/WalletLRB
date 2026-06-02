// Pre-bound `htm` tag for Preact. Importing `html` from here keeps the
// per-file boilerplate to a single line and ensures every screen
// renders against the same `h` (preact's hyperscript) binding.
//
// Why htm instead of JSX:
//   * No build-time JSX → JS transform → vite's `esbuild` setup stays
//     dependency-free. The wallet's vite.config.js doesn't load any
//     JSX plugin.
//   * Bundle cost is ~700 B for htm + ~3 KB for preact (gzipped).
//   * Browsers parse the template string at runtime once per render —
//     micro-cost vs. our Argon2 / blake3 / ML-KEM workloads.

import { h } from "preact";
import htm from "htm";

export const html = htm.bind(h);
