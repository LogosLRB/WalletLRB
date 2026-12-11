// vite build/dev config — single bundled app.js, no CDN imports, source maps in dev.
//
// Single-bundle output is enforced by `inlineDynamicImports: true` so the
// wallet ships as exactly one JS file (plus any `.wasm` assets emitted by
// `hash-wasm`, which are inlined as base64 by that library and therefore
// produce no separate file). This matches the project's "single bundled
// app.js suitable for serving from the same origin" requirement.

import { defineConfig } from "vite";
import wasm from "vite-plugin-wasm";

export default defineConfig(({ mode }) => ({
    plugins: [wasm()],
    root: ".",
    publicDir: false, // no copy-pass-through directory; we own every byte
    base: "./",
    server: {
        port: 5173,
        strictPort: true,
        host: "127.0.0.1",
    },
    build: {
        target: "es2022",
        outDir: "dist",
        emptyOutDir: true,
        sourcemap: mode === "development",
        // Dev mode: keep readable for easy debugging. Prod: minify with esbuild
        // (default; matches vite's standard pipeline, no extra deps).
        minify: mode === "development" ? false : "esbuild",
        rollupOptions: {
            input: "./index.html",
            output: {
                inlineDynamicImports: true,
                entryFileNames: "app.js",
                chunkFileNames: "app-[hash].js",
                assetFileNames: "asset-[name][extname]",
            },
        },
    },
    define: {
        // hash-wasm reads `__BUILD_HASH__` for diagnostics; not load-bearing.
        __WALLET_VERSION__: JSON.stringify("v587"),
        __APP_VERSION__: JSON.stringify(process.env.npm_package_version || "dev"),
        __APP_BUILD__: JSON.stringify(process.env.GIT_SHORT || "dev"),
        // ── Deployment endpoint overrides (forks: set these env vars) ──
        // Empty fallback lets src/config.js fall through to canonical defaults.
        __LOGOS_CHAIN_URL__: JSON.stringify(process.env.LOGOS_CHAIN_URL || ""),
        __LOGOS_MSG_URL__:   JSON.stringify(process.env.LOGOS_MSG_URL   || ""),
        __LOGOS_ONION_URL__: JSON.stringify(process.env.LOGOS_ONION_URL || ""),
    },
}));
