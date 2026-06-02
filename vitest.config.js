// vitest config — runs in node (SubtleCrypto is a global since node 18.17,
// our env is 18.19.1) with `fake-indexeddb/auto` polyfilling indexedDB for
// keystore tests. Browsers carry SubtleCrypto + IndexedDB natively, so the
// production code path is fully exercised by these node tests modulo WASM
// loading (hash-wasm bundles its WASM as base64 → identical instantiation
// in node and browser).

import { defineConfig } from "vitest/config";

export default defineConfig({
    test: {
        environment: "node",
        setupFiles: ["./test/setup.js"],
        include: ["test/**/*.test.js"],
        // Argon2 with m=16180 KB, t=8 takes ~150 ms per run. The keystore
        // lifecycle test does several KDF derivations sequentially → bump
        // the per-test budget to avoid flaky timeouts on small CI runners.
        testTimeout: 30_000,
        // Keep tests sequential — Argon2 is memory-heavy (16 MiB per worker)
        // and parallelism gains nothing for a foundation suite of this size.
        pool: "threads",
        poolOptions: {
            threads: { singleThread: true },
        },
    },
});
