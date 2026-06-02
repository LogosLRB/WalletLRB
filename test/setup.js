// Vitest setup — runs before any test file.
//
// `fake-indexeddb/auto` installs `indexedDB`, `IDBKeyRange`, etc. as
// globals on `globalThis`, so the keystore code (which references the
// browser's `indexedDB` global directly) works untouched in node 18.
import "fake-indexeddb/auto";

// Vitest pool workers (tinypool threads) do NOT inherit the main-thread
// `globalThis.crypto`, even on node 18.17+ that exposes it. We import
// the WebCrypto namespace from `node:crypto` and pin it to the worker's
// globalThis manually. The browser bundle has SubtleCrypto natively, so
// the production code path is unchanged.
if (typeof globalThis.crypto?.subtle === "undefined") {
    const { webcrypto } = await import("node:crypto");
    // crypto is non-writable in worker globalThis on some node versions;
    // defineProperty bypasses that.
    Object.defineProperty(globalThis, "crypto", {
        value: webcrypto,
        configurable: true,
        writable: true,
    });
}
if (typeof globalThis.crypto?.subtle === "undefined") {
    throw new Error(
        "SubtleCrypto unavailable — wallet tests require crypto.subtle on globalThis",
    );
}
