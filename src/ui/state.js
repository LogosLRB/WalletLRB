// Global app state — single source of truth for the UI.
//
// Why not Context-based state? Two reasons:
//   1. The wallet has exactly one Session at a time. A Provider
//      hierarchy adds nothing over a singleton + subscription.
//   2. Long-lived background services (the scan loop) need to read
//      the same Session that a screen renders against. A simple
//      pub/sub keeps the scan service out of the React tree.
//
// The store is intentionally minimal:
//
//   { session, chain, scanService, walletState, busy, error }
//
// `session` — preact components peek at session.secrets through the
// `Session` getter, which throws KeystoreLockedError post-lock. This
// is the right behavior — a stale UI render after lock should be
// caught by an exception, not by silently rendering empty fields.

import { useEffect, useState } from "preact/hooks";

let state = {
    session: null,         // keystore Session (or null)
    chain: null,           // ChainClient (or null)
    scanService: null,     // createScanService handle (or null)
    walletState: null,     // last-loaded wallet_store snapshot
    busy: null,            // string description of in-flight blocking action
    error: null,           // last user-facing error message
    head: null,            // last seen { height, finalized, ... }
    balance: null,         // last fetched balance for our RID
};

const subs = new Set();

export function getAppState() {
    return state;
}

export function setAppState(patch) {
    state = { ...state, ...patch };
    for (const fn of subs) {
        try {
            fn(state);
        } catch {
            /* subscriber errors are isolated */
        }
    }
}

export function subscribe(fn) {
    subs.add(fn);
    return () => subs.delete(fn);
}

/**
 * Hook: re-renders on every setAppState call. Returns the current
 * state. Components destructure what they need.
 */
export function useAppState() {
    const [s, set] = useState(state);
    useEffect(() => {
        return subscribe((next) => set(next));
    }, []);
    return s;
}
