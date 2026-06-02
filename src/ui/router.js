// Tiny hash-based router. Hash routing means the wallet works as a
// purely-static asset (file://, IPFS, any single-file host) — no
// server-side rewrite needed. Routes are flat:
//
//   #/onboarding     fresh-wallet flow
//   #/unlock         existing-wallet password prompt
//   #/dashboard      home screen
//   #/send           transparent + stealth send
//   #/receive        show RID + register stealth identity
//   #/staking        delegate/undelegate/claim/harvest + my delegations
//   #/inbox          recovered stealth outputs
//   #/settings       RPC URL, theme, export seed, delete wallet
//
// We do NOT support nested routes or query params — a wallet's
// navigation is shallow by design. Use the `redirect()` helper to
// programmatically navigate; useRoute() exposes the current value
// + a setter to render conditionally.

import { useEffect, useState } from "preact/hooks";

const DEFAULT_ROUTE = "/onboarding";

export function getRoute() {
    const raw = (typeof location !== "undefined" && location.hash) || "";
    const stripped = raw.startsWith("#") ? raw.slice(1) : raw;
    return stripped.length > 0 ? stripped : DEFAULT_ROUTE;
}

export function setRoute(path) {
    if (typeof path !== "string" || !path.startsWith("/")) {
        throw new TypeError("setRoute: path must start with `/`");
    }
    if (typeof location !== "undefined") {
        if (location.hash !== "#" + path) {
            location.hash = path;
        } else {
            // Same hash — programmatically dispatch a hashchange so
            // useRoute consumers re-render. Without this a "reload
            // dashboard" call from the dashboard itself would be a
            // no-op.
            window.dispatchEvent(new HashChangeEvent("hashchange"));
        }
    }
}

/**
 * Component-friendly route subscription. Returns the current route
 * string + a setter (the setter just calls `setRoute`). Re-renders
 * on `hashchange`.
 */
export function useRoute() {
    const [route, set] = useState(getRoute());
    useEffect(() => {
        const onChange = () => set(getRoute());
        window.addEventListener("hashchange", onChange);
        // Sync once in case the URL changed between mount and effect.
        if (getRoute() !== route) set(getRoute());
        return () => window.removeEventListener("hashchange", onChange);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);
    return [route, setRoute];
}
