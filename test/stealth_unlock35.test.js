import { afterEach, expect, it, vi } from "vitest";
import { getAppState, setAppState } from "../src/ui/state.js";
import { openPrimaryAccount, sessionRoute } from "../src/ui/screens/Unlock.js";

const before = getAppState();
afterEach(() => {
    setAppState(before);
    vi.unstubAllGlobals();
});

it("keeps a restricted session on one-time addresses across deep links, history and default routes", () => {
    const restricted = { stealthOnly35: true, autoGrant33: true };
    for (const path of ["/unlock", "/onboarding", "/dashboard", "/send", "/receive", "/stealth", "/other"]) {
        expect(sessionRoute(restricted, path)).toBe("/stealth");
        expect(sessionRoute({ autoGrant33: true }, path)).toBe(path);
        expect(sessionRoute(null, path)).toBe(path);
    }
    expect(restricted).toEqual({ stealthOnly35: true, autoGrant33: true });
});

it("switches only the current live session into the normal account with its grant marker intact", () => {
    vi.stubGlobal("location", { hash: "#/stealth" });
    const session = { stealthOnly35: true, autoGrant33: true };
    setAppState({ session });
    const stale = { ...session };
    openPrimaryAccount(stale);
    expect(stale.stealthOnly35).toBe(true);
    expect(location.hash).toBe("#/stealth");
    expect(sessionRoute(session, "/dashboard")).toBe("/stealth");
    openPrimaryAccount(session);
    expect(location.hash).toBe("/dashboard"); // plain JS location stub
    expect(getAppState().session).toBe(session);
    expect(sessionRoute(session, "/dashboard")).toBe("/dashboard");
    expect(session.autoGrant33).toBe(true);
});

it("does not revive a locked session or carry restrictions across a fresh unlock", () => {
    vi.stubGlobal("location", { hash: "#/stealth" });
    const session = { stealthOnly35: true, locked: true };
    setAppState({ session });
    openPrimaryAccount(session);
    expect(location.hash).toBe("#/stealth");
    expect(session.stealthOnly35).toBe(true);
    const fresh = { autoGrant33: true };
    expect(sessionRoute(fresh, "/dashboard")).toBe("/dashboard");
});
