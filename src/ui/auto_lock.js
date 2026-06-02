// Session auto-lock (Sprint S8).
//
// Three triggers fire `onLock`:
//   1. Idle  — no [mousemove, mousedown, keydown, touchstart, wheel,
//              scroll] event for `idleMs` (default 10 min).
//   2. Hidden tab — `document.visibilityState === "hidden"` for
//              `hiddenMs` (default 60 s). Cancels when the tab
//              becomes visible again.
//   3. pagehide — fires immediately when the browser is unloading
//              this document (close, navigate away). NOT
//              `beforeunload` — that fires on every reload and
//              would be a painful UX.
//
// The caller wires `onLock` to call `session.lock()` + transition
// state to /unlock. `startAutoLock` returns `stopAutoLock` — the
// caller must invoke it when the session goes away (lock event, or
// component unmount) to release all listeners and timers.
//
// `doc` / `win` are injectable so the unit-test suite can drive the
// triggers without a real DOM.

const ACTIVITY_EVENTS = Object.freeze([
    "mousemove",
    "mousedown",
    "keydown",
    "touchstart",
    "wheel",
    "scroll",
]);

/**
 * @param {object} opts
 * @param {()=>void} opts.onLock                — called once when any trigger fires.
 * @param {number}   [opts.idleMs=600000]       — 10 min default.
 * @param {number}   [opts.hiddenMs=60000]      — 60 s default.
 * @param {object}   [opts.doc=document]        — DOM source for activity + visibility listeners.
 * @param {object}   [opts.win=window]          — window for pagehide.
 * @returns {()=>void} stop function — idempotent.
 */
export function startAutoLock(opts) {
    const onLock = typeof opts?.onLock === "function" ? opts.onLock : () => {};
    const idleMs = Number.isFinite(opts?.idleMs) ? opts.idleMs : 600_000;
    const hiddenMs = Number.isFinite(opts?.hiddenMs) ? opts.hiddenMs : 60_000;
    const doc = opts?.doc ?? (typeof document !== "undefined" ? document : null);
    const win = opts?.win ?? (typeof window !== "undefined" ? window : null);

    let idleTimer = null;
    let hiddenTimer = null;
    let stopped = false;

    function cleanupOnly() {
        if (idleTimer != null) { clearTimeout(idleTimer); idleTimer = null; }
        if (hiddenTimer != null) { clearTimeout(hiddenTimer); hiddenTimer = null; }
        if (doc) {
            for (const ev of ACTIVITY_EVENTS) {
                doc.removeEventListener(ev, activityHandler);
            }
            doc.removeEventListener("visibilitychange", onVisChange);
        }
        if (win) {
            win.removeEventListener("pagehide", onPageHide);
        }
    }

    function fireLock() {
        if (stopped) return;
        stopped = true;
        cleanupOnly();
        try { onLock(); } catch { /* caller's problem, not ours */ }
    }

    function resetIdle() {
        if (stopped) return;
        if (idleTimer != null) clearTimeout(idleTimer);
        idleTimer = setTimeout(fireLock, idleMs);
    }

    function activityHandler() {
        resetIdle();
    }

    function onVisChange() {
        if (stopped || !doc) return;
        if (doc.visibilityState === "hidden") {
            if (hiddenTimer != null) clearTimeout(hiddenTimer);
            hiddenTimer = setTimeout(fireLock, hiddenMs);
        } else {
            if (hiddenTimer != null) {
                clearTimeout(hiddenTimer);
                hiddenTimer = null;
            }
        }
    }

    function onPageHide() {
        fireLock();
    }

    if (doc) {
        for (const ev of ACTIVITY_EVENTS) {
            doc.addEventListener(ev, activityHandler, { passive: true });
        }
        doc.addEventListener("visibilitychange", onVisChange);
    }
    if (win) {
        win.addEventListener("pagehide", onPageHide);
    }
    resetIdle();

    return function stop() {
        if (stopped) return;
        stopped = true;
        cleanupOnly();
    };
}
