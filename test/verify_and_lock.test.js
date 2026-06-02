// test/verify_and_lock.test.js — Sprint S8.
//
// What's covered:
//   1. confirmAction() returns a Promise that resolves true when
//      the host calls accept().
//   2. confirmAction() resolves false when the host calls reject().
//   3. Two concurrent confirmAction calls: the second replaces the
//      first; first resolves false.
//   4. startAutoLock fires onLock after idleMs with no activity.
//   5. An activity event resets the idle timer.
//   6. visibilitychange to hidden + hiddenMs elapsed fires onLock.
//   7. visibilitychange back to visible cancels the hidden timer.
//   8. pagehide fires onLock immediately.
//   9. stop() removes all listeners and clears all timers.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { _internal, confirmAction } from "../src/ui/verify.js";
import { startAutoLock } from "../src/ui/auto_lock.js";

// ─── verify.js ──────────────────────────────────────────────────

describe("verify — confirmAction", () => {
    beforeEach(() => _internal._resetForTests());
    afterEach(() => _internal._resetForTests());

    it("resolves true when accept() fires", async () => {
        const p = confirmAction({ kind: "Test" });
        expect(_internal.getCurrent()?.req.kind).toBe("Test");
        _internal.accept();
        await expect(p).resolves.toBe(true);
        expect(_internal.getCurrent()).toBe(null);
    });

    it("resolves false when reject() fires", async () => {
        const p = confirmAction({ kind: "Test" });
        _internal.reject();
        await expect(p).resolves.toBe(false);
        expect(_internal.getCurrent()).toBe(null);
    });

    it("two concurrent calls: second replaces first; first resolves false", async () => {
        const p1 = confirmAction({ kind: "First" });
        const p2 = confirmAction({ kind: "Second" });
        await expect(p1).resolves.toBe(false);
        // p2 still pending
        expect(_internal.getCurrent()?.req.kind).toBe("Second");
        _internal.accept();
        await expect(p2).resolves.toBe(true);
    });

    it("accept() with no pending request is a no-op (no throw)", () => {
        expect(() => _internal.accept()).not.toThrow();
    });
});

// ─── auto_lock.js ───────────────────────────────────────────────

function makeFakeTarget() {
    const listeners = new Map(); // event → Set<fn>
    return {
        visibilityState: "visible",
        addEventListener(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, new Set());
            listeners.get(ev).add(fn);
        },
        removeEventListener(ev, fn) {
            listeners.get(ev)?.delete(fn);
        },
        _fire(ev) {
            const set = listeners.get(ev);
            if (!set) return;
            for (const fn of [...set]) fn({ type: ev });
        },
        _listenerCount(ev) {
            return listeners.get(ev)?.size ?? 0;
        },
    };
}

describe("auto_lock — startAutoLock", () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    it("fires onLock after idleMs with no activity", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 1000, hiddenMs: 999_999, doc, win });
        vi.advanceTimersByTime(999);
        expect(onLock).not.toHaveBeenCalled();
        vi.advanceTimersByTime(2);
        expect(onLock).toHaveBeenCalledTimes(1);
        stop();
    });

    it("activity event resets the idle timer", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 1000, hiddenMs: 999_999, doc, win });
        vi.advanceTimersByTime(800);
        doc._fire("mousemove");
        vi.advanceTimersByTime(800);
        expect(onLock).not.toHaveBeenCalled();
        vi.advanceTimersByTime(300);
        expect(onLock).toHaveBeenCalledTimes(1);
        stop();
    });

    it("visibilitychange hidden + hiddenMs elapsed fires onLock", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 999_999, hiddenMs: 200, doc, win });
        doc.visibilityState = "hidden";
        doc._fire("visibilitychange");
        vi.advanceTimersByTime(199);
        expect(onLock).not.toHaveBeenCalled();
        vi.advanceTimersByTime(2);
        expect(onLock).toHaveBeenCalledTimes(1);
        stop();
    });

    it("visibilitychange back to visible cancels the hidden timer", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 999_999, hiddenMs: 200, doc, win });
        doc.visibilityState = "hidden";
        doc._fire("visibilitychange");
        vi.advanceTimersByTime(100);
        doc.visibilityState = "visible";
        doc._fire("visibilitychange");
        vi.advanceTimersByTime(500);
        expect(onLock).not.toHaveBeenCalled();
        stop();
    });

    it("pagehide fires onLock immediately", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 999_999, hiddenMs: 999_999, doc, win });
        win._fire("pagehide");
        expect(onLock).toHaveBeenCalledTimes(1);
        stop();
    });

    it("stop() removes all listeners and clears all timers", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 1000, hiddenMs: 1000, doc, win });
        // Listeners installed.
        expect(doc._listenerCount("mousemove")).toBe(1);
        expect(doc._listenerCount("visibilitychange")).toBe(1);
        expect(win._listenerCount("pagehide")).toBe(1);
        stop();
        // Listeners gone, timers cleared.
        expect(doc._listenerCount("mousemove")).toBe(0);
        expect(doc._listenerCount("keydown")).toBe(0);
        expect(doc._listenerCount("visibilitychange")).toBe(0);
        expect(win._listenerCount("pagehide")).toBe(0);
        vi.advanceTimersByTime(100_000);
        expect(onLock).not.toHaveBeenCalled();
    });

    it("onLock fires only once even when multiple triggers race", () => {
        const onLock = vi.fn();
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock, idleMs: 100, hiddenMs: 100, doc, win });
        doc.visibilityState = "hidden";
        doc._fire("visibilitychange");
        vi.advanceTimersByTime(200); // both timers would have fired
        expect(onLock).toHaveBeenCalledTimes(1);
        // pagehide after lock is a no-op.
        win._fire("pagehide");
        expect(onLock).toHaveBeenCalledTimes(1);
        stop();
    });

    it("stop() is idempotent", () => {
        const doc = makeFakeTarget();
        const win = makeFakeTarget();
        const stop = startAutoLock({ onLock: () => {}, doc, win });
        stop();
        expect(() => stop()).not.toThrow();
    });
});
