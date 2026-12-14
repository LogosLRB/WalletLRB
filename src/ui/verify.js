// Centralized confirm-modal service (Sprint S8).
//
// Replaces ad-hoc <ConfirmModal>/inline modal blocks across Send /
// Staking / Bridge / Settings with one promise-based API:
//
//   const ok = await confirmAction({
//       kind: "Подтвердите перевод",
//       fields: [
//           { label: "Отправитель", value: shortRid, mono: true },
//           { label: "Получатель",  value: toRid,    mono: true },
//           { label: "Сумма",       value: formatLgn(amount) },
//       ],
//       confirmLabel: "Подтвердить и отправить",
//       cancelLabel:  "Отмена",
//       tone: "primary",        // or "danger" for destructive actions
//       note: "Stealth …",      // optional Notice line above buttons
//       noteKind: "warn",       // info | warn | error | success
//       chainId: "LOGOS LRB",   // optional Chain hint
//   });
//   if (!ok) return;
//   await actuallyDoTheThing();
//
// One <VerifyHost /> is mounted in `app.js`; it is invisible until a
// request lands. Esc and click-outside cancel (resolve false). When a
// second request arrives while one is still pending, the previous
// request is resolved as `false` and the new one replaces it — a
// queue would be a sharper foot-gun (a confirmation arriving for a
// stale action 30 s after the user moved on).

import { useLayoutEffect, useRef, useState } from "preact/hooks";

import { html } from "./htm.js";
import { Button, KvRow, Notice } from "./components.js";

// ─── module state ───────────────────────────────────────────────

let currentRequest = null;  // { req, resolve } | null
const subs = new Set();

function notify() {
    for (const fn of subs) {
        try { fn(currentRequest); } catch { /* isolated */ }
    }
}

/**
 * Public API. Returns a Promise<boolean> resolving to whether the
 * user clicked the confirm button. The first call lands as the
 * active request; subsequent calls while a request is pending
 * supplant it (the previous Promise resolves false).
 */
export function confirmAction(req) {
    return new Promise((resolve) => {
        if (currentRequest) {
            const prev = currentRequest;
            currentRequest = null;
            try { prev.resolve(false); } catch { /* isolated */ }
        }
        // Every dialog owns a distinct immutable snapshot of the displayed fields.
        const fields = Array.isArray(req?.fields) ? req.fields.map(f => Object.freeze({ ...f })) : [];
        currentRequest = { req: Object.freeze({ ...req, fields: Object.freeze(fields) }), resolve };
        notify();
    });
}

function accept(request = currentRequest?.req) {
    const r = currentRequest;
    if (!r || r.req !== request) return;
    currentRequest = null;
    notify();
    if (r) {
        try { r.resolve(true); } catch { /* isolated */ }
    }
}

function reject() {
    const r = currentRequest;
    currentRequest = null;
    notify();
    if (r) {
        try { r.resolve(false); } catch { /* isolated */ }
    }
}

// ─── host component ─────────────────────────────────────────────

export function VerifyHost() {
    const [req, setReq] = useState(currentRequest?.req ?? null);
    const card = useRef(null);
    useLayoutEffect(() => {
        const fn = (state) => setReq(state?.req ?? null);
        subs.add(fn);
        window.addEventListener("hashchange", reject);
        window.addEventListener("pagehide", reject);
        return () => {
            subs.delete(fn);
            window.removeEventListener("hashchange", reject);
            window.removeEventListener("pagehide", reject);
            // Locking the wallet must also retire an open confirmation.
            reject();
        };
    }, []);
    useLayoutEffect(() => {
        if (!req || !card.current) return;
        const previous = document.activeElement;
        const dialog = card.current;
        dialog.scrollTop = 0;
        dialog.focus({ preventScroll: true });
        const onKey = (event) => {
            if (event.key === "Escape") reject();
            if (event.key !== "Tab") return;
            // Keep keyboard navigation inside the review. Opening it does
            // not place focus on the payment action.
            const controls = dialog.querySelectorAll("button:not(:disabled)");
            const first = controls[0], last = controls[controls.length - 1];
            if (first && (document.activeElement === dialog ||
                (event.shiftKey ? document.activeElement === first : document.activeElement === last))) {
                event.preventDefault();
                (event.shiftKey ? last : first).focus();
            }
        };
        document.addEventListener("keydown", onKey);
        return () => {
            document.removeEventListener("keydown", onKey);
            if (previous?.isConnected) previous.focus({ preventScroll: true });
        };
    }, [req]);

    if (!req) return null;

    const kind = req.kind ?? "Подтверждение";
    const fields = Array.isArray(req.fields) ? req.fields : [];
    const confirmLabel = req.confirmLabel ?? "Подтвердить и отправить";
    const cancelLabel = req.cancelLabel ?? "Отмена";
    const tone = req.tone === "danger" ? "danger" : "primary";
    const chainId = req.chainId ?? null;
    const note = req.note ?? null;
    const noteKind = req.noteKind ?? "warn";
    return html`<div class="modal-overlay" onClick=${reject}>
        <div class="modal-card" ref=${card} tabindex="-1" role="dialog" aria-modal="true" aria-labelledby="verify-title" onClick=${(e) => e.stopPropagation()}>
            <h2 class="modal-title" id="verify-title">${kind}</h2>
            ${chainId ? html`<p class="muted small">Chain: ${chainId}</p>` : null}
            <div class="modal-fields">
                ${fields.map(
                    (f) => html`<${KvRow}
                        label=${f.label ?? ""}
                        value=${f.value ?? ""}
                        mono=${f.mono === true}
                    />`,
                )}
            </div>
            ${note ? html`<${Notice} kind=${noteKind}>${note}<//>` : null}
            <div class="modal-actions">
                <${Button} kind="secondary" onClick=${reject}>${cancelLabel}<//>
                <${Button} kind=${tone} onClick=${() => accept(req)}>${confirmLabel}<//>
            </div>
        </div>
    </div>`;
}

// ─── test-only surface ──────────────────────────────────────────

/**
 * Exposed for the unit-test suite — host UI normally drives accept /
 * reject through clicks. Do NOT import this from production code.
 */
export const _internal = {
    accept,
    reject,
    getCurrent: () => currentRequest,
    _resetForTests: () => {
        if (currentRequest) {
            try { currentRequest.resolve(false); } catch { /* */ }
        }
        currentRequest = null;
        subs.clear();
    },
};
