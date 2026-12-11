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

import { useEffect, useState } from "preact/hooks";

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
        currentRequest = { req: req ?? {}, resolve };
        notify();
    });
}

function accept(answer, request = currentRequest?.req) {
    const r = currentRequest;
    if (!r || r.req !== request) return;
    if (r.req.requiredText != null && answer !== r.req.requiredText) return;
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
    const [confirmation, setConfirmation] = useState(null);
    useEffect(() => {
        const fn = (state) => setReq(state?.req ?? null);
        subs.add(fn);
        return () => {
            subs.delete(fn);
        };
    }, []);
    useEffect(() => {
        if (!req) return;
        if (typeof document === "undefined") return;
        const onKey = (e) => { if (e.key === "Escape") reject(); };
        document.addEventListener("keydown", onKey);
        return () => document.removeEventListener("keydown", onKey);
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
    const answer = confirmation?.req === req ? confirmation.value : "";
    const needsAddress = req.requiredText != null;

    return html`<div class="modal-overlay" onClick=${reject}>
        <div class="modal-card" onClick=${(e) => e.stopPropagation()}>
            <h2 class="modal-title">${kind}</h2>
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
            ${needsAddress ? html`<label class="field">
                <span class="field-label">Введите полный адрес из независимого источника</span>
                <input class="field-input is-mono" value=${answer} autocomplete="off" spellcheck=${false}
                    autocapitalize="off" onPaste=${(e) => e.preventDefault()} onDrop=${(e) => e.preventDefault()}
                    onInput=${(e) => setConfirmation({ req, value: e.target.value })} />
            </label>` : null}
            <div class="modal-actions">
                <${Button} kind="secondary" onClick=${reject}>${cancelLabel}<//>
                <${Button} kind=${tone} disabled=${needsAddress && answer !== req.requiredText} onClick=${() => accept(answer, req)}>${confirmLabel}<//>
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
