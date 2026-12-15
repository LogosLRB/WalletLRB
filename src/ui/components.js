// Shared presentational components. Kept in one file because there
// are very few; splitting one-liner components into separate files is
// readability-negative for a wallet of this size.

import { useEffect, useRef, useState } from "preact/hooks";

import { WALLET_RELEASE } from "../release.js";

import { html } from "./htm.js";

/**
 * A mid-weight CTA button. `kind` controls colour:
 *   "primary"   — gold accent (default)
 *   "secondary" — outlined
 *   "danger"    — red, used for destructive actions only (delete wallet,
 *                 wipe seed)
 *   "ghost"     — text-only, no border (used for nav)
 */
export function Button(props) {
    const { kind = "primary", disabled, busy, children, ...rest } = props;
    const cls = `btn btn-${kind}` + (busy ? " is-busy" : "") + (disabled ? " is-disabled" : "");
    return html`<button
        class=${cls}
        disabled=${disabled || busy}
        ...${rest}
    >${busy ? "…" : children}</button>`;
}

/**
 * Labeled input. `kind` is the underlying input type. For password
 * the show/hide toggle lets the user verify a typed password without
 * round-tripping through a paste or a re-onboarding cycle.
 */
export function Field(props) {
    const {
        label,
        kind = "text",
        value,
        onInput,
        placeholder,
        autocomplete,
        hint,
        error,
        ...rest
    } = props;
    const id = props.id ?? `f-${Math.random().toString(36).slice(2)}`;
    return html`<label class="field" for=${id}>
        <span class="field-label">${label}</span>
        <input
            id=${id}
            class=${`field-input${error ? " field-error" : ""}`}
            type=${kind}
            value=${value ?? ""}
            onInput=${(e) => onInput?.(e.target.value)}
            placeholder=${placeholder}
            autocomplete=${autocomplete ?? "off"}
            ...${rest}
        />
        ${hint ? html`<span class="field-hint">${hint}</span>` : null}
        ${error ? html`<span class="field-err">${error}</span>` : null}
    </label>`;
}

export function PasswordField(props) {
    const [reveal, setReveal] = useState(false);
    return html`<div class="password-row">
        <${Field} ...${props} kind=${reveal ? "text" : "password"} />
        <button
            type="button"
            class="password-toggle"
            onClick=${() => setReveal(!reveal)}
            aria-label=${reveal ? "Скрыть пароль" : "Показать пароль"}
        >${reveal ? "скрыть" : "показать"}</button>
    </div>`;
}

/**
 * A generic content card, used by every screen. The `title` slot is
 * optional (e.g., the dashboard's headline card has no title).
 */
export function Card(props) {
    const { title, children, footer, kind } = props;
    return html`<section class=${`card${kind ? " card-" + kind : ""}`}>
        ${title ? html`<header class="card-title">${title}</header>` : null}
        <div class="card-body">${children}</div>
        ${footer ? html`<footer class="card-footer">${footer}</footer>` : null}
    </section>`;
}

/**
 * Mnemonic display: a 4-column grid of numbered words. Used in
 * onboarding (display) and in settings → export (display).
 */
export function MnemonicGrid(props) {
    const { words, hidden } = props;
    if (!Array.isArray(words) || words.length === 0) return null;
    return html`<ol class=${`mnemonic-grid${hidden ? " is-hidden" : ""}`}>
        ${words.map(
            (w, i) => html`<li class="mnemonic-word">
                <span class="mnemonic-idx">${i + 1}</span>
                <span class="mnemonic-text">${hidden ? "•••" : w}</span>
            </li>`,
        )}
    </ol>`;
}

/**
 * Labeled key/value row, used on every detail screen.
 */
export function KvRow(props) {
    const { label, value, mono } = props;
    return html`<div class="kv-row">
        <span class="kv-label">${label}</span>
        <span class=${`kv-value${mono ? " is-mono" : ""}`}>${value}</span>
    </div>`;
}

/**
 * "Copy to clipboard" pill. Falls back gracefully if `navigator.clipboard`
 * is unavailable (e.g., insecure origin).
 */
export function CopyPill(props) {
    const { text, label, primary = false } = props;
    const [copied, setCopied] = useState(false);
    async function onCopy() {
        try {
            if (navigator?.clipboard?.writeText) {
                await navigator.clipboard.writeText(text);
            } else {
                // Fallback — select-and-copy on a temporary textarea.
                const ta = document.createElement("textarea");
                ta.value = text;
                ta.setAttribute("readonly", "");
                ta.style.position = "absolute";
                ta.style.left = "-9999px";
                document.body.appendChild(ta);
                ta.select();
                document.execCommand("copy");
                document.body.removeChild(ta);
            }
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        } catch {
            /* swallow — best-effort */
        }
    }
    // v50.4: `primary` makes it the main button of a card (the anonymous receive address).
    return html`<button type="button" class=${primary ? "btn btn-primary" : "copy-pill"} onClick=${onCopy}>
        ${copied ? (primary ? "Скопировано" : "скопировано") : label ?? "скопировать"}
    </button>`;
}

/**
 * Inline notice — info / warn / error.
 */
export function Notice(props) {
    const { kind = "info", children } = props;
    return html`<div class=${`notice notice-${kind}`}>${children}</div>`;
}

/**
 * Bottom navigation bar — 5 items max (v559 parity). Inbox + Settings
 * live on the topbar; this strip is reserved for the wallet's core
 * verbs: balance / send / receive / stake / bridge.
 */
export function BottomNav(props) {
    const { route, onNavigate } = props;
    const items = [
        { id: "/dashboard", label: "Главная", icon: "●" },
        { id: "/send", label: "Отправить", icon: "↑" },
        { id: "/receive", label: "Получить", icon: "↓" },
        { id: "/staking", label: "Стейкинг", icon: "Σ" },
        { id: "/bridge", label: "Bridge", icon: "⇄" },
        { id: "/messenger", label: "Чат", icon: "✉" },
    ];
    return html`<nav class="bottom-nav">
        ${(props.testnet21 ? items.slice(0, 3) : items).map(
            (it) => html`<button
                type="button"
                class=${`nav-item${route === it.id ? " is-active" : ""}`}
                onClick=${() => onNavigate(it.id)}
            >
                <span class="nav-icon">${it.icon}</span>
                <span class="nav-label">${it.label}</span>
            </button>`,
        )}
    </nav>`;
}

/**
 * Λ brand glyph — Greek capital lambda rendered as gold→cyan
 * gradient text. No image asset; the gradient is CSS-only. Used in
 * topbar, splash, and auth headers.
 */
export function BrandGlyph(props) {
    const { className } = props ?? {};
    const cls = "brand-glyph" + (className ? " " + className : "");
    return html`<span class=${cls} aria-hidden="true">Λ</span>`;
}

/**
 * Sticky topbar. Left: brand glyph + "LOGOS Wallet" / "Resonance
 * Blockchain". Right: status pills (height, rid, balance) + a green
 * live-dot when the chain head is fresh + inbox/settings icon buttons
 * + an optional Выйти (lock) button.
 *
 * Receives plain values rather than the full appState so the topbar
 * remains test-friendly + reusable from any host shell.
 *
 * @param {object} props
 * @param {string} [props.rid]      — base58 RID; shown short.
 * @param {number} [props.balance]  — micro-LGN; shown via formatLgn.
 * @param {object} [props.head]     — chain head (uses `.height`).
 * @param {boolean}[props.live]     — true → green live-dot; false → yellow stale.
 * @param {(route:string)=>void} [props.onNavigate]
 * @param {()=>void} [props.onLock] — Выйти handler. Omitted = no button.
 */
export function Topbar(props) {
    const { rid, balance, head, live = true, onNavigate, onLock } = props ?? {};
    const liveCls = live === false ? "live-dot is-stale" : "live-dot";
    return html`<header class="topbar">
        <div class="topbar-brand">
            <${BrandGlyph} />
            <div class="topbar-title">
                <span class="topbar-title-main">LOGOS Wallet
                    ${import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && html`<small class="wallet-release">${WALLET_RELEASE}</small>`}
                </span>
                <span class="topbar-title-sub">Resonance Blockchain</span>
            </div>
        </div>
        <div class="topbar-right">
            ${head?.height != null
                ? html`<span class="pill pill-muted">h: ${head.height}</span>`
                : null}
            ${rid
                ? html`<span class="pill" title=${rid}>RID · ${shortRid(rid, 4, 4)}</span>`
                : null}
            ${balance != null
                ? html`<span class="pill pill-gold">RID · ${formatLgn(balance)}</span>`
                : null}
            <span class=${liveCls} aria-label=${live ? "онлайн" : "не в сети"}></span>
            ${onNavigate
                ? html`<button
                    type="button"
                    class="topbar-gear"
                    aria-label="Входящие"
                    title="Входящие"
                    onClick=${() => onNavigate("/inbox")}
                >✉</button>`
                : null}
            ${onNavigate
                ? html`<button
                    type="button"
                    class="topbar-gear"
                    aria-label="Настройки"
                    title="Настройки"
                    onClick=${() => onNavigate("/settings")}
                >⚙</button>`
                : null}
            ${onLock
                ? html`<button
                    type="button"
                    class="topbar-gear"
                    aria-label="Заблокировать"
                    title="Заблокировать"
                    onClick=${onLock}
                >⏻</button>`
                : null}
        </div>
    </header>`;
}

/**
 * Σ-footer — decorative line at the bottom of every authenticated
 * screen. Renders `LOGOS LRB — Resonance Blockchain · LGN · Σ(t)`
 * where `t` is `(Date.now() % 1000) / 1000` to 3 decimals.
 *
 * The tick is mutated directly on a DOM ref (no React state, no
 * re-render) — the value is intentional eye-candy and re-rendering
 * 4 Hz worth of Preact would be wasteful. Stops on unmount.
 */
export function ResonanceFooter() {
    const ref = useRef(null);
    useEffect(() => {
        function paint() {
            const el = ref.current;
            if (!el) return;
            const t = ((Date.now() % 1000) / 1000).toFixed(3);
            el.textContent = t;
        }
        paint();
        const id = setInterval(paint, 250);
        return () => clearInterval(id);
    }, []);
    return html`<footer class="resonance-footer">
        LOGOS LRB — Resonance Blockchain · LGN · <span class="resonance-sigma">Σ(</span><span ref=${ref}>0.000</span><span class="resonance-sigma">)</span>
    </footer>`;
}

/**
 * Absolute-positioned background gradient layer. Stateless — the
 * animation is pure CSS. Renders once at the app root.
 */
export function ResonanceBg() {
    return html`<div class="resonance-bg" aria-hidden="true"></div>`;
}

/**
 * Header with title + optional right-side action.
 */
export function ScreenHeader(props) {
    const { title, action } = props;
    return html`<header class="screen-header">
        <h1 class="screen-title">${title}</h1>
        ${action ? html`<div class="screen-action">${action}</div>` : null}
    </header>`;
}

/**
 * Format a micro-LGN amount as "0.000123 LGN" (1 LGN = 1_000_000 micro).
 * Returns "—" for null/undefined.
 */
export function formatLgn(microInput) {
    if (microInput == null) return "—";
    const micro = typeof microInput === "bigint" ? microInput : BigInt(microInput);
    const whole = micro / 1_000_000n;
    const frac = (micro % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
    return frac.length === 0 ? `${whole} LGN` : `${whole}.${frac} LGN`;
}

/**
 * Truncate a base58 RID for display ("ABCD…WXYZ"). Full RID still
 * available in the user's clipboard via `<CopyPill>`.
 */
export function shortRid(rid, head = 6, tail = 6) {
    if (typeof rid !== "string" || rid.length <= head + tail + 1) return rid ?? "";
    return `${rid.slice(0, head)}…${rid.slice(-tail)}`;
}

/**
 * Classify a history row's direction relative to `rid`:
 *   - "out"   — rid is the sender (`item.from === rid`)
 *   - "in"    — rid is the recipient (`item.to === rid`)
 *   - "other" — neither (informational; chain currently never emits
 *               such rows for this RID but a future stake/bridge-history
 *               extension might)
 * Self-transfer (`from === to === rid`) classifies as "out" because the
 * sender side carries the nonce that actually committed.
 */
export function classifyHistoryDirection(item, rid) {
    if (item?.from === rid) return "out";
    if (item?.to === rid) return "in";
    return "other";
}

/**
 * Format a unix-seconds timestamp as a ru-RU short date-time string.
 * Returns "" for null / undefined / 0 / NaN.
 *
 * The exact rendered string depends on the runtime's ICU data; tests
 * only assert non-empty / digit content rather than pinning the
 * locale-formatted output.
 */
export function formatTsRu(ts) {
    if (ts == null) return "";
    const n = typeof ts === "bigint" ? Number(ts) : Number(ts);
    if (!Number.isFinite(n) || n === 0) return "";
    // Auto-detect units: blockchain timestamps are unix seconds (~1.7e9 in 2026),
    // JS Date.now() is ms (~1.7e12). Switch above 10^12 to ms.
    const ms = n >= 1e12 ? n : n * 1000;
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return "";
    try {
        return new Intl.DateTimeFormat("ru-RU", {
            dateStyle: "short",
            timeStyle: "short",
        }).format(d);
    } catch {
        return d.toISOString();
    }
}
