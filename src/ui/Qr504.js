// Testnet D v50.4: QR code of a public address as inline SVG (no image request, allowed by the page CSP).
import { useMemo } from "preact/hooks";
import { html } from "./htm.js";
import { qr504, qrPath504 } from "../qr504.js";

/** Short addresses use level M; the long anonymous address uses L so that the code stays scannable. */
export function QrCode({ text, label }) {
    const code = useMemo(() => {
        try { return qr504(text, { level: text.length > 300 ? "L" : "M" }); } catch { return null; }
    }, [text]);
    if (!code) return null;
    const side = code.size + 8;
    return html`<figure class="qr504" data-qr-version=${code.version}>
        <svg viewBox=${`0 0 ${side} ${side}`} role="img" aria-label=${label} shape-rendering="crispEdges"
            xmlns="http://www.w3.org/2000/svg">
            <rect width=${side} height=${side} fill="#ffffff" />
            <path d=${qrPath504(code.modules)} fill="#000000" />
        </svg>
    </figure>`;
}
