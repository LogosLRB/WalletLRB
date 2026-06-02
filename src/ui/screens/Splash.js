// Loading splash. Shown during boot and during route transitions
// where there's no other meaningful UI to render.

import { html } from "../htm.js";

export function Splash(props) {
    const message = props?.message ?? "загрузка";
    return html`<div class="splash">
        <div class="splash-mark">Λ</div>
        <div class="splash-msg">${message}…</div>
    </div>`;
}
