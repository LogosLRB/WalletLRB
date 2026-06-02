// Theme application — light / dark / system.
//
// Theme is persisted in `wallet_store` so it survives lock + reload.
// The class on `<body>` switches between `theme-light` and
// `theme-dark`; `theme-system` reads `prefers-color-scheme` once at
// boot and on media-query change. CSS uses `body.theme-dark` etc. as
// the descendant selector.

export const THEMES = ["light", "dark", "system"];

let currentMode = "system";
let mediaQuery = null;
let mediaListener = null;

function applyEffective(mode) {
    const body = typeof document !== "undefined" ? document.body : null;
    if (!body) return;
    const isDark =
        mode === "dark" ||
        (mode === "system" &&
            window.matchMedia &&
            window.matchMedia("(prefers-color-scheme: dark)").matches);
    body.classList.remove("theme-dark", "theme-light");
    body.classList.add(isDark ? "theme-dark" : "theme-light");
}

export function setTheme(mode) {
    if (!THEMES.includes(mode)) {
        throw new TypeError(`setTheme: bad mode ${mode}`);
    }
    currentMode = mode;

    if (mediaQuery && mediaListener) {
        mediaQuery.removeEventListener("change", mediaListener);
        mediaQuery = null;
        mediaListener = null;
    }
    if (mode === "system" && typeof window !== "undefined" && window.matchMedia) {
        mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
        mediaListener = () => applyEffective("system");
        mediaQuery.addEventListener("change", mediaListener);
    }
    applyEffective(mode);
}

export function getTheme() {
    return currentMode;
}
