import { useEffect, useState } from "preact/hooks";
import { availableRelease } from "../release.js";
import { html } from "./htm.js";
import { Notice } from "./components.js";

// Mounted only on the ordinary online Testnet D account and send pages.
// Do not poll from local-only screens, while locked, or from the background.
export function WalletUpdate({ canOpen = false }) {
    const [url, show] = useState(null);
    useEffect(() => {
        if (location.protocol !== "https:" || !location.pathname.startsWith("/wallet/")) return;
        let active = true;
        let request;
        async function check() {
            if (!active || request || document.visibilityState !== "visible") return;
            request = new AbortController();
            const timer = setTimeout(() => request.abort(), 5000);
            const next = await availableRelease(request.signal);
            clearTimeout(timer);
            if (active && next) show(next);
            request = null;
        }
        check();
        const interval = setInterval(check, 120000);
        document.addEventListener("visibilitychange", check);
        window.addEventListener("pageshow", check);
        return () => {
            active = false;
            request?.abort();
            clearInterval(interval);
            document.removeEventListener("visibilitychange", check);
            window.removeEventListener("pageshow", check);
        };
    }, []);
    if (!url) return null;
    return html`<${Notice} kind="info">
        Доступна новая версия кошелька.
        ${canOpen ? html`<a href=${url}>Обновить кошелёк</a>. После обновления снова введите пароль.`
                  : "Завершите проверку и обновите кошелёк на главной странице."}
    <//>`;
}
