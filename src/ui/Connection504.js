// Testnet D v50.4: the v50.3 connection line (key exchange of this browser's TLS connection), one short line
// with the explanation under "подробнее".
import { html } from "./htm.js";

export function Connection504({ conn }) {
    const line = conn === null || conn === undefined ? "Соединение с сайтом: проверяем…"
        : conn.pq === true ? `Соединение с сайтом постквантовое (${conn.kex}).`
        : conn.pq === false ? `Соединение с сайтом классическое (${conn.kex}): обновите браузер.`
        : "Тип обмена ключами с сайтом проверить не удалось.";
    return html`<div class="muted small" data-testid="pq-connection">${line}
        <details><summary>подробнее</summary>
            <p>Постквантовое соединение защищает от расшифровки записанного сейчас трафика в будущем. IP-адрес видит Cloudflare.
               Чтобы его скрыть, откройте сайт в Tor Browser на уровне безопасности «Стандартный»: Cloudflare сам отдаёт ему onion-адрес.</p>
        </details></div>`;
}
