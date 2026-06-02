// Inbox — recovered stealth outputs.
//
// The scan service writes to wallet_store.inbox; this screen reads it
// and renders. A "Re-scan now" button triggers `runOnce()` on the
// service, useful when the user knows a Tx was sent in the last 5s
// and doesn't want to wait for the next interval tick.

import { useEffect, useState } from "preact/hooks";

import { html } from "../htm.js";
import { useAppState, setAppState } from "../state.js";
import * as walletStore from "../../wallet_store.js";
import {
    Button,
    Card,
    CopyPill,
    Notice,
    ScreenHeader,
    formatLgn,
    shortRid,
} from "../components.js";

export function Inbox() {
    const app = useAppState();
    const [scanning, setScanning] = useState(false);
    const [err, setErr] = useState(null);

    useEffect(() => {
        if (!app.scanService) return;
        const status = app.scanService.getStatus();
        setScanning(status.running);
    }, [app.scanService]);

    async function rescan() {
        setErr(null);
        if (!app.scanService) return;
        setScanning(true);
        try {
            await app.scanService.runOnce();
            const ws = await walletStore.getState();
            setAppState({ walletState: ws });
        } catch (e) {
            setErr(e?.message ?? String(e));
        } finally {
            setScanning(false);
        }
    }

    const inbox = (app.walletState?.inbox ?? []).slice().reverse(); // newest first
    const status = app.scanService?.getStatus?.();

    return html`<div class="screen">
        <${ScreenHeader} title="Входящие" action=${html`
            <${Button} kind="secondary" busy=${scanning} onClick=${rescan}>Пересканировать<//>
        `} />

        <${Card}>
            <p class="muted">
                Stealth-выходы, восстановленные кошельком по твоим scan-ключам.
                Каждая запись — приватный приход без публичной связи с твоим
                адресом. Чтобы потратить — отправь со страницы кошелька.
            </p>
            ${status
                ? html`<p class="scan-status muted small">
                    cursor @ ${status.cursorHeight} / head ${status.peerHeight}
                    ${status.running ? "· сканирование…" : ""}
                    ${status.lastError ? `· ошибка: ${status.lastError}` : ""}
                </p>`
                : null}
        <//>

        ${err ? html`<${Notice} kind="error">${err}<//>` : null}

        ${inbox.length === 0
            ? html`<${Card}><p class="muted">Пока пусто. Stealth-транзакции появятся
              здесь по мере сканирования новых блоков.</p><//>`
            : html`<ul class="inbox-list">
                ${inbox.map(
                    (it) => html`<li class=${`inbox-item${it.spent ? " is-spent" : ""}`}>
                        <div class="inbox-row1">
                            <span class="inbox-amount">${formatLgn(it.amount)}</span>
                            <span class="inbox-block">блок ${it.block_height}</span>
                            ${it.spent ? html`<span class="inbox-spent-tag">потрачено</span>` : null}
                        </div>
                        <div class="inbox-row2 muted small">
                            <span>tx: ${shortRid(it.tx_id, 10, 6)}</span>
                            <${CopyPill} text=${it.tx_id} label="скопировать" />
                        </div>
                        <div class="inbox-row3 muted small">
                            <span>rid: ${shortRid(it.stealth_rid, 10, 6)}</span>
                            <${CopyPill} text=${it.stealth_rid} label="скопировать" />
                        </div>
                    </li>`,
                )}
            </ul>`}
    </div>`;
}
