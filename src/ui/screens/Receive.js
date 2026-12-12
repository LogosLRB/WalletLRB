// Receive screen.
//
// Shows the user's RID + a one-tap "publish stealth identity" action.
// The chain always sees the bare RID for transparent receives; the
// stealth identity is only required when someone wants to send TO
// this user privately.

import { useEffect, useState } from "preact/hooks";

import { html } from "../htm.js";
import { setAppState, useAppState } from "../state.js";
import { ridFromSession } from "../app.js";
import * as walletStore from "../../wallet_store.js";
import { protectedAccount } from "../../payment_policy.js";
import { hybridPaymentRid } from "../../tx.js";
import { publishStealthIdentity } from "../../registry_flow.js";
import {
    Button,
    Card,
    CopyPill,
    KvRow,
    Notice,
    ScreenHeader,
} from "../components.js";

export function Receive() {
    const app = useAppState();
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [okTxid, setOkTxid] = useState(null);
    const [mode, setMode] = useState("Stealth");

    const rid = app.session ? ridFromSession(app.session) : "";

    // On mount, ask the chain whether this RID has already published.
    useEffect(() => {
        if (!app.chain || !rid) return;
        let cancelled = false;
        (async () => {
            try {
                setAppState({ walletState: { ...app.walletState, registryStatus: "checking" } });
                const got = await app.chain.registryGet(rid);
                if (cancelled) return;
                const next = got
                    ? { registryStatus: "registered", registryMode: (got.identity ?? got).mode ?? null }
                    : { registryStatus: "not_registered", registryMode: null };
                await walletStore.update(next);
                const ws = await walletStore.getState();
                if (!cancelled) setAppState({ walletState: ws });
            } catch (e) {
                if (!cancelled) setErr(e?.message ?? String(e));
            }
        })();
        return () => {
            cancelled = true;
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, rid]);

    async function publish() {
        setErr(null);
        setOkTxid(null);
        if (!app.chain || !app.session) return;
        setBusy(true);
        try {
            const secrets = {
                ed25519Seed: app.session.secrets.ed25519Seed,
                ed25519Pub: app.session.secrets.ed25519Pub,
                x25519ScanPub: app.session.secrets.x25519ScanPub,
                x25519ScanSecret: app.session.secrets.x25519ScanSecret,
                mlKemSk: app.session.secrets.mlKemSk,
                mlKemPk: app.session.secrets.mlKemPk,
                mlDsaSk: app.session.secrets.mlDsaSk,
                mlDsaPk: app.session.secrets.mlDsaPk,
            };
            const result = await publishStealthIdentity(app.chain, secrets, {
                mode,
                hybrid: true,
                mlKemPk: secrets.mlKemPk,
                mlDsaPk: secrets.mlDsaPk,
            });
            setOkTxid(result.txid);
            await walletStore.update({
                registryStatus: "registered",
                registryMode: mode,
            });
            await walletStore.appendList(
                "activity",
                {
                    kind: "register",
                    txid: result.txid,
                    mode,
                    ts: Math.floor(Date.now() / 1000),
                },
                { dedupeBy: (x) => x.kind + ":" + x.txid },
            );
            const ws = await walletStore.getState();
            setAppState({ walletState: ws });
        } catch (e) {
            setErr(e?.message ?? String(e));
        } finally {
            setBusy(false);
        }
    }

    const status = app.walletState?.registryStatus ?? "unknown";
    const registeredMode = app.walletState?.registryMode;
    const keys = app.session?.secrets;
    const account = protectedAccount(app.head, app.chain?.paymentNetworkDomain, keys);
    const legacyHybridAddress = app.head?.hybrid_payment_addresses === true && keys?.mlDsaPk
        ? hybridPaymentRid(keys.ed25519Pub, keys.mlDsaPk)
        : null;
    const hybridAddress = account.address;

    return html`<div class="screen">
        <${ScreenHeader} title="Получить" />

        ${account.error && html`<${Notice} kind="warn">${account.error} Новый адрес не выдан.<//>`}
        ${hybridAddress && html`<${Card} title="Адрес для получения LGN">
            <code class="rid-full">${hybridAddress}</code>
            <${CopyPill} text=${hybridAddress} label="Скопировать гибридный адрес" />
            <p>Передайте этот адрес плательщику. Для первой и последующих трат нужны обе подписи.
                Сумма и адреса видны в блокчейне. При первой трате раскрывается открытый ключ Ed25519. Обе подписи требуются и после этого.</p>
        <//>`}
        <${Card} title="Совместимость со старыми кошельками">
            ${legacyHybridAddress && html`<details>
                <summary>Показать прежний гибридный адрес</summary>
                <code class="rid-full">${legacyHybridAddress}</code>
                <${CopyPill} text=${legacyHybridAddress} label="Скопировать прежний гибридный адрес" />
            </details>`}
            <details>
                <summary>Показать классический RID</summary>
                <code class="rid-full">${rid}</code>
                <${CopyPill} text=${rid} label="Скопировать классический RID" />
                <p>Для нового классического RID сеть может принять первую трату только с Ed25519.
                    Для новых пополнений используйте гибридный адрес, если он доступен.</p>
            </details>
        <//>

        <${Card} title="Stealth-идентификатор">
            ${status === "registered"
                ? html`<${Notice} kind="info">
                    Stealth-идентификатор опубликован.${registeredMode ? ` Режим: ${registeredMode}.` : ""}
                <//>`
                : null}
            ${status === "not_registered"
                ? html`<${Notice} kind="warn">
                    Для получения на разовые адреса сначала опубликуйте Stealth-идентификатор.
                <//>`
                : null}
            ${status === "checking"
                ? html`<p class="muted">Проверка реестра в блокчейне…</p>`
                : null}

            <${KvRow} label="Режим" value=${html`
                <select
                    class="mode-select"
                    value=${mode}
                    onChange=${(e) => setMode(e.target.value)}
                    disabled=${status === "registered" || busy}
                >
                    <option value="Stealth">Stealth (закрытые ключи сканирования)</option>
                    <option value="Transparent">Прозрачный (публикует секретные ключи сканирования, несовместим с чатом)</option>
                </select>
            `} />

            ${err ? html`<${Notice} kind="error">${err}<//>` : null}
            ${okTxid
                ? html`<${Notice} kind="info">Опубликовано. txid: ${okTxid}<//>`
                : null}

            <${Button}
                busy=${busy}
                disabled=${status === "registered"}
                onClick=${publish}
            >${
                status === "registered"
                    ? "Уже зарегистрирован"
                    : `Опубликовать ${mode.toLowerCase()}-идентификатор`
            }<//>

            <p class="muted small">
                Stealth создаёт разовый адрес. В реестре видны отправитель, разовый адрес и сумма.
                Перевод нескольких разовых выходов на один адрес публично связывает эти выходы.
                Прозрачный режим публикует ключи сканирования.
            </p>
        <//>
    </div>`;
}
