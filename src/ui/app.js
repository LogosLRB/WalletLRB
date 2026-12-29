import { matchChatKeys, readPrivateChatKeys } from "../messenger/registry_keys.js";
import { padJson } from "../messenger/padding.js";
import { getEndpoint as mailboxEndpoint } from "../messenger/mailbox.js";
import { protectLegacyInbox } from "../stealth_spend.js";
import { spendingPublicKey } from "../crypto/stealth_child.js";
// Top-level App component + state machine.
//
// State machine (decided at boot, then routed):
//
//   exists?
//     no  → /onboarding              (welcome → create / restore)
//     yes → /unlock                  (password prompt)
//
//   after unlock (session live):
//     scan service starts
//     route defaults to /dashboard
//
//   after lock or destroy:
//     scan service stops
//     route reverts to /unlock or /onboarding accordingly
//
// The router itself is hash-based; this component decides what to
// render at the top level based on `(route, session, exists)`.

import { useEffect, useState } from "preact/hooks";

import { ChainClient } from "../rpc.js";
import * as keystore from "../keystore/index.js";
import { createScanService } from "../scan_service.js";
import * as walletStore from "../wallet_store.js";
import { html } from "./htm.js";
import { setRoute, useRoute } from "./router.js";
import { setAppState, subscribe, useAppState } from "./state.js";
import * as messenger from "../messenger/index.js";
import { createMessengerPollService } from "../messenger/poll_service.js";
import { publishStealthIdentity } from "../registry_flow.js";
import { setTheme } from "./theme.js";

// Lazily-imported screens kept here so the bundle stays single-file
// (vite + inlineDynamicImports collapses these). Importing eagerly is
// fine — total LOC is small and tree-shake skips unused exports anyway.
import { StealthD } from "./screens/StealthD.js";
import { TestnetAccount } from "./screens/TestnetAccount.js";
import { Shielded } from "./screens/Shielded.js";
import { Dashboard } from "./screens/Dashboard.js";
import { Inbox } from "./screens/Inbox.js";
import { Onboarding } from "./screens/Onboarding.js";
import { Receive } from "./screens/Receive.js";
import { Send } from "./screens/Send.js";
import { Settings } from "./screens/Settings.js";
import { Bridge } from "./screens/Bridge.js";
import { Messenger, MessengerAccess } from "./screens/Messenger.js";
import { Contacts } from "./screens/Contacts.js";
import { Staking } from "./screens/Staking.js";
import { Splash } from "./screens/Splash.js";
import { Unlock, openPrimaryAccount, sessionRoute } from "./screens/Unlock.js";
import { BottomNav, Button, Card, ResonanceBg, ResonanceFooter, Topbar } from "./components.js";
import { VerifyHost } from "./verify.js";
import { startAutoLock } from "./auto_lock.js";

const testnet21 = import.meta.env?.VITE_LOGOS_TESTNET21 === "1";

// ─── boot ───────────────────────────────────────────────────────

/**
 * Initialise persistent state, decide the boot route, and apply the
 * theme. Called once at module load.
 */
export async function boot() {
    try {
        const ws = await walletStore.getState();
        setAppState({ walletState: ws });
        setTheme(ws.theme ?? "system");

        // Browser default = same-origin "/api" reverse-proxy (handled by
        // logosblockchain.com nginx). Node fallback stays bare 127.0.0.1:8080
        // for smoke tests that spawn a local node without an /api prefix.
        const chain = new ChainClient(
            !testnet21 && ws.rpcUrl && ws.rpcUrl.length > 0
                ? ws.rpcUrl
                : `${typeof location !== "undefined" ? location.origin + "/api" : ""}` || "http://127.0.0.1:8080",
        );
        setAppState({ chain });

        const exists = await keystore.exists();
        // Route decision: only if the URL has no explicit route OR
        // the user is on a route they're not entitled to (e.g.,
        // /dashboard but no session yet).
        const initialHash =
            (typeof location !== "undefined" && location.hash) || "";
        if (!initialHash || initialHash === "#" || initialHash === "#/") {
            setRoute(exists ? "/unlock" : "/onboarding");
        }
    } catch (e) {
        setAppState({ error: `boot failed: ${e?.message ?? e}` });
    }
}

// ─── App component ──────────────────────────────────────────────

export function App() {
    const [requestedRoute, navigate] = useRoute();
    const app = useAppState();
    const route = sessionRoute(app.session, requestedRoute);
    const onlyOnce = app.session?.stealthOnly35 === true;
    useEffect(() => {
        if (onlyOnce && requestedRoute !== route) navigate(route);
    }, [onlyOnce, requestedRoute, route, navigate]);
    const [booted, setBooted] = useState(false);
    const [storageSession, setStorageSession] = useState(null);
    const [chatSession, setChatSession] = useState(null);

    useEffect(() => {
        boot().finally(() => setBooted(true));
    }, []);

    // Sync scan service to (chain, session). When the user unlocks,
    // we spin up a service for their RID; on lock, we tear it down.
    useEffect(() => {
        if (!app.chain || !app.session) {
            // Tear down any leftover scan service.
            if (app.scanService) {
                app.scanService.stop();
                setAppState({ scanService: null });
            }
            if (app.messengerPoll) {
                app.messengerPoll.stop();
                setAppState({ messengerPoll: null });
            }
            // Clear messenger encrypted-storage key on lock.
            setChatSession(null);
            setStorageSession(null);
            messenger.clearStorageKey();
            return;
        }
        if (testnet21) return;
        if (app.scanService) return; // already running

        // Initialize messenger encrypted-storage key from session seed
        // and warm the synchronous read cache once.
        let active = true;
        messenger.setStorageKey(app.session.secrets.ed25519Seed)
            .then(() => messenger.warmupCache())
            .then(() => { if (active) setStorageSession(app.session); })
            .catch(() => { if (active) setAppState({error:"Не удалось открыть хранилище мессенджера"}); });
        const svc = createScanService({
            chain: app.chain,
            secrets: {
                scan_sk_x25519: app.session.secrets.x25519ScanSecret,
                scan_sk_mlkem: app.session.secrets.mlKemSk,
                spend_pub: spendingPublicKey(app.session.secrets.ed25519Seed),
            },
            rid: ridFromSession(app.session),
            onStatus: (s) => {
                // Refresh the wallet-state mirror so the UI sees fresh
                // inbox/activity counts after each tick.
                walletStore.getState().then((ws) => setAppState({ walletState: ws }));
                void s;
            },
        });
        setAppState({ scanService: svc });
        walletStore.getState()
            .then(state => protectLegacyInbox(app.chain, app.session.secrets, state.inbox ?? []))
            .catch(error => console.warn("Legacy inbox migration deferred:", error.name));
        svc.start();
        return () => { active = false; svc.stop(); };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, app.session]);

    useEffect(() => {
        if (testnet21 || !app.session || app.session !== chatSession || app.session !== storageSession) return;
        const poll = createMessengerPollService({
            session:app.session, chain:app.chain,
            onResult:() => walletStore.getState().then(walletState => setAppState({walletState})),
        });
        poll.start();
        return () => poll.stop();
    }, [app.session, app.chain, chatSession, storageSession]);

    // ── auto-lock (idle 10 min, hidden 60 s, pagehide immediate) ──
    // Mounted only while a session is live. The cleanup function is
    // wired to `useEffect`'s return so a real lock or component
    // unmount tears down listeners + timers in one shot.
    useEffect(() => {
        if (!app.session) return;
        const stop = startAutoLock({
            onLock: () => {
                try { app.session?.lock?.(); } catch { /* idempotent */ }
                setAppState({ session: null });
                setRoute("/unlock");
            },
        });
        return stop;
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.session]);

    // ── route gating ─────────────────────────────────────────
    // Public routes: /onboarding, /unlock.
    // Authenticated routes: anything else — redirect to /unlock if no session.
    const PUBLIC = new Set(["/onboarding", "/unlock"]);
    useEffect(() => {
        if (!booted) return;
        if (!PUBLIC.has(route) && !app.session) {
            navigate("/unlock");
        }
    }, [route, app.session, booted]);

    if (!booted) {
        return html`<${Splash} message="загрузка кошелька" />`;
    }

    if (route === "/onboarding") {
        return html`<${Onboarding} />`;
    }
    if (route === "/unlock") {
        return html`<${Unlock} />`;
    }

    // Authenticated shell: header omitted on per-screen basis,
    // BottomNav on the main routes.
    let body;
    if (testnet21 && import.meta.env?.VITE_LOGOS_STEALTH27 === "1" && route === "/stealth") {
        body = html`<${StealthD} />`;
    } else if (testnet21 && import.meta.env?.VITE_LOGOS_SHIELDED50 === "1" && route === "/shielded") {
        body = html`<${Shielded} />`;
    } else if (testnet21) {
        // Keep D's route set explicit so the production bundle omits other profiles.
        body = route === "/send"
            ? html`<${Send} />`
            : html`<${TestnetAccount} receive=${route === "/receive"} />`;
    } else switch (route) {
        case "/dashboard":
            body = html`<${Dashboard} />`;
            break;
        case "/send":
            body = html`<${Send} />`;
            break;
        case "/receive":
            body = html`<${Receive} />`;
            break;
        case "/inbox":
            body = html`<${Inbox} />`;
            break;
        case "/settings":
            body = html`<${Settings} />`;
            break;
        case "/staking":
            body = html`<${Staking} />`;
            break;
        case "/bridge":
            body = html`<${Bridge} />`;
            break;
        case "/messenger":
            body = app.session === chatSession && storageSession === app.session
                ? html`<${Messenger} />`
                : html`<${MessengerAccess} ready=${storageSession === app.session} onEnable=${setChatSession} />`;
            break;
        case "/contacts":
            body = html`<${Contacts} online=${app.session === chatSession && storageSession === app.session} />`;
            break;
        default:
            // Unknown route — bounce home.
            navigate("/dashboard");
            body = html`<${Splash} message="перенаправление" />`;
    }

    const rid = testnet21 ? null : app.session ? ridFromSession(app.session) : null;
    const balance = testnet21 ? null : app.balance?.balance ?? null;
    const head = app.head ?? null;
    const live = head?.height != null;

    return html`<div class="app-shell">
        <${ResonanceBg} />
        <${Topbar}
            rid=${rid}
            balance=${balance}
            head=${head}
            live=${live}
            onNavigate=${testnet21 ? null : navigate}
            onLock=${() => {
                try { app.session?.lock?.(); } catch { /* already locked */ }
                setAppState({ session: null });
                navigate("/unlock");
            }}
        />
        <main class="app-main">
            ${onlyOnce && html`<${Card} title="Отдельные адреса и KHE">
                <p>При переходе на основной счёт сервер увидит его адрес, запросы баланса и истории.
                    Для нового кошелька также отправится публичная заявка на 100 тестовых LGN.</p>
                <${Button} kind="secondary" onClick=${() => openPrimaryAccount(app.session)}>
                    Открыть основной счёт<//>
            <//>`}
            ${body}
        </main>
        <${ResonanceFooter} />
        ${!onlyOnce && html`<${BottomNav} testnet21=${testnet21} route=${route} onNavigate=${navigate} />`}
        <${VerifyHost} />
    </div>`;
}

// ─── helpers ────────────────────────────────────────────────────

import bs58 from "bs58";

/**
 * Compute base58 RID from a Session's Ed25519 public key. The session
 * surfaces `ed25519Pub` (32 bytes) so we don't need to re-derive
 * here.
 */
export function ridFromSession(session) {
    return bs58.encode(session.secrets.ed25519Pub);
}

// ─── ML-DSA pubkey publish to messenger backend ───────────────────
// Workaround for CRIT-3: chain registry doesn't carry mldsa_pub.
// Wallet POSTs to /messenger-api/identity/publish with an Ed25519
// signature binding rid ↔ mldsa_pub. Other wallets fetch via
// /messenger-api/identity/{rid} and verify the binding before
// using the ML-DSA pubkey for signature verification.

import { ed25519 as _ed25519 } from "@noble/curves/ed25519";

const MLDSA_PUB_DOMAIN = "LOGOS:MSG:MLDSA_PUB_BINDING:v1";

async function publishMldsaPubOnce(session) {
    if (!session?.secrets?.mlDsaPk) return false;
    const rid_b58 = bs58.encode(session.secrets.ed25519Pub);

    const known = await messenger.fetchContactMldsaPub(rid_b58);
    if (known === bytesToHexUtil(session.secrets.mlDsaPk)) return true;

    // Build signed binding: sig_ed25519( "LOGOS:MSG:MLDSA_PUB_BINDING:v1" || rid_bytes || mldsa_pub )
    const domainBytes = new TextEncoder().encode(MLDSA_PUB_DOMAIN);
    const ridBytes = session.secrets.ed25519Pub;   // raw 32 bytes
    const mlDsaPk = session.secrets.mlDsaPk;
    const sigBlob = new Uint8Array(domainBytes.length + ridBytes.length + mlDsaPk.length);
    sigBlob.set(domainBytes, 0);
    sigBlob.set(ridBytes, domainBytes.length);
    sigBlob.set(mlDsaPk, domainBytes.length + ridBytes.length);
    const sigEd = _ed25519.sign(sigBlob, session.secrets.ed25519Seed);

    const body = {
        rid: rid_b58,
        mldsa_pub_hex: bytesToHexUtil(mlDsaPk),
        sig_ed25519_hex: bytesToHexUtil(sigEd),
    };
    try {
        const r = await fetch(`${mailboxEndpoint()}/identity/publish`, {
            redirect: "error",
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: padJson(body),
            signal: AbortSignal.timeout(10_000),
        });
        return r.ok;
    } catch {
        return false;
    }
}



function bytesToHexUtil(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
}

/**
 * Subscribe a one-shot listener; resolves on the next state change.
 * Used by long-running flows (onboarding sequence) that want to wait
 * for an async-state-machine transition without a tight polling loop.
 */
export function nextStateChange() {
    return new Promise((resolve) => {
        const off = subscribe((s) => {
            off();
            resolve(s);
        });
    });
}

export async function registerMessengerKeys(chain, session) {
    const rid = ridFromSession(session);
    const {x25519ScanPub, mlKemPk, mlDsaPk} = session.secrets;
    let keys = await readPrivateChatKeys(chain, rid);
    if (keys) matchChatKeys(keys, bs58.encode(x25519ScanPub), bs58.encode(mlKemPk));
    if (!keys || keys.version !== 2) {
        await publishStealthIdentity(chain, session.secrets, {mode:"Stealth", hybrid:true, mlKemPk, mlDsaPk});
        keys = await readPrivateChatKeys(chain, rid);
        matchChatKeys(keys, bs58.encode(x25519ScanPub), bs58.encode(mlKemPk));
    }
    if (!await publishMldsaPubOnce(session)) throw new Error("Служба доставки не подтвердила привязку ключа.");
    await walletStore.update({registryStatus:"registered", registryMode:"Stealth", registryError:null});
    setAppState({walletState:await walletStore.getState()});
}
