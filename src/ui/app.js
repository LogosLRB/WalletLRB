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
import { Dashboard } from "./screens/Dashboard.js";
import { Inbox } from "./screens/Inbox.js";
import { Onboarding } from "./screens/Onboarding.js";
import { Receive } from "./screens/Receive.js";
import { Send } from "./screens/Send.js";
import { Settings } from "./screens/Settings.js";
import { Bridge } from "./screens/Bridge.js";
import { Messenger } from "./screens/Messenger.js";
import { Contacts } from "./screens/Contacts.js";
import { Staking } from "./screens/Staking.js";
import { Splash } from "./screens/Splash.js";
import { Unlock } from "./screens/Unlock.js";
import { BottomNav, ResonanceBg, ResonanceFooter, Topbar } from "./components.js";
import { VerifyHost } from "./verify.js";
import { startAutoLock } from "./auto_lock.js";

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
            ws.rpcUrl && ws.rpcUrl.length > 0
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
    const [route, navigate] = useRoute();
    const app = useAppState();
    const [booted, setBooted] = useState(false);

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
            messenger.clearStorageKey();
            return;
        }
        if (app.scanService) return; // already running

        // Initialize messenger encrypted-storage key from session seed
        // and warm the synchronous read cache once.
        messenger.setStorageKey(app.session.secrets.ed25519Seed)
            .then(() => messenger.warmupCache())
            .catch(() => { /* swallow — fall back to plaintext for older entries */ });

        // Auto-publish messenger keys to chain registry so anyone can write to me.
        // Idempotent + self-retrying — runs immediately, then every 60s until
        // successful registration is observed on chain.
        const autoPubTimer = startAutoPublishRetry(app.chain, app.session);

        // Publish ML-DSA pubkey to messenger backend (workaround for CRIT-3:
        // chain registry doesn't carry mldsa_pub). Self-retrying every 5 min.
        // See startAutoPublishMldsaPub below.
        const mldsaPubTimer = startAutoPublishMldsaPub(app.session);

        const svc = createScanService({
            chain: app.chain,
            secrets: {
                scan_sk_x25519: app.session.secrets.x25519ScanSecret,
                scan_sk_mlkem: app.session.secrets.mlKemSk,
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
        svc.start();

        // Background messenger poll — runs for the WHOLE session, not just while
        // the user is on /messenger. Without this, recipients on /dashboard
        // never receive messages (the in-component poll dies on screen change).
        const msgPoll = createMessengerPollService({
            session: app.session,
            chain: app.chain,
            onResult: (_r) => {
                // Bump walletState so BottomNav unread badge can re-render.
                walletStore.getState().then((ws) => setAppState({ walletState: ws }));
            },
        });
        msgPoll.start();
        setAppState({ messengerPoll: msgPoll });

        return () => {
            if (autoPubTimer.stop) autoPubTimer.stop();
            if (mldsaPubTimer.stop) mldsaPubTimer.stop();
            svc.stop();
            msgPoll.stop();
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [app.chain, app.session]);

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
    switch (route) {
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
            body = html`<${Messenger} />`;
            break;
        case "/contacts":
            body = html`<${Contacts} />`;
            break;
        default:
            // Unknown route — bounce home.
            navigate("/dashboard");
            body = html`<${Splash} message="перенаправление" />`;
    }

    const rid = app.session ? ridFromSession(app.session) : null;
    const balance = app.balance?.balance ?? null;
    const head = app.head ?? null;
    const live = head?.height != null;

    return html`<div class="app-shell">
        <${ResonanceBg} />
        <${Topbar}
            rid=${rid}
            balance=${balance}
            head=${head}
            live=${live}
            onNavigate=${navigate}
            onLock=${() => {
                try { app.session?.lock?.(); } catch { /* already locked */ }
                setAppState({ session: null });
                navigate("/unlock");
            }}
        />
        <main class="app-main">${body}</main>
        <${ResonanceFooter} />
        <${BottomNav} route=${route} onNavigate=${navigate} />
        <${VerifyHost} />
    </div>`;
}

// ─── helpers ────────────────────────────────────────────────────

import bs58 from "bs58";

/**
 * Idempotent single-shot publish attempt. Sets walletState.registryStatus and
 * walletState.registryError so the UI can surface progress/failure.
 *
 * @returns {Promise<boolean>} true if registry now contains my identity.
 */
async function attemptPublish(chain, session) {
    if (!chain || !session?.secrets) return false;
    const rid = bs58.encode(session.secrets.ed25519Pub);
    try {
        const existing = await chain.registryGet(rid);
        if (existing) {
            await walletStore.update({ registryStatus: "registered", registryError: null });
            const ws = await walletStore.getState();
            setAppState({ walletState: ws });
            return true;
        }
    } catch { /* registry/get 404 → proceed */ }

    await walletStore.update({ registryStatus: "publishing", registryError: null });
    try {
        await publishStealthIdentity(chain, session.secrets, {
            mode: "Stealth",
            hybrid: true,
            mlKemPk: session.secrets.mlKemPk,
            mlDsaPk: session.secrets.mlDsaPk,
        });
        await walletStore.update({ registryStatus: "registered", registryMode: "Stealth", registryError: null });
        const ws = await walletStore.getState();
        setAppState({ walletState: ws });
        return true;
    } catch (e) {
        await walletStore.update({
            registryStatus: "publish_failed",
            registryError: e?.message ?? String(e),
        });
        const ws = await walletStore.getState();
        setAppState({ walletState: ws });
        return false;
    }
}

/**
 * Kick off an immediate publish attempt + retry every 60s until success.
 * Returns a handle with .stop() to cancel.
 */
function startAutoPublishRetry(chain, session) {
    let stopped = false;
    let timer = null;
    const tick = async () => {
        if (stopped) return;
        const ok = await attemptPublish(chain, session).catch(() => false);
        if (stopped || ok) return;
        timer = setTimeout(tick, 60_000);
    };
    // Fire on next event-loop tick (don't block render).
    Promise.resolve().then(tick);
    return {
        stop() {
            stopped = true;
            if (timer) clearTimeout(timer);
        },
    };
}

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
const _MLDSA_RETRY_MS = 5 * 60_000;   // 5 min

async function publishMldsaPubOnce(session) {
    if (!session?.secrets?.mlDsaPk) return false;
    const rid_b58 = bs58.encode(session.secrets.ed25519Pub);

    // Check if already published (idempotent) — POST avoids RID in URL log.
    try {
        const cur = await fetch(`/messenger-api/identity/lookup`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: _padBodyJsonForApp({ rid: rid_b58 }),
            signal: AbortSignal.timeout(8_000),
        });
        if (cur.ok) {
            const j = await cur.json().catch(() => null);
            if (j && j.mldsa_pub_hex) {
                const expected = bytesToHexUtil(session.secrets.mlDsaPk);
                if (j.mldsa_pub_hex.toLowerCase() === expected.toLowerCase()) {
                    return true;   // already correctly published
                }
            }
        }
    } catch { /* fall through to publish */ }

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
        const r = await fetch("/messenger-api/identity/publish", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: _padBodyJsonForApp(body),
            signal: AbortSignal.timeout(10_000),
        });
        return r.ok;
    } catch {
        return false;
    }
}

const _APP_PAD_TARGET = 11264;
function _padBodyJsonForApp(obj) {
    const wrapped = { ...obj, _p: "" };
    const baseLen = JSON.stringify(wrapped).length;
    const padLen = _APP_PAD_TARGET - baseLen;
    if (padLen <= 0) return JSON.stringify(obj);
    const buf = new Uint8Array(Math.ceil(padLen * 0.75));
    crypto.getRandomValues(buf);
    const ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let pad = "";
    for (let i = 0; i < buf.length; i++) pad += ALPH[buf[i] & 63];
    wrapped._p = pad.slice(0, padLen);
    return JSON.stringify(wrapped);
}

function startAutoPublishMldsaPub(session) {
    let stopped = false;
    let timer = null;
    const tick = async () => {
        if (stopped) return;
        const ok = await publishMldsaPubOnce(session).catch(() => false);
        if (stopped) return;
        timer = setTimeout(tick, ok ? _MLDSA_RETRY_MS : 60_000);
    };
    Promise.resolve().then(tick);
    return {
        stop() {
            stopped = true;
            if (timer) clearTimeout(timer);
        },
    };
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
