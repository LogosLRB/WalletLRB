// Testnet D v50.4: the anonymous balance shared by the main, Send and Receive screens.
// One scan per unlocked session (the whole pool, no per-note request, exactly as the v50.3 screen),
// refreshed on demand and after every payment. The derived keys are dropped when the session changes.
import { useEffect, useState } from "preact/hooks";
import { getAppState, subscribe, useAppState } from "./state.js";
import { liveHead37 } from "../local_stealth37.js";
import { keys50, dispose50, scan50, pending50, fee50 } from "../shielded50.js";
import { wasmAvailable50, connection50 } from "../privacy50.js";
import { reserved504, usable504, run504, reconcile504, unresolved504 } from "../anon504_run.js";

const enabled = () => import.meta.env?.VITE_LOGOS_TESTNET21 === "1" && import.meta.env?.VITE_LOGOS_SHIELDED50 === "1";
let cur = null;           // { session, chain, status, keys, view, error, progress, conn, gen }
let gen = 0;
const subs = new Set();
const emit = () => { for (const fn of subs) { try { fn(cur); } catch { /* isolated */ } } };
const set = patch => { cur = { ...cur, ...patch }; emit(); };

function reset() {
    if (cur?.keys) dispose50(cur.keys);
    cur = null;
    gen++;
    emit();
}
subscribe(s => { if (cur && (s.session !== cur.session || s.chain !== cur.chain || s.session?.locked)) reset(); });

const live = (session, chain, g) => g === gen && cur?.session === session && cur?.chain === chain &&
    getAppState().session === session && getAppState().chain === chain && !session.locked;

/** Loads (or reloads) the anonymous balance of the current session. */
export async function loadAnon504({ force = false } = {}) {
    const { session, chain } = getAppState();
    if (!enabled() || !session || !chain || session.locked) return;
    if (!force && cur?.session === session && cur?.chain === chain && cur.status !== "error" && cur.status !== "stale") return;
    if (cur?.session !== session || cur?.chain !== chain) reset();
    const g = ++gen;
    const keep = cur;
    cur = { session, chain, status: keep?.view ? "refreshing" : "loading", keys: keep?.keys ?? null, view: keep?.view ?? null,
        error: "", progress: "", conn: keep?.conn ?? null, job: keep?.job ?? null, gen: g };
    emit();
    const ok = () => live(session, chain, g);
    try {
        if (!wasmAvailable50()) { set({ status: "nowasm" }); return; }
        if (!cur.conn) connection50().then(c => { if (cur?.session === session && cur?.chain === chain) set({ conn: c }); });
        const head = await liveHead37(chain, session, ok);
        if (!ok()) return;
        if (head.shielded?.format !== "shielded50-v1") { set({ status: "off" }); return; }
        let keys = cur.keys;
        if (!keys) {
            keys = await keys50(session.secrets, chain.paymentNetworkDomain);
            if (!ok()) { dispose50(keys); return; }
            set({ keys });
        }
        const view = await scan50(chain, keys, (n, total) => { if (ok()) set({ progress: `${n} из ${total}` }); });
        if (!ok()) return;
        // Kept operations: included ones are done, conflicting ones can never be included (v50.4).
        const r = reconcile504(keys.domain, view);
        set({ status: "ready", view, progress: "", at: Date.now(),
            notice: r.conflicts.some(p => p.sent) ? "Одна из отправленных анонимных операций не выполнена: её части баланса потрачены другой операцией." : cur.notice ?? "" });
    } catch (e) {
        // A failed scan never shows an older balance as current: the view is kept only as "stale" and kept
        // operations still exclude their parts (usable504).
        if (ok()) set({ status: cur.view ? "stale" : "error", error: e?.message ?? "Анонимный баланс не проверен.", progress: "" });
    }
}

/** Replaces the view after an operation of this session (the executor already scanned). */
export function setAnonView504(view) {
    if (cur && view && getAppState().session === cur.session) set({ view, status: "ready" });
}

/**
 * Runs one anonymous payment for the current session (one at a time). It keeps going when the user leaves the
 * Send screen; it stops (the kept operation stays on the device) when the session is locked or changes.
 * The single progress line and the result live here, so every screen can show them.
 */
export async function runAnon504(params) {
    const { session, chain } = getAppState();
    if (!cur || cur.session !== session || cur.chain !== chain || !cur.keys) throw new Error("Анонимный баланс ещё не проверен.");
    if (cur.job?.running) throw new Error("Дождитесь окончания предыдущего анонимного перевода.");
    const job = { running: true, id: Date.now(), text: "Начинаем…", step: 0, of: params.plan.steps.length, plan: params.plan, to: params.to,
        depositSent: false };
    set({ job });
    const mine = () => cur?.job?.id === job.id && cur.session === session && cur.chain === chain &&
        getAppState().session === session && !session.locked;
    try {
        const r = await run504({ ...params, chain, keys: cur.keys,
            stillCurrent: () => mine() && (params.stillCurrent?.() ?? true),
            onDeposit: () => { if (mine()) set({ job: { ...cur.job, depositSent: true } }); },
            onProgress: p => { if (mine()) set({ job: { ...cur.job, text: p.text, step: p.step, of: p.of } }); } });
        if (mine()) set({ view: r.view, status: "ready", job: { ...cur.job, running: false, text: "", done: { heights: r.heights, at: Date.now() } } });
        return r;
    } catch (e) {
        if (mine()) set({ ...(e?.view ? { view: e.view } : {}), ...(e?.stale ? { status: "stale" } : {}),
            job: { ...cur.job, running: false, text: "", outcome: e?.outcome ?? "unknown", error: e?.message ?? String(e) } });
        if (cur?.session === session && !e?.stale) loadAnon504({ force: true });
        throw e;
    }
}

/** Forgets the finished job (after the screen showed its result). */
export function clearJob504() { if (cur?.job && !cur.job.running) set({ job: null }); }

/** Snapshot for a screen: status, spendable view (kept operations excluded), fee, address, kept count. */
export function anonSnapshot504(s = cur) {
    if (!s) return { status: enabled() ? "idle" : "off" };
    const domain = s.keys?.domain ?? null;
    const kept = domain ? pending50(domain) : [];
    const view = s.view ? usable504(s.view, domain ? reserved504(domain) : null) : null;
    const stale = s.status === "stale";
    return { status: s.status, error: s.error, progress: s.progress, conn: s.conn, keys: s.keys, address: s.keys?.address ?? null,
        view: stale ? null : view, balance: stale ? null : view?.balance ?? null, fee: view ? fee50(view.state) : null,
        kept: kept.length, unresolved: domain ? unresolved504(domain).length : 0, notice: s.notice ?? "", job: s.job ?? null };
}

/** Hook: the anonymous balance of the current session; starts the first scan. */
export function useAnon504({ load = true } = {}) {
    const { session, chain } = useAppState();
    const [s, setS] = useState(cur);
    useEffect(() => {
        const fn = v => setS(v);
        subs.add(fn);
        setS(cur);
        return () => subs.delete(fn);
    }, []);
    useEffect(() => { if (load && session && chain) loadAnon504(); }, [load, session, chain]);
    return anonSnapshot504(s?.session === session && s?.chain === chain ? s : null);
}

export const anonEnabled504 = enabled;
