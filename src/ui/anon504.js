import { supportedFormat } from "../shielded_format.js";
// Testnet D v50.4: the anonymous balance shared by the main, Send and Receive screens.
// One scan per unlocked session (the whole pool, no per-note request, exactly as the v50.3 screen),
// refreshed on demand and after every payment. The derived keys are dropped when the session changes.
import { useEffect, useState } from "preact/hooks";
import { getAppState, subscribe, useAppState } from "./state.js";
import { liveHead37 } from "../local_stealth37.js";
import { keys50, dispose50, fee50 } from "../shielded50.js";
import { confirmedFunding504 } from "../send504.js";
import { load504 } from "../store504.js";
import { wasmAvailable50, connection50 } from "../privacy50.js";
import {
    reserved504, usable504, run504, reconcile504, unresolved504, guard504, scope504, settleJob504, terminal504, scan504, pending504,
    outstanding504,
} from "../anon504_run.js";
import { acquire504, write504, writer504 } from "../anon504_lock.js";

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
    if (!force && cur?.session === session && cur?.chain === chain && cur.status !== "error" && !cur.stale) return;
    if (cur?.session !== session || cur?.chain !== chain) reset();
    const g = ++gen;
    const keep = cur;
    cur = { session, chain, status: keep?.view ? "refreshing" : "loading", keys: keep?.keys ?? null, view: keep?.view ?? null,
        error: "", progress: "", conn: keep?.conn ?? null, job: keep?.job ?? null, gen: g,
        // v50.4: a balance that failed to refresh stays hidden until a new scan succeeds (not only while "stale").
        stale: !!keep?.stale, notice: keep?.notice ?? "", writer: keep?.writer ?? false, writerReason: keep?.writerReason ?? "" };
    emit();
    const ok = () => live(session, chain, g);
    try {
        if (!wasmAvailable50()) { set({ status: "nowasm" }); return; }
        if (!cur.conn) connection50().then(c => { if (cur?.session === session && cur?.chain === chain) set({ conn: c }); });
        const readAt = Date.now();
        const head = await liveHead37(chain, session, ok);
        if (!ok()) return;
        if (!supportedFormat(head.shielded?.format)) { set({ status: "off" }); return; }
        let keys = cur.keys;
        if (!keys) {
            keys = await keys50(session.secrets, chain.paymentNetworkDomain);
            if (!ok()) { dispose50(keys); return; }
            set({ keys });
        }
        // v50.4 (fourth review): the full pool after a finalized head read is the only source for kept records (no
        // request about a particular nullifier is made while the account is refreshed).
        const view = await scan504(chain, keys, (n, total) => { if (ok()) set({ progress: `${n} из ${total}` }); }, { ...head, readAt });
        if (!ok()) return;
        await load504();
        if (!ok()) return;
        // Kept operations are matched with the chain by the one writer tab only (v50.4): included ones are done,
        // expired ones archived. The job of the Send screen follows what the chain shows.
        const lock = await acquire504();
        if (!ok()) return;
        let r = { done: [], expired: [] };
        if (lock.held) {
            const got = await write504(() => reconcile504(scope504(keys), view, { chain }), { wait: false }).catch(() => null);
            if (got && !got.skipped) r = got;
        }
        if (!ok()) return;
        set({ status: "ready", stale: false, view, progress: "", at: Date.now(), writer: lock.held, writerReason: lock.reason ?? "",
            job: settleJob504(cur.job, view, r.expired.map(p => p.op.nf[0])), notice: notice504(r, cur.notice) });
    } catch (e) {
        // A failed scan never shows an older balance as current: the view is kept only as stale and kept
        // operations still exclude their parts (usable504).
        if (ok()) set({ status: cur.view ? "stale" : "error", stale: !!cur.view, error: e?.message ?? "Анонимный баланс не проверен.", progress: "" });
    }
}

/** One line on the main screen about kept operations that the chain has now settled (also after a restart). */
export function notice504(r, before = "") {
    const late = r.done.filter(p => p.kind !== "shield" && (p.sent || p.legacy));
    const gone = r.expired.filter(p => p.kind !== "shield");
    if (late.length) return `Отправленная ранее анонимная операция выполнена: блок ${late.map(p => p.height).join(", ")}.`;
    if (gone.length) return "Отправленная ранее анонимная операция не была включена в блок и истекла: она больше не будет отправлена.";
    return before;
}

/** Replaces the view after an operation of this session (the executor or the Shielded screen scanned and reconciled). */
export function setAnonView504(view, r = null) {
    if (cur && view && getAppState().session === cur.session)
        set({ view, status: "ready", stale: false, job: settleJob504(cur.job, view, (r?.expired ?? []).map(p => p.op.nf[0]), undefined,
            (r?.conflicts ?? []).map(p => p.op.nf[0])), ...(r ? { notice: notice504(r, cur.notice) } : {}) });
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
    // v50.4 (fourth review): a job whose outcome is unknown is never replaced (it holds the operation a later scan settles).
    if (!terminal504(cur.job)) throw Object.assign(new Error("Результат предыдущего анонимного перевода ещё неизвестен. Чтобы не " +
        "заплатить дважды, новый перевод недоступен, пока он не прояснится: нажмите «Обновить счёт» позже."), { outcome: "not-sent" });
    const pay = confirmedFunding504(params);
    const job = { running: true, id: Date.now(), text: "Начинаем…", step: 0, of: params.plan.steps.length, plan: params.plan, to: params.to,
        depositSent: false, topUpDone: false, heights: [], await: null };
    set({ job });
    const mine = () => cur?.job?.id === job.id && cur.session === session && cur.chain === chain &&
        getAppState().session === session && !session.locked;
    try {
        const r = await write504(() => run504({ ...params, pay, chain, keys: cur.keys, view: cur.view,
            stillCurrent: () => mine() && (params.stillCurrent?.() ?? true),
            onDeposit: () => { if (mine()) set({ job: { ...cur.job, depositSent: true } }); },
            // the operation whose outcome a later scan settles, if the answer is lost (settleJob504)
            onSent: ({ step, kind, op }) => { if (mine()) set({ job: { ...cur.job, await: { step, kind, op: { nf: op.nf, cm: op.cm } } } }); },
            onStepDone: ({ kind, height }) => { if (mine()) set({ job: { ...cur.job, await: null, heights: [...cur.job.heights, height],
                topUpDone: cur.job.topUpDone || kind === "shield" } }); },
            onProgress: p => { if (mine()) set({ job: { ...cur.job, text: p.text, step: p.step, of: p.of } }); } }));
        if (mine()) set({ view: r.view, status: "ready", stale: false, job: { ...cur.job, running: false, text: "", outcome: "done",
            done: { heights: r.heights, at: Date.now() } } });
        return r;
    } catch (e) {
        if (mine()) set({ ...(e?.view ? { view: e.view } : {}), ...(e?.stale ? { status: "stale", stale: true } : {}),
            job: { ...cur.job, running: false, text: "", outcome: e?.outcome ?? "unknown", error: e?.message ?? String(e) } });
        if (cur?.session === session && !e?.stale) loadAnon504({ force: true });
        throw e;
    }
}

/**
 * Forgets the finished job after the screen showed its result. A job whose outcome is unknown is kept until a scan
 * settles it (it holds the operation that a later scan matches).
 */
export function clearJob504() {
    if (cur?.job && terminal504(cur.job)) set({ job: null });
}

/** Snapshot for a screen: status, spendable view (kept operations excluded), fee, address, kept count. */
export function anonSnapshot504(s = cur) {
    if (!s) return { status: enabled() ? "idle" : "off" };
    const scope = s.keys ? scope504(s.keys) : null;
    const kept = scope ? pending504(scope) : [];
    const view = s.view ? usable504(s.view, scope ? reserved504(scope) : null) : null;
    // A balance whose refresh failed is hidden until a later scan succeeds, also while that scan runs (v50.4).
    const stale = !!s.stale || s.status === "stale";
    return { status: stale && s.status !== "error" ? "stale" : s.status, error: s.error, progress: s.progress, conn: s.conn, keys: s.keys,
        address: s.keys?.address ?? null, view: stale ? null : view, balance: stale ? null : view?.balance ?? null,
        fee: view ? fee50(view.state) : null, kept: kept.length, unresolved: scope ? unresolved504(scope, s.view).length : 0,
        guard: scope ? guard504(scope, s.view) : null, outstanding: scope ? outstanding504(scope).length : 0,
        writer: !!s.writer && writer504(), writerReason: s.writerReason ?? "",
        notice: s.notice ?? "", job: s.job ?? null };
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
