// LRB50 candidate, Testnet D only, synthetic value. Shielded notes ("скрытые платежи").
// Proofs: Plonky3 uni-stark with hiding FRI (zero knowledge), Poseidon2/KoalaBear, 128 bits proven
// soundness; the prover is the node's own statement code compiled to WebAssembly (no imports).
// Note encryption: X25519 + ML-KEM-768 -> HKDF-SHA-512 -> AES-256-GCM, the combiner of stealth27.
// Spent notes are found from the nullifiers published with every leaf: the wallet never asks the
// node about one particular note, and downloads every leaf of the pool.
import { hkdf } from "@noble/hashes/hkdf";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import * as x from "./crypto/x25519.js";
import * as kem from "./crypto/ml_kem.js";
import * as aead from "./crypto/aes_gcm.js";
import { WASM_SHA256 } from "./shielded50_pin.js";

// FEE50 is the fee the bundled prover (shielded50.wasm, pinned) builds into every operation. The network's
// current fee is the `fee` field of the shielded state (fee50): the wallet shows that one and builds only
// while both agree (buildable50), so a node release with another fee never receives an operation it refuses.
export const FEE50 = 783, ENC50 = 1228, PAGE50 = 89, MAX50 = 2 ** 48 - 1;
/** Upper bound for a fee announced by the network (1 LGN); anything else is not a valid state. */
export const MAX_FEE50 = 1_000_000;
export const PREFIX50 = "lrbz50.";
const P = 0x7f000001;
const ADDR_LEN = 32 + 32 + 1184 + 4, HEADER = 32 + 1088 + 12, PLAIN = 80, MEMO = 39;
const text = s => new TextEncoder().encode(s);
const label = s => text("LOGOS/TESTNET/D/SHIELDED/50/v1/" + s + "\0");
const fail = m => { throw new Error(m); };
const need = (ok, m = "Проверьте сеть, адрес и сумму.") => { if (!ok) fail(m); };
const hex32 = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
export const b64 = b => { let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };
export const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const amount = v => Number.isSafeInteger(v) && v >= 0 && v <= MAX50;
const lgn50 = micro => (micro / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "").replace(".", ",") + " LGN";
/** The fee per shielded operation announced in the network's shielded state, or null when it is not valid. */
export function fee50(state) {
    const f = state?.fee;
    return Number.isSafeInteger(f) && f > 0 && f <= MAX_FEE50 ? f : null;
}
/** null when this wallet can build operations for the view's fee, else the reason in plain words. */
export function buildable50(view) {
    const f = fee50(view?.state ?? view);
    if (f === null) return "Сеть не сообщила комиссию анонимных операций. Обновите страницу и повторите.";
    return f === FEE50 ? null : `Сеть изменила комиссию анонимной операции на ${lgn50(f)}, а эта версия кошелька ` +
        `строит операции с комиссией ${lgn50(FEE50)}. Анонимный баланс виден, но отправка недоступна до обновления кошелька.`;
}
const fee = view => { const why = buildable50(view); if (why) fail(why); return view.fee ?? fee50(view.state); };
/** 8 uniformly random canonical KoalaBear limbs, little-endian u32 each. */
export function randomDigest50() {
    const out = new Uint8Array(32), dv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) {
        let v;
        do { v = crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff; } while (v >= P);
        dv.setUint32(4 * i, v, true);
    }
    return bytesToHex(out);
}
function canonical(hexDigest) {
    const b = hexToBytes(hexDigest), dv = new DataView(b.buffer, b.byteOffset);
    for (let i = 0; i < 8; i++) if (dv.getUint32(4 * i, true) >= P) return false;
    return true;
}

// ── WebAssembly core (same code as the node's verifier) ──
const WASM_URL = new URL("./shielded50.wasm", import.meta.url);
async function wasmBytes50() {
    if (WASM_URL.protocol === "file:") { // unit tests under node only
        const fs = "node:fs/promises";
        return new Uint8Array(await (await import(/* @vite-ignore */ fs)).readFile(WASM_URL));
    }
    const r = await fetch(WASM_URL, { mode: "same-origin", credentials: "omit", redirect: "error", cache: "force-cache" });
    need(r.ok, "Модуль доказательств недоступен. Повторите позже.");
    return new Uint8Array(await r.arrayBuffer());
}
let module50 = null, inst50 = null;
async function core() {
    if (inst50) return inst50;
    if (!module50) {
        const bytes = await wasmBytes50();
        need(bytesToHex(sha256(bytes)) === WASM_SHA256, "Модуль доказательств повреждён.");
        module50 = await WebAssembly.compile(bytes);
    }
    inst50 = (await WebAssembly.instantiate(module50, {})).exports;
    return inst50;
}
export async function call50(f, obj) {
    const w = await core(), input = text(JSON.stringify(obj));
    const p = w.alloc(input.length);
    new Uint8Array(w.memory.buffer, p, input.length).set(input);
    let code;
    try { code = w.call(f, p, input.length); }
    catch (e) { inst50 = null; throw new Error("Модуль доказательств остановлен: " + (e?.message ?? e)); }
    const out = JSON.parse(new TextDecoder().decode(new Uint8Array(w.memory.buffer, w.out_ptr(), w.out_len()).slice()));
    w.release(p, input.length);
    if (code !== 0) throw new Error(out?.error || "Ошибка модуля доказательств.");
    return out;
}

// ── keys and address ──
const checksum = body => sha256(concatBytes(label("address"), body)).slice(0, 4);
/** Deterministic shielded keys of a wallet root for one network. Call dispose50 when done. */
export async function keys50(root, domain) {
    need(root?.ed25519Seed?.length === 32 && root?.mlDsaSk instanceof Uint8Array && hex32(domain));
    const salt = hexToBytes(domain);
    const seed = hkdf(sha512, root.ed25519Seed, salt, label("spending"), 32);
    const xs = hkdf(sha512, root.ed25519Seed, salt, label("x25519"), 32);
    const ks = hkdf(sha512, root.mlDsaSk, salt, label("ml-kem-768"), 64);
    try {
        const { sk, apk } = await call50(1, { seed: bytesToHex(seed) });
        const xpk = x.publicKeyFromSecret(xs), pair = kem.keygen(ks);
        const body = concatBytes(hexToBytes(apk), xpk, pair.publicKey);
        return { sk, apk, xs, dk: pair.secretKey, domain, address: PREFIX50 + b64(concatBytes(body, checksum(body))) };
    } catch (e) { xs.fill(0); throw e; }
    finally { seed.fill(0); ks.fill(0); }
}
export function dispose50(k) {
    k?.xs?.fill(0); k?.dk?.fill(0);
    if (k) k.sk = "";
}
export function parseAddress50(a) {
    need(typeof a === "string" && a.startsWith(PREFIX50) && a.length === PREFIX50.length + 4 * Math.ceil(ADDR_LEN / 3),
        "Это не скрытый адрес lrbz50.");
    let raw;
    try { raw = unb64(a.slice(PREFIX50.length)); } catch { fail("Скрытый адрес повреждён."); }
    need(raw.length === ADDR_LEN && PREFIX50 + b64(raw) === a, "Скрытый адрес повреждён.");
    const body = raw.subarray(0, ADDR_LEN - 4);
    need(bytesToHex(checksum(body)) === bytesToHex(raw.subarray(ADDR_LEN - 4)), "Контрольная сумма скрытого адреса не сходится.");
    const apk = bytesToHex(body.subarray(0, 32));
    need(canonical(apk), "Скрытый адрес повреждён.");
    return { apk, xpk: body.slice(32, 64), ek: body.slice(64) };
}

// ── note encryption ──
async function noteKey(ss, dh, ad) {
    const c = concatBytes(ss, dh);
    let k;
    try {
        k = hkdf(sha512, c, sha256(ad), label("note-key/X25519+ML-KEM-768/AES-256-GCM"), 32);
        return await aead.importKey(k);
    } finally { c.fill(0); k?.fill(0); }
}
function plaintext(value, rcm, memo) {
    const b = new Uint8Array(PLAIN), m = text(memo ?? "");
    need(amount(value) && canonical(rcm) && m.length <= MEMO, "Комментарий не длиннее 39 байт.");
    b[0] = 1;
    new DataView(b.buffer).setBigUint64(1, BigInt(value), true);
    b.set(hexToBytes(rcm), 9);
    b.set(m, 41);
    return b;
}
export async function seal50(address, value, rcm, cm, domain, memo = "") {
    const { xpk, ek } = parseAddress50(address);
    need(hex32(cm) && hex32(domain));
    const eph = x.keygen();
    let dh, ss;
    try {
        dh = x.sharedSecret(eph.secretKey, xpk);
        const r = kem.encapsulate(ek);
        ss = r.sharedSecret;
        const nonce = aead.generateNonce();
        const header = concatBytes(eph.publicKey, r.cipherText, nonce);
        const ad = concatBytes(label("note"), hexToBytes(domain), hexToBytes(cm), header);
        const ct = await aead.seal(await noteKey(ss, dh, ad), nonce, plaintext(value, rcm, memo), ad);
        const out = concatBytes(header, ct);
        need(out.length === ENC50);
        return b64(out);
    } finally { eph.secretKey.fill(0); dh?.fill(0); ss?.fill(0); }
}
export async function open50(k, enc, cm, domain) {
    let raw;
    try { raw = unb64(enc); } catch { return null; }
    if (raw.length !== ENC50 || !hex32(cm)) return null;
    const header = raw.subarray(0, HEADER);
    const ad = concatBytes(label("note"), hexToBytes(domain), hexToBytes(cm), header);
    let dh, ss, pt;
    try {
        dh = x.sharedSecret(k.xs, raw.subarray(0, 32));
        ss = kem.decapsulate(raw.subarray(32, 1120), k.dk);
        pt = await aead.open(await noteKey(ss, dh, ad), raw.subarray(1120, HEADER), raw.subarray(HEADER), ad);
    } catch { return null; }
    finally { dh?.fill(0); ss?.fill(0); }
    if (pt.length !== PLAIN || pt[0] !== 1) return null;
    const v = new DataView(pt.buffer, pt.byteOffset).getBigUint64(1, true);
    if (v > BigInt(MAX50)) return null;
    const rcm = bytesToHex(pt.subarray(9, 41));
    const end = pt.subarray(41).indexOf(0);
    let memo = "";
    try { memo = new TextDecoder("utf-8", { fatal: true }).decode(pt.subarray(41, end < 0 ? PLAIN : 41 + end)); } catch { memo = ""; }
    return { value: Number(v), rcm, memo };
}

// ── chain view ──
/** Download every leaf, check the tree against the node's root, find own notes. */
export async function scan50(chain, k, onProgress) {
    const st = await chain.shieldedState();
    need(st?.enabled === true && Number.isSafeInteger(st.count) && st.count >= 0 && hex32(st.root) && fee50(st) !== null,
        "Скрытые платежи в этой сети не включены.");
    const leaves = [];
    while (leaves.length < st.count) {
        const page = await chain.shieldedLeaves(leaves.length, PAGE50);
        need(Array.isArray(page?.leaves) && page.leaves.length > 0, "Узел вернул неполный список нот.");
        for (const l of page.leaves) {
            if (leaves.length >= st.count) break;
            need(l?.index === leaves.length && hex32(l.cm) && Array.isArray(l.nf) && l.nf.length === 2 &&
                l.nf.every(hex32) && (l.j === 0 || l.j === 1) && typeof l.enc === "string" && Number.isSafeInteger(l.height),
                "Узел вернул повреждённую ноту.");
            leaves.push(l);
        }
        onProgress?.(leaves.length, st.count);
    }
    const cms = leaves.map(l => l.cm);
    const { root } = await call50(5, { leaves: cms });
    need(root === st.root, "Дерево нот не совпало с корнем узла. Повторите позже.");
    const spent = new Set(leaves.flatMap(l => l.nf));
    // v50.4: every included operation by its first nullifier (both nullifiers, both commitments, height), so that a
    // kept operation can be matched with what the chain actually included (status50), from the same full download.
    // Only the commitments are covered by the root: an operation counts only as a complete consistent pair (two
    // adjacent leaves, positions 0 and 1, the same two nullifiers and the same height). Nullifiers of anything else
    // are "suspect": status50 never draws a conclusion from them.
    const groups = new Map();
    for (const l of leaves) {
        const key = l.nf[0] + l.nf[1];
        groups.set(key, [...(groups.get(key) ?? []), l]);
    }
    const ops = new Map(), suspect = new Set();
    for (const g of groups.values()) {
        const [a, b] = g;
        const ok = g.length === 2 && a.j === 0 && b.j === 1 && b.index === a.index + 1 && a.height === b.height &&
            a.nf[0] !== a.nf[1] && !ops.has(a.nf[0]);
        if (ok) ops.set(a.nf[0], { nf: [a.nf[0], a.nf[1]], cm: [a.cm, b.cm], height: a.height });
        else for (const l of g) { suspect.add(l.nf[0]); suspect.add(l.nf[1]); }
    }
    const notes = [];
    for (const l of leaves) {
        const n = await open50(k, l.enc, l.cm, k.domain);
        if (!n) continue;
        const c = await call50(2, { sk: k.sk, value: n.value, rcm: n.rcm, nf: l.nf, j: l.j, cm: l.cm });
        if (!c.ok) continue;
        notes.push({ index: l.index, value: n.value, rcm: n.rcm, memo: n.memo, rho: c.rho, nf: c.nf, cm: l.cm, height: l.height, spent: spent.has(c.nf) });
    }
    const balance = notes.filter(n => !n.spent).reduce((a, n) => a + n.value, 0);
    return { root, count: st.count, leaves: cms, notes, balance, state: st, fee: fee50(st), ops, nullifiers: spent, suspect };
}

// ── operations ──
const dummy = () => ({ sk: randomDigest50(), value: 0, rho: randomDigest50(), rcm: randomDigest50(), index: null });
const spendOf = (k, n) => ({ sk: k.sk, value: n.value, rho: n.rho, rcm: n.rcm, index: n.index });
/** Up to two unspent notes covering `total`; the smallest sufficient single note first. */
export function selectNotes50(notes, total) {
    const free = notes.filter(n => !n.spent && n.value > 0).sort((a, b) => b.value - a.value);
    const one = free.filter(n => n.value >= total).sort((a, b) => a.value - b.value)[0];
    if (one) return [one];
    if (free.length >= 2 && free[0].value + free[1].value >= total) return [free[0], free[1]];
    return null;
}
async function build(k, view, ins, outs, pubIn, pubOut, recipient) {
    const o = outs.map(t => ({ ...t, apk: parseAddress50(t.address).apk, rcm: randomDigest50() }));
    const wireOuts = o.map(({ apk, value, rcm }) => ({ apk, value, rcm }));
    const plan = await call50(3, { spends: ins, outs: wireOuts });
    const enc = [];
    for (let j = 0; j < 2; j++) enc.push(await seal50(o[j].address, o[j].value, o[j].rcm, plan.cm[j], k.domain, o[j].memo));
    const seed = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
    const built = await call50(4, { network: k.domain, leaves: view.leaves, root: view.root, spends: ins, outs: wireOuts,
        pub_in: pubIn, pub_out: pubOut, recipient, enc, seed });
    need(built?.op?.fee === (view.fee ?? fee50(view.state)), "Комиссия операции не совпала с комиссией сети. Операция не отправлена.");
    return built;
}
/** Shield: build and let the node verify the operation BEFORE any value moves. */
export async function prepareShield50(k, view, value) {
    const f = fee(view);
    need(amount(value) && value > f, `Сумма должна быть больше комиссии ${lgn50(f)}.`);
    return build(k, view, [dummy(), dummy()], [{ address: k.address, value: value - f }, { address: k.address, value: 0 }], value, 0, null);
}
export async function prepareTransfer50(k, view, notes, to, value, memo = "") {
    parseAddress50(to);
    const f = fee(view);
    need(amount(value) && value > 0, "Укажите сумму.");
    const ins = selectNotes50(notes, value + f);
    need(ins, "Не хватает анонимных средств в одной-двух частях баланса. Сначала объедините их.");
    const total = ins.reduce((a, n) => a + n.value, 0);
    return build(k, view, [spendOf(k, ins[0]), ins[1] ? spendOf(k, ins[1]) : dummy()],
        [{ address: to, value, memo }, { address: k.address, value: total - value - f }], 0, 0, null);
}
export async function prepareMerge50(k, view, notes) {
    const f = fee(view);
    const free = notes.filter(n => !n.spent && n.value > 0).sort((a, b) => b.value - a.value);
    need(free.length >= 2 && free[0].value + free[1].value > f, "Объединять нечего.");
    return build(k, view, [spendOf(k, free[0]), spendOf(k, free[1])],
        [{ address: k.address, value: free[0].value + free[1].value - f }, { address: k.address, value: 0 }], 0, 0, null);
}
export async function prepareUnshield50(k, view, notes, rid, value) {
    need(typeof rid === "string" && rid.startsWith("lrbpq2_"), "Вывод возможен только на адрес lrbpq2.");
    const f = fee(view);
    need(amount(value) && value > 0, "Укажите сумму.");
    const ins = selectNotes50(notes, value + f);
    need(ins, "Не хватает анонимных средств в одной-двух частях баланса. Сначала объедините их.");
    const total = ins.reduce((a, n) => a + n.value, 0);
    return build(k, view, [spendOf(k, ins[0]), ins[1] ? spendOf(k, ins[1]) : dummy()],
        [{ address: k.address, value: total - value - f }, { address: k.address, value: 0 }], 0, value, rid);
}
/** Submit to the node. Returns the node's answer; a known spend counts as done. */
export async function submit50(chain, built) {
    let r;
    try {
        r = await chain.shieldedSubmit(built.op);
    } catch (e) {
        if (e?.status === 409 && e.body?.status === "spent") return { status: "spent", height: e.body.height };
        const reason = e?.body?.reason ?? e?.body?.status ?? e?.message;
        // v50.4: a 400/422 answer is the node's refusal (never included); anything else (no answer, 5xx) leaves the
        // outcome unknown: the operation may have been accepted.
        const refused = e?.status === 400 || e?.status === 422;
        const err = new Error(refused ? "Узел не принял операцию: " + reason : "Ответ узла не получен: " + reason);
        err.outcome = refused ? "rejected" : "unknown";
        throw err;
    }
    if (!(r?.status === "queued" && (built.deposit ?? null) === (r.deposit ?? null))) {
        const err = new Error("Узел ответил неожиданно.");
        err.outcome = "unknown";
        throw err;
    }
    return r;
}

/**
 * v50.4: where a kept operation stands in a scanned view.
 * "included": the tree holds this operation's own two commitments under its two nullifiers (the proof binds them to
 * its public fields, so no other operation can carry them); "conflict": one of its nullifiers was spent by a
 * different operation (it can never be included); "absent": not in the chain yet.
 */
export function status50(view, op) {
    const o = view?.ops?.get(op.nf[0]);
    if (o && o.nf[1] === op.nf[1] && o.cm[0] === op.cm[0] && o.cm[1] === op.cm[1] &&
        !view.suspect?.has(op.nf[0]) && !view.suspect?.has(op.nf[1])) return { state: "included", height: o.height };
    // v50.4 (third review): a nullifier spent by anything else is never declared a conflict (the pairing comes from
    // the node, not from the root): the outcome stays unknown and nothing is released.
    if (view?.nullifiers?.has(op.nf[0]) || view?.nullifiers?.has(op.nf[1])) return { state: "unknown" };
    return { state: "absent" };
}
/** Wait until both nullifiers of the operation are published (re-submitting while queued). */
export async function settle50(chain, built, { stillCurrent = () => true, timeoutMs = 20 * 60 * 1000, everyMs = 8000, onResubmit = () => {} } = {}) {
    const start = Date.now();
    // The caller has just submitted; repeat only if the operation is still unpublished 2 minutes later.
    let last = start;
    while (Date.now() - start < timeoutMs) {
        need(stillCurrent(), "Сеанс изменился.");
        const s = await chain.shieldedNullifier(built.op.nf[0]);
        if (Number.isSafeInteger(s?.spent)) return s.spent;
        if (Date.now() - last > 120_000) {
            last = Date.now();
            // v50.4: the wallet may have been locked while the nullifier was being read.
            need(stillCurrent(), "Сеанс изменился.");
            onResubmit();   // every submission restarts the expiry clock of the kept record
            await submit50(chain, built).catch(() => {});
        }
        await new Promise(r => setTimeout(r, everyMs));
    }
    fail("Операция ещё не включена в блок. Проверьте позже: она останется в списке ожидания.");
}

// ── pending operations (public data only) ──
const KEY = "logos-shielded50-pending";
export function pending50(domain) {
    try { return (JSON.parse(localStorage.getItem(KEY) || "[]")).filter(p => p?.domain === domain && p?.op?.nf); } catch { return []; }
}
export const KEEP50 = 6;
export function remember50(domain, built, extra = {}) {
    const list = pending50(domain).filter(p => p.op.nf[0] !== built.op.nf[0]);
    // v50.4: kept operations are never evicted (they guard against paying twice): no new one when the device is full.
    need(list.length < KEEP50, `На этом устройстве уже ${KEEP50} неподтверждённых анонимных операций. ` +
        "Новые операции будут доступны, когда они подтвердятся или истекут.");
    list.push({ domain, op: built.op, deposit: built.deposit ?? null, kind: built.kind, at: Date.now(), v: 504, ...extra });
    // v50.4: records of other wallets and networks (other scopes) are kept as they are.
    let others = [];
    try { others = JSON.parse(localStorage.getItem(KEY) || "[]").filter(p => p?.domain !== domain); } catch { others = []; }
    // An operation is ~200 KB. Throws when the device cannot keep it: no value may move then.
    localStorage.setItem(KEY, JSON.stringify([...others, ...list]));
    need(pending50(domain).some(p => p.op.nf[0] === built.op.nf[0]), "Не удалось сохранить операцию на устройстве.");
}
/** v50.4: records what happened to a kept operation (sent: submitted to the node; depositTx: deposit payment dispatched). */
export function mark50(domain, nf, patch) {
    let all = [];
    try { all = JSON.parse(localStorage.getItem(KEY) || "[]"); } catch { all = []; }
    localStorage.setItem(KEY, JSON.stringify(all.map(p => p?.domain === domain && p?.op?.nf?.[0] === nf ? { ...p, ...patch } : p)));
}
/** v50.4: read-only copies of kept operations that expired (never included, never to be sent again). */
const ARCHIVE = "logos-shielded504-archive";
export function archived50(domain) {
    try { return JSON.parse(localStorage.getItem(ARCHIVE) || "[]").filter(a => a?.domain === domain); } catch { return []; }
}
export function archive50(domain, p, reason) {
    let all = [];
    try { all = JSON.parse(localStorage.getItem(ARCHIVE) || "[]"); } catch { all = []; }
    all.push({ domain, kind: p.kind, at: p.at, lastSubmitAt: p.lastSubmitAt ?? null, archivedAt: Date.now(), reason,
        nf: p.op.nf, cm: p.op.cm, pub_in: p.op.pub_in, pub_out: p.op.pub_out, recipient: p.op.recipient ?? null,
        deposit: p.deposit ?? null, dep: p.dep ?? null, legacy: !!p.legacy });
    localStorage.setItem(ARCHIVE, JSON.stringify(all.slice(-24)));
}
export function forget50(domain, nf) {
    let all = [];
    try { all = JSON.parse(localStorage.getItem(KEY) || "[]"); } catch { all = []; }
    localStorage.setItem(KEY, JSON.stringify(all.filter(p => !(p?.domain === domain && p?.op?.nf?.[0] === nf))));
}
