// Testnet D v50.4: one writer of the anonymous state per browser profile.
// The kept operations, their deposit reservations and the exit list live in storage shared by all tabs. Only the
// tab that holds the exclusive Web Lock "logos-anon504" may change them; inside that tab one queue runs every change
// in turn. Another tab (of any wallet) shows the balance but sends nothing. A browser without Web Locks refuses
// anonymous operations instead of racing.
const NAME = "logos-anon504";
let writer = null;          // { held: true } once this tab holds the lock
let pending = null;         // the acquisition in progress
let queue = Promise.resolve();
let busy = 0;

export const OTHER_TAB504 = "Анонимные операции уже открыты в другой вкладке этого браузера. Закройте её или продолжайте там.";
export const NO_LOCKS504 = "Браузер не поддерживает блокировку между вкладками (Web Locks): анонимные операции в нём недоступны.";

/**
 * Takes the lock for this tab and keeps it until the page closes. Resolves { held: true } or { held: false, reason }.
 * locks: the LockManager (navigator.locks); tests pass their own.
 */
export function acquire504({ locks = globalThis.navigator?.locks } = {}) {
    if (writer) return Promise.resolve(writer);
    if (pending) return pending;
    if (!locks?.request) return Promise.resolve({ held: false, reason: NO_LOCKS504 });
    pending = new Promise(resolve => {
        locks.request(NAME, { mode: "exclusive", ifAvailable: true }, lock => {
            if (!lock) { pending = null; resolve({ held: false, reason: OTHER_TAB504 }); return undefined; }
            writer = { held: true };
            resolve(writer);
            return new Promise(() => {});   // held for the life of the page
        }).catch(() => { pending = null; resolve({ held: false, reason: NO_LOCKS504 }); });
    });
    return pending;
}

/** True when this tab is the writer. */
export const writer504 = () => !!writer?.held;

/**
 * Runs fn as the only writer: throws (nothing done) when this tab is not the writer; with wait=false it also refuses
 * while another change of this tab is running (a scan does not wait minutes for a payment to finish).
 */
export async function write504(fn, { wait = true } = {}) {
    if (!writer504()) throw Object.assign(new Error(OTHER_TAB504), { outcome: "not-sent" });
    if (!wait && busy) return { skipped: true };
    busy++;
    const run = queue.then(fn, fn);
    queue = run.catch(() => {}).finally(() => { busy--; });
    return run;
}

/** Tests only: forget the lock of this module instance. */
export function reset504() { writer = null; pending = null; queue = Promise.resolve(); busy = 0; }
