import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

const immediate = {mode:"exclusive", ifAvailable:true};
const skipped = () => ({skipped:true});

// A browser's shared snapshot must show one client holding all three
// exclusive locks. An incomplete or split grant cannot start a poll.
async function ownsReader(locks, name) {
    const {held} = await locks.query();
    const names = [name, name + ".claim", name + ".active"];
    const ours = held.filter(entry => names.includes(entry.name));
    const id = ours[0]?.clientId;
    return typeof id === "string" && id.length > 0 && ours.length === names.length &&
        names.every(key => ours.some(entry => entry.name === key &&
            entry.mode === "exclusive" && entry.clientId === id));
}

async function elect(name) {
    const locks = globalThis.navigator?.locks;
    if (typeof locks?.request !== "function" || (globalThis.document && typeof locks.query !== "function"))
        throw Error("Mailbox reader requires Web Locks");
    let release, ownership;
    const finished = new Promise(resolve => { release = resolve; });

    // Serialize the availability check, never the reader's lifetime. Wait
    // for .claim to be released before starting even the local refresh.
    const won = await locks.request(name + ".claim", () => new Promise((decide, reject) => {
        function hold(granted) {
            decide(!!granted);
            if (granted) return finished;
        }
        ownership = locks.request(name, immediate, async lock => {
            if (!lock) return hold(false);
            if (globalThis.document) {
                const verified = await locks.request(name + ".active", immediate,
                    active => active ? ownsReader(locks, name) : false);
                return hold(verified);
            }
            // Node workers see only local locks in query(). Retain the
            // second guard in case of overlapping cold-start grants.
            return locks.request(name + ".active", immediate, hold);
        });
        ownership.catch(reject);
    }));
    if (!won) {
        await ownership;
        return null;
    }
    return () => {
        release();
        return ownership;
    };
}

// Keep ownership between ticks. An offset timer must not rotate the
// current delivery tokens. Losing readers only retry on their next tick.
export function scheduledReader({owner, audience, signal, active, refresh}, poll) {
    const digest = sha256(new TextEncoder().encode(JSON.stringify([audience,owner])));
    const name = "logos.messenger.poll.v1." + bytesToHex(digest);
    let release, running, stopping;
    const current = () => !stopping && !signal.aborted && active();

    function stop() {
        signal.removeEventListener("abort", stop);
        // Keep ownership through any outstanding request, even on lock.
        stopping ??= Promise.resolve(running).catch(() => {}).then(() => release?.());
        return stopping;
    }
    signal.addEventListener("abort", stop, {once:true});

    async function cycle() {
        release ??= await elect(name);
        if (!current()) return skipped();
        await refresh();
        if (!release || !current()) return skipped();
        return poll(current);
    }

    async function tick() {
        if (!current()) {
            await stop();
            return skipped();
        }
        if (running) return skipped();
        running = cycle();
        try { return await running; }
        catch (error) {
            // A stale local directory or a failed refresh must not strand
            // the lock in a tab that cannot process the mailbox.
            await stop();
            throw error;
        }
        finally {
            running = null;
            if (!current()) await stop();
        }
    }
    return {tick, stop};
}
