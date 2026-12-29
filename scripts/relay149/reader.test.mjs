import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { isMainThread, parentPort, Worker } from "node:worker_threads";
import { scheduledReader } from "../../src/messenger/scheduled_poll.js";

const scope = {owner:"synthetic", audience:"https://relay.invalid"};
function reader(poll) {
    return scheduledReader({...scope, signal:new AbortController().signal,
        active:()=>true, refresh:async()=>{}}, poll);
}

if (!isMainThread) {
    let tab;
    parentPort.on("message", async command => {
        if (command === "open") tab = reader(async () => ({polled:true}));
        if (command === "stop") await tab.stop();
        parentPort.postMessage(command === "tick" ? await tab.tick() : "ready");
    });
} else {
    test("two cold workers elect one reader, skip offset ticks and hand off", {timeout:15000}, async t => {
        const tabs = Array.from({length:2}, () => {
            const worker = new Worker(new URL(import.meta.url));
            t.after(() => worker.terminate());
            return async command => {
                if (command === "terminate") return worker.terminate();
                const reply = once(worker, "message");
                worker.postMessage(command);
                return (await reply)[0];
            };
        });
        for (let i=0; i<10; i++) {
            await Promise.all(tabs.map(tab => tab("open")));
            const results = await Promise.all(tabs.map(tab => tab("tick")));
            assert.equal(results.filter(r => r.polled).length, 1);
            const winner = results.findIndex(r => r.polled);
            const follower = tabs[1-winner];
            assert.deepEqual(results[1-winner], {skipped:true});
            assert.deepEqual(await follower("tick"), {skipped:true});
            // The final winner disappears without running wallet cleanup.
            await tabs[winner](i === 9 ? "terminate" : "stop");
            assert.deepEqual(await follower("tick"), {polled:true});
            await follower("stop");
        }
    });

    test("the election ends before I/O, stop drains the current poll before handoff", {timeout:5000}, async () => {
        const entered = Promise.withResolvers(), response = Promise.withResolvers();
        const first = reader(async current => {
            entered.resolve();
            await response.promise;
            return current();
        });
        const second = reader(async () => "delivered");
        const poll = first.tick();
        try {
            await entered.promise;
            assert.deepEqual(await first.tick(), {skipped:true});
            const stopping = first.stop();
            assert.deepEqual(await second.tick(), {skipped:true});
            response.resolve();
            assert.equal(await poll, false);
            await stopping;
            assert.equal(await second.tick(), "delivered");
        } finally {
            response.resolve();
            await Promise.all([first.stop(), second.stop()]);
        }
    });
}
