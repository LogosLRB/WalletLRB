// The app timer and the active messenger screen share one reader in this
// tab. Other tabs can refresh their local view without polling the relay.
import { createPollReader, getEndpoint, ingestPushedFrame, createMessengerWs } from "./index.js";

const services = new WeakMap();

export async function pollOnceShared(session, chain) {
    const service = services.get(session);
    if (service && service.chain === chain) return service.tick();
    const reader = createPollReader(session, chain, {flush:true});
    try { return await reader.tick(); }
    finally { await reader.stop(); }
}

export function createMessengerPollService({session, chain, onResult} = {}) {
    let stopped = false, started = false, timer = null, reader, draining;
    let ws = null, wsAlive = false, reopenAt = 0;
    const service = {chain, tick};

    function emit(result) {
        if (!stopped && !session.locked) {
            try { onResult?.(result); } catch {}
        }
    }

    // Only the elected tab can open the legacy push transport. Rotating
    // directories require signed HTTP and never use the legacy WS auth.
    function openWs() {
        if (chain?.requireFreshChatKeys || ws || Date.now() < reopenAt) return;
        const current = () => ws === socket && !session.locked && reader.endpoint === getEndpoint();
        const socket = createMessengerWs({
            session,
            onFrame: async frame => {
                if (!current()) return;
                await ingestPushedFrame(session, frame, (id, ep, token) => {
                    if (current()) socket.ack(id, ep, token);
                }, current);
                if (current()) emit({source:"ws", decoded:1, failed:0});
            },
            onReady: () => {
                if (ws !== socket) return;
                wsAlive = true;
                emit({source:"ws", event:"ready"});
            },
            onClose: ({reason, code}) => {
                if (ws !== socket) return;
                ws = null;
                wsAlive = false;
                reopenAt = reason === "balance_gate" ? Infinity : Date.now() + 60_000;
                emit({source:"ws", event:reason === "balance_gate" ? reason : "closed", reason, code});
            },
        });
        ws = socket;
        socket.start();
    }

    function retire() {
        if (!reader) return draining;
        ws?.stop();
        ws = null;
        wsAlive = false;
        reopenAt = 0;
        reader.signal.removeEventListener("abort", stop);
        draining = reader.stop();
        reader = null;
        return draining;
    }

    function stop() {
        stopped = true;
        if (services.get(session) === service) services.delete(session);
        clearTimeout(timer);
        return retire();
    }

    async function tick() {
        if (stopped || session?.locked || !session?.secrets) {
            await stop();
            return {skipped:true};
        }
        if (reader && reader.endpoint !== getEndpoint()) await retire();
        if (stopped) return {skipped:true};
        if (!reader) {
            reader = createPollReader(session, chain, {flush:true, onOwned:openWs});
            reader.signal.addEventListener("abort", stop, {once:true});
        }
        const current = reader;
        try {
            const result = await current.tick();
            if (reader === current && current.endpoint !== getEndpoint()) await retire();
            return result;
        }
        catch (error) {
            if (reader === current) await retire();
            throw error;
        }
    }

    async function run(source) {
        try { emit({source, ...await tick()}); }
        catch { /* Retry on the next timer after a transient failure. */ }
        if (stopped) return;
        const delay = wsAlive ? 60_000 : 20_000 + Math.floor(Math.random() * 20_000);
        timer = setTimeout(() => run("poll"), delay);
    }

    return {
        start() {
            if (started || stopped) return;
            started = true;
            services.set(session, service);
            void run("poll-first");
        },
        stop,
        isWsAlive() { return wsAlive; },
    };
}
