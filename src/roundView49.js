// Optional, foreground-only verification of the already-displayed public heights.
// No address, wallet index, transaction selector or local match controls this schedule.
import { checkRound49 } from "./round49.js";
export { checkRound49, checkRoundRange49, checkBlockOrigin, checkLedgerReceipt, checkRegistrationReceipt } from "./round49.js";

async function readRound(height) {
    const response = await fetch("/api/round-proof/" + height, {
        method:"GET", mode:"same-origin", credentials:"omit", cache:"no-store",
        redirect:"error", referrerPolicy:"no-referrer", signal:AbortSignal.timeout(8000),
        headers:{Accept:"application/json"}
    });
    if (response.status !== 200 || !response.body ||
        !/^application\/json(?:;|$)/i.test(response.headers.get("content-type") || "") ||
        Number(response.headers.get("content-length")) > 2500000) {
        await response.body?.cancel().catch(() => {});
        return {status:response.status === 429 ? "limited" : "unavailable"};
    }
    const reader = response.body.getReader(), decoder = new TextDecoder("utf-8",{fatal:true});
    let text = "", size = 0;
    try {
        for (;;) {
            const {done,value} = await reader.read();
            if (done) return {record:JSON.parse(text + decoder.decode())};
            size += value.byteLength;
            if (size > 2500000) return {status:"invalid"};
            text += decoder.decode(value,{stream:true});
        }
    } catch { return {status:"invalid"}; }
    finally { await reader.cancel().catch(() => {}); }
}

export async function inspectRounds49(listed, current, onHeight = () => {}) {
    const invalid = {status:"invalid"}, stopped = {status:"stopped"};
    if (!Array.isArray(listed) || !listed.length || listed.length > 32 ||
        listed.some((b,i) => !Number.isSafeInteger(b?.height) || b.height < 1 ||
            b.height > 999999999999999 || b.height !== listed[0].height + i)) return invalid;
    let checkpoint, quorum = 4;
    for (const [i,b] of listed.entries()) {
        if (!current()) return stopped;
        if (i) await new Promise(resolve => setTimeout(resolve,550));
        if (!current()) return stopped;
        onHeight(b.height);
        let response;
        try { response = await readRound(b.height); }
        catch { return {status:"unavailable"}; }
        if (!current()) return stopped;
        if (response.status) return response;
        const {record} = response;
        const q = checkRound49(record,b.height,checkpoint);
        if (!q.verified || !q.certifiedRound || !q.proposerDual || q.quorum < 3 ||
            q.block !== b.hash || q.checkpoint.timestamp_ms !== b.time ||
            !Array.isArray(b.txids) || q.payments !== b.transactions || q.payments !== b.txids.length)
            return invalid;
        const txs = JSON.parse(record.proof.value).block.txs;
        if (!txs.every((t,j) => t.id === b.txids[j])) return invalid;
        checkpoint = q.checkpoint;
        quorum = Math.min(quorum,q.quorum);
    }
    return {status:"verified",count:listed.length,first:listed[0].height,last:checkpoint.height,quorum};
}

export function roundMessage49(result) {
    switch (result?.status) {
        case "verified":
            return result.count === 1
                ? "Блок " + result.first + " подтверждён. Проверены Ed25519 и ML-DSA-65 автора и " + result.quorum + " из 4 валидаторов."
                : "Блоки " + result.first + "–" + result.last +
                    " связаны последовательно. Для каждого проверены Ed25519 и ML-DSA-65 автора и не менее " +
                    result.quorum + " из 4 валидаторов. Актуальность вершины и баланс не проверялись.";
        case "limited": return "Лимит запросов. Подтверждение всех подписей не получено. Повторите позже.";
        case "invalid": return "Сертификат не прошёл проверку или не совпал с показанным блоком. Дополнительного подтверждения нет.";
        case "stopped": return "Проверка подписей прервана.";
        default: return "Сервер не предоставил сертификат раунда. Дополнительного подтверждения нет.";
    }
}
