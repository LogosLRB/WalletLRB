// Testnet D web interface revision, separate from the chain and the package.
export const WALLET_RELEASE = "v47.1";

function parse(value) {
    const m = typeof value === "string" && /^v([1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/.exec(value);
    return m ? [Number(m[1]), Number(m[2])] : null;
}

// A response can advertise a newer number. It cannot provide URLs, code,
// a network ID, storage instructions or any part of a payment.
export function updateLink(version) {
    const next = parse(version);
    const [major, minor] = parse(WALLET_RELEASE);
    if (!next || next[0] < major || (next[0] === major && next[1] <= minor)) return null;
    return "/wallet/?v=" + version;
}

export async function availableRelease(signal) {
    try {
        const response = await fetch("/wallet/", {
            method: "HEAD", mode: "same-origin", credentials: "omit", cache: "no-store",
            redirect: "error", referrerPolicy: "no-referrer", signal,
        });
        if (response.status !== 200 || signal.aborted) return null;
        return updateLink(response.headers.get("X-Logos-Wallet-Version"));
    } catch {
        // A failed update check must not change the active payment or network.
        return null;
    }
}
