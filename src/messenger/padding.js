const paddedBytes = 11264;
const encoder = new TextEncoder();
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function padJson(body) {
    const padded = { ...body, _p: "" };
    const remaining = paddedBytes - encoder.encode(JSON.stringify(padded)).length;
    if (remaining < 0) return JSON.stringify(body);
    const random = crypto.getRandomValues(new Uint8Array(remaining));
    padded._p = Array.from(random, (byte) => alphabet[byte & 63]).join("");
    return JSON.stringify(padded);
}
