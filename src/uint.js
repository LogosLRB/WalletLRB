// The node accepts unsigned 64-bit integers. JSON numbers must also be exact in JS.
export function asU64(value) {
    if (typeof value === "number" && !Number.isSafeInteger(value)) throw new RangeError("Inexact integer");
    if (typeof value !== "number" && typeof value !== "bigint" &&
        !(typeof value === "string" && /^[0-9]+$/.test(value))) throw new TypeError("Unsigned integer required");
    const n = BigInt(value);
    if (n < 0n || n > 0xffffffffffffffffn) throw new RangeError("Integer outside u64");
    return n;
}

export function asJsonU64(value) {
    const n = asU64(value);
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("Integer exceeds Number.MAX_SAFE_INTEGER for JSON serialisation");
    return Number(n);
}
