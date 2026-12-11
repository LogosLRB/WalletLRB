import { sha256 } from "@noble/hashes/sha2";
import { concatBytes } from "@noble/hashes/utils";

export const POW_DEFAULT_BITS = 20;

export function randomSequence() {
    const bytes = crypto.getRandomValues(new Uint8Array(7));
    bytes[0] &= 31;
    let sequence = 0;
    for (const byte of bytes) sequence = sequence * 256 + byte;
    return sequence;
}

function encodeU64(value) {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, BigInt(value));
    return bytes;
}

function leadingZeroBits(digest) {
    let count = 0;
    for (const byte of digest) {
        if (byte !== 0) return count + Math.clz32(byte) - 24;
        count += 8;
    }
    return count;
}

export async function solvePow(rid, sequence, epoch, bits = POW_DEFAULT_BITS, signal) {
    signal?.throwIfAborted();
    const prefix = concatBytes(rid, encodeU64(sequence));
    const epochBytes = encodeU64(epoch);
    let nextYield = performance.now() + 12;
    for (let counter = 0; counter <= 100_000_000; counter++) {
        const digest = sha256(concatBytes(prefix, encodeU64(counter), epochBytes));
        if (leadingZeroBits(digest) >= bits) return counter;
        if ((counter + 1) % 1024 === 0 && performance.now() >= nextYield) {
            await new Promise((resolve) => setTimeout(resolve, 0));
            signal?.throwIfAborted();
            nextYield = performance.now() + 12;
        }
    }
    throw new Error(`PoW too hard — bits=${bits}`);
}
