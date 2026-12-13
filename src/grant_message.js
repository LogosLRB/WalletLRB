import { hexToBytes, concatBytes } from "@noble/hashes/utils";
export const campaign = "LOGOS-D-33";
export const micro = 100_000_000;
export const limit = 500;
const encoder = new TextEncoder();
// Fixed, network-bound registration statement, also checked by the receipt verifier.
export function registrationMessage(domain, rid) {
    const parameters = new DataView(new ArrayBuffer(10));
    parameters.setBigUint64(0, BigInt(micro), false);
    parameters.setUint16(8, limit, false);
    return concatBytes(encoder.encode("LOGOS/TESTNET/D/GRANT/33/v1\0"),
        hexToBytes(domain), new Uint8Array(parameters.buffer), encoder.encode(rid));
}
