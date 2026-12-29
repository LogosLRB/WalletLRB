// DCM claim output arithmetic for the offline wallet. The pinned ordinary
// WASM does not expose raw compression or the DCM output-rho tag.
const FIELD = 0x7f000001n;
const DOMAIN = 0x4c475331n;
const RHO_TAG = [0x44434dn, 1n, 0n, 0n, 0n, 0n, 0n, DOMAIN];

// Published width-16 parameters from p3-koala-bear 0.8.0, pinned by logos-shielded.
// https://docs.rs/p3-koala-bear/0.8.0/src/p3_koala_bear/poseidon2.rs.html
const FIRST_ROUNDS = [
    [0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6, 0x679f91f5,
        0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998, 0x5e6fd3e7, 0x5b2e2660],
    [0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9, 0x61d6165b,
        0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6, 0x1f51faf3, 0x5cef1c62],
    [0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2, 0x06c65a02,
        0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a, 0x5001be82, 0x64dac34e],
    [0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9, 0x3cc987df,
        0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84, 0x73726ac7, 0x760e7fdf],
].map(round => round.map(BigInt));
const LAST_ROUNDS = [
    [0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5, 0x165b60c6,
        0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f, 0x54153bf5, 0x5e3f1194],
    [0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb, 0x5e3d3551,
        0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80, 0x24f007f3, 0x62731c6f],
    [0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730, 0x770075e4,
        0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d, 0x559c5fa8, 0x77f15048],
    [0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850, 0x65809421,
        0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b, 0x33ad7833, 0x3466c7ca],
].map(round => round.map(BigInt));
const PARTIAL_ROUNDS = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
    0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
    0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
].map(BigInt);

const mod = n => ((n % FIELD) + FIELD) % FIELD;
const cube = n => (n * n * n) % FIELD;
const half = (FIELD + 1n) / 2n;
const invPow2 = n => (half ** BigInt(n)) % FIELD;
const DIAGONAL = [-2n, 1n, 2n, half, 3n, 4n, -half, -3n, -4n, invPow2(8), invPow2(3), invPow2(24),
    -invPow2(8), -invPow2(3), -invPow2(4), -invPow2(24)];

function externalLayer(state) {
    const sums = [0n, 0n, 0n, 0n];
    for (let i = 0; i < state.length; i += 4) {
        const [a, b, c, d] = state.slice(i, i + 4);
        const sum = a + b + c + d;
        state[i] = sum + a + 2n * b;
        state[i + 1] = sum + b + 2n * c;
        state[i + 2] = sum + c + 2n * d;
        state[i + 3] = sum + d + 2n * a;
        for (let j = 0; j < 4; j++) sums[j] += state[i + j];
    }
    return state.map((lane, i) => (lane + sums[i % 4]) % FIELD);
}

function compress(left, right) {
    const input = [...left, ...right];
    let state = externalLayer([...input]);
    for (const round of FIRST_ROUNDS) state = externalLayer(state.map((lane, i) => cube(lane + round[i])));
    for (const constant of PARTIAL_ROUNDS) {
        state[0] = cube(state[0] + constant);
        const sum = state.reduce((a, b) => a + b, 0n);
        state = state.map((lane, i) => mod(sum + DIAGONAL[i] * lane));
    }
    for (const round of LAST_ROUNDS) state = externalLayer(state.map((lane, i) => cube(lane + round[i])));
    return left.map((lane, i) => (lane + state[i]) % FIELD);
}

function byteView(hex) {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    return new DataView(bytes.buffer);
}

function decodeDigest(hex) {
    const view = byteView(hex);
    return Array.from({ length: 8 }, (_, i) => BigInt(view.getUint32(i * 4, true)));
}

function encodeDigest(limbs) {
    const out = new Uint8Array(32);
    const view = new DataView(out.buffer);
    limbs.forEach((limb, i) => view.setUint32(i * 4, Number(limb), true));
    return Array.from(out, byte => byte.toString(16).padStart(2, "0")).join("");
}

// Callers validate wire encodings. Each u16 is injected into the field independently.
export function claimOutputRho(nullifier) {
    const view = byteView(nullifier);
    const limbs = Array.from({ length: 16 }, (_, i) => BigInt(view.getUint16(i * 2, true)));
    return encodeDigest(compress(compress(limbs.slice(0, 8), limbs.slice(8)), RHO_TAG));
}

export function claimNoteCommitment(denomination, apk, rho, rcm) {
    const value = BigInt(denomination);
    const tag = [value & 0xffffffn, value >> 24n, 0n, 3n, 0n, 0n, 0n, DOMAIN];
    const left = compress(decodeDigest(apk), decodeDigest(rho));
    const right = compress(decodeDigest(rcm), tag);
    return encodeDigest(compress(left, right));
}
