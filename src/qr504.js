// Testnet D v50.4: QR code (ISO/IEC 18004, byte mode) for the receive addresses, rendered as one SVG path.
// No dependency: the encoder follows the standard step by step (data, Reed-Solomon over GF(256) with 0x11D,
// interleaving, function patterns, the eight masks and the standard penalty). Unit tests compare the matrix
// bit for bit with an independent implementation. A QR code carries the public address only.

const LEVEL = { L: 0, M: 1, Q: 2, H: 3 };
const FORMAT = [1, 0, 3, 2];  // format bits of L, M, Q, H
/* eslint-disable no-multi-spaces */
const ECC_PER_BLOCK = [
    [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
];
const BLOCKS = [
    [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
];
/* eslint-enable no-multi-spaces */

const bit = (x, i) => ((x >>> i) & 1) !== 0;
function rawModules(ver) {
    let r = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        const n = Math.floor(ver / 7) + 2;
        r -= (25 * n - 10) * n - 55;
        if (ver >= 7) r -= 36;
    }
    return r;
}
export const dataCodewords504 = (ver, ecl) => Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ecl][ver] * BLOCKS[ecl][ver];

function mul(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >>> 7) * 0x11d);
        z ^= ((y >>> i) & 1) * x;
    }
    return z;
}
function divisor(degree) {
    const r = new Array(degree).fill(0);
    r[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
        for (let j = 0; j < r.length; j++) {
            r[j] = mul(r[j], root);
            if (j + 1 < r.length) r[j] ^= r[j + 1];
        }
        root = mul(root, 0x02);
    }
    return r;
}
function remainder(data, div) {
    const r = new Array(div.length).fill(0);
    for (const b of data) {
        const factor = b ^ r.shift();
        r.push(0);
        for (let i = 0; i < div.length; i++) r[i] ^= mul(div[i], factor);
    }
    return r;
}

/** Codewords of `bytes` for one version and level: data, padding, Reed-Solomon, interleaved. */
function codewords(bytes, ver, ecl) {
    const capacity = dataCodewords504(ver, ecl) * 8;
    const bits = [];
    const put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1); };
    put(4, 4);
    put(bytes.length, ver <= 9 ? 8 : 16);
    for (const b of bytes) put(b, 8);
    if (bits.length > capacity) return null;
    put(0, Math.min(4, capacity - bits.length));
    put(0, (8 - bits.length % 8) % 8);
    for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) put(pad, 8);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
    const blocks = BLOCKS[ecl][ver], eccLen = ECC_PER_BLOCK[ecl][ver], raw = Math.floor(rawModules(ver) / 8);
    const short = blocks - raw % blocks, shortLen = Math.floor(raw / blocks), div = divisor(eccLen);
    const all = [];
    for (let i = 0, k = 0; i < blocks; i++) {
        const dat = data.slice(k, k + shortLen - eccLen + (i < short ? 0 : 1));
        k += dat.length;
        const ecc = remainder(dat, div);
        if (i < short) dat.push(0);
        all.push(dat.concat(ecc));
    }
    const out = [];
    for (let i = 0; i < all[0].length; i++)
        for (let j = 0; j < all.length; j++)
            if (i !== shortLen - eccLen || j >= short) out.push(all[j][i]);
    return out;
}

function alignment(ver) {
    if (ver === 1) return [];
    const n = Math.floor(ver / 7) + 2, size = ver * 4 + 17;
    const step = Math.floor((ver * 8 + n * 3 + 5) / (n * 4 - 4)) * 2;
    const r = [6];
    for (let pos = size - 7; r.length < n; pos -= step) r.splice(1, 0, pos);
    return r;
}

const MASKS = [
    (x, y) => (x + y) % 2 === 0,
    (x, y) => y % 2 === 0,
    (x) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => x * y % 2 + x * y % 3 === 0,
    (x, y) => (x * y % 2 + x * y % 3) % 2 === 0,
    (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0,
];

/** Matrix (rows of booleans, true = dark) of a fixed version, level and mask. */
function draw(cw, ver, ecl, mask) {
    const size = ver * 4 + 17;
    const m = Array.from({ length: size }, () => new Array(size).fill(false));
    const fn = Array.from({ length: size }, () => new Array(size).fill(false));
    const set = (x, y, dark) => { m[y][x] = dark; fn[y][x] = true; };
    for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]])
        for (let dy = -4; dy <= 4; dy++)
            for (let dx = -4; dx <= 4; dx++) {
                const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
                if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
            }
    const al = alignment(ver), n = al.length;
    for (let i = 0; i < n; i++)
        for (let j = 0; j < n; j++) {
            if ((i === 0 && j === 0) || (i === 0 && j === n - 1) || (i === n - 1 && j === 0)) continue;
            for (let dy = -2; dy <= 2; dy++)
                for (let dx = -2; dx <= 2; dx++) set(al[i] + dx, al[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
    const format = msk => {
        const data = FORMAT[ecl] << 3 | msk;
        let rem = data;
        for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
        const b = (data << 10 | rem) ^ 0x5412;
        for (let i = 0; i <= 5; i++) set(8, i, bit(b, i));
        set(8, 7, bit(b, 6)); set(8, 8, bit(b, 7)); set(7, 8, bit(b, 8));
        for (let i = 9; i < 15; i++) set(14 - i, 8, bit(b, i));
        for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(b, i));
        for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(b, i));
        set(8, size - 8, true);
    };
    format(0);
    if (ver >= 7) {
        let rem = ver;
        for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
        const b = ver << 12 | rem;
        for (let i = 0; i < 18; i++) {
            const a = size - 11 + i % 3, c = Math.floor(i / 3);
            set(a, c, bit(b, i)); set(c, a, bit(b, i));
        }
    }
    let i = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        for (let vert = 0; vert < size; vert++)
            for (let j = 0; j < 2; j++) {
                const x = right - j, upward = ((right + 1) & 2) === 0, y = upward ? size - 1 - vert : vert;
                if (!fn[y][x] && i < cw.length * 8) { m[y][x] = bit(cw[i >>> 3], 7 - (i & 7)); i++; }
            }
    }
    for (let y = 0; y < size; y++)
        for (let x = 0; x < size; x++)
            if (!fn[y][x] && MASKS[mask](x, y)) m[y][x] = !m[y][x];
    format(mask);
    return m;
}

/** Standard penalty score (N1 = 3, N2 = 3, N3 = 40, N4 = 10). */
export function penalty504(m) {
    const size = m.length;
    let score = 0;
    const lines = (get) => {
        for (let a = 0; a < size; a++) {
            let color = false, run = 0;
            const hist = [0, 0, 0, 0, 0, 0, 0];
            const add = len => { if (hist[0] === 0) len += size; hist.pop(); hist.unshift(len); };
            const count = () => {
                const n = hist[1], core = n > 0 && hist[2] === n && hist[3] === n * 3 && hist[4] === n && hist[5] === n;
                return (core && hist[0] >= n * 4 && hist[6] >= n ? 1 : 0) + (core && hist[6] >= n * 4 && hist[0] >= n ? 1 : 0);
            };
            for (let b = 0; b < size; b++) {
                if (get(a, b) === color) {
                    run++;
                    if (run === 5) score += 3; else if (run > 5) score++;
                } else {
                    add(run);
                    if (!color) score += count() * 40;
                    color = get(a, b);
                    run = 1;
                }
            }
            if (color) { add(run); run = 0; }
            add(run + size);
            score += count() * 40;
        }
    };
    lines((y, x) => m[y][x]);
    lines((x, y) => m[y][x]);
    let dark = 0;
    for (let y = 0; y < size; y++)
        for (let x = 0; x < size; x++) {
            if (m[y][x]) dark++;
            if (y < size - 1 && x < size - 1) {
                const c = m[y][x];
                if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1]) score += 3;
            }
        }
    const total = size * size;
    score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
    return score;
}

/**
 * QR code of a text (UTF-8, byte mode). level "L" | "M" | "Q" | "H"; version and mask are chosen as the standard
 * says (smallest version that fits, lowest penalty) unless given. Returns { version, level, mask, size, modules }.
 */
export function qr504(text, { level = "M", version = null, mask = null } = {}) {
    const ecl = LEVEL[level];
    if (ecl === undefined) throw new Error("QR: level");
    const bytes = new TextEncoder().encode(String(text));
    let ver = version, cw = null;
    for (let v = version ?? 1; v <= (version ?? 40) && !cw; v++) { cw = codewords(bytes, v, ecl); ver = v; }
    if (!cw) throw new Error("QR: слишком длинный текст");
    let best = mask, modules = null;
    if (best === null) {
        let low = Infinity;
        for (let k = 0; k < 8; k++) {
            const t = draw(cw, ver, ecl, k), p = penalty504(t);
            if (p < low) { low = p; best = k; modules = t; }
        }
    } else modules = draw(cw, ver, ecl, best);
    return { version: ver, level, mask: best, size: modules.length, modules };
}

/** SVG path ("M x y h1 v1 h-1 z" per dark module, merged per row run) with a 4-module quiet zone. */
export function qrPath504(modules) {
    let d = "";
    for (let y = 0; y < modules.length; y++)
        for (let x = 0; x < modules.length; x++) {
            if (!modules[y][x]) continue;
            let w = 1;
            while (x + w < modules.length && modules[y][x + w]) w++;
            d += `M${x + 4} ${y + 4}h${w}v1h-${w}z`;
            x += w - 1;
        }
    return d;
}
