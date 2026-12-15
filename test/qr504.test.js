// Testnet D v50.4: QR code of the receive addresses. Structure checks against the standard, and a bit-for-bit
// comparison with an independent implementation (Kazuhiko Arase's QRCode, MIT, vendored by npm's qrcode-terminal)
// when it is installed on this machine.
import { describe, it, expect } from "vitest";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { qr504, qrPath504, penalty504, dataCodewords504 } from "../src/qr504.js";

const REF = "/usr/lib/node_modules/npm/node_modules/qrcode-terminal/vendor/QRCode/index.js";
const LEVEL_FORMAT = { L: 1, M: 0, Q: 3, H: 2 };
const sample = n => Array.from({ length: n }, (_, i) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i * 7 + n) % 64]).join("");
const anonLike = "lrbz50." + sample(1672);   // same length as an lrbz50. address (7 + 4 * 418)
const ordinaryLike = "lrbpq2_" + "3".repeat(44);

// Reads the 15 format bits around the top-left finder and checks them against the BCH code of the standard.
function readFormat(m) {
    let bits = 0;
    const at = (x, y) => (m[y][x] ? 1 : 0);
    const pos = [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]];
    pos.forEach(([x, y], i) => { bits |= at(x, y) << i; });
    const raw = bits ^ 0x5412, data = raw >>> 10;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    return { level: data >>> 3, mask: data & 7, bchOk: ((data << 10) | (rem & 0x3ff)) === raw };
}

describe("qr504", () => {
    it("chooses the smallest version and keeps the standard structure", () => {
        const a = qr504(anonLike, { level: "L" });
        expect(a.version).toBe(30);
        expect(a.size).toBe(137);
        expect(dataCodewords504(30, 0)).toBeGreaterThanOrEqual(anonLike.length + 3);
        expect(dataCodewords504(29, 0)).toBeLessThan(anonLike.length + 3);
        const o = qr504(ordinaryLike, { level: "M" });
        expect(o.version).toBe(4);
        for (const q of [a, o]) {
            const m = q.modules, n = q.size;
            // finder pattern corners and separators, timing pattern, dark module
            for (const [x, y] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
                expect(m[y][x] && m[y + 6][x + 6] && m[y + 3][x + 3]).toBe(true);
                expect(m[y + 1][x + 1]).toBe(false);
            }
            for (let i = 8; i < n - 8; i++) { expect(m[6][i]).toBe(i % 2 === 0); expect(m[i][6]).toBe(i % 2 === 0); }
            expect(m[n - 8][8]).toBe(true);
            const f = readFormat(m);
            expect(f).toEqual({ level: LEVEL_FORMAT[q.level], mask: q.mask, bchOk: true });
        }
    });
    it("picks the mask with the lowest standard penalty", () => {
        const q = qr504(ordinaryLike, { level: "M" });
        const scores = [0, 1, 2, 3, 4, 5, 6, 7].map(k => penalty504(qr504(ordinaryLike, { level: "M", mask: k }).modules));
        expect(scores[q.mask]).toBe(Math.min(...scores));
    });
    it("draws exactly the dark modules as SVG rectangles inside a 4-module quiet zone", () => {
        const q = qr504(ordinaryLike);
        const d = qrPath504(q.modules);
        let area = 0;
        for (const [, x, y, w] of d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
            expect(Number(x)).toBeGreaterThanOrEqual(4);
            expect(Number(y)).toBeGreaterThanOrEqual(4);
            expect(Number(x) + Number(w)).toBeLessThanOrEqual(q.size + 4);
            area += Number(w);
        }
        expect(area).toBe(q.modules.flat().filter(Boolean).length);
    });
    it("refuses text longer than version 40 holds", () => {
        expect(() => qr504(sample(3000), { level: "L" })).toThrow();
    });
    it.skipIf(!existsSync(REF))("matches an independent implementation bit for bit", () => {
        const require = createRequire(import.meta.url);
        const QRCode = require(REF);
        const L = require(REF.replace("index.js", "QRErrorCorrectLevel.js"));
        let compared = 0;
        for (const level of ["L", "M", "Q", "H"])
            for (let version = 1; version <= 40; version++) {
                // The vendored reference has a truncated RS table entry for 15-H ([11, 36, 12]: 396 instead of
                // 655 codewords); the standard is 11 blocks of (36,12) plus 7 of (37,13).
                if (level === "H" && version === 15) continue;
                for (const mask of [0, 2, 4, 6, 7]) {
                    const text = "lrb" + version;   // fits every version at every level
                    const ref = new QRCode(version, L[level]);
                    ref.addData(text);
                    ref.makeImpl(false, mask);
                    expect(qr504(text, { level, version, mask }).modules).toEqual(ref.modules);
                    compared++;
                }
            }
        for (const [text, level] of [[anonLike, "L"], [anonLike, "M"], [ordinaryLike, "M"], [sample(400), "Q"]]) {
            const mine = qr504(text, { level });
            const ref = new QRCode(-1, L[level]);
            ref.addData(text);
            ref.make();
            expect(ref.typeNumber).toBe(mine.version);
            ref.makeImpl(false, mine.mask);
            expect(mine.modules).toEqual(ref.modules);
            compared++;
        }
        expect(compared).toBe(4 * 40 * 5 - 5 + 4);
    });
});
