// Synthetic inputs from shielded-wallet/tests/network_nf.rs. The Rust test verifies the proof.
import { call50, ENC50 } from "../src/shielded50.js";

const req = JSON.parse(process.argv[2]), sk = process.argv[3];
const plan = await call50(3, req);
const { root } = await call50(5, { leaves: [] });
const { op } = await call50(4, {
    ...req, leaves: [], root, pub_in: 1_000_000, pub_out: 0,
    enc: [11, 22].map(byte => Buffer.alloc(ENC50, byte).toString("base64")),
    seed: "25".repeat(32),
});
const notes = [];
for (const [j, { value, rcm }] of req.outs.entries()) {
    notes.push(await call50(2, { network: req.network, sk, value, rcm, nf: op.nf, j, cm: op.cm[j] }));
}
process.stdout.write(JSON.stringify({ plan, op, notes }));
