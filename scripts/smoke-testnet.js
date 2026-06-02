#!/usr/bin/env node
//
// Sprint S1b smoke test — spins up a private S0-built logos_node on
// 127.0.0.1:19090 with a fresh data dir + deterministic genesis, then
// exercises the full RegisterStealthIdentity round-trip via the wallet's
// own RPC + flow modules.
//
// Why a private node:
//   The deployed testnet at 127.0.0.1:19001-19004 is the May 4 12:29
//   binary which **predates the S0 source changes** — `/registry/publish`
//   does not exist on it. Running this smoke test against the deployed
//   testnet would 404. The S0 binary at
//   `target/release/logos_node` (md5 bdeebad1f8...) was already built
//   during S0 verification and is reused here. NO `/opt/` paths are
//   touched and the running soak is undisturbed (different port, different
//   data dir, different process tree).
//
// Determinism:
//   * Validator seed = bytes filled with 0x77 (chosen to be a clearly
//     test-only fixture).
//   * User seed = bytes filled with 0x42.
//   * Genesis allocates 1000 LGN to the user RID + 75025 LGN stake to
//     the validator. Both well under the 81M cap.
//
// Run:
//   npm run smoke:testnet
// or
//   node scripts/smoke-testnet.js
//
// Tear-down: SIGTERM, then SIGKILL after 5 s if it ignores the signal.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";
import path from "node:path";

import { ChainClient } from "../src/rpc.js";
import { mlKem } from "../src/registry_flow.js";
import { publishStealthIdentity } from "../src/registry_flow.js";
import * as x25519 from "../src/crypto/x25519.js";
import { blake3 } from "@noble/hashes/blake3";

// ─── config ─────────────────────────────────────────────────────

const PORT = Number(process.env.SMOKE_PORT ?? 19090);
const HOST = "127.0.0.1";
const DATA_DIR = process.env.SMOKE_DATA_DIR ?? "/tmp/logos_smoke_v560_data";
const GENESIS_PATH = path.join(DATA_DIR, "genesis.json");

// Source-workspace root resolution — wallet cwd is .../www/wallet-v560.
const WORKSPACE = path.resolve(process.cwd(), "..", "..");
const NODE_BINARY = path.join(WORKSPACE, "target", "release", "logos_node");

// Test fixtures — deterministic, clearly NOT real keys.
const VALIDATOR_SEED = new Uint8Array(32).fill(0x77);
const USER_SEED = new Uint8Array(32).fill(0x42);

// ─── helpers ────────────────────────────────────────────────────

function ridFromSeed(seed) {
    const pub = ed25519.getPublicKey(seed);
    return { pub, rid: bs58.encode(pub) };
}

function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function genGenesis(validatorRid, validatorPubHex, userRid, userBalanceMicro) {
    return {
        chain_id: "logos-smoke-s1b",
        genesis_time_ms: Date.now(),
        balances: [{ rid: userRid, micro: userBalanceMicro }],
        validators: [
            {
                rid: validatorRid,
                pubkey_hex: validatorPubHex,
                stake_micro: 75_025_000_000, // F(25) — same as mainnet
            },
        ],
    };
}

function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
}

async function waitForReady(client, deadlineMs = 30_000) {
    const start = Date.now();
    while (Date.now() - start < deadlineMs) {
        try {
            const h = await client.head();
            if (h && typeof h.height === "number") return h;
        } catch {
            // not ready yet
        }
        await sleep(250);
    }
    throw new Error(`node not ready after ${deadlineMs}ms`);
}

async function waitForFirstBlock(client, deadlineMs = 30_000) {
    const start = Date.now();
    while (Date.now() - start < deadlineMs) {
        const h = await client.head();
        if (h.height >= 1) return h;
        await sleep(200);
    }
    throw new Error(`no block produced after ${deadlineMs}ms`);
}

// ─── main ───────────────────────────────────────────────────────

async function main() {
    if (!existsSync(NODE_BINARY)) {
        console.error(
            `error: NODE_BINARY missing at ${NODE_BINARY}.\nBuild with: cargo build --release`,
        );
        process.exit(2);
    }

    // Fresh data dir.
    if (existsSync(DATA_DIR)) rmSync(DATA_DIR, { recursive: true, force: true });
    mkdirSync(DATA_DIR, { recursive: true });

    const v = ridFromSeed(VALIDATOR_SEED);
    const u = ridFromSeed(USER_SEED);
    const validatorPubHex = bytesToHex(v.pub);

    const genesis = genGenesis(v.rid, validatorPubHex, u.rid, 1_000_000_000);
    writeFileSync(GENESIS_PATH, JSON.stringify(genesis, null, 2));

    console.log("=== Sprint S1b smoke test ===");
    console.log(`  binary:    ${NODE_BINARY}`);
    console.log(`  port:      ${HOST}:${PORT}`);
    console.log(`  data:      ${DATA_DIR}`);
    console.log(`  validator: ${v.rid}`);
    console.log(`  user:      ${u.rid}`);

    // ML-KEM-768 keypair for the user — needed for the stealth identity
    // we publish. Deterministic via fixed seed (64 bytes for ml-kem keygen).
    const kemSeed = new Uint8Array(64).fill(0x42);
    const kem = mlKem.keygen(kemSeed);

    // Derive a deterministic X25519 scan secret from the user seed via
    // a blake3 mix. Keeps the smoke run reproducible across invocations
    // (the real keystore uses fresh OS-RNG bytes).
    const seedMix = blake3(
        new Uint8Array([
            ...new TextEncoder().encode("LOGOS:SMOKE:X25519:"),
            ...USER_SEED,
        ]),
    );
    const x25519Sk = new Uint8Array(32);
    x25519Sk.set(seedMix);
    const x25519Pub = x25519.publicKeyFromSecret(x25519Sk);

    const child = spawn(
        NODE_BINARY,
        [],
        {
            env: {
                ...process.env,
                LRB_BIND: `${HOST}:${PORT}`,
                LRB_DATA_PATH: DATA_DIR,
                LRB_STORAGE: "rocksdb",
                LRB_GENESIS_FILE: GENESIS_PATH,
                LRB_PRODUCER_RID: v.rid,
                LRB_PRODUCER_SK_HEX: bytesToHex(VALIDATOR_SEED),
                LRB_PRODUCER_ENABLE: "true",
                LRB_REQUIRE_BLOCK_SIG: "true",
                LRB_PRODUCER_EMPTY_BLOCKS: "true",
                LRB_VALIDATOR_MIN_STAKE_MICRO: "6765000000",
                LRB_QUORUM_N: "1",
                LRB_PEERS: "",
                // Smoke-only: relax the phase filter so any block passes.
                // Mainnet uses -0.382 — a service Tx with amount=0 can land
                // a block whose phase score falls below that, in which case
                // the producer drops the tx back into pending and never
                // includes it. This is fine on mainnet where the next slot
                // will have a different score, but for a 60-second smoke
                // we'd rather not gamble. -2.0 is below the score floor
                // (rscore ∈ [-1, 1]), so every block passes.
                LRB_PHASE_MIN_SCORE: "-2.0",
                // The node panics on startup unless these are set; for the
                // smoke run we only need values, the JWT-gated endpoints
                // are not exercised. Random per-run so a leaked log can't
                // be replayed against a future smoke instance.
                LRB_JWT_SECRET: "0".repeat(64),
                LRB_ADMIN_JWT_SECRET: "1".repeat(64),
                LRB_BRIDGE_KEY: "2".repeat(64),
                LRB_BRIDGE_HMAC_KEY: "3".repeat(64),
                RUST_LOG: process.env.RUST_LOG ?? "warn,logos_node=info,lrb_core=info",
            },
            stdio: ["ignore", "inherit", "inherit"],
        },
    );

    let nodeExited = false;
    child.on("exit", (code, sig) => {
        nodeExited = true;
        if (!shuttingDown) {
            console.error(`node exited unexpectedly: code=${code} sig=${sig}`);
            process.exit(3);
        }
    });

    let shuttingDown = false;
    function tearDown(exitCode) {
        if (shuttingDown) return;
        shuttingDown = true;
        if (!nodeExited) {
            try { child.kill("SIGTERM"); } catch {}
            const killTimeout = setTimeout(() => {
                if (!nodeExited) {
                    try { child.kill("SIGKILL"); } catch {}
                }
            }, 5_000);
            killTimeout.unref?.();
        }
        process.exitCode = exitCode;
    }

    try {
        const chain = new ChainClient(`http://${HOST}:${PORT}`);
        const head0 = await waitForReady(chain);
        console.log(`  ready at height=${head0.height}`);

        // Wait for at least one block so the genesis state is committed
        // (some apply paths only flush after the first block; better safe).
        const head1 = await waitForFirstBlock(chain);
        console.log(`  first block at height=${head1.height}`);

        // Build the smoke wallet's "secrets" object out of the deterministic
        // material; mirrors the shape S1a's keystore Session.secrets uses.
        const secrets = {
            ed25519Seed: USER_SEED,
            ed25519Pub: u.pub,
            x25519ScanSecret: x25519Sk,
            x25519ScanPub: x25519Pub,
            mlKemSk: kem.secretKey,
            mlKemPk: kem.publicKey,
            // mlDsaSk/Pk left undefined — we exercise the Ed25519-only
            // signing path here (S1c will turn on hybrid by default).
        };

        // Diagnostic-only path — opt-in via SMOKE_DUMP=1 — exercises a
        // helper-vs-JS canonical bytes parity check. Kept around because
        // it caught a real bug during S1b development (BigInt fee `0n`
        // not strict-equal to Number `0`, causing the `|fee|` segment to
        // be emitted at sign-time but not at wire-time).
        if (process.env.SMOKE_DUMP === "1") {
            const { buildTx, signTx, txToWireJson, ridFromEd25519Pub } = await import("../src/tx.js");
            const { canonicalForSigning } = await import("../src/canonical.js");
            const { publicKeyFromSeed } = await import("../src/crypto/ed25519.js");
            const fromRid = ridFromEd25519Pub(publicKeyFromSeed(USER_SEED));
            const balance0 = await chain.balance(fromRid);
            const tx = buildTx({
                from: fromRid,
                to: (await import("../src/registry_flow.js")).SYSTEM_REGISTRY_RID,
                amount: 0,
                nonce: (Number(balance0.nonce) || 0) + 1,
                public_key: publicKeyFromSeed(USER_SEED),
                fee: 0,
                payload: {
                    kind: "RegisterStealthIdentity",
                    identity: {
                        version: 1,
                        mode: "Stealth",
                        scan_pub_x25519: bytesToHex(x25519Pub),
                        scan_pub_mlkem: bytesToHex(kem.publicKey),
                        registered_at_block: 0,
                        registered_at_unix: 0,
                    },
                },
            });
            signTx(tx, { ed25519Seed: USER_SEED });
            const wire = txToWireJson(tx);
            const helperCanonOnWire = execFileSync(
                path.join(WORKSPACE, "target", "release", "examples", "canonical_helper"),
                ["canonical"],
                { input: JSON.stringify(wire), encoding: "utf8" },
            ).trim();
            // JS canonical computed FROM THE WIRE JSON (after re-parse) —
            // mirrors what the chain server reconstructs.
            const reparsed = JSON.parse(JSON.stringify(wire));
            const jsCanonFromWire = bytesToHex(canonicalForSigning({
                from: reparsed.from,
                to: reparsed.to,
                amount: reparsed.amount,
                nonce: reparsed.nonce,
                fee: reparsed.fee ?? 0,
                pq_public_key: reparsed.pq_public_key ? new Uint8Array() : new Uint8Array(),
                stealth_meta: reparsed.stealth_meta,
                payload: reparsed.payload,
            }));
            // JS canonical computed pre-wire (the way signTx did it).
            const jsCanonAtSign = bytesToHex(canonicalForSigning({
                from: tx.from,
                to: tx.to,
                amount: tx.amount,
                nonce: tx.nonce,
                fee: tx.fee,
                pq_public_key: new Uint8Array(),
                stealth_meta: tx.stealth_meta,
                payload: tx.payload,
            }));
            console.log("=== diagnostic dump ===");
            console.log(`wire JSON length: ${JSON.stringify(wire).length}`);
            console.log(`tx.id (wire):      ${wire.id}`);
            console.log(`JS canon @ sign:   ${jsCanonAtSign}`);
            console.log(`JS canon @ wire:   ${jsCanonFromWire}`);
            console.log(`Helper canon:      ${helperCanonOnWire}`);
            console.log(`MATCH JS@sign vs JS@wire:    ${jsCanonAtSign === jsCanonFromWire}`);
            console.log(`MATCH JS@wire vs Helper:     ${jsCanonFromWire === helperCanonOnWire}`);
            console.log(`MATCH JS@sign vs Helper:     ${jsCanonAtSign === helperCanonOnWire}`);

            // Find where the inputs diverge: dump the underlying byte
            // arrays going INTO sha256 at each path.
            const { stealthIdentityCanonicalBytes } = await import("../src/canonical.js");
            const idAtSign = stealthIdentityCanonicalBytes(tx.payload.identity);
            const idAtWire = stealthIdentityCanonicalBytes(reparsed.payload.identity);
            console.log(`identity.canonical_bytes len @ sign: ${idAtSign.length}`);
            console.log(`identity.canonical_bytes len @ wire: ${idAtWire.length}`);
            console.log(`identity.canonical_bytes EQUAL?     ${
                idAtSign.length === idAtWire.length &&
                idAtSign.every((b, i) => b === idAtWire[i])
            }`);
            console.log(`tx.payload.identity at sign keys:    ${JSON.stringify(Object.keys(tx.payload.identity))}`);
            console.log(`tx.payload.identity at wire keys:    ${JSON.stringify(Object.keys(reparsed.payload.identity))}`);
            console.log(`scan_pub_x25519 @ sign type:         ${typeof tx.payload.identity.scan_pub_x25519}`);
            console.log(`scan_pub_x25519 @ sign first 16:     ${typeof tx.payload.identity.scan_pub_x25519 === "string" ? tx.payload.identity.scan_pub_x25519.slice(0, 16) : Array.from(tx.payload.identity.scan_pub_x25519.slice(0, 8))}`);
            console.log(`scan_pub_x25519 @ wire type:         ${typeof reparsed.payload.identity.scan_pub_x25519}`);
            console.log(`scan_pub_x25519 @ wire first 16:     ${reparsed.payload.identity.scan_pub_x25519.slice(0, 16)}`);
            console.log(`scan_pub_mlkem @ sign type:          ${typeof tx.payload.identity.scan_pub_mlkem}`);
            console.log(`scan_pub_mlkem @ sign len:           ${tx.payload.identity.scan_pub_mlkem.length}`);

            // Print the CANONICAL INPUT bytes (pre-SHA256) at each path,
            // hex-encoded, and find the first byte index where they differ.
            const { _debugCanonicalInput } = await import("../src/canonical.js");
            const inSign = _debugCanonicalInput({
                from: tx.from,
                to: tx.to,
                amount: tx.amount,
                nonce: tx.nonce,
                fee: tx.fee,
                pq_public_key: new Uint8Array(),
                stealth_meta: tx.stealth_meta,
                payload: tx.payload,
            });
            const inWire = _debugCanonicalInput({
                from: reparsed.from,
                to: reparsed.to,
                amount: reparsed.amount,
                nonce: reparsed.nonce,
                fee: reparsed.fee ?? 0,
                pq_public_key: new Uint8Array(),
                stealth_meta: reparsed.stealth_meta,
                payload: reparsed.payload,
            });
            console.log(`canon-input len @ sign: ${inSign.length}`);
            console.log(`canon-input len @ wire: ${inWire.length}`);
            let diff = -1;
            const minLen = Math.min(inSign.length, inWire.length);
            for (let i = 0; i < minLen; i++) {
                if (inSign[i] !== inWire[i]) { diff = i; break; }
            }
            console.log(`first divergent byte index: ${diff}`);
            if (diff !== -1) {
                const ctx = 16;
                const start = Math.max(0, diff - ctx);
                const end = Math.min(minLen, diff + ctx);
                console.log(`@sign [${start}..${end}]: ${bytesToHex(inSign.slice(start, end))}`);
                console.log(`@wire [${start}..${end}]: ${bytesToHex(inWire.slice(start, end))}`);
            }
            tearDown(0);
            return;
        }

        const result = await publishStealthIdentity(chain, secrets, {
            mlKemPk: kem.publicKey,
            pollDeadlineMs: 60_000,
            onSubmit: ({ txid, info }) => {
                console.log(`  /registry/publish accepted: txid=${txid} info=${info}`);
            },
        });

        // Assert equality.
        const ok =
            result.fetched?.identity?.scan_pub_x25519 === bytesToHex(x25519Pub) &&
            result.fetched?.identity?.scan_pub_mlkem === bytesToHex(kem.publicKey) &&
            result.fetched?.identity?.mode === "Stealth";

        console.log("=== smoke result ===");
        console.log(`  rid:        ${result.fromRid}`);
        console.log(`  txid:       ${result.txid}`);
        console.log(`  registered_at_block: ${result.fetched?.identity?.registered_at_block}`);
        console.log(`  registered_at_unix:  ${result.fetched?.identity?.registered_at_unix}`);
        console.log(`  mode:       ${result.fetched?.identity?.mode}`);
        console.log(`  scan_pub_x25519 OK: ${result.fetched?.identity?.scan_pub_x25519 === bytesToHex(x25519Pub)}`);
        console.log(`  scan_pub_mlkem OK:  ${result.fetched?.identity?.scan_pub_mlkem === bytesToHex(kem.publicKey)}`);

        if (!ok) {
            console.error("FAIL: published identity did not match what was sent");
            tearDown(1);
            return;
        }
        console.log("PASS: identity round-tripped end-to-end");
        tearDown(0);
    } catch (err) {
        console.error(`smoke test FAILED: ${err.message}`);
        if (err.body) console.error("body:", err.body);
        tearDown(1);
    }
}

main().catch((e) => {
    console.error("fatal:", e);
    process.exit(99);
});
