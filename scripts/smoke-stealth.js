#!/usr/bin/env node
//
// Sprint S1c stealth smoke test — spins up a private S0.2-built logos_node
// on 127.0.0.1:19090, registers two stealth identities (Alice in Stealth
// mode, Bob in Transparent mode), funds Alice from genesis, sends a stealth
// value transfer Alice → Bob, scans the chain on Bob's behalf, and asserts
// recovery of exactly the right output. Then runs the same round-trip with
// Alice sending to herself (Stealth mode receiver).
//
// Why a private node:
//   The deployed testnet (May 4 12:29 binary) predates S0/S0.1/S0.2 and
//   doesn't have `/submit_tx_full`, the registry endpoints, or the
//   payload-aware spam_guard. Smoke uses the freshly-built S0+S0.1+S0.2
//   binary at `target/release/logos_node`. NO `/opt/*` paths are touched
//   and the running soak is undisturbed (different port, different data
//   dir, different process tree).
//
// Determinism / fixtures:
//   * Validator seed: 0x77 × 32 (test-only fixture)
//   * Alice spend seed: 0x42 × 32
//   * Bob   spend seed: 0xa1 × 32
//   * Alice's X25519 scan secret: blake3("LOGOS:SMOKE:S1C:ALICE_X25519")
//   * Bob's   X25519 scan secret: blake3("LOGOS:SMOKE:S1C:BOB_X25519")
//   * ML-KEM scan keypairs from fixed 64-byte seeds (deterministic via
//     @noble/post-quantum's seeded keygen).
//   * Bridge key for /sync/blocks: "0" × 64 (matches LRB_SYNC_KEY in env).
//
// Run:
//   npm run smoke:stealth

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import path from "node:path";

// Node 18 ESM does NOT auto-bind `globalThis.crypto` for module file
// contexts (`node script.mjs`); browsers and vitest's setup.js polyfill
// it. The wallet's `stealth.js::randomBytes` calls `crypto.getRandomValues`
// to mint ephemeral X25519 secrets — install the polyfill before any
// import that might trigger that path.
if (typeof globalThis.crypto === "undefined") {
    Object.defineProperty(globalThis, "crypto", {
        value: webcrypto,
        configurable: true,
        writable: true,
    });
}
import { ed25519, x25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";
import { blake3 } from "@noble/hashes/blake3";

import * as mlKem from "../src/crypto/ml_kem.js";
import { ChainClient } from "../src/rpc.js";
import { publishStealthIdentity } from "../src/registry_flow.js";
import { sendLegacyRegistryValue } from "../src/legacy_registry_send.js";
import { scanFromHeight } from "../src/stealth_scan.js";

// ─── config ─────────────────────────────────────────────────────

const PORT = Number(process.env.SMOKE_PORT ?? 19090);
const HOST = "127.0.0.1";
const DATA = process.env.SMOKE_DATA_DIR ?? "/tmp/logos_smoke_s1c_data";
const SYNC_KEY = "0".repeat(64);

const WORKSPACE = path.resolve(process.cwd(), "..", "..");
const NODE_BINARY = path.join(WORKSPACE, "target", "release", "logos_node");

const VALIDATOR_SEED = new Uint8Array(32).fill(0x77);
const ALICE_SEED = new Uint8Array(32).fill(0x42);
const BOB_SEED = new Uint8Array(32).fill(0xa1);

// ─── helpers ────────────────────────────────────────────────────

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function ridFromSeed(seed) {
    const pub = ed25519.getPublicKey(seed);
    return { pub, rid: bs58.encode(pub) };
}

/** Build a deterministic stealth-aware keystore-like secrets object. */
function buildSecrets(name, edSeed, kemSeedFill) {
    const edPub = ed25519.getPublicKey(edSeed);
    const xSk32 = blake3(
        new Uint8Array([
            ...new TextEncoder().encode(`LOGOS:SMOKE:S1C:${name}_X25519`),
            ...edSeed,
        ]),
    );
    const xPub = x25519.getPublicKey(xSk32);
    const kemSeed = new Uint8Array(64).fill(kemSeedFill);
    const { publicKey: kemPub, secretKey: kemSk } = mlKem.keygen(kemSeed);
    return {
        ed25519Seed: edSeed,
        ed25519Pub: edPub,
        x25519ScanSecret: xSk32,
        x25519ScanPub: xPub,
        mlKemSk: kemSk,
        mlKemPk: kemPub,
        rid: bs58.encode(edPub),
    };
}

async function waitReady(chain, deadlineMs = 30_000) {
    const start = Date.now();
    while (Date.now() - start < deadlineMs) {
        try {
            const h = await chain.head();
            if (h && typeof h.height === "number" && h.height >= 1) return h;
        } catch {
            /* not ready */
        }
        await sleep(250);
    }
    throw new Error(`node not ready after ${deadlineMs}ms`);
}

// ─── main ───────────────────────────────────────────────────────

async function main() {
    if (!existsSync(NODE_BINARY)) {
        console.error(
            `error: NODE_BINARY missing at ${NODE_BINARY}. Build with: cargo build --release`,
        );
        process.exit(2);
    }

    // Fresh dirs (rocks/sled side-suffixes too).
    for (const p of [DATA, DATA + ".rocks", DATA + ".sled"]) {
        if (existsSync(p)) rmSync(p, { recursive: true, force: true });
    }
    mkdirSync(DATA, { recursive: true });

    const validator = ridFromSeed(VALIDATOR_SEED);
    const alice = buildSecrets("ALICE", ALICE_SEED, 0x42);
    const bob = buildSecrets("BOB", BOB_SEED, 0xa1);

    // Alice and Bob both get balances from genesis (Bob needs a tiny
    // amount to pay his registration fee — base fee is 783 micro;
    // we give him 1M for headroom). Alice gets enough for many sends.
    const genesis = {
        chain_id: "logos-smoke-s1c",
        genesis_time_ms: Date.now(),
        balances: [
            { rid: alice.rid, micro: 1_000_000_000 },
            { rid: bob.rid,   micro: 1_000_000 },
        ],
        validators: [
            {
                rid: validator.rid,
                pubkey_hex: hex(validator.pub),
                stake_micro: 75_025_000_000,
            },
        ],
    };
    const GENESIS_PATH = path.join(DATA, "genesis.json");
    writeFileSync(GENESIS_PATH, JSON.stringify(genesis, null, 2));

    console.log("=== Sprint S1c stealth smoke ===");
    console.log(`  node binary:  ${NODE_BINARY}`);
    console.log(`  port:         ${HOST}:${PORT}`);
    console.log(`  data:         ${DATA}`);
    console.log(`  validator:    ${validator.rid}`);
    console.log(`  alice rid:    ${alice.rid}`);
    console.log(`  bob   rid:    ${bob.rid}`);

    const child = spawn(NODE_BINARY, [], {
        env: {
            ...process.env,
            LRB_BIND: `${HOST}:${PORT}`,
            LRB_DATA_PATH: DATA,
            LRB_STORAGE: "rocksdb",
            LRB_GENESIS_FILE: GENESIS_PATH,
            LRB_PRODUCER_RID: validator.rid,
            LRB_PRODUCER_SK_HEX: hex(VALIDATOR_SEED),
            LRB_PRODUCER_ENABLE: "true",
            LRB_REQUIRE_BLOCK_SIG: "true",
            LRB_PRODUCER_EMPTY_BLOCKS: "true",
            LRB_VALIDATOR_MIN_STAKE_MICRO: "6765000000",
            LRB_QUORUM_N: "1",
            LRB_PEERS: "",
            // Permissive phase floor (smoke-only — see S1b smoke for the
            // why); production uses the canonical -0.382.
            LRB_PHASE_MIN_SCORE: "-2.0",
            LRB_JWT_SECRET: "0".repeat(64),
            LRB_ADMIN_JWT_SECRET: "1".repeat(64),
            LRB_BRIDGE_KEY: "2".repeat(64),
            LRB_BRIDGE_HMAC_KEY: "3".repeat(64),
            LRB_SYNC_KEY: SYNC_KEY,
            RUST_LOG: process.env.RUST_LOG ?? "warn,logos_node=info,lrb_core=info",
        },
        stdio: ["ignore", "ignore", "inherit"],
    });

    let exiting = false;
    let nodeExited = false;
    child.on("exit", (code, sig) => {
        nodeExited = true;
        if (!exiting) {
            console.error(`node exited unexpectedly: code=${code} sig=${sig}`);
            process.exit(3);
        }
    });
    function tearDown(exitCode) {
        if (exiting) return;
        exiting = true;
        if (!nodeExited) {
            try {
                child.kill("SIGTERM");
            } catch {
                /* */
            }
            const t = setTimeout(() => {
                if (!nodeExited)
                    try {
                        child.kill("SIGKILL");
                    } catch {
                        /* */
                    }
            }, 5_000);
            t.unref?.();
        }
        process.exitCode = exitCode;
    }

    try {
        const chain = new ChainClient(`http://${HOST}:${PORT}`, { bridgeKey: SYNC_KEY });
        const head0 = await waitReady(chain);
        console.log(`  ready @ height=${head0.height}`);

        // 1. Register Alice (Stealth mode).
        console.log("[1] register Alice (mode=Stealth, amount=0 — S0.1)");
        const aRegStart = Date.now();
        await publishStealthIdentity(chain, alice, {
            mode: "Stealth",
            mlKemPk: alice.mlKemPk,
            // amount defaults to 0 after S1c workaround removal
        });
        console.log(`    Alice registered (${Date.now() - aRegStart} ms)`);

        // 2. Register Bob (Transparent mode — recipient publishes BOTH
        //    scan_pub_* AND transparent_scan_sk_* so any third party
        //    could also scan incoming TX). Bob's own recovery path uses
        //    his scan_sk_* directly, identical to Stealth mode.
        //    `buildStealthIdentity` surfaces the SKs from `secrets`
        //    when mode === "Transparent".
        console.log("[2] register Bob   (mode=Transparent, amount=0)");
        const bRegStart = Date.now();
        await publishStealthIdentity(chain, bob, {
            mode: "Transparent",
            mlKemPk: bob.mlKemPk,
        });
        console.log(`    Bob registered (${Date.now() - bRegStart} ms)`);

        // 3. Alice → Bob stealth send.
        const headPre = await chain.head();
        console.log(`[3] Alice -> Bob stealth send 1000 micro @ start_h=${headPre.height}`);
        const sendStart = Date.now();
        const sent = await sendLegacyRegistryValue(chain, alice, {
            recipient_rid: bob.rid,
            amount: 1000,
        });
        console.log(`    submitted txid=${sent.txid} stealth_rid=${sent.stealth_rid}`);
        console.log(`    send total: ${Date.now() - sendStart} ms`);

        // 4. Wait for the Tx to commit, then Bob scans.
        console.log(`[4] Bob scans starting @ height=${headPre.height}...`);
        const scanStart = Date.now();
        let bobRecovered = null;
        for (let i = 0; i < 60; i++) {
            const h = await chain.head();
            for await (const out of scanFromHeight(chain, {
                scan_sk_x25519: bob.x25519ScanSecret,
                scan_sk_mlkem: bob.mlKemSk,
            }, { start_height: headPre.height, end_height: h.height, via: "sync" })) {
                if (out.tx_id === sent.txid) {
                    bobRecovered = out;
                    break;
                }
            }
            if (bobRecovered) break;
            await sleep(250);
        }
        if (!bobRecovered) throw new Error("Bob did not recover Alice's stealth tx within 15s");
        console.log(`    Bob recovered: amount=${bobRecovered.amount}, block=${bobRecovered.block_height}, ms=${Date.now() - scanStart}`);

        // Assertions: amount, recovered stealth_rid matches sent, spend_seed
        // derives a valid Ed25519 keypair whose pubkey matches the recovered
        // rid (canonical "the receiver can spend" check).
        if (Number(bobRecovered.amount) !== 1000) {
            throw new Error(`bob recovered amount=${bobRecovered.amount}, expected 1000`);
        }
        if (bobRecovered.stealth_rid !== sent.stealth_rid) {
            throw new Error(`stealth_rid mismatch: ${bobRecovered.stealth_rid} != ${sent.stealth_rid}`);
        }
        const recoveredPub = ed25519.getPublicKey(bobRecovered.spend_seed);
        const recoveredRid = bs58.encode(recoveredPub);
        if (recoveredRid !== sent.stealth_rid) {
            throw new Error(`spend_seed → pub → rid mismatch: ${recoveredRid} != ${sent.stealth_rid}`);
        }
        console.log("    PASS: Alice → Bob round-trip end-to-end");

        // 5. Bonus: Alice → Alice (self-send, Stealth mode receiver).
        console.log("[5] Alice -> Alice (self-send) stealth value 333 micro");
        const headPre2 = await chain.head();
        const selfSent = await sendLegacyRegistryValue(chain, alice, {
            recipient_rid: alice.rid,
            amount: 333,
        });
        console.log(`    submitted txid=${selfSent.txid} stealth_rid=${selfSent.stealth_rid}`);
        let aliceRecovered = null;
        for (let i = 0; i < 60; i++) {
            const h = await chain.head();
            for await (const out of scanFromHeight(chain, {
                scan_sk_x25519: alice.x25519ScanSecret,
                scan_sk_mlkem: alice.mlKemSk,
            }, { start_height: headPre2.height, end_height: h.height, via: "sync" })) {
                if (out.tx_id === selfSent.txid) {
                    aliceRecovered = out;
                    break;
                }
            }
            if (aliceRecovered) break;
            await sleep(250);
        }
        if (!aliceRecovered) throw new Error("Alice did not recover her own stealth tx");
        if (Number(aliceRecovered.amount) !== 333) {
            throw new Error(`alice self-recovered amount=${aliceRecovered.amount}, expected 333`);
        }
        console.log("    PASS: Alice → Alice self-stealth round-trip");

        console.log("");
        console.log("=== S1c STEALTH SMOKE — ALL PASS ===");
        console.log(`  Alice→Bob   txid: ${sent.txid}`);
        console.log(`  Alice→Alice txid: ${selfSent.txid}`);
        tearDown(0);
    } catch (e) {
        console.error("S1c smoke FAILED:", e.message);
        if (e.body) console.error("body:", e.body);
        if (e.stack) console.error(e.stack.split("\n").slice(0, 6).join("\n"));
        tearDown(1);
    }
}

main().catch((e) => {
    console.error("fatal:", e);
    process.exit(99);
});
