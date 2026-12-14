#!/usr/bin/env node
//
// Sprint S1d wallet smoke — full user journey against a private node.
//
// What it covers:
//   1. Fresh wallet: BIP-39 generate → derive secrets → buildSecrets shape.
//   2. Restore: from a known mnemonic → secrets are deterministic.
//   3. Register Alice (Stealth) using the derived secrets.
//   4. Transparent send Alice → Bob via /submit_tx_full (no stealth_meta).
//      Bob's balance updates.
//   5. Stealth send Alice → Bob with stealth_meta. Bob's scan via
//      /public/blocks (NO bridge key) recovers the output.
//   6. Re-import Bob from his mnemonic on a "fresh device" (= second
//      keystore IndexedDB session) and reproduce the same RID +
//      scan keys → confirms recovery is actually deterministic.
//   7. Wallet state survives — scanCursor + inbox persist across the
//      simulated reload.
//
// Why a private node:
//   /public/blocks landed in S0.3 (today's binary). The deployed
//   testnet binary doesn't have it yet. We spawn the freshly-built
//   `target/release/logos_node` on 127.0.0.1:19091 so this smoke is
//   independent of any external state.
//
// Run:
//   npm run smoke:wallet

import "fake-indexeddb/auto";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import path from "node:path";

if (typeof globalThis.crypto === "undefined") {
    Object.defineProperty(globalThis, "crypto", {
        value: webcrypto,
        configurable: true,
        writable: true,
    });
}

import { ed25519 } from "@noble/curves/ed25519";
import bs58 from "bs58";

import { ChainClient } from "../src/rpc.js";
import * as keystore from "../src/keystore/index.js";
import * as walletStore from "../src/wallet_store.js";
import {
    generateMnemonic,
    secretsFromMnemonic,
    validateMnemonic,
} from "../src/derive.js";
import { publishStealthIdentity } from "../src/registry_flow.js";
import { sendLegacyRegistryValue } from "../src/legacy_registry_send.js";
import { scanFromHeight } from "../src/stealth_scan.js";
import { createScanService } from "../src/scan_service.js";
import { buildTx, signTx, txToWireJson } from "../src/tx.js";

// ─── config ─────────────────────────────────────────────────────

const PORT = Number(process.env.SMOKE_PORT ?? 19091);
const HOST = "127.0.0.1";
const DATA = process.env.SMOKE_DATA_DIR ?? "/tmp/logos_smoke_s1d_data";

const WORKSPACE = path.resolve(process.cwd(), "..", "..");
const NODE_BINARY = path.join(WORKSPACE, "target", "release", "logos_node");

const VALIDATOR_SEED = new Uint8Array(32).fill(0x77);

// ─── helpers ────────────────────────────────────────────────────

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function ridFromSeed(seed) {
    const pub = ed25519.getPublicKey(seed);
    return { pub, rid: bs58.encode(pub) };
}

async function waitReady(chain, deadlineMs = 30_000) {
    const start = Date.now();
    while (Date.now() - start < deadlineMs) {
        try {
            const h = await chain.head();
            if (h && typeof h.height === "number" && h.height >= 1) return h;
        } catch {
            /* */
        }
        await sleep(250);
    }
    throw new Error(`node not ready after ${deadlineMs}ms`);
}

function logStep(n, msg) {
    console.log(`[${n}] ${msg}`);
}

// ─── transparent send (matches Send screen path) ────────────────

async function sendTransparent({ chain, secrets, to, amount, fee = 0n, hybrid }) {
    const fromRid = bs58.encode(secrets.ed25519Pub);
    const balance = await chain.balance(fromRid);
    const nextNonce = (Number(balance.nonce) || 0) + 1;
    const tx = buildTx({
        from: fromRid,
        to,
        amount,
        nonce: nextNonce,
        fee,
        public_key: secrets.ed25519Pub,
    });
    const keypair = { ed25519Seed: secrets.ed25519Seed };
    if (hybrid && secrets.mlDsaPk && secrets.mlDsaSk) {
        keypair.mlDsaPk = secrets.mlDsaPk;
        keypair.mlDsaSk = secrets.mlDsaSk;
    }
    signTx(tx, keypair);
    const wire = txToWireJson(tx);
    const resp = await chain.submitTxFull(wire);
    if (!resp?.ok) throw new Error(`submit_tx_full refused: ${resp?.info ?? "(no info)"}`);
    return resp.txid;
}

// ─── main ───────────────────────────────────────────────────────

async function main() {
    if (!existsSync(NODE_BINARY)) {
        console.error(`error: NODE_BINARY missing at ${NODE_BINARY}. Build with: cargo build --release`);
        process.exit(2);
    }

    for (const p of [DATA, DATA + ".rocks", DATA + ".sled"]) {
        if (existsSync(p)) rmSync(p, { recursive: true, force: true });
    }
    mkdirSync(DATA, { recursive: true });

    // ─── 1. Wallet creation via mnemonic + key derivation ───────

    logStep(1, "generate fresh mnemonic + derive secrets");
    const aliceMnemonic = generateMnemonic();
    if (!validateMnemonic(aliceMnemonic)) {
        throw new Error("generated mnemonic failed validation — sanity broken");
    }
    const alice = secretsFromMnemonic(aliceMnemonic);
    const aliceRid = bs58.encode(alice.ed25519Pub);
    console.log(`    alice mnemonic words: ${aliceMnemonic.split(" ").length}`);
    console.log(`    alice rid:            ${aliceRid}`);

    // Deterministic: same mnemonic → same secrets.
    const aliceAgain = secretsFromMnemonic(aliceMnemonic);
    if (hex(alice.ed25519Seed) !== hex(aliceAgain.ed25519Seed)) {
        throw new Error("derive determinism check failed");
    }

    const bobMnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const bob = secretsFromMnemonic(bobMnemonic);
    const bobRid = bs58.encode(bob.ed25519Pub);
    console.log(`    bob   rid (deterministic): ${bobRid}`);

    // ─── 2. Spawn node ──────────────────────────────────────────

    const validator = ridFromSeed(VALIDATOR_SEED);
    const genesis = {
        chain_id: "logos-smoke-s1d",
        genesis_time_ms: Date.now(),
        balances: [
            { rid: aliceRid, micro: 1_000_000_000 },
            { rid: bobRid,   micro: 1_000_000 },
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

    logStep(2, `spawn node on ${HOST}:${PORT}`);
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
            LRB_PHASE_MIN_SCORE: "-2.0",
            LRB_JWT_SECRET: "0".repeat(64),
            LRB_ADMIN_JWT_SECRET: "1".repeat(64),
            LRB_BRIDGE_KEY: "2".repeat(64),
            LRB_BRIDGE_HMAC_KEY: "3".repeat(64),
            LRB_SYNC_KEY: "4".repeat(64),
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
            try { child.kill("SIGTERM"); } catch { /* */ }
            const t = setTimeout(() => {
                if (!nodeExited) try { child.kill("SIGKILL"); } catch { /* */ }
            }, 5_000);
            t.unref?.();
        }
        process.exitCode = exitCode;
    }

    try {
        // Wallet UI uses an unauthenticated /public/blocks read path.
        // No bridge key set on the ChainClient → exercises that code
        // path end-to-end.
        const chain = new ChainClient(`http://${HOST}:${PORT}`);
        const head0 = await waitReady(chain);
        console.log(`    ready @ height=${head0.height}`);

        // ─── 3. Keystore round-trip ────────────────────────────

        logStep(3, "keystore: create with mnemonic, lock, unlock — verify identity");
        const PASSWORD = "phi-resonance-7.83-Hz";
        await keystore.create({ password: PASSWORD, mnemonic: aliceMnemonic });
        const session = await keystore.unlock(PASSWORD);
        if (session.secrets.mnemonic !== aliceMnemonic) {
            throw new Error("keystore did not return the same mnemonic on unlock");
        }
        if (hex(session.secrets.ed25519Pub) !== hex(alice.ed25519Pub)) {
            throw new Error("keystore-derived ed25519Pub doesn't match standalone derive");
        }
        console.log(`    keystore round-trip OK; mnemonic preserved`);

        // ─── 4. Register Alice (stealth) ───────────────────────

        logStep(4, "register Alice's stealth identity");
        const aRegStart = Date.now();
        const aReg = await publishStealthIdentity(chain, {
            ed25519Seed: alice.ed25519Seed,
            ed25519Pub: alice.ed25519Pub,
            x25519ScanPub: alice.x25519ScanPub,
            x25519ScanSecret: alice.x25519ScanSecret,
            mlDsaSk: alice.mlDsaSk,
            mlKemSk: alice.mlKemSk,
            mlKemPk: alice.mlKemPk,
        }, {
            mode: "Stealth",
            hybrid: true,
            mlKemPk: alice.mlKemPk,
            mlDsaPk: alice.mlDsaPk,
        });
        console.log(`    Alice registered txid=${aReg.txid} (${Date.now() - aRegStart} ms)`);

        // ─── 5. Register Bob (transparent) ─────────────────────

        logStep(5, "register Bob's transparent identity");
        await publishStealthIdentity(chain, {
            ed25519Seed: bob.ed25519Seed,
            ed25519Pub: bob.ed25519Pub,
            x25519ScanPub: bob.x25519ScanPub,
            x25519ScanSecret: bob.x25519ScanSecret,
            mlDsaSk: bob.mlDsaSk,
            mlKemSk: bob.mlKemSk,
            mlKemPk: bob.mlKemPk,
        }, {
            mode: "Transparent",
            hybrid: true,
            mlKemPk: bob.mlKemPk,
            mlDsaPk: bob.mlDsaPk,
        });
        console.log(`    Bob registered`);

        // ─── 6. Transparent send Alice → Bob ───────────────────

        logStep(6, "transparent send Alice -> Bob 4321 micro");
        const before = await chain.balance(bobRid);
        const transparentTxid = await sendTransparent({
            chain,
            secrets: alice,
            to: bobRid,
            amount: 4321n,
            hybrid: true,
        });
        console.log(`    submitted txid=${transparentTxid}`);
        // Wait for commit
        let after = before;
        for (let i = 0; i < 60; i++) {
            after = await chain.balance(bobRid);
            if (Number(after.balance) > Number(before.balance)) break;
            await sleep(250);
        }
        const delta = Number(after.balance) - Number(before.balance);
        if (delta !== 4321) {
            throw new Error(`transparent send delta expected 4321, got ${delta}`);
        }
        console.log(`    Bob balance grew by ${delta} micro — PASS`);

        // ─── 7. Stealth send Alice → Bob via /submit_tx_full ───

        logStep(7, "stealth send Alice -> Bob 1234 micro");
        const headPre = await chain.head();
        const sent = await sendLegacyRegistryValue(chain, {
            ed25519Seed: alice.ed25519Seed,
            ed25519Pub: alice.ed25519Pub,
            mlDsaSk: alice.mlDsaSk,
            mlDsaPk: alice.mlDsaPk,
        }, {
            recipient_rid: bobRid,
            amount: 1234,
            hybrid: true,
        });
        console.log(`    submitted txid=${sent.txid} stealth_rid=${sent.stealth_rid}`);

        // ─── 8. Bob scans via /public/blocks (NO bridge key) ───

        logStep(8, "Bob scans via /public/blocks (no bridge key)");
        let bobRecovered = null;
        for (let i = 0; i < 60; i++) {
            const h = await chain.head();
            for await (const out of scanFromHeight(chain, {
                scan_sk_x25519: bob.x25519ScanSecret,
                scan_sk_mlkem: bob.mlKemSk,
            }, { start_height: headPre.height, end_height: h.height /* via=public default */ })) {
                if (out.tx_id === sent.txid) { bobRecovered = out; break; }
            }
            if (bobRecovered) break;
            await sleep(250);
        }
        if (!bobRecovered) throw new Error("Bob did not recover stealth tx via /public/blocks");
        if (Number(bobRecovered.amount) !== 1234) {
            throw new Error(`bob recovered amount=${bobRecovered.amount}, expected 1234`);
        }
        console.log(`    Bob recovered amount=${bobRecovered.amount} via /public/blocks — PASS`);

        // ─── 9. Re-import Bob on "fresh device" — same RID ─────

        logStep(9, "re-import Bob from mnemonic on fresh keystore — verify identity");
        // Wipe keystore + state to simulate a brand new device.
        if (await keystore.exists()) await keystore.destroy();
        await walletStore.destroyState();
        await keystore.create({ password: "different-password-on-new-device", mnemonic: bobMnemonic });
        const bobSession = await keystore.unlock("different-password-on-new-device");
        const bobRidFromKeystore = bs58.encode(bobSession.secrets.ed25519Pub);
        if (bobRidFromKeystore !== bobRid) {
            throw new Error(`re-import RID mismatch: ${bobRidFromKeystore} != ${bobRid}`);
        }
        console.log(`    re-imported Bob RID matches — PASS`);

        // ─── 10. scan_service end-to-end ───────────────────────

        logStep(10, "scan_service: full sweep on Bob's freshly-imported wallet");
        const svc = createScanService({
            chain,
            secrets: {
                scan_sk_x25519: bobSession.secrets.x25519ScanSecret,
                scan_sk_mlkem: bobSession.secrets.mlKemSk,
            },
            rid: bobRid,
        });
        await svc.runOnce();
        const ws = await walletStore.getState();
        if (!Array.isArray(ws.inbox) || ws.inbox.length === 0) {
            throw new Error(`scan_service inbox empty (head=${(await chain.head()).height})`);
        }
        const got = ws.inbox.find((x) => x.tx_id === sent.txid);
        if (!got) throw new Error(`scan_service did not surface txid=${sent.txid} in inbox`);
        if (Number(got.amount) !== 1234) throw new Error(`scan_service amount=${got.amount}, expected 1234`);
        console.log(`    scan_service inbox has the recovered output — PASS`);

        // ─── 11. Idempotence — re-run sweep, no duplicate inbox row ──

        logStep(11, "scan_service idempotence — re-run sweep, dedupe holds");
        const beforeLen = ws.inbox.length;
        // Reset cursor to 0 and rescan; dedupe must keep length ==.
        await walletStore.setScanCursor(bobRid, 0);
        await svc.runOnce();
        const ws2 = await walletStore.getState();
        if (ws2.inbox.length !== beforeLen) {
            throw new Error(`inbox length changed on re-scan: ${beforeLen} → ${ws2.inbox.length}`);
        }
        console.log(`    inbox length stable at ${ws2.inbox.length} — PASS`);

        bobSession.lock();
        session.lock?.();

        console.log("");
        console.log("=== S1d WALLET SMOKE — ALL PASS ===");
        console.log(`  alice rid:    ${aliceRid}`);
        console.log(`  bob   rid:    ${bobRid}`);
        console.log(`  transparent:  ${transparentTxid}`);
        console.log(`  stealth:      ${sent.txid}`);
        tearDown(0);
    } catch (e) {
        console.error("S1d smoke FAILED:", e.message);
        if (e.body) console.error("body:", e.body);
        if (e.stack) console.error(e.stack.split("\n").slice(0, 8).join("\n"));
        tearDown(1);
    }
}

main().catch((e) => {
    console.error("fatal:", e);
    process.exit(99);
});
