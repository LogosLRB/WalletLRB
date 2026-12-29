# LOGOS Wallet + Messenger

## F4 public payments

[Open the current test wallet](https://lrb.agialgebra.com/wallet/). Use the same browser profile to keep local data. Paste the recipient-issued `lrbs1_` code in the regular Send field, enter the amount and review once. Never send to a legacy address as an intermediate step.

On F4, use `POST /api/submit_tx_full`. The client checks the pinned network, computes the next nonce and verifies Ed25519 and ML-DSA-65 locally. Ordinary `lrbpq2_` addresses accept repeated credits. A reusable `lrbs1_` code resolves to the same ordinary address each time. This browser reserves one attempt per destination and network. Other devices can pay it again. Choose KHE-only for a single credit enforced by the ledger (`lrbpq2_once_`). All three expose sender, destination and amount. Verify identity separately.

Set `fee` to 0 or 783 micro-LGN. Both debit `amount + 783`. See the [F4 payment, history and reset guide](../gateway/source/www/testnet-gateway/public/TESTNET_ACCESS.md).

Developers should use `src/stealth_send.js` with a pinned client and the recipient-issued code. The older registry sender and its smoke scripts are for legacy environments only. Never paste secrets into a command, website or issue report. Testnet release builds must set the network, endpoint and domain pins and the two Testnet feature flags. The default development build does not provide production pins.


## Messenger availability

The F4 site disables messaging. The following capabilities belong to other profiles. The HTTP v2 candidate signs poll, ACK and idle receipts with Ed25519 and ML-DSA-65. The relay checks registered keys, audience, freshness, nonce and delivery references. A fixed-slot empty poll can trigger one signed pad. There is no continuous cover traffic. The relay sees request types, identity and timing.

- 🔐 **Hybrid PQ crypto** — Ed25519 + ML-DSA-65 signatures, X25519 + ML-KEM-768 KEM, AES-256-GCM
- 🛡 **Wire protocol v3** — constant-size encrypted frames (8192 bytes)
- 🔁 **Double Ratchet (wire v4, opt-in)** — Signal-style PFS + PCS per contact
- ⚡ **WebSocket push delivery** — sub-second message latency at scale
- 🧅 **Tor onion endpoint** — direct .onion access via Tor Browser
- 🪪 **Wallet RID = messenger identity** — same Ed25519 keypair signs both
- 🛠 **Reproducible bundle** — `MANIFEST.sha256` shipped with every build
- 📜 **AGPL-3.0** — free for everyone, open source forever

---

## Quick start

```bash
npm install
npm test            # run the full vitest suite
npm run build       # production build → dist/app.js (single bundled file)
npm run build:dev   # same with source maps
npm run dev         # vite dev server on http://127.0.0.1:5173
```

After `build`, deploy `dist/` behind any HTTPS reverse proxy.

## Endpoint configuration

By default the wallet talks to the canonical LOGOS-LRB deployment (`logosblockchain.com` for chain, `msg.logosblockchain.com` for messenger). Forks should rebuild with their own endpoints:

```bash
LOGOS_CHAIN_URL=https://chain.example.com \
LOGOS_MSG_URL=https://msg.example.com/messenger-api \
LOGOS_ONION_URL=http://your_v3_onion_addr.onion/messenger-api \
    npm run build
```

You also need to update the `connect-src` directive in `index.html` to allow your new endpoints (CSP can't be set dynamically from JS).

## Architecture

```
src/
├── config.js                ← deployment endpoints (override via env at build time)
├── crypto/                  ← primitives wrapping @noble/*
│   ├── ed25519.js           ← signature
│   ├── ml_dsa.js            ← post-quantum signature (FIPS 204)
│   ├── x25519.js            ← DH
│   ├── ml_kem.js            ← post-quantum KEM (FIPS 203)
│   ├── aes_gcm.js           ← AEAD (SubtleCrypto, non-extractable keys)
│   ├── argon2.js            ← KDF for keystore (hash-wasm)
│   └── blake3.js            ← hash function
├── keystore/                ← password-encrypted BIP-39 seed at rest
├── messenger/
│   ├── sealed.js            ← wire v3 + v4 sealMessage / openMessage
│   ├── ratchet.js           ← Signal-style Double Ratchet (PFS + PCS)
│   ├── contacts.js          ← address book + DR state + encrypted localStorage
│   ├── mailbox.js           ← HTTP poll client + padded JSON bodies
│   ├── ws_client.js         ← WebSocket push client + auto-reconnect
│   ├── poll_service.js      ← hybrid WS-primary + poll-fallback runner
│   ├── pow_precompute.js    ← background PoW ticket pool
│   ├── sender.worker.js     ← off-main-thread crypto for sends
│   └── index.js             ← public API (decrypt, send, push ingest, dedupe)
├── ui/
│   ├── app.js               ← top-level app + session lifecycle
│   ├── screens/             ← Preact screens (Messenger, Contacts, Settings, …)
│   └── …
├── canonical.js             ← byte-exact JS port of Rust canonical signing
├── registry_flow.js         ← publish stealth identity on chain
├── rpc.js                   ← typed chain RPC client
├── derive.js                ← BIP-39 → wallet keys
└── scan_service.js          ← background stealth-output scanner
```

## Cryptography overview

### Wire v3 (default — backward compatible)
```
[ver=3 (1B)] [eph_x_pub (32B)] [kem_ct (1088B)] [nonce (12B)] [AEAD(...)]
AEAD plaintext = [sender_rid (32B) | sig_ed (64B) | sig_mldsa (3309B)
                  | msg_len (u16 BE) | message | zero_pad]
AEAD key       = blake3("LOGOS:MSG:AEAD:v2" ‖ eph_x_ss ‖ kem_ss ‖ pair_ss)
AAD            = ver ‖ eph_x_pub ‖ kem_ct
```
Encrypted v3 and v4 message frames are **8192 bytes**. This does not imply a cover schedule or constant HTTP sizes.

### Wire v4 (Double Ratchet, opt-in)
```
[ver=4 (1B)] [dhs_pub (32B)] [kem_ct (1088B)] [pn (u32 BE)] [ns (u32 BE)] [nonce (12B)] [AEAD(...)]
AEAD key = blake3("LOGOS:MSG:AEAD:v4" ‖ ratchet_mk ‖ kem_ss)
```
Per-contact ratchet state persisted (encrypted) in `localStorage`. Provides Perfect Forward Secrecy and Post-Compromise Security.

### Anti-abuse
- **PoW** — 20-bit SHA-256 anti-flood (precomputed in background while user types)
- **Balance gate** — recipient must hold ≥10 000 native tokens (configurable on server)
- **Anti-replay** — `UNIQUE(rid, seq)` server-side; HMAC-SHA512 ack tokens
- **Rate limit** — nginx per-IP + in-process per-connection on the messenger server

## Legacy WebSocket protocol

```
Client                                         Server
  ──── WSS connect /messenger-api/ws ──────────►
  ◄──── { type:"challenge", nonce:<hex> } ──────
  ──── { type:"auth", rid, sig_hex } ──────────►   (verify Ed25519 of sig over DOMAIN || nonce || rid)
  ◄──── { type:"ready" } ───────────────────────
  ◄──── { type:"frame", id, epoch, token, payload(b64) } …
  ◄──── { type:"frame", id, epoch, token, payload(b64) }
  ──── { type:"ack", acks:[{id,epoch,token}] } ──►
  ──── { type:"ping" } ────────────────────────►
  ◄──── { type:"pong" } ───────────────────────
```

Server only accepts subscriptions for RIDs whose Ed25519 signature verifies and which pass the balance gate.

## Reproducible builds

Every release bundle ships a `MANIFEST.sha256` containing SHA-256 hashes of every file in `dist/`. Verify before unlocking your wallet:

```bash
curl -O https://your-deployment/wallet/MANIFEST.sha256
sha256sum -c MANIFEST.sha256
```

`<script integrity="sha384-...">` SRI in `index.html` independently binds `app.js` and `asset-index.css`.

## Threat model

The wallet defends against:
- **Network attackers** (ISP, WiFi sniffer) — TLS 1.3 + AEAD content
- **Cloudflare / proxy compromise** — pinned cert FR↔UK; msg.* DNS-only path bypasses CF entirely
- **Messenger server compromise** — server only holds opaque AEAD blobs; cannot decrypt content
- **Quantum adversary** — ML-KEM-768 for confidentiality, ML-DSA-65 for sender authenticity
- **Replay / spam** — PoW + UNIQUE(rid,seq) + balance gate
- **Long-term key compromise (DR enabled)** — past messages remain confidential

The wallet does **not** defend against:
- **Compromised endpoint device** (malware, screen recorder, malicious extension)
- **Loss of BIP-39 seed** (single point of failure — write it down on paper)
- **Coercion of the user** (rubber-hose, legal compulsion)
- **Statistical traffic analysis with a state-level adversary across many sessions** (frame padding leaves timing visible)

## Contributing

Pull requests welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for development setup, coding style, and the test matrix.

To report a security vulnerability, **do not open a public issue**. Email the maintainers per [`SECURITY.md`](SECURITY.md).

## License

This project is licensed under the **GNU Affero General Public License v3.0**. See [`LICENSE`](LICENSE) for the full text.

In short: you may use, copy, modify and redistribute this software, including running it as a service. If you run a modified version as a network service, you **must** make the modified source available to users of that service.

## Acknowledgements

- [`@noble/curves`](https://github.com/paulmillr/noble-curves), [`@noble/hashes`](https://github.com/paulmillr/noble-hashes), [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) — Paul Miller's audited cryptography libraries
- [`@scure/bip39`](https://github.com/paulmillr/scure-bip39) — BIP-39 implementation
- [`hash-wasm`](https://github.com/Daninet/hash-wasm) — Argon2id via WebAssembly
- [`preact`](https://preactjs.com/), [`htm`](https://github.com/developit/htm) — minimal UI runtime
- Signal Protocol Documentation — Double Ratchet algorithm reference
