# Changelog

All notable changes to this project are documented here. Format roughly follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased · LRB15
- Reject mismatched balance accounts, amounts or nonces outside the exact unsigned range, and inconsistent head and finalized heights before updating the UI.

## [0.587.0] - 2026-06-02

### Added
- `src/config.js` — central endpoint config, overridable via build-time env vars
- `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`
- Top-of-file copyright headers across all source files
- AGPL-3.0 license

### Changed
- Tightened CSP `connect-src` from `'self' http: https:` to an explicit allow-list
- Receive decryption now yields to the event loop every 8 contacts so the UI stays responsive with 100+ contacts
- Updated README from the v560 sprint stub to current architecture

### Fixed
- Automatic fallback from Tor onion endpoint to `msg.*` after 3 consecutive failures (no Tor browser → user no longer stuck on "sending forever")
- In-memory dedupe of frame IDs prevents the WS-push-then-poll-race double-render
- Live UI refresh on incoming WebSocket frames via `logos:messenger:update` CustomEvent

## [0.586.0] - 2026-06-02

### Fixed
- WebSocket push + polling no longer double-process the same frame (in-memory dedupe by `frame.id`)
- Incoming messages now repaint the open chat without navigating away and back

## [0.585.0] - 2026-06-02

### Changed
- PoW lowered from 22 to 20 bits (16× faster send: ~0.3 s instead of 5 s)
- Background pre-compute of PoW tickets while the user is typing → first send is instant

## [0.584.0] - 2026-06-01

### Added
- WebSocket `/ws` endpoint with Ed25519-challenge auth and 25-second cover heartbeat
- Hybrid `poll_service`: WS primary, HTTP poll fallback
- Browser `ws_client.js` with exponential reconnect backoff and batched acks

### Changed
- Frame delivery latency: < 1 s when both peers are online (was 8–16 s with pure poll)

## [0.583.0] - 2026-06-01

### Fixed
- Background poll now runs for the **entire session**, not only while the `/messenger` screen is open

## [0.582.0] - 2026-06-01

### Added
- Wire protocol v4 (Signal-style Double Ratchet, opt-in)
- Strict ML-DSA mode toggle
- Cover frames byte-indistinguishable from real frames (random IDs, random tokens, wire-v3-shaped payload)
- `POST /identity/lookup` — RID no longer in URL path or server logs
- Constant-size request body padding (`_p` field)
- `MANIFEST.sha256` shipped with every build for reproducibility check
- SSH key-only on the messenger server

## [0.580.0] - 2026-06-01

### Added
- Wire protocol v3 — constant 8192-byte frames + ML-DSA-65 verify
- WebSocket-deficient background poll service
- Frame TTL + janitor on the messenger server
- nginx pinned TLS for the FR↔UK upstream
- Authentication gate on `/diag/*`, `/metrics`, `/dbinfo`
- Per-IP rate-limit on the messenger API

### Fixed
- Critical: `createScanService` was unreachable after an early `return` in the session-effect cleanup — incoming stealth payments were silently lost
- Critical: ML-DSA-65 signatures were extracted but never verified in `openMessage`
- Random `seq` via `crypto.getRandomValues` instead of timestamp+random (no more drift collisions)

## Older

Earlier versions (v555–v579) are documented in the project history.

## Unreleased · LRB14 wallet candidate

- Verify the configured network before authorizing a protected payment. Missing or inconsistent network information prevents that payment. Existing accounts require an explicit choice.
- Separate local submission, inclusion and finality reported by the selected node. Match a receipt to the signed transaction before displaying a final state.
- Refuse unsupported partial stake withdrawals before signing.
- Test message key progression, peer DH changes, out-of-order delivery and session serialization without logging key fragments.

A protected address conceals the underlying public key until a spend reveals it. Payment amounts, links and network metadata require separate privacy assessment. A node-reported status does not independently verify a quorum certificate. The messaging tests do not establish post-quantum recovery after compromise.

### Integration checks

Run `npm ci` with a supported Node version. Set `LRB_CANONICAL_HELPER` to the matching executable supplied by the node build for cross-language tests. Run `npm test -- --maxWorkers=1`, `npm run build`, `node test_v3_local.mjs`, `node test_v4_roundtrip.mjs` and `node test_ratchet.mjs`. For the optional offline vector check, follow the fixture instructions in scripts/acvp.mjs. Use an independently verified network configuration for the target deployment. Do not derive trust from a reply by the RPC being checked.

## Testnet D web v48.1 · 2026-12-14

- Optional single-payment statement under history. Check the recipient code over
  an authenticated independent channel before export. Only the requester's
  current browser session can decrypt the response with its ephemeral keys.
  Approval is local. No identity service, legal mandate or proof of the file
  sender's identity is provided. The auditor can retain or redistribute plaintext.
- Sender authorization is verified separately from quorum inclusion. For
  independent inclusion verification keep the full ledger receipt. Both amounts
  and transaction endpoints remain public on this network.
- The explorer verifier additionally checks the two block author signatures.
  No change to network pins, wallet seeds, signatures, balances or consensus.
