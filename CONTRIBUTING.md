# Contributing to LOGOS Wallet

Thanks for your interest! This is a security-critical codebase — please read this guide before opening a PR.

## Development setup

```bash
git clone https://github.com/LogosLRB/WalletLRB.git
cd wallet
npm install
npm test
```

Node ≥ 20 is required (we use top-level await + native crypto APIs).

## Pre-PR checklist

- [ ] `npm test` passes (vitest, no skipped tests)
- [ ] `npm run build` produces a clean bundle (no warnings)
- [ ] If you touched protocol or crypto code, smoke tests pass:
  - `node test_v3_local.mjs`
  - `node test_v4_roundtrip.mjs`
  - `node test_ratchet.mjs`
- [ ] No new TODO/FIXME without an issue link
- [ ] No new dependencies without justification in the PR description

## Coding style

- Modern JavaScript (ES2022+, modules)
- Preact + htm tagged-template UI (no JSX, no Babel)
- 4-space indent, no trailing whitespace
- Explicit `import { x } from "y"` — no namespace imports unless wrapping a foreign module
- Crypto wrappers must reject malformed inputs with `TypeError` early; never return `null`/`undefined` on invalid bytes
- Localised user-facing strings live alongside the screens (`src/ui/screens/*.js`) — Russian fallback is acceptable until a proper i18n layer lands

## Touching the wire protocol

The wire protocol is **versioned in the first byte** of every frame:
- `v2` (legacy) — backward-compat decode only; do NOT emit
- `v3` — current default; constant 8192 bytes
- `v4` — Double Ratchet; opt-in via Settings toggle

If you need a new protocol revision, bump the version byte. **Never modify the AEAD key derivation, AAD layout, or canonical signing bytes for an existing version** — clients in the wild already serialised messages under those rules and any change breaks decryption.

When adding a version, also extend the receive dispatcher in `src/messenger/index.js::_processFrame` and the test fixtures in the root `test_*.mjs` files.

## Touching crypto

All cryptographic primitives live under `src/crypto/`. They wrap audited libraries (`@noble/*`, `hash-wasm`). The wrappers enforce byte-size checks at the boundary so the rest of the codebase can trust the inputs.

**Do not roll your own primitives.** If you need a new operation, add a thin wrapper that delegates to `@noble/*` and include byte-length assertions in the test suite (`test/crypto/*.test.js`).

## Touching the messenger server

The server lives in a separate repo. PRs to this client must not assume new server behaviour without a corresponding server PR landing first. If you're proposing a new endpoint or message type, please file an issue describing both sides before coding.

## Reporting bugs

Open an issue describing:
1. What you did
2. What you expected to happen
3. What actually happened
4. Browser / OS / wallet version (Settings → "О кошельке")

For UI bugs, please include a screenshot if possible.

## Reporting security vulnerabilities

**Do not open a public issue.** See [`SECURITY.md`](SECURITY.md) for the disclosure process.

## License

By contributing you agree that your contributions will be licensed under the project's **AGPL-3.0-or-later** license. See [`LICENSE`](LICENSE).
