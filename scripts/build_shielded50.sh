#!/bin/sh
# Build from the same checkout as the wallet with Cargo's locked dependency set.
set -eu
cd "$(dirname "$0")/.."
commit=$(git rev-parse HEAD)
target=$(mktemp -d "$PWD/.shielded-build-XXXXXX")
trap 'rm -rf "$target"' EXIT
cargo build --manifest-path ../core/source/shielded-wallet/Cargo.toml \
    --locked --release --features v2 --target wasm32-unknown-unknown --target-dir "$target"
node scripts/embed_shielded50.mjs "$target/wasm32-unknown-unknown/release/logos_shielded_wallet.wasm" "$commit"
