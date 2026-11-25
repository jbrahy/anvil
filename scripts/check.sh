#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Pebble (Let's Encrypt's local test CA) and its challenge test server back the anvil-acme
# tests. They are test-time binaries, pinned here and installed only when absent.
PEBBLE_VERSION=v2.10.3
gobin="$(go env GOPATH)/bin"
for tool in pebble pebble-challtestsrv; do
    if [ ! -x "$gobin/$tool" ]; then
        GOBIN="$gobin" go install "github.com/letsencrypt/pebble/v2/cmd/$tool@$PEBBLE_VERSION"
    fi
    echo "$tool: $(go version -m "$gobin/$tool" | awk '$1 == "mod" { print $3 }')"
done

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
~/.cargo/bin/cargo-deny check
