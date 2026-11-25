#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Pebble (Let's Encrypt's local test CA) and its challenge test server back the anvil-acme
# tests. They are test-time binaries, pinned here, and reinstalled when absent or at another version.
PEBBLE_VERSION=v2.10.3
gobin="$(go env GOPATH)/bin"
installed() { go version -m "$gobin/$1" 2>/dev/null | awk '$1 == "mod" { print $3 }'; }
for tool in pebble pebble-challtestsrv; do
    if [ ! -x "$gobin/$tool" ] || [ "$(installed "$tool")" != "$PEBBLE_VERSION" ]; then
        GOBIN="$gobin" go install "github.com/letsencrypt/pebble/v2/cmd/$tool@$PEBBLE_VERSION"
    fi
    echo "$tool: $(installed "$tool")"
done

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
~/.cargo/bin/cargo-deny check
