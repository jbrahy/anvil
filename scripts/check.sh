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

# Two e2e tests hold about 260 connections each; raise a low soft file descriptor limit
# (macOS defaults to 256), and carry on when the hard limit does not allow it.
[ "$(ulimit -n)" = unlimited ] || [ "$(ulimit -n)" -ge 4096 ] || ulimit -n 4096 2>/dev/null || true

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# The released payment helper must hold no test hooks; only a release build can show it.
# A filter that matches no test passes, so the line with the one test is looked for.
hooks=$(cargo test --release -p anvil-pay --test program -- --exact the_test_hooks_are_in_debug_builds_only | tee -a /dev/stderr)
grep -q '^test result: ok. 1 passed' <<< "$hooks"
~/.cargo/bin/cargo-deny check
