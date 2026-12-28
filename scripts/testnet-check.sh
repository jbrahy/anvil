#!/usr/bin/env bash
# Pays anvil with real test-network payments and confirms each one on chain. Run it before
# every release that carries the x402 gate; see docs/x402-testnet.md. Not part of check.sh:
# it needs the internet and test USDC. Never use a wallet that holds real funds.
#
# The two wallets are made on the first run and kept, mode 600, in `.superpowers/testnet` of
# the main checkout, so every worktree uses the same ones. The payer spends 0.02 test USDC a
# run (0.03 with a `cdp.key` there, which adds the Coinbase facilitator).
# Exit: 0 passed, 1 failed, 2 the payer needs test USDC.
set -euo pipefail
cd "$(dirname "$0")/.."

common=$(git rev-parse --path-format=absolute --git-common-dir)
dir="$(dirname "$common")/.superpowers/testnet"
http=${ANVIL_TESTNET_PORT:-18098} https=$((${ANVIL_TESTNET_PORT:-18098} + 1)) origin=$((${ANVIL_TESTNET_PORT:-18098} + 2))
usdc=0x036CbD53842c5426634e7929541eC2318f3dCF7e # USDC on Base Sepolia
rpc=${ANVIL_TESTNET_RPC:-https://sepolia.base.org}
page="testnet-check page $$"
anvil='' pages=''
stop() { [ -z "$anvil" ] || { kill "$anvil" 2>/dev/null || true; wait "$anvil" 2>/dev/null || true; anvil=''; }; }
trap 'stop; [ -z "$pages" ] || kill "$pages" 2>/dev/null || true' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

umask 077
mkdir -p "$dir/certs/a" "$dir/page"
cargo build --locked -q -p anvil
(cd tools/x402-payclient && go build -o "$dir/payclient" .)
(cd tools/payment-client && npm ci --ignore-scripts --silent --no-audit --no-fund)
for w in payer receiver; do
    [ -f "$dir/$w.key" ] || "$dir/payclient" -new-key "$dir/$w.key" | awk '{ print $2 }' > "$dir/$w.address"
done
payer=$(cat "$dir/payer.address") receiver=$(cat "$dir/receiver.address")

# call <method> <params json>: the result, as JSON.
call() {
    curl -sS -m 20 "$rpc" -H 'content-type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" |
        python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("result")))'
}
have=$(call eth_call "[{\"to\":\"$usdc\",\"data\":\"0x70a08231000000000000000000000000${payer#0x}\"},\"latest\"]" |
    python3 -c 'import json,sys; print(int(json.load(sys.stdin), 16))') || fail "no balance from $rpc"
echo "payer $payer holds $have units of test USDC (10000 a payment)"
if [ "$have" -lt 30000 ]; then
    echo "Fund it: https://faucet.circle.com, network Base Sepolia, address $payer" >&2
    exit 2
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost" -keyout "$dir/certs/a/privkey.pem" \
    -out "$dir/certs/a/fullchain.pem" 2>/dev/null
echo "$page" > "$dir/page/index.html"
python3 -m http.server "$origin" --bind 127.0.0.1 --directory "$dir/page" >/dev/null 2>&1 &
pages=$!

# start <log> <facilitator lines>: anvil on both ports, ready to serve.
start() {
    cat > "$dir/anvil.toml" <<T
[x402]
pay_to = "$receiver"
price = "0.01"
network = "eip155:84532"
asset = "$usdc"
asset_decimals = 6
asset_name = "USDC"
asset_version = "2"
max_authorization_seconds = 3600 # the Go client signs for an hour, whatever is offered
payment_auth = true
$2
[tls]
cert_dir = "$dir/certs"
default_cert = "a"

[upstreams.demo]
servers = ["127.0.0.1:$origin"]

[sites.demo]
upstream = "demo"

[[listeners]]
name = "http"
bind = ["127.0.0.1:$http"]
default_site = "demo"
[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = {} }]

[[listeners]]
name = "https"
bind = ["127.0.0.1:$https"]
tls = "auto"
default_site = "demo"
[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = {} }]
T
    target/debug/anvil validate "$dir/anvil.toml" >/dev/null || fail "the config is refused"
    target/debug/anvil run "$dir/anvil.toml" > "$1" 2>&1 &
    anvil=$!
    for _ in $(seq 50); do
        kill -0 "$anvil" 2>/dev/null || { cat "$1" >&2; fail "anvil stopped"; }
        curl -s -m 1 -o /dev/null -A Mozilla/5.0 "http://127.0.0.1:$http/" && return
        sleep 0.2
    done
    fail "anvil does not answer on port $http"
}

# on_chain <name> <transaction>: the transaction succeeded and moved 0.01 from payer to receiver.
on_chain() {
    [[ "$2" =~ ^0x[0-9a-fA-F]{64}$ ]] || fail "$1: no transaction hash in the receipt"
    local r=null
    for _ in $(seq 30); do
        r=$(call eth_getTransactionReceipt "[\"$2\"]") || r=null
        [ "$r" != null ] && break
        sleep 2
    done
    python3 - "$r" "$usdc" "$payer" "$receiver" <<'P' || fail "$1: $2 is not the expected transfer"
import json, sys
r, usdc, payer, receiver = json.loads(sys.argv[1]), *[a.lower() for a in sys.argv[2:]]
transfer = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
topic = lambda a: "0x" + a[2:].rjust(64, "0")
want = [transfer, topic(payer), topic(receiver)]
sys.exit(not (r and r["status"] == "0x1" and sum(
    l["address"].lower() == usdc and [t.lower() for t in l["topics"]] == want and int(l["data"], 16) == 10000
    for l in r["logs"]) == 1))
P
    ok "$1: 0.01 moved on chain, https://sepolia.basescan.org/tx/$2"
}

# pay_x402 <name>: pays over http with the x402 project's own client.
pay_x402() {
    local out
    out=$("$dir/payclient" -key "$dir/payer.key" -url "http://127.0.0.1:$http/") || fail "$1: the client failed"
    grep -q '^status: 200' <<< "$out" || { echo "$out" >&2; fail "$1: not paid"; }
    on_chain "$1" "$(sed -n 's/^Payment-Response: .*"transaction":"\([^"]*\)".*/\1/p' <<< "$out")"
}

bot='testbot/1.0 (+bot)' ca="$dir/certs/a/fullchain.pem"
start "$dir/public.log" 'facilitator = "https://x402.org/facilitator"
auth = "none"'

[ "$(curl -s -A Mozilla/5.0 "http://127.0.0.1:$http/")" = "$page" ] || fail "a person is charged"
ok "a person reads the page free"
for url in "http://127.0.0.1:$http/" "https://localhost:$https/"; do
    head=$(curl -s --cacert "$ca" -A "$bot" -D - -o "$dir/refused" "$url")
    grep -q ' 402' <<< "$(head -1 <<< "$head")" || fail "a bot is not charged on $url"
    grep -qi '^payment-required:' <<< "$head" || fail "no offer on $url"
    ! grep -q "$page" "$dir/refused" || fail "the page is given away on $url"
done
grep -qi '^www-authenticate: *payment ' <<< "$head" || fail "no Payment challenge over https"
ok "a bot gets 402 and an offer; over https a Payment challenge too"

pay_x402 "x402, public facilitator"
out=$(NODE_EXTRA_CA_CERTS="$ca" node tools/payment-client/pay.mjs "$dir/payer.key" "https://localhost:$https/") ||
    { echo "$out" >&2; fail "Payment scheme: not paid"; }
grep -q "$page" <<< "$out" || fail "Payment scheme: paid, but not the page"
on_chain "Payment scheme, public facilitator" "$(sed -n 's/^receipt: .*"reference":"\([^"]*\)".*/\1/p' <<< "$out")"
stop
[ "$(grep -c '"x402":"paid"' "$dir/public.log")" = 2 ] || fail "the access log does not have two paid requests"
[ "$(grep -c '"payment_protocol":"payment"' "$dir/public.log")" -ge 1 ] || fail "the access log misses the Payment scheme"
ok "the access log has both payments"

if [ -f "$dir/cdp.key" ]; then
    start "$dir/cdp.log" "facilitator = \"https://api.cdp.coinbase.com/platform/v2/x402\"
auth = \"cdp\"
credentials_file = \"$dir/cdp.key\""
    pay_x402 "x402, Coinbase facilitator"
    stop
else
    echo "SKIPPED: the Coinbase facilitator, no $dir/cdp.key"
fi
echo "PASSED: $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo ' with uncommitted changes')"
