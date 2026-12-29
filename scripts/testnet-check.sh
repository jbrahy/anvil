#!/usr/bin/env bash
# Pays anvil with real test-network payments, confirms each one on chain, then asks for each
# page again, which must cost nothing. Run it before
# every release that carries the x402 gate; see docs/x402-testnet.md. Not part of check.sh:
# it needs the internet, test USDC and test ETH. Never use a wallet that holds real funds.
#
# The required run goes through our own payment helper, anvil-pay, which is restarted in the
# middle while anvil keeps running. x402.org's facilitator is an extra: it is run and reported,
# and cannot fail the check.
#
# The three wallets are made on the first run and kept, mode 600, in `.superpowers/testnet` of
# the main checkout, so every worktree uses the same ones; the helper's journal is there too.
# The payer spends 0.02 test USDC a run for the helper, 0.02 more for x402.org and 0.01 with a
# `cdp.key` there, which adds the Coinbase facilitator. `gas.key` pays the helper's gas, about
# 0.0000012 test ETH a run.
# Exit: 0 passed, 1 failed, 2 a wallet needs test money.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-target}

common=$(git rev-parse --path-format=absolute --git-common-dir)
dir=${ANVIL_TESTNET_DIR:-$(dirname "$common")/.superpowers/testnet}
http=${ANVIL_TESTNET_PORT:-18098} https=$((${ANVIL_TESTNET_PORT:-18098} + 1)) origin=$((${ANVIL_TESTNET_PORT:-18098} + 2))
usdc=0x036CbD53842c5426634e7929541eC2318f3dCF7e # USDC on Base Sepolia
# Two nodes run by different people: the helper believes what both say. Either URL may hold an
# API key, so neither is printed.
rpc=${ANVIL_TESTNET_RPC:-https://sepolia.base.org}
rpc2=${ANVIL_TESTNET_RPC2:-https://base-sepolia-rpc.publicnode.com}
gas_faucet=https://portal.cdp.coinbase.com/onchain-tools/faucet
# The least test ETH the gas wallet starts a run with, also its low-gas warning.
low_gas=0.00002
page="testnet-check page $$"
anvil='' pages='' helper=''
stop() { [ -z "$anvil" ] || { kill "$anvil" 2>/dev/null || true; wait "$anvil" 2>/dev/null || true; anvil=''; }; }
stop_helper() { [ -z "$helper" ] || { kill "$helper" 2>/dev/null || true; wait "$helper" 2>/dev/null || true; helper=''; }; }
trap 'stop; stop_helper; [ -z "$pages" ] || kill "$pages" 2>/dev/null || true' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

umask 077
mkdir -p "$dir/certs/a" "$dir/page" "$dir/pay-state" "$dir/run"
chmod 700 "$dir/pay-state" "$dir/run"
cargo build --locked -q -p anvil -p anvil-pay
(cd tools/x402-payclient && go build -o "$dir/payclient" .)
for w in payer receiver; do
    [ -f "$dir/$w.key" ] || "$dir/payclient" -new-key "$dir/$w.key" | awk '{ print $2 }' > "$dir/$w.address"
done
payer=$(cat "$dir/payer.address") receiver=$(cat "$dir/receiver.address")
# new-key never writes over a file that is there.
[ -e "$dir/gas.key" ] || "$target"/debug/anvil-pay new-key "$dir/gas.key" >/dev/null

# The helper's config, with limits that a wallet of 0.0002 test ETH can live with.
cat > "$dir/anvil-pay.toml" <<T
network = "eip155:84532"
pay_to = ["$receiver"]
asset = "$usdc"
asset_name = "USDC"
asset_version = "2"
rpc = ["$rpc", "$rpc2"]
key_file = "$dir/gas.key"
state_dir = "$dir/pay-state"
socket = "$dir/run/pay.sock"
client_user = "$(id -un)"
max_fee_per_payment_eth = "0.000005"
max_gas_per_day_eth = "0.00005"
low_gas_eth = "$low_gas"
T
"$target"/debug/anvil-pay validate "$dir/anvil-pay.toml" >/dev/null || fail "the helper's config is refused"

# call <method> <params json>: the result, as JSON.
call() {
    curl -sS -m 20 "$rpc" -H 'content-type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" |
        python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("result")))'
}
# balance: the payer's test USDC, in units.
balance() {
    call eth_call "[{\"to\":\"$usdc\",\"data\":\"0x70a08231000000000000000000000000${payer#0x}\"},\"latest\"]" |
        python3 -c 'import json,sys; print(int(json.load(sys.stdin), 16))'
}
have=$(balance) || fail "no balance from the first node"
echo "payer $payer holds $have units of test USDC (10000 a payment)"
# `status` asks both nodes; it exits 1 for an empty wallet, so the lines say what is so.
status=$("$target"/debug/anvil-pay status "$dir/anvil-pay.toml") || true
wallet=$(sed -n 's/^wallet //p' <<< "$status")
gas=$(sed -n 's/^gas balance: \([0-9.]*\) ETH.*/\1/p' <<< "$status")
[ -n "$gas" ] || { echo "$status" >&2; fail "no gas balance from the two nodes"; }
echo "gas wallet $wallet holds $gas test ETH"

# A repeat signs a payment that is never settled, but verify wants the price to be there.
need=30000
[ ! -f "$dir/cdp.key" ] || need=40000
short=''
if [ "$have" -lt "$need" ]; then
    echo "Fund the payer with test USDC: https://faucet.circle.com, network Base Sepolia, address $payer" >&2
    short=yes
fi
if python3 -c 'import sys; from decimal import Decimal as D; sys.exit(not D(sys.argv[1]) < D(sys.argv[2]))' "$gas" "$low_gas"; then
    echo "Fund the gas wallet with test ETH: $gas_faucet (network Base Sepolia, 0.0001 a click, needs a login), address $wallet" >&2
    short=yes
fi
[ -z "$short" ] || exit 2
(cd tools/payment-client && npm ci --ignore-scripts --silent --no-audit --no-fund)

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
    "$target"/debug/anvil validate "$dir/anvil.toml" >/dev/null || fail "the config is refused"
    "$target"/debug/anvil run "$dir/anvil.toml" > "$1" 2>&1 &
    anvil=$!
    for _ in $(seq 50); do
        kill -0 "$anvil" 2>/dev/null || { cat "$1" >&2; fail "anvil stopped"; }
        curl -s -m 1 -o /dev/null -A Mozilla/5.0 "http://127.0.0.1:$http/" && return
        sleep 0.2
    done
    fail "anvil does not answer on port $http"
}

# start_helper <log>: waits until anvil-pay takes payments.
start_helper() {
    "$target"/debug/anvil-pay run "$dir/anvil-pay.toml" > "$1" 2>&1 &
    helper=$!
    for _ in $(seq 300); do
        grep -qx 'anvil-pay: started' "$1" && return
        kill -0 "$helper" 2>/dev/null || { cat "$1" >&2; fail "anvil-pay stopped"; }
        sleep 0.2
    done
    cat "$1" >&2
    fail "anvil-pay did not start in 60 s"
}

# collected <log>: the helper collected exactly one payment.
collected() {
    [ "$(grep -c '^anvil-pay: settle paid ' "$1")" = 1 ] || { cat "$1" >&2; fail "anvil-pay did not collect one payment"; }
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

# holds <name> <units>: waits for the node to show the payer holding exactly <units>.
holds() {
    local now=''
    for _ in $(seq 30); do
        now=$(balance) || now=''
        [ "$now" = "$2" ] && return
        sleep 2
    done
    fail "$1: the payer holds ${now:-an unknown number of} units, not $2"
}

# confirm <name> <transaction>: on chain, and the balance shows it.
confirm() {
    on_chain "$1" "$2"
    have=$((have - 10000))
    holds "$1" "$have"
}

# repeated <name> <first transaction> <repeat's transaction>: the repeat cost nothing.
# `holds` passes at its first match, so a lagging node can pass it: the transaction here and
# the `paid` and `repeat` counts in the log are what show a second charge.
repeated() {
    [ "$3" = "$2" ] || fail "$1: the repeat does not carry the first payment's receipt"
    holds "$1, repeat" "$have"
    ok "$1: the page again, nothing charged"
}

# x402_get <name>: fetches over http with the x402 project's own client, which pays what it
# is asked; sets $tx to the transaction of the receipt.
x402_get() {
    local out
    out=$("$dir/payclient" -key "$dir/payer.key" -url "http://127.0.0.1:$http/") || fail "$1: the client failed"
    # Never the offer: it holds a ticket.
    grep -q '^status: 200' <<< "$out" || { grep -v '^Payment-Required:' <<< "$out" >&2 || true; fail "$1: no page"; }
    # The page file is the text and a newline.
    grep -qx "body: $((${#page} + 1)) bytes" <<< "$out" || fail "$1: not the page"
    tx=$(sed -n 's/^Payment-Response: .*"transaction":"\([^"]*\)".*/\1/p' <<< "$out")
}

# pay_x402 <name>: pays, then asks for the same page again.
pay_x402() {
    local first
    x402_get "$1"
    first=$tx
    confirm "$1" "$first"
    x402_get "$1, repeat"
    repeated "$1" "$first" "$tx"
}

# payment_get <name>: the same with the draft authors' client, over https.
payment_get() {
    local out
    out=$(NODE_EXTRA_CA_CERTS="$ca" node tools/payment-client/pay.mjs "$dir/payer.key" "https://localhost:$https/") ||
        { echo "$out" >&2; fail "$1: not paid"; }
    grep -qx 200 <<< "$out" || fail "$1: a receipt, but not a 200"
    grep -q "$page" <<< "$out" || fail "$1: a receipt, but not the page"
    tx=$(sed -n 's/^receipt: .*"reference":"\([^"]*\)".*/\1/p' <<< "$out")
}

# logged <log> <value> <count>
logged() {
    [ "$(grep -c "\"x402\":\"$2\"" "$1")" = "$3" ] || fail "the access log does not have $3 $2 requests"
}

bot='testbot/1.0 (+bot)' ca="$dir/certs/a/fullchain.pem"

# The required run: through anvil-pay.
start_helper "$dir/pay-before.log"
start "$dir/helper.log" "facilitator = \"unix:$dir/run/pay.sock\"
auth = \"none\""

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

pay_x402 "x402, anvil-pay"
stop_helper
collected "$dir/pay-before.log"
start_helper "$dir/pay-after.log"
ok "anvil-pay restarted while anvil runs"
payment_get "Payment scheme, anvil-pay"
first=$tx
confirm "Payment scheme, anvil-pay" "$first"
payment_get "Payment scheme, repeat"
repeated "Payment scheme, anvil-pay" "$first" "$tx"
stop
stop_helper
collected "$dir/pay-after.log"
logged "$dir/helper.log" paid 2
logged "$dir/helper.log" repeat 2
[ "$(grep -c '"payment_protocol":"payment"' "$dir/helper.log")" -ge 1 ] || fail "the access log misses the Payment scheme"
ok "the access log has both payments and both repeats"

if [ -f "$dir/cdp.key" ]; then
    start "$dir/cdp.log" "facilitator = \"https://api.cdp.coinbase.com/platform/v2/x402\"
auth = \"cdp\"
credentials_file = \"$dir/cdp.key\""
    pay_x402 "x402, Coinbase facilitator"
    stop
    logged "$dir/cdp.log" paid 1
    logged "$dir/cdp.log" repeat 1
    coinbase="the Coinbase facilitator passed"
else
    coinbase="the Coinbase facilitator did not run (no cdp.key)"
    echo "SKIPPED: the Coinbase facilitator, no $dir/cdp.key"
fi

# public_facilitator: the same payments through x402.org, whose gas wallet is not ours.
public_facilitator() {
    start "$dir/public.log" 'facilitator = "https://x402.org/facilitator"
auth = "none"'
    pay_x402 "x402, public facilitator"
    payment_get "Payment scheme, public facilitator"
    first=$tx
    confirm "Payment scheme, public facilitator" "$first"
    payment_get "Payment scheme, repeat"
    repeated "Payment scheme, public facilitator" "$first" "$tx"
    stop
    logged "$dir/public.log" paid 2
    logged "$dir/public.log" repeat 2
}
# Two payments, and the price still there for the last repeat.
if ! have=$(balance); then
    extra="did not run (the first node did not answer)"
elif [ "$have" -lt 30000 ]; then
    extra="did not run (the payer has $have units of test USDC, it takes 30000)"
else
    # A subshell, so that its failure ends it alone. Not after `if` or before `||`: bash
    # would then carry on past a failed command inside it.
    set +e
    (set -e; trap stop EXIT; public_facilitator)
    rc=$?
    set -e
    extra="ran and passed"
    [ "$rc" = 0 ] || extra="ran and FAILED, see above; it does not fail this check"
fi
echo "PASSED: $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo ' with uncommitted changes'), paid through anvil-pay; $coinbase; the x402.org extra $extra"
