# x402 test-network check

**Run `scripts/testnet-check.sh` before every release.** It makes real payments on Base Sepolia and
confirms each transfer on chain. The required run goes through our own helper,
[`anvil-pay`](anvil-pay.md): pay, fetch again free, restart the helper while anvil keeps running, pay
again. With a `cdp.key` it also does stage 2 below. Last, it does stages 1 and 3 through x402.org as
an extra: it is reported and cannot fail the check, and the last line says whether it `ran and
passed`, `ran and FAILED` or `did not run`; it also says whether the Coinbase stage ran. After each payment the same client and wallet ask for the same URL again: it must get the page
with the first payment's transaction, the access log must say `repeat`, and the payer's balance must
not move (a lagging node can pass that last check, so it is not proof by itself; the transaction
and the log counts are what show a second charge). That is the [second way back](running.md#the-two-ways-back), a new payment from the same
wallet; resending the same payment and pending payments are covered by the automated tests only. A
repeat costs nothing, but the payer must still hold the price for it to pass verify. Exit 0 is a pass;
put its output, transaction links included, in the release report. A `SKIPPED` line names what it
did not cover.

- The wallets are made on the first run and kept in `.superpowers/testnet` of the main checkout
  (git-ignored, mode 600), with the helper's journal. Keep that directory: new wallets have to be
  funded again.
- Exit 2 means a wallet needs test money. It prints each address that does.
  - The payer needs test USDC: one request at https://faucet.circle.com gives 20, about 500 runs.
  - The helper's gas wallet (`gas.key`) needs test ETH:
    https://portal.cdp.coinbase.com/onchain-tools/faucet gives 0.0001 a click and needs a login.
    The check wants at least 0.00002; a run uses about 0.0000012.

  Both faucets want a person.
- `ANVIL_TESTNET_PORT` (default 18098, and the two after it), `ANVIL_TESTNET_RPC` and
  `ANVIL_TESTNET_RPC2` (the two Base Sepolia nodes, which must be on different hosts) and
  `ANVIL_TESTNET_DIR` change the ports, the nodes and where the wallets are.

The stages by hand, for looking into a failure:

One run before any real use of anvil's x402 gate. A real wallet signs a real payment, a real
facilitator verifies and settles it on Base Sepolia, and no real money moves. It confirms what the
automated tests cannot: the facilitator's actual reply shapes and error reasons, and (stage 2) that
Coinbase accepts anvil's CDP login.

Everything runs on loopback on the machine you test from, like the local demo in `docs/running.md`.
It is a test, not a deployment.

## What you need

- A throwaway payer wallet that only ever holds test USDC. Step 2 makes one.
- A receiving address you control (`pay_to`). A fresh test address is fine.
- For stage 2 only: a Coinbase Developer Platform secret API key (Ed25519), created for anvil alone.

## Stage 1: public facilitator, no account

1. Build anvil and the test client:
   ```bash
   cargo build -p anvil
   (cd tools/x402-payclient && go build -o ../../target/x402-payclient .)
   ```
2. Make a payer wallet. The key file is written mode 600 and only the address is printed:
   ```bash
   target/x402-payclient -new-key /tmp/payer.key
   ```
3. Fund it with test USDC: open https://faucet.circle.com, pick Base Sepolia, paste the address.
   The payer needs no test ETH; the facilitator pays the gas.
4. Edit `examples/x402-testnet/anvil.toml`: set `pay_to` to your receiving address. It keeps
   `max_authorization_seconds = 3600` because the Go x402 client signs every authorization for
   an hour, whatever the offered `maxTimeoutSeconds`. Then check it:
   ```bash
   target/debug/anvil validate examples/x402-testnet/anvil.toml
   ```
5. Start a page to sell and anvil, each in its own terminal:
   ```bash
   python3 -m http.server 9099 --bind 127.0.0.1
   target/debug/anvil run examples/x402-testnet/anvil.toml
   ```
6. Check that people are not charged (expect 200 and the page):
   ```bash
   curl -si http://127.0.0.1:18088/ | head -1
   ```
7. See the offer (expect `402 Payment Required` and a `Payment-Required` header for 10000 atomic
   units, which is $0.01):
   ```bash
   target/x402-payclient -no-pay -url http://127.0.0.1:18088/
   ```
8. Pay (expect `200 OK`, a `Payment-Response` with `"success":true` and a `transaction` hash, and the
   page body):
   ```bash
   target/x402-payclient -key /tmp/payer.key -url http://127.0.0.1:18088/
   ```
9. Confirm on-chain: open `https://sepolia.basescan.org/tx/<transaction>`. It shows 0.01 USDC from the
   payer to `pay_to`. The anvil access log line shows `"x402":"paid"` and the payer address.

## Stage 2: Coinbase CDP facilitator

1. Check that CDP settles on Base Sepolia: in the CDP portal's x402 docs, `eip155:84532` must be in the
   supported networks for `exact`. If it is not, skip to the note at the end.
2. Write the credentials file next to the config, owner-only. Do not commit it:
   ```
   key_id <the key ID, a UUID>
   key_secret <the base64 secret from the portal>
   ```
   ```bash
   chmod 600 examples/x402-testnet/cdp.key
   ```
3. In `examples/x402-testnet/anvil.toml`, comment out the stage 1 `facilitator` and `auth` lines and
   uncomment the stage 2 lines. Validate, restart anvil, and repeat stage 1 steps 7 to 9.
4. A `facilitator_error` on every paid request with a 401 from CDP means Coinbase refused the login.
   Report it before changing anything: the JWT claim layout (`uris`) is the first suspect.

## Stage 3: the IETF `Payment` scheme

Needed before `payment_auth = true` is used for real money. The payer is the draft authors' own
library (`mppx`), so this also checks anvil against a client nobody here wrote. The scheme works on
`https` only, so this stage needs a certificate for `localhost`. Keep the stage 1 `facilitator`.

1. Make the certificate, trusted by this test alone:
   ```bash
   mkdir -p target/testnet-certs/a
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
     -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
     -keyout target/testnet-certs/a/privkey.pem -out target/testnet-certs/a/fullchain.pem
   chmod 600 target/testnet-certs/a/privkey.pem
   ```
2. In `examples/x402-testnet/anvil.toml`, uncomment the stage 3 lines (three places).
3. Install the client without running its packages' install scripts:
   ```bash
   (cd tools/payment-client && npm install --ignore-scripts)
   ```
4. Restart anvil and pay (expect `200`, a receipt with a transaction hash as `reference`, and the page):
   ```bash
   NODE_EXTRA_CA_CERTS=target/testnet-certs/a/fullchain.pem \
     node tools/payment-client/pay.mjs /tmp/payer.key https://localhost:18088/
   ```
5. Confirm on-chain as in stage 1 step 9. The access log line shows `"x402":"paid"` and
   `"payment_protocol":"payment"`.

## Afterwards

- Delete `/tmp/payer.key` and `examples/x402-testnet/cdp.key`, or keep them outside the repo.
- Record the date, the commit, every stage's results and the settle transaction hashes in the
  issue that tracks the real-facilitator test run.

If CDP does not support Base Sepolia, the only way to test stage 2 is on Base mainnet with real USDC.
Do that with `price = "0.01"` and a payer wallet holding a dollar or two, and only after stage 1 passes.
