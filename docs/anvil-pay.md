# anvil-pay, the payment helper

`anvil-pay` settles the x402 payments of anvil's sites with your own gas key. anvil asks it over
a Unix socket on the same host.

**This version is for the test network (Base Sepolia, `eip155:84532`) only.** Base mainnet and
every other network are refused when the config is read. Do not put real money near it.

If something is wrong now, start here:

| What you see | Go to |
|---|---|
| Paid pages fail, the helper runs | [Watch it](#watch-it), then [Refusals](#refusals) |
| The service is stopped or keeps restarting | [It does not start](#it-does-not-start) |
| `line N is damaged` | [A damaged journal](#a-damaged-journal). Do not delete anything |
| The gas key may be known to somebody else | [The key leaked](#the-key-leaked) |
| A customer wants money back | [Refunds](#refunds) |

## Set up

Linux with systemd. The unit is in `examples/anvil-pay/` and **has not yet been run under a real
systemd**. anvil is taken to run as user `anvil` with group `anvil`; check with
`ps -o user,group -C anvil`. If yours differ, change `client_user` in the config and the group in
`anvil-pay.tmpfiles.conf`.

1. Build and install, from the anvil checkout:

   ```bash
   cargo build --release --locked -p anvil-pay
   sudo install -m 0755 target/release/anvil-pay /usr/bin/anvil-pay
   sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin anvil-pay
   ```

2. Make the gas key. It prints the wallet's address. It never writes over a file.

   ```bash
   sudo install -d -o root -g anvil-pay -m 0750 /etc/anvil-pay
   sudo anvil-pay new-key /etc/anvil-pay/gas.key
   sudo chown anvil-pay:anvil-pay /etc/anvil-pay/gas.key
   ```

3. Write the config, then check it:

   ```bash
   sudo install -o root -g anvil-pay -m 0640 examples/anvil-pay/anvil-pay.toml /etc/anvil-pay/anvil-pay.toml
   sudoedit /etc/anvil-pay/anvil-pay.toml
   sudo anvil-pay validate /etc/anvil-pay/anvil-pay.toml
   ```

   Set `pay_to` to your receiving addresses and `rpc` to two providers run by different people.
   For trying it out, `https://sepolia.base.org` and `https://base-sepolia-rpc.publicnode.com`
   need no account. An RPC URL with an API key in it goes in `rpc_file` instead: one URL a line,
   owner `anvil-pay`, mode 0600.

4. Put test ETH in the gas wallet: <https://portal.cdp.coinbase.com/onchain-tools/faucet>, network
   Base Sepolia, token ETH, 0.0001 a click, needs a Coinbase login. 0.0002 pays for about 300
   payments. With that little, also set `low_gas_eth = "0.00002"`: the example's level is 0.0002.

5. Install the unit and start it. The `anvil` user and group must exist first.

   ```bash
   sudo install -m 0644 examples/anvil-pay/anvil-pay.tmpfiles.conf /etc/tmpfiles.d/anvil-pay.conf
   sudo systemd-tmpfiles --create /etc/tmpfiles.d/anvil-pay.conf
   sudo install -m 0644 examples/anvil-pay/anvil-pay.service /etc/systemd/system/anvil-pay.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now anvil-pay
   sudo journalctl -u anvil-pay -n 50
   ```

   Wait for `anvil-pay: started`. Until then no payment is taken.

6. Point anvil at it. **anvil's defaults are for real money on Base**, so set all of these:

   ```toml
   [x402]
   pay_to = "0x..."                  # one of the helper's pay_to
   price = "0.01"
   network = "eip155:84532"
   asset = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
   asset_name = "USDC"
   asset_version = "2"
   facilitator = "unix:/run/anvil-pay/pay.sock"
   auth = "none"
   ```

   ```bash
   sudo anvil validate /etc/anvil/anvil.toml
   sudo systemctl restart anvil
   ```

   A restart, not a reload: anvil's sandbox is built at start. What anvil does with the socket is in
   [running.md](running.md#a-payment-helper-on-this-host).

Who can reach the socket: `/run/anvil-pay` is `anvil-pay:anvil`, mode 2750, so the helper writes
there, group `anvil` may only enter, and the socket (mode 660) gets group `anvil` from the
directory. The helper also checks the caller's user and serves `client_user` alone. The directory
is made by tmpfiles and stays while the helper restarts, which anvil's sandbox needs.

## Watch it

A monitor needs all three: that the service runs, what `status` says, and the log.

```bash
systemctl is-active --quiet anvil-pay
sudo -u anvil-pay anvil-pay status /etc/anvil-pay/anvil-pay.toml
```

```text
wallet 0xaEbfB65e99716C7AFaf3544eB76cE4FFB39Cd858
gas balance: 0 ETH (LOW, below 0.00002 ETH)
payments today: 0
gas today: 0 ETH of 0.00005 ETH
provider sepolia.base.org: ok, block 78025387
provider base-sepolia-rpc.publicnode.com: ok, block 78025389
open payments: 0
```

It exits 1 when you should act: low gas, a `STUCK` line (new payments wait), a gas balance it
cannot learn (providers), or a config, key or journal it cannot read. It changes nothing, so a
monitor can run it beside the helper. "Today" is the UTC day.

**`status` does not look whether the helper runs.** With a funded wallet, one that is stopped,
refused to start or was given up by systemd still gets exit 0: that is what `is-active` is for.

**Nor can it see a helper that has stopped taking payments on a fault** (a full disk, say). That is
logged once, so search everything since the current start. Nothing printed is good:

```bash
sudo journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -p InvocationID --value anvil-pay)" | grep -E 'ERROR .*restart'
```

The other lines that need you are marked `ERROR` too:

```bash
sudo journalctl -u anvil-pay --since -10min | grep ' ERROR '
```

### Log lines

Every settle leaves one line, `anvil-pay: settle <paid or a reason> payer=... amount=... tx=...`.
The amount is in the token's smallest unit (10000 is 0.01 USDC).

| Line holds | What to do |
|---|---|
| `ERROR the journal could not be written, restart` or `ERROR a fault in writing the journal` | No new payment is taken. Check the disk (`df -h /var/lib/anvil-pay`), then `sudo systemctl restart anvil-pay` |
| `ERROR the follow-up stopped on a fault` | Restart it. Keep the log and report it |
| `ERROR the providers name another chain or token` | New payments are refused until they agree. Check the named provider |
| `ERROR ... another program uses this key` or `ERROR another program used the key` | Find and stop it, or [move to a new key](#move-to-a-new-key) (if the helper no longer starts, steps 2 and 3 only) |
| `ERROR transaction number N of the gas wallet is used and the providers know none of ours` | Look up the named authorization and hashes on the chain before refunding or asking the customer to pay again |
| `ERROR the number of payer ... has been used and none of its transactions is known` | Another program uses the key, or both providers are behind |
| `ERROR transaction number N of the gas wallet is missing from the chain` | The helper sends it again by itself. If it repeats for many minutes, check the providers |
| `ERROR a payment recorded as not made was collected after all` | The customer paid and got no page: [refund](#refunds) |
| `ERROR a payment is gone from the chain` | The page was served and the money did not arrive |
| `ERROR a transaction of payer ... succeeded without the payment` | Open the named transaction on the explorer |
| `ERROR a connection cannot be accepted` | Often too many open files. If it stays, restart and keep the log |
| `WARN low gas` | Fund the wallet |
| `WARN new payments are refused since unix time T: transaction number N ... is not mined` | The helper raises the fee or cancels by itself. `new payments are taken again` follows |
| `WARN no fee within the limit frees the number` | Fees are above `max_fee_per_payment_eth`. Wait, or raise it and restart |
| `WARN payer ... was dropped from the chain: ... is sent again` | Nothing |
| `WARN provider <host>: ...` or `WARN not started, trying again` | Check the provider. Payments are refused until enough agree |
| `refused a caller of user N` | Some other user reached the socket. If N is anvil's, fix `client_user` |

## Refusals

**The helper logs only settle refusals.** A payment refused earlier, at verify, is logged nowhere
with its reason: the customer gets it as `error` in the 402, and anvil's access log says only
`"x402":"invalid"`.

These sign nothing and name no transaction, so the customer may try again:

| Reason | Means | What to do |
|---|---|---|
| `invalid_payment` | Not a payment this helper collects: network, asset, name, version, `pay_to`, amount or time window | Compare anvil's `[x402]` with the helper's config. If they match, the client is at fault |
| `already_used` (verify only) | The journal already holds this authorization | Nothing |
| `invalid_signature` | Not signed by the payer it names | Nothing |
| `unsupported_signature` | A smart wallet's signature | Nothing: not supported |
| `payment_would_fail` | The chain says the transfer would fail: too little USDC, or the authorization is used | Nothing |
| `payer_blocked` | This payer's earlier transaction failed on chain by their doing | Lifts after 1 hour |
| `insufficient_funds` | The payer's balance does not cover this and their open payments | Nothing |
| `chain_unavailable` | The providers do not answer, do not agree, or name another chain or token | Check the providers |
| `fee_too_high` | The fee does not fit `max_fee_per_payment_eth` | Wait, or raise it |
| `out_of_gas` | The gas wallet cannot cover what is open and this one | Fund it |
| `daily_limit` | `max_gas_per_day_eth` is used up | Wait for midnight UTC, or raise it and restart |
| `busy` | Too many calls, 16 transactions open, a stuck number, or too slow to sign in time | If it lasts, run `status` |
| `helper_unavailable` | Not started yet, or stopped on a fault, or the caller is not `client_user` | Read the log |

With a `tx=` hash in the line, a transaction was signed:

| Reason | Means | What to do |
|---|---|---|
| `settlement_pending` | Sent, outcome not yet known | Wait. anvil asks again |
| `transaction_failed` | It failed on chain, or was cancelled | Check the hash if the customer complains |
| `invalid_transaction_nonce_already_used` | This authorization was used by another transaction, or belongs to another request | Check the hash, and count the payer's transfers, before refunding |

## Gas and the daily limit

Only gas is yours to lose here. Three settings bound it:

- `max_fee_per_payment_eth`: the most one payment's transaction may cost, gas and Base's L1 fee.
- `max_gas_per_day_eth`: a new payment is refused when what was paid today (UTC), plus all that is
  set aside for open payments, plus what this one may cost, would pass it. The journal keeps the
  count, so a restart does not reset it.
- `low_gas_eth`: a warning and a failing `status`.

Freeing a stuck transaction may pass the daily limit, since a stuck one stops all sales: an empty
transaction costing up to twice the per-payment cap. With the example config the worst is about
**0.00066 ETH a day**: 0.0005 of budget and 16 open numbers times 0.00001.

A payer who cancels their own authorization just in time makes you pay for a failed transaction,
at about their own cost, and is not blocked for it. Repeated, that uses up the day's budget and
stops sales until midnight UTC.

## It does not start

```bash
sudo systemctl status anvil-pay
sudo journalctl -u anvil-pay -n 50
```

The line is `anvil-pay: cannot run: <why>`, or an `ERROR` above it.

| Exit status | Why | systemd |
|---|---|---|
| 78 | Config, `rpc_file` or key wrong; key or config inside `state_dir`; no such `client_user`; journal damaged, of another wallet or chain, or its directory open to others; the wallet is ahead of the journal | Stays stopped. Fix it, then `sudo systemctl start anvil-pay` |
| 1 | No trust roots, journal in use or disk error, socket cannot be made, sandbox, a fault, providers naming another chain or token | Starts again every 10 s, at most 60 times an hour |

After 60 tries systemd gives up: fix the cause, then
`sudo systemctl reset-failed anvil-pay && sudo systemctl start anvil-pay`.

Providers that do not answer do not stop it: it listens, refuses payments and tries again.

**The wallet is ahead of the journal** means another program sent with this key, or a line of the
journal was lost. Stop the other program, then do steps 2 and 3 of
[Move to a new key](#move-to-a-new-key) (step 1 cannot work while the helper does not start) and
check on the chain the payments the old record leaves open.

## Move to a new key

The journal belongs to one wallet, so a new key starts a new, empty record. Keep the old one.

1. Stop the service, so nothing new starts, and look:

   ```bash
   sudo systemctl stop anvil-pay
   sudo -u anvil-pay anvil-pay status /etc/anvil-pay/anvil-pay.toml
   ```

   If it does not say `open payments: 0`, start it again, wait, and repeat.

2. Set the old key and record aside, and make a new key. Use today's date in both names, and
   check first that neither exists, or an earlier backup is written over:

   ```bash
   sudo ls -d /etc/anvil-pay/gas.key.2027-01-31 /var/lib/anvil-pay.2027-01-31   # both: No such file
   sudo mv /etc/anvil-pay/gas.key /etc/anvil-pay/gas.key.2027-01-31
   sudo mv /var/lib/anvil-pay /var/lib/anvil-pay.2027-01-31
   sudo anvil-pay new-key /etc/anvil-pay/gas.key
   sudo chown anvil-pay:anvil-pay /etc/anvil-pay/gas.key
   ```

3. Fund the new address, then `sudo systemctl start anvil-pay` (systemd makes the state directory
   again).

With the record go today's gas count and the blocked payers, and a customer who paid and still
waits for the page may be refused it: check the old record ([Refunds](#refunds)). Test ETH left in
the old wallet stays there unless you import the old key into a wallet.

## The key leaked

**What is lost is the gas balance, never a payment.** The key only pays gas. Money moves from the
payer to your `pay_to` by the payer's own signature, which the key cannot change. Its holder can
spend the gas wallet, and by using it can stop your sales.

Do not wait for open payments: stop the service and do steps 2 and 3 of
[Move to a new key](#move-to-a-new-key) at once. Afterwards look in the old record for payments that
were still open, and check each on the chain.

## Reading the journal

The record of every payment is in `/var/lib/anvil-pay/payments-YYYY-MM.jsonl`, one line an event.
**Read it, never edit it.** It holds payers' signatures, so do not paste lines into a ticket.

| `"e"` | Means | Useful fields |
|---|---|---|
| `signed` | A payment was signed and sent | `number`, `auth.from`, `auth.to`, `auth.value`, `hash`, `t` (Unix time) |
| `replaced`, `cancelled` | Same number, a new transaction | `number`, `hash` |
| `ended` | How it ended: `how` is `paid`, `failed`, `used_elsewhere` or `cancelled` | `number`, `hash`, `cost` (wei of gas) |
| `final` | Looked at again once final: `there` false means the record is wrong, see the log | `number`, `there` |

The first line of a month's file is a summary that carries the unfinished payments over.

Find a payer's payments (the address in lower case), then what became of number 7:

```bash
sudo grep -rh '"from":"0x4a62316623ad457f02cdc5d997ded67a383ec569"' /var/lib/anvil-pay | grep -o '"number":[0-9]*'
sudo grep -rhE '"e":"(ended|final)".*"number":7,' /var/lib/anvil-pay
```

## Refunds

The helper never sends money back. Refund by hand, from the wallet that received it.

1. Find the payment: by payer in the journal (above), or in anvil's access log.
2. Check the transaction on `https://sepolia.basescan.org/tx/<hash>`: the money moved only if it
   succeeded and shows a transfer of the token from the payer to your address.
3. Whether the page was served is in anvil's log, not the helper's. Follow
   [Refunds by hand](running.md#refunds-by-hand).

## A damaged journal

The helper refuses to start when its payment record does not read correctly. Paid pages stop
working until this is fixed; nothing is lost by waiting. **Do not delete, move, rename or edit any
file in the state directory**, except as in step 8. Without the record the helper forgets payments
still open, what was spent today and who is blocked.

The error names a file and a line number, for example `payments-2027-01.jsonl: line 57 is damaged`.
A half line left by a crash is dropped by itself and does not cause this.

1. Stop the service and note the time: `sudo systemctl stop anvil-pay`
2. Keep a copy: `sudo cp -a /var/lib/anvil-pay /var/lib/anvil-pay.damaged`
3. Count the lines of the named file: `sudo grep -c '' /var/lib/anvil-pay/payments-2027-01.jsonl`
4. **Do not cut anything** and get help if any of these is true:
   - the line number in the error is not the count from step 3 (the damage is not in the last line);
   - the line number is 1;
   - the named file is not the newest one (latest year and month);
   - the error says `neither it nor the newer file has a first line`.
5. Wait 24 hours from step 1. After that, a payment recorded in the damaged line can no longer
   charge anyone who has not been charged already.
6. Make a trial copy without the last line:

   ```bash
   sudo cp -a /var/lib/anvil-pay /var/lib/anvil-pay.trial
   sudo sed -i '$d' /var/lib/anvil-pay.trial/payments-2027-01.jsonl
   ```

7. Open the gas wallet on the explorer, `https://sepolia.basescan.org/address/WALLET`. For each of
   the 16 newest **outgoing** transactions, including those to itself (`SELF`), and any shown as
   pending, copy its hash and run, with the hash in lower case:

   ```bash
   sudo grep -rl HASH /var/lib/anvil-pay.trial
   ```

   A file name must be printed for every one. A wallet that has sent fewer than 16: check all.
   If any hash prints nothing, the damaged line is the only record of a transaction that was sent.
   **Do not cut it.** Get help.
8. All found: cut the line in the real file, as the helper's user:
   `sudo -u anvil-pay sed -i '$d' /var/lib/anvil-pay/payments-2027-01.jsonl`
9. Start it and look: `sudo systemctl start anvil-pay`, then `sudo journalctl -u anvil-pay -n 50`.
   If it reports damage again, **do not cut a second line**. Get help.
10. Keep `/var/lib/anvil-pay.damaged`. Remove the trial copy when done:
    `sudo rm -r /var/lib/anvil-pay.trial`

When the line cannot be cut, the last resort is the owner's decision: keep the old directory as it
is, wait 24 hours, and do steps 2 and 3 of [Move to a new key](#move-to-a-new-key). The token itself refuses to collect
one signed payment twice, but the record starts over, and a customer who paid and is still waiting
for a page may be refused it, or pay a second time for it.
