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
| The host is being restored or rebuilt | [Restoring a host from a backup](#restoring-a-host-from-a-backup) before you start anything |
| You are about to restart or upgrade anvil | [Pending payments first](#before-restarting-or-upgrading-anvil) |

## Set up

Linux with systemd. The unit is in `examples/anvil-pay/`; these steps were run under systemd 257,
with test payments, a restart and a crash. anvil is taken to run as user `anvil` with group `anvil`; check with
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

3. Write the config, then check it. The first line leaves a config that is already there alone:

   ```bash
   sudo test -e /etc/anvil-pay/anvil-pay.toml || sudo install -o root -g anvil-pay -m 0640 examples/anvil-pay/anvil-pay.toml /etc/anvil-pay/anvil-pay.toml
   ```

   ```bash
   sudoedit /etc/anvil-pay/anvil-pay.toml
   ```

   ```bash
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

   If anvil already sells pages, [look for pending payments first](#before-restarting-or-upgrading-anvil):
   a restart can lead such a customer to pay twice.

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
wallet 0x7a8Dc8097355645659E0A8751F966052DB16cDb6
gas balance: 0 ETH (LOW, below 0.0002 ETH)
payments today: 0
gas today: 0 ETH of 0.0005 ETH
provider sepolia.base.org: ok, block 78031730
provider base-sepolia-rpc.publicnode.com: ok, block 78031732
open payments: 0
not yet final: 0
```

It exits 1 when you should act:

- low gas, or a gas balance it cannot learn (providers);
- `DAILY LIMIT`: less than `max_fee_per_payment_eth` is left of today's gas, so new payments are
  refused, or soon will be;
- `STUCK`: new payments wait;
- `NOT FOLLOWED`: payments are open and no running helper holds the journal;
- a config, key or journal it cannot read.

It changes nothing, so a monitor can run it beside the helper. "Today" is the UTC day. `not yet
final` counts payments that have ended and could still be undone by the chain.

**`status` does not look whether the helper runs**, unless payments are open. With a funded wallet
and nothing open, one that is stopped, refused to start or was given up by systemd still gets exit
0: that is what `is-active` is for.

**Nor can it see a helper that has stopped taking payments on a fault** (a full disk, say). That is
logged once, so search everything since the current start. Nothing printed is good:

```bash
sudo journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -p InvocationID --value anvil-pay)" | grep -E 'ERROR .*restart'
```

Sales refused at the limits, a helper still waiting for its providers, and the other lines that need
you:

```bash
sudo journalctl -u anvil-pay --since -10min | grep -E 'settle (daily_limit|fee_too_high) |not started| ERROR '
```

### Log lines

Every settle leaves one line, `anvil-pay: settle <paid or a reason> payer=... amount=... tx=...`.
The amount is in the token's smallest unit (10000 is 0.01 USDC).

| Line holds | What to do |
|---|---|
| `ERROR the journal could not be written, restart` or `ERROR a fault in writing the journal` | No new payment is taken. Check the disk (`df -h /var/lib/anvil-pay`). If it is full, free space elsewhere: **never delete a `payments-*` file**. Then `sudo systemctl restart anvil-pay` |
| `ERROR the follow-up stopped on a fault` | Restart it. Keep the log and report it |
| `ERROR the providers name another chain or token` | New payments are refused until they agree. Check the named provider |
| `ERROR ... another program uses this key` or `ERROR another program used the key` | Find and stop it, or [move to a new key](#move-to-a-new-key) (if the helper no longer starts, [at once](#at-once)) |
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

**Look at the chain before you ask anyone to pay again** for these. The money may already have
moved:

| Reason | Means |
|---|---|
| `already_used` (verify only) | The journal already holds this authorization: an earlier request signed it, and it may have been collected |
| `payment_would_fail` | The chain says the transfer would fail: too little USDC, **or the authorization has already been used** |
| `invalid_transaction_nonce_already_used` | The authorization was used by another transaction, or belongs to another request. `tx=` can be `-` |

Open the payer's address on `https://sepolia.basescan.org`, under token transfers, and look for one
to your `pay_to` of that amount. [Reading the journal](#reading-the-journal) shows what the helper
signed for them.

These sign nothing and name no transaction, so the customer may try again:

| Reason | Means | What to do |
|---|---|---|
| `invalid_payment` | Not a payment this helper collects: network, asset, name, version, `pay_to`, amount or time window | Compare anvil's `[x402]` with the helper's config. If they match, the client is at fault |
| `invalid_signature` | Not signed by the payer it names | Nothing |
| `unsupported_signature` | A smart wallet's signature, or a payer's address that has code (EIP-7702 gives a key wallet code) | Nothing: not supported |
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
| 1 | No trust roots, journal in use or disk error, a journal file readable by others (`chmod 600` it), socket cannot be made, sandbox, a fault, providers naming another chain or token | Starts again every 10 s, at most 60 times an hour |
| 226 (`NAMESPACE`, from systemd, no `anvil-pay:` line) | `/run/anvil-pay` is missing | `sudo systemd-tmpfiles --create /etc/tmpfiles.d/anvil-pay.conf`, then start it |

After 60 tries systemd gives up: fix the cause, then
`sudo systemctl reset-failed anvil-pay && sudo systemctl start anvil-pay`.

Providers that do not answer do not stop it: it listens, refuses payments and tries again.

**The wallet is ahead of the journal** means another program sent with this key, or a line of the
journal was lost. Stop the other program, then [move to a new key at once](#at-once) and check
on the chain the payments the old record leaves open.

## Move to a new key

The journal belongs to one wallet, so a new key starts a new, empty record. The old key and record
are kept. A planned move takes about half an hour; if the helper no longer starts or the key is
known to others, go to [At once](#at-once).

**A customer who paid and is still waiting for the page when the record changes may pay twice.**
[See who is waiting](#before-restarting-or-upgrading-anvil) first.

1. Save what is open now:

   ```bash
   sudo -u anvil-pay anvil-pay status /etc/anvil-pay/anvil-pay.toml | sudo tee "/etc/anvil-pay/status.$(date +%F-%H%M%S)"
   ```

2. Stop new sales but keep following the old ones. Wait until it says `open payments: 0`. Then note
   your two limits, set both `max_fee_per_payment_eth` and `max_gas_per_day_eth` to
   `"0.00000000000015"`, and restart:

   ```bash
   sudoedit /etc/anvil-pay/anvil-pay.toml
   ```

   ```bash
   sudo anvil-pay validate /etc/anvil-pay/anvil-pay.toml && sudo systemctl restart anvil-pay
   ```

   New payments are now refused (`fee_too_high` or `daily_limit`), and customers are not charged.

3. Wait until payments are **final**, not only ended: run `status` until it says both
   `open payments: 0` and `not yet final: 0`, about 30 minutes. (It also says `DAILY LIMIT`, which
   is expected here.) If a payment stays open, put your limits back, restart, let the helper free
   it, and do step 2 again.

4. Stop the service:

   ```bash
   sudo systemctl stop anvil-pay
   ```

5. Set the old key and record aside, make a new key and start, all in one block. It does nothing
   while the helper runs, and never writes over an earlier backup:

   ```bash
   S=$(date +%F-%H%M%S)
   ! systemctl is-active --quiet anvil-pay &&
   sudo test -f /etc/anvil-pay/gas.key && sudo test -d /var/lib/anvil-pay &&
   sudo test ! -e "/etc/anvil-pay/gas.key.$S" && sudo test ! -e "/var/lib/anvil-pay.$S" &&
   sudo mv -nT /etc/anvil-pay/gas.key "/etc/anvil-pay/gas.key.$S" &&
   sudo mv -nT /var/lib/anvil-pay "/var/lib/anvil-pay.$S" &&
   echo "the old key and record now end in .$S" &&
   sudo anvil-pay new-key /etc/anvil-pay/gas.key &&
   sudo chown anvil-pay:anvil-pay /etc/anvil-pay/gas.key &&
   sudo systemctl start anvil-pay
   ```

   It starts the helper only when the old key and record were set aside and a new key was made.
   If it stopped half way, see [A move that stopped half way](#a-move-that-stopped-half-way).

6. Fund the new address it printed, put your two limits back, and `sudo systemctl restart anvil-pay`.

With the record go today's gas count and the blocked payers. Test ETH left in the old wallet stays
there unless you import the old key into a wallet.

### At once

1. If it still starts, save what is open (on a damaged journal this prints only the error), then
   stop it:

   ```bash
   sudo -u anvil-pay anvil-pay status /etc/anvil-pay/anvil-pay.toml | sudo tee "/etc/anvil-pay/status.$(date +%F-%H%M%S)"
   sudo systemctl stop anvil-pay
   ```

2. Set the old key and record aside, make a new key and start, all in one block:

   ```bash
   S=$(date +%F-%H%M%S)
   ! systemctl is-active --quiet anvil-pay &&
   sudo test -f /etc/anvil-pay/gas.key && sudo test -d /var/lib/anvil-pay &&
   sudo test ! -e "/etc/anvil-pay/gas.key.$S" && sudo test ! -e "/var/lib/anvil-pay.$S" &&
   sudo mv -nT /etc/anvil-pay/gas.key "/etc/anvil-pay/gas.key.$S" &&
   sudo mv -nT /var/lib/anvil-pay "/var/lib/anvil-pay.$S" &&
   echo "the old key and record now end in .$S" &&
   sudo anvil-pay new-key /etc/anvil-pay/gas.key &&
   sudo chown anvil-pay:anvil-pay /etc/anvil-pay/gas.key &&
   sudo systemctl start anvil-pay
   ```

   It starts the helper only when the old key and record were set aside and a new key was made.
   If it stopped half way, see [A move that stopped half way](#a-move-that-stopped-half-way).

3. Fund the new address it printed.
4. Check that `status` shows that new address as `wallet`.
5. Check on the chain every payment the old record leaves open or not yet final. This lists their
   numbers. Put the date of the set-aside record after `D=`. It ends with `listing ran`; if you see
   no such line, it did not run:

   ```bash
   D=/var/lib/anvil-pay.DATE
   sudo test -d "${D:?}" &&
   open=$(comm -23 <(sudo grep -rh '"e":"signed"' "$D" | grep -o '"number":[0-9]*' | sort -u) <(sudo grep -rh '"e":"final"' "$D" | grep -o '"number":[0-9]*' | sort -u)) &&
   echo "listing ran: ${open:-none open}"
   ```

   Then, for each number after `N=`, its payer, amount and transaction hashes:

   ```bash
   N=NUMBER
   sudo grep -rhE "\"number\":${N:?}," "${D:?}" | grep '"e":' | grep -o '"e":"[a-z]*"\|"from":"0x[0-9a-f]*"\|"value":"[0-9]*"\|"hash":"0x[0-9a-f]*"'
   ```

   A payment in a damaged line is not listed: check the newest transactions of the old wallet on the
   explorer too. Customers waiting for these pages may pay twice: [refund](#refunds) them.

### A move that stopped half way

The key was moved, and the record or the new key is missing. Put after `S=` what the name of the
moved key ends in (`sudo ls /etc/anvil-pay`). This moves the record if it is still there, then
makes the key and starts:

```bash
S=DATE
! systemctl is-active --quiet anvil-pay &&
sudo test -f "/etc/anvil-pay/gas.key.${S:?}" && sudo test ! -e /etc/anvil-pay/gas.key &&
{ sudo test ! -d /var/lib/anvil-pay || { sudo test ! -e "/var/lib/anvil-pay.$S" && sudo mv -nT /var/lib/anvil-pay "/var/lib/anvil-pay.$S"; }; } &&
sudo anvil-pay new-key /etc/anvil-pay/gas.key &&
sudo chown anvil-pay:anvil-pay /etc/anvil-pay/gas.key &&
sudo systemctl start anvil-pay
```

## The key leaked

**What is lost is the gas balance, never a payment.** The key only pays gas. Money moves from the
payer to your `pay_to` by the payer's own signature, which the key cannot change. Its holder can
spend the gas wallet, and by using it can stop your sales.

Whoever has it can also cancel a pending transaction of yours, or send another in its place. And a
payer's signature in a transaction that is not mined yet can be seen and sent by somebody else: the
money still goes to your `pay_to`, but the helper may not learn that the page is owed.

Do not wait for open payments: [move to a new key at once](#at-once).

## Reading the journal

The record of every payment is in `/var/lib/anvil-pay/payments-YYYY-MM.jsonl`, one line an event.
**Read it, never edit it.** It holds payers' signatures, so do not paste lines into a ticket.

| `"e"` | Means | Useful fields |
|---|---|---|
| `signed` | A payment was signed and sent | `number`, `auth.from`, `auth.to`, `auth.value`, `hash`, `t` (Unix time) |
| `replaced`, `cancelled` | Same number, a new transaction | `number`, `hash` |
| `ended` | How it ended: `how` is `paid`, `failed`, `used_elsewhere` or `cancelled` | `number`, `hash`, `cost` (wei of gas) |
| `final` | Looked at again once final: `there` false means the record is wrong, see the log | `number`, `there` |

The first line of a month's file is a summary: it repeats every payment the helper still remembered
when the month turned, of all payers together. It has no `"e"`, so the search below skips it and
finds each payment in the month it was signed.

Find the numbers of one payer's payments: put their address after `A=`. Then what became of one of
them: put its number after `N=`. Both also search the records set aside by a key move; each answer
names its file, since every record counts its numbers from the start (a directory with `repair` in
its name is a copy).

```bash
A=PAYER
sudo grep -r '"e":"signed"' /var/lib/anvil-pay /var/lib/anvil-pay.* | grep -i "\"from\":\"${A:?}\"" | grep -o '^[^{]*\|"number":[0-9]*'
```

```bash
N=NUMBER
sudo grep -rE "\"e\":\"(ended|final)\".*\"number\":${N:?}," /var/lib/anvil-pay /var/lib/anvil-pay.*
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
file in the state directory**, except by step 7. Without the record the helper forgets payments
still open, what was spent today and who is blocked.

The error names a file and a line number, for example `payments-2027-01.jsonl: line 57 is damaged`.
A half line left by a crash is dropped by itself and does not cause this.

1. Stop the service and note the time: `sudo systemctl stop anvil-pay`
2. Wait 24 hours. After that, a payment recorded in the damaged line can no longer charge anyone
   who has not been charged already. Do the rest in one shell.
3. Put the file name after `F=` and the line number after `N=`, then keep a copy. Every run makes a
   new directory. It stops if a line has been cut here before:

   ```bash
   F=FILE
   N=LINE
   W=/var/lib/anvil-pay.repair-$(date +%F-%H%M%S)
   [ -z "$(sudo sh -c 'ls -d /var/lib/anvil-pay.repair-*/real-file-cut 2>/dev/null')" ] &&
   ! systemctl is-active --quiet anvil-pay &&
   sudo mkdir "$W" &&
   sudo cp -aT /var/lib/anvil-pay "$W/damaged" &&
   echo "copy kept in $W"
   ```

   If it prints nothing, stop and get help.
4. **Do not cut anything** and get help if any of these is true. Look with
   `sudo grep -c '' "/var/lib/anvil-pay/$F"` and `sudo ls /var/lib/anvil-pay`:
   - the line number in the error is not the count of lines (the damage is not in the last line);
   - the line number is 1;
   - the named file is not the newest one (latest year and month);
   - the error says `neither it nor the newer file has a first line`.
5. Make a trial copy without the last line. It exists only if the cut was made:

   ```bash
   sudo cp -aT "${W:?}/damaged" "$W/cutting" &&
   [ "$(sudo grep -c '' "$W/cutting/${F:?}")" = "${N:?}" ] && [ "$N" -gt 1 ] &&
   sudo sed -i '$d' "$W/cutting/$F" &&
   sudo mv -nT "$W/cutting" "$W/trial" &&
   echo "trial copy is cut"
   ```

6. Open the gas wallet on the explorer, `https://sepolia.basescan.org/address/WALLET`. For each of
   the 16 newest **outgoing** transactions, including those to itself (`SELF`), and any shown as
   pending, put its whole hash after `H=` and run:

   ```bash
   H=HASH
   [ "${#H}" = 66 ] && sudo grep -rli "$H" "${W:?}/trial"
   ```

   A file name must be printed for every one. A wallet that has sent fewer than 16: check all.
   If any hash prints nothing, the damaged line is the only record of a transaction that was sent.
   **Do not cut.** Get help.
7. All found: cut the line in the real file, as the helper's user. A second paste does nothing:

   ```bash
   sudo test -f "${W:?}/trial/${F:?}" &&
   [ "$(sudo grep -c '' "/var/lib/anvil-pay/$F")" = "${N:?}" ] &&
   sudo touch "$W/real-file-cut" &&
   sudo -u anvil-pay sed -i '$d' "/var/lib/anvil-pay/$F" &&
   echo "cut"
   ```

8. Start it and look: `sudo systemctl start anvil-pay`, then `sudo journalctl -u anvil-pay -n 50`.
   If it reports damage again, **do not cut a second line**. Get help.
9. Keep the repair directory. It holds payers' signatures, like the journal.

When the line cannot be cut, the last resort is the owner's decision: wait the 24 hours, then
[move to a new key at once](#at-once), which keeps the old directory as it is. The token itself
refuses to collect one signed payment twice, but the record starts over, and a customer who paid and
is still waiting for a page may be refused it, or pay a second time for it.

## Restoring a host from a backup

Restore with the helper off (`sudo systemctl disable --now anvil-pay`), so that it does not start by
itself on an old record. When it runs as it should, turn it on again for the next boot:
`sudo systemctl enable anvil-pay`.

- **Never put an older state directory over a newer one.** The newer one knows payments the older
  one does not.
- **A restored image has already started the old helper:** `sudo systemctl disable --now anvil-pay`,
  take the record as not the latest (below), and check the old wallet's newest transactions on the
  chain.
- **Never run two hosts on one key.** Turn the old host's helper off for good before the new one
  starts.
- **The record is lost, or you cannot tell that it is the latest:** do not start the helper on the old
  key. If `/etc/anvil-pay/gas.key` is there, make sure the state directory exists, or the old key
  cannot be set aside, then [move to a new key at once](#at-once):

  ```bash
  sudo install -d -o anvil-pay -g anvil-pay -m 0700 /var/lib/anvil-pay
  ```

  [Set up](#set-up) is only for a host with no `gas.key`. Then check on the chain what the old wallet
  sent last.

## Before restarting or upgrading anvil

anvil remembers pending payments in memory. **After a restart or an upgrade a customer whose payment
is pending can pay a second time**, and gets no page for the first. Look for them first:

Set `M` to anvil's `max_authorization_seconds` in minutes, plus 11: that is as far back as a payment
can still be pending (12 at the default of 60 seconds, 71 for an hour).

```bash
M=MINUTES
sudo journalctl -u anvil --since "-${M:?}min" | grep -E '"x402":"pending"|x402 payment pending'
```

With per-site `access_log` files, search those for `"x402":"pending"` too. A payment stays pending
until its `validBefore` plus 600 seconds. Wait until nothing that young is left, or note the payers and
[refund](#refunds) whoever paid twice.

## What it does not do

- Real money: mainnet is refused.
- It has not run under a real systemd, and has not yet made a payment on the public test network.
- A verify refusal's reason is logged nowhere.
- `status` cannot see a helper that stopped taking payments on a fault; the log can.
- Restarting or upgrading anvil while a payment is pending
  [can lead that customer to pay twice](#before-restarting-or-upgrading-anvil). So can a new key or
  a lost record.
