# Migration: shadow run

**This is the operator's own action on a real host. It is never run by an anvil agent.** No
agent connects to the host, reads its configuration, logs or certificates, or sends it a
request.

A shadow run puts anvil beside the running HAProxy on other ports, replays a sample of
logged requests against both, and reports where the answers differ. HAProxy keeps serving.
It is step 3 of the migration; [cutover](migration-cutover.md) and
[rollback](migration-rollback.md) follow. A shadow run does not replace your own end to end
testing of anvil, and no cutover happens until that testing is done.

Details of every anvil setting are in [`running.md`](running.md). `shop.example.com`,
`web`, `web~` and the paths below are examples. Substitute your own.

## Before you start

- A shadow run is **not free of effects**. Every replayed request reaches your real backends
  twice (once through each proxy), and the shadow anvil runs its own health checks.
- Open items that matter before anvil faces real traffic are in the
  [open issues](https://github.com/jbrahy/anvil/issues), including two Linux bugs
  that are open as of this writing (see [cutover](migration-cutover.md#preconditions)).
- Work in a new directory that only you can read, outside the HAProxy and certbot
  directories. Every command below runs from it:

  ```sh
  umask 077
  work=$(mktemp -d "$HOME/anvil-shadow.XXXXXX")
  cd "$work"
  ```

## 1. Build

From a checkout of anvil, on the target platform:

```sh
cargo build --release -p anvil -p anvil-migrate
```

This builds `anvil`, `anvil-log-sample` and `anvil-shadow-diff` in `target/release/`. The
commands below assume they are on your `PATH`.

## 2. Convert the HAProxy config

- [ ] Dry run, then convert. The output directory must not be the directory of
      `haproxy.cfg`.

  ```sh
  anvil import haproxy /etc/haproxy/haproxy.cfg --out conv --dry-run
  anvil import haproxy /etc/haproxy/haproxy.cfg --out conv
  ```

  Map and list files named by an **absolute path** are not copied: a rule whose ACL uses one
  is left out, and a `use_backend` looking one up answers 503. If your config has any, copy `haproxy.cfg` and those files into one
  directory, `$work/hapcopy`, change the paths in the copy to relative ones, and convert
  `hapcopy/haproxy.cfg`. The copy holds whatever secrets the original does.

  Exit 0: everything translated exactly. Exit 1: output written, but something is left out
  or approximate (expect this). Exit 2: no usable output.

- [ ] **Read `conv/unsupported.txt` before anything else runs.** Start with every
      `SECURITY:` entry: something that blocks, limits, checks or routes clients is missing
      or looser. An entry saying `answered 503` refuses traffic HAProxy serves; one saying
  requests `go to later rules or the default backend` can send them to the wrong backend. Fix
  both before any cutover. Then every `APPROXIMATE:` entry: the line is emitted but behaves
      differently. The meaning of each is in
      [Importing from HAProxy](running.md#importing-from-haproxy).
- [ ] Read the notes at the top of `conv/anvil.toml`.

## 3. Make the shadow config

Running the import again **overwrites `anvil.toml`, your edits included**. Edit a copy in the
same directory (map and list files are found beside it):

```sh
cp conv/anvil.toml conv/shadow.toml
```

In `conv/shadow.toml`:

- [ ] **Delete line 2, `# INCOMPLETE: ...`,** once you have read `unsupported.txt`: anvil
      refuses to load a config that still has it (see
      [Importing from HAProxy](running.md#importing-from-haproxy)).
- [ ] **Change every `bind`.** The converter writes the ports HAProxy holds. Use free ports
      above 1024 on loopback, for example `bind = ["127.0.0.1:18080"]` and
      `bind = ["127.0.0.1:18443"]`.
- [ ] **Have no `[acme]` section.** The converter never adds one. Without it anvil orders no
      certificate. With it, a config using `tls = "auto"` can order real certificates, so
      check before every start:

  ```sh
  grep -n '^\[acme' conv/shadow.toml    # must print nothing
  ```

  The `[acme] http_port` and `tls_port` settings say which listeners the CA reaches. Do not
  add them with the alternate ports to a shadow config: they belong to a section that must
  not be there.
- [ ] If a listener has `tls = "auto"`, add a `default_cert` line to the `[tls]` table
      **already in the file** (a second `[tls]` table is an error), naming one certificate
      directory (the certbot lineage name, step 4). The converter does not set it, and
      without it a client that sends no SNI fails the handshake. The table then reads:

  ```toml
  [tls]
  cert_dir = "anvil-store/certs"
  default_cert = "shop.example.com"
  ```

- [ ] Optionally add an admin socket, in a directory of its own that only the anvil user
      writes (create it first). The section goes outside the comment block:

  ```toml
  [global]
  admin_socket = "/home/anvil/sock/admin.sock"
  ```

  If the file already has `[global]`, add the line there.
- [ ] Write by hand the rules `unsupported.txt` says are missing. If you add
      `click_redirect` yourself, first confirm its click server protocol against your
      existing implementation: it is an unverified assumption (see
      [click_redirect](running.md#click_redirect)).

## 4. Import certificates

Only needed for TLS listeners. See [Importing from certbot](running.md#importing-from-certbot)
for what it does. It only reads the certbot directory, which usually takes root to read.

```sh
anvil import certbot /etc/letsencrypt --store anvil-store --dry-run
anvil import certbot /etc/letsencrypt --store anvil-store
```

- [ ] Read the `N imported, M skipped` line and every `skipped` reason. **The exit status is
      0 even when lineages are skipped.** It is 1 when the import itself fails.
- [ ] If you ran it as root and anvil runs as another user, give that user the work
      directory and everything in it. The store is private (mode 700).
- certbot keeps renewing during the shadow run. To pick up a renewed certificate, stop the
  shadow anvil and import again.

## 5. Validate and start

`cert_dir` is relative to the directory anvil is **started in**. Run these from `$work`.
`validate` does not check that the certificate directory exists; `run` does.

```sh
anvil validate -v conv/shadow.toml
```

- [ ] Exit 0 (1 means the config has errors).
- [ ] **No `certificates:` line.** Its presence means `[acme]` is set.
- [ ] No `anvil run would stop with:` line. The exit status does not reflect it.

Start anvil as an unprivileged user (`[global] user` is not applied), in its own terminal:

```sh
anvil run conv/shadow.toml >access.jsonl 2>anvil.stderr
```

It exits 1 if the config or a bind fails. Ctrl-C or SIGTERM drains and exits 0. On Linux,
anvil confines itself ([Sandbox](running.md#sandbox)): a reload cannot add a port, so
restart after changing a `bind`.

- [ ] `anvil.stderr` shows one `anvil: listener` line per bind, on your alternate ports.
- [ ] One request by hand on each port answers:

  ```sh
  curl -si -H 'Host: shop.example.com' http://127.0.0.1:18080/ | head -1
  curl -si --resolve shop.example.com:18443:127.0.0.1 https://shop.example.com:18443/ | head -1
  ```

`anvil explain` shows how the config routes a request without sending one:

```sh
anvil explain conv/shadow.toml --listener web --host shop.example.com --path /some/path
```

## 6. Sample the access log

The default `option httplog` line has no `Host`. Unless your log already has it, add a
capture to each HTTP frontend, check the config, reload HAProxy, and wait for new traffic.
This is your own change to the live proxy; note it for later. It also changes the log line
format (a `{...}` block appears), so check anything else that parses these logs first.

```text
capture request header Host len 255
```

After editing, and before the reload (`systemctl reload haproxy`):

```sh
haproxy -c -f /etc/haproxy/haproxy.cfg
```

All frontends in the sampled log must declare their captures in the same order.

- [ ] Take a copy of the log (the original is only read):

  ```sh
  cp /var/log/haproxy.log access.log
  chmod 600 access.log
  ```

- [ ] The sample records no scheme or frontend. Split the log, so HTTP requests go to the
      HTTP ports and TLS requests to the TLS ports. HAProxy marks a TLS frontend with `~`
      after its name:

  ```sh
  grep -F ' web ' access.log > http.log
  grep -F ' web~ ' access.log > https.log
  ```

- [ ] Sample each part. **The output is sensitive**: paths keep their query strings, which
      can hold tokens and personal data. `umask 077` keeps the files at mode 600.

  ```sh
  umask 077
  anvil-log-sample http.log --count 500 --host-capture 1 --host-capture-len 255 \
    --request-captures-only > http.jsonl
  anvil-log-sample https.log --count 500 --host-capture 1 --host-capture-len 255 \
    --request-captures-only > https.jsonl
  ```

  - `--host-capture` is the position of `Host` among the captured **request** headers, from
    1. `--host-capture-len` is the `len` of that capture; values that long are skipped as
    possibly cut.
  - `--request-captures-only` says the log has no captured **response** headers. Pass it only
    if that is true. Without it, a line with a single `{...}` block is skipped as ambiguous.
  - Add `--user-agent-capture N` if you capture `User-Agent`.
  - `--sample-rate 0.1 --seed 1` spreads the sample over a longer log.
  - Do not pass `--all-methods`.
  - A request logged with an absolute URI (as HTTP/2 requests are) takes its Host from it.

- [ ] Check the counts on stderr. **`emitted:` must be above 0**; the exit status is 0 even
      when every line was skipped. Exit 1 is an I/O error, 2 bad arguments.

## 7. Filter the sample

Only `GET` and `HEAD` are replayed, **but a `GET` can still change things**: click and
tracking URLs, payment links, unsubscribe, confirm, reset, login and logout links. Each is
sent to your real backends twice.

- [ ] Look at what is about to be sent (query strings left out):

  ```sh
  jq -r '[.method, .host, (.path | split("?")[0])] | @tsv' http.jsonl | sort | uniq -c
  ```

- [ ] Remove everything with a side effect. The patterns are only a start; use your own.
      Keeping only known safe paths is safer than removing known bad ones.

  ```sh
  grep -v -i -E 'click|track|pay|unsubscribe|confirm|reset|login|logout|delete' \
    http.jsonl > http-filtered.jsonl
  ```

- [ ] Do the same for `https.jsonl`, writing `https-filtered.jsonl`.

## 8. Replay and compare

The baseline is HAProxy, the candidate is anvil. Replace the baseline address if HAProxy
does not listen on loopback.

```sh
anvil-shadow-diff http-filtered.jsonl --baseline http://127.0.0.1:80 \
  --candidate http://127.0.0.1:18080 --concurrency 1 > report-http.txt
anvil-shadow-diff https-filtered.jsonl --baseline https://127.0.0.1:443 \
  --candidate https://127.0.0.1:18443 --concurrency 1 > report-https.txt
```

- [ ] **Start at `--concurrency 1`** (the default is 4). It caps requests in flight, not
      requests per second, and there is **no circuit breaker**: a failing server keeps
      receiving requests until the sample ends. Watch HAProxy and the backends, start with a
      short sample, and stop with Ctrl-C if anything is wrong. Raise it only after a clean
      short run. A short sample (replay these files first):

  ```sh
  head -n 20 http-filtered.jsonl > http-short.jsonl
  head -n 20 https-filtered.jsonl > https-short.jsonl
  ```
- Over `https`, SNI and certificate verification use each request's `Host`, not the address
  in the URL. `--insecure-candidate` stops verifying the candidate only.
- Requests are HTTP/1.1, without a body, and only `User-Agent` is replayed. Add others with
  `--replay-header NAME` (credentials are refused). `--compare-header NAME` compares one more
  response header and prints its values. `--timeout 10s` changes the 5s limit.
- Every request comes from your own address, so rules on client address, ASN or rate are
  **not tested**, and HAProxy's rate limits may start applying to that address.

## 9. Read the report

An example, from a synthetic config in which an anonymous-ACL redirect could not be
translated (it was a `SECURITY:` entry in `unsupported.txt`):

```text
MISMATCH line=4 GET shop.example.com /old: status baseline=301 candidate=404; location baseline="https://shop.example.com/new" candidate=<absent>; header content-type baseline=<absent> candidate="text/html;charset=utf-8"
total lines: 5
compared: 4
matched: 3
mismatched: 1
errors: 0
skipped (method not GET or HEAD): 1
skipped (invalid line): 0
```

| Line | Meaning |
|---|---|
| `MISMATCH` | Status, `Location`, `Content-Type` or a compared header differs. `line=` is the line in the sample. |
| `ERROR` | One side gave no response: `cannot connect`, `invalid server name`, `TLS handshake failed`, `timed out` or `protocol error`. If the baseline fails, the candidate is not asked. |
| `MATCH` | Printed only with `--verbose`, with the compared values: `MATCH line=1 GET shop.example.com /: status=200 location=<absent> content-type="text/html"` |
| `sample truncated: ...` | Only the first 1000000 lines were used. The exit status does not reflect this. |
| `compared:` | `matched` plus `mismatched`. If it is 0, nothing was proven. |
| `skipped (method not GET or HEAD)` | For example sampled `OPTIONS` requests. |

Exit status: **0** at least one request compared, all matched, no errors; **1** any mismatch
or error, or nothing compared; **2** bad arguments, unreadable sample or unwritable report.

- Lines are in completion order. Response bodies are never read, so equal reports do not mean
  equal pages. `Location` is compared in full but printed without query, fragment and user
  information; a note says when the difference is in the hidden part.
- The report shows paths and header values. Keep it private.
- [ ] Explain every mismatch: find the rule with `anvil explain`, check `unsupported.txt` and
      anvil's [log fields](running.md#log-fields) in `access.jsonl`, fix `shadow.toml`, restart
      anvil, run again. Write down each difference you accept and why.
- [ ] Test the `SECURITY:` rules directly too (a denied path, a rate limit): a sample of
      ordinary traffic may never hit them.

## 10. Clean up

- [ ] Stop the shadow anvil (SIGTERM or Ctrl-C).
- [ ] Delete the log copies and samples:

  ```sh
  rm -f -- access.log http.log https.log http.jsonl https.jsonl \
    http-filtered.jsonl https-filtered.jsonl http-short.jsonl https-short.jsonl
  ```

- [ ] If you made a copy of the config for the converter, delete it, from `$work`:

  ```sh
  rm -r -- hapcopy
  ```

- `access.jsonl` and the reports hold request paths. `anvil-store/` holds **private keys**.
  Delete them when you no longer need them.
- Keep `conv/shadow.toml` and your notes: the [cutover](migration-cutover.md) config starts
  from them.
