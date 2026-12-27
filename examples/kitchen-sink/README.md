# Kitchen sink: every config option, on loopback

[`anvil.toml`](anvil.toml) holds an example of every option that can live in one config, for trying
anvil's features by hand. Everything stays on this machine: names are under `localhost` or
`example.test`, the wallet is a placeholder and nothing listens at the CA, DNS, facilitator or
click server addresses unless you start something there. One exception: on glibc Linux, with the
sandbox mode not `off`, `anvil run` asks the system resolver once for `warmup.invalid` at startup, so
a query can leave the machine. `crates/anvil-config/tests/kitchen_sink.rs` fails when the schema
gains a field or variant that has no example here, or when one is removed.

## Run it

All commands run from the repository root (`ca_roots_file` and upstream `tls.ca_file` are relative
to the working directory).

```bash
mkdir -m 700 -p /tmp/anvil-kitchen-sink /tmp/anvil-kitchen-sink/admin /tmp/anvil-kitchen-sink/extra \
  /tmp/anvil-kitchen-sink/www /tmp/anvil-kitchen-sink/peers /tmp/anvil-kitchen-sink/logs
echo 'not found' > /tmp/anvil-kitchen-sink/www/404.html
# [peers] names a certificate, key and CA. validate only checks they exist, so empty files do.
touch /tmp/anvil-kitchen-sink/peers/edge-a.crt /tmp/anvil-kitchen-sink/peers/edge-a.key \
  /tmp/anvil-kitchen-sink/peers/ca.crt
cargo run -q -p anvil -- validate examples/kitchen-sink/anvil.toml       # prints "ok: ..."
cargo run -q -p anvil -- validate -v examples/kitchen-sink/anvil.toml    # tables, certificates, sandbox
cargo run -q -p anvil -- run examples/kitchen-sink/anvil.toml
```

`run` reads the three peers files and stops at empty ones. Before it, either make real ones as in
[Peers, Certificates](../../docs/running.md#certificates), or in a copy of the config delete `[peers]`,
`[peers.nodes.*]` and the `shared = true` lines.

`validate` needs the admin socket's parent, the `extra_read_write` path, the `logs` directory, the
`static_files` root (`www`) and its 404 page to exist. The directories
must belong to you and not be writable by group or others. The socket has a directory of its own
because a sandboxed `run` on Linux refuses a socket directory that holds anything else anvil uses.

Site `app` writes its access log to `logs/app.log`, not to stdout (see
[Per-site access log files](../../docs/running.md#per-site-access-log-files)).

Origins are optional. Without them proxied requests answer 502 or 503 while everything anvil
answers itself works. For the plain ones, in other terminals:

```bash
python3 -m http.server 18201 --bind 127.0.0.1 --directory examples/kitchen-sink   # upstream app
python3 -m http.server 18202 --bind 127.0.0.1 --directory examples/kitchen-sink   # upstream named
python3 -m http.server 18202 --bind ::1 --directory examples/kitchen-sink         # (localhost may be ::1)
```

Then, from another terminal (the last command reloads: read this first).

**Known problem, glibc Linux where Landlock applies: do not reload this file as it stands.** SIGHUP
and `anvil reload` end anvil with SIGSYS (exit status 159), because `[asn] database` is a relative
path containing `..`. Starting and serving work. To try reload there, copy the database next to
`anvil.toml` and name it without `..` (`database = "test-asn.mmdb"`); do not commit the copy. macOS
is not affected.

```bash
curl -i  http://127.0.0.1:18200/healthz                                          # respond
curl -I  http://127.0.0.1:18200/anvil.toml                                       # proxied; response rewrites
curl -i 'http://127.0.0.1:18200/old'                                             # redirect
curl -i  -H 'X-Demo-Client-IP: 192.0.2.5' http://127.0.0.1:18200/                # set_real_ip, then asn deny
curl -i  -A 'my-scraper' http://127.0.0.1:18200/                                 # header deny
curl -i  http://127.0.0.1:18200/needs-token                                      # header absent
curl -i 'http://127.0.0.1:18200/x?debug=1'                                       # query
curl -i  http://127.0.0.1:18200/search                                           # query absent
for i in 1 2 3 4 5 6 7; do curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18200/api; done   # rate limit
for i in 1 2 3 4 5; do curl -s -o /dev/null -w '%{http_code} %{time_total}\n' http://127.0.0.1:18200/flag; done   # inc_gpc, tarpit
curl -s -o /dev/null -w '%{http_code} %{time_total}\n' http://127.0.0.1:18200/slow               # tarpit
curl -i  -A 'kitchenbot' http://127.0.0.1:18200/paid                             # x402: 402 for a bot
curl -i  http://127.0.0.1:18200/paid                                             # free for people
curl -i  http://127.0.0.1:18200/go/abc123                                        # click_redirect: 502, no click server
curl -i  http://127.0.0.1:18200/account                                          # forward_auth: 503, no auth service
curl -i  -H 'Host: static.localhost' http://127.0.0.1:18200/                     # host matcher
curl -I  -H 'Host: mapped.localhost' http://127.0.0.1:18200/anvil.toml           # map
cargo run -q -p anvil -- admin show-server --socket /tmp/anvil-kitchen-sink/admin/admin.sock
cargo run -q -p anvil -- reload --socket /tmp/anvil-kitchen-sink/admin/admin.sock
```

Stop it with Ctrl-C.

### HTTPS

No certificate is committed and, as configured, none is ordered, so the HTTPS listener has nothing
to serve until you give it one. Make a throwaway self-signed one, outside the repository, before
`run` (or afterwards, followed by the reload command below, subject to the Linux warning above):

```bash
mkdir -m 700 -p /tmp/anvil-kitchen-sink/store /tmp/anvil-kitchen-sink/store/certs \
  /tmp/anvil-kitchen-sink/store/certs/app.localhost
(umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=app.localhost -addext 'subjectAltName=DNS:app.localhost,DNS:static.localhost' \
  -keyout /tmp/anvil-kitchen-sink/store/certs/app.localhost/privkey.pem \
  -out /tmp/anvil-kitchen-sink/store/certs/app.localhost/fullchain.pem)
# If anvil was already running:
cargo run -q -p anvil -- reload --socket /tmp/anvil-kitchen-sink/admin/admin.sock
curl -ik --resolve static.localhost:18243:127.0.0.1 https://static.localhost:18243/
```

A certificate directory without `meta.toml`, like this one, is served and never renewed.

## What each section shows

**`[global]`**: `user` (accepted, not used) and `admin_socket`, the admin API used by
`anvil admin` and `anvil reload`. `admin_group` is commented out because the group must exist on
the host.

**`[global.limits]`**: every serving limit and client timeout, each set away from its default.

**`[global.sandbox]`**: `best-effort`, so a machine without Landlock (macOS) serves with a warning.
`extra_read` and `extra_read_write` add paths to what stays reachable. The other modes are
`enforce` (default) and `off`.

**`[tls]` and `[acme]`**: `default_cert` names a store directory. `[tls] cert_dir` cannot be set
with `[acme]`, whose `store` replaces it. The CA is `https://localhost:14000/dir`, a local Pebble
if you start one (see `docs/acme-demo.md`), trusted through the repository's public Pebble test CA.
Names come from the `tls = "auto"` listener's host matchers, including a wildcard. As written
nothing is ordered even with Pebble running: `dns_resolvers` points at a closed loopback port, so
the zone lookup and the `expect_addresses` check get no answer and anvil retries later. Do not
empty `dns_resolvers` (the system's resolvers would be asked) or change `ca` to a real CA here.

**`[acme.dns.local_oci]`**: DNS-01 through the one provider that needs no credentials file, with
all endpoints on loopback. The cloudflare and route53 providers need an owner-only credentials file
and are shown as comments, as is the optional `compartment`.

**`[x402]`**: the payment gate on a test network with a placeholder wallet. A bot without payment
gets 402 and no call is made. A request carrying a payment header would call the facilitator
address, where nothing listens. `bot_list` replaces the built-in bot list (so only `kitchenbot`,
plus `sinkspider` from `bot_list_extra`, are bots here). `auth = "cdp"` needs `credentials_file`
and is a comment.

**`forward_auth`**: `/account` and `/console` wait for the auth service on port 18210. With
none running both answer 503. `/account` relays the service's 401 or 403; `/console` redirects
on them. See [forward_auth](../../docs/running.md#forward_auth).

**`[handlers.click_redirect]`**: paths `/go/<token>` ask a click server for the destination,
sending the token as both `click_id` and `token` (`token_params`). With none running the
answer is 502. If you run one, note that anvil really fetches a public destination it
returns, and refuses loopback and private ones.

**`[handlers.static_files.docs]`**: a static root with every key set: `fallback`, an `index` list,
`try_files` templates, `precompressed` copies, a `deny` entry and a 404 page. No rule in this file
routes to it; add `then = [{ handler = "docs" }]` to a rule and put files in
`/tmp/anvil-kitchen-sink/www` to try it.

**`[asn]`**: the `asn` matcher against the repository's synthetic database (AS64500 is
`192.0.2.0/24`). Use `X-Demo-Client-IP` to pretend to be such a client.

**`[maps]`, `[lists]`, `[trusted_proxies]`**: an exact and a suffix map; `cidr`, `host` and
`string` lists (nothing reads a string list yet); and `set_real_ip` from a header that only the
loopback peers are trusted to send.

**`[stick_tables]`**: tables keyed by client IP, a request header and a variable, storing all four
counter kinds, used by `track`, `inc_gpc` and the `rate` matcher.

**`[upstreams]`**: a literal address with a health check, timeouts and `max_connections`; a
hostname with `dns_ttl`; verified TLS with a fixed SNI name and CA file; unverified TLS. Nothing in
this repository serves the TLS ones (ports 18203 and 18204).

**`[sites]`**: a default upstream, site rules (`track`, `set_header`, `proxy`) and all three
response actions.

**`[[listeners]]`**: a cleartext listener on IPv4 and IPv6 loopback and a `tls = "auto"` one.
Between them the rules use every matcher (host, path, method, header, query, `src_ip`, `var`,
`bot`, `rate`, `asn`, `all`, `any`, `not`) and every action. Rule order matters; the comments
number the groups.

## Ports

| Port | Use |
|---|---|
| 18200, 18243 | anvil, HTTP and HTTPS |
| 18201 to 18204 | upstreams |
| 18205 | click server |
| 18206 to 18208 | DNS provider endpoints |
| 18209 | x402 facilitator |
| 18210 | forward_auth auth service |
| 18253, 18254 (UDP) | DNS resolver and nameserver |
| 14000 | ACME directory (Pebble) |
