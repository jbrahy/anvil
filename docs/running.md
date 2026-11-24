# Running anvil

`anvil run <config>` compiles the config (exiting 1 on any diagnostic, as `validate` does),
binds every listener's `bind` addresses and serves until Ctrl-C or SIGTERM. A listener with
`tls = "auto"` serves HTTPS (HTTP/2 and HTTP/1.1, negotiated by ALPN) with the
certificates in the config's `[tls] cert_dir`, one directory per certificate holding
`fullchain.pem` and `privkey.pem` (key mode 0600). A directory that fails to load, such as
a stray `.DS_Store`, is a warning on stderr and is skipped; the `default_cert` failing to
load stops startup. On TLS the TLS handshake must finish within `header_timeout`, and every
request's Host must be a name the connection's certificate covers (exact, or one label
under a wildcard), otherwise the answer is 421 and the connection stays open. With no SNI,
the default certificate's names are used. The upstream gets `X-Forwarded-Proto: https`.

The access log goes to stdout, one JSON object per request. Startup and accept errors go
to stderr. The log never contains a query string, a request header or a body.

## Loopback demo

`examples/local-demo/anvil.toml` listens on `127.0.0.1:18088` and proxies to upstream `demo`
at `127.0.0.1:9099`. It has three local rules: `/old` redirects to `/new` (301), `/healthz`
answers 200 `ok`, and `/admin` is denied (403). Everything else goes to the upstream.

Start any HTTP server on 9099, for example from an empty scratch directory:

```sh
python3 -m http.server 9099 --bind 127.0.0.1
```

Then, from the repository root, in another terminal:

```sh
cargo run -p anvil -- run examples/local-demo/anvil.toml
```

Try it:

```sh
curl -si http://127.0.0.1:18088/old | head -1      # HTTP/1.1 301 Moved Permanently
curl -si http://127.0.0.1:18088/healthz | head -1  # HTTP/1.1 200 OK
curl -si http://127.0.0.1:18088/admin | head -1    # HTTP/1.1 403 Forbidden
```

A path with no rule, such as `curl -si http://127.0.0.1:18088/`, is proxied to the server
on 9099. Each request prints one log line, for example:

```json
{"ts":"2026-11-23T18:04:05.123Z","listener":"http","peer_ip":"127.0.0.1","proto":"http/1.1","client_ip":"127.0.0.1","method":"GET","host":"127.0.0.1","path":"/healthz","status":200,"bytes":2,"outcome":"respond","upstream":null,"term":"ok","dur_ms":0,"upstream_ms":null}
```

Never point `anvil run` at `examples/edge-subset`: its upstreams are real hosts. That
config is a fixture for `validate` and `explain` only.

## HTTPS demo

Generate a throwaway self-signed certificate into a scratch directory under `/tmp` (the key
never goes in the repository), then serve it. Run the first block once:

```sh
scratch=$(mktemp -d /tmp/anvil-https-demo.XXXXXX)
mkdir -p "$scratch/certs/demo.test"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=demo.test" -addext "subjectAltName=DNS:demo.test" \
  -keyout "$scratch/certs/demo.test/privkey.pem" \
  -out "$scratch/certs/demo.test/fullchain.pem"
chmod 600 "$scratch/certs/demo.test/privkey.pem"
cat > "$scratch/anvil.toml" <<EOF
[tls]
cert_dir = "$scratch/certs"
default_cert = "demo.test"

[upstreams.demo]
servers = ["127.0.0.1:9099"]

[sites.demo]
upstream = "demo"

[[listeners]]
name = "https"
bind = ["127.0.0.1:18443"]
tls = "auto"
default_site = "demo"
EOF
```

With `python3 -m http.server 9099 --bind 127.0.0.1` running, start anvil with
`cargo run -p anvil -- run "$scratch/anvil.toml"`, then (curl offers HTTP/2 first, so `--http1.1` and `--http2` pick the protocol):

```sh
curl -si --http1.1 --cacert "$scratch/certs/demo.test/fullchain.pem" \
  --resolve demo.test:18443:127.0.0.1 https://demo.test:18443/ | head -1   # HTTP/1.1 200 OK
curl -si --http1.1 --cacert "$scratch/certs/demo.test/fullchain.pem" \
  --resolve demo.test:18443:127.0.0.1 -H 'Host: other.test' \
  https://demo.test:18443/ | head -1                                       # HTTP/1.1 421 Misdirected Request
curl -si --http2 --cacert "$scratch/certs/demo.test/fullchain.pem" \
  --resolve demo.test:18443:127.0.0.1 https://demo.test:18443/ | head -1   # HTTP/2 200
```

Stop both servers, then remove the scratch directory with a guarded delete:

```sh
target="$scratch"
case "$target" in /tmp/anvil-https-demo.*) rm -rf -- "${target:?}" ;; *) echo "refusing: $target" ;; esac
```

## Upstreams

```toml
[upstreams.api]
servers = ["10.0.0.5:8443", "10.0.0.6:8443"]
max_connections = 512                # default 1024

[upstreams.api.tls]                  # absent means cleartext HTTP/1.1
verify = true                        # default true
sni = "host"                         # default "host"; or a fixed DNS name
ca_file = "/etc/anvil/internal-ca.pem"

[upstreams.api.health]
path = "/healthz"                    # required when [health] is set
host = "api.internal"
```

The address anvil connects to comes only from `servers`, never from the request's Host,
the SNI or a header.

### Upstream TLS

- `verify` (default `true`) checks the server certificate chain and name. `false` still
  speaks TLS 1.2 or 1.3 but accepts any certificate, for internal upstreams with
  self-signed certificates. The better answer is an internal CA through `ca_file`.
- `sni` (default `"host"`) sends the request's Host as the TLS server name, so each Host
  gets its own connections and a connection opened for one Host is never reused for
  another. A fixed DNS name sends that name for every request, with one pool key per
  server. With
  `verify = true` the certificate must cover the SNI name.
- `ca_file` is a PEM bundle added to the operating system's roots. It has no effect, and
  is an error, with `verify = false`.
- With `verify = true` and `sni = "host"`, `health.host` is required whenever the upstream
  has a `health` table: a check has no request Host to name the server by, so set
  `health.host` to a name on the certificate. The config is refused without it.
- The SNI is the client's original Host, not a Host rewritten by a request op.
- `ca_file` and `[tls] cert_dir` paths resolve against the working directory, while map
  and list files resolve against the config file's directory.
- A failed handshake, including a verification failure, is a 502 with term
  `upstream_connect`.
- With `sni = "host"`, clients choose the Host and so the pool key. Each distinct Host can
  hold its own connections, up to `max_connections`. Prefer a fixed `sni` for upstreams
  behind a `default_site` or a suffix site.

### max_connections

The most live connections (idle pooled ones included) anvil holds to one upstream, from 1
to 100000, default 1024. Past it a new connection fails at once with 502
(`upstream_limit`) instead of queueing. Idle pooled connections are closed after 90s,
with at most 32 idle per pool key.

### Health checks

An upstream with a `health` table is checked actively, per server. Options:

| Option | Default |
|---|---|
| `path` | required, origin-form such as `/healthz` |
| `interval` | `5s` |
| `timeout` | `2s` (one check, connect to status line; less than `interval`) |
| `method` | `"GET"` |
| `host` | the server address. Always the probe's Host header. The probe's SNI is `host` only when `tls.sni = "host"`; with a fixed `tls.sni` the probe sends that name, as traffic does |
| `expect_status` | `"2xx"`; a comma list of codes or `Nxx` classes, for example `"200,204"` or `"2xx,3xx"` |
| `rise` | `2` consecutive successes bring a down server up |
| `fall` | `3` consecutive failures take an up server down |

Servers start up, so a fresh start or a reload serves at once. Passive checking applies
with or without an active check: 3 consecutive TCP connect failures (or connect timeouts)
mark a server down; TLS failures and DNS failures do not count. With an active check, a
server marked down passively comes back on one active success, while one marked down by
`fall` active failures needs `rise` active successes; without an active check, it comes
back after 10s. Anvil never tries a down server. When every server of the chosen upstream is
down, the client gets an immediate 503 and the log term is `no_server`.

Validation limits (the config is refused outside them): `rise` and `fall` from 1 to 100;
`interval` at least 100ms; `timeout` above 0 and below `interval`; `method` upper-case
letters only; `host` a host name or IP address with an optional port; at most 1000
servers per upstream; `max_connections` from 1 to 100000.

### Round-robin

Servers are chosen round-robin per request, skipping down servers. Pool keys are per
(SNI, server), so a pooled connection is reused only for its own server and name.

## Reloading (SIGHUP)

On Unix, `kill -HUP <pid>` makes anvil reload the config file it was started with and the
certificate store. Stderr says `anvil: reloaded`, or `anvil: reload failed, keeping the
running config` followed by every error.

- **Swapped:** sites, rules, maps and lists, upstreams (with fresh health state: the old
  health checks stop and new ones start, servers start up), and the certificate store with
  its default certificate. A certificate directory other than the default that fails to
  load is skipped with a warning, as at startup.
- **Refused:** a change to the listeners (names, binds, `tls` on or off) or to
  `[global.limits]`. Reordering the `[[listeners]]` entries, or the binds within one, is
  refused as a listener change too. These are sized at startup; change them with a restart.
- **Any error keeps the old config and the old certificates**, both halves: a config that
  does not load or compile, a refused change, or a default certificate that fails to load.
  A failed reload applies nothing.
- **Per request.** A request uses the config that was current when it started, to its end
  (its rules, response ops and upstream timeouts). The next request on a keep-alive
  HTTP/1 connection, or the next stream on an HTTP/2 connection, uses the new config. A
  TLS connection keeps the certificate its handshake chose.
- **Upstream connections during a reload.** The old and new upstream clients coexist
  until the old in-flight requests finish and the old pooled connections close (idle
  ones after at most 90s). Until then the live connections to one upstream can exceed its
  `max_connections` by one extra cap for each old snapshot still held by an in-flight
  body, and the old health checks keep running for as long.
  A long response (a big download or a slow stream) keeps the old config and its upstream
  client alive until it finishes.

Try it with the loopback demo, using a scratch copy of the config under `/tmp` (no
upstream is needed for `/healthz`):

```sh
cargo build -p anvil
scratch=$(mktemp -d /tmp/anvil-reload-demo.XXXXXX)
cp examples/local-demo/anvil.toml "$scratch/anvil.toml"
target/debug/anvil run "$scratch/anvil.toml" 2>"$scratch/stderr" >/dev/null &
pid=$!
# Wait for the listener line: SIGHUP is handled from then on (before it, it would end anvil).
until grep -q listener "$scratch/stderr"; do sleep 0.1; done
curl -s -w '\n' http://127.0.0.1:18088/healthz           # ok
sed -i.bak 's/body = "ok"/body = "reloaded"/' "$scratch/anvil.toml"
kill -HUP "$pid"; sleep 1
curl -s -w '\n' http://127.0.0.1:18088/healthz           # reloaded
echo 'this is not toml [' >> "$scratch/anvil.toml"
kill -HUP "$pid"; sleep 1
curl -s -w '\n' http://127.0.0.1:18088/healthz           # still reloaded
cat "$scratch/stderr"                                   # anvil: reloaded, then the errors
kill "$pid"
target="$scratch"
case "$target" in /tmp/anvil-reload-demo.*) rm -rf -- "${target:?}" ;; *) echo "refusing: $target" ;; esac
```

## Timeouts toward an upstream

An upstream's `timeout` (default 60s) covers DNS resolution, connecting, sending the
request (including its body) and waiting for the response head; when it runs out the
client gets 504. After the head, the same `timeout` bounds each gap between response body
frames; when a gap runs out the client connection is closed and the log says
`upstream_abort`.

## Log fields

| Field | Meaning |
|---|---|
| `ts` | When the request finished, RFC 3339 UTC with milliseconds. |
| `listener` | Listener name. |
| `peer_ip` | The TCP peer. |
| `proto` | `http/1.0`, `http/1.1` or `h2`. A rejected HTTP/1 head shows the version in its request line when that line was complete, else `http/1.1`. |
| `client_ip` | The client after `set_real_ip` (the peer when no rule set it). |
| `method`, `host`, `path` | Request method, normalized host, path as received without the query. Null when the request was rejected before they were parsed. |
| `status` | Status written to the client; null when no response was written (for example the client stopped sending its body). |
| `bytes` | Response body bytes sent. |
| `outcome` | `proxy`, `redirect`, `respond`, `deny` or `error` (anvil generated an error). |
| `upstream` | Upstream name, or null. |
| `term` | `ok`, `bad_request`, `internal` (anvil could not build its own response), `timeout`, `client_abort`, `upstream_connect`, `upstream_limit` (the upstream's `max_connections` cap is reached, status 502), `upstream_timeout`, `upstream_abort` or `no_server` (every server of the upstream is down, status 503). |
| `dur_ms` | From the end of the request head to the end of the response. |
| `upstream_ms` | From starting the upstream exchange to receiving the response head, or to the exchange failing or being cancelled; null when the exchange never started (for example a bad request body detected first). |

Idle keep-alive connections that close without a request are not logged.

## HTTP/2 notes

- A request rejected inside the HTTP/2 library (431 over the header list size,
  `PROTOCOL_ERROR` resets for connection-specific fields, `REFUSED_STREAM`, and a GOAWAY
  for a rapid-reset or CONTINUATION flood) leaves no access log line, unlike the same
  rejections over HTTP/1. Only requests that reach anvil's own handler are logged.
- `Expect: 100-continue` is accepted but no `100 Continue` is sent (hyper's HTTP/2 server
  has no support for it), so a client that waits for the 100 before sending its body waits
  out its own timeout. Clients that send the body anyway are served normally.
