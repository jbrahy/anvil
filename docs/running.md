# Running anvil

`anvil run <config>` compiles the config (exiting 1 on any diagnostic, as `validate` does),
binds every listener's `bind` addresses and serves plain HTTP/1 until Ctrl-C or SIGTERM.
TLS listeners arrive in plan 1c: a config with `tls` on any listener exits 1 with
`listener "<name>": tls listeners arrive in plan 1c`.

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
{"ts":"2026-11-23T18:04:05.123Z","listener":"http","peer_ip":"127.0.0.1","client_ip":"127.0.0.1","method":"GET","host":"127.0.0.1","path":"/healthz","status":200,"bytes":2,"outcome":"respond","upstream":null,"term":"ok","dur_ms":0,"upstream_ms":null}
```

Never point `anvil run` at `examples/edge-subset`: its upstreams are real hosts. That
config is a fixture for `validate` and `explain` only.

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
| `client_ip` | The client after `set_real_ip` (the peer when no rule set it). |
| `method`, `host`, `path` | Request method, normalized host, path as received without the query. Null when the request was rejected before they were parsed. |
| `status` | Status written to the client; null when no response was written (for example the client stopped sending its body). |
| `bytes` | Response body bytes sent. |
| `outcome` | `proxy`, `redirect`, `respond`, `deny` or `error` (anvil generated an error). |
| `upstream` | Upstream name, or null. |
| `term` | `ok`, `bad_request`, `internal` (anvil could not build its own response), `timeout`, `client_abort`, `upstream_connect`, `upstream_timeout` or `upstream_abort`. |
| `dur_ms` | From the end of the request head to the end of the response. |
| `upstream_ms` | From starting the upstream exchange to receiving the response head, or to the exchange failing or being cancelled; null when the exchange never started (for example a bad request body detected first). |

Idle keep-alive connections that close without a request are not logged.
