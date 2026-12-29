# Anvil

Anvil is a security-focused reverse proxy and edge router written in Rust. It terminates HTTP and HTTPS, applies ordered routing policies, and forwards requests to explicitly configured HTTP/1.1 upstreams.

The workspace forbids unsafe Rust (except one reviewed system call probe in the `anvil-sandbox` crate) and includes its own strict HTTP/1 parser, shared HTTP/1 and HTTP/2 request validation, bounded request handling, structured access logs, and atomic configuration reloads.

> **Project status:** Anvil is under active development. This README describes the code in this checkout, not every feature in the design documents. The core proxy is implemented, and so is automatic certificate issuance and renewal over HTTP-01, TLS-ALPN-01 and DNS-01, including wildcards (tested against Pebble only; see [Automatic certificates](docs/running.md#automatic-certificates)). Per-client rate limits (stick tables) and a bounded tarpit are implemented; see [Rate limits and tarpit](docs/running.md#rate-limits-and-tarpit). Sharing a stick table's counters between two to eight nodes is implemented (tested on loopback only); see [Peers](docs/running.md#peers). A local admin socket, reload with listener changes, per-server and process drain, and binary upgrade by socket handoff are implemented (tested without a real systemd; a binary upgrade under systemd is not supported yet); see [Operations](docs/running.md#operations). WebSocket and HTTP/1.1 upgrade pass-through, `dns_ttl` re-resolution of hostname upstreams, the `click_redirect` handler (its click server protocol is [not yet verified](docs/running.md#click_redirect)) and ASN blocking are implemented (tested on loopback only). On Linux, `anvil run` drops its capabilities and confines itself with Landlock and seccomp (tested on aarch64 and on x86_64 with AlmaLinux 9; it does not change user); see [Sandbox](docs/running.md#sandbox). Static files are served by the built-in [`static_files` handler](docs/running.md#static_files), and site files can be split into a [`conf.d` directory](#splitting-the-config-confd). Other later-phase features are not implemented. x402 payment gating for bots is implemented on HTTP/1 and HTTP/2; single payments have been run with a real facilitator on the Base Sepolia test network, pending and repeated ones only against a stand-in, and none with real money; see [x402 payment gate](#x402-payment-gate) and [`docs/running.md`](docs/running.md#x402-payment-gate). See [Current limitations](#current-limitations).

## Features

- HTTP/1.0 and HTTP/1.1 clients on cleartext listeners.
- HTTPS with TLS 1.2 and 1.3, SNI certificate selection, and ALPN negotiation of HTTP/2 or HTTP/1.1.
- A custom strict HTTP/1 codec that rejects ambiguous framing instead of normalizing it.
- Typed TOML configuration with unknown-field rejection and aggregated diagnostics, optionally split into per-site files in a [`conf.d` directory](#splitting-the-config-confd).
- Listener-level and site-level ordered rules for routing, local responses, redirects, denial, variables, and header changes.
- Exact, suffix, map, list, regex, header, query, method, source-IP, variable, and bot matchers, composable with `all`, `any`, and `not`.
- Exact and longest-suffix host maps loaded from external files.
- [`forward_auth`](docs/running.md#forward_auth): ask a login service about each request before anything answers it, failing closed.
- Trusted-proxy client IP extraction guarded by a source CIDR list.
- Cleartext or TLS HTTP/1.1 upstreams, connection pooling, round-robin balancing, [backup servers](docs/running.md#backup-servers), active health checks, and passive connect-failure handling.
- Per-upstream TLS verification, custom CA bundles, fixed or request-derived SNI, connection caps, and timeouts.
- Request size, count, rate, and timeout limits, plus explicit HTTP/2 resource limits.
- One JSON access-log object per handled request on stdout, or in a [file per site](docs/running.md#per-site-access-log-files) (plus one per state-changing admin command, on stdout); diagnostics on stderr.
- [WebSocket and HTTP/1.1 upgrade](docs/running.md#websocket-and-http1-upgrades) pass-through, and optional [`dns_ttl` re-resolution](docs/running.md#hostname-servers-and-dns_ttl) of hostname upstreams.
- Built-in handlers: [`click_redirect`](docs/running.md#handlers-and-click_redirect) with a guarded outbound client, and [`static_files`](docs/running.md#static_files), which serves GET and HEAD from a directory without following symbolic links, with validators, 304, 412 and single-range 206 answers, precompressed copies, error pages and a deny list; and [ASN matching](docs/running.md#asn-blocking) from a local MaxMind-format database.
- Per-client rate limits with stick tables (request, error, connection and general-purpose counters), 429 with `Retry-After`, and a bounded tarpit.
- [Stick-table peers](docs/running.md#peers): two to eight nodes share the rate and general-purpose counters of chosen tables over mutually authenticated TLS 1.3 with a private CA, so a limit holds across the nodes and survives a restart or binary upgrade of one of them.
- Atomic reloads (SIGHUP or `anvil reload`) of policy, maps, lists, upstreams, listeners, and certificates on Unix.
- On Unix, a local admin socket, per-server and process drain, binary upgrade by listening-socket handoff, and systemd socket activation and readiness notification.
- On Linux, a [sandbox](docs/running.md#sandbox) applied before serving: all capabilities dropped, Landlock limits on files and listening ports, and a seccomp system call allowlist.
- `validate` and `explain` commands for checking configuration and tracing routing without starting listeners; `validate -v` previews the sandbox.

## Requirements

- Rust **1.100 or newer**, as declared by the workspace.
- A C toolchain suitable for the `aws-lc-rs` TLS dependency.
- Unix is required for SIGHUP reloads, the admin socket, binary upgrade and Unix file-permission checks. Windows support is not a project goal.

## Build

From the repository root:

```sh
cargo build --release -p anvil
```

The binary is written to `target/release/anvil`. During development, `cargo run -p anvil -- <command>` builds and runs it without a separate installation step.

To install the binary into Cargo's binary directory:

```sh
cargo install --path crates/anvil --locked
```

## Quick start

The included loopback demo listens on `127.0.0.1:18088` and proxies unmatched requests to `127.0.0.1:9099`.

Validate it first:

```sh
cargo run -p anvil -- validate examples/local-demo/anvil.toml
```

Start a simple backend in one terminal:

```sh
python3 -m http.server 9099 --bind 127.0.0.1
```

Start Anvil in another:

```sh
cargo run -p anvil -- run examples/local-demo/anvil.toml
```

Then exercise the local rules and the proxy:

```sh
curl -si http://127.0.0.1:18088/old | head -1      # 301 Moved Permanently
curl -si http://127.0.0.1:18088/healthz | head -1  # 200 OK, body "ok"
curl -si http://127.0.0.1:18088/admin | head -1    # 403 Forbidden
curl -si http://127.0.0.1:18088/ | head -1         # Proxied to port 9099
```

Access logs are JSON on stdout (unless a site has [a file of its own](docs/running.md#per-site-access-log-files)), so they are separate from startup and error messages on stderr. To save them independently:

```sh
./target/release/anvil run examples/local-demo/anvil.toml \
  >access.jsonl 2>anvil.stderr
```

`examples/edge-subset` is a larger routing fixture with example hostnames and real example upstream addresses. Use it only with `validate` and `explain`; **do not run it as a server**.

## Command line

```text
anvil validate [-v] <CONFIG>
anvil run <CONFIG> [--upgrade-from <ADMIN_SOCKET>]
anvil reload [--socket <PATH>]
anvil admin <CMD> [--field value ...] [--socket <PATH>]
anvil explain <CONFIG> --listener <NAME> --host <HOST> --path <PATH> [OPTIONS]
anvil import certbot <LETSENCRYPT_DIR> --store <DIR> [--dry-run]
anvil import haproxy <HAPROXY_CFG> --out <DIR> [--dry-run] [--service <LUA-NAME>=<HANDLER-KIND> ...]
```

`import certbot` and `import haproxy` bring certificates or a configuration over from another tool; see [Importing from certbot](docs/running.md#importing-from-certbot) and [Importing from HAProxy](docs/running.md#importing-from-haproxy).

### `validate`

Loads TOML and every referenced map, list and ASN database, compiles the policy, and reports all discovered errors. A valid configuration prints a summary:

```text
ok: 1 listeners, 1 sites, 1 upstreams, 0 maps (0 entries), 0 lists (0 entries)
```

Configuration errors exit with status 1. A `conf.d` that is not read because the config file sits directly in a broad directory such as `/etc` is reported on stderr as a `warning:` line, which does not change the exit status. `run` performs the same validation before binding any socket. `-v` also prints table memory, certificate names and what `run` would [sandbox](docs/running.md#preview-with-validate--v) on this host.

### `run`, `reload` and `admin`

`run --upgrade-from` takes the listening sockets over from the Anvil serving that admin socket (a binary upgrade). `reload` and `admin` talk to a running Anvil through its admin socket, by default `/run/anvil/admin.sock`. `reload` exits 0 when the reload succeeded, 3 when it applied but a certificate directory failed to load, and 1 when nothing was applied. `admin` prints the JSON response and exits 0 when it says `ok`, 1 when it does not or the exchange fails, and 2 on bad field arguments. The commands are listed in [Operations](docs/running.md#commands).

### `explain`

Traces each rule considered for a synthetic request, prints the final decision, request and response operations, and the effective client IP:

```sh
cargo run -p anvil -- explain examples/edge-subset/anvil.toml \
  --listener https \
  --host parked-one.example \
  --path '/'
```

The relevant output includes:

```text
decision: redirect 301 https://parking.example.net/?domain=parked-one.example
client_ip: 203.0.113.9
```

Options:

| Option | Meaning |
|---|---|
| `--listener <NAME>` | Required listener name from `[[listeners]]`. |
| `--host <HOST>` | Required Host value; an optional port is accepted for parsing but removed for routing. |
| `--path <PATH>` | Required path, optionally followed by `?query`. |
| `--method <METHOD>` | HTTP method, default `GET`. |
| `--header 'Name: value'` | Add a request header; repeat for multiple headers. |
| `--peer-ip <IP>` | TCP peer address, default `203.0.113.9`. |

Invalid CLI input, an unknown listener, or an invalid synthetic host/path exits with status 2. Configuration errors exit with status 1. `explain` evaluates policy only: it does not bind sockets, contact upstreams, check TLS certificate coverage, or perform payment operations.

Use `anvil --help`, `anvil <command> --help`, and `anvil --version` for built-in command information.

## Configuration model

Configuration is strict TOML. Unknown keys are errors, as are invalid references, malformed map/list entries, unreachable rules, and actions after a terminal action. Durations are nonzero strings such as `"250ms"`, `"5s"`, `"2m"`, or `"1h"`, with a maximum of 24 hours unless a field has a tighter limit. A server's `dns_ttl` is the exception: it also takes `d`, and any value is clamped to 5s through 1h instead of refused.

A minimal configuration has an upstream, a site, and a listener:

```toml
[upstreams.app]
servers = ["127.0.0.1:8080"]

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:8081"]
default_site = "app"

[[listeners.rules]]
match = { path = "/healthz" }
then = [{ respond = { status = 200, body = "ok" } }]

[[listeners.rules]]
match = { path = { prefix = "/old/" } }
then = [{ redirect = { status = 301, location = "https://example.com/" } }]

[[listeners.response]]
set_header = { name = "X-Content-Type-Options", value = "nosniff", always = true }
```

The main sections are:

| Section | Purpose |
|---|---|
| `[global]` | Process settings: `admin_socket` and `admin_group` (see [Operations](docs/running.md#the-admin-socket)). `user` is accepted but not used: anvil does not change user. |
| `[global.sandbox]` | [Sandbox](docs/running.md#sandbox) mode (`enforce`, `best-effort`, `off`) and extra paths. |
| `[global.limits]` | Client connection, header, body, and timeout limits. |
| `[trusted_proxies.<name>]` | Named CIDR list and header used by `set_real_ip`. |
| `[maps.<name>]` | External host-to-site map, exact or suffix matching. |
| `[lists.<name>]` | External `host`, `cidr`, or `string` list. |
| `[upstreams.<name>]` | Servers, pooling cap, timeouts, health check, and optional upstream TLS. |
| `[sites.<name>]` | Default upstream, ordered site rules, and response operations. |
| `[tls]` | Static certificate store for HTTPS listeners. |
| `[x402]` | x402 payment gate settings (price, wallet, facilitator, credentials) and bot-list customization. |
| `[asn]` | Database and lookup cache of the `asn` matcher; see [ASN blocking](docs/running.md#asn-blocking). |
| `[handlers.click_redirect]` | Enables and configures the [`click_redirect` handler](docs/running.md#click_redirect). |
| `[handlers.static_files.<name>]` | Registers a [`static_files` handler](docs/running.md#static_files) named `<name>` serving the directory `root`. Optional keys: `fallback`, `index`, `try_files`, `precompressed` (`.br`, `.zst` and `.gz` copies), `error_pages` and `deny`. |
| `[[listeners]]` | Named bind addresses, optional TLS, default site, ordered listener rules, and response operations. |

Map, list, bot-list, x402 credential, ASN database and `static_files` `root` paths are resolved relative to the configuration file's directory, and `conf.d` is looked for there. TLS certificate directories and upstream `ca_file` paths are resolved relative to the process working directory.

### Splitting the config (`conf.d`)

When a `conf.d` directory sits beside the config file, every `*.toml` file in it (except names starting with `.`) is merged in, in filename order. A `conf.d` file may hold only `[sites.*]`, `[upstreams.*]`, `[maps.*]`, `[lists.*]` and `[handlers.static_files.*]` entries, and `[[listeners]]` entries holding only `name` and `rules`, whose rules are appended to that listener from the main file. Anything else (`[global]`, `[tls]`, `[x402]`, a new listener, a `bind`, and the rest) is refused, naming the file and the key. Each entry may be defined by exactly one file. `conf.d` and its files must not be writable by group or others and must be owned by root or the user anvil runs as.

`conf.d` is not read beside a config file directly in one of the fixed broad directories `/`, `/etc`, `/root`, `/home`, `/usr`, `/var`, `/tmp`, `/run`, `/opt` and `/srv`, so `/etc/anvil.toml` never merges `/etc/conf.d`. When something is at `conf.d` there, `validate` prints a warning and startup and reload log one, naming the path; keep a config that uses `conf.d` in a directory of its own, such as `/etc/anvil/anvil.toml`. Every `conf.d` file is fully trusted for routing on the listeners it joins. Details are in [`docs/running.md`](docs/running.md#splitting-config-across-files-confd).

## Routing and rules

A listener evaluates its rules in order. All conditions in one `match` table must pass; an omitted `match` matches every request. Non-terminal actions update the evaluation state and processing continues. A terminal `site`, `proxy`, `redirect`, `respond`, `deny`, or `handler` action ends that phase.

A selected site then evaluates its own ordered rules. If no listener rule selects a site, `default_site` is used. If no site rule produces an outcome, the site's default `upstream` is used. If neither a site nor an upstream can be selected, Anvil returns an empty 404 response.

`site` is valid only in listener rules; `proxy` is valid only in site rules. A `site = { from_map = "..." }` miss rolls back that rule's changes and continues with the next listener rule. A rule with `site = { from_map }` cannot also hold `forward_auth`: a miss would skip the gate. Listener response operations run before site response operations.

### Matchers

| Matcher | TOML form and behavior |
|---|---|
| Host | `host = "www.example.com"`, `host = "@host_list"`, `host = { suffix = "example.com" }`, or `host = { map = "host_map" }`. Hosts are lowercased, trailing dots and ports removed. A leading-dot suffix matches subdomains only. |
| Path | `path = "/exact"`, `path = { prefix = "/api/" }`, or `path = { regex = "^/items/[0-9]+$" }`. Matching uses the once-decoded path with repeated slashes collapsed. When it holds a `;`, a rule with a path matcher is also evaluated on the path with each segment's `;` parameters removed, as Tomcat and Spring route it, and the request gets 400 if the two answers differ: `/x;jsessionid=1` under exact `/x` is refused, while `/app/x;jsessionid=1` under prefix `/app/` is not (see [Paths with `;` parameters](docs/running.md#paths-with--parameters)). |
| Method | `method = "GET"` or `method = ["GET", "HEAD"]`. Methods must be uppercase. |
| Header | `header = { name = "User-Agent", contains = "bot" }`. Choose exactly one of `exact`, `contains`, `contains_any`, `regex`, or `present`. Every value is tested, including one with bytes that are not UTF-8: tests compare bytes, and a regex also tries such a value with each invalid byte read as U+FFFD (see [Header values](docs/running.md#header-values)). Contains tests ignore ASCII case; exact and regex tests are case-sensitive. `present = false` tests absence. |
| Query | `query = { param = "preview", present = true }` or `query = { param = "mode", exact = "full" }`. Names and values are form-decoded once; every repeated value is tested. |
| Source IP | `src_ip = ["192.0.2.0/24", "2001:db8::/32"]` or `src_ip = "@cidr_list"`. This uses the effective client IP, including an earlier `set_real_ip`. |
| Variable | `var = { name = "route", equals = "internal" }`, using values set by `set_var`. A var set from `{path}` holds the raw path, so use a `path` matcher for access control. |
| Bot | `bot = true` or `bot = false`, using case-insensitive User-Agent substring matching. |
| ASN | `asn = { in = [64500] }` or `asn = { not_in = [64500] }`, on the effective client IP; needs `[asn]`. `not_in` also matches [unknown addresses](docs/running.md#asn-blocking). |
| Composition | `all = [{ ... }, { ... }]`, `any = [{ ... }, { ... }]`, and `not = { ... }`. |

Regular expressions use Rust's linear-time `regex` crate, are limited to 1024 characters and a 1 MiB compiled-size budget, and do not support backreferences.

### Actions

| Action | Example and behavior |
|---|---|
| Set request header | `{ set_header = { name = "Host", value = "app.internal" } }`. Applies when proxying. |
| Delete request header | `{ del_header = "X-Internal" }`. Applies when proxying. |
| Set variable | `{ set_var = { name = "route", value = "internal" } }`, for later `var` matchers. |
| Set client IP | `{ set_real_ip = "cloudflare" }`, using a named trusted proxy. |
| Select site | `{ site = "app" }` or `{ site = { from_map = "app_backends" } }`. |
| Proxy | `{ proxy = "app" }`, selecting a declared upstream from a site rule. |
| Redirect | `{ redirect = { status = 301, location = "https://example.com{path}" } }`. Allowed statuses are 301, 302, 303, 307, and 308. |
| Synthetic response | `{ respond = { status = 200, content_type = "text/plain", body = "ok" } }`. `content_type` is optional and `body` defaults to empty; statuses may be 200 through 599. |
| Deny | `{ deny = 403 }`, producing an empty response with the chosen status from 200 through 599. |
| Handler | `{ handler = "click_redirect" }` or `{ handler = "<name>" }` for a `[handlers.static_files.<name>]` block, answering with a [built-in handler](docs/running.md#handlers-and-click_redirect). Terminal. |
| Ask a login service | `{ forward_auth = { upstream = "auth", uri = "/verify", copy_request = ["Cookie"], copy_response = ["X-User"] } }`. Non-terminal; the request waits for the auth upstream's answer; see [forward_auth](docs/running.md#forward_auth) for where to put the rule. |
| Mark x402 payment | `{ x402 = {} }` or `{ x402 = { price = "0.10" } }`. Non-terminal; marks the request for the payment gate and shows in `explain`; see [x402 payment gate](#x402-payment-gate). |

Actions in one `then` array execute in order, and no action may follow a terminal action. Framing and hop-by-hop headers cannot be rewritten by rules. Deleting `Host` does not remove it from the proxied request; setting it replaces the upstream Host header.

### Templates

Header values, redirect locations, and `set_var` values support these placeholders:

| Placeholder | Value |
|---|---|
| `{host}` | Normalized host, lowercase with no port or trailing dot. |
| `{path}` | Original request path without the query string, exactly as received (not decoded or normalized). Never feed an access-control `var` check from it: `/admin;x`, `/%61dmin` and `//admin` all differ from `/admin` there. Use a `path` matcher; `anvil validate` warns when a deny, tarpit, redirect, respond, handler, x402 or forward_auth rule checks a var set from `{path}`, and when a stick table is keyed on one. |
| `{query}` | Raw query string without `?`, or empty when absent. |
| `{uri}` | Original request path, then `?` and the raw query when the request target had a `?`, exactly as received: `/a?x=1` gives `/a?x=1`, `/a?` gives `/a?`, `/a` gives `/a`. Like HAProxy's `%[url]` for an origin-form target. It carries the raw path, so the `{path}` warning about access-control `var` checks applies to it too. |
| `{src_ip}` | Effective client IP at the point the action runs. |
| `{method}` | Request method. |

Use `{{` and `}}` for literal braces. Templates expand exactly once and are never parsed again, and they cannot construct an upstream address. Response regex replacements are separate and use capture syntax such as `${1}`.

A redirect location, and a `Location` or `Content-Location` set by a response `set_header`, never lets slashes a client made start an authority (a host):

- When the rendered value begins with two or more `/` or `\` characters (in any mix, with any spaces or tabs among them) and a placeholder value supplied any of them, that run collapses to a single `/`. For example, `location = "{path}/"` with the request path `//evil.example/x` gives `/evil.example/x/`, not the host `evil.example`.
- After a literal scheme such as `https:`, a run of one or more slashes that a placeholder helped make is replaced, scheme included, by a single `/`: `https:{path}` with `//evil.example/x` gives `/evil.example/x`. (A browser on a page of another scheme reads even `https:/evil.example/x` as the host `evil.example`.)
- A run written entirely in the template's literal text is kept, so `//other.example{path}` and `https://other.example{path}` work as written.

`{query}` may appear in these values only after a literal `?` (`"/new?{query}"`, `"{path}?{query}"`); anywhere else it could set the scheme or host (`https://other.example{query}` with the query `@evil.example/`), so `validate` refuses it. A `?` inside `{uri}` does not count, so `{uri}{query}` is refused too. `{uri}` itself is allowed anywhere `{path}` is (`location = "https://{host}{uri}"`) and gets the same slash rules above: `location = "{uri}"` with `//evil.example/x?y` gives `/evil.example/x?y`. Its query always follows its own `?`, and anvil refuses an absolute-form (`GET http://evil.example/p`) or authority-form request target with a 400 before any rule runs, so a client cannot put a scheme or host into it. A response `Refresh` header may not hold placeholders at all, since browsers parse its `url=` part loosely. A location that is not a valid header value is answered with a 500 instead; placeholders cannot cause that, because the request target never carries a control character and the host is syntax-validated.

`{host}` is only syntax-validated: it is not checked against the hosts a site serves. On a listener whose `default_site` answers any Host, `https://{host}{path}` reflects whatever syntactically valid Host the client sent (as nginx `$host` does), so a redirect there can point at a host you do not own. Write the literal host instead, for example `https://www.example.com{path}`.

## Maps, lists, and host-based site selection

A map file has exactly two whitespace-separated fields per line: host key and site name. Keys are normalized while loading. A list file has one field per line. Blank lines and lines beginning with `#` are ignored; inline comments and values containing whitespace are not supported.

```toml
[maps.app_backends]
file = "app-backends.map"

[maps.app_backends_suffix]
file = "app-backends-suffix.map"
match = "suffix"

[lists.parked_hosts]
file = "parked-hosts.list"
kind = "host"

[lists.cloudflare_ips]
file = "cloudflare-ips.list"
kind = "cidr"
```

```text
# app-backends.map
www.example.com app
api.example.com api

# app-backends-suffix.map
example.org app
.internal-only.example api
```

Select sites through maps with ordered fallback rules:

```toml
[[listeners.rules]]
then = [{ site = { from_map = "app_backends" } }]

[[listeners.rules]]
then = [{ site = { from_map = "app_backends_suffix" } }]
```

Exact maps match the complete normalized host. Suffix maps choose the longest matching suffix; `example.org` also matches its subdomains, while `.internal-only.example` matches subdomains but not the bare name. Every map value must name a declared site. Host lists are exact sets, CIDR lists accept networks or individual IPs, and string lists preserve their entries literally. String lists currently have no direct request matcher.

## Response operations

Both listeners and sites accept an array of response operations:

```toml
[[listeners.response]]
set_header = { name = "Strict-Transport-Security", value = "max-age=63072000", always = true }

[[sites.app.response]]
del_header = "Server"

[[sites.app.response]]
replace_header = { name = "Location", regex = "^http://(.*)$", replace = "https://${1}" }
```

- `set_header` replaces all existing values. `always = false` is the default.
- `del_header` removes all values.
- `replace_header` applies a regular-expression replacement to every value of the named header. A value with any byte outside visible ASCII is kept unchanged, with a warning.
- On proxied responses and [handler](docs/running.md#handlers-and-click_redirect) answers, all operations apply.
- On local redirects, responses, denials, and Anvil-generated errors after policy evaluation, only `set_header` operations with `always = true` apply. Errors rejected before policy evaluation have no configured response operations.

Invalid values produced at runtime are skipped while retaining the original response where possible; a warning names only the affected header.

## Trusted proxies and client IPs

Declare the proxy networks separately from the header they are allowed to set:

```toml
[lists.cloudflare_ips]
file = "cloudflare-ips.list"
kind = "cidr"

[trusted_proxies.cloudflare]
list = "cloudflare_ips"
header = "CF-Connecting-IP"

[[listeners.rules]]
match = { src_ip = "@cloudflare_ips" }
then = [{ set_real_ip = "cloudflare" }]
```

`set_real_ip` changes the effective client IP only when the current effective address belongs to the named CIDR list. It reads every value of the header, repeated lines and comma-separated lists alike, as one list from the right, and takes the first address that is not in the named list (the leftmost when all are). Reading stops at an entry that is not an IP address, keeping the last proxy named (when there was none the IP is unchanged), and the access log line has `real_ip_unusable`. IPv4 written as `::ffff:a.b.c.d` counts as the IPv4 address. Later `src_ip` matchers, templates, access logs, and upstream forwarding use the effective address. Listing a network under `[trusted_proxies]` also lifts per-address limits for peers in it. Such a peer is not counted against `max_connections_per_ip` at all: that check runs when the connection is accepted, before any header is read. Its requests take no `max_requests_per_client` slot only when the list's header is absent; when the header gives no address at all, the request takes a slot of the peer's address. Each proxy must overwrite the header with the address it saw, or append that address to it: if a proxy passes a client-supplied value through unchanged, a client can choose its own key, rotating it to dodge the share or naming another address to fill that address's share. The list must hold the proxies only: an address in it is skipped as a proxy, so a client at such an address can name any other. A proxy that appends must put the address it saw last. Where the trusted range is shared with other tenants of the same provider (a CDN's published ranges), prefer a header the CDN overwrites, such as `CF-Connecting-IP`, over an appended `X-Forwarded-For`: a request another tenant sends through that range is trusted as your proxy is, and skipped entries lead into what its sender wrote. Keep the lists to the proxies themselves: `anvil validate`, `anvil run`, a reload and a `reload-map` warn about a prefix shorter than /8 (IPv4) or /16 (IPv6).

Before proxying (HTTP/1, HTTP/2 and WebSocket or other upgrades alike), Anvil removes these client-supplied headers:

- Forwarding: `Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`.
- Path overrides (honored by IIS, Symfony, Spring, Envoy and others): `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-Forwarded-Uri`, `X-Forwarded-Path`, `X-Original-URI`, `X-Envoy-Original-Path`, `X-Script-Name`.
- Method overrides: `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Forwarded-Method`, `X-Original-Method`. Otherwise the upstream could act on a method that no `method` matcher saw.
- Scheme, host and server overrides: `X-Forwarded-Server`, `X-Forwarded-Ssl`, `X-Forwarded-Scheme`, `X-Forwarded-Protocol`, `X-Scheme`, `Front-End-Https`, `X-Arr-Ssl`, `CF-Visitor`, `X-Url-Scheme`, `X-Host`, `X-Original-Host`.
- Client address overrides: `X-Cluster-Client-IP`, `Fastly-Client-IP`, `Client-IP`, `X-Originating-IP`, `X-Forwarded`, `Forwarded-For`, `Proxy-Client-IP`, `WL-Proxy-Client-IP`, `X-Original-Forwarded-For`, `X-ProxyUser-Ip`, `X-Remote-IP`, `X-Remote-Addr`, `X-Envoy-External-Address`, `X-Envoy-Internal`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4`, `DO-Connecting-IP`, `X-AppEngine-User-IP`, `Fly-Client-IP`, `X-Azure-ClientIP`, `X-Azure-SocketIP`.
- Client certificate claims and verdicts (Anvil does not verify client certificates): `X-SSL-Client-Cert`, `X-Client-Cert`, `X-Forwarded-Client-Cert`, `X-Forwarded-Tls-Client-Cert`, `X-ARR-ClientCert`, `SSL-Client-Cert`, `X-SSL-Client-Verify`, `X-Client-Verify`, `X-SSL-Client-DN`. These are dropped even when a trusted front proxy that terminates mTLS (an ALB, Cloudflare) set them, and cannot be passed through: Anvil does not verify client certificates, and a rule cannot copy a request header's value.
- Framework-internal headers: `X-Middleware-Subrequest` (Next.js skips its middleware, and any auth check in it, for a request that carries it; CVE-2025-29927).

An application that relies on clients sending one of these (for example a JavaScript client that tunnels `DELETE` through `X-HTTP-Method-Override`) stops getting it. Either change the client to send the real method, or match the request in a rule and set the header there, so the decision is made where Anvil's rules can see it.

Identity headers that an upstream may trust from a front-end auth layer (`Remote-User`, `X-Remote-User`, `X-Forwarded-User`, `X-Auth-Request-*`, `X-WEBAUTH-USER`) are passed through as the client sent them; remove each with `del_header` unless Anvil itself sets it, listing each `X-Auth-Request-*` header by name, since `del_header` takes exact names.

It replaces `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` with trusted values. Request header operations run afterward, so a rule can deliberately send any of these headers; the upstream then sees the rule's value, never the client's. For example, a backend mounted under `/app` that reads `X-Forwarded-Prefix`, or one behind Fastly that reads `Fastly-Client-IP`:

```toml
[[listeners.rules]]
then = [
  { set_header = { name = "X-Forwarded-Prefix", value = "/app" } },
  { set_header = { name = "Fastly-Client-IP", value = "{src_ip}" } },
]
```

`set_real_ip` reads the client's headers before any of this, so a trusted proxy's `CF-Connecting-IP` or `Fastly-Client-IP` still sets the effective client IP.

## HTTPS listeners

Enable TLS on a listener with `tls = "auto"` and configure the static certificate store:

```toml
[tls]
cert_dir = "/var/lib/anvil/certs"
default_cert = "default.example"

[[listeners]]
name = "https"
bind = ["0.0.0.0:443", "[::]:443"]
tls = "auto"
default_site = "app"
```

The store layout is one subdirectory per certificate:

```text
/var/lib/anvil/certs/
├── default.example/
│   ├── fullchain.pem
│   └── privkey.pem
└── www.example.com/
    ├── fullchain.pem
    └── privkey.pem
```

Requirements and behavior:

- `fullchain.pem` starts with the leaf certificate, which must contain at least one DNS subjectAltName.
- `privkey.pem` must match the leaf and must not be readable by group or other users on Unix. `chmod 600 privkey.pem` is recommended.
- Exact SNI names are selected first, then one-label wildcards such as `*.example.com`, then `default_cert`.
- Unknown SNI without a usable default fails the TLS handshake.
- Every request Host must be covered by the certificate selected for that connection. A mismatch returns 421 Misdirected Request; without SNI, the default certificate's names are used.
- At startup, a broken non-default certificate directory, a stray file and a dot-named entry in the store are each skipped with a warning on stderr. On reload, a directory that loaded before and is now broken (including one replaced by a regular file) keeps its previous certificate, unless certificates loaded by the same reload cover all of its names; it is reported as an `error:` line and `anvil reload` exits 3. A new broken directory is left out and reported the same way. Removing a directory, or both of its files, stops serving its certificate. An unusable configured default prevents startup and aborts reload. See [Reloading (SIGHUP)](docs/running.md#reloading-sighup).
- The TLS handshake is bounded by `header_timeout`.
- ALPN offers HTTP/2 and HTTP/1.1. Cleartext listeners serve HTTP/1 only.
- TLS uses rustls with TLS 1.2 and 1.3. Certificates are loaded from disk; `auto` means automatic ACME issuance only when an `[acme]` section is present (see [`docs/running.md`](docs/running.md#automatic-certificates)), and otherwise serves the certificates in `cert_dir`.

For a complete local HTTPS example, including a throwaway certificate and curl commands, see [`docs/running.md`](docs/running.md#https-demo). Never commit private keys.

## Upstreams

Upstreams are explicit `host:port` server addresses. Request data can select a site and its declared upstream but can never become a socket address. Upstream traffic is HTTP/1.1, including requests received from HTTP/2 clients.

```toml
[upstreams.api]
servers = ["10.0.0.5:8443", "10.0.0.6:8443"]
connect_timeout = "3s"
timeout = "60s"
max_connections = 512

[upstreams.api.tls]
verify = true
sni = "api.internal"
ca_file = "/etc/anvil/internal-ca.pem"

[upstreams.api.health]
path = "/healthz"
host = "api.internal"
interval = "5s"
timeout = "2s"
method = "GET"
expect_status = "200,204"
rise = 2
fall = 3
```

| Setting | Default | Behavior |
|---|---|---|
| `servers` | Required | DNS name, IPv4, or bracketed IPv6 with a nonzero port; at most 1000 entries. A hostname entry may be `{ addr = "host:port", dns_ttl = "30s" }` to cache and [re-resolve](docs/running.md#hostname-servers-and-dns_ttl) it. |
| `connect_timeout` | `3s`; for a [`forward_auth`](docs/running.md#sizing-the-auth-upstream) upstream, 3/4 of the deadline of its questions, at most `3s` | Bounds TCP connection and upstream TLS handshake. On a `forward_auth` upstream a set value must be below that deadline (the shortest `timeout` of its actions, or the upstream's `timeout` when shorter), or the config does not load. |
| `timeout` | `60s` | Bounds the exchange through receipt of response headers, then each gap between response body frames. Maximum 3600 seconds. |
| `max_connections` | Unset: `max(1024, 4 x the live limit)`; `1024` with `adaptive_limit = false` | Cap on live connections per upstream, including idle pooled connections; when it is full a new connection fails at once with 502 (`upstream_limit`). When set, it is also the ceiling of the live limit. Range 1 to 100000. |
| `max_requests_per_client` | An eighth of the live limit, at least 1; with `adaptive_limit = false`, an eighth of the connection cap: 128 at the default | Most requests one client address may have in flight to this upstream: 1 to `max_connections` when that is set, else 1 to 1024 (the cap in effect may then be higher, `max(1024, 4 x the live limit)`). A set value is fixed; unset, it follows the live limit. A request past it gets a 503 (`upstream_client_limit`) before anything is dialed. The client is the address after `set_real_ip`; an IPv6 client is its /64. A request from a peer inside a `[trusted_proxies]` list takes no slot when the list's header is absent; with the header present but unusable it takes a slot of the peer's address. To turn the share off, set it equal to `max_connections`. See [`max_requests_per_client`](docs/running.md#max_requests_per_client). |
| `adaptive_limit` | `true`; `false` for a [`forward_auth`](docs/running.md#sizing-the-auth-upstream) upstream | Keeps a live limit on this upstream's requests in flight, learned from how fast it answers. A request over the limit gets a 503 (`upstream_overload`) before anything is dialed. `false` turns the live limit off for this upstream: only the connection cap and the client share apply, with their 0.5.0 defaults. See [Adaptive upstream limit](docs/running.md#adaptive-upstream-limit). |
| `tls` | Absent | Absence means cleartext HTTP; presence enables TLS 1.2 or 1.3. |
| `tls.verify` | `true` | Verifies certificate chain and server name. `false` still uses TLS but accepts any certificate. |
| `tls.sni` | `"host"` | Uses the original request Host for SNI and pooling, or a fixed valid DNS name. |
| `tls.ca_file` | None | Adds PEM roots to the operating system's roots; valid only with verification enabled. |

Prefer a private CA over `verify = false`. With `sni = "host"`, each distinct request Host gets a separate connection-pool key and can consume connections up to the upstream-wide cap. The original validated Host is used even if a request operation rewrites the Host header.

### Balancing, pooling, and failures

Servers start healthy and are selected round-robin per request, skipping servers marked down by health checks, set to `down` or `drain` through the admin socket, or whose [`dns_ttl` host](docs/running.md#hostname-servers-and-dns_ttl) is unresolved or stale. Pools are separated by server and SNI, retain at most 32 idle connections per pool key, and close idle connections after 90 seconds. Reaching `max_connections` fails immediately instead of queueing, and so does a request over the upstream's [live limit](docs/running.md#adaptive-upstream-limit): it gets a 503 at once and is never queued. The only retry is for a request that was never written because an idle pooled connection had already closed; there are no general retries.

| Condition | Client result | Access-log `term` |
|---|---|---|
| Connect or TLS failure | 502 | `upstream_connect` |
| Connection cap reached | 502 | `upstream_limit` |
| Client over its share of the upstream | 503 | `upstream_client_limit` |
| Upstream over its live limit (requests in flight) | 503 | `upstream_overload` |
| Exchange timeout before response headers | 504 | `upstream_timeout` |
| Upstream protocol error or stalled response body | 502 before headers; aborted response afterward | `upstream_abort` |
| No server is eligible (all down, drained, or with an unresolved or stale `dns_ttl` host) | 503 | `no_server` |

### Health checks

An optional `[upstreams.<name>.health]` table starts one active check per server, immediately and then at each interval:

| Setting | Default | Validation and behavior |
|---|---|---|
| `kind` | `http` | `http` sends a request and matches its status. `tcp` passes on a connect within `timeout`, plus the TLS handshake (verified as traffic is) on a `tls` upstream, and refuses `path`, `method`, `host`, `headers` and `expect_status`. |
| `path` | Required for `http` | Origin-form path such as `/healthz`. |
| `interval` | `5s` | At least 100ms. |
| `timeout` | `2s` | Greater than zero and less than `interval`; covers connect through the status line, or for `tcp`: connect plus TLS handshake. |
| `method` | `GET` | Uppercase letters only. |
| `host` | Server address | Probe Host header and, with `sni = "host"`, its TLS server name. Required for verified TLS with `sni = "host"` (where `kind = "tcp"` is refused; set a fixed `tls.sni`). |
| `headers` | None | Extra probe headers, sent after anvil's own in byte order of the names (upper case before lower case); a configured `Accept` replaces anvil's `Accept: */*`. At most 16; a name is an HTTP token, not `Host`, `Connection`, `Content-Length`, `Transfer-Encoding`, `Upgrade`, `TE`, `User-Agent` or `Expect`; a value is visible ASCII or spaces, at most 1024 bytes. Values are never logged or printed. |
| `expect_status` | `2xx` | Comma-separated status codes or classes, for example `200,204` or `2xx,3xx`. |
| `rise` | `2` | Consecutive successes needed to recover a server downed by active checks; range 1 to 100. |
| `fall` | `3` | Consecutive failures that mark a server down; range 1 to 100. |

Passive health handling is always enabled. Three consecutive server-side TCP connect failures or timeouts mark a server down; DNS and TLS failures do not count. With active checks, one success recovers a passively downed server, while a server downed by active `fall` failures needs `rise` successes. Without active checks, passive recovery occurs after 10 seconds. Anvil does not dial servers currently marked down.

## Client and protocol limits

Configure process-wide limits under `[global.limits]`. A reload refuses changes; they require a restart or a binary upgrade.

| Setting | Default | Meaning |
|---|---|---|
| `header_timeout` | `5s` | Time to receive a complete request head; also bounds the client TLS handshake. |
| `idle_timeout` | `15s` | Idle keep-alive timeout. |
| `body_timeout` | `30s` | Maximum gap while reading a client body; also bounds HTTP/2 responses a client stops taking (neither the stream nor its connection moved 16 KiB or a whole frame in that time, or the stream did not in four times that). A stream the client stops taking is cut after this time, but its data stays with the connection, which gets GOAWAY after holding a cut stream for `idle_timeout` and is dropped one `idle_timeout` later; the room it held (see `h2_handler_room`) returns at that drop: about 60 s at the defaults when nothing on the connection moves (30 s, then two `idle_timeout`s of 15 s), up to about 150 s when other streams on the connection keep moving (the stream is cut at four times `body_timeout`, 120 s, then the same two `idle_timeout`s). |
| `body_min_rate` | `1024` | Minimum average client-body rate in bytes/second; `0` disables this check. |
| `body_rate_grace` | `10s` | Grace period before minimum body rate is enforced. |
| `max_body` | `10485760` | Maximum request-body bytes; excess declared or streamed bodies receive 413. |
| `max_header_bytes` | `16384` | Maximum request-head bytes, and HTTP/2 header-list limit. Range 1024 to 1048576. |
| `max_headers` | `100` | Maximum header fields, range 1 to 1000. |
| `max_connections` | Unset: no fixed cap | Optional ceiling on open client connections, maximum 1000000. Excess connections are closed without a response. Unset, only the live check limits connections: each accepted connection is admitted only while the host has descriptors and (on Linux) memory to spare, and is closed without a response otherwise. A set value is a hard ceiling the live check can still refuse below; it is warned about at startup and by `anvil validate` when the open-file limit cannot reach it. Changing it takes a restart. See [Connection admission](docs/running.md#connection-admission). |
| `max_connections_per_ip` | `256`, or `max_connections` if that is set and lower | Per-peer-address cap, no greater than the global cap. All of an IPv6 /64 counts as one address, and an IPv4 address written as `::ffff:a.b.c.d` as its IPv4 form, as for `max_requests_per_client`. Excess connections are closed without a response. A peer inside any `[trusted_proxies]` list is not counted, so a CDN or balancer is not throttled; `max_connections`, if set, and the live admission check still apply to it. To turn the cap off for other peers, set it equal to `max_connections`, or with `max_connections` unset, to a number above what the host can admit, such as `1000000`. |
| `h2_handler_room` | `268435456` (256 MiB) | Bytes of handler answers all HTTP/2 connections together may hold until clients take them. Maximum 536870911. Enough client addresses (`h2_handler_room / h2_handler_room_per_client`, 8 at the defaults) can use up the total, which refuses file answers but never proxied ones or `click_redirect`. A stream that gets no room from this or the per-client share within `body_timeout` is answered 503 `handler_limit`. Room held for a stream the client stopped taking returns when its connection is dropped (see `body_timeout`). |
| `h2_handler_room_per_client` | `33554432` (32 MiB) | Bytes of handler answers one client may hold; a client is the effective client IP, for IPv6 its /64, so behind a CDN or balancer set `set_real_ip` or all its users share one share. Range 1048576 (one largest answer) to `h2_handler_room`. One direct connection holds at most 16 MiB or this, whichever is less; more streams wait for its own. |
| `h2_connection_window` | `2097152` (2 MiB) | HTTP/2 receive window per connection, in bytes; range 65535 to 16777216. A stream's window is this or 1 MiB, whichever is less. Request data buffered for HTTP/2 is at most the number of open connections times this, and per address (an IPv6 /64) `max_connections_per_ip` times this. With `max_connections` unset the worst case is every connection the open-file limit leaves room for times this (about 460 GiB at a limit of 524288 and the default window); the memory check gates admission only, not what an admitted connection buffers later. Set `max_connections` or lower this to fit the host's memory; anvil warns at startup (Linux) when the unset worst case is above the memory limit. |
| `drain_cap` | `30s` | Longest a process drain waits for requests in flight before cutting them. Range 1s to 10m. |
| `upgrade_timeout` | `30s` | Bounds a binary upgrade handoff. Range 1s to 10m. |

HTTP/2 also has fixed limits, including 100 concurrent streams per connection, a 4096-byte HPACK table, reset-stream budgets, a 16 KiB maximum frame size, a stream window capped at 1 MiB (the connection window is `h2_connection_window`), and 20-second keep-alive intervals and timeouts. The implementation explicitly configures these rather than relying on library defaults.

## HTTP validation and proxy safety

Anvil intentionally accepts a narrow HTTP subset and rebuilds proxied messages rather than forwarding ambiguous raw framing.

- Allowed methods are `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, and `PATCH`; other methods receive 501.
- Request targets must be origin-form. HTTP/1 requires exactly one valid Host. HTTP/2 requires `:authority`, rejects a conflicting Host, and rejects connection-specific fields.
- The HTTP/1 parser rejects Content-Length plus Transfer-Encoding, duplicate Content-Length or Transfer-Encoding, unsupported transfer codings, bare CR/LF, obs-fold, malformed headers, and invalid request lines.
- Paths are percent-decoded exactly once for matching. Dot segments, encoded slashes, backslashes or semicolons (`%2F`, `%5C`, `%3B`), literal backslashes, NUL, controls, malformed escapes, and invalid UTF-8 are rejected. When the path holds `;` segment parameters, a rule that reads the path is evaluated on it with and without them, and a request on which the two disagree gets 400, so `/manager/html;.css` cannot slip past a rule for `/manager/` that excepts `.css`. The original path and query are forwarded upstream.
- Header matchers test values as bytes, and a regex also reads an invalid byte as U+FFFD, so a byte that is not UTF-8 cannot hide a value from a rule.
- Hop-by-hop headers and fields named by `Connection` are stripped in both directions, except for an [HTTP/1.1 upgrade](docs/running.md#websocket-and-http1-upgrades) such as WebSocket. Upstream informational responses are rejected, except the 101 that answers such an upgrade. HTTP trailers are not forwarded.
- Header names containing underscores are dropped before proxying to avoid CGI-style name folding.
- Query matching also checks repeated parameters, semicolon separators, and PHP-style parameter-name folding so an alternate spelling cannot bypass a rule.
- Anvil answers HTTP/1 `Expect: 100-continue`; unsupported or repeated expectations receive 417. HTTP/2 accepts the expectation but does not emit an interim 100 response, so clients must not wait for one.
- Each connection runs in its own task. Release builds retain overflow checks, and unsafe Rust is forbidden in every crate that handles traffic (`anvil-sandbox` alone allows one reviewed block).

Some malformed HTTP/2 requests are rejected by the protocol library before reaching Anvil's handler. Those rejections do not produce application access-log entries.

## Access logs and diagnostics

Stdout receives newline-delimited JSON, one entry per handled request and one per state-changing [admin command](docs/running.md#admin-log-lines). Startup, listener, reload, certificate, and runtime diagnostics go to stderr. Query strings, request headers, and bodies are never included in access logs. A site can instead write its requests to a file of its own, with `access_log = { file = ... }`; see [Per-site access log files](docs/running.md#per-site-access-log-files).

Example:

```json
{"ts":"2026-11-23T18:04:05.123Z","listener":"http","peer_ip":"127.0.0.1","proto":"http/1.1","client_ip":"127.0.0.1","method":"GET","host":"127.0.0.1","path":"/healthz","status":200,"bytes":2,"outcome":"respond","upstream":null,"term":"ok","dur_ms":0,"upstream_ms":null,"x402":null,"payer":null}
```

| Field | Meaning |
|---|---|
| `ts` | Completion time, RFC 3339 UTC with milliseconds. |
| `listener` | Listener name. |
| `peer_ip` | Immediate TCP peer. |
| `proto` | `http/1.0`, `http/1.1`, or `h2`. |
| `client_ip` | Effective client after `set_real_ip`, or the peer. |
| `real_ip_unusable` | `true` when reading a trusted proxy's client-address header stopped at an entry that is not an address (`client_ip` is then the last proxy named, or the peer); absent otherwise. |
| `method`, `host`, `path` | Parsed request values; path excludes the query. Fields can be null when parsing failed early. |
| `status` | Status written to the client, or null if no response was written. |
| `bytes` | Response body bytes sent. |
| `outcome` | `proxy`, `redirect`, `respond`, `deny`, `handler`, `upgrade`, or `error`. An `upgrade` line has [three more keys](docs/running.md#websocket-and-http1-upgrades). |
| `handler` | The handler the policy chose, or absent. Present even when the handler did not answer, for example a 402 from the payment gate (see `x402`); absent when `forward_auth` answered the request or the client left while it was asking. |
| `upstream` | Selected upstream name or null; null too when `forward_auth` answered or the client left while it was asking. |
| `term` | Termination reason; see below. |
| `dur_ms` | Time from the end of the request head to the end of handling; on an `upgrade` line this includes the tunnel. |
| `upstream_ms` | Upstream exchange time through response headers or failure, or null if no exchange started. |
| `x402` | What the payment gate did: `challenged` (402 with the offer), `method_not_allowed` (405: a gated request that is neither GET nor HEAD), `invalid` (a payment that fails the local checks, including an authorization window that is not yet valid, expired, too close to expiry or too long, or that verify rejects), `replayed` (the authorization is already in use or charged), `replay_full` (the [replay record](docs/running.md#replay-record) is full, or there is no room for another unresolved payment), `facilitator_error`, `paid`, `settle_failed` (the facilitator refused to settle; see [Refunds by hand](docs/running.md#refunds-by-hand)), `pending` (a payment may have gone through), `repeat` (paid for before, served without settling) or `not_settled`; null when the request was not gated. |
| `payer` | The payer address the facilitator reported, or the one in a payment sent again, or null. |
| `payment_transaction` | The transaction hash, on `paid`, `repeat` and `pending` lines when the facilitator named one; absent otherwise. |
| `auth` | `allowed`, `denied`, `redirected`, `error` or `conflict`; absent when no [`forward_auth`](docs/running.md#forward_auth) rule applied, or the client left before the answer. |
| `auth_upstream` | The auth upstream asked; absent when none was. |
| `auth_ms` | How long the gate took; absent when `auth` is. |

`term` can be `ok`, `bad_request`, `internal`, `timeout`, `client_abort`, `upstream_connect`, `upstream_limit`, `upstream_client_limit`, `upstream_overload`, `upstream_timeout`, `upstream_abort`, `no_server`, `auth_answer` (the auth service's answer was not one anvil accepts, 503), `handler_limit`, `handler_timeout`, or `ambiguous_path` (a 400 for a path whose `;` parameters change a rule's answer).

Log writing uses a dedicated thread and an 8192-line bounded queue. A blocked stdout cannot stall request handling: excess lines are dropped and a count is periodically reported on stderr. Idle keep-alive connections that close without a request are not logged. Shutdown allows up to five seconds for queued log writes and warns if they cannot drain. Each site log file has its own writer and a queue of 8192 lines and 4 MiB.

## Reloads and shutdown

On Unix, reload the original configuration path and certificate store with either of:

```sh
kill -HUP <anvil-pid>
anvil reload            # needs [global] admin_socket
```

A successful SIGHUP reload prints `anvil: reloaded` to stderr; `anvil reload` prints `reloaded` to its caller and exits 0, or 3 when the reload applied but a certificate directory failed to load (its errors go to stderr). A failed reload (exit 1) reports every diagnostic and keeps the running policy, certificates and listeners unchanged.

Reload can change:

- Sites and their rules and response operations.
- Listener rules and response operations.
- Handler blocks, and the ASN database (read again, with an empty cache).
- Maps, lists, trusted-proxy references, and x402 policy metadata. A reload also rebuilds the facilitator client and rereads the credentials file.
- Upstream definitions, health checks, timeouts, TLS settings, and connection caps.
- The certificate store and default certificate.
- Listeners: names, bind addresses and TLS on or off, within the limits below.

Reload **cannot** change `[global.limits]`, `[global.sandbox]`, `admin_socket`, `admin_group`, `[acme]` or `[peers]` other than its `nodes`, move the site log directory or add a first site log file, or add a first TLS listener to an Anvil started without one; use a restart or a binary upgrade. Where the Linux sandbox applies, a reload also cannot bind a new port or read a path outside the [sandbox fixed at startup](docs/running.md#what-a-reload-can-no-longer-do). A new bind address that overlaps a removed one without being equal to it can need two reloads. Every reload is refused once a process drain has begun. See [Operations](docs/running.md#reload-sighup-and-anvil-reload).

Each request keeps the configuration snapshot it started with. The next HTTP/1 keep-alive request or HTTP/2 stream sees the new snapshot, except on a removed, renamed or rebound listener, whose connections finish what is in flight and close. Existing TLS connections retain the certificate selected during their handshake. Old upstream pools and health checks remain alive until in-flight responses finish and old pooled connections expire.

Stop with Ctrl-C or SIGTERM: Anvil stops accepting, lets requests in flight finish for up to `drain_cap`, then exits; a second signal cuts them at once (an x402 settle call already sent is still waited for, at most 5 s). See [Draining](docs/running.md#draining). A SIGHUP sent while Anvil is starting is held and reloads once it serves; scripts that edit the config and signal should wait for the listener-ready message on stderr first. A scripted reload demonstration is available in [`docs/running.md`](docs/running.md#reloading-sighup).

## x402 payment gate

The `bot` matcher works independently as a normal request matcher. Built-in, case-insensitive User-Agent substrings are:

```text
bot crawler spider slurp scraper headlesschrome phantomjs
chatgpt-user claude-user claude-web anthropic-ai perplexity-user
ccbot bytespider diffbot timpibot meta-externalagent
facebookexternalhit cohere-ai
```

A missing User-Agent is not a bot. General HTTP libraries such as curl, wget, python-requests, Go's HTTP client, and OkHttp are deliberately not in the default list.

Bot lists can be replaced or extended through `[x402]`. This complete policy-preview configuration also shows the non-terminal `x402` action:

```toml
[upstreams.app]
servers = ["127.0.0.1:8080"]

[sites.app]
upstream = "app"

[x402]
pay_to = "0x0000000000000000000000000000000000000001"
facilitator = "https://facilitator.example.com"
price = "0.25"
network = "eip155:8453"
asset = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
asset_decimals = 6
asset_name = "USD Coin"
asset_version = "2"
max_timeout_seconds = 60
# bot_list = "lists/bots.list"              # Optional replacement
# bot_list_extra = "lists/bots-extra.list" # Optional additions

[[listeners]]
name = "http"
bind = ["127.0.0.1:8081"]
default_site = "app"

[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = {} }]
```

Each bot-list file uses the one-token-per-line list format. Other `[x402]` options are:

| Option | Default | Validation |
|---|---|---|
| `price` | `0.25` | Plain decimal greater than 0 and at most 100, with no more than `asset_decimals` fractional digits. A rule can override it. |
| `network` | `eip155:8453` | CAIP-2 chain identifier. |
| `asset` | Base USDC address shown above | `0x` followed by 40 hex digits. |
| `asset_decimals` | `6` | At most 18. |
| `asset_name` | `USD Coin` | EIP-712 domain metadata. |
| `asset_version` | `2` | EIP-712 domain metadata. |
| `pay_to` | Required | Receiving address, `0x` plus 40 hex digits. |
| `facilitator` | Required | HTTPS URL with a host; no query, no fragment and no user info. Or `unix:/absolute/path`, a [payment helper](docs/anvil-pay.md) on this host (test network only). |
| `max_timeout_seconds` | `60` | 10 to 86400. Offered to the client as `maxTimeoutSeconds`. |
| `max_authorization_seconds` | `max_timeout_seconds` | 10 to 86400, and at least `max_timeout_seconds`. The longest authorization accepted: `validBefore - now` may be at most this plus 60 seconds of clock skew. |
| `replay_capacity` | `65536` | 1024 to 4194304. Charged (or possibly charged) payments the [replay record](docs/running.md#replay-record) keeps; when it is full, new payments get a 402 (log `replay_full`). |
| `auth` | `none` | `none` or `cdp`. |
| `credentials_file` | None | Required for `auth = "cdp"`; no group or other permission bits on Unix (0600 or 0400), with whitespace-separated `key_id` and `key_secret` lines. |

An `x402` action requires a valid `[x402]` section. A later deny cancels its payment marker. `anvil explain` prints a selected marker as:

```text
payment: x402 0.25 USD
```

> **Status:** the HTTP/1 and HTTP/2 serving paths enforce that marker: a bot's `GET` or `HEAD` gets a 402 challenge, the payment is verified with the facilitator, and the payment is settled before a 2xx or 3xx response is sent. A paid page can be fetched again for 10 minutes without a second charge, and a payment that may have gone through is answered as pending, not charged again (see [Pending and repeated payments](docs/running.md#pending-and-repeated-payments); the record is in memory, on one server). The flow, statuses and the `x402` and `payer` log fields are in [`docs/running.md`](docs/running.md#x402-payment-gate). Single payments have been run with a real facilitator on the Base Sepolia test network; pending and repeated payments have been tested only against a stand-in; none has been made with real money. Run it against a real facilitator on a test network before any real use. Instead of an outside facilitator, a site can use [`anvil-pay`](docs/anvil-pay.md), our own payment helper on the same host; it works on the test network only, refuses real money, and has not yet made a payment on the public test network.

## Development and verification

Run the main checks from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`scripts/check.sh` runs those commands and `cargo-deny check`. Install `cargo-deny` separately if it is not already available:

```sh
PATH="$HOME/.cargo/bin:$PATH" ./scripts/check.sh
```

The test suites cover configuration and policy evaluation, HTTP/1 framing and request smuggling, HTTP/2 abuse and end-to-end proxying, TLS, upstream health and TLS, live reload, signals, CLI behavior, and stalled access logs.

Twelve optional cargo-fuzz targets cover path normalization, host parsing, TOML parsing, HTTP/1 head parsing, chunked bodies, x402 payment-header decoding and payment credentials, peer frames, the `Range`, conditional and `Accept-Encoding` headers of `static_files`, and `anvil-pay`'s provider answers and journal. They require a nightly Rust toolchain and `cargo-fuzz`; commands are in [`docs/fuzzing.md`](docs/fuzzing.md).

### Workspace layout

| Crate | Responsibility |
|---|---|
| `anvil` | CLI, listeners, HTTP/1 and HTTP/2 drivers, runtime snapshots, reloads, and access logs. |
| `anvil-config` | Strict TOML schema, diagnostics, durations, and map/list loading. |
| `anvil-policy` | Host/path normalization, compiled matchers and actions, templates, bot detection, and `explain`. |
| `anvil-message` | Protocol-neutral request validation and hop-by-hop header handling. |
| `anvil-h1` | Strict HTTP/1 request codec, body streaming, and response framing. |
| `anvil-proxy` | Upstream pools, round-robin selection, health checks, TLS connector, and header operations. |
| `anvil-x402` | x402 payment types, local payment checks, the facilitator client, and CDP token signing. |
| `anvil-pay` | A separate program that settles x402 payments with your own gas key, on the test network only; see [docs/anvil-pay.md](docs/anvil-pay.md). |
| `anvil-handlers` | The handler trait and registry, `click_redirect` and its guarded outbound client, and `static_files`. |
| `anvil-acme` | ACME account, orders, challenges and the managed certificate store. |
| `anvil-stick` | Bounded per-key sliding-window counter tables for rate limits, unshared or shared between nodes. |
| `anvil-peers` | The peer link for shared stick tables: its TLS, wire format, batching and resync. |
| `anvil-haproxy` | haproxy.cfg parsing and conversion for `anvil import haproxy`. |
| `anvil-migrate` | Migration tooling (log sampling and shadow-run comparison); not part of the server binary. |
| `anvil-tls` | Static certificate store, SNI resolver, wildcard matching, and server TLS configuration. |
| `anvil-sandbox` | Capability drop, Landlock and seccomp confinement, and its preview. |

## Current limitations

The design documents describe a broader roadmap. The following are **not implemented** in the current server:

- On-demand TLS and External Account Binding are not built. HTTP-01, TLS-ALPN-01 and DNS-01 (Cloudflare, Route53, OCI) issuance, including wildcards, is implemented but has not been run against a real CA; see `docs/acme-staging-run.md` for the manual staging run.
- FastCGI, response caching and compression. Static files are served only up to 1 MiB each: conditional requests (304) and single byte ranges (206) are answered for files within that limit, but files are read whole and not streamed, so a larger file is a 500, also for a range of it.
- Prometheus metrics, and an admin command to clear stick tables (left out by design).
- Clustering beyond [stick-table peers](docs/running.md#peers): `conn_cur` is counted per node, a shared limit can be passed by what a client sends within about 100 ms on each node, and nothing else is shared between nodes (not certificates or ACME state, upstream health, or the x402 replay record). Moving the public address between nodes is left to the platform. Peers have been tested on loopback only.
- WebSocket over HTTP/2 (extended CONNECT). Upgrades over HTTP/1.1 are passed through.
- Using every address of a `dns_ttl` host (only the first is used), and country (geo) matching.
- Handlers other than `click_redirect` and `static_files`, and handler plugins (handlers are compiled in).
- Least-connections, weighted, or hash-based balancing.
- Switching user (`[global] user`), an SELinux policy, and any sandbox outside Linux. Run Anvil as an unprivileged user.
- Binary upgrade of an Anvil run by systemd; see [`docs/running.md`](docs/running.md#systemd).
- HTTP/3, raw TCP proxying, and PROXY protocol support.

Open work is tracked in [GitHub issues](https://github.com/jbrahy/anvil/issues). Operational details and additional runnable examples are in [`docs/running.md`](docs/running.md).

## License

Copyright 2026 John Brahy. Licensed under the [Apache License, Version 2.0](LICENSE). Redistributions must keep the [NOTICE](NOTICE) file. To report a vulnerability, see [SECURITY.md](SECURITY.md).
