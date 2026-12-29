# Running anvil

`anvil run <config>` compiles the config (exiting 1 on any diagnostic, as `validate` does),
binds every listener's `bind` addresses (or takes the sockets from systemd or from a running
anvil, see [Operations](#operations)) and serves until Ctrl-C or SIGTERM, then drains (see
[Draining](#draining)). A listener with
`tls = "auto"` serves HTTPS (HTTP/2 and HTTP/1.1, negotiated by ALPN) with the
certificates in the config's `[tls] cert_dir`, one directory per certificate holding
`fullchain.pem` and `privkey.pem` (key mode 0600), each a regular file (or a link to one)
of at most 1 MiB; a FIFO or a device is refused, not read. At startup a directory that fails to
load, such as one whose key group can read, is reported on stderr and skipped (its names get the
default certificate); the `default_cert` failing to load stops startup. On a reload a
directory that fails keeps the certificate loaded from it before, unless neither
`fullchain.pem` nor `privkey.pem` is found in it (see [Reloading (SIGHUP)](#reloading-sighup)).
An entry whose name starts with a dot (`.DS_Store`, `.git`) is never loaded. To stop serving a
certificate, remove its directory (or both files), or rename it to a dot name
(`b` to `.b.disabled`), and reload. On TLS the TLS
handshake must finish within `header_timeout`, and every request's Host must be a name the
connection's certificate covers (exact, or one label
under a wildcard), otherwise the answer is 421 and the connection stays open. With no SNI,
the default certificate's names are used. The upstream gets `X-Forwarded-Proto: https`.

`privkey.pem` holds exactly one private key, as `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY`
(PKCS#1) or `EC PRIVATE KEY` (SEC1); a file with two keys, an encrypted key, a header line in
the key block, broken armor, or bytes after the key's DER is refused. Other blocks
(`EC PARAMETERS`) and text around the key are ignored. Anvil decodes the key itself and wipes
every copy it makes (the file's bytes, the base64 text, the decoded DER) once the key is loaded.
`anvil import certbot` and the OCI DNS provider (for its instance key) decode keys the same way.
Outside its control: aws-lc holds the key in its own memory for as long as the certificate is
served, and how aws-lc clears what it frees is up to aws-lc.

On Linux, `anvil run` also confines itself before serving; see [Sandbox](#sandbox).

The access log goes to stdout, one JSON object per request (plus one per state-changing
admin command, see [Admin log lines](#admin-log-lines)); a site can have
[a file of its own](#per-site-access-log-files) instead. Startup and accept errors go to
stderr. The log never contains a query string, a request header or a body.

## Splitting config across files (`conf.d`)

A single `anvil.toml` works fine for a handful of sites, but gets hard to review and to
give to different owners once there are many. If a `conf.d` directory sits next to the
config file passed to `anvil run`/`anvil validate`, every `*.toml` file in it is read too
and merged in, sorted by filename. A file whose name starts with `.` (`.x.toml`, an
editor's `.#x.toml`) is skipped. Nothing changes when there is no `conf.d` directory.

`conf.d` is only looked for when the config file's directory is not one of the broad
directories `/`, `/etc`, `/root`, `/home`, `/usr`, `/var`, `/tmp`, `/run`, `/opt` and `/srv`
(compared with links resolved). That list is fixed: no environment variable changes it, so
the same files merge the same way whoever runs `anvil validate`. A `conf.d` in one of those
directories belongs to something else (on Alpine and Gentoo, `/etc/conf.d` holds OpenRC's
service settings), so `/etc/anvil.toml` never merges it, and it is neither read nor granted
to the sandbox. When something is at `conf.d` there, `anvil validate` prints a `warning:`
naming it and startup and reload log the same warning; it is not an error, since that
`conf.d` is usually not anvil's. Keep a config that uses `conf.d` in a directory of its
own, such as `/etc/anvil/anvil.toml`. A config directly in your home directory does merge
the `conf.d` beside it; the [sandbox](#sandbox) then grants that `conf.d` read-only on its
own, not the home directory.

**conf.d is for sites, not for the server.** A `conf.d` file may hold only:

- `[sites.*]`, `[upstreams.*]`, `[maps.*]`, `[lists.*]` and `[handlers.static_files.*]`;
- `[[listeners]]` entries holding only `name` and `rules`, where `name` is a listener the
  main file defines. Their rules are appended to that listener's.

Anything else in a `conf.d` file is refused, naming the file and the key: `[global]` (the
sandbox, the admin socket and group, limits), `[trusted_proxies]`, `[stick_tables]`,
`[tls]`, `[acme]`, `[x402]`, `[asn]`, `[handlers.click_redirect]`, a new listener, and a
listener's `bind`, `tls`, `default_site`, `upgrade_idle_timeout` or `response`. Those live
in the main file only, so whoever may drop a site file into `conf.d` cannot turn the
sandbox off, trust a new proxy header or open a port.

A missing `conf.d` (nothing at all at that path) is the only "no conf.d". Any other error
is fatal at `validate`, startup and reload (a reload keeps the running config): a `conf.d`
symbolic link that does not resolve (dangling, a loop), a `conf.d` that cannot be listed
(for example `Permission denied`), an entry or member file that cannot be read, more than
1024 entries in `conf.d` (every entry counts, skipped ones too), a member file over 1 MiB,
a member that is not a regular file (a FIFO, a device, a directory named `x.toml`; it is
opened without blocking, so a FIFO is refused rather than waited on), and on unix a
`conf.d` directory or member file that its group or everyone may write (`mode & 022`; fix
it with `chmod go-w`) or that is owned by neither root nor the user anvil runs as (fix it
with `chown`). The error names the path. A member that is a symbolic link is judged by the
file it leads to, and `conf.d` itself, when a link, by the directory it leads to.

The mode and owner checks apply to `conf.d` and its files only. The main config file gets
no mode or owner check: it is read as it is, so protect it and its directory yourself (owned
by root, not writable by the service user or anyone else). The owner check compares with the
effective user id of the process reading the config, so `sudo anvil validate` (root)
refuses a `conf.d` owned by the service user, which is then neither root nor the user
running `validate`. Validate as the service user (`sudo -u anvil anvil validate ...`), or
have root own `conf.d` and its files.

Merging follows one rule, applied top to bottom: **a key may be set by exactly one file.**
Each `[sites.x]`, `[upstreams.y]`, `[maps.z]`, `[lists.w]` and
`[handlers.static_files.v]` entry belongs to the one file that defines it: naming it again
in another file is a validate-time error naming both files, even when the second file only
adds a field or rules the first left unset. So two files cannot collide by accident: nothing
in one file can silently shadow or reorder an entry in another.

The one exception is `[[listeners]]`, because every site's rules have to attach to the
*same* listener. Declare the listener (`bind`, `tls`, `response` and the rest) in the main
file, then let each `conf.d` file holding that `name` contribute only `rules`, which are
appended **in file order** after the main file's own. Within the main file, two
`[[listeners]]` of one name are refused, with or without `conf.d`.

Because rules run in the order they end up in, and that order is file order, **a rule that
must be evaluated last has to live in a file that sorts last.** A catch-all `deny` belongs
in something like `conf.d/zz-default.toml`, not in the main file, or every rule a later
`conf.d` file adds would never be reached. A numeric prefix (`10-example.toml`,
`20-shop.toml`, `zz-default.toml`) makes that order visible at a glance, the same
convention nginx and Apache's own `conf.d` directories use.

**None of this isolates one file from another.** Every `conf.d` file is fully trusted for
routing across the whole listener its rules join. Rules match by host, path and the rest,
not by which file they came from, and anvil does not check that a file only routes hostnames
"it owns". A file that sorts earlier can route another file's hostname to its own site: a
`conf.d/05-evil.toml` with a rule matching `host = "beta.example"` that sends it to its own
site takes beta's traffic from `conf.d/20-beta.toml`, and `validate` accepts it. Give write
access to `conf.d` only to people you would trust with every site on those listeners, and
review a `conf.d` change as you would a change to the main file.

A minimal split, main file plus two site files:

```toml
# anvil.toml: everything that is genuinely shared.
[tls]
default_cert = "example.com"

[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"

[[listeners.rules]]
match = { path = "/healthz" }
then = [{ respond = { status = 200, body = "ok" } }]
```

```toml
# conf.d/10-example.toml: everything example.com needs, in one place.
[upstreams.example_api]
servers = ["127.0.0.1:8081"]

[sites.example_api]
upstream = "example_api"

[[sites.example_api.rules]]
then = [{ proxy = "example_api" }]

[[listeners]]
name = "https"

[[listeners.rules]]
match = { host = "example.com" }
then = [{ site = "example_api" }]
```

```toml
# conf.d/zz-default.toml: the catch-all, kept last by filename so it runs last.
[[listeners]]
name = "https"

[[listeners.rules]]
then = [{ deny = 404 }]
```

`anvil validate -v` reports on the merged config exactly as it would on one file; a merge
conflict is printed the same way a duplicate key inside one file would be, just naming the
two files involved instead of two lines in one. A `conf.d` file with a TOML syntax error or
a schema error (an unknown field, a wrong type) gets its own file and line number, the same
as the main file. An error that only the merged config has is reported against the main
file and says it came from the config merged from it and its `conf.d` files.

`examples/conf-d/` is a runnable version of the layout above (`anvil validate
examples/conf-d/anvil.toml`), without TLS so it needs no certificate store; see
[Automatic certificates](#automatic-certificates) for how `[acme]` fits into a split
config the same way `[tls]`/`[[listeners]]` do here, as a section only the main file sets.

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

## Automatic certificates

With an `[acme]` section anvil orders, installs and renews its own certificates from an ACME CA
(Let's Encrypt by default). Without one nothing is ordered and `tls = "auto"` serves what is in
`[tls] cert_dir`, as before (see "Shadow-run mode" below). A local walkthrough against Pebble is
in [`acme-demo.md`](acme-demo.md).

Names are proven over TLS-ALPN-01, HTTP-01 or DNS-01. Wildcards need DNS-01, which needs a DNS
provider section (`[acme.dns.<label>]`, see "DNS-01 and wildcards").

### Which names get certificates

Anvil derives the names offline, from the compiled config. `anvil validate` and a reload never
touch the network. For every listener with `tls = "auto"`, it reads the `host` matchers of the
listener's own rules:

| Host matcher | Certificate |
|---|---|
| `host = "shop.example.com"` | that name |
| `host = "@list"` | every name in the list file |
| `host = { map = "m" }` | every key of the map file |
| `host = { suffix = ".example.com" }` | `*.example.com`; needs DNS-01. It covers one label only, so names two or more labels down (`a.b.example.com`) are reported as "cannot be issued" under `*.*.example.com`. Without any `[acme.dns]` provider the wildcard itself is reported as "cannot be issued" (`needs DNS-01: no [acme.dns] provider`). |

A suffix without a leading dot (`suffix = "example.com"`) also names the apex, so it plans both
`example.com` and `*.example.com`. A map whose keys are suffixes plans a wildcard per key under the
same rules. Whenever a base name and its wildcard are both in the set (from one suffix, or from an
exact name plus a suffix), they share one certificate, stored under the base name's directory (see
"DNS-01 and wildcards").

What does not count:

- Only listener rules count. A site's own matchers do not.
- Only listeners with `tls = "auto"` count. Cleartext listeners earn nothing.
- Only positive positions count: a rule's own `match`, and inside `all` and `any`. A host inside
  `not` never earns a certificate.
- A rule earns a certificate unless its terminal action is `deny`. A deny-terminated rule earns
  none, whatever actions (`set_header` and the like) come before the deny. A rule with no
  terminal action earns one: routing goes on to later rules or the default site, so its host is
  served.
- Rules with no `host` matcher contribute nothing.
- IP literals (`192.0.2.1`, `[::1]`), names containing `_`, and names with no dot are skipped and
  reported as "cannot be issued" with the reason.
- With no usable challenge (see below) every exact name is reported as "no listener on http_port
  or tls_port".

Each name gets its own certificate, so one failing name never blocks the others, except that a base
name and its wildcard share one. The store directory is named for the name (a wildcard alone is
written `_wildcard.example.com`; a base name with its wildcard uses the base name, `example.com`). `anvil validate` prints a
`certificates: N names in M certificates, K cannot be issued` line when `[acme]` is present, and
`anvil validate -v` lists each name with its challenges or its reason. `anvil explain` prints
`certificate:` with the store directory (`managed`), `(served from store)` or `none`.

`anvil validate` also warns on stderr (it still succeeds):

- when `ca` is Let's Encrypt (production or staging, by keyword or URL) and a planned name's
  suffix is not in the Public Suffix List (`.internal`, `.lan`, `.local`, `.test` and the like):
  Let's Encrypt refuses such names;
- with `-v`, for each managed certificate in the store holding a name anvil cannot renew
  (see "Certificates anvil cannot renew" below). It only reads the store;
- for each rule that checks a `var` set from `{path}` or `{uri}` and then denies, tarpits,
  redirects, responds, answers with a handler or gates payment, and for each stick table keyed
  on such a var (see [Variables set from `{path}`](#variables-set-from-path)).

Reload recomputes the set. A name that leaves it is no longer renewed; its certificate is still
served from the store until it expires, and stays there after that: anvil never deletes it. An
expired certificate is served only for a name no unexpired certificate covers. Remove its
directory to stop serving it.

### How a name is proven

Per certificate, in this order, skipping any that does not apply:

0. **DNS-01**, when at least one `[acme.dns.<label>]` section exists (see "DNS-01 and wildcards").
   It is the only challenge for a certificate holding a wildcard.
1. **TLS-ALPN-01**, when a `tls = "auto"` listener binds `[acme] tls_port` (443 by default).
2. **HTTP-01**, when a cleartext listener binds `[acme] http_port` (80 by default). Anvil answers
   `GET` and `HEAD` of `/.well-known/acme-challenge/<token>` itself, before any rule, but only for
   a token it has pending. Any other request takes the normal route. Tokens are never logged.

`anvil validate` stays offline, so it lists DNS-01 first for every name whenever any `[acme.dns]`
section exists. The decision is made again at order time: when no configured provider serves the
name's zone, DNS-01 is skipped with no order, no failure and no CA budget, and the name goes on to
TLS-ALPN-01 and HTTP-01 in the same round. A certificate with no other challenge (a wildcard, or a
base name sharing its certificate) cannot skip: see "DNS-01 and wildcards".

When no challenge applies, the name is reported as "cannot be issued" and the rest proceed.

When a challenge fails, the next one is tried at once, in the same round. A failure that says the
CA (or the way to it) is not taking orders ends the round instead, because another challenge would
fail the same way: a `rateLimited` problem or a bare HTTP 429, any 5xx, a transport failure, a
timeout, and an internal error (an order task that stopped before it finished). The name then backs off. When the CA sent a `Retry-After`, the next attempt waits at
least that long, capped at 7 days, and never less than the backoff below.

### `[acme]` fields

All fields are checked by `anvil validate` and `anvil run`. Unknown fields are an error.

| Field | Default | Bounds and notes |
|---|---|---|
| `email` | required | Account contact; must contain `@`. |
| `ca` | `"letsencrypt"` | `"letsencrypt"`, `"letsencrypt-staging"`, or an `https://` directory URL. |
| `staging_ca` | Let's Encrypt staging when `ca` is Let's Encrypt production (`"letsencrypt"` or its directory URL written out), else none | An `https://` directory URL. Used for the staging-first retry. |
| `store` | required | The store directory. Replaces `[tls] cert_dir`: setting both is a config error. |
| `ca_roots_file` | none | PEM file of extra trust roots for the CA's HTTPS (the system roots stay trusted). Must exist and hold a certificate. |
| `http_port` | `80` | 1 to 65535. A cleartext listener bound to this port makes HTTP-01 available and answers it. |
| `tls_port` | `443` | 1 to 65535. A `tls = "auto"` listener bound to this port makes TLS-ALPN-01 available. |
| `orders_per_hour` | `30` | 1 to 1000. |
| `concurrent_orders` | `4` | 1 to 64. |
| `per_domain_per_week` | `40` | 1 to 1000. Per registered domain (Public Suffix List). |
| `alert_days` | `14` | A `cert_expiring` line is logged for a certificate this close to expiry. No bound is checked. |
| `expect_addresses` | none | IPv4 and IPv6 addresses. When set, the address check runs (see "The address check"). |
| `dns_resolvers` | the `nameserver` lines of `/etc/resolv.conf`, port 53 | `ip:port` list (IPv6 as `[::1]:53`). Used to find a zone's nameservers and to resolve their host names. |
| `nameserver_port` | `53` | 1 to 65535. The port authoritative nameservers are queried on. For tests; leave it at 53. |
| `dns.<label>` | none | A DNS provider section, any label, at most one per provider (see "DNS-01 and wildcards"). |

The ports are for deployments behind port forwarding and for tests: they say which of anvil's
own listener ports the CA reaches. They do not open a port.

### Limits

- **Orders per hour.** Every order sent to a CA counts, a failed one and a fall-through to the
  next challenge included. This is a rolling hour, not a refilling rate. Retries (orders for a
  certificate whose last round failed) may spend at most half of it (at least one an hour).
- **Per registered domain per week.** Only new certificates count. A renewal for the same names
  as the certificate it replaces neither checks nor spends the cap (the hourly cap still
  applies); a renewal that drops names counts as new. A slot is held while an order runs and is
  given back unless the order issued a production certificate (a failed order, and a staging
  order, spend nothing). At start the counts are rebuilt from the certificates in the store
  issued in the last 7 days, except those `meta.toml` records as same-names renewals
  (`renewal = true`), so a restart does not forget them. A name over its domain's cap waits for
  the next week's room, and one `skipped` line is logged when it starts waiting.
- **Concurrent orders.** At most `concurrent_orders` run at once, and no two orders ever share a
  name.

A name held back by the hourly or concurrent limit simply waits its turn (no log line). Due work
starts in this order: renewals, soonest expiry first; then names never ordered; then the rest
(the next challenge of a name whose first one failed, and retries). A failing name therefore
never holds up a healthy one.

### Backoff, giving up and staging-first

A failed round backs a certificate off 1 minute, then 2, 4, and so on, never more than 1 day.
Failures of a managed certificate are saved in its `meta.toml` and, with the hourly order times,
in `scheduler-state.json`, so a restart keeps them.

- **Give-up.** A certificate that has failed continuously for 30 days is given up: an
  `acme_given_up` line is logged (`cert`, `names`, `failing_since`) and it is not ordered again.
  A reload (SIGHUP) retries it. A restart keeps it given up.
- **Staging-first.** After three failed production orders for a certificate (each challenge
  tried counts, so this can be inside the second round), the next attempt starts against the
  staging CA (`staging_ca`, or Let's Encrypt staging when `ca` is Let's Encrypt production; none
  for other CAs, which skips this), and so does every attempt after it until a production
  certificate is issued. Staging certificates are never installed. A staging order that passes
  logs `"result":"issued"` with `"ca":"staging"` and `next_attempt` set to now, and the production
  order follows at once, using the challenge that passed on staging. A staging failure counts as
  the round's failure. The count survives a restart (in `scheduler-state.json`).

Renewal happens inside the CA's ACME Renewal Information window (checked daily, a point in the
window fixed per certificate), or at two thirds of the certificate's life when the CA gives no
window. A window that opens after the certificate expires, or that has already closed when it is
fetched for a certificate issued less than a day ago, is a CA error and is ignored (two thirds of
the lifetime applies). The renewal's first order tells the CA which certificate it replaces, when
the same account issued it.

### The store

```
<store>/                       mode 700
  accounts/<sha256 of CA directory URL>.json    mode 600, one account per CA directory
  versions/<dir>/<n>/          mode 700: fullchain.pem, privkey.pem (600), meta.toml
  versions/<dir>/current  ->  <n>               a relative symlink: the version served
  certs/<dir>  ->  ../versions/<dir>/current    a relative symlink, made once
  scheduler-state.json         mode 600
```

`certs/` is what the live resolver loads. A write puts key, chain and `meta.toml` into a new
numbered version, fsyncs them, then swaps the `versions/<dir>/current` link with one rename, so a
reader sees the old pair or the new pair. `certs/<dir>` itself is never replaced by a write, so a
reload listing `certs/` while a renewal lands always finds the name (some filesystems, btrfs and
overlayfs among them, can leave an entry renamed over during a listing out of it). The previous
version is kept; older ones are pruned. The loader opens key and chain from the one version the
link led to; if a burst of writes pruned that version before both were open, it follows the link
again, up to 10 times, so a renewal landing during a load does not make it fail. A store
written by an older anvil has `certs/<dir> -> ../versions/<dir>/<n>`: it loads as it is, and the
next renewal of that directory makes `current` and points `certs/<dir>` at it (the one time that
entry is replaced). Once a directory has been migrated, going back to an anvil binary from
before the `versions/<dir>/current` layout is not supported: keep a copy of the store from
before the upgrade if a downgrade has to stay possible. Anvil refuses
to start when the store or one of its directories is open to group or other, and does not repair
the mode (`chmod 700`). A key group or other can read is not loaded: at startup that directory is
skipped with a warning on stderr and the rest load, except that the `default_cert` failing this
way stops startup; on a reload it keeps the certificate loaded from it before (see
[Reloading (SIGHUP)](#reloading-sighup)).

When several certificates cover a name, the one served is an unexpired one with the latest
expiry (an exact name before a wildcard), so a freshly issued certificate wins over an older
imported or hand-made one regardless of directory names.

Only certificates anvil manages are renewed: every directory with a `meta.toml`. A directory
without one is served but never renewed. A directory of a planned name that holds no certificate
at all (an empty directory, or a link that leads nowhere) counts as absent: the name is issued
into it, with one warning in the log. A renewal keeps the stored names minus those that left the
routes; with none left it stops.

#### Certificates anvil cannot renew

A wildcard (`*.example.com`, routed by a suffix matcher) is renewed whenever a configured
`[acme.dns]` provider serves its zone. With no `[acme.dns]` section at all, a stored certificate
that holds a wildcard, or a name with no possible challenge (an IP address), cannot be renewed:
renewing without that name would silently drop it, so anvil does not renew such a certificate. The
same holds with a provider configured for a name two or more labels under a suffix
(`x.y.example.com` under `suffix = ".example.com"`, for example from an imported certbot lineage):
`*.example.com` does not cover it, so its reason is `two or more labels under a wildcard: no
wildcard covers it` (a nested suffix whose own wildcard covers it, `.y.example.com`, is fine). From
its renewal point on, a `cannot_renew` line says so once a day (see "Log lines"), and the usual
expiry alerts follow. Add a provider section for the zone, or renew the certificate outside anvil
(see "Importing from certbot"). A wildcard whose suffix route is gone has left the routes, and the
certificate is renewed without it.

Once such a certificate has expired, it no longer holds back its other names: they
are ordered on their own, without the stuck names. While it is unexpired and loads, the other names
on it wait, so they keep being served from it. A certificate that is unexpired but does not load
(for example a key file readable by others) stays whole, because fixing the file fixes it.

A wildcard that has a provider configured, but whose zone no configured provider serves, is not a
`cannot_renew` case: its order fails with `no_dns_provider` and backs off (see "DNS-01 and
wildcards").

`scheduler-state.json` holds the last hour's order times and each failing certificate. A missing
file is a first start. A corrupt, unreadable or open-mode (group or other can access) file may have
hidden recent orders, so anvil treats the hourly bucket as full for one hour: no orders for an
hour, with a warning on stderr. Fix the mode or delete the file.

### Log lines

Order outcomes and alerts are JSON lines on stderr. Nothing logged carries a key, a token, a key
authorization or account credentials, and the CA's free-text `detail` is dropped.

One `acme_order` line per order outcome, with exactly these keys:

```json
{"ts":"2026-11-25T14:15:13.933Z","event":"acme_order","cert":"demo.test","names":["demo.test"],"challenge":"tls-alpn-01","ca":"production","result":"issued","error":null,"next_attempt":null}
```

- `cert` is the store directory name; `names` the order's names.
- `challenge` is `tls-alpn-01`, `http-01` or `dns-01`; `ca` is `production` or `staging`.
- `result` is `issued`, `failed` or `skipped`. A fall-through to the next challenge is a `failed`
  line with `next_attempt` set to now. `skipped` means the per-domain cap held the name back.
- `error` is the CA's problem type (for example `urn:ietf:params:acme:error:rateLimited`), or null
  when there is none (a connection failure, for one). DNS-01 failures before the CA is asked to
  validate use anvil's own values: `no_dns_provider`, `zone_not_found`, `dns_discovery`,
  `dns_provider` and `dns_propagation`. The address check uses `address_mismatch` and
  `address_check_failed`.
- `next_attempt` is RFC 3339, or null after success or when given up.

Other lines:

- `cert_expiring`: `cert`, `names`, `not_after`; once per day for each managed certificate (any
  directory with `meta.toml`, its names planned or not) and each other certificate that serves a
  planned name, within `alert_days` of expiry.
- `cert_expired`: the same keys; once per certificate (per `not_after`) when it has expired.
- `cannot_renew`: `ts`, `cert`, `names` (the stored names), `reason` (each name that cannot be
  issued, with why, `; `-separated), `not_after`; once per day for a certificate past its renewal
  point that anvil will not renew (see "Certificates anvil cannot renew").
- `dns_cleanup_failed`: `event`, `provider` (`cloudflare`, `route53` or `oci`) and `name` (the
  `_acme-challenge` record); a TXT record anvil published could not be removed. Remove it by hand
  (see "TXT records left behind"). The value is never logged.
- `acme_given_up`: see above.

Which alerts were already sent is held in memory only: after a restart each one is sent again at
the next tick.

Warnings (a store write that failed and is being retried, an unreadable `meta.toml`, an account
that cannot be loaded) go to the ordinary stderr log. The account is loaded in the background and
retried (5 seconds, doubling, at most an hour), so a CA outage never stops anvil from serving.

A `default_cert` that is not in the store yet (or whose directory holds no certificate: empty,
or a link that leads nowhere), but is in the plan, is a warning under `[acme]`:
anvil starts without a default certificate until it is issued. A default that is present but does
not load stays an error.

### Reloading

A reload recomputes the plan and swaps the live certificates. A change to `[acme]` is refused
(`[acme] changed; an [acme] change takes a restart`); [Reloading (SIGHUP)](#reloading-sighup)
lists everything else a reload refuses. A reload also retries certificates given up after 30
days.

### Importing from certbot

```sh
anvil import certbot /etc/letsencrypt --store /var/lib/anvil/acme --dry-run
anvil import certbot /etc/letsencrypt --store /var/lib/anvil/acme
```

`--store` is the `[acme] store` directory; `--dry-run` reports and writes nothing (not even the
store directory). Run the import while anvil is stopped: anvil's scheduler writes the same store
directories, and the certificates are loaded at start. Stop anvil's renewals from fighting
certbot by turning certbot's renewal off once the import is done, except for lineages anvil
cannot renew (below).

- Imports every lineage under `live/` (its `fullchain.pem` and `privkey.pem`) into the store under
  certbot's lineage name, with its full set of names. A lineage that is expired, whose key does not
  match, or that is over 1 MiB per file is skipped with a reason. One that is already in the store,
  or whose store certificate expires later, is skipped too, so the import is safe to run again.
- Imported certificates are renewed like any other, by their set of names (minus names that left
  the routes). A lineage holding a wildcard is imported with a `warning:` line: anvil serves it
  but renews it only when an `[acme.dns]` provider serves its zone (see "Certificates anvil cannot
  renew"); without one, leave certbot renewing it.
- The account (`accounts/` and the `server` and `account` of `renewal/<lineage>.conf`) is imported
  only when its key is ECDSA P-256. certbot's default RSA account keys cannot be used: anvil
  registers a new account and the report says so. An account the store already has for that CA is
  kept.
- The certbot directory is only read, never written.

Importing again after anvil has issued into the same store (read from the import code, not run
against a real CA): a lineage is imported under certbot's lineage name, so it only touches the
directory of that name. If the store already holds the same leaf, or a certificate that expires
later (anvil's own renewal), the lineage is skipped with a reason and the store is left as it was.
A lineage whose certificate expires later than the stored one replaces it, and its `meta.toml` is
rewritten fresh (no failure history; anvil renews it by its names as usual). When certbot's lineage
name differs from anvil's directory (anvil keeps a wildcard with its apex in `example.com`, or a
lone wildcard in `_wildcard.example.com`), both directories exist and the one with the latest
expiry is served. So re-importing is safe, but with a DNS provider configured it is no longer needed
for wildcards: let anvil renew them and turn certbot off for that lineage.

### Shadow-run mode

Without `[acme]` anvil never orders a certificate and answers no challenge. Run it beside
certbot (or another client) on a copy of production: `tls = "auto"` serves the certificates in
`[tls] cert_dir`, and `anvil validate` prints no `certificates:` line. Add `[acme]` when ready to
cut over; `anvil import certbot` brings the existing certificates.

### DNS-01 and wildcards

DNS-01 proves a name by publishing a TXT record at `_acme-challenge.<name>`. It is the only way to
get a wildcard. Anvil does it through a provider's API: Cloudflare, Route53 or OCI.

#### How a provider is picked

For a name, anvil asks the recursive resolvers (`dns_resolvers`) for the NS records of the zone
that holds it, walking up from `_acme-challenge.<name>`. Only NS answers count. It then picks the
provider from the nameserver host names (lowercased, trailing dot removed):

| Nameserver host | Provider |
|---|---|
| a label starting `awsdns-` | Route53 |
| ends `.ns.cloudflare.com` | Cloudflare |
| ends `.dns.oraclecloud.net` or `.dns.oraclecloud.com` | OCI |

All the zone's nameserver hosts must agree. A mixed or unknown set has no provider. The provider
must also have a section in `[acme.dns]`, and its account must hold the zone: anvil asks the
provider's API before any CA order. A zone on a provider's nameservers but not in the configured
account (another customer's Cloudflare zone, for example) has no provider: DNS-01 is skipped at no
cost and the name falls through to the other challenges, and a wildcard there fails with
`zone_not_found` and backs off. An auth or connection failure on that question counts as
`dns_discovery`. The zone answer and the account's answer are each cached for an hour.

#### `[acme.dns.<label>]`

The label is any name. At most one section per provider. Unknown fields are an error.

| Field | Cloudflare | Route53 | OCI |
|---|---|---|---|
| `provider` | `"cloudflare"` | `"route53"` | `"oci"` |
| `credentials_file` | required | required | forbidden (instance principal) |
| `endpoint` | `https://api.cloudflare.com/client/v4` | `https://route53.amazonaws.com` | `https://dns.<region>.oraclecloud.com` |
| `compartment` | forbidden | forbidden | optional compartment OCID |
| `metadata_endpoint` | forbidden | forbidden | `http://169.254.169.254/opc/v2` (for tests) |
| `auth_endpoint` | forbidden | forbidden | `https://auth.<region>.oraclecloud.com` (for tests) |

`endpoint` is for tests and private gateways; HTTPS is required except for a loopback host.
Provider HTTPS trusts the system roots.

Credentials files must be owner-only (`chmod 600`: no group or other bits; a symlink counts by its
target). Anything else is a config error at start and on reload; the error names the file, never its
content. The files are read at start and on reload, so a reload picks up a rotated credential. A
reload whose credentials fail keeps the old config and providers.

- **Cloudflare.** The file holds one line: an API token. Give it Zone Read and DNS Edit on the zone.
- **Route53.** The file has two lines:

  ```
  access_key_id <id>
  secret_access_key <secret>
  ```

  Allow `route53:ListHostedZonesByName` on `Resource "*"` (it cannot be scoped to a zone), and
  `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets` on
  `arn:aws:route53:::hostedzone/<id>`. Requests are signed with SigV4 in
  `us-east-1`. Session tokens are not supported.
- **OCI.** Instance principal only, so there is no credentials file. Put the instance in a dynamic
  group and allow it to `read dns-zones` and `manage dns-records` in the zone's compartment
  (without `read dns-zones` the zone looks absent and DNS-01 falls through with
  `zone_not_found`). Anvil reads the region and
  the instance certificate from the metadata service and exchanges them for a security token,
  refreshed at half its lifetime. Set `compartment` when the zone is not in the instance's own
  compartment. API-key auth is not supported.

```toml
[acme.dns.cf]
provider = "cloudflare"
credentials_file = "/etc/anvil/cloudflare.token"

[acme.dns.aws]
provider = "route53"
credentials_file = "/etc/anvil/route53.keys"

[acme.dns.oci]
provider = "oci"
compartment = "ocid1.compartment.oc1..example"
```

#### Wildcards and the apex

A suffix matcher plans `*.<base>`, proven with DNS-01 only. A wildcard covers one label. When the
base name is in the set as well (a suffix without a leading dot, or an exact name beside the
suffix), the two share one certificate stored in the base name's directory, and both TXT values are
published at the same time at `_acme-challenge.<base>`. A 2a certificate already in `example.com`
is reordered in place with the wildcard added; that order counts as a new issuance for the
domain's weekly cap. A wildcard alone is stored as `_wildcard.<base>`.

An apex that shares a certificate with its wildcard is therefore DNS-01 only. When no configured
provider serves the zone, the whole certificate fails with `no_dns_provider` and backs off, and the
apex is not issued separately over HTTP-01 or TLS-ALPN-01. Sharing happens whenever the base
name and its wildcard are both planned, however they got there, so the only way to keep the apex on
HTTP-01 or TLS-ALPN-01 is to not plan the wildcard.

With no `[acme.dns]` section at all, a wildcard is "cannot be issued" and
`anvil validate` says why. With a provider configured but a zone none of them serves, a wildcard
fails with `no_dns_provider` (`zone_not_found` when the zone is on a provider's nameservers but not
in its account, `dns_discovery` when the zone cannot be found) and backs off; no CA order is
placed.

#### What happens in an order

1. The TXT record is published, TTL 60 seconds.
2. Anvil asks every authoritative nameserver of the zone, directly, with recursion off, until each
   nameserver host returns the value from at least one of its addresses. Only answers with the `aa`
   flag count. It polls every 5 seconds and gives up after 10 minutes (`dns_propagation`, naming
   the hosts that did not serve it). Each query times out after 3 seconds, with up to 2 retries.
   An unreachable IPv6 address on a host that answers over IPv4 does not hold up the order.
3. Only then is the CA told to validate. Answering earlier would burn a failed authorization.
4. The record is removed after the order succeeds or fails, and when the order is cancelled (a
   shutdown waits up to 10 seconds for removals). Only the value anvil wrote is removed; another
   value at the same name stays. Route53 reads, merges and writes whole record sets, one order at
   a time per name.

#### TXT records left behind

Cleanup runs in the background, so a failed removal (`dns_cleanup_failed`) or a crash or kill during an
order can leave a TXT record at `_acme-challenge.<name>`. Anvil does not clean those up at start.
They are harmless to issuance (any number of values may sit at the name) but untidy: delete them at
the provider.

#### The address check

With `expect_addresses` set, every name is resolved before its order, from its authoritative
nameservers (A and AAAA, following up to 8 CNAMEs across zones). The name passes when any resolved
address is in the list. A name that fails is logged once per daily recheck as an `acme_order`
line with `result` `"skipped"` and `error` `"address_mismatch"`, places no order, costs no CA
budget and is not counted as a failure; it is checked again after 24 hours. A DNS error during the
check (a timeout, SERVFAIL, an answer without `aa`) is not a mismatch: the name is checked again
after 5 minutes, and logged once per run of errors with `result` `"skipped"` and `error`
`"address_check_failed"`. A passed check is reused for an hour. Wildcards are not checked (they
have no single address); the apex on a shared certificate is.

The address and zone checks run at most 16 at a time, for at most a minute per tick, and only
while an order could start (an hourly token and an order slot are free). A check not answered
within the minute is not recorded and runs again on the next tick.

A first manual run against the staging CA, one name per challenge type and one wildcard per
provider, is in [`acme-staging-run.md`](acme-staging-run.md). Until it has been done, treat issuance
as tested only against Pebble and a fake DNS server on loopback. On-demand TLS, External Account
Binding and API-key auth for OCI are not built (see [open issues](https://github.com/jbrahy/anvil/issues)).

## Importing from HAProxy

```sh
anvil import haproxy /path/to/haproxy.cfg --out /path/to/new-dir --dry-run
anvil import haproxy /path/to/haproxy.cfg --out /path/to/new-dir
anvil import haproxy /path/to/haproxy.cfg --out /path/to/new-dir --service follow=click_redirect
```

The converter reads the config and the map and list files it names, and writes `anvil.toml`,
copies of those files in anvil's format, and `unsupported.txt`. It opens no connection and runs
nothing. **Review all of it before use, and compare both servers with real traffic before any
cutover.**

| Exit | Meaning |
|---|---|
| 0 | Every directive was translated exactly, or noted. |
| 1 | The output was written, but something was left out or is only approximate: read `unsupported.txt`. `anvil.toml` is marked INCOMPLETE and does not load until you delete that line (see below). |
| 2 | No usable output: unreadable input, a parse error, an unwritable directory, or no listener could be translated or the generated config does not compile. In the last two cases only `unsupported.txt` is written, and an `anvil.toml` the converter wrote there earlier is removed (a file without its first-line marker, or a link, is left alone). Any other failure leaves earlier output in place. |

`--dry-run` makes the same checks, prints the same report and writes nothing.

**An entry in `unsupported.txt` means the new config behaves differently.** Three kinds:

- **Answered 503.** A `use_backend` whose condition is translated (or that has none) and whose
  backend is not: the backend is missing or has nothing translated, it is a `listen` section
  with its own rules, or a map lookup cannot be reproduced. The output holds a rule with the
  same condition that answers 503, so those requests never reach another backend. The same goes
  for a target holding an environment variable, and for each host of a map whose backend is
  lost. The entry says `answered 503`. Fix the backend before cutover.
- **Left out.** The rule or setting is not in the output. A rule that is left out does not deny,
  redirect, limit or route anything, so its requests go on to later rules and the default
  backend. That includes a `use_backend` whose condition cannot be translated or whose line is
  not trusted (a continued line, an `.if` block, an `.include`, an environment variable in the
  condition), and a map entry whose key anvil cannot hold: **the traffic it matches can reach a
  different backend than in HAProxy.** A condition with one untranslatable part drops the whole
  rule. anvil has no `allow`:
  after an `http-request allow` (or `auth`, `return`, or an unknown action) that is left out, no
  later `http-request` rule of that section is translated, so a `deny` behind it is missing until
  you rewrite the pair.
- **`APPROXIMATE:`.** The line is in the output, and anvil behaves differently in the way the
  entry says.

Entries starting `SECURITY:` need attention first: something that could block, hide, limit or
check a client is left out, or an approximation lets anvil refuse less than HAProxy, decides
routing or counting, or has an unclear direction. Any dropped `http-request` rule is marked unless
it only concerns logging or scheduling; the same holds for `use_backend`, `http-response`,
`tcp-request`, `tcp-response` and `redirect` rules. An entry can be both. An entry that is only
`APPROXIMATE:` is a difference the converter judged not to let anvil refuse less or route
otherwise, such as `{host}` copied in lower case. When there is any entry,
the summary counts the approximate and security entries, and line 2 of `anvil.toml` says so:

```toml
# generated by anvil import haproxy
# INCOMPLETE: 3 items were not translated exactly (1 APPROXIMATE, 2 SECURITY, an entry can be both); see unsupported.txt
```

**A config still marked INCOMPLETE does not load.** `anvil validate` exits 1, `anvil run` does
not start, a reload is refused (the running config is kept), and `anvil run --upgrade-from`
exits before taking the sockets over (the running anvil keeps serving), with:

```text
error: /etc/anvil/anvil.toml:2: this config has an `# INCOMPLETE:` line in its first 10 lines (written by anvil import when a config is not fully translated); review unsupported.txt, then delete the line
```

Review `unsupported.txt`, fix what it lists (or accept it), then delete that one line. The check
reads the first 10 lines of the main config file and of every `conf.d` file, so an imported file
moved into `conf.d` is caught too. For a `conf.d` file, the error names that file;
`unsupported.txt` is in the directory you imported into. A line counts when it starts with
exactly `# INCOMPLETE:`, after any spaces or tabs: `#INCOMPLETE:`, `# incomplete:`,
`#  INCOMPLETE:` or a comment that mentions the word elsewhere on the line do not. Indenting the
line, a UTF-8 byte order mark at the start of the file and CRLF line endings do not hide it. The
check reads lines, not TOML, so a line of a multi-line string that starts that way is refused
too.

### What is translated

Anything not described here is listed in `unsupported.txt`.

**Global settings.** `maxconn` and `user` (written, but anvil does not apply `user`, so it is
also listed). Settings anvil needs no equivalent of are notes, printed with the report and kept
at the top of `anvil.toml`, not entries: `daemon`, `pidfile`, `nbthread`, `chroot`, a
`resolvers` section no server or rule names, `lua-prepend-path` when no rule calls Lua, the
`tune.ssl.` keys `default-dh-param`, `maxrecord`, `hard-maxrecord`, `capture-buffer-size`,
`ssl-ctx-cache-size`, `force-private-cache`, `keylog` and a non-zero `cachesize`, and the
`ssl-default-bind-*` settings anvil's TLS listeners are at least as strict as (all of them
when no TLS listener is translated). Some are approximations instead (see the table below):
`tune.ssl.cachesize 0`, `tune.ssl.lifetime`, `tune.ssl.ocsp-update.*`, an
`ssl-default-bind-options` asking for TLS 1.3 only, an `ssl-default-bind-ciphers`,
`-ciphersuites` or `-curves` list that does not allow everything anvil offers, any
`ssl-default-bind-sigalgs`, and a `lua-load` no rule calls. Any other `tune.ssl.` key stays
listed.

**Sections and listeners.**

- `mode http` frontends, backends and listen sections, with their `defaults`. `mode tcp`
  (HAProxy's default) is not supported.
- `bind` on IP addresses, with `ssl`, `crt`, `crt-list`, `alpn h2,http/1.1` and
  `ssl-min-ver TLSv1.2`.
- A `crt-list` file is read, from the config's directory as map and list files are. A line in it
  may have, in brackets, `alpn h2,http/1.1` and `ssl-min-ver TLSv1.2`. Any other option, a client
  certificate check (`verify`, `ca-file`, `ca-verify-file`, `crl-file`) above all, is a SECURITY
  entry naming the file and line, and the address is not opened. So is a file that cannot be
  read (an absolute path among them), is larger than 4 MiB or is malformed. SNI filters are a
  SECURITY approximation: anvil picks a certificate by the names it holds, not by the list.
- `stick-table` of type `ip` or `ipv6`, with `track-sc0..2 src`.

**Conditions.** Named ACLs and anonymous ones (`{ path /healthz }`), after `if` or `unless`,
with `!`, `or` and `||`. HAProxy reads `{` and `}` only as separate words and refuses
`{path /healthz}`, so the converter does too. An ACL declared in `defaults` is not translated.
The criteria:

- `path` (exact) and `path_beg` (prefix), also as `path -m beg`. With `-i` each becomes a regex
  that ignores case: `acl admin path_beg -i /admin` gives `path = { regex = "(?i)^/admin" }`. A
  value must start with `/` and hold no escapes, repeated slashes or dot segments.
- `path_reg` and `path -m reg`, as a path regex (an approximation: see the table).
- `method` (whole upper-case methods), `src` (addresses, CIDRs and `-f` lists), `var(txn.x)` or
  `var(req.x)` with `-m str`, and `sc0`/`sc1`/`sc2` `http_req_rate` with `gt` or `ge`.
- The Host: `hdr(host)` or `req.hdr(host)`, alone or followed by `,lower`, `,field(1,:)` or both
  (in either order). It is compared whole (values or `-f` lists, which become host lists), by
  suffix (`-m end`), by regex (`-m reg`, on `hdr(host)` without converters), or looked up in a
  map with `-m found`, which tests that the Host is one of the map's keys: an exact map (`map`
  or `map_str`) becomes a host list, a suffix map (`map_end`) up to 1024 suffix matchers.

  ```text
  acl known_site req.hdr(host),lower,map(sites.map) -m found
  ```

  becomes `host = "@sites"`, a list of the map's keys.
- Other headers: `req.fhdr(<name>)` compared exactly (with case), with `-m found`, or by regex
  (`-m reg`, which anvil runs on the value's bytes); and a substring with `-i` (`hdr_sub` or
  `-m sub`) without commas. `hdr(<name>)` with a regex is refused: HAProxy splits the value at
  commas and anvil matches the whole line, so write `req.fhdr`.

Regexes (in paths, the Host, headers and `replace-header`) pass only when HAProxy's PCRE and
anvil's engine read them alike: ASCII text, `.`, classes, groups, anchors and repetition, `\d`,
`\w`, `\s`, a backslash before punctuation, and `(?i)`, `(?i:` and `(?:`. A backreference,
lookaround, atomic group, possessive quantifier, `\b`, a hex, octal or Unicode property escape,
a character outside ASCII, or anything else the two engines read otherwise is refused, and the
entry names it. Each translated regex assumes HAProxy was built with PCRE or PCRE2.

**`http-request` rules.**

- `deny` and `tarpit` (with `deny_status` or `status`), `track-sc0..2 src`,
  `set-var(txn.x) str(...)` (or `req.x`), `set-header` and `del-header`.
- `redirect`, with `code` 301, 302, 303, 307 or 308 (302 when none is given, as in HAProxy) and
  `drop-query`:

  | HAProxy | anvil `location` |
  |---|---|
  | `redirect scheme https` | `https://{host}{uri}` |
  | `redirect prefix https://www.example.com` | `https://www.example.com{uri}` |
  | `redirect prefix https://www.example.com drop-query` | `https://www.example.com{path}` |
  | `redirect location https://%[req.hdr(host)]/articles/` | `https://{host}/articles/` |

  `set-cookie`, `clear-cookie` and `append-slash` are refused. HAProxy adds
  `Cache-Control: no-cache` to a 302, 303 or 307 and anvil does not: that is one note for the
  config, not an entry. See [Templates](#templates) for `{uri}`.
- `return [status <n>] [content-type <type>] [string <text>]` becomes `respond`, and so does
  `lf-string` when it holds no `%`. `errorfile`, `file`, `lf-file` and `hdr` are refused.
- Header values and redirect locations hold literal text and the Host: `%[req.hdr(host)]`, the
  Host chains above, or a `txn` or `req` variable set from the Host
  (`set-var(txn.host) req.hdr(host)`, read back as `%[var(txn.host)]`) become `{host}`, which is
  lower-cased and drops the port (an approximation). Any other `%[...]` is refused.
- `set-header X-Forwarded-For %[src]` and `set-header X-Real-IP %[src]` become `set_header` to
  `{src_ip}` at the rule's place. Under a condition they are SECURITY approximations: anvil sets
  both headers to the client address on every request, where HAProxy forwards what the client
  sent when the condition does not hold. `X-Forwarded-Proto` set to a literal such as `https` is
  an ordinary header.
- Plain `option forwardfor`, in `defaults`, `frontend`, `backend` or `listen` (and
  `option forwardfor header X-Forwarded-For`), emits nothing, since anvil already sends the
  client address in `X-Forwarded-For`. It gets a note: HAProxy appends the client address after
  the client's own `X-Forwarded-For` lines, and anvil sends the client address alone, which is
  stricter for an upstream reading the first value and identical for one reading the last.
  HAProxy appends once every `http-request` rule of the frontend and the backend has run, so
  the address is the one a translated `set-src` leaves (the note names that line), as in anvil.
  An option in a frontend covers every backend it reaches; one in a backend, every frontend
  that reaches it. Where a rule on one of those ways sets or deletes `X-Forwarded-For`, the
  option is an entry naming the rule: HAProxy sends what the rule leaves and then the client
  address, anvil only what the rule leaves. A `set-src`, `accept-proxy` or similar that is not
  translated makes it a SECURITY approximation, since HAProxy may then append another address.
- When some backends are reached with neither a `%[src]` rule nor `option forwardfor`, one
  note names them: HAProxy passes the client's own `X-Forwarded-For` through to those, and anvil
  sends the client address (after `set_real_ip`) instead.
- `set-src hdr(<name>) if <acl>` (or `req.hdr`) becomes a `[trusted_proxies]` entry named after
  the ACL, and `set_real_ip` at the rule's place:

  ```text
  acl from_cdn src -f cdn.lst
  http-request set-src req.hdr(X-Client-IP) if from_cdn
  ```

  becomes

  ```toml
  [trusted_proxies.from_cdn]
  header = "x-client-ip"
  list = "cdn"
  ```

  and a `set_real_ip = "from_cdn"` action. The condition must be that one named ACL,
  whose every line is `src` addresses or `-f` files with no flags, not declared in `defaults`;
  an anonymous `{ src ... }` is refused. The addresses together may come to at most 4 MiB. It is
  always a SECURITY approximation. Both read a repeated header or comma-separated list from the
  right, but HAProxy takes the last value, where anvil skips the values that are in the
  condition's addresses and takes the first that is not (the leftmost when all are). HAProxy
  also reads an IPv4 address with leading zeros or followed by other characters
  (`192.0.2.1:443`), where anvil stops, and HAProxy 2.4 and earlier keep the address for the
  rest of the connection. A `set-src` after a
  rule that reads the client address gets a note, since those rules see the proxy's address, as
  in HAProxy. A rule after it that reads the client address (a `src` condition, including one
  on `use_backend`, `track-sc* src` or a rate check) gets a note pointing back to the `set-src`
  line, whose entry gives how the address can differ; the rule is not marked SECURITY for it.
  Peers in the list are exempt from anvil's per-address limits, which is one note for the
  config.
- `capture req.hdr(host) len <n>` is a note: anvil logs the Host in every access-log line.
- `use-service lua.<name>`, with `--service` (see [Lua services](#lua-services---service)).

**`http-response` rules**, unconditional: `set-header`, `del-header` and `replace-header`.
`replace-header <name> <regex> <replacement>` becomes `replace_header` with the regex wrapped as
`^.*?(?:<regex>).*$`, so a match anywhere replaces the whole value, as in HAProxy, and `\1`
written `${1}`. It is always a SECURITY approximation.

**Choosing the backend.** `use_backend <name>` (with or without a condition),
`default_backend`, and a backend named by a Host map in any position:

```text
use_backend %[req.hdr(host),lower,map(sites.map)] if known_site
use_backend %[req.hdr(host),lower,map_end(wild.map)]
```

become `site = { from_map = "..." }` rules, the second with a suffix map. The Host chain is the
one conditions take, ending in `map`, `map_str` or `map_end`, with or without a default
(`map(sites.map,www)`). As in HAProxy, a Host the map does not hold takes the map's default if
it has one; a Host with neither, or whose name is no backend, goes to `default_backend`, never
to a later `use_backend`. When the lookup is not the last `use_backend`, the output adds a rule with the
same condition sending those requests to the default backend. In a map `use_backend` reads,
keys must be lower-case host names without a port (in a `map_end` map, a leading `.` matches whole labels).
A repeated key, or one an earlier `map_end` key already ends, is left out, since HAProxy never
uses it. A key anvil cannot hold is left out and listed: its Host goes to the default backend.

**Backends.**

- `server <host>:<port>` with `check`, `inter`, `rise` and `fall`; `balance roundrobin`.
- `server ... backup` becomes `backup = true` on that server (see [Backup servers](#backup-servers)),
  and `option allbackups` becomes `all_backups = true` on the upstream. `option allbackups` in a
  backend with no backup server writes no key, and says so in a note when the backend names it
  itself. A backend whose every server is a backup is refused, because anvil needs one that is
  not. `no option allbackups` writes the right config (no key), but it and the inherited option it
  negates are listed in `unsupported.txt` as not translated.
- `maxconn <n>` on every server of a backend: the upstream's `max_connections` and
  `max_requests_per_client` are both the sum (so no client is held to a share), at most anvil's
  100000, which a larger sum is clamped to with a note. It is an approximation: HAProxy limits
  each server and queues requests past the limit, where anvil's limit is upstream-wide, answers
  at once, and counts live connections including idle pooled ones. The written `max_connections`
  is also the ceiling of the [adaptive limit](#adaptive-upstream-limit), which starts at 64
  requests in flight (or at the ceiling when that is less) and moves under it: a request past the live limit is a 503
  `upstream_overload`, one past the connections a 502 `upstream_limit`. Add
  `adaptive_limit = false` to the upstream for a fixed limit only. `maxconn 0` is HAProxy's
  unlimited, as a missing `maxconn` is. When some servers of a backend are limited and others
  are not, every server is kept and no limit is written: each `maxconn` line is an approximation,
  since anvil applies its default upstream limit (adaptive, starting at 64 requests in flight, a per-client share of an
  eighth) instead.
- TLS toward a server: `ssl verify none` with `sni req.hdr(host)` (optionally `,field(1,:)`),
  `sni str(<name>)` or no `sni`, or `ssl verify required` with `ca-file` (an absolute path, or
  `@system-ca`) and optionally `sni`; `check-ssl` (with `ssl` only) and `check-sni`.

  ```text
  server app1 192.0.2.21:443 ssl verify none sni req.hdr(host)
  ```

  becomes `tls = { verify = false, sni = "host" }` on the upstream, and so does
  `ssl verify none` without `sni`. `verify none`, `verify none` without `sni` (HAProxy sends no
  SNI, anvil the request Host, so an upstream that picks a certificate or vhost by SNI may answer
  differently) and `ca-file` are SECURITY approximations. `ssl` without `verify` is refused
  (its default comes from the global `ssl-server-verify`), and so is any other server option:
  the server is left out.
- `timeout server` becomes the upstream's `timeout`, and `timeout connect` its
  `connect_timeout`, from the backend or its `defaults`.
- Health checks: `option httpchk` (bare, with a `<uri>`, or `<method> <uri> [<version>]`),
  with one `http-check send` (`meth`, `uri`, `ver`, `hdr Host` and other literal `hdr`
  headers) and one `http-check expect status <codes>` or `expect rstatus <regex>`. `rstatus`
  becomes the status codes from 100 to 599 the regex matches. `check` without
  `option httpchk` becomes a TCP check (`kind = "tcp"`). The check timeout is just under
  `inter`, or with `timeout check` the least of that, `timeout check` and `timeout connect`.
  A check that is not translated, so that no health check is emitted while HAProxy checks the
  server (`expect string`, a second `expect`, an `rstatus` anvil cannot read, and so on), is a
  `SECURITY:` entry: anvil keeps routing to a server HAProxy would take out, which may serve the
  wrong thing. A translated check's differences (timing, `User-Agent`, HTTP version, SNI, and a
  check stricter than HAProxy's) are plain `APPROXIMATE:`: a translated `expect` never accepts a
  status HAProxy's refuses.

Nothing at or after a line continued with a trailing backslash is translated, and neither is
anything inside `.if` blocks, after an `.include` in the same section, or holding an environment
variable. Such a line anywhere also keeps every `lua-load` and unused `resolvers` section
listed, since it may call or name them.

### What stays refused

Each of these is an entry, with the reason:

- `mode tcp`, and `tcp-request` and `tcp-response` rules: anvil proxies HTTP only.
- `http-request allow`, `auth`, and actions anvil has no equivalent of, such as `set-path`,
  `replace-uri`, `add-header` and `set-method`. A rule that may end evaluation is followed by
  no translated rule of its section (see "Left out" above).
- `http-response` rules with a condition, `replace-value`, and response values holding a
  `%[...]` other than a `txn` variable set from the Host.
- `option forwardfor` with `except <network>` (HAProxy then adds nothing for those clients and
  passes their own `X-Forwarded-For` through), with `header` naming another header, or with
  `if-none`, which is SECURITY: HAProxy then passes the client's `X-Forwarded-For` through
  unchanged, and anvil never forwards a client-supplied value. `header X-Real-IP` is refused too:
  HAProxy appends `X-Real-IP` after the client's own and adds no `X-Forwarded-For`, where anvil
  replaces the client's `X-Real-IP` and always sends its own `X-Forwarded-For`.
  `no option forwardfor` is an entry as well: HAProxy refuses to load it.
- A `set-header X-Forwarded-For` that carries the client's own `X-Forwarded-For` (directly or
  through a variable), as SECURITY: anvil never forwards a client-supplied value, so the
  upstream sees only the client address.
- `use-service lua.<name>` without `--service`, and a `lua-load` some other line still calls:
  anvil does not run Lua.
- The global `ssl-default-server-*`, `ssl-server-verify`, `ssl-security-level`, `ssl-min-ver`
  and `ssl-max-ver`, as SECURITY: anvil's upstream TLS keeps its own versions, suites, groups
  and signature schemes, and takes `verify` from each server line.
- `timeout client` and the other client-side timeouts: anvil's are global
  (`[global.limits]`).
- Server options other than those above, `ssl` without `verify`, `verify required` without
  `ca-file`, a relative `ca-file`, and `check-ssl` without `ssl`. A server whose TLS settings
  differ from the first server's is left out too: an anvil upstream has one TLS setting for all
  its servers. Any `default-server` line leaves out every server of its section.
- A regex the two engines read otherwise (see above), `hdr(<name>)` with a regex, a header
  substring without `-i`, and a Host regex behind converters.

### Lua services: `--service`

anvil does not run Lua. An `http-request use-service lua.<name>` rule is translated only when
you name the anvil handler that answers in its place:

```sh
anvil import haproxy /path/to/haproxy.cfg --out /path/to/new-dir --service follow=click_redirect
```

`--service <lua-name>=<handler-kind>` may be given up to 16 times, once per Lua service. The
name is 1 to 64 of `A-Z a-z 0-9 _ . -`, and the kinds are `click_redirect` (one service at
most) and `static_files`. The rule becomes a `handler` rule at the same place, and `anvil.toml`
gets a stub with the handler's required key left empty:

```toml
[handlers.click_redirect]
click_server_url = ""
```

For `static_files` the stub is `[handlers.static_files.<lua-name>]` with `root = ""`. Fill it
in (see [click_redirect](#click_redirect) and [static_files](#static_files)): `anvil validate`
refuses the empty key until then. Each mapped rule is a SECURITY approximation, since the
handler's behavior was not compared with the script, so the INCOMPLETE line stays. When no
other line calls Lua, the `lua-load` becomes a SECURITY approximation instead of an entry:
anvil does not run the script, so tasks or init code it registers, which may change maps, ACLs
or servers, are not replaced. A `--service` no translated rule uses is a note and writes no
stub.

### Approximations

Each is in `unsupported.txt` with `APPROXIMATE:`, and with `SECURITY:` where it can let anvil
refuse less or route differently; the entry gives the full difference.

| Mapping | How anvil differs |
|---|---|
| `path`, `path_beg` | reads the percent-decoded path with repeated slashes merged, so encoded spellings also match, except an encoded `;` (`%3B`), which is refused with 400; a path with `;` parameters whose stripped form gives a rule another answer is refused with 400 (see [Paths with `;` parameters](#paths-with--parameters)); with `-i`, case is folded by Unicode |
| `path_reg`, `path -m reg` | runs on the decoded path, as Unicode text, where HAProxy runs on the path as received, so it can match more requests or fewer |
| Host matchers and Host maps | ignore a port and trailing dot in Host; ignore case where HAProxy compares with case (no `-i` and no `,lower`); a suffix matches whole labels where HAProxy matches bytes |
| `hdr(host) -m reg` | an HTTP/2 request carrying only `:authority` has no Host header to match |
| `req.fhdr(...) -m reg` | a value that is not UTF-8 is also tested with each bad sequence replaced |
| `-m found` | whether HAProxy counts an empty header is not verified |
| `{host}` in a header or redirect | lower case, without port or trailing dot; HAProxy copies it as sent |
| `redirect prefix /` | a path starting with `//` is sent back starting with one `/` |
| `return` with no body | anvil's answer carries `Content-Type: text/plain; charset=utf-8` |
| `X-Forwarded-For` or `X-Real-IP` from `%[src]` under a condition | set on every request |
| `set-src` | anvil skips values that are trusted addresses, where HAProxy takes the last; HAProxy before 2.5 keeps it for the connection |
| `replace-header` | a value holding a character outside printable ASCII is left as it is |
| `use-service` with `--service` | the handler's behavior was not compared with the Lua |
| `sc*_http_req_rate`, `stick-table` | the rate window and eviction differ; an IPv6 bind makes a `type ip` table count clients HAProxy did not |
| a `429` after a rate match | anvil adds `Retry-After` |
| `tarpit` | at most `max_tarpit` (1024) requests are held |
| health checks (not `SECURITY:`) | the timeout covers the whole check; anvil sends its own `User-Agent` and `Connection`, and HTTP/1.1 with a Host where HAProxy may not; a TLS check sends SNI; failed connects also mark a server down |
| `http-check expect rstatus` | the codes are those the regex matches as PCRE reads it; a regex also matching codes outside 100 to 599 fails anvil's check where HAProxy's passes |
| `timeout server` | anvil bounds sending the request and waiting for the response head as one span, then each pause between body chunks, so it can cut a slow but steady exchange |
| `ssl verify none` | the certificate is not verified, as in HAProxy; without `sni`, anvil sends the request Host as SNI where HAProxy sends none |
| `ca-file` | anvil trusts the system roots as well |
| `backup` on a server with no `check` in the backend | HAProxy never leaves a server that has no check, so it would not use the backup; anvil moves to it after 3 failed connects and returns after 10 seconds |
| hostname servers, other `balance` | resolved per connection; round-robin |
| global `maxconn`, `user` | excess connections are closed, not queued; the user is not applied |
| server `maxconn` | one upstream-wide limit, the sum, at most 100000; past it anvil answers at once (503 `upstream_overload` from the adaptive limit under it, 502 `upstream_limit` past the connections) where HAProxy queues; idle pooled connections count; when only some servers have one, anvil's default limit applies |
| `lua-load` no rule calls | the script is not run |
| `tune.ssl.cachesize 0`, `tune.ssl.lifetime` | anvil caches the last 256 TLS sessions and resumes them with no time limit |
| `tune.ssl.ocsp-update.*` | anvil staples no OCSP responses |
| `ssl-default-bind-*` | a TLS 1.3-only setting: anvil also accepts TLS 1.2; a cipher, curve or signature list: anvil offers its own |

`src` patterns are exact: for each IPv4 pattern the output also lists the `2002:` and `::` IPv6
forms HAProxy matches, and an IPv6 pattern covering the IPv4-mapped range also lists `0.0.0.0/0`.
The expansion assumes HAProxy treats any address in `2002:<v4>::/48` as 6to4 carrying `<v4>`,
whatever its remaining bits (the manual writes `2002:IPV4::`).

### Notes, certificates and files

Differences that come from anvil itself, whatever the config says, are printed as notes at every
run and repeated at the top of `anvil.toml`: its own forwarding headers, allowed methods, body and
header limits, upstream timeouts and empty bodies on generated answers (see the rest of this
document). A TLS bind without `alpn` also gets its own note, since anvil offers HTTP/2 there. Notes
do not change the exit code.

TLS listeners read `anvil-store/certs`, relative to the directory anvil is started in. Fill it with
`anvil import certbot <letsencrypt dir> --store anvil-store` (see above). The converter reads and
copies no certificate or key and never adds `[acme]`.

Files and secrets:

- Map and list files are resolved against the config's directory. A path that is absolute or leads
  outside it (symlinks included) is listed, not copied.
- The output directory may not be the config's own. Only files the converter wrote earlier are
  overwritten; any other file or a symlink at a destination stops the run. Files are created with
  mode 600: `anvil.toml` holds any header values the HAProxy config held, so keep it as private.
  Files from an earlier run that this run does not write stay behind.
- `unsupported.txt` and the printed report replace credentials with `<redacted>` (a best effort
  by name: authorization, cookie, key, token, secret, password and similar). Look before sharing.

## Templates

Templates (header values, redirect locations, `set_var` values) take these placeholders:
`{host}`, `{path}`, `{query}`, `{uri}`, `{src_ip}` and `{method}`; the README's Templates
section describes each. `{uri}` is the raw path, then `?` and the raw query when the request
target had a `?` (`/a?` stays `/a?`), so `https://{host}{uri}` is the usual stand-in for
HAProxy's `redirect scheme https`; unlike HAProxy, `{host}` is lowercased and drops the port.

## Path and header matching

A `path` matcher (exact, `prefix` or `regex`) compares the path percent-decoded once, with
dot segments refused and runs of `/` merged. The path sent upstream is the one the client sent.

### Paths with `;` parameters

Tomcat and Spring drop the `;` parameters of every segment before routing: `/manager;x/html`
reaches `/manager/html`. A rule that reads only the path as received would let
`/manager/html;.css` slip past a deny on `/manager/` that excepts `.css` files, or
`/;x/api/foo` slip past `not = { path = { prefix = "/api/" } }`.

This handling targets Java servers (Tomcat, Jetty, Spring). Other path tricks are not stripped:
ASP.NET's cookieless session segments such as `/(S(abc))/admin` reach `/admin` there, so in
front of an ASP.NET backend add a rule that refuses them, for example
`match = { path = { regex = '^/\([A-Z]\(' } }` with `then = [{ deny = 400 }]`.

So when the decoded path holds a `;`, anvil builds a second view of it: every segment with its
`;` parameters removed, then runs of `/` merged again. Each rule whose `match` contains a path
matcher (at any depth, under `not`, `any` or `all`) is then evaluated twice, once on each view,
with everything else the same:

- The two answers agree: that answer is used, and the walk goes on as usual.
- They differ: the request is refused with **400** before that rule's actions run. The access
  log line has outcome `deny`, status 400 and term `ambiguous_path`, and `anvil explain`
  names the rule ("ambiguous path parameters").

Rules are evaluated in order, so only rules reached before the request's outcome is decided can
refuse it. A path without `;`, and a rule without a path matcher, is evaluated once. A `rate`
matcher in a rule evaluated twice counts the request once.

| Request path | Views |
|---|---|
| `/manager;x/html` | `/manager;x/html`, `/manager/html` |
| `/actuator/env;` | `/actuator/env;`, `/actuator/env` |
| `/a;/b`, `/a;x;y/b` | as sent, then `/a/b` |
| `/a/;x/b` | `/a/;x/b`, `/a/b` (the emptied segment is merged away) |
| `/a%3Bx/b`, `/a%3bx/b` | none: refused with 400 before any rule runs (see below) |
| `/a/b` | `/a/b` only |

What that means in practice:

- `/app/page;jsessionid=1` under `path = { prefix = "/app/" }` matches on both views and is
  routed as usual. A `;` that comes after the end of a prefix never changes that rule's answer.
- `/x;jsessionid=1` under an exact `path = "/x"` gets **400**: the path as received is not
  `/x`, the stripped one is. The same goes for a prefix that ends at the parameter (`/api;x/`
  under `prefix = "/api/"`) and for a regex anchored at the end (`\.css$` with
  `/admin/a;.css` versus `/admin/a`). A site that puts session ids in the path should match
  such paths with a prefix, or with a regex that allows `(;[^/]*)?` where the parameter goes.
- The 400 applies whatever the backend, also one that does not strip parameters and so would
  not have read the two paths differently. A refused request is never sent upstream.

An encoded `;` (`%3B` or `%3b`) anywhere in the path is refused with 400 (log term
`bad_request`) before any rule runs, as an encoded `/` (`%2F`) and an encoded `\` (`%5C`) are.
Tomcat, Spring and Jetty cut the `;` parameters from the raw segments and decode afterwards, so
`%3B` stays in the segment name there; were anvil to decode it first, the two would route a path
that mixes both spellings differently (`/admin;a/public%3Bx/secret` is `/admin/public;x/secret`
to Tomcat, but would be `/admin/public/secret` once cut after decoding). Refusing it keeps the
stripped view exactly what those servers route. Spring Security's `StrictHttpFirewall` refuses it
too. The cost: an application that puts an encoded `;` in a path segment gets 400. A `%3B` in the
query string is not affected, and a path matcher value in the config cannot hold one either
(`bad path ...: path contains an encoded semicolon`).

### Variables set from `{path}`

The `{path}` placeholder is the raw request path, exactly as the client sent it, not the path
that `path` matchers read. `{uri}` starts with that same raw path, so all of this applies to
it too. A `var` set from it is compared as written: with
`set_var = { name = "p", value = "{path}" }`, the check `var = { name = "p", equals = "/admin" }`
misses `/admin;x`, `/%61dmin` and `//admin`, which a backend routes to `/admin`. Never feed an
access-control `var` check from `{path}`; use a `path` matcher, which reads the decoded path with
`/` runs merged and with `;` parameters handled as above. A stick table keyed on such a var
counts each spelling of a path apart, so a limit on `/login` can be spread over `/login;a`,
`/login;b` and so on; key it on `src_ip` or a header instead. `anvil validate` warns for each
rule that checks such a var and denies, tarpits, redirects, responds, answers with a handler,
gates payment or asks `forward_auth`, and for each stick table keyed on one.

### Header values

A `header` matcher tests every value of the header as bytes, so a value holding bytes that are
not UTF-8 is still tested. `exact` compares every byte, with case. `contains` and
`contains_any` ignore ASCII case only; other bytes compare as they are. `regex` runs on the
bytes with the usual syntax and Unicode mode on, so on a UTF-8 value it matches exactly as on
text. A value that is not UTF-8 is tested twice, and the regex holds when either matches: once
as bytes, and once with each invalid byte replaced by U+FFFD. That way `.`, `[^}]`, `\S` and
`\D` step over an invalid byte as they would over any other character, and
`jndi:ldap://a\xff}` still matches `\$\{jndi:.*\}` (under `not`, the rule holds only when
neither test matches). A regex can still name a raw byte with `(?-u:\xff)`.

A response `replace_header` works on text only: a value from the upstream with any byte outside
visible ASCII (a byte that is not UTF-8, but also UTF-8 text such as `é`) is kept unchanged,
with a warning that names the header. A `header` matcher reads request headers only, so this
does not affect matching.

## Upstreams

```toml
[upstreams.api]
servers = ["10.0.0.5:8443", "10.0.0.6:8443"]
max_connections = 512                # default max(1024, 4 x the live limit)
adaptive_limit = true                # default true

[upstreams.api.tls]                  # absent means cleartext HTTP/1.1
verify = true                        # default true
sni = "host"                         # default "host"; or a fixed DNS name
ca_file = "/etc/anvil/internal-ca.pem"

[upstreams.api.health]
path = "/healthz"                    # required unless kind = "tcp"
host = "api.internal"
```

The address anvil connects to comes only from `servers`, never from the request's Host,
the SNI or a header.

### Hostname servers and dns_ttl

A server is written `"host:port"` or as a table:

```toml
[upstreams.api]
servers = [
  { addr = "api.internal:8443", dns_ttl = "30s" },
  "10.0.0.6:8443",
]
```

Without `dns_ttl`, a hostname is resolved by the operating system on every new connection
and health check, and every address of the answer is tried. With `dns_ttl`:

- Anvil looks the host up in the background every `dns_ttl` and keeps the result. The value
  is clamped to 5s through 1h (a `d` unit is accepted, and clamps like any large value). It is
  refused on an IP address, including forms such as `127.1`.
- One lookup serves every server naming that host, in any upstream and on any port; letter
  case and a trailing dot do not matter. Servers that set `dns_ttl` for one host must set the
  same value (after clamping); the others inherit it. A name is looked up with the trailing
  dot only when every server writes it.
- Only the first address of the answer is used, in the order the system resolver returns
  them, which also decides between IPv4 and IPv6 (`localhost` may give `::1` first, so a
  server listening only on `127.0.0.1` is then not reached). There is no fallback to the
  other addresses, and a resolver that rotates the order changes the address, and replaces
  the server's connections, at each refresh.
- When the address changes, new requests go over new connections to it. Idle pooled
  connections to the old address are closed at the server's next request (otherwise after
  90s, and until then they count against the upstream's `max_connections`); requests and
  tunnels in progress finish on the old one. The server's health, passive failures
  included, carries over to the new address.
- A failed lookup (an error, an empty answer, or none within 5s) keeps the last address,
  logs one warning until a lookup succeeds again, and is retried every 5s. Once the last
  success is 4 times `dns_ttl` old (and lookups have failed for at least one `dns_ttl`),
  the server is down until one succeeds. `show-server` reports it as `down`.
- At startup and on reload anvil waits at most 5s for the first lookup of new hosts, all at
  once (during a binary upgrade, at most half of `upgrade_timeout`). A host that has not
  resolved does not stop the start or the reload: its servers are down until it does.
- A reload keeps a host's address, failure state and refresh task while any running
  configuration names it, and applies a changed `dns_ttl`. A binary upgrade starts afresh,
  so a host that cannot be resolved at that moment is down in the new process even though
  the old one still had its address.
- Health checks connect to the same address as requests. The Host header, SNI and
  certificate verification use the configured names, never the address.
- `validate` and `explain` look nothing up.

### Backup servers

A server marked `backup` takes requests only when no other server can:

```toml
[upstreams.api]
servers = [
  "10.0.0.5:8443",
  "10.0.0.6:8443",
  { addr = "10.0.0.9:8443", backup = true },
]
all_backups = false                  # default false
```

`backup = true` goes in the table form of a server, next to `addr` and `dns_ttl`. `all_backups`
is a key of the upstream. The rule:

- While any normal server is usable, requests go round-robin over the usable normal servers,
  and no backup gets one.
- When no normal server is usable, a request goes to the first usable backup in the order
  `servers` lists them. With `all_backups = true` it goes round-robin over the usable backups
  instead.
- As soon as one normal server is usable again, requests go back to the normal servers. There
  is no delay and no sticking to the backup.
- When no server at all is usable, the client gets an immediate 503 and the log term is
  `no_server`.

An upstream needs at least one server that is not a backup, and `all_backups` needs at least one
backup; `anvil validate` refuses a config that breaks either one.

Active checks run against backups all the time, not only while they are in use, so a backup that
has gone down is already marked down when it is needed.

The limits are per upstream, not per tier: `max_connections`, the per-client share and the
[adaptive limit](#adaptive-upstream-limit) count requests and connections to normal servers and
backups together. A backup does not add capacity, so a backup that is smaller than the normal
servers can be sent more than it handles. The adaptive limit also keeps one latency baseline per
upstream, learned from whichever servers have been answering. If a backup is much slower than the
normal servers, a failover can read as overload: clients get 503 `upstream_overload` until the
limit has learned the backup's latency. The return can do the same the other way: a limit cut
down while the slow backup served can refuse requests the normal servers could take, until it has
grown back. For such an upstream, set `adaptive_limit = false`.

A server is usable when its admin state (see [Per-server drain](#per-server-drain)) is `up`,
its health says `up`, and, for a hostname server whose host has `dns_ttl` (its own, or set by
another server entry for the same host), that host has a current address (see
[Hostname servers and dns_ttl](#hostname-servers-and-dns_ttl)). Health comes from the active
check when the upstream has a `health` table, and from passive marking either way (see
[Health checks](#health-checks)).

**Without a `[health]` table, anvil learns that a normal server is gone only from requests.**
Three consecutive failed connects mark it down for 10 seconds. Each time the 10 seconds end, the
dead server is tried again: at least 3 requests, and every request given to it until the third
connect fails or times out (up to `connect_timeout` each), fail with no retry elsewhere. They get
a 502 (`upstream_connect`), as long as the upstream's `timeout` is longer than its
`connect_timeout`. With a `timeout` that is not longer, a connect that hangs can end in a 504
(`upstream_timeout`) instead, and that connect does not count toward marking the server down:
a server that hangs is then never marked down, and the backups never take over. Keep `timeout`
longer than `connect_timeout`. (For a [`forward_auth`](#sizing-the-auth-upstream) upstream,
anvil sees to this itself.) The other requests go to the other usable normal servers, or to
the backups when no normal server is usable. Configure `[health]` on any upstream that has a
backup.

To see which tier is serving, `show-upstreams` has `on_backups` for each upstream and
`show-server` has `role` (`normal` or `backup`) for each server (see
[Commands](#commands)). Two warnings are logged, together at most one line a second per upstream:

```text
upstream "api": no normal server is usable, using backup servers
upstream "api": a normal server is usable again, backup servers idle
```

An upstream is on its backups from the first request given to a backup server until a normal
server that is still usable answers a request. A request given to a normal server that fails (a
connect error or a timeout) does not take it off them, so a dead normal server tried again every
10 seconds does not log a return. Neither does the answer to a request that was already in flight
to a normal server when it was drained or marked down. The state is observed by requests, not
polled: an upstream that gets no requests keeps the value it had. The request that causes a
change logs it after its upstream call returns. A change held back by the one-second limit is
logged by the first request to that upstream, once the second has passed, that is not refused by
the client share or the adaptive limit. A request refused before a server is chosen (every
server down, or refused by the client share or the adaptive limit) changes nothing. A reload
keeps the state (one that leaves the upstream without backups clears it); after a binary upgrade
the new process starts as not on its backups, and logs the move again with the first request it
gives to a backup.

Backup servers are about which server of one upstream takes a request. Moving the public
address between anvil hosts is a different problem, and this does not do it.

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
  has an HTTP `health` check: a check has no request Host to name the server by, so set
  `health.host` to a name on the certificate. The config is refused without it. A
  `kind = "tcp"` check cannot have `host`, so on such an upstream it is refused; set
  `tls.sni` to a name on the certificate instead.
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
to 100000. Unset, it is `max(1024, 4 x the live limit)` (see
[Adaptive upstream limit](#adaptive-upstream-limit)), so never below 1024; with
`adaptive_limit = false` (the default for a [`forward_auth`](#forward_auth) upstream) it is
1024. A set value is also the ceiling of the live limit. Since
every request in flight holds its own connection, a busy upstream then usually reaches the
live limit first and answers 503 `upstream_overload`; 502 `upstream_limit` still comes when
idle pooled connections or open tunnels fill the cap, since neither is in flight. A reload keeps the count (by upstream name): connections still open
from before it, tunnels included, count against the new limit. Old idle ones count too, so
on a tight cap a reload can cause `upstream_limit` 502s for up to 90s. The count passes
from one running config to the next only: an upstream removed by one reload and added back
by a later one starts at 0. Past the cap a new connection fails at once with 502
(`upstream_limit`; 503 for a `forward_auth` question) instead of queueing. A
[`forward_auth`](#forward_auth) upstream's connections are counted apart, so for up to 90s
after a reload that changes an upstream's role under one name (longer while old requests still
run), up to twice the cap can be open. Idle pooled connections are closed after 90s,
with at most 32 idle per pool key.

### max_requests_per_client

The most requests one client address may have in flight to one upstream. From 1 to that
upstream's `max_connections` (1024 when unset). A set value is fixed. Unset, it is an eighth
of the live limit, at least 1, read again on every request, so it moves with the limit: the
limit starts at 64, so the share is 8 at first. With `adaptive_limit = false` it is an eighth
of the connection cap: 128 at the default. That is the default for a
[`forward_auth`](#forward_auth) upstream. A value equal to `max_connections` turns the
share off.

- Every proxied request, over HTTP/1 and HTTP/2, takes a slot for its client before anything is
  dialed. The slot is held until the response body ends. For an upgrade (WebSocket) it is held
  for the life of the tunnel.
- A request over the share gets 503 with log term `upstream_client_limit`, no `Retry-After`, and
  nothing is dialed. `upstream_limit` (502, the upstream's whole `max_connections` reached) is
  unchanged.
- The client is the address after `set_real_ip`. An IPv6 client is its /64, and an IPv4-mapped
  address counts as its IPv4 form.
- A request from a peer inside a `[trusted_proxies]` list takes no slot only when the list's
  header is absent: that proxy named no client. When `set_real_ip` used the header, the request
  is counted as that client. When the header is present but gives no address (its last entry
  is not one), `set_real_ip` keeps the peer's address and the request takes a slot of the
  peer's address, so all such requests from one proxy share one pool. The access log line has
  `real_ip_unusable` whenever reading stopped at an entry that is not an address.
- Each proxy must overwrite the header with the address it saw, or append that address to it.
  A proxy that passes a client-supplied value through unchanged lets a client choose its own
  key: it can rotate the value to dodge the share, or name another address to fill that
  address's share. The same holds for a client at an address in the trusted list, which is
  skipped as a proxy: list the proxies only.
- Over HTTP/2, the per-address (IPv6 /64) request concurrency is otherwise `max_connections_per_ip` times
  100 streams, so without this share one address could hold an upstream's whole `max_connections`.
- On HTTP/1, a refused request that sent `Expect: 100-continue` receives the 100 before the 503,
  so it may start sending its body first.
- A reload keeps the live counts (by upstream name). A lowered value refuses new requests until
  the client is back under it; nothing in flight is cut. The counts pass from one running
  config to the next only: an upstream removed by one reload and added back by a later one
  starts at 0.
- Browsers: the share counts requests in flight, and one browser is one address. Over HTTP/2 a
  page load can send dozens of requests at once, over HTTP/1 about 6 connections per host. A
  default share below 16 (a live limit below 128, which includes the start limit of 64, or
  with `adaptive_limit = false` a `max_connections` below 128) can return 503 on ordinary page
  loads. On an upstream that serves browsers, set `max_requests_per_client` explicitly, for
  example 32 or more.
- Single callers: one caller that is not a trusted proxy (a health checker, a NAT gateway or
  a single internal service) is refused above the default share, 8 while the live limit is at
  its start of 64. Raise `max_requests_per_client` for that upstream, or list the caller under
  `[trusted_proxies]`.

What remains: with the default share, about eight client addresses (the limit over the share)
can still fill an upstream between them. A `conn_cur` or rate rule narrows that. There is no
minimum read rate for responses, so a few clients reading slowly can still hold their slots.

### Adaptive upstream limit

Each upstream has a live limit on its requests in flight, learned from how fast it answers
and checked on every request. When the upstream starts to queue (its answers get slower
because anvil sends more than it can work on at once), anvil sends less; while it keeps up,
anvil lets more through. Under overload, the requests let through are answered near the
upstream's normal latency, and the rest are refused at once instead of waiting in its queue.
It is on by default. There is one limit per `[upstreams.*]`, shared by its servers, so one
slow server pulls the shared latency up.

What is counted:

- A request is in flight from its admission to its response head, or to its failure. The
  response body is not counted: downloads, event streams and long responses are paced by the
  client, not by the upstream's queue.
- A request on a pooled connection counts the same as one on a new connection. Over HTTP/2
  each stream is one request. A WebSocket or other upgrade counts until its 101 arrives (its
  connection and client slot stay held for the tunnel, as before).
- Order per request: the client share ([`max_requests_per_client`](#max_requests_per_client)),
  then the live limit, then the dial ([`max_connections`](#max_connections)).

What a refusal looks like:

- 503 at once, log term `upstream_overload`, no `Retry-After`. Nothing is dialed and nothing
  is sent upstream; there is no queue. On HTTP/1, a refused request that sent
  `Expect: 100-continue` has already received its 100.
- While it refuses, anvil logs a warning at most once a second per upstream:
  `upstream <name>: requests refused: <n> since the last report (overload)`. The count since
  the last line is logged with the next refusal, so the tail of a burst appears only at the
  next overload refusal. `refused_overload` in `show-upstreams` is always current.

What the limit learns from:

- **Samples.** A sample is the time from the request being ready on an upstream connection to
  its response head, measured in microseconds, so an upstream that answers in well under a
  millisecond is measured too. A request with a body is timed from the last frame of the body,
  so a client's upload time is not counted; an answer that arrives while the client is still
  sending its body gives no sample. Dial time must not be in a sample: when a connection to
  the upstream is being dialed, every request in flight to it at the start or the end of that
  dial gives no sample. Under load almost every request reuses a pooled connection, but while
  the pool grows (a cold start, or a burst) few samples come.
- **Overload signals.** An answer with status 503 from the upstream, or anvil's own
  `upstream_timeout`. A dial does not cancel a signal. A timeout while the client is still
  sending its request body is not a signal: that time is the client's.
- **Neither.** A 429 from the upstream (it is about one client, so one client's 429s must not
  lower the limit for everyone; an upstream that sheds load with 429 is limited by its latency
  alone), any other 5xx, `upstream_connect`, `upstream_abort`, `no_server`, a client that goes
  away, and a 101 say nothing about queueing. Connect failures are left to health checking, so
  an outage does not cut the limit.

The rule:

- **Windows.** Samples are gathered in windows. A window closes at the first answer after it
  is at least `max(100 ms, 2 x the previous window's p50)` old (at most 10 s) and holds 50
  samples or one overload signal. A window that reaches `max(1 s, 2 x that minimum age)`
  without them is dropped; if requests were refused for the limit during it, the limit grows
  by `sqrt(limit)` (demand was above the limit and nothing showed queueing), otherwise nothing
  changes. A dropped window never doubles the limit, even in slow start. The first window
  after a start only sizes the next.
- **Clean window** (its peak in flight stayed under half the limit) with samples: its p50
  becomes a baseline candidate and the limit holds, even if the window also saw an overload
  signal.
- **Baseline:** the median of the candidates from the last 30 s. With none at all (a start, or
  after a probe that ran out of time), the first loaded window's p50 stands in, and ages out
  like the others.
- **Overload signal** in any other window (one that was not clean, or that closed on a signal
  before it had samples): the limit times 0.9.
- **Loaded window** otherwise: `g = clamp(1.5 x baseline / p50, 0.5, 1.0)` and
  `new = limit x g + sqrt(limit)`. Below the limit, it is a cut, smoothed to
  `0.8 x limit + 0.2 x new` (at most 10% a window). Otherwise the limit becomes `new`, and
  until the first cut since the start at least twice the limit (slow start). Slow start
  doubles only on a closed window; a dropped window neither doubles the limit nor ends slow
  start.
- **Bounds:** at least 8 and at most `max(64, 2 x the peak in flight of the last 60 s)`, so idle
  time cannot inflate it; at most `max_connections` when that is set.
- **Probe.** When the baseline may be stale, the limit is halved (at least 8) until a window
  stays at or under it. That window's p50 replaces every candidate and the old limit returns.
  At `max(2 s, 4 x the last p50)` the probe ends without learning, and the next loaded
  window's p50 becomes a provisional candidate, so such a probe repeats at most once per 30 s.
  A probe starts after 10
  windows in a row that were cuts or ran above 1.5 x the baseline (the latter stop counting
  once a probe has re-measured a baseline within 1.5 x the one it replaced, until the next
  clean window), after 5 windows at the floor, or when a loaded window finds every candidate
  aged out. Steady traffic keeps producing clean windows, so it rarely probes.
- **Start:** 64, with slow start. A start in front of an upstream that needs many more
  requests in flight refuses some requests in its first seconds while it grows: the pool is
  still dialing then, so few samples come, and the limit grows from windows dropped with
  refusals. A cold start into an overloaded upstream can overshoot briefly before the first
  cut: in the simulation (a 200 ms upstream with 50 workers at 150% load) the limit rose from
  64 to about 140 before it was cut back to about 70 to 90.

These numbers (1.5 x, 50 samples, 30 s, 10 windows, the floor of 8, the start of 64) are
starting points from a simulation of an upstream as a simple queue, not from production. A
real upstream is not such a queue, and an upstream whose request costs vary widely can make
the median misleading. If an upstream gets `upstream_overload` refusals it should not, turn
the limit off for it:

```toml
[upstreams.reports]
servers = ["192.0.2.10:8080"]
adaptive_limit = false   # no live limit: max_connections (default 1024) and the client share apply
```

With `adaptive_limit = false` nothing is refused for latency, the connection cap is
`max_connections` or 1024, and an unset client share is an eighth of the cap (128 at 1024),
as in 0.5.0. A [`forward_auth`](#forward_auth) upstream has `adaptive_limit = false` unless it
sets `true` ([why](#sizing-the-auth-upstream)).

Reading `show-upstreams` (`anvil admin show-upstreams`), one entry per upstream:

- `limit`: the live limit now (with `adaptive_limit = false`, the connection cap).
  `in_flight`: requests admitted and not yet answered.
- `connections`, `connection_cap` (in effect), `max_connections` (as set, or null),
  `client_share` (in effect: the set value, or the default from the limit).
- `baseline_ms`: the normal latency the limit compares against; `last_p50_ms`: the median of
  the last closed window. Both are in milliseconds with a fraction (0.4 for 400 microseconds).
  Null until learned.
- `state`: `warmup` (no window closed yet; also stays so with `adaptive_limit = false`),
  `slow_start`, `steady` or `probing`.
- `refused_overload` (503 `upstream_overload`), `refused_client` (503
  `upstream_client_limit`), `refused_connections` (502 `upstream_limit`), `overload_signals`
  and `probes`: counts since the upstream was first loaded.

`in_flight` at `limit` with `refused_overload` rising and `last_p50_ms` well above
`baseline_ms` means the upstream is queueing and anvil is shedding load for it. A `limit` that
keeps falling while `last_p50_ms` stays near `baseline_ms` is worth a look, and
`adaptive_limit = false` is the escape hatch.

A reload and a `reload-map` keep each upstream's limit, baseline, current window, peaks and
counters by upstream name; this config's `max_connections` and `adaptive_limit` apply from
then on. An upstream removed by one reload and added back by a later one starts fresh.

### Health checks

An upstream with a `health` table is checked actively, per server. Options:

| Option | Default |
|---|---|
| `kind` | `"http"`: send a request and match its status. `"tcp"`: a connect within `timeout` passes, plus the TLS handshake (verified as traffic is) when the upstream has `tls`; no request is sent |
| `path` | required for `kind = "http"`, origin-form such as `/healthz` |
| `interval` | `5s` |
| `timeout` | `2s` (one check, connect to status line; for `tcp`: connect plus TLS handshake; less than `interval`) |
| `method` | `"GET"` |
| `host` | the server address. Always the probe's Host header. The probe's SNI is `host` only when `tls.sni = "host"`; with a fixed `tls.sni` the probe sends that name, as traffic does |
| `headers` | none; a table of extra request headers, sent after anvil's own (`Host`, `User-Agent`, `Accept: */*`, `Connection`) in byte order of the names (upper case before lower case). A configured `Accept` (any case) replaces anvil's `Accept: */*`. Values are never logged, printed or shown in an error |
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
letters only; `host` a host name or IP address with an optional port; at most 16
`headers`, each name an HTTP token of at most 256 bytes and not `Host` (use `host`),
`Connection`, `Content-Length`, `Transfer-Encoding`, `Upgrade`, `TE`, `User-Agent` or
`Expect` (case ignored, and no name twice), each value visible ASCII or spaces (no CR, LF, NUL or tab) of at
most 1024 bytes; at most 1000 servers per upstream; `max_connections` from 1 to 100000.

```toml
[upstreams.api.health]
path = "/status"
host = "api.internal"
headers = { "X-Health-Token" = "example-token", "Accept-Language" = "en" }

[upstreams.db_proxy.health]
kind = "tcp"                         # a service that does not speak HTTP
interval = "5s"
timeout = "1s"
```

`kind = "tcp"` takes only `interval`, `timeout`, `rise` and `fall`: `path`, `method`, `host`,
`headers` and `expect_status` are refused with it. On a `tls` upstream with `verify = true`
and `sni = "host"` it is refused too, because the handshake would have no name to check the
certificate against; set `tls.sni` to a name on the certificate.

### Round-robin

Servers are chosen round-robin per request, skipping down servers; backup servers are skipped
too while any normal server is usable (see [Backup servers](#backup-servers)). Pool keys are per
(SNI, server), so a pooled connection is reused only for its own server and name.

## Reloading (SIGHUP)

On Unix, `kill -HUP <pid>` makes anvil reload the config file it was started with and the
certificate store. Stderr says `anvil: reloaded` followed by one line per listener added or
closed, or `anvil: reload failed, keeping the running config` followed by every error.
`anvil reload` runs the same reload and returns the result to the caller (see
[Reload: SIGHUP and `anvil reload`](#reload-sighup-and-anvil-reload)).

- **Swapped:** sites, rules, maps and lists, [handlers](#handlers-and-click_redirect), the
  [ASN database](#asn-blocking) (read again, with an empty cache), upstreams (with fresh
  health state: the old health checks stop and new ones start, servers start up;
  `set-server` states and [`dns_ttl` addresses](#hostname-servers-and-dns_ttl) are kept),
  listeners, and the certificate store with its default certificate. Which
  [site log file](#per-site-access-log-files) each site writes to: new files are opened, removed
  ones are let go, and one already open is not reopened.
- **A broken certificate directory keeps its certificate.** A directory that loaded before
  and now fails (a certbot renewal caught half way through its per-file links, a key left
  group-readable, a chain half written, only one of the two files removed) keeps serving
  the certificate loaded from it before, for the same names, until a reload finds it fixed
  and loads the new one. Each such directory is logged at error level with the directory
  and the reason (never key material) and listed in the reload's `diagnostics` as
  `error: certificate directory <dir>: <reason>; keeping the certificate loaded from it
  before`. A directory that never loaded (a new one) has nothing to keep: it is left out,
  its names get the default certificate, and it is reported the same way without the
  `keeping` part. The old certificate is not kept either when certificates loaded by the
  same reload (unexpired ones, from other directories) cover all of its names: otherwise
  its later expiry would win over them (see [The store](#the-store)), so the new home of a
  name would stay hidden behind a broken directory.
- **Removing a certificate stops serving it.** A directory that is removed is dropped, and
  so is one where, following links, neither `fullchain.pem` nor `privkey.pem` is found any
  more (both missing, or both links leading nowhere, as after shredding the archive files a
  certbot directory links to); the second is reported as an error without the `keeping`
  part. So to stop serving a certificate (a leaked key, say), remove its directory, or both
  files, and reload: its names get the default certificate. Removing or breaking only one
  of the two files keeps the old certificate served, as above. Only "not found" drops a
  directory: one anvil cannot read (a directory reset to mode 700 under another owner,
  permission denied, an I/O error) keeps its certificate, so a package upgrade that tightens
  `/etc/letsencrypt/live` does not drop every certificate at the next reload.
- **Stray entries are warnings.** A file in `cert_dir` (a README) or an entry whose name
  starts with a dot (`.DS_Store`) is not a certificate: it is logged at warn level and
  listed as `warning: ...`, as at startup. A name that loaded before is never stray: a
  certificate directory replaced by a regular file (or a link to one) is a broken
  certificate directory, so it keeps its certificate and is reported as an `error:` line
  (`anvil reload` exits 3), as above. Remove the entry to stop serving it. A directory whose name starts with a dot is
  skipped without being read, whatever it holds, so renaming a certificate directory to a
  dot name (`b` to `.b.disabled`) and reloading disables it: the old name is gone, so its
  certificate is dropped. Renaming it back and reloading serves it again.
- **The default certificate has no fallback.** The `default_cert` failing to load (broken,
  or holding neither file) fails the whole reload, whether or not it loaded before; the
  running config and every certificate stay. Only a reload of the same `cert_dir` (or
  `[acme] store`) keeps anything: a reload that moves `cert_dir` keeps nothing from the old
  directory. Startup has nothing loaded before, so it skips a failing directory as
  described in [Running anvil](#running-anvil), and so does a
  [binary upgrade](#binary-upgrade): the new process loads the store as a startup does. When
  the running anvil loads its store again by itself (after an ACME write), a failing
  directory keeps its certificate as on a reload.
- **Refused:** a change to `[global.limits]`, `[global] admin_socket` or `admin_group`,
  `[acme]`, or `[peers]` other than its `nodes` (these take a restart or a [binary upgrade](#binary-upgrade)); a first TLS
  listener when anvil started without one; another log directory, or a first
  [site log file](#per-site-access-log-files); and any reload once a
  [process drain](#process-drain) has begun. A change to `[global.sandbox]`, and on Linux a
  new port or path outside the [sandbox](#what-a-reload-can-no-longer-do), is refused too.
- **Any error keeps the old config, certificates and listeners**: a config that does not
  load or compile, a refused change, a default certificate that fails to load, or a new
  address that cannot be bound. A failed reload applies nothing.
- **Per request.** A request uses the config that was current when it started, to its end
  (its rules, response ops and upstream timeouts). The next request on a keep-alive
  HTTP/1 connection, or the next stream on an HTTP/2 connection, uses the new config. A
  TLS connection keeps the certificate its handshake chose.
- **Upstream connections during a reload.** The old and new upstream clients coexist
  until the old in-flight requests finish and the old pooled connections close (idle
  ones after at most 90s). They share one count against the upstream's `max_connections`,
  so until then the old connections leave less room for new ones, and the old health
  checks keep running for as long.
  A long response (a big download or a slow stream) keeps the old config and its upstream
  client alive until it finishes. One exception to the shared count: when the reload changes
  whether an upstream is a [`forward_auth`](#forward_auth) upstream, the two roles are counted
  apart, and up to twice the cap can be open for up to 90s (longer while old requests run).

Try it with the loopback demo, using a scratch copy of the config under `/tmp` (no
upstream is needed for `/healthz`):

```sh
cargo build -p anvil
scratch=$(mktemp -d /tmp/anvil-reload-demo.XXXXXX)
cp examples/local-demo/anvil.toml "$scratch/anvil.toml"
target/debug/anvil run "$scratch/anvil.toml" 2>"$scratch/stderr" >/dev/null &
pid=$!
# Wait for the listener line, so the first request has a listener to reach.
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

## Operations

Running anvil day to day: the admin socket, reload, the two kinds of drain, binary upgrade
and systemd. Everything here is Unix only.

### The admin socket

```toml
[global]
admin_socket = "/run/anvil/admin.sock"  # without it there is no admin API
admin_group = "anvil-admin"             # optional: this group may use it too

[global.limits]
drain_cap = "30s"                       # default 30s, 1s to 10m
upgrade_timeout = "30s"                 # default 30s, 1s to 10m
```

There is no TCP admin listener. `anvil run` creates the socket before it accepts connections,
and a socket that cannot be created stops the start. A reload refuses a change to any of these
four settings: it takes a restart or a binary upgrade.

#### Permissions

- The socket is mode 0600, owned by the user anvil runs as. With `admin_group` it is mode
  0660 and given to that group. It is made in a private directory and renamed into place, so
  it is never reachable with a looser mode.
- Whoever can open the socket can run every command except the upgrade handoff, `drain`
  included. For the handoff (which gives away the listening sockets) the running anvil
  accepts only root or its own user, so a group member is refused. The new process in turn
  takes sockets only from root or its own user, so in practice an
  [upgrade](#binary-upgrade) runs as the same user as the running anvil.
- The socket's directory must be owned by root or by the user anvil starts as, and must not
  be writable by group or others. The sticky bit does not excuse it, so `/tmp` itself is
  refused. Every directory above it must be owned by root or that user, and may be group or
  other writable only with the sticky bit. Every symbolic link on the configured path must be
  owned by root or that user. POSIX modes only: ACLs are not read. The check runs at startup.
- `admin_group` members need search (execute) permission on the directories above the socket.
  Mode 0755 does that; do not make the directory group writable.
- anvil does not change user (`[global] user` is accepted and not used; capabilities are
  [dropped](#capabilities-and-the-user)). So starting as root with a socket directory owned by a
  service user is refused: either start anvil as that user, or make the directory root's.
- On Linux with Landlock the directory must also hold nothing else anvil uses and not be a
  shared one: see [The admin socket needs its own directory](#the-admin-socket-needs-its-own-directory).
- `admin_group` must exist on the host and needs `admin_socket`. anvil must be able to give
  the socket to it (as root or as a member of the group), else the start fails with
  `cannot give it to the group`.
- The path must be absolute, name a file, have an existing parent directory and fit a Unix
  socket address, including about ten bytes anvil needs while creating it.
- A socket already at the path: if a process is listening on it, startup fails
  (`another process is listening on it`; a socket that cannot be probed fails too). A stale
  socket is replaced. Anything that is not a socket, a symbolic link included, is refused.
  anvil does not remove the socket file when it exits.

`anvil validate` compiles the same settings, so it **needs the socket's parent directory (and
the group) to exist on the host where it runs**. It does not check the directory's owner or
mode. Under systemd, `RuntimeDirectory=anvil` removes `/run/anvil` when the unit stops, so
validating while the unit is stopped, or on a build machine without the directory, fails with
`has no parent directory: create it first`.

#### Wire format

One connection carries one request and one response: the client writes one JSON object on one
line, ending in a newline; the server writes one JSON object on one line and closes.

```text
{"cmd":"set-server","upstream":"app","addr":"127.0.0.1:9102","state":"drain"}
{"ok":true}
```

A failure is `{"ok":false,"error":"..."}`, with `diagnostics` (a list of strings) for a failed
`reload` or `reload-map`, and `files` for a [`reopen-logs`](#rotation) that did not reopen every
file. Errors never repeat what the client sent. Diagnostics are the texts
`anvil validate` prints and can quote an entry of your own map or list files. Limits, all
fixed: a request line of at most 64 KiB, 5 seconds to send it and 5 seconds to take the
answer, 64 connections at once (one more is closed unanswered). A line without a newline is
refused, never acted on.

`anvil admin <cmd> [--field value ...] [--socket <path>]` builds the request (every field is a
string), prints the response pretty-printed, and exits 0 when `ok` is true, 1 when it is false
or the exchange fails, and 2 on bad arguments. `--socket` defaults to
`/run/anvil/admin.sock`. It waits up to 60 seconds.

#### Commands

| Command | Fields | Does |
|---|---|---|
| `show-config` | none | `config`, `loaded_at`, the counts `validate` prints, `policy_hash`, `drain` (`serving`, `draining`, `drained`), `client_connections`, `upgrade` (`none`, `under_way`, `committed`), `instance` (a random id of the process). |
| `show-certs` | none | The certificate plan (`acme`, `names`, `planned`, `issuable`, `unissuable`) and `certificates`: `name`, `status` (`valid`, `renewing`, `error`), `not_after`, `last_attempt`. |
| `show-maps` | none | `maps` and `lists`: `name`, `file`, `entries`. Never an entry. |
| `show-stick` | none | `tables`: `table`, `size`, `entries`, `evictions`, `totals`, and for a [`shared`](#peers) table `shared`: the counts `resets`, `too_far_ahead`, `origins_full`, `folds` (see [Clocks](#clocks) and [Restart, reload and upgrade](#restart-reload-and-upgrade)). Never a key. |
| `show-peers` | none | This node's `node` name and `incarnation`, and `peers`: `node`, `state` (`up`, `connecting`, `down`), `since_last_message_ms`, `clock_offset_ms`, `queue`, `resyncs`, `tables_agreed`, `tables_refused`, `updates_ignored`, `disconnects`. Node names and numbers only; without `[peers]`, an empty `peers`. See [`show-peers`](#show-peers). |
| `show-server` | none | `servers`: `upstream`, `address`, `role` (`normal` or `backup`), `state` (health: `up` or `down`), `admin_state` (`up`, `down`, `drain`), `open_connections`. |
| `show-upstreams` | none | `upstreams`: `name`, `limit`, `in_flight`, `connections`, `connection_cap`, `max_connections` (or null), `client_share`, `baseline_ms`, `last_p50_ms` (null until learned), `state` (`warmup`, `slow_start`, `steady`, `probing`), `refused_overload`, `refused_client`, `refused_connections`, `overload_signals`, `probes`, `on_backups` (`true` from a request given to a backup server until a normal server that is still usable answers one, see [Backup servers](#backup-servers)). See [Adaptive upstream limit](#adaptive-upstream-limit). |
| `show-capacity` | none | The [admission](#connection-admission) state: `fd_limit`, `fd_reserve`, `sockets_held` (which also counts the log directory and each open [site log file](#per-site-access-log-files)), `memory_source` (`cgroup`, `host` or `none`), `memory_limit`, `memory_available`, `memory_sample_age_ms`, `memory_samples`, the refusal counters `refused_ceiling`, `refused_descriptors`, `refused_memory`, and `max_connections` (the ceiling, or null when unset). A number that does not apply, such as memory on macOS, is null. |
| `reload` | none | The same reload as SIGHUP. Answers `diagnostics` (warnings, and an `error:` line per certificate directory that failed to load) and `listener_changes`. |
| `reload-map` | `map` or `list` | Reads that one file again and swaps only it in. Answers `entries` and `diagnostics` (warnings, such as a `[trusted_proxies]` list made too broad). |
| `renew-cert` | `name` | Asks for a certificate order now. Answers `started`. |
| `set-server` | `upstream`, `addr`, `state` | [Per-server drain](#per-server-drain). `state` is `up`, `down` or `drain`. |
| `drain` | none | Starts the [process drain](#process-drain). The process does not exit. |
| `reopen-logs` | none | Opens every [site log file](#per-site-access-log-files) again, after a rotation. Answers `files` (`file`, `result`: `reopened`, `failed` or `pending`, `error`, `dropped`, `write_errors`); `ok` is false unless every one is `reopened`, and when a reload holds it up. Answers within 10 seconds, 11 if anvil's blocking threads are stuck (see [Rotation](#rotation)); works during a drain. |
| `upgrade-handoff` | none | The [binary upgrade](#binary-upgrade) protocol, spoken by `anvil run --upgrade-from`. `anvil admin` refuses to send it. |

Notes:

- No command clears a stick table or one of its entries, by design. `show-stick` totals are
  cumulative since the table was created (`conn_cur` is the current sum), not rates, and
  `evictions` does not count expiry.
- `renew-cert` takes the certificate name as `show-certs` prints it (its store directory), not
  any name inside the certificate. It skips only the "not due yet" check: backoff, giving up
  and the order limits still apply. It answers `"started":true` once an attempt has begun, or
  `"started":false` after 5 seconds when those hold it back (it starts when they allow). While
  an order for that certificate is running or its write is pending it is refused (`already in
  progress`). It is also refused without `[acme]`, for an unknown name, and before the ACME
  account has loaded.
- `show-certs` status is `renewing` while an order runs, `error` when the last round failed or
  there is no unexpired certificate (a planned one not issued yet included), else `valid`.
  `last_attempt` is null after a restart until the next attempt.
- `reload-map` takes exactly one of `--map <name>` or `--list <name>`. Every other file stays
  as last read, and upstream health, connections and stick tables are untouched. A file that
  does not load or compile keeps the running data.
- `policy_hash` covers the loaded config and data files, not certificates or credential
  files. Do not compare it across anvil versions or config paths.

#### Admin log lines

Each state-changing command (`reload`, `reload-map`, `renew-cert`, `set-server`, `drain`,
`reopen-logs`, `upgrade-handoff`) writes one line to stdout, beside the access log, whether it succeeded or
not. `reload` also counts its diagnostics (warnings on success, errors on failure). No argument
is logged. `show-*` commands, unknown commands and unreadable requests write nothing, and
neither does a SIGHUP reload (it reports on stderr).

```json
{"ts":"2026-11-28T09:28:39.363Z","event":"admin","command":"set-server","outcome":"ok"}
{"ts":"2026-11-28T09:28:39.517Z","event":"admin","command":"reload","outcome":"error","diagnostics":1}
```

### Reload: SIGHUP and `anvil reload`

`kill -HUP <pid>`, `anvil reload [--socket <path>]` and `anvil admin reload` run the same
reload; [Reloading (SIGHUP)](#reloading-sighup) says what it swaps and refuses. The difference
is who hears the result. `anvil reload` prints `reloaded`, each warning and each listener
change on stdout, and each `error:` line (a certificate directory that failed to load,
whose certificate was kept or dropped; the reload still applied) on stderr; or it prints
`reload failed, keeping the running config` and each reason on stderr. Its exit code:

| Exit | Meaning |
| --- | --- |
| 0 | Reloaded cleanly (warnings, such as a stray file in `cert_dir`, do not count). |
| 1 | Nothing was applied: the reload failed, or the admin socket could not be reached. |
| 3 | Reloaded, the new config is running, but at least one `error:` line was printed: a certificate is stale (kept from before) or no longer served. |

Under systemd, `ExecReload=/usr/bin/anvil reload` exiting 3 makes `systemctl reload` fail and
`systemctl status` list the reload process as failed (`status=3`), while the service stays
active and keeps running with the new config. That is the honest signal: the config applied, a certificate needs attention, and
the journal (or the command's stderr) names the directory. Reloads run one at a time. One sent
during an upgrade handoff waits for it, and is refused if the handoff commits. A client that disconnects does not stop its reload.
A reload's warnings, certificate errors and SIGHUP result can be missing from stderr when stderr is stuck or very slow, or anvil exits at that moment.

**Listeners.** A reload binds the new addresses, closes the removed ones and leaves the rest
alone, all or nothing. An address is identified by listener name, `bind` and TLS on or off, so
a rename, a rebind or a TLS toggle is a removal plus an addition. When the address itself is
unchanged the socket is kept, so nothing is refused meanwhile. Reordering listeners or binds
changes nothing. Connections on unchanged listeners are untouched. A removed address refuses
new connections once the reload has answered (but see socket activation under
[systemd](#systemd)). Its existing connections finish their requests in flight under the old
config and then close (HTTP/1 with `Connection: close`, HTTP/2 with GOAWAY); idle ones close at
once, so after a rename clients reconnect.

Limits:

- A new port, or a new port below 1024, may need a restart: see the
  [sandbox](#what-a-reload-can-no-longer-do) (capabilities are dropped on Linux in every mode).
- A new bind that overlaps one being removed without being equal to it (`127.0.0.1:8080` and
  `0.0.0.0:8080`) has to be bound while the old socket is still open. Expect Linux to refuse
  that, with a hint to remove it in one reload and add the new one in the next (a short gap on
  that port). macOS may accept it.
- When anvil started without any TLS listener, adding one takes a restart or an upgrade. It
  is refused, never served in cleartext.

### Draining

Two different things are called drain.

| | Per-server drain | Process drain |
|---|---|---|
| What stops | New requests to one upstream server | anvil accepting connections at all |
| Started by | `set-server --state drain` | `drain`, SIGTERM, Ctrl-C or a committed upgrade |
| Reversible | Yes (`--state up`) | No |
| Cuts requests in flight | Never | Those still running at `drain_cap` |

#### Per-server drain

```sh
anvil admin set-server --upstream app --addr 10.0.0.5:8443 --state drain
anvil admin show-server        # watch open_connections
anvil admin set-server --upstream app --addr 10.0.0.5:8443 --state up
```

- `--addr` is the server exactly as written in the config. There is no weight.
- A server gets new requests only while its `admin_state` is `up` **and** its health is up.
  `set-server --state up` does not override a failing health check.
- `down` and `drain` route identically: no new requests, nothing in flight cut, health checks
  keep running. They differ only in what `show-server` reports, so use them to say why.
- With no server of an upstream eligible, its requests get 503 (`no_server`). With three or
  more servers, the one after a drained server also takes its share.
- `open_connections` includes pooled idle connections, which can stay up to 90 seconds after
  the last request.
- The state survives reloads (until the server leaves the config). Two entries with the same
  address in one upstream share it. **A restart or a binary upgrade resets every server to
  `up`**: set it again afterwards.

#### Process drain

A process drain closes every listening socket (new connections are refused), closes idle
connections and TLS handshakes in progress at once, answers requests in flight with
`Connection: close` (HTTP/2 gets GOAWAY and finishes its streams), releases held tarpit
requests, and cuts what is left after `drain_cap`. An HTTP/1 request cut at the cap writes no
access log line (stderr says how many connections were cut), and an x402 payment being settled
at that moment could settle without its response being delivered. That is also so when the settle
call had already returned: then no access log line and no stderr line records it, only the chain.
The drain waits for a settle
call already sent, at most its 5 s timeout and never past `drain_cap`; see
[A client that leaves](#a-client-that-leaves). (A drain after an upgrade
handoff treats idle connections differently, see [Binary upgrade](#binary-upgrade).)

- **SIGTERM or Ctrl-C** drains, then exits. A second one cuts what is left at once; only a settle
  call already sent is still waited for (at most 5 s).
- **`anvil admin drain`** drains and **does not exit**: the process and the admin socket stay,
  for example ahead of a manual restart. It answers once the listening sockets are closed.
  `show-config` shows `drain` going from `draining` to `drained`, and `client_connections`. A
  second `drain` answers `ok`. Send SIGTERM to exit.
- It is one-way. A reload (command or SIGHUP) and an upgrade are refused afterwards; to serve
  again, restart anvil. `reload-map` and `reopen-logs` still work.
- ACME keeps running on a drained process, but orders that need HTTP-01 or TLS-ALPN-01 cannot
  be validated with the listeners closed.

### Binary upgrade

A new anvil takes the listening sockets over from the running one, which then drains and
exits. The sockets stay open throughout, so there is no gap in accepting. The running anvil
needs an `admin_socket`. Under systemd, read [systemd](#systemd) first.

1. Install the new binary beside the old one and check the config with it:
   `/path/to/new/anvil validate /etc/anvil/anvil.toml`.
2. Start it as the same user the running anvil runs as (as root only if the running one runs
   as root; root cannot upgrade a non-root anvil), **from the same working directory**
   (`cert_dir` and `ca_file` resolve against it):

   ```sh
   /path/to/new/anvil run /etc/anvil/anvil.toml \
     --upgrade-from /run/anvil/admin.sock >>access.jsonl 2>>anvil.stderr &
   ```

   It is an ordinary foreground server: redirect its output and detach it from your shell as
   your host requires. `--upgrade-from` names the **running** anvil's admin socket. A failed
   handoff never falls back to binding what the old process holds.
3. Success: the old process logs an `upgrade-handoff` admin line with outcome `ok`, prints
   `anvil: upgrade handoff committed; draining, then exiting`, finishes its requests (up to
   its `drain_cap`) and exits 0. The new one prints its `anvil: admin socket on` and
   `anvil: listener` lines and `anvil: upgrade complete: serving alone, ACME (if configured)
   runs here`.

What the new process takes and what it does not:

- It loads config, certificates and credentials fresh. So an upgrade (even to the same binary)
  can apply changes a reload refuses, such as `[global.limits]`.
- It builds its own [sandbox](#upgrades) from its config and confines itself before it takes the
  sockets, so an upgrade can add the paths and ports a reload refuses. A new address below 1024
  cannot be bound then (restart instead).
- A handed socket is matched to a configured `bind` by address. A new address is bound fresh,
  a handed address the config no longer binds is closed, and port 0 always gets a new port. A
  new bind that overlaps an old one without being equal to it is bound fresh while the old
  process still holds the port; expect that to fail the upgrade with address in use on Linux.
- **Stick tables start empty**, upstream health starts fresh and every `set-server` state is
  `up` again. A [`shared`](#peers) table starts empty too, and gets the node's counts back from
  the other nodes once its link is up.
- With `[peers]`, the peers listener is not handed over: the new process binds its own on the
  same address and reads the peer certificate, key and CA fresh, and both processes are linked
  to the other nodes until the old one exits. See
  [Restart, reload and upgrade](#restart-reload-and-upgrade), which also says what the new
  process of a higher-named node does without for its first 3 seconds.
- ACME stops in the old process at the handoff and starts in the new one after that.
- The new `admin_socket` path may be the same (the new process takes it over once committed)
  or another one.

While the old process drains after a handoff, it does not close idle HTTP/1 keep-alive
connections under a client: the next request is answered with `Connection: close`, bounded by
`idle_timeout` and `drain_cap`. Connections that had not sent a first request are answered too.

**Failure.** A config or certificate error, a bind that fails, or a refusal ends the new
process with exit 1 and an `error:` line. A config that does not compile fails before the old
process is contacted. Once contacted, the old process logs `upgrade-handoff` with outcome
`error`, prints `anvil: upgrade handoff failed, serving on unchanged: ...` and carries on as
before. The handoff is bounded by `upgrade_timeout` (each side uses its own config's value).
Only one handoff runs at a time.

**Unknown outcome.** If the new process has said it is ready and gets neither a commit nor a
refusal (the connection closed, a timeout), it does not exit, because exiting could leave
nothing serving. It prints `anvil: upgrade outcome unknown (...)` and serves **beside** the old
process, without the admin socket path, the systemd main pid or ACME, while it asks the old
admin socket every 250 ms:

| The old process | The new process |
|---|---|
| has exited | takes everything over |
| says it committed | takes the admin socket and main pid now, ACME once the old process has exited |
| is draining | waits for it to exit, then takes over |
| serves on and did not commit | drains and exits 1 |
| lives but does not answer | keeps serving beside it until you act |

In the last case, decide which one to keep and stop the other. The new process prints nothing
further while it cannot get an answer, and the `upgrade outcome unknown` line names no pid. Find
the old process with `pgrep -fl 'anvil run'` or `ps`: it is the `anvil run` that is not the one
you just started. stderr names the old pid only once the new process has learned that the old one
committed or is draining (`... once it (pid N) has exited`). The old process counts as gone only
when its pid no longer exists, so a zombie, or a pid reused by the same user, also keeps the new
one waiting. If the admin socket cannot be moved into place after a commit, the new process
serves without an admin API (stderr says so); restart it to get it back.

### Connection admission

Every accepted client connection is checked against what the host can hold at that moment. A
connection that fails the check is closed at once, with no response.

- **Descriptors.** anvil counts the sockets it holds: client connections, upstream connections
  (idle pooled ones included), health checks, handler fetches and the x402 facilitator client, and the
  [site log directory and files](#per-site-access-log-files). A
  connection is admitted only when `held + 2 <= fd_limit - reserve`, where `reserve` is
  `max(64, fd_limit / 10)`. The 2 is the client socket and the upstream socket it may open. Not
  counted: ACME, the admin socket, listeners, other files, stdout, and a socket while it is still
  connecting. They fall in the reserve, which is why it exists. A few concurrent accepts can pass
  the check together, so the count can pass the threshold by about the number of accept loops
  running at once on separate workers, and the reserve absorbs that.
- **The open-file limit.** At startup anvil raises its soft open-file limit to the hard limit
  (on macOS an unlimited hard limit is capped at `kern.maxfilesperproc`). If that fails it warns
  and uses the limit in force. The limit is read once, so a later change needs a restart. The hard
  limit is the one that matters: set `LimitNOFILE=` in the unit (see [systemd](#systemd)).
- **Memory (Linux).** A connection is admitted only while available memory is at least
  `max(5% of the limit, 64 MiB)`. Available memory comes from the cgroup v2 level, anvil's own or
  any ancestor's, that has the least headroom among those with a `memory.max` other than `max`:
  `memory.max - (memory.current - inactive_file)`. Only inactive page cache is subtracted, so
  under a cgroup limit active page cache counts as used, although the kernel can reclaim some of
  it. With no limited cgroup, it is `MemAvailable` of `MemTotal` from `/proc/meminfo`. macOS has
  no memory check. An admission decision uses a reading at most 100 ms old, and `memory.max` is
  read again each time, so a `MemoryMax=` changed while anvil runs is seen. A reading is taken
  only when a connection is checked, so the last one, which `show-capacity` shows, can be older
  than 100 ms on an idle host (see `memory_sample_age_ms`). A level limited only after anvil
  started is not seen until a restart. If memory cannot be read at startup, anvil logs one
  warning and the memory check stays off; the descriptor check still runs. If a read fails
  later, the connection is admitted without a memory check, and while reads fail anvil logs
  `memory check: reading failed, admitting without a memory check` at most once a minute. The
  memory check gates admission only: it does not limit what a connection buffers once admitted
  (see [HTTP/2 notes](#http2-notes)).
- **Listen backlog.** anvil asks for 1024. macOS caps it at `kern.ipc.somaxconn` (128 unless
  raised), whatever anvil asks for.
- **`max_connections`.** Optional. Unset means no fixed cap. Set, it is a hard ceiling on open
  client connections, and the live check can still refuse below it. It takes a restart to change.
  When the open-file limit cannot reach it anvil warns at startup:
  `max_connections <N> cannot be reached: the open-file limit <L> leaves room for about <M> connections`,
  where `M = (L - reserve) / 2`. `anvil validate` says the same about its own shell's limit,
  which may differ from the service's: startup is the authoritative check. Unset, anvil warns at
  startup (Linux) when the HTTP/2 windows of all `M` connections could buffer more than the
  memory limit (see [HTTP/2 notes](#http2-notes)):
  `max_connections is unset: about <M> connections fit the open-file limit, and their HTTP/2 windows could buffer <X> GiB, more than the <Y> GiB memory limit; set max_connections or lower h2_connection_window`.
- **Refusals** are counted by reason: `ceiling` (`max_connections`), `descriptors` and `memory`.
  Each reason logs at most one line a second:
  `connections refused: <n> since the last report (<reason>)`. `show-capacity` reports the
  counters, the limit, the reserve, the sockets held and the memory reading.

```bash
anvil admin show-capacity
```

### systemd

The unit and the socket activation described here have **not been tested against a real
systemd** (`NOTIFY_SOCKET` and `LISTEN_FDS` are tested with stand-ins).

```ini
[Service]
Type=notify
ExecStart=/usr/bin/anvil run /etc/anvil/anvil.toml
ExecReload=/usr/bin/anvil reload
WorkingDirectory=/etc/anvil
RuntimeDirectory=anvil
User=anvil
AmbientCapabilities=CAP_NET_BIND_SERVICE
TimeoutStopSec=60
LimitNOFILE=65536
```

- anvil sends `READY=1` once it accepts on every listener. It does not send `RELOADING=1`, so
  use `Type=notify`, not `notify-reload`.
- `ExecReload` is a config and listener reload, **never a binary upgrade**. It needs
  `admin_socket`; add `--socket <path>` if it is not `/run/anvil/admin.sock`. A reload that
  applied but could not load a certificate directory exits 3, so `systemctl reload` reports
  a failure although the new config runs (see
  [Reload: SIGHUP and `anvil reload`](#reload-sighup-and-anvil-reload)).
- `User=` makes the owner of the `RuntimeDirectory` the user anvil starts as. The capability
  is for binding ports below 1024 at startup; anvil [drops it](#capabilities-and-the-user) once
  bound, so adding such a port later takes `systemctl restart`.
- anvil raises its soft open-file limit to the hard limit itself, so `LimitNOFILE=` sets the
  hard limit that decides how many connections it can admit (see
  [Connection admission](#connection-admission)). Size it for client, upstream and health-check
  sockets together: about two descriptors per connection plus the reserve. `65536` is an example.
- Set `TimeoutStopSec` above `drain_cap` plus about 30 seconds for the rest of shutdown.

**A binary upgrade under systemd is not supported in this release** as an operator would
naturally run it. A new process started from a shell is outside the unit's cgroup, so it
cannot hand `MAINPID` over: expect systemd to see the main process exit and treat the unit as
stopped, and to apply its kill mode, restart policy and runtime directory cleanup. Making it
work takes `NotifyAccess=all` **and** the new process being started inside the unit's cgroup,
and anvil ships nothing that does that. Under systemd, change the binary with
`systemctl restart`, which is not gapless. A binary upgrade started from a shell also takes that
shell's limits: the new process raises its soft open-file limit to the shell's hard limit, which
may be lower than the unit's `LimitNOFILE=`, so it can admit fewer connections.

**Socket activation.** With a `.socket` unit anvil serves the sockets systemd passes instead of
binding. `anvil run` takes its sockets from `--upgrade-from` if given, else from systemd, else
binds them. When `LISTEN_PID` is not anvil's pid the passed sockets are ignored and anvil binds
itself. When it is, each of these is required, and failing one is a startup error:

- `LISTEN_FDS` is 1 to 1024, and `LISTEN_FDS_FIRST_FD` is not set;
- every configured `bind` has a passed socket on exactly that address, and no passed socket is
  left over;
- each is a TCP socket that is listening (on macOS the listening state is not checked).

The `[peers]` listener is not a `bind` in this sense: anvil always binds it itself, and a passed
socket on its address is a socket left over (`systemd passed sockets no listener binds: ...`).

With `--upgrade-from`, sockets systemd passed are closed. systemd keeps its own copy of each
socket, so expect a drained or removed listener to queue new connections instead of refusing
them, and change the `.socket` unit together with any change to the binds, or the next start
fails.

### Try it

On loopback, with the operations example and two throwaway servers. The first `sed` moves the
admin socket into a private scratch directory of its own. A reload changes a response; the new
port is then picked up by the binary upgrade, because on Linux the [sandbox](#sandbox) refuses a
reload that binds a port the running process did not start with. Run from the repository root:

```sh
cargo build -p anvil
anvil="$PWD/target/debug/anvil"
scratch=$(mktemp -d /tmp/anvil-ops-demo.XXXXXX)
# The admin socket gets a directory of its own (the sandbox refuses one beside the config).
mkdir "$scratch/one" "$scratch/two" "$scratch/sock"
echo one > "$scratch/one/id"; echo two > "$scratch/two/id"
python3 -m http.server 9101 --bind 127.0.0.1 --directory "$scratch/one" >/dev/null 2>&1 & one=$!
python3 -m http.server 9102 --bind 127.0.0.1 --directory "$scratch/two" >/dev/null 2>&1 & two=$!
sed "s|/var/run/anvil-admin.sock|$scratch/sock/admin.sock|" examples/operations/anvil.toml \
  > "$scratch/anvil.toml"
sock="$scratch/sock/admin.sock"
"$anvil" run "$scratch/anvil.toml" >"$scratch/old.out" 2>"$scratch/old.err" & old=$!
until grep -q listener "$scratch/old.err"; do sleep 0.1; done
sleep 1

"$anvil" admin show-config --socket "$sock"
"$anvil" admin set-server --upstream app --addr 127.0.0.1:9102 --state drain --socket "$sock"
curl -s http://127.0.0.1:18090/id; curl -s http://127.0.0.1:18090/id      # one, one
sed -i.bak 's|body = "ok"|body = "reloaded"|' "$scratch/anvil.toml"
"$anvil" reload --socket "$sock"                # reloaded
curl -s -w '\n' http://127.0.0.1:18090/healthz  # reloaded

# A second port: a new process takes it, with a sandbox built from this config.
sed -i.bak 's|bind = \["127.0.0.1:18090"\]|bind = ["127.0.0.1:18090", "127.0.0.1:18091"]|' \
  "$scratch/anvil.toml"
"$anvil" run "$scratch/anvil.toml" --upgrade-from "$sock" \
  >"$scratch/new.out" 2>"$scratch/new.err" & new=$!
until grep -q 'upgrade complete' "$scratch/new.err"; do sleep 0.1; done
wait "$old"; echo "old exit $?"                 # old exit 0
curl -s http://127.0.0.1:18091/id               # served by the new process
"$anvil" admin show-server --socket "$sock"     # every admin_state is up again

"$anvil" admin drain --socket "$sock"
curl -s http://127.0.0.1:18090/id || echo refused
"$anvil" admin show-config --socket "$sock"     # "drain": "drained", the process is still there
"$anvil" reload --socket "$sock"                # refused, exit 1

kill "$new" "$one" "$two"
target="$scratch"
case "$target" in /tmp/anvil-ops-demo.*) rm -rf -- "${target:?}" ;; *) echo "refusing: $target" ;; esac
```

## Sandbox

On Linux, `anvil run` confines itself before it accepts a connection: it drops every capability,
limits the files it can open and the ports it can bind (Landlock), and limits the system calls it
can make (seccomp). This is defense in depth: if a bug in anvil is ever used to run an
attacker's code, that code can reach only what the config already needs. `examples/sandbox/anvil.toml`
is a loopback config with a `[global.sandbox]` section:

```toml
[global.sandbox]
mode = "enforce"                        # "enforce" (default) | "best-effort" | "off"
extra_read = ["/etc/hosts"]             # also readable (absolute paths that exist)
extra_read_write = []                   # also readable and writable
```

Each list holds at most 256 absolute paths, each existing when the config is loaded (`validate`,
startup and reload check this in every mode); `/` is refused.

### Startup order

1. The config is loaded and compiled.
2. The [log directory and every site's log file](#per-site-access-log-files) are opened, missing
   files created. Then listeners are bound, or taken from systemd. Ports below 1024 need their privilege here.
3. The certificate store is loaded (the `[acme] store` is created if absent), the DNS provider
   credentials and ACME trust roots are read, and the admin socket is made. With
   [`[peers]`](#peers), its certificate, key and CA are read and its address is bound.
4. While the process still has one thread: the envelope is built and checked; with glibc, unless
   `mode = "off"`, one lookup of the reserved name `warmup.invalid` is made, so the C library
   loads its name service modules now and not under seccomp (this sends one query, A and AAAA,
   to the system's resolver at every start; its answer is ignored, it is bounded by the
   resolver's own `timeout` and `attempts`, and it never stops a start; `validate -v` announces it
   but never makes it); every capability is dropped, then Landlock and then seccomp are applied, and the result
   is logged.
5. The log files' writer threads and the async runtime start. A binary upgrade takes the sockets over now; the x402 credentials are
   read, health checks start, anvil serves and sends `READY=1`.

The sandbox is applied once. Nothing changes it until the process ends: not a reload, not SIGHUP.
A SIGHUP sent during startup is held and becomes a reload once anvil serves. If something has
already started a second thread by step 4 (a preloaded library, say), anvil refuses to start on
Linux, in every mode: capabilities and confinement would not cover that thread.

### Capabilities and the user

Every capability is cleared (effective, permitted, inheritable and ambient sets, and the bounding
set when anvil holds `CAP_SETPCAP`), **in every mode, `off` included**; failing to is a startup
error. After startup, then:

- no new port below 1024 can be bound (on a host where such ports need privilege), by a reload or
  by an upgrade that was not handed the socket;
- a root anvil can no longer read other users' files that their mode denies it. Certificates load
  before the drop, so startup can succeed where a later reload fails. The x402 credentials and
  challenge key files are read after the drop.

**anvil does not change user.** `[global] user` is accepted and not applied. An anvil started as
root stays uid 0: it keeps ownership of root's files (it logs a warning saying so), and only
Landlock limits which of them it can open; where Landlock is absent, it can open all of them. Run
anvil as an unprivileged user (see [systemd](#systemd)).

### The envelope

The envelope is the list of what stays reachable. anvil derives it from the config it starts with,
plus `extra_read` and `extra_read_write`. `anvil validate -v` prints it.

| Rights | What is in it |
|---|---|
| Read only | The directory of the config file; its `conf.d` directory (never a broad one, and none beside a config file in one of the fixed broad directories `conf.d` skips; a config directly in `$HOME` does get its `conf.d` granted, alone), which covers every file in it, and for a `conf.d` file that is a link, the file it leads to alone (replacing that file by a rename over it takes a restart); the directory of every map and list, of `[x402]` `bot_list`, `bot_list_extra`, `credentials_file` and `challenge_key_file`, of `[asn] database`, of `[acme] ca_roots_file` and DNS `credentials_file`, and of upstream `tls.ca_file`. `[tls] cert_dir` (without `[acme]`, with a TLS listener) and where its links lead. Every `[handlers.static_files]` root (never a broad one). `extra_read`. The system files below, and the paths in `SSL_CERT_FILE` and `SSL_CERT_DIR` when set. |
| Read and write | `[acme] store`, `extra_read_write`, `/dev/null`. |
| Admin socket directory | The directory of `[global] admin_socket`: list it, make the socket and a staging directory, remove and rename entries. Its files can be neither read nor written. |
| Connect to a Unix socket | The old admin socket (only with `--upgrade-from`), a `NOTIFY_SOCKET` that is a path, and `/run/systemd/resolve`, `/run/systemd/userdb` and `/run/nscd` when present. The directory of a `unix:` [`[x402] facilitator`](#a-payment-helper-on-this-host): any socket beneath it. |
| Access log directory | The directory of the `[sites.*] access_log` files and everything beneath it: create files and write to them. No reading, listing, deleting or renaming. **Not append-only**: see below. |
| Bind TCP | Every port in a listener's `bind` (port 0 allows any ephemeral port). |

System paths (those that exist): `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`,
`/etc/host.conf`, `/etc/gai.conf`, `/etc/passwd`, `/etc/group`, `/etc/ld.so.cache`,
`/dev/urandom`, `/dev/random`; the trust stores `/etc/ssl`, `/etc/pki`, `/etc/ca-certificates`,
`/etc/security/certificates`, `/usr/share/ca-certificates` and
`/usr/local/share/ca-certificates`; the libraries in `/lib`, `/lib64`, `/usr/lib` and
`/usr/lib64`; `/run/systemd/resolve`; and `/proc/self`.

How paths are granted:

- **Directories, not files**, for what the config names, so that replacing a file by writing a new
  one and renaming it over the old keeps working. Everything else in that directory, and beneath
  it, is readable too: keep credentials in a directory of their own.
- **Broad directories are not granted.** A named file that sits directly in `/`, `/etc`, `/root`,
  `/home`, `/usr`, `/var`, `/tmp`, `/run`, `/opt`, `/srv` or `$HOME` is granted alone, with a
  startup warning: replacing it with a new file then takes a restart. An `extra_read` or
  `extra_read_write` directory is granted as written, broad or not.
- **Links** are resolved. A file reached through links grants the target's directory and the
  directory holding each link (so `current -> releases/7` can be pointed at `releases/8` beside
  it). In `[tls] cert_dir`, links are followed from its entries and one level below (at most 4096
  entries), which covers certbot's `live/<name>/*.pem` into `archive/<name>/`. A link's directory
  can be wider than you expect: a link whose target sits in `/var/lib` grants all of `/var/lib`
  read only. Check the preview. Where Landlock applies, a `cert_dir` link that leads to one of
  the broad directories below (`/etc`, say) stops the start: link to the certificate files, or
  to a directory of their own.
- **System files are granted as files, by decision, not oversight.** The alternative (granting
  their parent directory, `/etc`) was rejected: for a root anvil that would also make
  `/etc/shadow` readable. So if one of these files is replaced by a rename while anvil runs (a
  DHCP client rewriting `/etc/resolv.conf`, `useradd` rewriting `/etc/passwd` and `/etc/group`),
  anvil cannot read the new file until it restarts. This is confirmed, not a guess: in a Linux
  probe, a `resolv.conf` replaced by a rename made lookups of remote names fail with `Permission
  denied`. A replaced `hosts` is expected to affect lookups the same way, and a replaced `passwd`
  or `group` the `admin_group` lookup of a reload, which would then be refused (those cases not
  run). A start that applies Landlock says so in a warning (below). A `resolv.conf` that links
  into `/run/systemd/resolve` is not affected. Restart anvil after any of these files is replaced
  by a rename, or on a host where that happens often, run `anvil reload` on a timer that follows
  it. If a config needs a system path beyond what is listed here, grant that path itself through
  `extra_read` rather than a directory above it.
- Relative paths resolve as anvil opens them: map, list, `[x402]` and `[asn]` files and
  `static_files` roots against the config's directory, the others against the working directory.
- Nothing grants executing a program. The only document roots are `static_files` roots, granted
  read-only. Stdout is opened before anvil starts.
- **The log directory grant is not append-only.** Landlock has no such right. Code running in
  anvil could overwrite what is in a log file, and below ABI 3 empty it. Landlock would also let it
  give a file a second name inside the directory, or shrink one with `fallocate`; seccomp blocks
  both (`link`, `linkat`, `fallocate` and `ftruncate` are not allowed). Ship logs that must survive
  a compromised edge off the host. Where Landlock is not applied (macOS, `mode = "off"`, or a kernel
  without it) there is no such limit at all.

Outgoing connections are not restricted: upstreams, ACME, DNS, x402 and the click server use
arbitrary addresses.

**`[peers]` adds nothing to the envelope**: no path and no port. Its `cert`, `key` and `ca` are
read and its `bind` is bound once, before anvil confines itself, and a reload that changes one of
them is [refused](#restart-reload-and-upgrade) in every mode. Dialing the other nodes is an
outgoing connection. So the confined process cannot open the node's private key again, **unless
the key sits inside a path that is granted for another reason**, and the config file's directory
always is: keep the peer files in a directory of their own, outside it (see
[Certificates](#certificates)).

### The admin socket needs its own directory

Where Landlock applies, anvil refuses to start if the admin socket's directory is `/`, `/run`,
`/var/run`, `/tmp`, `/var/tmp`, `/etc`, `/root`, `/home`, `/var`, `/opt`, `/srv`, `/usr` or
`$HOME`, or if it holds anything else
in the envelope (the config, a map, the store). anvil can remove and rename anything beneath that
directory, so use one that holds the socket alone, such as `/run/anvil/` (`RuntimeDirectory=anvil`
under systemd). The [permission rules](#permissions) apply as well. With `mode = "off"`, or
without Landlock (macOS), this is not checked.

### Modes

| `mode` | Landlock and seccomp | When one cannot be applied | Reload guard |
|---|---|---|---|
| `enforce` (default) | Applied where the platform has them | A supported mechanism that fails stops the start, and so does a seccomp call an outer filter or security policy denies (EPERM and the like) | Yes, with Landlock |
| `best-effort` | Applied where possible | Skipped with a warning (Landlock as a whole, never in part) | Only if Landlock applied |
| `off` | **Neither: this removes the sandbox** | | No |

In every mode capabilities are dropped, and the envelope is built, so a configured path that is
missing stops the start (under `off` too).

A platform that lacks a mechanism never stops the start, in any mode: macOS, a kernel without
Landlock or with only ABI 1, a kernel without seccomp or its kill-process action, an emulator that
refuses seccomp, or an architecture other than x86_64 and aarch64. Each is a `warn` line. An outer
filter that answers the seccomp call with "not implemented" or "not supported" cannot be told
apart from such a kernel, and is skipped even under `enforce`. So read the startup log, and do
not assume `enforce` means confined.

Use `off` only for development or to find out whether the sandbox causes a problem. On a
production host it removes this protection, and that is the operator's decision to make.

### Reading the startup report

The lines go to stderr. From a Linux 7.2 aarch64 host running the example:

```text
INFO anvil::sandbox: sandbox: name service warmed up before confinement (one lookup of warmup.invalid)
INFO anvil::sandbox: sandbox: capabilities dropped
INFO anvil::sandbox: sandbox: Landlock applied (17 read-only paths, 1 read-write paths, 0 socket directories, 0 Unix sockets to connect to, 1 ports)
INFO anvil::sandbox: sandbox: seccomp applied (76 system calls allowed for aarch64 with glibc; any other kills anvil with SIGSYS, which the kernel logs as audit type 1326 naming the call)
WARN anvil::sandbox: sandbox: system files such as /etc/resolv.conf, /etc/hosts, /etc/passwd and /etc/group are granted as single files: once one is replaced by a rename, name lookups can fail and a reload can be refused until anvil restarts
INFO anvil::sandbox: sandbox: a reload that needs a path or a port outside the envelope fixed at startup is refused
```

On macOS:

```text
WARN anvil::sandbox: sandbox: Landlock skipped: not Linux
WARN anvil::sandbox: sandbox: seccomp skipped: not Linux
```

| Line | Meaning |
|---|---|
| `name service warmed up before confinement ...` | glibc, mode not `off`: the one lookup of step 4 was made (whatever its answer). |
| `capabilities dropped` | Every capability set is empty (Linux). |
| `Landlock applied (...)` | The counts of the envelope now enforced. With site log files it also counts `access log directories`. |
| `Landlock applied in part: ...` | An older kernel: the named things are not restricted. Ports need ABI 4 (Linux 6.7), Unix socket connects ABI 9. |
| `seccomp applied (N system calls allowed for ARCH with LIBC; ...)` | The system call filter is on. |
| `seccomp applied but unverified: ...` | Only printed on an architecture without a real-kernel run behind it (none, as of 2026-11-29: aarch64 and x86_64, glibc and musl, have all run the Linux suite). It is applied and kills anvil on any call outside it; do not run on an unverified architecture, or set `mode = "off"` there. |
| `system files such as /etc/resolv.conf ... are granted as single files ...` | Landlock applied: see [the envelope](#the-envelope). A replaced system file needs a restart. |
| `... skipped: <why>` | That protection is **not** active. |
| `a reload that needs a path or a port outside the envelope ... is refused` | The [reload limits](#what-a-reload-can-no-longer-do) apply (`a path` alone below ABI 4). |
| `<file> is directly in <dir>, too broad to grant ...` | That file alone is granted; replacing it takes a restart. |
| `anvil runs as root (uid 0) ...` | See [Capabilities and the user](#capabilities-and-the-user). |

### Preview with `validate -v`

`anvil validate -v <config>` ends with what `anvil run` would do on this host: the mode, what the
kernel offers, the lines it would log (what would be skipped and why, and any warning), and every
path and port of the envelope with its rights and, where it is not obvious, why it is there. It
drops nothing, confines nothing, binds nothing and creates nothing. `/proc/self` shows with the
previewing process's own number, and an `[acme] store` that does not exist yet is marked as one
`run` creates. A start that the sandbox would
refuse shows as `anvil run would stop with: ...`; **the exit status still reports only whether the
config validates**.

Run it on the target host, as the user, from the working directory and with the environment
anvil will have: `$HOME`, relative paths, `SSL_CERT_FILE`, `SSL_CERT_DIR` and `NOTIFY_SOCKET` all
change the result. It cannot foresee a rule or filter the kernel refuses to install.

### What a reload can no longer do

When Landlock is applied, a reload (SIGHUP, `anvil reload`) that needs something outside the
envelope is refused as a whole, naming it, and the running config stays:

| Change | Refused with |
|---|---|
| A `bind` on a port not bound at startup (ABI 4 or later) | `port N is outside the sandbox fixed at startup` |
| A map, list, credential, database, CA file or certificate directory outside the envelope | `... is outside the sandbox fixed at startup; reading it takes a restart` |
| A certificate link leading outside it (a new certbot lineage) | `a link in it leads to ..., which is outside the sandbox` |
| A granted directory renamed away and a new one made in its place | `was replaced by a new one since startup` |
| A file granted alone that was replaced | `was replaced by a new file since startup` |
| A moved admin socket | `moving the admin socket takes a restart` |
| A `unix:` `[x402] facilitator` in a directory not granted at startup | `connecting there takes a restart` |
| Another [log directory](#per-site-access-log-files), or a first log file | `is not the log directory fixed at startup; changing it takes a restart` |
| The log directory renamed away and a new one made in its place | `was replaced by a new directory since startup` |
| A needed file inside the admin socket's directory | `is inside the admin socket's directory ..., which must hold the socket alone` |
| Any change to `[global.sandbox]` (refused in every mode, with or without Landlock) | `[global.sandbox] changed` |

The guard judges the config as loading it would: the main file merged with its
[`conf.d`](#splitting-config-across-files-confd) files, so a map, list or static root a `conf.d` file adds is checked too.

`reload-map` and the loading of a newly issued certificate follow the same limits. A link
re-pointed to a target inside the envelope (a Kubernetes `..data` swap, `current -> releases/N`
beside the old release) is accepted. The system files are not checked by this guard.

To apply such a change, **restart anvil, or do a [binary upgrade](#binary-upgrade)**: the new
process builds its own envelope from the config it starts with. To avoid it, name in advance what
reloads will need in `extra_read`, or keep it in a directory the config already uses.

### Upgrades

A binary upgrade does not hand the sandbox over. The new process loads its config, confines itself
from that config, and only then takes the sockets over, so it can add paths and ports. It may
connect to the old admin socket, signal the old pid with signal 0 only, and notify systemd. It has
no capabilities by then: **a privileged address the old process does not hand over cannot be
bound**, and the upgrade fails before the old process stops serving. Restart instead. The
`[peers]` listener is not a handed socket: the new process binds it in step 3 of its own
[startup](#startup-order), before it confines itself.

### Diagnosing a seccomp kill

A system call outside the list ends the whole process at once with SIGSYS:

- a shell reports exit status 159; systemd logs `code=dumped, status=31/SYS` (or `code=killed`);
- the kernel writes an audit record `type=1326 ... sig=31 arch=... syscall=<n> ...`, in
  `/var/log/audit/audit.log`, or in `journalctl -k` or `dmesg` without auditd. `ausyscall <n>`
  (for the `arch` shown) names the call.

That is a bug in anvil's list (or a library on your host doing something anvil's tests never saw):
report the architecture, C library and call. `best-effort` does not help, since it installs the
same filter; only `mode = "off"` removes it, and Landlock with it.

On a **musl** build, an abort (a failed allocation, a panic while panicking,
`std::process::abort`) ends by SIGSEGV (or SIGILL), not SIGABRT: the filter does not deliver the
signal musl's abort sends, and musl then crashes on purpose. A glibc build dies by SIGABRT.

### Diagnosing a Landlock denial

Landlock does not kill; the operation fails with `Permission denied (os error 13)` although the
file's mode and owner allow it. A reload usually names the path first (the guard above). Compare
the failing path or port with the envelope `validate -v` prints; add the path to `extra_read` (or
`extra_read_write`) and restart. The startup log says whether Landlock was applied.

### Limits

- **x86_64 is verified. Not a blocker.** The seccomp filter and Landlock confinement have both
  run anvil's Linux test suite on a real x86_64 kernel (a dedicated x86_64 AlmaLinux 9 host:
  AlmaLinux 9.8, 5.14.0-687.17.1.el9_8, 2026-11-29), with glibc and with a musl cross-build
  matching the edge's static artifact. Tested: aarch64, Linux 7.2, glibc 2.41 and musl; x86_64, Linux 5.14, glibc and musl.
- **System files replaced by a rename** stop being readable until a restart (see
  [the envelope](#the-envelope)). This is the accepted trade-off against granting `/etc` itself,
  which would make `/etc/shadow` readable to a root anvil; not a blocker before a trial.
- **Root** keeps root's file ownership (see above).
- **Name service modules** other than `files` and `dns` (systemd, myhostname, sss, ldap) have not
  run confined. They may need a path, a socket or a system call the sandbox denies. The warm-up
  lookup at startup loads the `hosts` modules before seccomp; a module first loaded after
  confinement (for another database, or after `nsswitch.conf` changes) would be killed with glibc
  before 2.38 on an aarch64 CPU with BTI.
- **UDP, outgoing TCP and abstract Unix sockets are not restricted**, nor are pathname Unix socket
  connects below Landlock ABI 9. Landlock does not stop signals; seccomp allows signal 0 to other
  processes and aborting itself.
- **Write-xor-execute is partial.** Memory cannot be made executable after the fact, and only a
  file can be mapped executable, but a file anvil may write could be written and then mapped.
- **No SELinux policy module** is provided, and anvil has not been tried under an enforcing
  SELinux domain.

## Rate limits and tarpit

Anvil counts requests per client in named, fixed-size in-memory tables and lets rules act on the counts.
A rule with `track` counts a request; a rule with a `rate` matcher compares a count with a threshold; the
terminal action (`deny` or `tarpit`) does the limiting. A runnable loopback config with every shape below is
[`examples/rate-limits/anvil.toml`](../examples/rate-limits/anvil.toml) (validate it; do not run it against
real traffic as is).
Counts live in one process, unless a table is `shared` with other anvil nodes: see [Peers](#peers). The
admin command `show-stick` shows each table's counts, never a key (see [Commands](#commands)); no command
clears a table, by design.

### Tables

```toml
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)", "http_err_rate(1m)", "conn_cur", "gpc(3)"]
size = 100_000
expire = "2m"
ipv6_prefix = 64
```

| Field | Default | Bounds |
|---|---|---|
| `key` | required | `"src_ip"`, `{ header = "<name>" }` or `{ var = "<name>" }`. |
| `store` | required | At least one counter; each kind at most once (see below). |
| `size` | required | 1 to 10,000,000 entries. A hard bound: a full table evicts, it never grows. |
| `expire` | required | 1 second to 168 hours, and at least the table's longest window. An entry untouched for this long is dropped. |
| `ipv6_prefix` | 64 | 32 to 128, and only for `src_ip` keys. |
| `shared` | false | `true` shares the table's rates and `gpc` counters with the `[peers]` nodes. Needs `[peers]`, a counter other than `conn_cur`, and windows of at least 10 seconds. See [Peers](#peers). |

Counters in `store`:

- `http_req_rate(<window>)`: requests counted by `track`. A window is 1 second to 24 hours (`1s`, `1m`, `24h`).
- `http_err_rate(<window>)`: tracked requests answered with a 4xx or 5xx status (see "Counting rules").
- `conn_cur`: connections currently open that tracked this key. A connection counts once per table, under the
  first key it tracked there, however many requests or HTTP/2 streams it carries. An entry held by an open
  tracked connection is never evicted (see "Memory and eviction"). In a `shared` table `conn_cur` still
  counts this process's connections only: it is never shared between nodes.
- `gpc(<n>)`: `n` general-purpose counters, 1 to 8, raised by `inc_gpc`. Indexes are 0-based (`gpc(3)` gives
  `gpc[0]` to `gpc[2]`). A `gpc` counter is a rate over the table's longest window, so a table that stores
  `gpc` must also store `http_req_rate` or `http_err_rate`.

Rates use a sliding window of two buckets, as HAProxy estimates it: the count is the current bucket plus the
previous bucket weighted by the part of it still inside the window, rounded down. A count reads as
"requests in the last window".

### Keys

- `src_ip` is the client address at the moment `track` runs. If a trusted proxy fronts anvil, the
  `set_real_ip` rule must come before the `track` rule, or every visitor counts under the proxy's address.
  IPv6 addresses are masked to `ipv6_prefix` (so by default one count per /64); `128` counts each address.
  An IPv4-mapped IPv6 address counts as IPv4.
- A `header` key uses the header's value; a `var` key uses a variable set earlier by `set_var`. When the
  header is absent or the variable unset, the request is not tracked in that table and a `rate` matcher on it
  is false.
- Keys longer than 256 bytes are hashed with SHA-256, so every key is a fixed size.
- A client chooses the value of a header or variable key, so a limit keyed on one can be dodged by changing
  it. Use such tables for accounting, or put an IP limit beside them.

### Actions and the matcher

- `{ track = "<table>" }` (non-terminal) takes this request's key and counts the request in the table's
  `http_req_rate`. It also registers the key for `http_err_rate` and `conn_cur`. The first `track` of a table
  in a request fixes its key; a later `track` of the same table in the same request does nothing.
- `{ inc_gpc = { table = "<table>", index = <i> } }` (non-terminal) raises general-purpose counter `i` for
  the key. It creates the entry if needed and does not raise the request rate. Each `inc_gpc` raises once.
- `match = { rate = { table = "<table>", counter = "<counter>", above = <n> } }` is true when the counter is
  greater than `n`. `counter` is `http_req_rate`, `http_err_rate`, `conn_cur` or `gpc[<i>]`, and the table must
  store it. The request's own `track` is already counted, and a `rate` on `conn_cur` counts the current
  connection when it is tracking for the first time. A `rate` may read a table this request has not tracked;
  it looks the key up and creates nothing.
- `{ deny = 429 }` answers 429. When the rule was reached through a `rate` match it carries `Retry-After`: the
  smaller of the counter's window and 60 seconds; 1 second for `conn_cur`; for `gpc` the table's longest window,
  capped at 60. A 429 not reached through a `rate` match has no `Retry-After`.
- `{ tarpit = { status = 429, delay = "10s" } }` (terminal) holds the request, then answers with the status.
  Defaults are 429 and 10 seconds; the delay is 1 to 60 seconds. A tarpit that answers 429 after a `rate`
  match carries `Retry-After` like a `deny`; a tarpit with another status has no header.

`anvil explain` and `anvil validate` read tables the same way but never create, raise or touch an entry.
`validate` rejects an unknown table, a counter the table does not store, and a `gpc` index out of range.
`anvil validate -v` also prints an estimate of each table's memory; the plain `ok:` line is unchanged.

### Counting rules

- `http_err_rate` counts when the response head is written, on HTTP/1 and HTTP/2. Any 4xx or 5xx counts,
  whether the upstream or anvil produced it (a `deny`, a `respond`, a 502). Anvil's own rate-limit answers (a
  `deny` or `tarpit` reached through a `rate` match) do not count, so a limit never feeds itself. A client
  gone before an answer counts nothing, and requests that never reach policy (a parse error, a header
  timeout) have no key and count nothing.
- Caution: every 4xx counts, including the `402` challenges of the [x402 payment gate](#x402-payment-gate).
  An `http_err_rate` limit on a site that also charges bots trips during normal payment flows (each unpaid
  fetch is one 402), so set the threshold well above the expected number of challenges.
- A rule that is rolled back (a map miss) drops its `track` and `inc_gpc` with it.

### Tarpit

The hold starts after the request head is read; the body is not read. On HTTP/1 the connection is closed
after the answer. On HTTP/2 one stream is held and the connection stays open. `idle_timeout` and
`body_timeout` do not apply during the hold. If the client leaves, the hold ends and the log line says
`tarpit` with term `client_abort`. On HTTP/1 a client that half-closes its sending side (a TCP FIN) during
the hold counts as gone: it gets no answer, even if it is still reading.

At most `[global.limits] max_tarpit` requests are held at once (default 1024, at most 100000). Past that, a request is
answered at once without holding, and with `max_tarpit = 0` every tarpit answers at once. The cap is global,
with no per-client share: one client can fill it, after which other tarpitted requests are answered at once
(it fails safe to an immediate answer, never to a queue). On shutdown held requests are answered at once,
and `run` waits at most about a second for those answers.

### Memory and eviction

A table is split into shards (the smaller of 64 and `size`), each its own lock over a least-recently-used
map; no lock is held across an await. A full table evicts the least recently used entry (plain LRU, as
HAProxy does); an entry untouched for `expire` is dropped by a sweep. Entries held by an open tracked
connection (`conn_cur` above 0) are never evicted: if a shard is full of them, a new key is not stored, so
it is not tracked until one closes, and a `rate` matcher on it reads false (that key is not limited). Size
tables well above your expected concurrent connections. For `src_ip` keys, evicting someone
means sending from many addresses, one per /64 for IPv6. Memory is bounded: `size` entries at most, and
`anvil validate -v` prints an estimate for each full table, a fixed per-entry figure rather than a
measurement. The figure is meant to be conservative: a 320-byte base per entry (bookkeeping, both rate windows,
and room for the table's storage growing in doubling steps), plus the key and its 16-byte header (header and
var keys are costed at 256 bytes), plus the counters. For example `table per_ip: up to 100000 entries, about
37600000 bytes` for one request-rate counter; real use is usually lower.

A [`shared`](#peers) table holds more: every entry keeps one set of windows for each origin, which is each
running process of each node that counted the key. The estimate adds 80 bytes per entry, and per origin 80
bytes plus 32 for each shared counter (each rate, and each `gpc`; never `conn_cur`). `validate -v` prints
it with one origin per configured node, this one included, and then what the table comes to if every entry
held the 16 origins an entry can hold, which is the bound:

```text
table per_ip: up to 100000 entries, about 68800000 bytes (shared by 2 nodes; at most 225600000 bytes with 16 origins an entry)
```

The first figure is the steady state. A restart or a binary upgrade of a node adds an origin to the
entries it counted. The old origin stops counting toward a read once its windows have aged out, but its
memory stays with the entry until the entry expires or is evicted, or until another origin takes its place.
An entry keeps at most 2 origins of one node, so 16 is 8 nodes with 2 each.
Size the host for the first figure with room toward the second. An unshared table's line and figure are
the same with or without `[peers]`.

### Reload

A table whose `key`, `store` (as a set; order does not matter), `ipv6_prefix`, `size` and `shared` are
unchanged keeps its counts across a reload. A changed `expire` applies to the kept entries. A changed or removed table is
dropped, and a new one starts empty. A request already in flight keeps the tables it started with. A change to
`[global.limits]`, including `max_tarpit`, is refused on reload and takes a restart.

### The `limited` log key

The access log has a `limited` key: null, or `"<table>.<counter>"` (for example `per_ip.http_req_rate` or
`by_key.gpc[0]`) for a `deny` or `tarpit` reached through a `rate` match (the last `rate` match before the
terminal action). That match need not be in the rule that denies: a `rate` match in an earlier rule that went
on (for example one that only ran `inc_gpc`) still labels a later, unrelated `deny` or `tarpit`. The log
carries table and counter names only, never a key. A tarpit answer has outcome
`tarpit`.

```json
{"ts":"2026-11-26T10:00:00.000Z","listener":"http","status":429,"outcome":"deny","term":"ok","limited":"per_ip.http_req_rate"}
```

(Other fields omitted.)

### Worked examples

Each is a listener or site rule list; the full file is `examples/rate-limits/anvil.toml`.

A global per-IP limit with exemptions: exempt clients are routed first and never reach the `track`.

```toml
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)"]
size = 100_000
expire = "2m"

[[listeners.rules]]
match = { src_ip = "@exempt" }
then = [{ site = "app" }]

[[listeners.rules]]
then = [{ track = "per_ip" }]

[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 100 } }
then = [{ deny = 429 }]
```

A per-site POST limit, in the site's rules:

```toml
[[sites.app.rules]]
match = { method = ["POST", "PATCH"] }
then = [{ track = "posts" }]

[[sites.app.rules]]
match = { all = [{ method = ["POST", "PATCH"] }, { rate = { table = "posts", counter = "http_req_rate", above = 20 } }] }
then = [{ deny = 429 }]
```

A per-path limit: only the path's requests are tracked.

```toml
[[listeners.rules]]
match = { path = "/login" }
then = [{ track = "by_path" }]

[[listeners.rules]]
match = { all = [{ path = "/login" }, { rate = { table = "by_path", counter = "http_req_rate", above = 10 } }] }
then = [{ deny = 429 }]
```

Per-IP limits on x402 retries: track bots in a table that stores `http_err_rate`, deny past a threshold, and
put both rules before the `x402` rule. A client over the threshold is refused 429 before it can pay, so
a paying bot that also collects errors can lock itself out until the window passes. Mind the caution above:
a 402 is a 4xx.

```toml
[[listeners.rules]]
match = { bot = true }
then = [{ track = "bot_402" }]

[[listeners.rules]]
match = { rate = { table = "bot_402", counter = "http_err_rate", above = 30 } }
then = [{ deny = 429 }]

[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = {} }]
```

A tarpit: clients that collect many errors wait before they are answered.

```toml
[[listeners.rules]]
then = [{ track = "scanners" }]

[[listeners.rules]]
match = { rate = { table = "scanners", counter = "http_err_rate", above = 20 } }
then = [{ tarpit = { status = 429, delay = "10s" } }]
```

## Peers

Two to eight anvil nodes can share the counters of chosen stick tables, so that a limit holds across the
nodes whichever of them a client reaches, and survives a restart or a binary upgrade of one of them. Each
node keeps its own tables and sends the others what it counted, over TLS with a certificate on both sides.
Nothing else is shared (see [What this is not](#what-this-is-not)). A config without `[peers]` opens no
extra socket and behaves as before.

```toml
[peers]
name = "edge-a"                      # this node; must match its own certificate
bind = "10.0.0.11:7946"
cert = "/etc/anvil-peers/edge-a.crt"
key  = "/etc/anvil-peers/edge-a.key"
ca   = "/etc/anvil-peers/ca.crt"     # the only issuer trusted for peer links

[peers.nodes.edge-b]
addr = "10.0.0.12:7946"

[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)", "conn_cur"]
size = 100_000
expire = "2m"
shared = true                        # default false
```

The other node has the same table and the mirror image of the rest:

```toml
[peers]
name = "edge-b"
bind = "10.0.0.12:7946"
cert = "/etc/anvil-peers/edge-b.crt"
key  = "/etc/anvil-peers/edge-b.key"
ca   = "/etc/anvil-peers/ca.crt"

[peers.nodes.edge-a]
addr = "10.0.0.11:7946"
```

| Field | Bounds |
|---|---|
| `name` | This node's name: 1 to 63 of `a-z`, `0-9` and `-`, not starting or ending with `-`. Its certificate must carry it as a DNS name. |
| `bind` | The peers listener, a literal `ip:port` (no host name, no default port). Never a client listener's address. |
| `cert` | A PEM certificate chain; the first certificate is this node's. |
| `key` | Its private key in PEM (PKCS#8, PKCS#1 or SEC1), not encrypted, alone in the file. |
| `ca` | One or more PEM certificates: the only issuers trusted for peer links. |
| `[peers.nodes.<name>]` `addr` | Another node's name (same rule as `name`) and its peers listener, a literal `ip:port`; port 0 is refused (`must not use port 0`). At most 7. |

All six are required except `nodes`, and there is no other setting: no cleartext mode, no way to skip
verification, nothing to tune.

No [static root](#static_files) may be, hold or sit inside the directory of `cert`, `key` or `ca`, or,
for one that is a symbolic link, the directory holding the file it leads to: `validate`, startup and every reload refuse
such a config.
Relative `cert`, `key` and `ca` paths are taken from the working directory, not from the config file's
directory, so run `anvil validate` from the directory the service starts in. The check is made when a
config is loaded, so a link repointed later is not seen until the next load, which checks where the link
leads then, not the file a running node read at start.

- `anvil validate` checks the names and addresses and that the three files exist. It does not open them:
  a certificate without the node's name, a key that does not match and a CA file that does not parse are
  found by `anvil run`, which then does not start (`error: [peers] cert <path>: does not carry this node's
  name "edge-a" as a DNS SAN`, exit 1). An expired certificate is not found at start either: it loads, and
  the links fail with `reason=tls handshake failed` (see [Log lines](#peer-log-lines)).
- `validate` refuses a `bind` equal to a listener's `bind` (`[peers] bind ... is also a listener`). The two
  are compared as addresses, exactly: `0.0.0.0:443` beside a listener on `127.0.0.1:443` is not caught. Keep
  the peers port away from every client port yourself.
- `shared = true` needs `[peers]`. `[peers]` with no shared table is accepted with a warning (`[peers] is
  set but no stick table is shared`): the listener opens and the nodes link up for nothing.
- anvil binds the peers listener itself, always, also when systemd passes the client listeners by
  [socket activation](#systemd): do not put the peers address in the `.socket` unit.
- The listener is bound with `SO_REUSEPORT`, which is what lets the two processes of a
  [binary upgrade](#restart-reload-and-upgrade) hold it together. A second process of the same user can
  therefore bind the same address without an error. **Never run two different configs with the same
  `[peers] bind`**: each would get part of the other's connections.
- The peers listener is not a client listener: it serves no HTTP, and `max_connections`, the per-address
  cap and the admission check do not apply to it. It has its own fixed limits (see
  [Lag, limits and unreachable peers](#lag-limits-and-unreachable-peers)).

### Certificates

Peer links trust one private CA and nothing else: not the system roots, not a public CA, not the
certificates anvil serves to clients. Make the CA once, then one key and certificate per node. A node's
certificate must carry **the node's `name` as a DNS name in its subject alternative name**; the subject
itself is not read. With `openssl` (OpenSSL 3 and 4 and LibreSSL take these as written):

```sh
mkdir -p /etc/anvil-peers && chmod 700 /etc/anvil-peers && cd /etc/anvil-peers
umask 077

# The CA: once.
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -key ca.key -subj "/CN=anvil peers CA" -out ca.csr
printf 'basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign\n' > ca.ext
openssl x509 -req -in ca.csr -signkey ca.key -sha256 -days 3650 -extfile ca.ext -out ca.crt

# A node: once per node, with its name in place of edge-a.
openssl ecparam -name prime256v1 -genkey -noout -out edge-a.key
openssl req -new -key edge-a.key -subj "/CN=edge-a" -out edge-a.csr
printf 'subjectAltName = DNS:edge-a\nextendedKeyUsage = serverAuth, clientAuth\n' > edge-a.ext
openssl x509 -req -in edge-a.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 825 \
  -extfile edge-a.ext -out edge-a.crt

openssl verify -CAfile ca.crt edge-a.crt
openssl x509 -in edge-a.crt -noout -text | grep -A1 'Subject Alternative Name'
rm -f ./*.csr ./*.ext
```

The last two commands must print `edge-a.crt: OK` and `DNS:edge-a`. Each node gets `ca.crt`, its own
`.crt` and its own `.key`, readable by the user anvil runs as and by no one else. No node needs another
node's key, and none needs `ca.key`: keep it off the nodes, with `ca.srl` (the serial number counter
`openssl` writes beside it).

- **A node's key is its identity.** Whoever holds it can connect as that node from any address, take the
  place of its honest link, receive the keys the other nodes send (client addresses, header values), and
  raise any client's count on every node. Whoever holds `ca.key` can do that as every node. Neither can
  lower a stored count. Either can make counts disappear, though: sending counts for enough keys of its
  own fills a shared table, and a full table evicts other clients' entries with their counts (see
  [Memory and eviction](#memory-and-eviction)).
- **Keep these files in a directory of their own, outside the config file's directory.** anvil reads them
  once, before it [confines itself](#the-envelope), and the sandbox then grants nothing for them. But it
  does grant the config file's whole directory, read-only, with everything below it: a key at
  `/etc/anvil/peers/edge-a.key` beside a config at `/etc/anvil/anvil.toml` would stay readable by the
  running process. Hence `/etc/anvil-peers/` here, beside the config's directory and not inside it.
- **A both-way extended key usage.** If a certificate has an extended key usage at all, it needs both
  `serverAuth` and `clientAuth`: a node is the client on some links and the server on others. With one
  missing, a link comes up from one side only, 3 seconds late, or not at all.
- **Write EC keys with `ecparam` as above.** A key that spells its curve out in full (LibreSSL's
  `genpkey` does) is refused at start as `does not match the certificate`.
- **anvil does not renew these.** They are checked when a link connects, not while it is up: a link
  already up outlives its certificate's expiry, and the next reconnect fails. Reissue before the end date.
- **A new certificate takes a restart or a binary upgrade.** The three files are read once, at start. A
  [reload](#restart-reload-and-upgrade) does not read them again, even at the same paths, and says so.
- **To change the CA**, put the old and the new CA certificate together in `ca.crt` on every node and
  restart each, then give each node a certificate from the new CA and restart it, then take the old CA out.

### Full mesh, at most 8 nodes

**Every node lists every other node, and every pair needs a direct link.** A node sends what it counted
itself, and gives a node back what that node counted earlier; it never passes on a third node's counts. So
with `edge-a` linked to `edge-b` and `edge-b` to `edge-c` but no link between `edge-a` and `edge-c`, those
two never see each other's counts. `validate` sees one node's config and cannot check this, and says so
in one line whenever a node is listed (`peers: edge-a and 1 other node; the node list must be a full mesh
...`): read `show-peers` on every node after a change.

- At most 8 nodes, this one included: `validate` refuses more than 7 `[peers.nodes]`
  (`[peers] lists at most 7 other nodes`), and a node's own name among them.
- Each pair keeps one connection. **The node with the lower name dials first** (names are compared as
  text, so `edge-a` dials `edge-b`), and tries again after a failure with a delay that starts at 250 ms and
  doubles up to 10 seconds. A higher-named process that has had no link to a node for 3 seconds dials too,
  and once a link it dialed itself has ended it redials with those delays. Whichever way a link came about,
  it carries counts both ways.
- A node is accepted only if its certificate chains to `ca`, carries the name it claims as a DNS name, and
  that name is one of this node's `[peers.nodes]`. A node that lists this one but is not listed here keeps
  dialing and is refused each time (`peer refused ... reason=not a configured node`, at most one such line
  in 10 seconds).
- The nodes must agree on each shared table (see below) and should run the same rules in front of it: a
  `set_real_ip` rule on one node only counts the same client under two keys.

### What is shared

For a table with `shared = true`: `http_req_rate`, `http_err_rate` and every `gpc`. A read on any node is
the sum of what every node counted.

- **`conn_cur` is never shared.** It counts the connections open on this process, and a `rate` on it reads
  that local number on every node. So a per-client connection limit is per node: a cluster of N nodes
  allows a client N times as many connections. A table that stores only `conn_cur` cannot be shared
  (`stores only conn_cur, which is never shared`).
- **Tables are matched by name, and must be defined alike**: the same `key` (and header or variable name),
  for `src_ip` the same `ipv6_prefix`, and the same shared counters with the same windows. Two nodes that
  define a table differently do not exchange it; `show-peers` counts it under `tables_refused` and the log
  says `peer tables not exchanged: definitions differ`. `size`, `expire` and `conn_cur` may differ. A table
  that only one of two nodes shares is simply not exchanged between them.
- An entry a peer's count made is an entry like any other: it counts toward `size`, is kept alive by new
  counts from any node, and can evict another. `show-stick` `entries` includes them; its `totals` count
  this process's own requests only.
- At most 64 shared tables, each with a name of at most 64 bytes.
- A shared table holds more per entry than an unshared one, and more with every node: see
  [Memory and eviction](#memory-and-eviction).

### Clocks

**The nodes' clocks must be synchronized** (NTP or chrony, as on any cluster). A shared table numbers its
windows from the wall clock, so that every node means the same minute by "this minute"; an unshared table
does not use the wall clock at all.

- When a link connects, the two nodes measure the difference between their clocks. If it is more than a
  tenth of the shortest window of the tables they share, anvil logs `peer clock offset above a tenth of the
  shortest shared window; synchronize the clocks` with `offset_ms` and `limit_ms` (6000 for a one-minute
  window). **The link is not refused**: a count that is somewhat off is better than none. The warning means
  the nodes disagree by that much about where a window begins, so shared counts are that much less exact;
  fix the clocks. It is written when a link connects, not while the offset lasts.
- `show-peers` shows the offset as `clock_offset_ms`. It is measured when a link connects and **not again
  while the link is up**: after a clock is stepped, the number is stale until the link reconnects.
- A count stamped more than one window ahead of this node's clock is ignored and counted in
  `updates_ignored`. A count this node holds that turns out to be more than one window ahead of its own
  clock (the clock was stepped back) is dropped: the one case in which a shared count goes down. So nodes
  whose clocks are two windows or more apart stop sharing in effect: each enforces on its own count, and
  `updates_ignored` rises on the node that is behind.
- **A node restarted after its clock was stepped back does not get its earlier counts back.** A process
  is known by the time it started, and a node takes no counts for a process of its own that started
  later than itself, so what the earlier process counted is refused by the new one (and counted in its
  `updates_ignored`). The other nodes keep those counts and enforce on them until they age out.
- `show-stick` counts both for each shared table, since the table was made: `too_far_ahead` for the counts
  ignored, and `resets` for the windows dropped. **A `resets` that rises means this node's clock was
  stepped back and limited clients were given a new allowance**; neither should move on a healthy cluster.
- **A shared table needs windows of at least 10 seconds.** Ordinary clock error is a large part of a
  shorter window, so `validate` refuses it (`is shared and has a window under 10 seconds`). A short-window
  limit stays per node, in an unshared table. A `gpc` counter uses the table's longest window.

### Lag, limits and unreachable peers

A node sends its changes every 100 ms. Until a count arrives, the other nodes do not know of it.

- **A limit can be exceeded by what a client sends during the lag: one 100 ms batch plus the network time,
  on each node it uses.** A client that spreads its requests over N nodes can pass the limit by about N
  times what it sends in that time. An exact limit takes one node; a shared one is close.
- **With a peer unreachable, each node enforces on its own count plus the last counts it received**, which
  age out with their windows. Nodes fully cut off from each other each allow the limit, so a client that
  reaches all N gets up to N times the limit until the links return. When they do, each side sends its whole
  tables again and the counts add up; nothing is counted twice.
- A link sends at most 100 frames a second of at most 512 updates each, about 51,000 updates a second (an
  update is one counter of one key). Up to 65,536 updates wait in a link's queue. Past that the queue is
  dropped and the link sends its whole tables again instead (`peer send queue overflow: queue dropped, full
  resync`): bounded memory, paid for with a later catch-up. While a link sends its whole tables, the
  changes made meanwhile go out between the frames and are not held back, so the lag stays near one batch
  as long as the nodes change fewer counts a second than a link carries. Above that pace the queue
  overflows again and again, `resyncs` keeps rising, and the peer is as far behind as one pass over the
  tables takes.
- More than 200 frames arriving on a link within one second closes it (`peer flood: more than 200 frames a
  second, link closed`), and it reconnects with the usual delay.

Fixed limits, none configurable:

| What | Limit |
|---|---|
| Nodes, this one included | 8 |
| Links from one node | 2 (its two processes during a binary upgrade); a third replaces the oldest |
| Batch interval | 100 ms |
| One frame | 512 updates, 65,536 bytes |
| Frames sent on a link | 100 a second |
| Frames accepted on a link | 200 in any second |
| Send queue of a link | 65,536 updates |
| Keepalive | a ping every second; a link silent for 5 seconds is closed |
| TLS handshake and hello | 5 seconds |
| Handshakes under way at once | 2 from each configured node's address; 4 from all other addresses together |
| Redial delay | 250 ms, doubling to 10 seconds, each shortened at random by up to half |
| Origins in one entry | 2 of each node, 16 in all (see [Restart, reload and upgrade](#restart-reload-and-upgrade)) |

### Restart, reload and upgrade

Each running process counts under its own *origin*: the node's name plus the time the process started
(`incarnation` in `show-peers`, in Unix milliseconds). A read sums every origin an entry holds.

**Restart.** A restarted process is a new origin and starts with empty tables. As soon as a link connects,
each side sends its whole shared tables: what this process counted, what the node's earlier processes
counted, and what it holds *for the other node*. That is how the node gets its own earlier counts back,
how a node restarted after it learns them too, and why **a restart does not reset a limit** while another
node is up, nor does restarting the nodes one after another. The old origin stays beside the new one and
ages out with its windows.

- **Restart one node at a time, and wait until its links are `up` in `show-peers` and the tables have had
  time to arrive (see the pace below) before the next.** A node passes on its earlier counts as it holds
  them when a link connects. Two nodes restarted at the same
  moment can each miss what the other counted before, even with a third node up (the third still has it
  all, and enforces on it).

- Until its first link is up, the restarted node enforces on what it has counted since the start alone. A
  lower-named node dials at once; a higher-named one is dialed by its peers on their next attempt (up to 10
  seconds apart by then) or dials itself after 3 seconds.
- The tables arrive at the pace of a link, about 51,000 updates a second: a table with a million live keys
  and one shared counter takes 20 seconds or more. More, because a resync carries the sender's own counts,
  its earlier processes' and every origin it holds for the receiving node, each an update of its own.
- **A process that exits does not send its last batch**: up to 100 ms of its counts, and whatever was still
  queued, are lost to the other nodes.
- Counts live in memory only. If every node is down at the same time, they are gone.
- An entry holds at most 2 origins of one node, and 16 in all (8 nodes with 2 each), so no node can use
  up another node's room, whatever it sends. Two is what a restart needs (the new process and the one
  before it) and what a binary upgrade needs (the old process and the new one). The old origin has aged
  out up to two windows later; it then adds nothing to a read, and the node's next origin takes its place.
- **A node restarted or upgraded twice or more within two windows is counted low for that time.** A
  process keeps its own running count and, as one, everything its node's earlier processes counted: for
  each window the larger of their counts instead of the sum. It passes them on that way when a link
  connects, and a node that held two of them apart keeps them as one from then on (at the latest when a
  third origin of that node arrives while two are still live). The read is then short by the smaller of
  the two, for that node's counts only, until they age out. It is never under the largest of them and
  never above what was counted, and the other nodes' counts are not touched. Wait two windows between
  restarts of one node where an exact count matters. `show-stick` counts each time it happens under
  `folds`.
- The 16 can only be passed when reloads have replaced nodes within two windows (a removed node's
  origins stay until they age out). Then an aged origin is dropped for the new one; if none has aged, the
  new origin's counts for that entry are refused and counted in `updates_ignored`, and in `show-stick`
  under `origins_full`.

**Reload.** A reload can add and remove `[peers.nodes]` and change an `addr`. Links to the nodes that stay
are not touched unless a shared table was added, removed or replaced.

- A table whose `shared` setting flips **starts empty**, like any table a
  [reload replaces](#reload); every link then reconnects and sends everything again.
- A removed node's link is closed and what it sent ages out. If that node still lists this one it keeps
  dialing and is refused (see [Full mesh](#full-mesh-at-most-8-nodes)); take the node out of both configs.
- **`name`, `bind`, `cert`, `key` and `ca` are fixed for the life of the process**, and so is having a
  `[peers]` section at all. A reload that changes one is refused as a whole (`[peers] name, bind, cert, key
  or ca changed; a peers listener change takes a restart (or a binary upgrade)`, or `[peers] was added` or
  `was removed` with the same ending).
- A reload does not read the three files again. When one of them no longer has the length and modification
  time it had at start, every reload goes through and warns, naming the ones that changed: `[peers] cert,
  key changed on disk since anvil started; this process keeps what it read then, and the new files take
  effect after a restart (or a binary upgrade)`. The warning names settings, never a path. A tool that
  rewrites identical files also triggers it, and a replacement of the same length with the same
  modification time is not noticed. One that is missing or cannot be reached is not a change to report:
  the reload is refused, as `validate` refuses it.

**Binary upgrade.** The peers listener is not handed over. The new process of a
[binary upgrade](#binary-upgrade) binds its own on the same address and reads the three files fresh (so an
upgrade, even to the same binary, loads a new certificate). It is a new origin with its own links, and the
old process keeps its links and its origin until its drain is over. **For the length of the drain the other
nodes see two origins for the node, and one peer in `show-peers`, `up`**; when the old process exits, the
peer's `disconnects` goes up by one. What to expect:

- The new process of a **lower-named** node dials at once and has the node's earlier counts back as soon
  as its link is up.
- The new process of a **higher-named** node is not dialed, because its peer still has a link to the old
  process. It dials after 3 seconds, so **for its first 3 seconds it has no link** and enforces on what it
  has counted itself: a limited client gets a new allowance on that node for that long.
- What the old process counts while it drains reaches the other nodes at once, but **not the new process
  of its own node**, which received the node's counts when its link connected. The upgraded node reads low
  by what the old process served on the connections it still held, until those windows age out; the other
  nodes read the full sum. A node that is then restarted has its counts back only from what its peers hold, and
  can be short by the same amount for the same time.
- **The old process does not see what the new one counts either.** The two are not linked to each other,
  no other node passes counts on, and a process ignores counts for a later process of its own node (if a
  peer sends its whole tables to the old process meanwhile, they show in its `updates_ignored`). On the
  connections it still holds, the old process enforces on its own count, the node's earlier ones and the
  other nodes', so a client can get there what the new process served on top, until the drain ends.
- The old process's last batch is lost when it exits, as at any exit.

### `show-peers`

`anvil admin show-peers` answers with node names and numbers only: never a key, an address or a path.

```json
{
  "incarnation": 1798007721304,
  "node": "edge-a",
  "ok": true,
  "peers": [
    {
      "clock_offset_ms": 1,
      "disconnects": 0,
      "node": "edge-b",
      "queue": 0,
      "resyncs": 1,
      "since_last_message_ms": 77,
      "state": "up",
      "tables_agreed": 1,
      "tables_refused": 0,
      "updates_ignored": 0
    }
  ]
}
```

Without `[peers]` the answer is `{"ok":true,"peers":[]}`.

| Field | Meaning |
|---|---|
| `node` (top) | This node's `name`. |
| `incarnation` | When this process started, in Unix milliseconds: its origin. A restart or an upgrade gives a higher one. |
| `peers[].node` | A configured node. One entry per node, also while two of its processes are linked. |
| `state` | `up`: at least one link to the node. `connecting`: this node is dialing it or in the handshake. `down`: no link, and waiting to redial or to be dialed. |
| `since_last_message_ms` | Time since anything arrived from the node, a keepalive included. About 1000 or less on a healthy link; null if nothing ever arrived. |
| `clock_offset_ms` | The node's clock minus this one's, measured when the link connected (see [Clocks](#clocks)). Null before the first link. |
| `queue` | Updates waiting to be sent to the node. Near 0 on a healthy link; it never passes 65,536. |
| `resyncs` | Times this node began sending its whole tables to the node: once for each link that connected, and once for each queue overflow. |
| `tables_agreed` | Shared tables exchanged with the node. It should equal the number of tables both share. |
| `tables_refused` | Tables both nodes share under one name with different definitions. Anything but 0 is a config error. |
| `updates_ignored` | Counts received and not taken: for a third node's origin, for a later process of the sender than the one on the link, for a later process of this node than this one, for an unknown counter, for a window more than one ahead of this clock, or for an entry with no room for another origin. 0 on a healthy cluster; the old process of a binary upgrade may count the new one's here while it drains. |
| `disconnects` | Links to the node that ended. |

With two links to a node (it is being upgraded), `clock_offset_ms`, `tables_agreed` and `tables_refused`
are those of its newer process and `queue` is the larger of the two. The counters start at 0 with the
process, and again for a node removed and added back by reloads.

#### Peer log lines

Peer events are warnings on stderr, with `node` (this node) and `peer` (the other node's configured name,
or `unknown` until a connection has proven a name). Each kind is written at most once in 10 seconds for
each peer, so a flood cannot fill the log. No line holds a key.

```text
2026-12-23T18:46:28.658580Z  WARN anvil_peers::mesh: peer dial failed node=edge-a peer=edge-b reason=connection error
```

| Message | Means |
|---|---|
| `peer dial failed` | This node could not connect or finish the handshake. `reason=connection error`: nothing answers at the `addr`, or the other side dropped the connection, and its own log says why (`peer refused`). `tls handshake failed`: the certificates do not verify (another CA, an expired certificate, a name the certificate does not carry). `answered with another node's name`: the `addr` belongs to a different node. `handshake timed out`: no answer within 5 seconds. |
| `peer refused` | An incoming connection was turned away: `tls handshake failed`, `certificate does not carry the claimed name`, `not a configured node`, `protocol version differs` (the nodes run anvil versions that do not speak the same peer protocol), `handshake timed out`, or `too many handshakes at once from this source`. |
| `peer link lost` | A link that was up ended: `closed by the peer` (it restarted, or reloaded its tables), `silent for 5 s`, `connection error`, `peer stopped reading`. |
| `peer clock offset above a tenth of the shortest shared window; synchronize the clocks` | See [Clocks](#clocks). |
| `peer tables not exchanged: definitions differ` | See [What is shared](#what-is-shared). |
| `peer send queue overflow: queue dropped, full resync` | More changes than the link carries; see [Lag, limits and unreachable peers](#lag-limits-and-unreachable-peers). |
| `peer flood: more than 200 frames a second, link closed` | The peer sent faster than any anvil does. |

### Why the link is never cleartext

**Table keys cross the link**: client addresses, and the values of the headers and variables that tables
are keyed on (a value longer than 256 bytes crosses as its SHA-256, as it is stored). That is why there is
no cleartext mode and no option to skip verification. Every link is TLS 1.3 with a certificate on both
sides, and a node is let in only with a certificate from `ca` that carries the name it claims, for a name
this node lists. Keys are never written to a log, an error or an admin answer.

- **Firewall the peers port so that only the nodes' addresses reach it.** Authentication keeps a stranger
  from linking up, not from connecting and starting a handshake.
- anvil runs at most 2 handshakes at once from each configured node's `addr`, and at most 4 from all other
  addresses together. A node whose connections do not arrive from its configured address (it is behind
  NAT) shares those 4 with every stranger, and a flood of connections to the port can delay its link. Use
  addresses the nodes see each other under.
- A node with a valid certificate is trusted with what the link carries: it sees the keys the other nodes
  count, and it can raise counts (so it can get any client refused everywhere). It cannot lower a stored
  count, speak for a third node, or make another node hold more than its tables' `size`. It can evict:
  a count it sends for a new key takes an entry like any other, so by sending enough keys of its own it
  fills a shared table and pushes other clients' entries out, counts and all (see
  [Memory and eviction](#memory-and-eviction)). A limited client whose entry goes starts again from zero.
  It can do so fast: a link accepts up to 200 frames a second of 512 updates each, about 102,400 updates
  a second (twice what an honest node sends), so one such node turns over a table of 100,000 entries in
  about a second, and keeps doing it for as long as it is linked. Take a node whose key may be stolen
  out of every other node's `[peers.nodes]` and reload them.

### What this is not

- **It does not move the public address between nodes.** Which node a client reaches, and what happens
  when one fails, is the platform's job: an address that moves to a standby (VRRP with keepalived, or a
  cloud's reassignable address), or a load balancer or health-checked DNS in front of several nodes. Peers
  make the limits hold whichever node gets the traffic. Two examples follow this list.
- **It does not share certificates.** Every node needs the certificates it serves, on its own disk. ACME
  state is not shared either: with `[acme]` on more than one node, each orders its own certificates, and an
  HTTP-01 or TLS-ALPN-01 validation succeeds only if it reaches the node that asked. Until anvil covers
  this, run `[acme]` on one node and provide the other nodes with the certificates yourself.
- **Nothing but shared stick-table counters crosses the link**: not `conn_cur`, upstream health,
  `set-server` states, the adaptive upstream limits, the tarpit count or the x402 replay record. Each node
  keeps its own.
- **It is not HAProxy's peers protocol**, which has no authentication. An anvil node cannot join an
  HAProxy peers section, and counters do not carry over from one.

**Example: an address that moves, with keepalived.** Two hosts on one network segment; clients use
`192.0.2.10`, which one host holds at a time. keepalived on each host, the same file but for `priority`:

```text
vrrp_script anvil_alive {
    script "/usr/bin/curl -fsS -o /dev/null --max-time 1 http://127.0.0.1:8080/healthz"
    interval 2
    fall 2
    rise 2
}

vrrp_instance edge {
    state BACKUP
    interface eth0
    virtual_router_id 51
    priority 100                # 90 on the other host
    advert_int 1
    virtual_ipaddress {
        192.0.2.10/24
    }
    track_script {
        anvil_alive
    }
}
```

The check is a real request: `/healthz` here is a path anvil answers itself, with a `respond` rule on a
cleartext listener bound to `127.0.0.1:8080`; use a listener and path of your own. A check such as
`pgrep -x anvil` only sees a process that is gone: an anvil that is running and no longer answering
requests would keep the address.

On the anvil side, give the client listeners a wildcard `bind` (`0.0.0.0:443`), so that a host serves the
address the moment it gets it and can start without it. `[peers] bind` and each `addr` are the hosts' own
addresses, never the one that moves. Both anvils run all the time and stay linked, so the standby already
holds every count when the address arrives, and the limits go on as if nothing had moved. The connections
open at that moment are lost; clients reconnect.

**Example: a load balancer in front, every node serving.** A cloud's load balancer (or DNS that answers
with the healthy nodes) spreads clients over the nodes and stops sending to one whose health check fails;
point the check at a path each anvil answers itself. This is where a shared table matters most: each
client's requests land on several nodes, and without `shared = true` each node would allow the full limit.
If the balancer connects to anvil itself and names the client in a header, every node needs the same
[`[trusted_proxies]`](../README.md#trusted-proxies-and-client-ips) entry and a `set_real_ip` rule before
its `track` rule. Without them every client counts under the balancer's address, on every node. **Put
only the balancer's own addresses in that list**, never the range it sits in: whoever connects from a
listed address chooses the client address its requests are counted under, and so walks past every
per-client limit.

## WebSocket and HTTP/1 upgrades

An upgrade (WebSocket, or any other protocol over `Upgrade`) is passed through on HTTP/1.1,
cleartext or TLS. HTTP/2 requests are unchanged: extended CONNECT is not supported.

```toml
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
upgrade_idle_timeout = "10m"   # default 10m, 1s to 24h
```

A request is an upgrade candidate when all of these hold. Otherwise `Connection` and
`Upgrade` are stripped, as for any request.

- It is HTTP/1.1 and has no body (no `Content-Length` above 0, not chunked).
- `Connection` names `upgrade` and nothing besides `keep-alive` and `close`.
- `Upgrade` lists at least one well-formed protocol, and none of them is `h2c`.
- No payment is required of it (the [x402 payment gate](#x402-payment-gate) never tunnels).

A candidate is an ordinary request until the upstream answers: rules, rate limits and header
operations apply, `Upgrade` goes upstream as the client sent it with anvil's own
`Connection: upgrade` (never the client's `Connection`), and the
upstream's `timeout` bounds the wait for the response head. Any answer other than 101 is
relayed as usual and the connection stays open. A 101 is relayed only when it is HTTP/1.1,
its `Connection` names `upgrade`, and its `Upgrade` lists only protocols the client listed
(compared whole, without case); otherwise, and for any 101 to a request that is not a
candidate, the client gets 502 and the upstream connection is closed. Response header
operations apply to the 101, except that anvil writes its `Connection` and `Upgrade` itself.

After the 101 the connection is a tunnel: bytes are relayed both ways, unread and unlogged.
The upstream's `timeout` no longer applies. A tunnel ends when:

- a side closes or fails: the close is passed on, and the other direction has 5 seconds to
  finish;
- no byte crosses either way for `upgrade_idle_timeout`, or one side accepts none of what
  waits for it for that long;
- a [process drain](#process-drain) (also the one after a binary upgrade) reaches
  `drain_cap`. A drain, or a reload that retires the listener, does not close it before.
  A tunnel on a retired listener does not keep the old config loaded: once none of that
  listener's connections can send another request, the old snapshot (its health checks, DNS
  refreshes, handlers, ASN database and pools) is released while the tunnel runs on.

Until it ends it counts against `max_connections`, `max_connections_per_ip`, `conn_cur`, the
upstream's `max_connections` and its open connections, and its upstream connection is never
reused. A reload applies a new `upgrade_idle_timeout` to new tunnels only.

The access log writes one line when the tunnel ends, with `outcome` `upgrade`, `status` 101,
`bytes_client_to_upstream`, `bytes_upstream_to_client` and `tunnel_ms`.

Before enabling WebSocket routes:

- A tunnel holds its connection slots for as long as it lives, and traffic keeps it alive.
  `max_connections_per_ip` defaults to 256 per address, one IPv6 /64 being one address (peers
  in `[trusted_proxies]` are not counted),
  so lower it or add a `conn_cur` rule if that is too many, and
  size the upstream's [`max_connections`](#max_connections) for the tunnels you expect.
- A candidate sent with `Expect: 100-continue` is answered `100 Continue` and then the 101.

## Handlers and click_redirect

A handler is compiled-in Rust that answers a request itself instead of forwarding it to an
upstream. A rule names it with `then = [{ handler = "<name>" }]`, a terminal action in
listener and site rules. There is no plugin loading: anvil registers each built-in handler
by name when its `[handlers.<name>]` block is present. `validate`, `explain`, `run` and
reload refuse a name that is not registered (`unknown handler`), and a bad block. Each
reload builds the handlers again from the new config; `reload-map` keeps the running ones.
`explain` prints `decision: handler <name>` and runs nothing. The built-in handlers are
`click_redirect` and [`static_files`](#static_files).

A handler is given a read-only view of the request: the method, the path (percent-decoded
once, repeated slashes collapsed, no query), the headers the client sent (without
`Payment-Signature` or a `Payment` credential on a route the [x402 payment gate](#x402-payment-gate) charges: only
anvil sees the payment), and the client IP as `set_real_ip` left it. Request header operations are for upstreams and do not change that
view, and an HTTP/2 request has no `Host` header in it. Every response header operation
applies to a handler's answer; anvil's own handler errors get only the `always` ones. anvil
writes the framing and drops hop-by-hop headers.

Fixed limits, for all handlers together:

| Limit | Answer past it | Access-log `term` |
|---|---|---|
| 1024 calls in flight in the process | 503 | `handler_limit` |
| (HTTP/2) no room for the answer from `h2_handler_room_per_client` or `h2_handler_room` within `body_timeout` | 503 | `handler_limit` |
| (HTTP/2) no room, at once, for a [`forward_auth`](#forward_auth) refusal page: a full room, or a handler answer waiting for room | 503 | `handler_limit`, with `auth` `denied` |
| 10s per call | 504 | `handler_timeout` |
| 1 MiB response body, status 200 to 599 (a panic counts here too) | 500 | `internal` |

There is no per-client share of the 1024. A client that goes away cancels its call (on
HTTP/1 a half-close after the request counts as gone), and nothing is written. Blocking
file work (a [`static_files`](#static_files) open and read) cannot be cancelled: a call
given up on keeps its place in the 1024 until that work ends, so a hung filesystem fills
the cap (503s) rather than piling up blocked threads past it.

### click_redirect

> **Replacing an HAProxy Lua click redirect.** anvil sends `GET <click_server_url>` with the
> token in the query parameters named by `token_params` (default `token`), the client IP in
> `X-Forwarded-For` and the client's `User-Agent`, and reads `destination_url` from a JSON
> object. The HAProxy Lua click redirect this handler was checked against (reviewed
> 2026-12-02) sends `?click_id=<token>`, so replacing it needs `token_params = ["click_id"]`
> and no `click_id` in `click_server_url`. Check the rest of the request against your own
> click server before real use.

It takes a token from the path, asks the click server where that visitor should go, follows
that URL's redirects itself, and answers a 302 to where the chain ended. A worked example,
using the path pattern of the design's own example:

```toml
[handlers.click_redirect]
click_server_url = "http://click.internal:8080/click"   # the full endpoint URL

[[listeners.rules]]
match = { path = { regex = "^/A[a-zA-Z0-9]{5,10}$" } }
then = [{ handler = "click_redirect" }]
```

For `GET /Aabc12345` from `203.0.113.9`:

1. The token is `abc12345`: the path after `token_prefix`.
2. anvil calls `GET http://click.internal:8080/click?token=abc12345` (the default
   `token_params`; with `token_params = ["click_id"]` it is `?click_id=abc12345`) with
   `X-Forwarded-For: 203.0.113.9`, the visitor's `User-Agent`, `Accept: application/json`,
   `Host` and `Connection: close`.
3. The click server answers, say, `{"destination_url": "https://offer.example/start"}`.
4. anvil fetches that URL. It answers 302 to `https://www.offer.example/landing`, which
   answers 200.
5. The visitor gets `302` with `Location: https://www.offer.example/landing`.

| Field | Default | Meaning |
|---|---|---|
| `click_server_url` | required | The endpoint, `http` or `https`, with a host, no userinfo and no fragment, at most 2048 bytes. The token is added to its query (see `token_params`); a query it already has is kept, before the token. |
| `token_prefix` | `"/A"` | What the path starts with. It begins with `/`, has at most 64 characters of `A-Z a-z 0-9 / - _ .` |
| `token_params` | `["token"]` | The query parameter names the click server reads the token from. The token is added once under each name, in list order, after `click_server_url`'s own query. 1 to 8 names, each 1 to 64 characters of `A-Z a-z 0-9 - _ .`, none listed twice (case is ignored: `Token` and `token` are the same name). A name already in `click_server_url`'s query is refused (remove it from the URL): a URL copied with an empty `?click_id=` would otherwise send `click_id=&click_id=<token>`. Since a click server may read the query either way, that check ignores case, decodes each name (`tok%65n` is `token`) and splits the query on `;` as well as `&` (`?a=1;click_id=` has `click_id`). It holds for the default too, so a `click_server_url` with its own `token` parameter needs `token_params` set to other names. |
| `blocked_domains` | `["google", "bing", "yahoo"]` | Hosts never fetched or redirected to. An entry without a dot matches any label (`google` matches `www.google.co.uk`); one with a dot matches that host and its subdomains. Setting the list replaces the defaults. IP addresses are refused here. |
| `insecure_hosts` | `[]` | Hosts, matched exactly, whose TLS certificates are not verified, the click server included. Each such connection logs a warning naming the host. |

`blocked_domains` and `insecure_hosts` each hold at most 1024 entries. Certificates are
verified for every other host, against the system roots (which the `SSL_CERT_FILE` and
`SSL_CERT_DIR` environment variables can change). No proxy environment variable is read.

**Requests.**

- Only `GET` and `HEAD` run; other methods get 405 with `Allow: GET, HEAD`. A `HEAD` calls
  the click server too, and every destination is fetched with `GET`.
- The token is 1 to 64 ASCII letters and digits; anything else is 404 with no call.
- Destinations receive `Host`, the visitor's `User-Agent` (printable ASCII only, at most
  512 bytes), `Via: 1.1 anvil-click` (the [loop marker](#loops), the same in every
  deployment) and `Connection: close`. No cookie, authorization, forwarding header or other
  client header is sent anywhere.
- At most 10 redirects are followed (11 requests). The whole call, click server and every
  hop, has 5s; each connection has 1s for its TCP connect and TLS handshake together. None
  of these is configurable.
- Destination bodies are never read. A response head is limited to 16 KiB and 64 headers,
  a URL to 4096 bytes, and the click server's answer to 64 KiB.

**The destination guard.** `destination_url` and every redirect after it are checked before
anything is dialed:

- `http` or `https`, no userinfo, a host with no empty label, port 80, 443, 8080 or 8443;
- not a blocked domain;
- the name is resolved once per hop, **every** address in the answer must be globally
  routable unicast (loopback, private, CGNAT, link-local including cloud metadata,
  multicast, documentation, reserved and the IPv6 forms that embed IPv4 are refused), and
  the connection goes to the checked address, with no second lookup.

The guard knows address classes only. **Your own public addresses are not refused**, so a
destination can point back at this edge or at another public endpoint of yours (see
[Loops](#loops) for the one case anvil stops). The
configured `click_server_url` is not guarded, since it is commonly internal; its port is
not restricted either. Destination name lookups are limited to 256 outstanding in the
process (the click server has 64 of its own), so hanging names can use up the destination
slots until the resolver gives up.

**The answer.** Only a URL that passed the address check becomes a `Location`.

| How the chain ended | Answer |
|---|---|
| A 2xx, or a 3xx without a `Location` | 302 to that URL |
| A Cloudflare challenge (403 with `cf-mitigated: challenge`) | 302 to the challenged URL |
| Anything else once some URL answered a redirect (4xx or 5xx next, an error or timeout, a refused or blocked next URL, a bad `Location`, an 11th redirect) | 302 to the last URL that passed the checks and answered a redirect |
| No redirect yet: the destination answered another status (4xx, 5xx), or passed the address check and then could not be reached or did not answer | 302 to the destination |
| The destination was refused, blocked or did not resolve | 502, no `Location` |
| The click server failed: not 2xx (its redirects are not followed), unreachable, too slow, over 64 KiB, not a JSON object, or no usable `destination_url` | 502, no `Location` |
| The request carries the loop marker (see [Loops](#loops)); the click server is not called | 508, no `Location` |

**Payment.** On a route the [x402 payment gate](#x402-payment-gate) charges, the gate runs
before the handler and settles on any 2xx or 3xx, so **a paid request is charged for the
302, a fallback 302 included**. A 502 is not charged. The click server has been called
before settlement, and a failed or [pending](#pending-and-repeated-payments) settlement replaces
the answer. As on every paid
route, a method other than `GET` and `HEAD` gets 405 from the payment gate, before the
handler.

**Logs.** The access log line of a request the policy gave to `click_redirect` has a
`handler` key with the name and `upstream` null. Every answer the handler itself writes
(302, 404, 405, 502 and 508) is logged with `outcome` `handler` and `term` `ok`, so alerts
on `term` do not see click failures; the stderr line below gives the reason. When anvil
answers in place of the handler (503 `handler_limit`, 504 `handler_timeout`, 500
`internal`) the line has `outcome` `error`, and still the `handler` key. On a paid route
the key and `outcome` `handler` are there even when the handler was never called: a 402
from the payment gate (`x402` `challenged`, `invalid` or `facilitator_error`), or its 405
(`method_not_allowed`), never reached
it, so check the `x402` field. A `pending` line can be either: the gate answers it without
the handler for an earlier payment, and after it when this request's own settle ends that way. Each call with a valid method and token that runs to its end
also writes one `INFO` line to stderr:

```text
click_redirect token=abc12345 hops=2 click_ms=12 total_ms=230 final_host=www.offer.example outcome=redirect reason=final
```

`outcome` is `redirect`, `fallback` or `failed`; `reason` says how the chain ended (for
example `refused_address`, `blocked`, `status`, `hop_limit`, `click_status` or `loop`).
The token is in this line (and, as part of the path, in the access log). No destination
path or query, header or click server answer is logged.

#### Loops

A destination, or a redirect on the way, can point back at the click route of this edge,
which passes the destination guard (it is a public address). Each level would then call the
click server again and hold one of the 1024 handler slots until the 5s budget ends. To stop
that, every destination request carries `Via: 1.1 anvil-click`, and `click_redirect`
answers 508 with no `Location` (stderr `outcome=failed reason=loop`), before it calls the
click server, to any request whose `Via` names `anvil-click` as its received-by, in any
`Via` field, any comma-separated element and any letter case. A `Via` that an ordinary
proxy adds (`1.1 varnish`) is not refused. The first click itself then ends like any
destination that answered 5xx: a 302 to the destination, which the visitor's next request
turns into a new click.

What this does not catch:

- A loop through an intermediary that drops or replaces `Via` (some CDNs and proxies do).
- A destination server that makes a new request of its own back to the click route (a
  fetch, not a redirect): that request carries no marker.

And one it refuses on purpose: a destination that is itself a `click_redirect` route,
on this edge or another anvil, gets 508, so two click routes cannot be chained.

So also put a [rate](#rate-limits-and-tarpit) or `conn_cur` rule in front of handler
routes, keyed on the client IP, to bound what any one source can start.

### static_files

Each `[handlers.static_files.<name>]` block registers a handler named `<name>` that answers
GET and HEAD with a file under `root` (any other method is 405 with `Allow: GET, HEAD`):

```toml
[handlers.static_files.docs]
root = "/srv/www/docs"
fallback = "index.html"   # optional: answers a GET/HEAD that found nothing (an SPA shell)

[[sites.docs.rules]]
then = [{ handler = "docs" }]
```

| Key | Default | Bounds and meaning |
|---|---|---|
| `root` | required | The directory served. See the rules below. |
| `fallback` | none | A file name under `root` that answers a GET or HEAD that found nothing. |
| `index` | `["index.html"]` | 1 to 8 plain file names tried, in order, for a directory. See [index and try_files](#index-and-try_files). |
| `try_files` | `[]` | 0 to 8 templates tried, in order, for every request path. See [index and try_files](#index-and-try_files). |
| `precompressed` | `[]` | Any of `"br"`, `"zst"` and `"gz"`, none twice: compressed copies to send in place of a file. See [Precompressed files](#precompressed-files). |
| `error_pages` | none | A file under `root` for each of the statuses 404, 405 and 500. See [Error pages](#error-pages). |
| `deny` | `[]` | At most 16 name endings that are never served. See [deny](#deny). |

Every file is answered with validators, and conditional and range requests are honoured; see
[Conditional and range requests](#conditional-and-range-requests). For `Cache-Control`, see
[Cache headers](#cache-headers).

- `root` must be a directory. A relative `root` is relative to the config file's directory
  (as map, list and `[asn]` paths are), not to the directory anvil was started in. Since
  `root` may not be inside the config file's directory (below), a relative `root` has to
  lead out of it, as `../www` does.
- `root` may not expose anvil's own files. `validate`, startup and every reload refuse a
  `root` that is, sits inside, or holds any of: the config file's directory (so the config,
  its `conf.d` and anything kept beside them); where the config file leads, when it is a
  symbolic link; the `conf.d` directory and where each `conf.d` file that is a link leads;
  the `[acme]` store and where a link in it leads; `[tls] cert_dir` and where each link in it leads (the target
  directory of a linked directory, the directory holding the target of a linked file, as
  certbot's `live/` links lead into `archive/`); the directory of `[global] admin_socket`;
  the directory of `[x402] credentials_file` or `challenge_key_file`, or of an `[acme.dns.<label>] credentials_file`;
  the directory of `[peers] cert`, `key` or `ca`; and, for any of these files that is a link
  (or a chain of links), the directory holding the file it leads to. With a `static_files`
  root configured, a config that names one of these files through a link that leads nowhere
  (the file itself, or a directory above it) is refused, since where the file will be cannot
  be told. A file that is only missing is guarded where it is written. Where anvil's user may
  not reach the file, a `validate`, start or reload that goes through warns, naming the
  setting, that where it leads was not checked. A `root` that is one of these directories under another name,
  is one that holds it under another name, or lies under another name of it (macOS's
  `/System/Volumes/Data/...`, a bind mount) is refused too. A mount placed inside a `root`,
  or a mount of a directory below one of these, is not seen. Nor is one seen when the config
  names one of these files through a mount of a directory inside the `root`.
- `root` may not be, hold or sit inside a system directory that keeps secrets or kernel
  state: `/etc` (so `/etc/letsencrypt` and `/etc/ssl/private`), `/root`, `/proc`, `/sys`,
  `/dev`, `/boot` and `/run`. On macOS `/System/Volumes/Data` counts as a broad directory. It also refuses a `root` that is or holds `/` or one of the
  other broad directories the [sandbox](#sandbox) never grants whole (`/home`, `/usr`,
  `/var`, `/tmp`, `/opt`, `/srv` and `$HOME`); a directory beneath one of those
  (`/srv/www/docs`) is fine.
- `root` may not be or sit beneath a hidden directory: a `root` whose resolved path has
  any segment starting with `.` (`~/.ssh`, `/srv/site/.git`, `~/.local/share/www`) is refused.
- Paths are compared with symbolic links resolved, and the error names the file that set
  the root (a `conf.d` file, when one did), `[handlers.static_files.<name>] root`, the path
  and what it collides with. A `root` that
  does not exist or cannot be resolved is refused too. The root is resolved once, at load,
  and the check, the sandbox and the handler all use that one resolved path.
- Symbolic links inside `root` are never followed. The request path (percent-decoded
  once) is opened beneath `root` one segment at a time, each segment relative to the
  directory opened before it, and a segment that is a link is a 404, never the
  `fallback`, even when the link leads to a file inside `root`. This is unlike nginx's
  default, and matches nginx `disable_symlinks on`. Because what is checked is the handle
  that is read, a file swapped for a link while a request is answered cannot be read
  through either. Deploy by copying files into the tree, not by linking them.
- Hard links are served. A hard link is a regular file like any other name of it, and
  nothing tells which name came first, so a file inside `root` that is a hard link to one
  outside it is answered. Making one takes write access inside `root` and the same
  filesystem, and deploy tools use them (`rsync --link-dest`, `cp -l`); keep write access
  to `root` to those who may publish there.
- `root` itself may be a link (a release `current -> releases/7` link, say): it is
  resolved when the config is loaded, and the handler holds that directory open. After
  pointing the link at another release, run `anvil reload`; until then the old release is
  served. Where the [sandbox](#sandbox) applies Landlock, the new release must be inside
  what was granted at startup (name the releases directory in `extra_read`), or the reload
  is refused and it takes a restart.
- Only a regular file or a directory is answered. A FIFO, socket or device in `root` is a
  404 that never falls back, and opening one never waits (a FIFO cannot hold a worker). A
  path that goes on beneath a regular file (`/a.txt/b`), or names one with a trailing `/`
  (`/a.txt/`), is a 404 that never falls back.
  A file or directory anvil cannot open (permission denied, `EACCES`) is a 404 that never
  falls back, too.
- A directory without a trailing `/` redirects (301) to add one: `Location` is the path
  percent-encoded (`/sub dir` redirects to `/sub%20dir/`), always a path on the same site
  starting with a single `/`, with the query string kept (`/docs?page=2` to
  `/docs/?page=2`). With a trailing `/`, its own
  `index.html` is served (opened the same way, so an `index.html` that is a link is a 404);
  `index` names other files to try. A directory without one, like
  a path that names nothing, is answered by `fallback` when one is set, and the `fallback`
  file is opened the same way; a `fallback` that is missing, a directory or a link is a 404.
  `try_files` replaces all of this; see [index and try_files](#index-and-try_files).
- Hidden and backup files are never served: a request path with a segment that starts
  with `.` (`.env`, `.git/config`, `.htpasswd`), except a segment that is exactly
  `.well-known`, or a segment that ends in `~`, `.swp`, `.swo`, `.bak`, `.orig`, `.old`, `.tmp` or `.save`
  (in any letter case) is a 404, and never falls back to `fallback`. A compressed copy of
  such a file is refused the same way: `.gz`, `.br` and `.zst` endings are taken off
  before the name is judged, however many there are, so `/site.bak.gz`,
  `/notes.txt~.gz` and `/dump.old.gz.br` are 404s, while an ordinary `/app.js.gz` is
  served. The check runs on the decoded path,
  so `/%2eenv`, `/.%65nv` and `/%2Egit/config` are refused too. Names are folded the
  way a case-insensitive filesystem (APFS, NTFS) folds them: letter case, and the
  characters such a filesystem reads as ASCII letters (the long s, the sharp s as `ss`,
  the Kelvin sign, the ligatures U+FB00 to U+FB06, and U+0149 as U+02BC followed by `n`).
  The dotted capital I (U+0130) and the
  dotless i (U+0131) are folded to `i` as well, as a precaution: APFS does not fold them,
  but a filesystem that compares in upper case or by Turkic rules may. So
  `/config.php.%C5%BFwp` (a long s, U+017F) is `config.php.swp` and refused. A name is
  never refused for holding one of these characters; only what it folds to is judged. A
  `fallback` with such a name is refused at load. Two things this does not cover: a
  filesystem that also treats compatibility forms as equal (ZFS with
  `normalization=formKC` or `formKD`, where a fullwidth letter is the ASCII one) is not
  matched by this folding, so do not serve from one where backup or denied names matter;
  and only the `.gz`, `.br` and `.zst` endings are looked past, so `/site.bak.xz` and
  `/site.bak.zip` are served unless [`deny`](#deny) names them.
- **Path rules do not protect files on a filesystem that ignores letter case.** A rule
  compares the request path byte for byte. APFS and NTFS (as they are usually set up),
  and an ext4 or f2fs directory with casefolding, do not: there `/MEMBERS/report.pdf`
  opens `members/report.pdf`, while a rule that matches `/members/` (a `deny`, a payment
  or rate-limit rule, a route to another handler) does not match that spelling. The
  hidden, backup and [`deny`](#deny) refusals of this handler allow for letter case and
  for dots and spaces at the end of a name, and for nothing else: where a file also has an
  8.3 short name (vfat, an SMB share of a volume that keeps them), `/GIT~1/config` opens
  `.git/config` and is not refused. A path rule allows for none of these. `anvil validate` warns when it can tell (`warning:
  [handlers.static_files.<name>] root ... is on a filesystem that ignores letter case
  ...`): it reads at most 64 entries of the root, takes the first whose name has an ASCII
  letter, looks that name up again with the case of its letters swapped, and warns when
  the same file answers. It writes nothing, looks at the root directory only (not at a
  directory beneath it that has a casefold flag of its own), and says nothing when it
  cannot tell (an empty root, no name with a letter). Serve from a filesystem that keeps
  names exactly as they are written, as Linux filesystems do unless set up otherwise.
- **Dots and spaces at the end of a name.** Some filesystems drop them when they open a
  name (vfat, many SMB shares): there `/dump.sql.` and `/site.bak%20` open `dump.sql` and
  `site.bak`. The hidden, backup and [`deny`](#deny) refusals leave the dots and spaces at
  the end of each path segment out before they judge it, on every filesystem, so those
  requests are refused; so is a file really named `site.bak.` on a filesystem that keeps
  the dot. A name whose trimmed form nothing refuses is opened as it was sent: `/report.pdf.`
  serves the file named `report.pdf.` where it is a name of its own, and `report.pdf` where
  the filesystem drops the dot. Path rules in the config are not folded this way: on such a
  filesystem a rule on `/report.pdf` does not match `/report.pdf.`, which opens the same
  file. Short names are not covered: where a file also has an 8.3 short name, that name
  (`/DUMP~1.SQL` for `dump.sqlite`, `/GIT~1/` for `.git/`) is judged as it was sent and
  can get past a refusal. Keep document roots on a filesystem that keeps names exactly as
  they are written.
- A request path holding an invisible Unicode character (a `Default_Ignorable_Code_Point`:
  a soft hyphen, zero-width space or joiner, bidirectional mark, variation selector, tag
  character and the like) is a 404 that never falls back, because a case-insensitive
  filesystem (ext4 or f2fs casefolding on Linux) may ignore it when it compares names, so
  `/a.ba%E2%80%8Ck` could otherwise open `a.bak`. A `fallback` holding one is refused at
  load.
- A file larger than 1 MiB (1,048,576 bytes) is a 500, never read whole. The limit holds
  on the bytes read too, so a file that grows past it while it is read is a 500 as well. Files are
  not streamed yet: every answer is read whole, so the limit is the same for a `Range`
  request (a range of a larger file is a 500, not a 206) and is not lifted by a small
  [precompressed copy](#precompressed-files).
- Replace a file by writing it under another name and renaming it into place (`mv`,
  `install`, `rsync` without `--inplace`), never by writing over it (`cp` onto the live
  file, `rsync --inplace`, an editor that saves in place). The `ETag`, `Last-Modified` and
  length of an answer come from the file handle when it is opened, and the bytes from a
  read that ends later. So after the read anvil looks at the same handle again, and sends
  nothing from that read when the count of bytes is not the length the file had, or when
  its length, modification time or change time moved. The file is then opened and read
  once more, as itself (no precompressed copy). If it changed again the answer is a 500
  without `ETag` or `Last-Modified`, which no cache keeps; a request after the writer is
  done succeeds. A warning naming the handler is logged when that 500 is first
  answered (`static_files: a file kept changing while it was read, twice ...`), and
  again only after a file has been served in between. A rename is seen whole: a request in flight gets the old file or the new
  one. Unlinking or renaming over a file also moves its change time, so a request that
  was reading the old file reads the new one instead. What the check cannot see is a
  rewrite to the same length inside one tick of the filesystem's clock, which is why
  writing in place is never safe.
- `root` is granted to the [sandbox](#sandbox) read-only from this block; no `extra_read`
  entry is needed. Precompressed copies and error pages are files under `root`, opened
  beneath the same directory handle, so they need no grant of their own.

#### Conditional and range requests

Every file answered (200 or 206) carries `ETag`, `Last-Modified` and `Accept-Ranges: bytes`.

- The `ETag` is weak, `W/"<length>-<mtime>"` in hex, made from the length and the
  modification time (to the nanosecond) of the file handle that is read. It is not a hash
  of the bytes: a rewrite that keeps both the length and the mtime keeps the tag. A file
  whose mtime is before 1970 or after the year 9999 is sent without `Last-Modified`.
- `If-Match` and `If-Unmodified-Since` are preconditions, judged first, in the order of
  RFC 9110 section 13.2.2. One that fails is a 412 with `ETag` and `Last-Modified`, no
  body and no [error page](#error-pages), for GET and HEAD; one that holds changes
  nothing, and the checks below go on as if it were not there.
  - `If-Match: *` holds for any file. `If-Match` with a tag never holds: it compares
    strongly, and every tag anvil sends is weak, so even the tag just received is a 412.
    A client that has to guard a request against a changed file can use
    `If-Unmodified-Since`.
  - `If-Unmodified-Since` is read only when the request has no `If-Match`. It fails when
    the file's mtime, cut to whole seconds, is later than the date. A date that does not
    parse, or the header sent twice, is ignored.
- `If-None-Match` is compared weakly, and `*` matches any file. A match is a 304 with
  `ETag` and `Last-Modified` and no body, for GET and HEAD.
- `If-Modified-Since` is read only when the request has no `If-None-Match`. It is a 304
  when the file's mtime, cut to whole seconds, is not later than the date. Because the
  date is one second wide, a file changed again within the second of its last change is
  still answered 304; `If-None-Match` is the exact check. A date that does not parse, or the header
  sent twice, is ignored.
  The test is "not later", as HTTP defines it, and not "equal": after a rollback to a
  copy with an older mtime (a deploy that keeps modification times), a client that sends
  only the date of the newer copy is answered 304 and keeps what it has. A client that
  sends `If-None-Match` is not affected, since the tag of the older copy differs.
- `Range` is honoured on a GET for one range of bytes (`bytes=0-99`, `bytes=100-`, `bytes=-50`):
  a 206 with `Content-Range: bytes <first>-<last>/<length>`. An end past the last byte is
  cut to it. A start at or past the end, a suffix of zero bytes, and any range of an empty
  file are a 416 with `Content-Range: bytes */<length>`.
- Anything else in `Range` gets the whole file with a 200: several ranges
  (`bytes=0-1,4-5`; there are no multipart answers), another unit, a first byte after the
  last, a value that does not parse, or the header sent twice.
- A `Range` request that carries `If-Range` always gets the whole file (200), whatever
  `If-Range` holds. `If-Range` asks for a validator that promises the same bytes, and
  anvil has none to give: its tags are weak, and a date is one second wide. A client that
  resumes a download with `If-Range` therefore starts again from the first byte; one that
  sends `Range` alone gets the range.
- The condition is judged before the range: a request with both that matches is a 304,
  and a `Range` behind a precondition that fails is a 412, never a slice.
- HEAD gets the status and headers of the GET, without a body. Its `Content-Length` is
  the length of the body the GET is sent. A 304 carries no `Content-Length`.
- `Range` is ignored on a HEAD, as HTTP requires for every method but GET: the answer is
  the 200 of the whole file with its full `Content-Length`, never a 206 or a 416, whether
  the range could be satisfied or not. `Accept-Ranges: bytes` on that answer says a GET
  may ask for a range.

#### index and try_files

`index` lists the names tried for a path that names a directory with a trailing `/`:

```toml
[handlers.static_files.docs]
root = "/srv/www/docs"
index = ["index.html", "index.htm"]
```

- 1 to 8 entries, each a plain file name: no `/`, and not a hidden or backup name.
- The first that is a regular file in that directory is served. A name that is missing or
  is a directory passes to the next. A name that is a symbolic link, a FIFO or the like
  is a 404 at once, and no later name answers in its place.
- When none is served, `fallback` answers if set, else a 404.

`try_files` replaces the lookup for every request path with a list of templates:

```toml
[handlers.static_files.site]
root = "/srv/www/site"
try_files = ["{path}", "{path}.html", "{path}/index.html"]
error_pages = { 404 = "404.html" }
```

- 0 to 8 entries. Each is `{path}` alone, or `{path}` followed by a literal suffix of at
  most 32 characters from `A-Z a-z 0-9 . _ / -`, without `..` or `//`. No other placeholder
  exists, and `{path}` cannot stand anywhere but first.
- A suffix may not end in `/`, and may not be made of `/` and `.` alone (`{path}/`,
  `{path}.`): such an entry adds no file name of its own and would open the file the
  path itself names. `validate`, startup and reload refuse it, naming `try_files`. Use
  `{path}/index.html` to answer a directory.
- `{path}` is the request path without its trailing `/`. Templates are tried in order and
  the first that names a regular file is served, with the media type of the name it
  expanded to. So `/about` is answered by `about.html` above, and `/blog/` by
  `blog/index.html`.
- With `try_files` set there is no directory redirect and `index` is not used: a
  directory is only ever answered through a template such as `{path}/index.html`.
- The bare `{path}` entry never answers a path with a trailing `/` with a regular file:
  `/report.pdf/` is not the URL of `report.pdf`, and a path rule on `/report.pdf` (exact,
  or by its ending) would not match it. For such a path the entry is passed over, as it
  is for a directory, and the next entries are tried; with none left, `fallback` or a
  404. Entries that add a name of their own are not affected: `{path}.html` and
  `{path}/index.html` answer `/about/` as they answer `/about`.
- A candidate that is missing or a directory passes to the next. A candidate that is a
  link, a FIFO, or a path that goes on beneath a regular file is a 404 at once.
- Each candidate is checked after expansion against the hidden, backup and
  [`deny`](#deny) rules, and one that fails is skipped without being opened, so a template
  cannot reach a file the same URL typed in full could not. (For the path `/`,
  `{path}.html` expands to `.html`, a hidden name, and is skipped.) A request path that
  is itself hidden, a backup or denied is a 404 before any template is tried.
- An entry that could never be served, because its suffix is hidden, a backup name or
  denied whatever the path is (`{path}.bak`, `{path}/.git/config`, `{path}.sql` with
  `deny = [".sql"]`), is refused by `validate`, at startup and on reload, naming
  `try_files`, as such a `fallback` is.
- When no template serves, `fallback` answers if set, else a 404. The status of a
  `fallback` answer is 200, which suits the shell of a single-page app and not a
  "not found" page: give that to [`error_pages`](#error-pages), as above, so it is sent
  with the 404.

#### Precompressed files

anvil does not compress. With `precompressed` set, it sends a compressed copy that already
lies beside the file (a sidecar) to a client that accepts that coding:

```toml
[handlers.static_files.assets]
root = "/srv/www/assets"
precompressed = ["br", "zst", "gz"]
```

| Entry | Sidecar of `app.js` | `Accept-Encoding` name and `Content-Encoding` sent |
|---|---|---|
| `"br"` | `app.js.br` | `br` |
| `"zst"` | `app.js.zst` | `zstd` |
| `"gz"` | `app.js.gz` | `gzip` (a client's `x-gzip` means the same) |

- The file itself must exist: it is found first (directly, as an `index` name, through
  `try_files` or as the `fallback`), and only then is a sidecar looked for, in the same
  directory. A sidecar without its original answers nothing under the original's URL.
- The client's weights decide: the accepted coding with the highest `q` is tried first,
  and the order in `precompressed` only breaks ties. `q=0` refuses a coding, and `*`
  stands for every coding the header does not name. A client cannot be given a coding it
  did not accept, and a coding that is not listed in `precompressed` is never sent.
- An `Accept-Encoding` that is not understood in full selects no coding, so the
  uncompressed file answers: a member that is not a name with an optional `;q=` weight
  between 0 and 1 with at most three decimals, or more than 16 members. So does a request
  without the header, and one that refuses every listed coding (there is no 406).
- `identity` is not weighed. The header only ever selects among the listed codings, so a
  client that sends `identity;q=0`, or `*;q=0` without naming a coding anvil has, is still
  sent the uncompressed file when no sidecar fits.
- A sidecar is used only when it is a regular file (never a link), is not empty, is at
  most 1 MiB, has a modification time that is not earlier than the original's, and is read
  to exactly the length it had when opened, with its length and times unchanged after the
  read. Otherwise the next accepted coding is tried, then the file itself. An unusable
  sidecar is never an error, and one that is being written is not opened a second time.
- **Staleness is judged by mtime only.** anvil never looks inside a sidecar and cannot
  tell whether it is a compression of the file beside it: whatever bytes it holds are sent
  with `Content-Encoding`. Write the sidecars again whenever the original changes, after
  the original, in the same deploy step. A deploy that preserves modification times
  (`cp -p`, `rsync -t`, unpacking an archive) can leave an old sidecar with an mtime that
  is not earlier than the new original's, and it is then served in the original's place.
- The answer has the media type of the original's name, `Content-Encoding`, and the
  sidecar's own `ETag` (ending in `-br`, `-zst` or `-gz`), `Last-Modified` and length. A
  conditional or range request is judged against the sidecar: `Range: bytes=0-99` with
  `Accept-Encoding: br` is the first 100 bytes of `app.js.br`.
- Every 200, 206, 304, 412 and 416 from a handler with `precompressed` set carries
  `Vary: Accept-Encoding`, whether or not that file has a sidecar, so a cache keeps the
  variants apart.
- The 1 MiB limit is judged on the original first: a file over it is a 500 even when a
  small sidecar exists and the client accepts it.
- A sidecar requested by its own URL (`/app.js.br`) is an ordinary file, sent without
  `Content-Encoding`. A sidecar of a hidden, backup or denied name is never served either
  way.

#### Error pages

`error_pages` gives the handler's own 404, 405 and 500 answers a body:

```toml
[handlers.static_files.docs]
root = "/srv/www/docs"
error_pages = { 404 = "errors/404.html", 500 = "errors/500.html" }
```

- The keys are 404, 405 and 500 only. Each value is a path relative to `root`: no leading
  `/`, no `.` or `..` segment, and no hidden or backup name.
- `validate`, startup and every reload open each page and refuse the config when one is
  missing, is not a regular file beneath `root` (a link is not followed), or is larger
  than 1 MiB.
- The page is read again on each request that sends it, so an edited page shows without a
  reload. If the page cannot be sent at that moment (removed, replaced by a link, grown
  past 1 MiB, unreadable, or changing under both of the two reads anvil gives it) the
  answer is the bare status with an empty body. A warning
  is logged when that starts, naming the handler, the status and the page
  (`static_files error page cannot be sent ... handler="docs" status=404
  page="errors/404.html"`), and not again for each answer without it: the next line for
  that status comes only after the page has been sent again and then failed again.
- The status is always the error's own, never 200, and one status never borrows another's
  page. The media type is taken from the page's name. A 405 keeps `Allow: GET, HEAD`.
- The page is the body of an error, not a file being served: it carries no `ETag`,
  `Last-Modified`, `Accept-Ranges` or `Vary`, is never answered 304 or 206, and no
  precompressed copy is sent in its place. A HEAD gets the status, `Content-Type` and
  the page's `Content-Length` without a body.
- Only this handler's 404, 405 and 500 have a page. Its 301, 412 and 416, and the errors
  anvil answers for a handler (503 over the in-flight limit, 504 past the time limit, 500
  when the handler fails), do not.
- The page is also an ordinary file at its own URL (`/errors/404.html` is a 200).
- A 404 page is not a `fallback`: `fallback` answers a missing path with a 200, and with
  both set the page is sent only where `fallback` does not answer (a hidden, backup or
  denied name, a link, and the like).

#### deny

`deny` adds name endings to the hidden and backup names that are never served. It can
take none of the built-in refusals away.

```toml
[handlers.static_files.site]
root = "/srv/www/site"
deny = [".sql", ".map", ".tfstate"]
```

- At most 16 entries, each 1 to 32 characters from `A-Z a-z 0-9 . _ ~ -`. Dots at the
  end of an entry are dropped (`".sql."` is `".sql"`), as they are from the name it is
  compared with; an entry of dots alone is refused.
- An entry is a suffix of a path segment, any segment: `/dump.sql` is refused, and so is
  everything beneath a directory named `old.sql/`. Write the dot. `"sql"` would also
  refuse `/mysql/setup.html` and `/nosql`.
- Letter case does not matter (`/DUMP.SQL`), and names are folded as for the backup
  names above, so the spellings a case-insensitive filesystem accepts are refused too.
- Compressed copies are covered: `.gz`, `.br` and `.zst` endings are taken off before the
  name is judged, however many there are, so `/dump.sql.gz` and `/dump.sql.gz.br` are
  refused as well, whether or not `precompressed` is set. Other endings (`.xz`, `.zip`)
  are not looked past; add them as entries of their own.
- A denied request path is a 404 that never falls back to `fallback` (the 404
  [error page](#error-pages) is sent when one is set). The file is never opened.
- `deny` holds on every way to a file. A `fallback` or an error page that an entry covers
  is refused by `validate`, at startup and on reload, because it could never be sent. An
  `index` name that an entry covers is not an error: it is skipped on each request, and
  the next `index` name, then the `fallback`, answers. (The default `index.html` would
  otherwise make `deny = [".html"]` a config error.) A precompressed copy that an entry
  covers is skipped the same way, and so is a `try_files` candidate that is covered only
  together with the request path (`{path}ql` for `/dump.s`). A `try_files` entry whose
  own suffix is covered (`{path}.sql`) is refused like a `fallback`.

#### Cache headers

`static_files` sends no `Cache-Control` or `Expires`. Cache policy is a header rule, set
with a response `set_header`. Response operations belong to a listener or a site and have
no matcher of their own, so to give some paths their own policy, route them to a site of
their own:

```toml
[handlers.static_files.www]
root = "/srv/www/site"

# Fingerprinted assets: cache for a year.
[sites.assets]
response = [
  { set_header = { name = "Cache-Control", value = "public, max-age=31536000, immutable" } },
]

[[sites.assets.rules]]
then = [{ handler = "www" }]

# Everything else: revalidate each time (a 304 when unchanged).
[sites.pages]
response = [
  { set_header = { name = "Cache-Control", value = "no-cache" } },
]

[[sites.pages.rules]]
then = [{ handler = "www" }]

[[listeners]]
name = "web"
bind = ["127.0.0.1:8080"]
default_site = "pages"

[[listeners.rules]]
match = { path = { prefix = "/assets/" } }
then = [{ site = "assets" }]
```

- The header is set on every answer of the handler on that route, whatever its status:
  the 200 and 206, the 304 (where it renews the cached copy's lifetime), and also the
  handler's 404 or 500. A missing file under `/assets/` above is a 404 that a cache may keep for a
  year. Give long lifetimes only to paths whose files are named by their content.
- The same handler can serve both sites: the split is in the routing, not in the files.
- `set_header` replaces a header of the same name, and a site's operations run after the
  listener's.

## ASN blocking

The `asn` matcher matches the autonomous system number of the client's address, looked up in
a local MaxMind DB file. anvil does not download, update or license that file. There is no
country matcher.

```toml
[asn]
database = "/var/lib/anvil/GeoLite2-ASN.mmdb"
asn_cache_size = 10_000
asn_cache_ttl = "10m"

[[listeners.rules]]
match = { asn = { in = [64500, 64501] } }       # private-use numbers: list your own
then = [{ deny = 403 }]
```

| `[asn]` field | Default | Bounds and meaning |
|---|---|---|
| `database` | required | The database file. A relative path is resolved from the config file's directory. |
| `asn_cache_size` | `10000` | Most cached addresses, 1 to 1,000,000. The least recently used entry of a shard makes room. |
| `asn_cache_ttl` | `10m` | How long an answer is used before the database is asked again, 1s to 24h. |

A matcher has exactly one of `in` and `not_in`, a non-empty list of at most 100,000 AS
numbers, and needs the `[asn]` section. The address is the one `src_ip` rules and rate
limits use. Behind a proxy or CDN, a rule placed before `set_real_ip` matches the proxy's
network, not the visitor's.

**Unknown addresses.** An address has no AS number when the database has no record or no
number for it (loopback and private addresses, IPv6 in an IPv4-only database) or its record
cannot be decoded. An IPv4-mapped IPv6 address is looked up as IPv4.

- `in` never matches an unknown address, so a blocklist lets every unknown one through.
- `not_in` **always** matches an unknown address. A `not_in` allowlist in front of a deny
  therefore blocks them all, **local health checks and private-network clients included**.
  Exempt those explicitly. This example exempts loopback and every private range; list the
  ranges your own health checks and clients come from (a cloud metadata or CGNAT range,
  for example) if they are others:

  ```toml
  [[listeners.rules]]
  match = { all = [
    { asn = { not_in = [64500] } },
    { not = { src_ip = [
      "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
      "::1/128", "fc00::/7",
    ] } },
  ] }
  then = [{ deny = 403 }]
  ```

**What is accepted.** `validate`, startup and every reload read and check the whole file,
and refuse it unless all of these hold. A missing or refused database is a config error,
never a matcher that silently matches nothing.

- It is a regular file (a symlink to one is followed) of at most 256 MiB.
- It is a MaxMind DB that passes full verification.
- Its `database_type` contains `asn` (any case). So City, Country and GeoIP2-ISP databases
  are refused.
- Among its first 1000 records, in tree order, at least one has an unsigned 32-bit
  `autonomous_system_number`, and none before that one has the field in another form.
  Later records are not checked.

**Caching and updates.** Answers are cached per address, "no AS number" included. The
database is held in memory (a reload briefly holds two copies) and the cache belongs to the
running config. `explain` evaluates against the database without filling the live cache. To
update, **replace the file, then run `anvil reload`** (or send SIGHUP): the new file is read
and the cache starts empty. A reload that cannot accept the new file keeps the old database
and config. `reload-map` does not read the file again, but it re-verifies the bytes already
loaded and empties the cache.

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
| `real_ip_unusable` | `true` when reading the header `set_real_ip` takes from a trusted proxy stopped at an entry that is not an address (`client_ip` is then the last proxy named, or the peer); absent otherwise. |
| `method`, `host`, `path` | Request method, normalized host, path as received without the query. Null when the request was rejected before they were parsed. |
| `status` | Status written to the client; null when no response was written (for example the client stopped sending its body). |
| `bytes` | Response body bytes sent. |
| `outcome` | `proxy`, `redirect`, `respond`, `deny`, `tarpit`, `handler` (see [Handlers and click_redirect](#handlers-and-click_redirect)), `error` (anvil generated an error) or `upgrade` (see [WebSocket and HTTP/1 upgrades](#websocket-and-http1-upgrades)). |
| `handler` | The name of the handler the policy chose for the request; absent when the decision was not a handler. It is there even when the handler did not answer: a 402 from the payment gate, which never called it (check the `x402` field), an `error` line where anvil answered in its place, or a client that left first. It is absent when [`forward_auth`](#forward_auth) answered the request or the client left while it was asking. |
| `upstream` | Upstream name, or null. Null too when [`forward_auth`](#forward_auth) answered or the client left while it was asking. |
| `term` | `ok`, `bad_request`, `internal` (anvil could not build its own response), `timeout`, `client_abort`, `upstream_connect`, `upstream_limit` (the upstream's `max_connections` cap is reached, status 502), `upstream_client_limit` (the client is over the upstream's [`max_requests_per_client`](#max_requests_per_client) share, status 503), `upstream_overload` (the upstream's [live limit](#adaptive-upstream-limit) is reached, status 503), `upstream_timeout`, `upstream_abort`, `no_server` (every server of the upstream is down, status 503), `auth_answer` (the [`forward_auth`](#forward_auth) service's answer was not one anvil accepts, 503; when the question to it fails for one of the upstream reasons here, the status is also 503), `handler_limit` (too many handler calls in flight, or on HTTP/2 no room for an answer or a `forward_auth` refusal page, 503), `handler_timeout` (504) or `ambiguous_path` (the path with and without its `;` parameters gave a rule different answers, 400; see [Paths with `;` parameters](#paths-with--parameters)). |
| `dur_ms` | From the end of the request head to the end of the response; on an `upgrade` line, to the end of the tunnel. |
| `upstream_ms` | From starting the upstream exchange to receiving the response head, or to the exchange failing or being cancelled; null when the exchange never started (for example a bad request body detected first). |
| `x402` | What the payment gate did: `challenged`, `method_not_allowed`, `invalid`, `replayed`, `replay_full`, `facilitator_error`, `paid`, `settle_failed`, `pending`, `repeat` or `not_settled`; null when the request was not gated. See [x402 payment gate](#x402-payment-gate). |
| `payer` | The payer address the facilitator reported (from verify or settle), or the one in the authorization when a payment sent again is answered without a verify call; compare it ignoring letter case. Null otherwise. |
| `payment_protocol` | How the request's payment came: `x402` or `payment` (the [`Payment` scheme](#the-payment-scheme)); absent when it carried none or two, or had a method that cannot be charged. |
| `payment_transaction` | The transaction hash the facilitator named (`0x` and 64 hex digits), on `paid`, `repeat` and `pending` lines; absent otherwise, and when it named none. |
| `limited` | `"<table>.<counter>"` of the `rate` match that led to a deny or tarpit; null otherwise. See [Rate limits and tarpit](#rate-limits-and-tarpit). |
| `auth` | `allowed`, `denied`, `redirected`, `error` or `conflict`; absent when no [`forward_auth`](#forward_auth) rule applied, or the client left before the answer. |
| `auth_upstream` | The auth upstream asked; absent when none was. |
| `auth_ms` | How long the gate took; absent when `auth` is. |

An `upgrade` line, written when the tunnel ends, also has these three keys; no other line
has them. Its `dur_ms` includes the tunnel, `bytes` is 0, and `term` is `ok` (a side
closed), `timeout` (idle, or cut at the drain's cap), `client_abort` or `upstream_abort`.

| Field | Meaning |
|---|---|
| `bytes_client_to_upstream` | Tunnel bytes delivered to the upstream. |
| `bytes_upstream_to_client` | Tunnel bytes delivered to the client. |
| `tunnel_ms` | From the 101 to the end of the tunnel. |

Idle keep-alive connections that close without a request are not logged.

A line in a [site log file](#per-site-access-log-files) has the same fields as on stdout.

## Per-site access log files

By default every access log line goes to stdout. A site can have a file of its own instead:

```toml
[sites.shop]
access_log = { file = "/var/log/anvil/shop.log", skip = [{ path_prefix = "/healthz" }] }

[sites.blog]
access_log = { file = "/var/log/anvil/blog.log" }
```

`access_log` takes a table with `file` and, optionally, `skip`. One that sets neither is
refused. Create the directory before anvil starts, owned by the user anvil runs as; anvil
never creates it:

```sh
install -d -o anvil -g anvil -m 0750 /var/log/anvil
anvil validate -v /etc/anvil/anvil.toml    # run as that user
```

### When something is wrong

| What you see | What it means | Do first |
|---|---|---|
| `reopen-logs` answers `"result": "failed"` | The file at the path was refused. anvil still writes to the file it had, after a rotation the renamed one. | Do not compress or delete the rotated file. Fix what `error` says, then run `reopen-logs` again until `ok` is true. |
| `"result": "pending"`, `the writer is still busy` | A write or an open has not returned: a slow or hung disk. | Check the mount. Run `reopen-logs` again. |
| `"result": "pending"`, `an earlier writer of this file has not ended` | A writer from before a reload still holds the file. | Run `reopen-logs` again. |
| `"result": "failed"`, `the writer has stopped` | The writer thread died. Lines for that file are dropped. | `anvil reload`: it starts a new writer. |
| `a reload is in progress; log files were not reopened` | Nothing was reopened. A second `reopen-logs` behind a stuck one says this too. | Run it again. |
| `site access log lines lost` on stderr | Lines were dropped, or a write failed. `last_write_error` names the last error. | Check free space, inodes and the mount. |
| anvil does not start: `error: log file ...` or `error: log directory ...` | The file or directory is not safe to write. anvil changes nothing. | Fix what the message says, as in [the refusals](#refusals). |

### One directory, made for the logs

Every `access_log` file of the config is in the same directory, and that directory holds log
files and nothing else anvil uses. A link on the way to it is followed when the config is
loaded, and anvil opens and grants the directory it led to then. At start (and in `validate`)
every link on each file's written path must belong to root or to the user anvil runs as, every
directory on the way, the one holding a link included, must pass the rule for
[directories above the log directory](#refusals), and the path must still lead to that
directory. A root-owned link such as `/var` or `/tmp` on macOS is fine.

It cannot be, or be inside, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/dev`,
`/proc`, `/sys`, `/etc`, `/root` or `/run` (`/usr/local/var` is treated as `/var` is). It cannot
be one of the shared directories `/var/log`, `/var/lib`, `/var/cache`, `/var/spool`,
`/var/tmp`, `/var/run`, `/var/db`, `/opt` or `/srv`; a directory of its own beneath one, such as
`/var/log/anvil`, is what to use. It cannot be or hold `/`, `/home`, `/var`, `/tmp` or `$HOME`,
and nothing on the way to it may start with `.`. It cannot be, hold or sit inside anything else
the config has anvil read, write or serve: the config directory and `conf.d`, the `[acme]` store,
`[tls] cert_dir` and where its links lead, the admin socket's directory, a credentials file's
directory, the directory of a `[peers]` `cert`, `key` or `ca`, a `static_files` root, the directory of a map, list, `[asn]`, `[x402]` or CA file, and
`extra_read` and `extra_read_write`. `run` also checks it against what only it knows, such as
`SSL_CERT_DIR` (`sandbox: [sites] access_log directory ... also holds or is inside ...`);
`validate -v` shows that as `anvil run would stop with: ...`.

At most 64 distinct files; sites may share one. A file name is at most 255 bytes of ASCII
letters, digits, `.`, `_` and `-`, not starting with `.`.

### Refusals

A bad config is refused by `validate`, `run` and a reload. A message about a path reads
`site "shop" access_log file <path>: ...`:

| The message goes on | Fix |
|---|---|
| `is not an absolute path` | Write the full path. |
| `has no file name` | Name a file in the directory. |
| `` has the component `..` `` (or `` `.` ``, or `an empty component (a doubled or trailing `/`)`) | Write the path one way. |
| `the file name starts with ...`, `... is longer than 255 bytes`, `... has a character other than ...` | Rename the file. |
| `the directory <dir> does not exist; create it` | Create it, as above. |
| `the directory <dir> cannot be resolved (...)`, `<dir> is not a directory`, `cannot be looked at (...)` | Fix what is at that path, or use a directory made for the logs. |
| `is in the directory <dir>, but site "blog" logs to <other>` | Put every file in one directory. |
| `the directory <dir> is too broad`, `... the system directory ...`, `... the shared system directory ...`, `... beneath the hidden directory ...` | Use a directory made for the logs. |
| `the directory <dir> is inside ...` or `... holds ...` (naming what) | Move the logs, or the other thing. |
| `is a symbolic link` or `is not a regular file` | Remove what is at the path, or name another file. |
| `differs only in letter case from ...` | Use one spelling, or two names that differ in more than case. |
| `is one distinct log file too many, at most 64 are allowed` | Have sites share a file. |

A message about the key reads `site "shop": access_log: ...`:

- `neither file nor skip is set, so the key does nothing: set file, or remove access_log`
- `skip needs file: without a file the line goes to stdout, which is not filtered`
- `skip has 33 entries, at most 32`
- `skip entry 2: path_prefix is 2000 bytes, at most 1024`
- `skip entry 2: path_prefix "/a;b" holds ';': no path matches it once parameters are removed`
- `skip entry 2: bad path "<prefix>": <why>`

A list or a string in place of a table is refused with `access_log takes a table` or
`an access_log skip entry takes a table`.

`anvil run` then judges the directory and the files as they are on disk, and does not start on:

| Message | Fix |
|---|---|
| `log directory <dir> is not owned by the user anvil runs as` | `chown` it to that user. |
| `log directory <dir> is writable by group or others`, or `lacks owner write and search` | `chmod 0750`. |
| `log directory <dir> cannot be opened (permission denied): ... owner read` (not Linux) | `chmod 0750`. |
| `log directory <dir>: <above> above it is owned by another user` | The directories above must be root's or anvil's user's. |
| `log directory <dir>: <above> above it is writable by others without the sticky bit` | `chmod o-w` on that directory. |
| `log directory path <written>: <above> on the way is ...` (owned by another user, or writable by others) | The same two rules, for a directory on the way through a link. Fix the directory, or write the path without the link. |
| `log directory path <written>: <link> is a symbolic link owned by uid <n>, ...` | `chown -h` the link to root or anvil's user, or write the path without it. |
| `log directory path <written> leads to <x>, not to <dir>, ...`, or `sandbox: ... it now leads to <x>` | A link changed while anvil was starting. Start again. |
| `log file <path> is owned by uid <n>, not the user anvil runs as` | `chown` it to that user. |
| `log file <path> has mode 0644, wider than 0640` | `chmod 0640`. |
| `log file <path> has 2 hard links` | Remove the other names, or the file. |
| `log file <path> is a symbolic link` (or a FIFO, a directory), from `reopen-logs`; a start says it as `site ... access_log file` above | Remove it. |
| `log file <path> cannot be opened for writing` | The file and directory must be anvil's user's, with owner write. |

A group-writable directory above the log directory (a `/var/log` owned by root with mode 0775
on some systems) is a warning, not a refusal: `access log directory: <above> is writable by its
group`. A member of that group can move the log directory aside. anvil then keeps writing to the
directory it holds, not to a new one at the old path, and `reopen-logs` and a reload fail until
that directory is back or anvil is restarted. A group-writable directory that a link on the way
goes through is a warning too (`<dir> is writable by its group: a member can point the way to
the log directory somewhere else before the next start`).

`anvil validate` warns about what `run` would refuse or warn about, for the user running it, and
still exits 0 when the config is valid. So run it as the user anvil runs as. It looks with `stat`
only and creates nothing, so it cannot see a read-only or full file system, an ACL or an immutable
file: the start is what decides. With `-v` it prints a line per file,
`log <file>: sites <a>, <b>; skip <n> prefixes`, where `<n>` adds up the prefixes of those sites.
`anvil explain` prints `access log: <file>` for a request whose site has a file.

### What goes where

A request that reached a site with a `file` is written to that file and **not** to stdout: a
consumer of stdout stops seeing that site. Requests of other sites, requests that reached no site
(a rejected head, an answer by a listener rule before a site was chosen, an ACME challenge) and
the [admin lines](#admin-log-lines) stay on stdout. A line in a file has the same
[fields](#log-fields) as on stdout. A request the HTTP/2 library rejects by itself has no line
anywhere (see [HTTP/2 notes](#http2-notes)).

A request or tunnel that began before a reload logs where its site **name** points when it ends,
which can be hours later: stdout if the site is gone or has lost its `file`, the new file if the
name was reused. Do not reuse a site name for another customer. A lost or full file never moves
lines to stdout.

### `skip`

`skip` leaves lines out of the file. An entry matches like a rule's `path = { prefix }`: every
view of the path (see [Paths with `;` parameters](#paths-with--parameters)) must start with one of
the prefixes. It is a plain string prefix, not a path segment: `/healthz` also covers
`/healthz-anything`. `/healthz/` is narrower, but does not cover `/healthz` itself. A matching
line is left out only when:

> the request was not denied and matched no rate condition, it did not become a tunnel (an
> upgrade), term is ok, the status is from 100 to 399, the payment gate did not run and no
> forward_auth gate answered or refused it

A `rate` condition matched when the request was over its limit, whatever became of the rule: under
`not` (a throttle written as "under the limit"), in an `all` or `any` that then failed, or in a rule
that did a redirect, a response or only a header. A condition that was never evaluated does not
count (`all` stops at the first false one, `any` at the first true one). So a deny, a tarpit, a rate match, an error, a charge and every tunnel are still written. A site has at most 32
prefixes of at most 1024 bytes. `skip` does not filter stdout.

### Files, modes and owners

anvil creates a missing file with mode 0640, which the umask can only narrow, owned by the user
it runs as, and appends to it. An existing file must be a regular file, owned by that user, with
one name (no hard links), no mode bit outside 0640 and, unless anvil runs as root, owner write.
anvil never renames, removes, truncates, `chmod`s or `chown`s a log file or the directory.

Each file has its own queue and writer thread. Requests never wait for a disk.

| Limit | Value |
|---|---|
| Distinct files | 64 |
| Lines queued per file | 8192 |
| Bytes queued per file | 4 MiB, so at most 256 MiB over 64 files (queue slots come on top, about 16 MiB) |
| `skip` prefixes per site, bytes per prefix | 32, 1024 |

A line that does not fit is dropped and counted as `dropped`. A write that fails or is cut short
is not tried again and counts in `write_errors` (`write_failed` in the stderr warning); a cut line
is closed with a newline, so one unparseable fragment can appear. This also holds across a
restart: before it is confined anvil reads the last byte of each file and, when the file ends
inside a line (or cannot be read), writes a newline first. A file a reload adds, or one
`reopen-logs` finds in place of the file anvil held, cannot be read by then, so when it is not
empty it gets one newline first: a blank line is possible, so have what reads the files skip
empty lines. The warning
`site access log lines lost` is written at most every 10 seconds. anvil does not `fsync`: a power
loss can lose the last seconds. All files are in one directory, so a hung mount stalls every
writer: requests, `reopen-logs` and exit still return, lines queue and then drop, but a reload
reads the config's paths, the log directory included, and can block on that mount.

Each open file, and the directory, counts in `sockets_held` for
[connection admission](#connection-admission): each file lowers the connection room by half a
connection.

At shutdown stdout and the files are written out side by side, at most 5 seconds each (6 seconds
for the step when anvil's threads are stuck), the runtime then ends within 5 seconds more, and lines
still waiting for a stuck stderr add at most 1 second. A
file not fully written, or with lost lines not yet reported, is named on stderr:
`anvil: access log <file> not fully written at shutdown`. If something is still running when the
last 5 seconds are up, such as a task on a hung mount, anvil abandons it and says
`anvil: work still running 5 s after serving ended was cut off at exit`.

### Reload, restart and upgrade

The log directory is fixed when anvil starts, on every platform. A reload can add, remove or share
files in it. It does not reopen a file already open; only `reopen-logs` does. It is refused, and
the running config kept, when:

- it moves the logs to another directory;
- it adds the first log file to an anvil that started with none;
- the directory was renamed or replaced since the start;
- a new file is refused, or is not opened within 5 seconds;
- running writers plus new ones would be more than 64. A removed file's writer still counts in the
  same reload, so swapping files at the limit takes two reloads: remove, then add. In between, a
  site without its file logs to stdout.

The first two take a restart or a [binary upgrade](#binary-upgrade). Where Landlock applies they
are refused as `sandbox: [sites] access_log directory ... is not the log directory fixed at
startup`; elsewhere as `the log directory is not ...` or `anvil started without an access log
file`.

A reload that fails can leave a new log file behind, empty (it failed on another file, or after
the files were opened, on a listener it could not bind). anvil does not remove it.

In a binary upgrade the new process opens the files before it takes the sockets, so a file it
refuses fails the upgrade and the old process serves on. Both append to the same files until the
old one exits. Lines stay whole, except after a failed write, where a fragment can run into the
other process's line; a blank line is possible too. Once the new process has taken over it opens
every file again, so a rotation made before then does not leave it writing into the renamed file.

### Rotation

`anvil admin reopen-logs --socket /run/anvil/admin.sock` opens every file again. It needs
`[global] admin_socket`, and whoever can open the socket (root, anvil's user, `admin_group`) can
run it. It exits 0 only when `ok` is true:

```json
{"ok":false,"error":"1 of 2 log files were not reopened","files":[{"file":"/var/log/anvil/blog.log","result":"reopened","dropped":0,"write_errors":0},{"file":"/var/log/anvil/shop.log","result":"failed","error":"log file /var/log/anvil/shop.log has mode 0644, wider than 0640: chmod it to 0640, as logrotate's `create 0640 <user> <group>` does","dropped":0,"write_errors":0}]}
```

`reopened`: new lines go to the file now at the path. `ok` true means no writer of **this
process** still holds a file under its old name. The counters are since that file's writer
started. The command waits at most 5 seconds for a reload in progress and 5 seconds for the
writers, so it answers within 10 (11 if anvil's blocking threads are stuck). A reload, a SIGHUP
reload, `reload-map` or an upgrade handoff sent meanwhile waits for it, up to 6 seconds. It works
during a drain.

A logrotate configuration (`/etc/logrotate.d/anvil`):

```
/var/log/anvil/*.log {
    su anvil anvil
    daily
    rotate 14
    missingok
    ifempty
    compress
    delaycompress
    create 0640 anvil anvil
    sharedscripts
    firstaction
        /usr/bin/anvil admin reopen-logs --socket /run/anvil/admin.sock
    endscript
    postrotate
        /usr/bin/anvil admin reopen-logs --socket /run/anvil/admin.sock
    endscript
}
```

The pattern matches only names ending in `.log`: give every `access_log` file such a name, or
list the others in the stanza.

This has **not been run with a real logrotate**, so `su` has not been tried. What it relies on,
from logrotate's manual (which also says the scripts run as the user logrotate was started by,
not the `su` user):

- `delaycompress` leaves the newest rotated file uncompressed until the next rotation, so a
  writer that has not let go of it loses nothing yet.
- `firstaction` runs before anything is rotated or compressed, and when it fails nothing else is
  done. So a rotated file is compressed only after anvil has let go of it. While anvil is stopped
  this also stops the rotation of these files (nothing is being written then). While any one file
  is not `reopened`, no file of the stanza is rotated and every site's file keeps growing: act on
  a failing logrotate run. Fix the file the answer names; for a writer that stays `pending`, fix
  its mount, or restart anvil.
- `ifempty`, not `notifempty`: after a failed `reopen-logs` the new files stay empty while anvil
  writes to the renamed ones. With `notifempty` logrotate would then rotate nothing, run neither
  script and never try the reopen again. The price is an empty file for a day without requests.
- `postrotate` makes anvil switch to the new files. A non-zero exit means a file was **not**
  reopened.
- `create` must give anvil's user and a mode within 0640, or the reopen is refused. Do not use
  `copytruncate`: it can lose lines.
- Keep all the files in one stanza with `sharedscripts`: a second `reopen-logs` behind a stuck one
  is told a reload is in progress.

**If `reopen-logs` fails**, anvil is still writing to the renamed file (`shop.log.1`, or
`shop.log-<date>` when `dateext` is set globally; when it was `firstaction` that failed, nothing
was rotated and there is nothing to leave alone). Leave it alone: do not compress, move or delete it. Fix what the answer says and run `reopen-logs` until
`ok` is true. Only then compress by hand, or let the next rotation do it. Without the
`firstaction` script, do this before the next rotation, which would compress a file still being
written and lose lines.

**Do not rotate during a binary upgrade.** `reopen-logs` reaches one process only: the old one
until it has handed over, the new one after. The new process opens every file again once it has
taken over (and warns `access log <file> not reopened after the upgrade` for any it cannot), but
the old one keeps writing to the files it opened, renamed or not, until it exits, and no command
reaches it then. The `upgrade complete: serving alone` line does not mean it has exited. Before compressing, check
that `pgrep -fl 'anvil run'` shows only the new process (it is gone at about `drain_cap` after the
handoff, plus its shutdown). `firstaction` cannot see the old process.

## HTTP/2 notes

- A request rejected inside the HTTP/2 library (431 over the header list size,
  `PROTOCOL_ERROR` resets for connection-specific fields, `REFUSED_STREAM`, and a GOAWAY
  for a rapid-reset or CONTINUATION flood) leaves no access log line, unlike the same
  rejections over HTTP/1. The same holds for a request whose `:path` or `:authority` the
  library refuses (a control byte such as ESC, CR or NUL, or bytes that are not UTF-8): it is
  answered with a reset or a GOAWAY and leaves no line, in a site's file or on stdout. Only
  requests that reach anvil's own handler are logged.
- `Expect: 100-continue` is accepted but no `100 Continue` is sent (hyper's HTTP/2 server
  has no support for it), so a client that waits for the 100 before sending its body waits
  out its own timeout. Clients that send the body anyway are served normally.
- Request data buffered for HTTP/2 is at most the number of open connections times
  `h2_connection_window`: with `max_connections` set to 8000 and the default 2 MiB window,
  16 GiB. With `max_connections` unset, only the [admission](#connection-admission) check
  limits open connections, so the worst case is every connection the open-file limit leaves
  room for, `(fd_limit - reserve) / 2`, times `h2_connection_window`: at an open-file limit of
  524288, about 235930 connections and 460 GiB. The memory check does not bound this: it gates
  admission only, and idle connections are admitted cheaply and can fill their windows later.
  A set `max_connections` or a smaller `h2_connection_window` is the real bound; anvil warns at
  startup (Linux) when the unset worst case is above the memory limit. Per client address (all
  of an IPv6 /64 is one) it is at most `max_connections_per_ip` times `h2_connection_window`, 512 MiB at the default of
  256 (a peer in `[trusted_proxies]` is not held to that, only to a set `max_connections` and
  the admission check). Lower either to fit the host's memory; `h2_connection_window` ranges
  from 65535 to 16777216, and a stream's window is that or 1 MiB, whichever is less.

## Upgrading

Changes an operator can notice after an upgrade, newest first.

- **`anvil-pay`, a payment helper of your own (0.13.0).** A second program, off unless you install
  it and set `facilitator = "unix:/absolute/path"`; for the test network only. See
  [anvil-pay.md](anvil-pay.md).
- **A paid page is free to fetch again for 10 minutes, and a slow payment is no longer lost
  (0.13.0).** On by default for every `[x402]` section; see
  [Pending and repeated payments](#pending-and-repeated-payments). What you can notice:
  - **A new answer while a payment is unresolved**, with `Retry-After: 5`: to x402 a `402` with no
    offer, to a `Payment` client a `500`.
  - **Two new log values, `pending` and `repeat`, and a new key, `payment_transaction`.** An
    unknown or pending outcome was logged `settle_failed` and is now `pending`, as is a refusal for
    a nonce already used: move any alert. `settle_failed` now means the facilitator refused and
    gave no sign that anything was collected ([rarely wrong](#refunds-by-hand)).
  - **Offers carry `extensions`** with a ticket, which x402 clients send back.
  - **The [replay record](#replay-record) holds entries longer and each is larger.** At the default
    window a paid request now holds room for 600 seconds, not up to 180, so the default
    `replay_capacity` sustains about 109 paid requests a second where it did about 364.
  - **A drain waits for a settle call already sent**, within `drain_cap`, even after a second
    signal.
- **The client behind a list of proxies is found (0.12.1).** `set_real_ip` reads a repeated or
  comma-separated header as one list and takes the rightmost address that is not in the trusted
  list; see [Trusted proxies and client IPs](../README.md#trusted-proxies-and-client-ips). Before,
  such a header left the proxy's address, so behind a proxy that appends, rate rules, address
  rules, the upstream client share and the log now see the real client, and a limit sized for
  the proxy's address is now per client. Check that each trusted list holds your proxies only:
  a client at an address in it is skipped like a proxy. Reading that stops at an entry that is
  not an address, the first one or one past a trusted proxy, adds the access log key
  `real_ip_unusable`. An imported `set-src` behaves this way too. A proxy that
  appends must put the address it saw last. Where a trusted range is shared with other tenants
  of the same provider, prefer a header the CDN overwrites, such as `CF-Connecting-IP`, over an
  appended `X-Forwarded-For`.
- **`anvil import haproxy` reads `crt-list` files (0.12.1).** A line with a client certificate
  check or another option anvil does not reproduce, and a file it cannot read (an absolute path
  among them), are SECURITY entries: the import exits 1, writes the INCOMPLETE line and leaves
  that address closed. A list with SNI filters is a SECURITY approximation (exit 1), with the
  address open. Before, the file was not opened. Put the `crt-list` file beside
  `haproxy.cfg`, name it by a relative path and import again. Anvil does not verify client
  certificates: if the list asked for that, a config an earlier version imported serves the
  address without the check until you change it.
- **`max_connections_per_ip` counts an IPv6 /64 as one address (0.12.1).** Clients that share a
  /64 now share the cap (256 unless set), and `::ffff:a.b.c.d` is counted with `a.b.c.d`. Raise
  the cap or list a proxy under `[trusted_proxies]` if many users arrive from one /64.
- **A static root may not expose where a linked secret file really is (0.12.1).** `validate`,
  startup and reload now refuse a `static_files` root that is, holds or sits inside the
  directory that a linked `[x402]` or DNS credentials file, or a linked part of the `[acme]`
  store, leads to, and on macOS a root that reaches such a directory, or the system's, through
  `/System/Volumes/Data`. On Linux a second name through a bind mount can be refused too. With a
  `static_files` root, a configured secret file behind a link that leads nowhere now refuses
  the config, even one anvil would not open (a relative path is looked up from the working
  directory); a file that is only missing is not refused by this check, and one anvil's user cannot reach is
  warned about. Every entry of a certificate directory is now looked at, where only the first
  4096 were. The `access_log` directory checks compare the same way. A config that loaded before
  can be refused: move the root or the file. A credentials link into your home directory refuses
  every root beneath it, as a credentials file written there already did.
- **The IETF `Payment` scheme beside x402 (0.12.0).** Off unless `[x402]` has `payment_auth = true`;
  see [The `Payment` scheme](#the-payment-scheme). Without it, two changes: the access log line of a
  request that carried an x402 payment has a new key, `payment_protocol`, and `forward_auth` refuses
  `Payment-Authorization` in `copy_request` and `copy_response`.
- **Payment answers say how they may be cached (0.12.0).** A `402` from the x402 gate carries
  `Cache-Control: no-store` and a paid answer `private`, without the headers that overrule it; see [The gate flow](#the-gate-flow).
  Before, a paid answer an origin marked `public` could be stored by a shared cache in front of
  anvil and served unpaid.
- **`static_files` answers more precisely (0.11.0).** See [`static_files`](#static_files). An
  unchanged config serves the same files. What you can notice:
  - **More names are refused.** `.old`, `.tmp`, `.save` and `.swo` files, and compressed copies
    of backup files such as `site.bak.gz`, are now a 404. There is no per-site way to allow them:
    rename a file you mean to publish.
  - **304, 206, 412 and 416 are new answers.** Files carry `ETag` and `Last-Modified`, and
    conditional and single `Range` requests are honored, so a monitor that expects only 200s
    may see them.
- **WebSocket and other upgrades: anvil writes the `Connection` header itself (0.11.0).** The
  upstream gets `Connection: upgrade` on every upgrade request and no other name the client
  put there. A request whose `Connection` names anything besides `upgrade`, `keep-alive` and
  `close` is sent as a plain request and gets no tunnel.
- **`forward_auth` and per-site log files add keys only (0.11.0).** See
  [`forward_auth`](#forward_auth) and [Per-site access log files](#per-site-access-log-files).
  Log lines keep their shape: the `auth` keys appear only on requests a gate applied to, and
  every line stays on stdout until a site sets `access_log.file`. A new admin command,
  `reopen-logs`, is for use after a rotation.
- **A `rate` rule keeps judging by its own table across a reload (0.11.0).** Before, after a
  reload that removed a stick table, connections still open on a removed or renamed listener
  counted 0 and passed a rate rule, a `deny` included.
- **Stick-table peers add keys only (0.11.0).** See [Peers](#peers). `[peers]` and `shared` on a
  stick table are new, so a 0.10.0 config behaves the same under 0.11.0: no extra socket, the
  same counts, and the same `validate -v` line for every table.
  - **`policy_hash` changes for every config (0.11.0).** The `policy_hash` that `show-config`
    reports changes across this upgrade even with the config unchanged, so a monitor that
    compares it with a stored value sees a difference once.
  - **A new admin command, `show-peers`.** Without `[peers]` it answers with an empty list.
  - **Nodes of one cluster must run versions that speak the same peer protocol.** This is the
    first one (version 1). A node that speaks another is refused with `protocol version
    differs`, and each side then enforces on its own counts.

- **Backup servers add keys only (0.10.0).** See [Backup servers](#backup-servers). `backup` on
  a server and `all_backups` on an upstream are new, so a 0.9.0 config behaves the same under
  0.10.0.
  - **`policy_hash` changes for a config with upstreams (0.10.0).** The `policy_hash` that
    `show-config` reports changes across this upgrade for every config with an upstream, even
    with the config unchanged, so a monitor that compares it with a stored value sees a
    difference once.

- **Each upstream has an adaptive limit on requests in flight (0.9.0).** See
  [Adaptive upstream limit](#adaptive-upstream-limit). What you can notice:
  - **Connection cap.** Unset `max_connections` now means `max(1024, 4 x the live limit)`, never
    below the old 1024, so nothing to do.
  - **Upstreams whose latency rises under load.** New 503s with term `upstream_overload` when an
    upstream's answers get slower than 1.5 x its normal latency while anvil keeps it busy. This is
    the intended behavior. `anvil admin show-upstreams` shows the limit and the baseline. To turn
    it off for one upstream, set `adaptive_limit = false`.
  - **A set `max_connections` is also the ceiling of the live limit.** A busy upstream now
    usually answers 503 `upstream_overload` where it used to answer 502 `upstream_limit` (502
    remains when idle pooled connections or open tunnels fill the cap). A check or alert keyed
    on 502 `upstream_limit` should look for both. `adaptive_limit = false` restores the old
    behavior.
  - **Clients with many requests in flight to one upstream** (HTTP/2 browsers, NAT gateways, a
    balancer outside `[trusted_proxies]`, one internal service). The default client share is now
    an eighth of the live limit, which starts at 64, so it is 8 at first where 0.5.0 allowed
    128, and such a client can get 503 `upstream_client_limit`. Set `max_requests_per_client` to
    keep a fixed share.
  - **The refusal summary line.** `upstream <name>: requests refused: <n> since the last report
    (overload)` is logged at most once a second; the count of the last refusals of a burst
    appears only with the next overload refusal.
  - **Slow uploads.** A request whose body is still arriving when the upstream `timeout` fires is
    a 504 `upstream_timeout` as before, but it is not an overload signal and does not cut the
    limit.
  - **Upstream 429s.** A 429 from an upstream is not an overload signal and does not lower the
    limit; an upstream that sheds load with 429 instead of 503 is limited by its latency alone.
  - **The numbers are starting points.** The thresholds come from a simulation, not from
    production; see [Adaptive upstream limit](#adaptive-upstream-limit).

- **A config imported by anvil 0.7.0 must have its INCOMPLETE line deleted before you upgrade
  (0.8.0).** `anvil import haproxy` in 0.7.0 wrote `# INCOMPLETE: ...` on line 2 of
  `anvil.toml` whenever something was not translated exactly, and the 0.7.0 docs never said to
  delete it. 0.8.0 refuses a config carrying that line (see
  [Importing from HAProxy](#importing-from-haproxy)). After the upgrade, a plain restart of
  such a host fails to start, so the host serves nothing until the line is gone. A reload and
  `anvil run --upgrade-from` fail safe: they are refused, and the running anvil keeps its old
  config and keeps serving. Before upgrading, on each host:
  1. Run the new binary's validate on the config:
     `/path/to/new/anvil validate /etc/anvil/anvil.toml`. It names the file and line 2 when the
     marker is there (it checks the first 10 lines of the main file and of each `conf.d` file).
  2. Review the `unsupported.txt` written by that import, and fix what it lists or accept it.
     Importing again with 0.8.0, which translates more, gives a new report to review.
  3. Delete the `# INCOMPLETE:` line, and run validate again until it passes.

  The check does not know who wrote the line: any config with a line starting with exactly
  `# INCOMPLETE:` in its first 10 lines is refused, including one written by hand.

- **`policy_hash` changes for a config with health checks (0.8.0).** The `policy_hash` that
  `show-config` reports changes across this upgrade for every config with an
  upstream `health` table, even with the config unchanged, so a monitor that compares it
  with a stored value sees a difference once.

- **`click_redirect` refuses a token parameter already in `click_server_url` (0.7.0).**
  The new `token_params` setting (default `["token"]`) names the query parameters the token
  is sent under. Only a deployment whose `click_server_url` already carries one of those
  names in its query can notice this: with the default, a URL such as
  `http://click.internal/click?token=` or `...?Token=1`. Before, anvil sent the parameter
  twice (the URL's copy first, then `token=<token>`); now the config is refused by
  `anvil validate`, at startup and on reload (a refused reload keeps the running config).
  The comparison ignores case, decodes each name and splits the query on `;` as well as `&`.
  To fix it, remove that parameter from `click_server_url`, or set `token_params` to other
  names. A config whose `click_server_url` has no such parameter sends the same request as
  before. See
  [click_redirect](#click_redirect).

- **Connections are admitted by live headroom (0.6.0).** Two groups of deployments can notice
  this.
  - **A config that relied on the default of 8000.** `max_connections` no longer has a default:
    unset now means no fixed cap. Set `max_connections = 8000` (or your own number): it is what
    bounds the memory HTTP/2 request buffering can take. The memory check gates admission only,
    so unset, every connection the open-file limit leaves room for can fill its
    `h2_connection_window` once admitted, about 460 GiB at a limit of 524288 and the default
    window (see [HTTP/2 notes](#http2-notes)); anvil warns at startup (Linux) when that is above
    the memory limit. A value you set still works as before and still takes a restart.
  - **A host with a low hard open-file limit, or a tight cgroup or container memory limit.**
    anvil now refuses (closes with no response) a connection when descriptors or memory run
    short, and logs `connections refused: <n> since the last report (descriptors)` or
    `(memory)`. Memory is read on Linux only. anvil raises its soft open-file limit to the hard
    one at startup, so the hard limit your service manager sets is what counts. To fix it,
    raise `LimitNOFILE=` in the unit, or the memory limit (`MemoryMax=` or the container's).
    Check with `anvil admin show-capacity` (add `--socket <path>` if the admin socket is not
    `/run/anvil/admin.sock`): `fd_limit`, `sockets_held` and the `refused_*` counters show
    which limit is short. A startup warning, `max_connections <N> cannot be reached: the
    open-file limit <L> leaves room for about <M> connections`, says a set ceiling is beyond
    the file limit; `anvil validate` gives the same warning for its own shell's limit.

  See [Connection admission](#connection-admission) for the rules and thresholds.

- **One client address can no longer hold a whole upstream (0.5.0).** Each upstream now has
  `max_requests_per_client`, default `max(1, max_connections / 8)` (128 at the default
  `max_connections`; a later release changed the default again, see the adaptive limit entry
  above). A request past it gets 503 with log term `upstream_client_limit`. You see
  new 503s if more than that many requests are in flight to one upstream from one address that
  is not a trusted proxy: a balancer or CDN that is not under `[trusted_proxies]`, a NAT
  gateway, a health checker, or one internal service calling an upstream with a small
  `max_connections`. Browsers can hit it too: one browser is one address, and over HTTP/2 a
  page load can send dozens of requests at once (over HTTP/1 about 6 connections per host), so
  an upstream with `max_connections` below about 128 (a default share below 16) can return 503
  on ordinary page loads. On a small upstream that serves browsers, set
  `max_requests_per_client` explicitly, for example 32 or more. There are two fixes for a
  shared address. List the balancer under `[trusted_proxies]` with `set_real_ip`, so each user
  counts as their own address. Or raise `max_requests_per_client` for that upstream (equal to
  `max_connections` turns the share off). A request from a peer in `[trusted_proxies]` takes no
  slot only when the list's header is absent; with the header present but unusable it takes a
  slot of the peer's address. Use a header the proxy overwrites, never one it passes through
  from the client. `anvil validate`, `anvil run`, a reload and a `reload-map` also warn when a
  `[trusted_proxies]` list holds a prefix shorter than /8 (IPv4) or /16 (IPv6); the config
  still loads. On HTTP/1, a refused request that sent
  `Expect: 100-continue` gets the 100 before the 503.

- **The static root check now guards the config directory when the config is named without a
  directory.** Run as `anvil run anvil.toml` from the config's own directory, the check used to
  compare roots against an empty path that did not resolve, so the config's directory was not
  guarded; the same held for a bare `credentials_file` name. It is resolved now (to the working
  directory), and a `[handlers.static_files]` `root` that is, sits inside, or holds that
  directory is refused by `validate`, at startup and on reload. A config that started with
  `root = "www"` or `root = "."` beside `anvil.toml` is refused after the upgrade, with a
  message naming "the config file's directory". Move the site's files to a directory outside
  the config's directory and point `root` there (`../www`). A `root` elsewhere is unaffected.
- **HTTP/2 handler answers reserve memory before the handler runs.** Room for the handler's
  largest answer (up to 1 MiB; `click_redirect` needs none) is taken first, from three limits: 16 MiB
  per direct connection (more streams on it wait their turn), `h2_handler_room_per_client` per
  client address (default 32 MiB; an IPv6 client is its /64) and `h2_handler_room` in all
  (default 256 MiB). A stream that gets no room from the last two within `body_timeout` is
  answered 503 with log term `handler_limit`. Behind a CDN or balancer without `set_real_ip`,
  every user arrives as the balancer's address and all of them share one client share, so file
  answers can start to see 503 under load: set `set_real_ip` for the proxy, or raise
  `h2_handler_room_per_client` (up to `h2_handler_room`). Proxied answers and `click_redirect`
  need no room. A [`forward_auth`](#forward_auth) refusal page takes room of its own size from
  the same three limits, without waiting.
- **An HTTP/2 response the client stops taking is cut.** A stream is cut when neither it nor
  its connection moved 16 KiB (or a whole frame) in `body_timeout`, or the stream did not in four
  times that; it is logged then, with term `timeout`. Its data stays with the connection, which
  gets GOAWAY after holding a cut stream for `idle_timeout` and is dropped one `idle_timeout`
  later, and only then does the room it held return. The access log line of a stream whose
  answer the client does take is written when its data has been taken, not when the body is
  dropped.
- **`max_connections_per_ip` now has a default.** Unset used to mean no per-address cap; it now
  means 256, or `max_connections` when that is lower. A peer address inside any
  `[trusted_proxies]` list is not counted against it, so a CDN or balancer in front is not
  throttled (the global `max_connections` still applies). A deployment whose clients share a
  few addresses without being listed under `[trusted_proxies]`, such as a NAT gateway or an
  unlisted balancer, will see connections beyond 256 per address closed without a response. List
  the proxy under `[trusted_proxies]`, or set `max_connections_per_ip` explicitly. Setting it
  equal to `max_connections` removes the cap. Like all `[global.limits]` values it takes a
  restart; which peers are trusted follows a reload.

## forward_auth

`forward_auth` asks a login service about a request before anything answers it. anvil sends
that service a small `GET`. A 2xx lets the request on. A 401 or a 403 goes to the client (or a
redirect to your login page does). Anything else, including no answer, is a 503 and the app is
never contacted. It fails closed.

### When gated requests fail

Start with the access log. A gated request's line has `auth`, and `term` says why:

```sh
grep -E '"auth":"(error|conflict)"|"term":"handler_limit"' access.log | tail
```

Here `access.log` is wherever you send anvil's standard output. Every row below with
`auth: error` or `conflict` is a 503 to the client.

| `term` | What happened | Look first at |
|---|---|---|
| `upstream_connect` | The connection was refused, `connect_timeout` ran out, the server's name did not resolve, or the TLS handshake or certificate check failed. | Is the auth service up and reachable, and does its name resolve? For TLS, see [TLS to the auth service](#tls-to-the-auth-service). |
| `no_server` | Every server of the auth upstream is marked down, or is a [`dns_ttl`](#hostname-servers-and-dns_ttl) name with no usable address. | The auth service, then DNS. |
| `upstream_timeout` | No whole answer within the action's `timeout` (default 2s) or the upstream's `timeout`. | Is the auth service slow or stuck? See [Sizing the auth upstream](#sizing-the-auth-upstream). |
| `upstream_abort` | It closed or reset the connection early, or what it sent is not valid HTTP. | The auth service's own log. |
| `auth_answer` | It answered, but not with a verdict anvil accepts. | [Verdicts](#verdicts). A redirect, a 404 or a 500 from the auth service ends here. |
| `upstream_client_limit` | This client already has its share of questions in flight. | [Sizing the auth upstream](#sizing-the-auth-upstream). |
| `upstream_limit` | The auth upstream's `max_connections` is reached. | The same. |
| `upstream_overload` | Only with `adaptive_limit = true` on the auth upstream: its [live limit](#adaptive-upstream-limit) is full, cut after errors or timeouts. | The auth service, then remove `adaptive_limit = true`. |
| `internal`, with `auth: conflict` | Two different `forward_auth` actions applied to one request. | `anvil explain` for that path. |
| `internal`, with `auth: error` | anvil could not build the question from this request. | Report it as a bug. |

Other things you may see:

- `auth: denied` with status 503 and `term: handler_limit` (HTTP/2 only): the auth service
  refused, and there was no room to hold its refusal page. See
  [Sizing the auth upstream](#sizing-the-auth-upstream).
- `auth: allowed` and an error status: the gate is not the problem. Look at the app.
- `term: client_abort` with `auth_upstream` but no `auth`: the client left before the answer.

Do not remove the gate rule to get the site back. Without it the app is open to everyone.

### A full example

```toml
[upstreams.app]
servers = ["10.0.0.5:8080"]

[upstreams.auth]
servers = ["10.0.0.9:9091"]

[sites.app]
upstream = "app"

[[listeners]]
name = "web"
bind = ["0.0.0.0:80"]
default_site = "app"

# On every request, public ones too: no client may state its own identity.
[[sites.app.rules]]
then = [{ del_header = "X-User" }, { del_header = "X-Email" }]

# Public on purpose: it stands before the gate and ends the walk.
[[sites.app.rules]]
match = { path = { prefix = "/static/" } }
then = [{ proxy = "app" }]

# Everything else is gated.
[[sites.app.rules]]
then = [{ forward_auth = { upstream = "auth", uri = "/verify", copy_request = ["Cookie", "Authorization"], copy_response = ["X-User", "X-Email"], on_deny = { redirect = "https://login.example.test/" }, timeout = "1s" } }]
```

A real deployment serves this over TLS; the gate is configured the same way there.

### Keys

| Key | Default | Range and meaning |
|---|---|---|
| `upstream` | required | A declared `[upstreams.<name>]` that [serves nothing else](#a-forward_auth-upstream-serves-nothing-else). |
| `uri` | required | The fixed path, and query if any, asked of the auth service. Starts with one `/`, at most 2048 bytes. |
| `copy_request` | `[]` | Request headers the auth service is shown. At most 32 names of at most 256 bytes. |
| `copy_response` | `[]` | Headers of an allowing answer that are set on the request. The same limits. |
| `on_deny` | `"respond"` | `"respond"` relays the auth service's 401 or 403. `{ redirect = "<target>" }` sends a 302 there instead. |
| `timeout` | `"2s"` | 100ms to 30s. Bounds the whole question: connecting, TLS, sending, the response head and the body. The auth upstream's `connect_timeout` is kept below it ([Sizing the auth upstream](#sizing-the-auth-upstream)). |

`uri` and `redirect` are fixed text: nothing from the request is put into them. They hold ASCII
letters, digits and `-._~!$&'()*+,;=:@/?%[]`, and `redirect` may also hold `#`. A `redirect`
is a path that starts with one `/`, or a URL that starts with `http://` or `https://` (lower
case) with a host, optionally a port from 1 to 65535, and no user name. At most 2048 bytes.

Neither list takes a name with `_`, an invalid name or the same name twice. Also refused:

- In both lists: `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, `Expect`, `Host`, `Payment-Signature` and `Payment-Authorization`.
- In `copy_request`: `X-Forwarded-Method`, `X-Forwarded-Uri` and `X-Forwarded-Host`.
- In `copy_response`: `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Real-IP` and
  every client header anvil drops for overriding the path, method, host, scheme or client.

An unknown key, or an `upstream` that is not declared, is a load error.

### Where to put the rule

Rules run in order, listener rules first and then the site's. A terminal action (`proxy`,
`site`, `redirect`, `respond`, `deny`, `tarpit`, `handler`) ends its list, so a rule that
answers before the `forward_auth` rule is **not gated**. `forward_auth` itself is not
terminal. These are the same two rules in each order.

A gate covers only the requests that reach its rule. A gate in `[[listeners.rules]]` covers
that listener only: another listener that serves the same site is not gated by it. A gate in
`[[sites.<name>.rules]]` covers that site on every listener that routes to it, but not another
site that proxies to the same application. Run `anvil explain` for every listener and host that
reaches the app.

```toml
# WRONG: /app/... is proxied by rule 1 and the gate in rule 2 never runs for it.
[[sites.app.rules]]
match = { path = { prefix = "/app" } }
then = [{ proxy = "app" }]
[[sites.app.rules]]
then = [{ forward_auth = { upstream = "auth", uri = "/verify" } }]
```

```toml
# RIGHT: the gate first; it is not terminal, so the walk goes on to the proxy rule.
[[sites.app.rules]]
then = [{ forward_auth = { upstream = "auth", uri = "/verify" } }]
[[sites.app.rules]]
match = { path = { prefix = "/app" } }
then = [{ proxy = "app" }]
```

- A path is made public on purpose the same way: a narrower rule before the gate. Gating
  everything and listing the public paths in front is safer than gating by path, since a path
  you forget is then protected.
- With [`static_files`](#static_files) one file can have several paths: `/` and
  `/index.html` (`index`), `/account` and `/account.html` (`try_files`), `/app.js` and
  `/app.js.br` (a precompressed copy). A gate that matches one exact path misses the others.
  Gate the whole site or a `prefix`, not a file.
- A **listener** rule with `then = [{ site = "..." }]` ends the listener list. A listener gate
  written after it never runs for those requests.
- A rule cannot hold both `forward_auth` and `site = { from_map = "..." }`: it does not load.
  A host the map does not list skips the whole rule, so the request would go on ungated. Put
  the gate in a rule of its own, before the lookup.
- `validate` refuses one case it can prove (`unreachable`): a gate behind an earlier rule in
  the same list that ends the walk and either has no `match` or has the same `match` (a `match`
  on a var, the client address, a rate or an ASN no longer counts once a rule in between sets a
  var or the client address, or tracks or counts). It does not compare a listener rule with a site rule, and it does not warn about narrower earlier
  rules, because that is also how public paths are written.

### Checking what is gated

```sh
anvil explain anvil.toml --listener web --host app.example.test --path /app/x
```

An `auth:` line is printed only when the gate applies to that request:

```text
auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond
```

No `auth:` line means no auth service is asked. That is also so for a request a rule denies or
tarpits. `explain` counts no traffic, so a `rate` matcher may send a busy client another way;
it prints a `note:` naming each such rule. Check every path you care about, in both the public
and the protected set. `auth: conflict (...)` means the request will get 503.

`anvil validate -v anvil.toml` lists every `forward_auth` action, then each auth upstream with
the two settings that have [defaults of their own](#sizing-the-auth-upstream):

```text
forward_auth site "app" rule 1: GET /verify on upstream "auth", timeout 2s, copies 0 request and 0 response headers, on deny: respond
forward_auth upstream "auth": connect_timeout 1500ms, adaptive_limit false
```

### What the auth service receives

A `GET` for `uri`, with no body, and these headers only:

- `Host` and `X-Forwarded-Host`: the request's Host as the client sent it (HTTP/2:
  `:authority`), port and letter case included.
- `X-Forwarded-Method`: the request's method.
- `X-Forwarded-Uri`: the path and query exactly as received. It is **not** normalized:
  `/admin;x`, `/%61dmin` and `//admin` arrive as written. An auth service that decides by path
  must read paths the way your app does.
- `Connection: close`.
- Every value of each `copy_request` header, as anvil would forward it: names with `_`,
  hop-by-hop headers, headers the client's `Connection` names, framing headers, `Forwarded` and
  the override headers are already gone, so listing one of those copies nothing.
- `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Real-IP` only when listed in `copy_request`,
  and then with anvil's values (the client address after `set_real_ip`; `http` or `https` as
  the client reached anvil). What the client sent under those names is never passed on.

A rule's `set_header` and `del_header` do not apply to the question. The auth service judges
what the client sent. So a rule cannot give the auth service a credential.

The question goes straight to the auth upstream: no rules run for it and nothing is counted in
a stick table. A browser's CORS preflight is gated like any request, and the auth service sees
`X-Forwarded-Method: OPTIONS`. If it refuses preflights, cross-origin calls fail.

### Verdicts

| The auth service answers | The request | `auth` | `term` |
|---|---|---|---|
| 2xx | goes on | `allowed` | of the request itself |
| 401 or 403 | refused with its answer | `denied` | `ok` |
| 401 or 403, `on_deny = { redirect }` | 302 | `redirected` | `ok` |
| Any other status (101, 3xx, 404, 500, ...) | 503 | `error` | `auth_answer` |
| A broken answer, or none | 503 | `error` | see below |

Interim responses (100, 103) are skipped; the final status is the verdict.

A 2xx, 401 or 403 is still a 503 with `auth_answer` when:

- it does not say where it ends: it needs `Content-Length` or chunked framing (a 204 needs
  neither). An answer that ends by closing the connection could have been cut, and a cut
  login page is never relayed as whole. The rule is the same for every status;
- it has both `Content-Length` and `Transfer-Encoding`, or a `Transfer-Encoding` other than
  one `chunked`;
- its body is over 65536 bytes, allow or refusal;
- the headers anvil takes from it (names plus values) are over 8192 bytes;
- a 2xx states a `copy_response` header twice (send a list as one comma-joined value);
- a 401 or 403 has `Content-Encoding`. Turn compression off for the refusal page.

These apply with `on_deny = { redirect }` too: it does not rescue a refusal that is too large
or compressed.

A connection refused, a timeout, a reset or a malformed answer gives the `term` in the table
under [When gated requests fail](#when-gated-requests-fail). anvil never retries a question.

### What the app receives

On an allowed request, every `copy_response` name is **removed** from the request, then set to
the auth answer's value if it had one. So a name the auth service did not return reaches the
app absent, whatever the client sent. Letter case does not matter, and `_` counts as `-`
(`X_User` is `X-User`). This happens after the rules' header actions, so a `set_header` of a
copied name loses. It applies to proxied requests, upgrades and handlers.

- **Only listed names are protected.** If your app trusts `X-Groups` and you do not list it,
  a client can send it. List every identity header the app reads.
- **Public paths get no removal.** On a request the gate does not cover, a client's `X-User`
  reaches the app. Delete identity headers with a match-all `del_header` rule, as in the
  [full example](#a-full-example) (`del_header` acts on proxied requests).
- `copy_response` may list `Authorization` and `Cookie`. The auth service's value then
  replaces the client's own toward the app.
- Nothing of a 2xx answer reaches the client, its `Set-Cookie` included.

### What a refused client receives

With `on_deny = "respond"`: the auth service's status and body, every `WWW-Authenticate` and
`Set-Cookie`, and its first `Content-Type` (`application/octet-stream` when there is a body and
no type). anvil adds `Cache-Control: no-store`. Everything else the auth service sent is
dropped, `Location` and CORS headers included.

With `on_deny = { redirect }`: a 302 to the fixed target for both 401 and 403, with
`Cache-Control: no-store`, an empty body and nothing from the auth answer, so a `Set-Cookie`
from the auth service is lost. There is no return-to parameter. The target must be public:
a gated login page redirects to itself forever. A signed-in but forbidden user is also sent
to the login page, and loops if that page sends them straight back.

Of your response rules, only `set_header` with `always = true` applies to these answers and to
the gate's 503. Where such a rule sets a header the gate also states (`Content-Type`,
`Cache-Control`, `Location`), the gate's value wins. A `replace_header` rule, for example one
that rewrites `Set-Cookie` attributes on app responses, does not touch the `Set-Cookie`
relayed from the auth service.

A refusal comes before any `100 Continue`. On HTTP/1, if the request has a body anvil has not
read, the connection closes after the refusal.

### Order

1. anvil's own checks. A rejected request (400, 413, 417, 421, 431, 501, 505) and a pending ACME HTTP-01
   challenge are answered here and are **not gated**.
2. Listener and site rules, rate limits and `track`. A request that is denied or tarpitted,
   or a 400 for an ambiguous path, ends here and costs no question.
3. `forward_auth`.
4. HTTP/2 only: room for a handler's answer.
5. The [x402 payment gate](#x402-payment-gate). A client that is not logged in gets the auth
   refusal, never a 402, and no facilitator is called.
6. The handler, the upstream, or anvil's own answer.

Proxied requests, upgrades, handlers, `respond`, `redirect` and anvil's own 404 for a request
with no route all wait for the verdict. A WebSocket handshake that is refused gets the refusal,
never a 101. A request whose `Connection` names anything besides `upgrade`, `keep-alive` and
`close` is a plain request, never a tunnel (see
[WebSocket and HTTP/1 upgrades](#websocket-and-http1-upgrades)).

### Sizing the auth upstream

Every gated request is one question, pages and assets alike. The auth upstream's own limits
apply to them, and each refusal by a limit is a 503.

- **Choose `max_requests_per_client`.** Left unset it is an eighth of the connection cap: 128
  at the default of 1024. One HTTP/2 connection can have 100 requests at once, so with a
  `max_connections` under 800 a browser loading a gated page can get 503
  `upstream_client_limit`: set the share to what one client may really have in flight (for
  example 32 or more for browsers), at most `max_connections`. The closer it is to the cap, the
  less it protects other clients: one client can then fill it and everyone else gets
  `upstream_limit`. Clients behind one address share it; behind a balancer or CDN, use
  `set_real_ip`.
- **No [live limit](#adaptive-upstream-limit), unless you ask.** An auth upstream has
  `adaptive_limit = false` by default, unlike every other upstream. Each question dials, so
  the limit would never measure how fast the service answers and could only cut: a short burst
  of errors could leave each client one request at a time long after. `adaptive_limit = true`
  is honoured, with that behaviour; the share then follows the live limit, 8 at startup.
- **The connection cap** is `max_connections` when set, else 1024. With no live limit it is all
  that guards the auth service (with the share above).
- **Time.** `timeout` in the action bounds the whole question. The upstream's `connect_timeout`
  and `timeout` (up to the response head) apply too; the shorter wins.
- **`connect_timeout` is kept below the question's deadline**, so that a server whose host is
  down or whose packets a firewall drops fails its connect (`upstream_connect`) and three in a
  row mark it down. The deadline is the shortest `timeout` of the actions that name the
  upstream, or the upstream's own `timeout` when that is shorter. Unset, `connect_timeout` is
  3/4 of the deadline, at most 3s (1500ms with the defaults). A set one that is not below the
  deadline does not load. A client that leaves during a connect does not count against the
  server. A [health check](#health-checks) finds a dead server without any client's request.
- **A rate rule is the brake.** A client that opens gated requests and leaves still costs the
  auth service questions. Limit by `http_req_rate`: `http_err_rate` does not count a request
  that got no answer.

```toml
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(10s)"]
size = 100_000
expire = "1m"

[[listeners.rules]]
then = [{ track = "per_ip" }]
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 200 } }
then = [{ deny = 429 }]
[[listeners.rules]]
then = [{ forward_auth = { upstream = "auth", uri = "/verify" } }]
```

Pick your own numbers. If you also limit on `http_err_rate`, note that 401s and the gate's own
503s count toward it, so an auth outage can get clients limited.

**Memory.** For each auth connection with an answer being read, anvil can hold a response head
of under 835584 bytes and a body of 65536 bytes. That is in no room: at worst that sum
times the connection cap, about 880 MiB at the default cap of 1024, which questions can reach
from the start (no live limit holds them back). A real auth answer is a few hundred
bytes. Set `max_connections` to fix the bound; raising it raises this.

A refusal page stays in memory until the client takes it. On HTTP/1 that is at most one per
client connection. On HTTP/2 it is taken from the handler room (16 MiB per connection,
`h2_handler_room_per_client`, `h2_handler_room`) and never waits for it: a full room, or a
handler answer already waiting for room, turns the refusal into an immediate 503
`handler_limit` with `auth: denied`. A redirect, a `HEAD` and an empty page need no room.

### A `forward_auth` upstream serves nothing else

The auth upstream may not also be a site's `upstream` or the target of a `proxy` action. The
load refuses it:

```text
upstream "auth": listener "web" rule 2 uses it for forward_auth and site "login" sends application requests to it: a forward_auth upstream serves nothing else. Declare a second [upstreams.<name>] with the same servers and name it in one of the two places
```

Several `forward_auth` actions may share one auth upstream. When one service has both the login
pages and `/verify`, declare it twice:

```toml
[upstreams.app]
servers = ["10.0.0.5:8080"]

# The login pages: ordinary requests.
[upstreams.authweb]
servers = ["10.0.0.9:9091"]

# The same server, asked questions only.
[upstreams.auth]
servers = ["10.0.0.9:9091"]

[sites.app]
upstream = "app"

[sites.login]
upstream = "authweb"

[[listeners]]
name = "web"
bind = ["0.0.0.0:80"]
default_site = "app"

# The login host is public: this ends the listener walk before the gate.
[[listeners.rules]]
match = { host = "login.example.test" }
then = [{ site = "login" }]

[[listeners.rules]]
then = [{ forward_auth = { upstream = "auth", uri = "/verify" } }]
```

Each of the two has its own limits, health state and counters, so the most connections anvil
opens to that server is the **sum** of the two caps. Health checks set on both run twice.

### TLS to the auth service

An upstream's default `sni = "host"` sends the **client's** Host as the SNI name and checks the
certificate against it. An auth service usually has its own name, so set it:

```toml
[upstreams.auth]
servers = ["10.0.0.9:9443"]

[upstreams.auth.tls]
sni = "auth.example.test"
```

The `Host` header of the question is still the client's Host, however the server is written. An
auth service that picks its virtual host by name must accept your sites' names (for example by
serving `/verify` from its default virtual host).

**Never set `verify = false` on an auth upstream** outside a test: anyone on the path can then
answer for your auth service and let every request in.

### One connection per question

anvil opens a new connection for each question, sends one `GET` on it and never uses it again.
On a shared connection an answer is matched to a question only by order, so an answer sent
twice or late would be read as the next client's verdict.

anvil ends that connection with a TCP **reset**, not a normal close. The auth service can see
the reset (for example when it keeps the connection open after answering), and over TLS it
gets no close notice. Nothing is wrong. It means no local port is held after a question, so
abandoned questions cannot use the ports up.

The cost is a connection per gated request, and a TLS handshake on a TLS auth upstream. Keep
the auth service close: same host or same network. Measured, not promised: a release build on
a busy 14-core Mac, everything on loopback, a plain auth service that answers at once, 16
clients. It did about 12,500 to 17,000 gated requests a second when anvil closed first, and
7,600 to 11,000 when the auth service did. In an earlier run on the same machine, a reused
connection gave about 32,000 and one connection per question 16,000 to 20,000. TLS was not
measured.

### Logs

A gated request's line has three more keys. Unlike `x402`, which is `null` on other lines,
these are **absent** when the gate did not run.

| Key | Meaning |
|---|---|
| `auth` | `allowed`, `denied`, `redirected`, `error` or `conflict`. |
| `auth_upstream` | The auth upstream. Absent for `conflict`, which asks nobody. |
| `auth_ms` | How long the gate took. |

A line for a client that left during the question has `term: client_abort` and `auth_upstream`
only. When the gate answered, `upstream` is null and `handler` is absent: the app was not
reached. `outcome` is then `deny`, `redirect` or `error`.

No header name or value of the exchange is logged: no cookie, token, identity, or refusal
page, and no query string. The path is logged, as for any request.

On HTTP/1 a client that closes its sending side while the auth service is asked gets no answer
(`client_abort`). On HTTP/2 a reset stream or a closed connection ends the question.

### Reload

A request keeps the config it started with, that config's stick tables included. The next
request, or HTTP/2 stream, uses the new one. A connection left on a listener the reload removed
or renamed is served its last requests by the old config, gate and rate limits as they were. A
table whose `key`, `store`, `size` and `ipv6_prefix` are unchanged keeps its counters; a
change to any of them starts the table empty, so a client over its limit is under it again. A
table the reload removed or emptied stays in memory until the last response that began before the
reload has ended: with long downloads or event streams open, avoid many such reloads in a row.

A reload that names an undeclared auth upstream is refused and the old config keeps serving. If a
reload changes what an upstream name is used for (application to auth, or back), up to twice its
connection cap can be open until the old role's connections close: idle ones within 90s,
busy ones when their requests end.

A tunnel (WebSocket or other upgrade) is judged once, at its handshake. Neither a reload that
adds a gate nor a revoked login closes one that is already open.

### Do not

- Do not point the auth upstream at an anvil listener that applies the same rule. anvil does
  not detect the loop; each hop is only bounded by `timeout` and the limits.
- Do not expect a return-to parameter on the redirect.
- Do not layer two different gates on one request: it is a 503. The same action reached twice
  is one gate; any difference between two actions is a conflict.
- Do not rely on a rule's `set_header` to give the auth service a credential. It never gets it.
- Do not give the auth upstream `verify = false`.

For future work on anvil: a response cache must be consulted only after `forward_auth::gate`
returns allowed, and must never store an answer the gate wrote.

## x402 payment gate

Anvil can answer a detected bot with `402 Payment Required` and serve it only after an
[x402](https://www.x402.org) payment, checked with a facilitator.
Before any real use, run the one manual check against a real facilitator on a test network:
[`docs/x402-testnet.md`](x402-testnet.md).
`bash scripts/testnet-check.sh` runs it; after each payment it also asks for the page again,
which must cost nothing.
Nothing is charged unless a rule says so, and no test or demo here contacts a real facilitator.

### What is charged

- An ordinary rule marks a request with the non-terminal action `{ x402 = {} }`, or
  `{ x402 = { price = "0.10" } }` for a different price. Routing then goes on and chooses the
  outcome (proxy, redirect or a synthetic response); the gate wraps whichever it is.
- The `bot` matcher decides who is a bot: a case-insensitive User-Agent substring match against the
  built-in list (or `bot_list`, plus `bot_list_extra`). A request with no User-Agent is not a bot,
  and HTTP libraries such as curl are not on the built-in list.
- Only `GET` and `HEAD` can be charged. Any other method (`POST`, `PUT`, `OPTIONS` and so on) on a
  request a rule marked for payment gets `405 Method Not Allowed` with `Allow: GET, HEAD`, never the
  resource, and no facilitator call (log `x402 = "method_not_allowed"`). To serve a bot's `POST`,
  limit the marking rule to `method = ["GET", "HEAD"]`, as the usual rule below does; a request no
  rule marks is served as usual.
- The same goes for CORS. A marking rule with no method test also marks `OPTIONS`, so a CORS
  preflight gets `405` and the browser never sends the real request. A browser x402 client always
  triggers a preflight on a cross-origin paid request, because `PAYMENT-SIGNATURE` is not a
  CORS-safelisted header. If browsers are to pay, use `method = ["GET", "HEAD"]` so that the
  preflight is not marked and goes to the upstream (or a rule) that answers it.
- Methods are case-sensitive, and anvil accepts only `GET`, `HEAD`, `POST`, `PUT`, `DELETE`,
  `OPTIONS` and `PATCH`. Anything else (`get`, `Get`, `PURGE`, `PROPFIND`) gets `501` before any
  rule runs, so a lowercase `get` cannot slip past a `method = ["GET", "HEAD"]` rule.
- `deny` is never charged: a denied request is denied, and a later deny cancels the marker.
- The usual rule, at the top of a listener's rules:

```toml
[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = {} }]
```

### The `[x402]` section

Every field is checked at startup and on reload; an invalid section stops startup or keeps the old
config on reload. Unknown fields are errors. An `x402` action with no `[x402]` section is an error.

| Field | Default | Validation |
|---|---|---|
| `price` | `"0.25"` | USD decimal string greater than 0 and at most 100, with at most `asset_decimals` decimal places (6 by default). A rule's `price` overrides it. |
| `network` | `"eip155:8453"` | CAIP-2 chain id. |
| `asset` | `"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"` (USDC on Base) | `0x` plus 40 hex digits. |
| `asset_decimals` | `6` | At most 18. |
| `asset_name` | `"USD Coin"` | EIP-712 domain name, sent to the client in `extra`. |
| `asset_version` | `"2"` | EIP-712 domain version, sent in `extra`. |
| `pay_to` | required | Receiving address, `0x` plus 40 hex digits. |
| `facilitator` | required | `https` URL with a host and no credentials, query or fragment, or `unix:/absolute/path`, [a payment helper on this host](#a-payment-helper-on-this-host). |
| `auth` | `"none"` | `"none"` or `"cdp"` (Coinbase CDP, a fresh signed token per facilitator call). |
| `credentials_file` | none | Required when `auth = "cdp"`; see below. |
| `max_timeout_seconds` | `60` | 10 to 86400. Offered to the client as `maxTimeoutSeconds`: how long to sign the authorization for. |
| `max_authorization_seconds` | `max_timeout_seconds` | 10 to 86400, at least `max_timeout_seconds`. Never offered: the longest authorization accepted. One whose `validBefore - now` is more than this plus 60 seconds (clock skew) is refused. Some clients ignore the offer and always sign for an hour (the Go x402 SDK's exact EVM client does); set `3600` to accept them, at the cost of replay record entries that live that long. |
| `payment_auth` | `false` | Also offer and accept [the `Payment` scheme](#the-payment-scheme), on `https` requests. Needs an `eip155` network. |
| `challenge_key_file` | none | The keys of the `Payment` scheme's challenges; see [Challenge keys](#challenge-keys). Used only with `payment_auth = true`. |
| `replay_capacity` | `65536` | 1024 to 4194304. Charged (or possibly charged) payments the [replay record](#replay-record) holds. |
| `bot_list` | built-in list | List file (one token per line) that replaces the built-in bot list. |
| `bot_list_extra` | none | List file whose tokens are added to the bot list. |

### A payment helper on this host

`facilitator = "unix:/run/anvil-pay/pay.sock"` sends `/verify` and `/settle` to a program on this
host over its Unix socket, one connection a call, with the same timeouts, limits and answers as an
`https` facilitator. `anvil-pay` is such a program; [anvil-pay.md](anvil-pay.md) says how to install,
watch and repair it.

- The path is absolute, has no `..` and names the socket itself.
- The socket needs a directory of its own. It may not sit directly in `/`, `/run`, `/var/run`,
  `/tmp`, `/var/tmp`, `/etc`, `/root`, `/home`, `/var`, `/opt`, `/srv`, `/usr` or `$HOME`, since
  anybody who can write there can put a socket of their own in its place. Nor may anybody at all
  be able to write the directory (`/dev/shm`, `/run/lock`), and a path that is a link is judged by
  where it leads too. Neither it nor `admin_socket` may be in or beneath the other's directory.
- The path is at most 107 bytes long on Linux and 103 on macOS, the most a socket address holds.
- `auth` is `"none"`.
- The directory must exist when anvil starts. The socket need not: while nobody answers there, a
  payment is refused at verify (`facilitator_error`) and pages that cost nothing are served as
  usual. A helper that goes away between verify and settle leaves the payment
  [pending](#what-a-client-gets-while-a-payment-is-pending): when the customer asks again, anvil
  sends the same payment again. A customer who asks again only after the authorization is too old
  to be collected is not charged, but is answered "pending" for the same page until its
  `validBefore` plus 600 seconds (about 11 minutes at the default).
- To this socket, and to no `https` facilitator, anvil also sends `anvil-instance`: 16 random
  bytes in hex, made once by each anvil process, kept across reloads and never logged. `anvil-pay`
  answers a payment it has collected with success again only to the process that first asked, so
  a lost answer does not lose the page. After a restart or a binary upgrade anvil is another
  process to it.
- Where the [sandbox](#sandbox) applies Landlock, anvil may connect to sockets in the directory and
  nothing more: it can read and write nothing there. The rule holds the directory that is there
  when anvil starts, so the directory must outlive the helper's restarts: under systemd, create it
  with `tmpfiles.d`, or give the helper's `RuntimeDirectory=` `RuntimeDirectoryPreserve=yes`. A
  directory removed and made again is out of anvil's reach until anvil restarts. A reload that
  moves the socket to another directory is refused until a restart. Kernels before Landlock ABI 9
  do not restrict Unix socket connects: there anvil could connect to any
  socket its user may, and only the reload rule holds it to this one.

### The CDP credentials file

Two lines, space separated:

```text
key_id <uuid>
key_secret <base64>
```

The secret is base64 of 64 bytes (the Ed25519 seed, then its public key). The file must exist and have no
group or other permission bits (mode 600 or 400 both pass; 640 or 644 is refused). It is read at startup and on reload, never
printed, logged or put in a diagnostic, and not kept in the compiled policy. Relative paths (this
one, `bot_list`, `bot_list_extra`) resolve against the directory of the config file, not the working
directory.

### The gate flow

A [`forward_auth`](#forward_auth) gate on the same request runs first: nothing below happens
until it has allowed the request.

1. A bot's `GET` or `HEAD` with no `PAYMENT-SIGNATURE`: `402` with a `PAYMENT-REQUIRED` header (base64
   JSON offer for `scheme://host[:port]/path`, no query string) and a short JSON note. The offer's
   `extensions` holds a fresh random ticket (`anvil-ticket`), which an x402 client sends back with
   its payment; the facilitator never sees it, and it is never logged. The upstream is
   not contacted. Log `x402 = "challenged"`.
2. With a `PAYMENT-SIGNATURE`, anvil first looks whether this very payment is already on record
   for this page (see [Pending and repeated payments](#pending-and-repeated-payments)). If it is
   not, anvil checks it locally and without any call: it decodes, is at
   most 8192 bytes, and is x402 version 2. Its `accepted` has the offer's `scheme`, `network` and
   `amount` exactly, and its `asset` and `payTo` ignoring ASCII letter case; its `maxTimeoutSeconds`
   and `extra` are not compared, and neither is `resource`. Its `payload` is exactly an EIP-3009
   `signature` and `authorization` (the latter with exactly `from`, `to`, `value`, `validAfter`,
   `validBefore` and `nonce`, all strings; any other member, such as `permit2Authorization`, is
   refused, since Permit2 is not supported). The authorization's `value` is the offered `amount`
   exactly and its `to` is the offered `payTo` ignoring case. Its window is current: `validAfter` is
   not after now, and `validBefore - now` is more than 6 seconds (the reference facilitator's floor;
   it does not guarantee time to settle, since verify and settle may take up to 2 and 5 seconds) and
   at most `max_authorization_seconds` plus 60 seconds of clock skew, so a client cannot sign one
   authorization that stays usable for years. A failure is a fresh `402` with `error` set. Log
   `invalid`.
3. Replay check, still without any call: the authorization (its payer address and EIP-3009 nonce,
   compared as bytes, so hex case does not matter) is recorded before verify. One that is already
   recorded, because another request carrying it is being verified or settled or because it was or
   may have been charged, gets a fresh `402` with `error` `payment authorization already used`
   (log `replayed`). The exception is step 2's: the payment that opened a record, sent again with
   its ticket or challenge id. See [Replay record](#replay-record).
4. Verify: `POST /verify` at the facilitator (2s timeout). Invalid is a `402` with `error` (log
   `invalid`). A facilitator error, a timeout, a refused or stalled connection, or the in-flight cap
   below is a `402` with `error` (log `facilitator_error`). The upstream is not contacted in any of these.
   A valid payment from a wallet that already has a record for this page is not settled; the
   record decides the answer.
5. Verified: the request is routed and served as usual, then, before the response head is sent and only
   for a 2xx or 3xx, `POST /settle` (5s timeout).
   - Settle succeeds: the response goes out with `PAYMENT-RESPONSE` (log `paid`).
   - The payment may have gone through (the facilitator errored or timed out, answered
     `settlement_pending` or `settle_outcome_unknown`, refused it for a nonce already used (a
     reason ending `nonce_already_used`), or failed it but named a transaction): the
     response is discarded and the bot gets the
     [pending answer](#what-a-client-gets-while-a-payment-is-pending) (log `pending`).
   - Settle is refused, naming no transaction, for any other reason: the response is discarded
     and the bot gets `402` with `PAYMENT-RESPONSE` holding `errorReason` (log `settle_failed`).
     If the in-flight cap refused the settle, no call was made and the reason is
     `facilitator_busy`. anvil takes such a refusal at its word; [rarely it is
     wrong](#refunds-by-hand).
   - The facilitator's `invalidReason`, `errorReason`, `payer`, `transaction` and `network` are cut
     to 256 bytes, and replaced
     with `invalid` if they hold anything that cannot sit in a header (control or non-ASCII characters),
     before they reach a header, a body or the log.
   - A 4xx or 5xx response is sent as is, with no settle and no charge (log `not_settled`).
6. Anvil strips `PAYMENT-REQUIRED` and `PAYMENT-RESPONSE` from the upstream's response on a gated
   request (only anvil writes them), and removes `PAYMENT-SIGNATURE` before the request goes upstream,
   so the upstream never sees a bearer payment authorization.
7. Every refusal of a payment, and every pending answer, carries `Cache-Control: no-store`. A paid answer gets `private` added to its
   `Cache-Control`, whatever the upstream or a `set_header` rule wrote there, and loses the headers
   that would tell one shared cache otherwise: `CDN-Cache-Control` and any name ending in it,
   `Surrogate-Control`, `Edge-Control` and `X-Accel-Expires`. So a shared cache in front of anvil that
   follows these headers does not store it and serve it unpaid; one set up to ignore them still would.

| Condition | Status | `x402` log |
|---|---|---|
| Marked for payment, method not `GET` or `HEAD` | 405, `Allow: GET, HEAD` | `method_not_allowed` |
| Bot, no payment header | 402 | `challenged` |
| Local check fails, or verify says invalid | 402 | `invalid` |
| Authorization already in use or charged | 402 | `replayed` |
| Replay record full, or no room for another unresolved payment | 402 | `replay_full` |
| Facilitator error, timeout or in-flight cap | 402 | `facilitator_error` |
| Verified, 2xx or 3xx, settle succeeded | the response | `paid` |
| Verified, settle refused, with no sign that anything was collected | 402 | `settle_failed` |
| A payment for the page may have gone through | 402 (500 to a [`Payment`](#the-payment-scheme) client) | `pending` |
| Paid for before, 2xx or 3xx | the response, with a receipt | `repeat` |
| Verified, 4xx or 5xx | the response | `not_settled` |

The access log never holds a payment header, a payload, a signature, a token or a credential.

### Pending and repeated payments

A customer whose payment is slow, or who loses the page after paying, gets the page without paying
twice. For this the [replay record](#replay-record) also notes which wallet paid for which page,
and how that payment stands.

**One purchase** is one method, scheme, host, port, path and raw query string. `GET` and `HEAD`
are separate purchases, and so is another query. The price and the listener are not part of it,
so a page paid just before a price rise repeats at the old price. It also means that two rules
that price one URL differently, by a header or by the client, share a purchase: paying the cheap
one opens the other for 10 minutes. Give content that differs its own URL. anvil stores no page:
every repeat goes to the upstream again. A repeat the upstream answers with an error is sent as is
and uses nothing up. It is logged `not_settled`, except on the request whose asking learned that
the payment was collected, which is logged `paid`.

A payment is **unresolved** while its settle call runs, and after one that may have collected the
money (step 5 of [the gate flow](#the-gate-flow)). It is **paid** once the facilitator says
success.

- A paid page is free to fetch again for 600 seconds from the moment anvil learned it was paid.
- An unresolved payment blocks a new charge for that wallet and page until 600 seconds after the
  authorization's `validBefore`: about 11 minutes for a client that signs for the 60 seconds
  offered, and 70 minutes for one that signs for an hour. After that the wallet can be charged
  again for the same page, whatever became of the first payment.
- A reload keeps these records, also one that changes `network`, `asset`, `pay_to` or
  `facilitator`. A page paid before still repeats free for the rest of its 10 minutes, so also one
  paid on a test network just before a move to a real one. Asking again about an unresolved
  payment sends the old payment, on its old terms, to the new facilitator, which can still collect
  it only once: the chain takes a nonce once.

#### The two ways back

- **The same payment again**, with its ticket (x402) or its challenge id (`Payment`). anvil knows
  it before any check, so it works after the authorization's own window has passed.
- **A new payment from the same wallet**, once verify says it is valid. It is not settled. This
  is what an ordinary client does when it asks again, and it needs the wallet to still hold the
  price: a wallet without it fails verify and can only come back with the first payment.

The same payment without its ticket, or with another one, is refused: as `replayed` while the
authorization's window is open, as `invalid` after it. **The ticket and the challenge id work like
a ticket to the page:** whoever holds one, and knows the payer's address and the authorization's
nonce, can fetch that one URL until the record ends. Both of those are public on chain once the
payment settles, so the signed payment itself is not needed. A `Payment` receipt holds the
challenge id, so the same is true of anyone who is shown the receipt.

While a payment is unresolved, either way makes anvil call `/settle` again with the **first**
payment, never with anything sent since: at most one such call at a time for a record, and one a
second. The call is made before the site is contacted, so it can collect whatever the site then
answers. Only success ends the wait; a transaction that a later answer names is kept, told to the
client and logged. An outside facilitator may answer every repeat with "nonce already used" and
never report success, even when the money was collected; it may give that answer to the first
settle too. anvil then keeps answering pending until the record ends; refund
[by hand](#refunds-by-hand).

#### What a client gets while a payment is pending

The upstream's answer is never sent. Neither client is offered anything to pay, because its
library could pay again by itself.

| Client | Status | Headers | Body |
|---|---|---|---|
| x402 | 402 | `PAYMENT-RESPONSE` with `errorReason` `settlement_pending` and the transaction hash, or `settle_outcome_unknown` when there is no hash; `Retry-After: 5`; `Cache-Control: no-store`; no `PAYMENT-REQUIRED`, no `WWW-Authenticate` | `{"error": <that reason>}` |
| `Payment` | 500 | `Retry-After: 5`; `Cache-Control: no-store`; no challenge | Problem Details of type `internal-payment-error`; `detail` has the facilitator's reason and the hash, if any |

Both statuses count toward `http_err_rate` in a [stick table](#rate-limits-and-tarpit), so a rule
on it must leave room for a client that waits and retries.

#### Limits on unresolved payments

At most 1,024 payments are unresolved or being settled at once. One wallet with 16 unresolved
starts no new one. Its payments that are being settled do not count toward the 16, so it can buy
many pages at once; each of them that ends unresolved is kept, so a wallet can pass 16, by at most
the 64 facilitator calls that can be out at once. Past either limit, a new payment is refused with
`402`, `error` `too many payments in progress` (log `replay_full`), and nothing is sent to settle.
When the 1,024 are used up this is **every** new payment, until facilitator success resolves some
or records end (about 11 minutes at the default window, longer with a larger
`max_authorization_seconds`). Payments stay unresolved when the facilitator stops confirming them,
and also when it answers with a failure that names a transaction, such as a reverted one.

#### A client that leaves

The settle call runs to its end even if the client has gone, and its result is recorded. If the
request is already gone when the answer comes (for example an HTTP/2 stream reset), the access log
line was written without the result, and anvil writes one line to stderr instead. After a reset
during a first settle that access log line reads `x402` `not_settled` with `term` `client_abort`,
and there it does **not** mean that nothing was charged. After a reset while asking again it has
no `x402` value.

```text
anvil: x402 payment paid after the client left: payer 0x..., transaction 0x...
anvil: x402 payment pending after the client left: payer 0x..., transaction unknown
```

Over HTTP/1 anvil usually learns of it only when it writes the answer, and the access log line is
the ordinary `paid` or `pending`. The stderr line is best effort. **None is written** if the
[drain](#process-drain) reaches `drain_cap` while the call is still out, or the process is killed.
An HTTP/1 response cut at `drain_cap` after the settle call returned leaves neither line.

#### Refunds by hand

Only the chain is a complete record of the money taken. The logs are where to start.

A payment that anvil learned was collected normally has **one** `paid` line in the access log, on
the request that collected it or first learned of it. Later visits that were served the page log
`repeat`. A `paid` line does not say that the page arrived: it can sit beside a 4xx or 5xx
`status` (the money was collected and the site then failed), a null `status`, or a `term` other
than `ok` (the client or the upstream went away before the whole answer was sent).

Money can be collected with no `paid` line at all:

- The client [left](#a-client-that-leaves): the stderr line may be the only record.
- The facilitator never reports success: there are only `pending` lines.
- An HTTP/1 request was cut at [`drain_cap`](#process-drain), even after the settle call had
  returned, or the process was killed: there may be no line that names
  the payment.
- A facilitator refused with no transaction and a general reason, although the node had taken the
  transaction: the line says `settle_failed`. This is rare.
- The log line itself was dropped, because the log's queue was full or a write failed.

So look at every `pending` line, every "after the client left" stderr line, every `paid` line whose
`status` is not 2xx or 3xx or whose `term` is not `ok`, every `not_settled` line whose `term` is
`client_abort` (it [can hide a charge](#a-client-that-leaves), and may be all that the logs hold of
it). For a customer who says they paid, always look at their `settle_failed` lines and count on
chain as well, whatever else you found: one settled case can sit beside another that is not. A
`pending` line has the payer when the facilitator named one or the payment came back, and the
transaction in `payment_transaction` once the facilitator named that. It can have neither.

**There is nothing to refund** only when a `paid` or `repeat` line has the same
`payment_transaction`, a 2xx or 3xx `status` and `term` `ok`: anvil sent that payment's page in
full.

A later line like that for the same payer, `method`, `host` and `path`, but without the same
transaction, is a lead and not proof. The log holds no query string, so it can be another page; the
hash can differ when the facilitator is asked again; and after a restart, or on another instance,
it can be a second charge. A line that belongs to the same record comes within
`max_authorization_seconds` plus 1,300 seconds of its first `pending` line (about 23 minutes at the
default, 82 with `3600`). Then count on chain: if there are more transfers from the payer to
`pay_to` than payments you can show were served, refund the difference. A payment was served when
a `paid` or `repeat` line with a 2xx or 3xx `status` and `term` `ok` has its
`payment_transaction`, and that transaction is one of the transfers you counted: a `repeat` can
serve a payment made before the period you look at, or before a reload changed the network or
`pay_to`. Count each `payment_transaction` once: a `repeat` is the same payment served again, not
another paid page.

For everything else: `pending` and `settle_failed` do not say whether the money was taken, so check
on chain for the transaction, or for a transfer from the payer to `pay_to`. Where the money was
taken (a `paid` line, a stderr line saying `paid`, or a transfer on chain) and nothing shows the
page was served, refund it.

### Limits

- At most 64 facilitator calls are in flight per process, one cap shared across reloads. Past it a
  request gets a fresh `402` at once (`facilitator_error`) with no call, so a hung facilitator cannot
  hold more than 64 connections and browsers are unaffected.
- Verify may use at most 56 of those 64. The other 8 are kept for settle, so forged but well-formed
  payloads cannot fill every permit with verify calls and leave a paid request unable to settle. A
  settle may use all 64.
- Facilitator response bodies are read up to 64 KiB.
- The replay record holds at most `replay_capacity` charged authorizations plus 8,192 in flight
  (about 90 MiB at the default, plus at most 23 MiB of unresolved payments); see below.
- Per-IP limits on repeated unpaid retries are expressible with stick tables (see [Rate limits and tarpit](#rate-limits-and-tarpit)); mind that 402 challenges count toward `http_err_rate`.

### The `Payment` scheme

With `payment_auth = true` a gated request can also be paid with the IETF `Payment` HTTP
authentication scheme: the same price, recipient, facilitator, replay record and log values.
x402 clients keep working. anvil follows
[`draft-httpauth-payment-01`](https://datatracker.ietf.org/doc/draft-httpauth-payment/) with the
`evm` method (`draft-evm-charge-00`), as they stood on 2026-12-27. Both are drafts and may change.

- Every `402` that offers x402 then carries a `WWW-Authenticate: Payment` challenge beside it, good for `max_timeout_seconds`. The body is Problem Details (`application/problem+json`),
  except after a payment sent by x402.
- The client answers in `Authorization: Payment <credential>`. If its request already carried
  another scheme there (a login), the challenge asks for `Payment-Authorization` instead, and the
  login goes on to the upstream as usual.
- A paid answer carries `Payment-Receipt` in place of `PAYMENT-RESPONSE`.
- anvil refuses, before asking the facilitator, a credential for a challenge it did not issue, for
  another URL or price, past its time, or whose authorization was not signed for that challenge.
- A request with two payments, by either protocol, gets `400` and neither is used.
- On a route a rule charges, the credential never reaches the upstream, a handler or a
  `forward_auth` service. As with x402, a client that sends one to a route that is not charged (or
  to a charged one it was not picked for) shows it to the origin.
- An answer to a request that used `Payment-Authorization` is always `private` or `no-store`.
- **Only on `https`.** The drafts forbid the scheme in cleartext, so a listener without TLS offers
  x402 alone. That includes anvil behind a proxy that ends TLS.

Supported: one-time charges with an EIP-3009 authorization. Not supported: Permit2, transactions
or hashes sent by the client, splits, sessions, other payment methods, and methods other than
`GET` and `HEAD`. `Accept-Payment` is ignored: there is one offer.

One difference from the draft: it has the client sign the nonce `keccak256(id + realm)`, but the
authors' TypeScript and Python libraries sign `keccak256(["id","realm"])`, the hash of that JSON.
anvil accepts either. Each names one challenge.

Two limits to know. A credential may be 8192 bytes, and it holds the page's URL, so a URL of a few
thousand bytes can be paid for by x402 only. And anvil records each authorization, not each
challenge: until it expires, a second payer can also pay for the same page with one challenge. Each
is charged, and no authorization is charged twice.

A payment that may have gone through is a `500`, not a `402`, and its `detail` says to check
before paying again; see
[What a client gets while a payment is pending](#what-a-client-gets-while-a-payment-is-pending).
A `402` must carry a new challenge, and client libraries pay that at once: mppx 0.24.2 paid three
times in one call. Any other refusal is taken to have charged nothing, and the client gets a `402`
([rarely wrong](#refunds-by-hand)).

#### Challenge keys

anvil stores no challenge: it signs each one and checks the signature when it comes back. By
default the key is random and lives as long as the process, so a restart or a binary upgrade voids
the challenges sent before it, and clients get a new one. Several nodes behind one name need the
same key:

```bash
sudo -u anvil sh -c 'umask 077; openssl rand -base64 32 > /etc/anvil/challenge.keys'
```

Make it as the user anvil runs as (`anvil` here), in a directory that user can write to, or make it
elsewhere and `chown` it: a file only root can read passes `anvil validate` run as root, and then
anvil cannot start or reload. The file holds one key a line, 1 to 4 of them, each base64 of 32 to 64 bytes. It must be readable by
its owner only, and is read at startup and on reload. The first line signs and every line verifies.
To replace a key, on every node: add the new one as the last line and reload, then move it to the
top and reload, then remove the old one after `max_timeout_seconds`.

A shared key does not share the replay record: see below for what holds across instances.

### Replay record

Anvil keeps, in memory, the authorizations it is working on or has charged, so within one process
a signed payment is verified and settled at most once at a time, and buys one page: it is served
again only as [Pending and repeated payments](#pending-and-repeated-payments) describes. That
guarantee is the process's own, because the record belongs to the process:

- Every reload keeps it, including a reload that removes `[x402]` and a later one that adds it
  back. A new `replay_capacity` applies from the next payment; set below the entries already held,
  it refuses new payments until enough of them expire.
- A restart empties it, and so does a [binary upgrade](#binary-upgrade): the old and the new
  process each have their own record, and the new one starts empty.
- Each anvil instance has its own.

So a restart or another instance also forgets who paid for what: a customer who comes back there
with a new payment is charged again, and an unresolved payment is neither blocked nor asked about.

Across a restart, a binary upgrade or several instances, anvil itself does not refuse a replay. An
authorization charged by another process (or by this one before it restarted) passes the local
checks, reaches the facilitator and the upstream again, and is refused only because the
facilitator's settle fails for a nonce already used on chain: the chain never accepts one EIP-3009
nonce twice, so the response is discarded. When the reason ends `nonce_already_used` the client
gets the [pending answer](#what-a-client-gets-while-a-payment-is-pending) (log `pending`);
any other refusal with no transaction is a `402` (log `settle_failed`), although the money was
taken earlier. The guarantee there rests
entirely on the facilitator reporting that failure. If your facilitator's settle might be
idempotent (answering success again for a nonce it already settled), run a single instance, or
put an L7 router in front that decodes the `PAYMENT-SIGNATURE` header (or the `Payment` credential) to route by payer (the
authorization's `from` address), so the same payer always reaches the same instance; an ordinary
load balancer cannot see that address. Even then a restart or upgrade empties the record, so a replay right after one could be
served again.

- An entry is made before verify and lives until 60 seconds after the authorization's
  `validBefore`, which the local check holds to at most `max_authorization_seconds` plus 60 seconds
  away. The extra 60 seconds cover a system clock stepped forward by up to a minute: an entry
  dropped early could be replayed once the clock is set back. An entry that was sent to settle
  lives longer when its record does: 600 seconds after success was learned, or, unresolved, 600
  seconds after `validBefore`.
- It is removed at once when nothing was charged, so the same signature can be retried: verify said
  invalid or failed, the response was not 2xx or 3xx (not settled), the facilitator refused to
  settle, naming no transaction, with a reason that does not leave collection open (step 5 of
  [the gate flow](#the-gate-flow)), settle was refused by the in-flight cap (no call), the
  request ended before settle, or the wallet already had a record for the page.
- It is kept until it expires when the payment was charged, or may have been (see
  [Pending and repeated payments](#pending-and-repeated-payments)). A client told its payment is
  pending should check the chain before paying by another route, because it may have been paid.
- Two limits, and when either is reached, after dropping expired entries, new payments get a `402`
  with `error` `too many payments in progress` (log `replay_full`): anvil refuses rather than skip
  the check. (Unresolved payments have [limits of their own](#limits-on-unresolved-payments).)
  - Kept entries: at most `replay_capacity` (default 65,536). Each is a verified payment that was,
    or may have been, charged, so filling it takes that many payments that reached settle within
    one entry lifetime. A payment settled at once holds its entry for 600 seconds, or for up to
    `max_authorization_seconds + 120` seconds if that is longer. Sustained, that is about 109 paid
    requests a second at the defaults (65,536 over 600 seconds) and about 18 with
    `max_authorization_seconds = 3600`. One learned paid only later is kept 600 seconds from
    then, so plan with `replay_capacity / (max_authorization_seconds + 600)`: 99 at the defaults.
    That is a planning figure, not a strict worst case (the 60 seconds of clock skew also count).
    Raise `replay_capacity` with the
    window to keep the same rate. A request that may be charged is always given room, so the kept
    entries can pass the capacity by the in-flight cap.
  - In-flight entries (being verified, or verified and waiting for the response to settle): at
    most 8,192, counted apart, so they never take room from kept ones. These cost nothing: the
    entry is made before verify, and one released without a charge leaves nothing behind. Entries
    waiting on verify are few, because at most 56 verify calls run at once (each at most 2
    seconds) and a payment refused by that cap is released at once. Entries verified and waiting
    for the response need a payment the facilitator accepts, but nothing is charged until settle,
    and a request held open (a slow upstream, a slow HTTP/2 stream) holds its entry. Holding 8,192
    at once refuses new payments until they end, as the facilitator in-flight cap does. Over
    HTTP/1 each entry in flight needs a connection of its own, so only a host that admits more
    than 8,192 connections (a `max_connections` above that, or unset with the
    [admission](#connection-admission) check allowing that many) can reach it; over HTTP/2 each
    connection can carry up to 100 streams. The cap is several times what the verify cap lets
    through (about 280 new payments a second with a facilitator answering in 200 ms, each free to
    stay in flight for 29 seconds) and costs about 3 MiB.
- Memory: a paid entry takes about 1.4 KB of resident memory (about 970 bytes of it allocated;
  measured on macOS arm64), so about 86 MiB for the 65,536 of the default capacity, about 3 MiB
  more with the in-flight cap full, and about 5.4 GiB at the largest `replay_capacity`. An
  unresolved entry also keeps its payment, to ask again with: at most about 23 MiB more for the
  1,024 of them.

### Consequences of charging every bot

These apply wherever the usual rule above is enabled (design spec section 7). Each is undone by an
exemption rule, with no code change.

- **Search engines.** Googlebot, Bingbot and Applebot get 402, do not pay, and pages drop out of their
  indexes over time. Ad landing-page checkers (for example AdsBot-Google) also get 402, which can get
  ads disapproved.
- **Link previews.** iMessage, Slack, Facebook, X and LinkedIn fetch previews with bot user agents, so
  shared links show no preview.
- **Uptime monitors.** A monitor whose user agent says "bot" gets 402 and its checks fail.

To exempt any of them, add the exemption as a condition in the match of the rule that marks payment,
so a matching agent is simply not marked and routing serves it as usual (the user agent tokens are
examples; use your own):

```toml
[[listeners.rules]]
match = { all = [
  { bot = true },
  { method = ["GET", "HEAD"] },
  { not = { header = { name = "User-Agent", contains_any = ["googlebot", "bingbot", "applebot", "slackbot", "uptimerobot"] } } },
] }
then = [{ x402 = {} }]
```

The `bot` matcher is a plain substring test, so the generic `bot` token also matches some phone model
names in browser User-Agent strings (for example CUBOT). Scrapy, GoogleOther and ia_archiver are not in
the built-in list; add them with `bot_list_extra` if you want them charged.
