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
  (see "Certificates anvil cannot renew" below). It only reads the store.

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
  certs/<dir>  ->  ../versions/<dir>/<n>        a relative symlink
  scheduler-state.json         mode 600
```

`certs/` is what the live resolver loads. A write puts key, chain and `meta.toml` into a new
numbered version, fsyncs them, then swaps the `certs/<dir>` link with one rename, so a reader sees
the old pair or the new pair. The previous version is kept; older ones are pruned. Anvil refuses
to start when the store or one of its directories is open to group or other, and does not repair
the mode (`chmod 700`). A key group or other can read is not loaded: that directory is skipped
with a warning on stderr and the rest load, except that the `default_cert` failing this way
stops startup (and fails a reload).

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
(`[acme] changed; an [acme] change takes a restart`), as are listener and `[global.limits]`
changes. A reload also retries certificates given up after 30 days.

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
Binding and API-key auth for OCI are not built (see the follow-ups doc).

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

## Rate limits and tarpit

Anvil counts requests per client in named, fixed-size in-memory tables and lets rules act on the counts.
A rule with `track` counts a request; a rule with a `rate` matcher compares a count with a threshold; the
terminal action (`deny` or `tarpit`) does the limiting. A runnable loopback config with every shape below is
[`examples/rate-limits/anvil.toml`](../examples/rate-limits/anvil.toml) (validate it; do not run it against
real traffic as is). The design is in
[`docs/superpowers/specs/2026-11-26-anvil-3a-rate-limits-design.md`](superpowers/specs/2026-11-26-anvil-3a-rate-limits-design.md).
Counts live in one process: they are not shared between nodes (that is phase 5), and there is no command to
show or clear a table yet (3b).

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

Counters in `store`:

- `http_req_rate(<window>)`: requests counted by `track`. A window is 1 second to 24 hours (`1s`, `1m`, `24h`).
- `http_err_rate(<window>)`: tracked requests answered with a 4xx or 5xx status (see "Counting rules").
- `conn_cur`: connections currently open that tracked this key. A connection counts once per table, under the
  first key it tracked there, however many requests or HTTP/2 streams it carries. An entry held by an open
  tracked connection is never evicted (see "Memory and eviction").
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

### Reload

A table whose `key`, `store` (as a set; order does not matter), `ipv6_prefix` and `size` are unchanged keeps
its counts across a reload. A changed `expire` applies to the kept entries. A changed or removed table is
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
| `outcome` | `proxy`, `redirect`, `respond`, `deny`, `tarpit` or `error` (anvil generated an error). |
| `upstream` | Upstream name, or null. |
| `term` | `ok`, `bad_request`, `internal` (anvil could not build its own response), `timeout`, `client_abort`, `upstream_connect`, `upstream_limit` (the upstream's `max_connections` cap is reached, status 502), `upstream_timeout`, `upstream_abort` or `no_server` (every server of the upstream is down, status 503). |
| `dur_ms` | From the end of the request head to the end of the response. |
| `upstream_ms` | From starting the upstream exchange to receiving the response head, or to the exchange failing or being cancelled; null when the exchange never started (for example a bad request body detected first). |
| `x402` | What the payment gate did: `challenged`, `invalid`, `facilitator_error`, `paid`, `settle_failed` or `not_settled`; null when the request was not gated. See [x402 payment gate](#x402-payment-gate). |
| `payer` | The payer address the facilitator reported (from verify or settle); null otherwise. |
| `limited` | `"<table>.<counter>"` of the `rate` match that led to a deny or tarpit; null otherwise. See [Rate limits and tarpit](#rate-limits-and-tarpit). |

Idle keep-alive connections that close without a request are not logged.

## HTTP/2 notes

- A request rejected inside the HTTP/2 library (431 over the header list size,
  `PROTOCOL_ERROR` resets for connection-specific fields, `REFUSED_STREAM`, and a GOAWAY
  for a rapid-reset or CONTINUATION flood) leaves no access log line, unlike the same
  rejections over HTTP/1. Only requests that reach anvil's own handler are logged.
- `Expect: 100-continue` is accepted but no `100 Continue` is sent (hyper's HTTP/2 server
  has no support for it), so a client that waits for the 100 before sending its body waits
  out its own timeout. Clients that send the body anyway are served normally.

## x402 payment gate

Anvil can answer a detected bot with `402 Payment Required` and serve it only after an
[x402](https://www.x402.org) payment, checked with a facilitator. The design is in
[`docs/superpowers/specs/2026-11-24-anvil-x402-design.md`](superpowers/specs/2026-11-24-anvil-x402-design.md).
Before any real use, run the one manual check against a real facilitator on a test network:
[`docs/x402-testnet.md`](x402-testnet.md).
Nothing is charged unless a rule says so, and no test or demo here contacts a real facilitator.

### What is charged

- An ordinary rule marks a request with the non-terminal action `{ x402 = {} }`, or
  `{ x402 = { price = "0.10" } }` for a different price. Routing then goes on and chooses the
  outcome (proxy, redirect or a synthetic response); the gate wraps whichever it is.
- The `bot` matcher decides who is a bot: a case-insensitive User-Agent substring match against the
  built-in list (or `bot_list`, plus `bot_list_extra`). A request with no User-Agent is not a bot,
  and HTTP libraries such as curl are not on the built-in list.
- Only `GET` and `HEAD` are ever charged, whatever the rule says. A bot's `POST` is served as usual.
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
| `facilitator` | required | `https` URL with a host and no credentials, query or fragment. |
| `auth` | `"none"` | `"none"` or `"cdp"` (Coinbase CDP, a fresh signed token per facilitator call). |
| `credentials_file` | none | Required when `auth = "cdp"`; see below. |
| `max_timeout_seconds` | `60` | Nonzero. Offered to the client. |
| `bot_list` | built-in list | List file (one token per line) that replaces the built-in bot list. |
| `bot_list_extra` | none | List file whose tokens are added to the bot list. |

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

1. A bot's `GET` or `HEAD` with no `PAYMENT-SIGNATURE`: `402` with a `PAYMENT-REQUIRED` header (base64
   JSON offer for `scheme://host[:port]/path`, no query string) and a short JSON note. The upstream is
   not contacted. Log `x402 = "challenged"`.
2. With a `PAYMENT-SIGNATURE`, anvil first checks it locally and without any call: it decodes, is at
   most 8192 bytes, is x402 version 2, `accepted` equals the offer field by field, and the authorization
   window is current. A failure is a fresh `402` with `error` set. Log `invalid`.
3. Verify: `POST /verify` at the facilitator (2s timeout). Invalid is a `402` with `error` (log
   `invalid`). A facilitator error, a timeout, a refused or stalled connection, or the in-flight cap
   below is a `402` with `error` (log `facilitator_error`). The upstream is not contacted in any of these.
4. Verified: the request is routed and served as usual, then, before the response head is sent and only
   for a 2xx or 3xx, `POST /settle` (5s timeout).
   - Settle succeeds: the response goes out with `PAYMENT-RESPONSE` (log `paid`).
   - Settle fails: the response is discarded and the bot gets `402` with `PAYMENT-RESPONSE` holding
     `errorReason` (log `settle_failed`). If the facilitator itself errors or times out at settle, the
     reason is `settle_outcome_unknown`, because the payment may have settled on chain. If the
     in-flight cap refused the settle, no call was made and the reason is `facilitator_busy`.
   - The facilitator's `invalidReason`, `errorReason` and `payer` are cut to 256 bytes, and replaced
     with `invalid` if they hold anything that cannot sit in a header (control or non-ASCII characters),
     before they reach a header, a body or the log.
   - A 4xx or 5xx response is sent as is, with no settle and no charge (log `not_settled`).
5. Anvil strips `PAYMENT-REQUIRED` and `PAYMENT-RESPONSE` from the upstream's response on a gated
   request (only anvil writes them), and removes `PAYMENT-SIGNATURE` before the request goes upstream,
   so the upstream never sees a bearer payment authorization.

| Condition | Status | `x402` log |
|---|---|---|
| Bot, no payment header | 402 | `challenged` |
| Local check fails, or verify says invalid | 402 | `invalid` |
| Facilitator error, timeout or in-flight cap | 402 | `facilitator_error` |
| Verified, 2xx or 3xx, settle succeeded | the response | `paid` |
| Verified, settle failed | 402 | `settle_failed` |
| Verified, 4xx or 5xx | the response | `not_settled` |

The access log never holds a payment header, a payload, a signature, a token or a credential.

### Limits

- At most 64 facilitator calls are in flight per process, one cap shared across reloads. Past it a
  request gets a fresh `402` at once (`facilitator_error`) with no call, so a hung facilitator cannot
  hold more than 64 connections and browsers are unaffected.
- Verify may use at most 56 of those 64. The other 8 are kept for settle, so forged but well-formed
  payloads cannot fill every permit with verify calls and leave a paid request unable to settle. A
  settle may use all 64.
- Facilitator response bodies are read up to 64 KiB.
- Per-IP limits on repeated unpaid retries are expressible with stick tables (see [Rate limits and tarpit](#rate-limits-and-tarpit)); mind that 402 challenges count toward `http_err_rate`.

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
