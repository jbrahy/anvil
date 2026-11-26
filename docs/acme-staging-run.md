# Manual run against Let's Encrypt staging

Everything so far, tests and the Pebble demo, ran against Pebble and fake DNS and provider APIs on
loopback. This is the by-hand run against the real staging CA, to confirm what loopback cannot: the
CA's real problem types and `Retry-After` behaviour, real DNS propagation, and each provider's real
API (the OCI request signing most of all, which was checked against the documented format only).

Staging certificates are not trusted by browsers. They have far higher rate limits than production, but
the limits exist, so do the steps in order and do not loop on a failure: read the log first.

Where it runs: a server that owns ports 80 and 443 for the test names, not a workstation. Anvil here
is a throwaway process on that server, stopped and cleaned up at the end. A workstation network may
intercept DNS and cannot be the target of the CA's validation, so it is no place for any step.

## What you need

- A server whose public address the test names point at, with ports 80 and 443 free and reachable
  from the internet, and the anvil binary on it.
- Two throwaway names for the HTTP-based challenges, with A (and AAAA, if the server has one)
  records pointing at the server:
  - `tls.anvil-test.example.com`, for TLS-ALPN-01
  - `http.anvil-test.example.com`, for HTTP-01
- One throwaway zone per provider you want to test, each served by that provider's nameservers
  (placeholders below): `zone-cf.example.com` (Cloudflare), `zone-aws.example.com` (Route53),
  `zone-oci.example.com` (OCI). A wildcard `*.anvil-test.<zone>` is ordered in each. No A record is
  needed for a wildcard.
- The credentials for each provider you test, with the minimum permissions in
  [Automatic certificates](running.md#dns-01-and-wildcards): a Cloudflare token (Zone Read, DNS Edit)
  in a mode-600 file, a Route53 key file in a mode-600 file, and for OCI an instance in a dynamic
  group allowed to `read dns-zones` and `manage dns-records`. OCI needs anvil to run on that
  instance.
- `dig`, `curl` and `openssl` on the server.

Use your own names for the placeholders. Do not reuse names a real site depends on: an order, or a
removal gone wrong, touches the zone's records.

## 0. Set up a scratch store and watch the log

```sh
store=$(mktemp -d /var/tmp/anvil-staging.XXXXXX)
echo "$store"
```

`mktemp -d` makes the directory mode 700, which anvil requires. Keep the path: you delete it at the end.

Anvil prints order outcomes as JSON lines on stderr. Send them to a file you can read:

```sh
anvil run staging-run.toml 2> "$store.log"
```

## 1. TLS-ALPN-01 and HTTP-01 (no DNS provider section)

Leave `[acme.dns]` out of these configs: with a provider section DNS-01 is tried first for every
name. `expect_addresses` is optional but recommended: it stops anvil from ordering for a name that
is not pointed at this server. Run the two names one after the other, each with its own config.

**1a. TLS-ALPN-01.** The name is routed on a `tls = "auto"` listener on 443, and a cleartext
listener on 80 exists, so TLS-ALPN-01 is tried first (HTTP-01 is the fall-through).

```toml
[acme]
email = "you@example.com"
ca = "letsencrypt-staging"
store = "/var/tmp/anvil-staging.XXXXXX"   # the value of $store
expect_addresses = ["203.0.113.10"]       # this server's public address

[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"

[[listeners.rules]]
match = { host = "tls.anvil-test.example.com" }
then = [{ respond = { status = 200, content_type = "text/plain", body = "tls\n" } }]

[[listeners]]
name = "http"
bind = ["0.0.0.0:80"]
```

**1b. HTTP-01.** The same config with the name `http.anvil-test.example.com` and one added line,
`tls_port = 8443`, in `[acme]`. No `tls = "auto"` listener binds 8443, so TLS-ALPN-01 is not
available and HTTP-01 is the only challenge. Use a fresh store so the name is ordered again.

Check each config first: `anvil validate staging-run.toml` prints a `certificates:` line, and
`anvil validate -v staging-run.toml` lists the name with its challenges (`tls-alpn-01` then
`http-01` for 1a, `http-01` alone for 1b).

### What to look for in the log

An order line, one per outcome, with exactly these keys:

```json
{"ts":"...","event":"acme_order","cert":"tls.anvil-test.example.com","names":["tls.anvil-test.example.com"],"challenge":"tls-alpn-01","ca":"production","result":"issued","error":null,"next_attempt":null}
```

- `result` is `"issued"`, `error` is `null` and `next_attempt` is `null`.
- `challenge` is `"tls-alpn-01"` for 1a and `"http-01"` for 1b.
- `ca` is `"production"`. That word means the configured CA (here the staging one), not Let's Encrypt
  production; `"staging"` appears only for anvil's own staging-first retry, which does not apply when
  `ca` already is staging.
- A failed line (`result` `"failed"`) shows the CA's problem type in `error`. In 1a, a TLS-ALPN-01
  failure followed by an HTTP-01 line for the same name is the normal fall-through. Note the exact problem
  type and any wait the CA asked for, and write them down: they are the thing this run exists to learn.
- No `skipped` line with `address_mismatch` for these names. If one appears, the name does not
  resolve to an address in `expect_addresses` from its authoritative nameservers.

Then confirm what is served:

```sh
echo | openssl s_client -connect tls.anvil-test.example.com:443 -servername tls.anvil-test.example.com 2>/dev/null \
  | openssl x509 -noout -issuer -subject -dates
ls "$store/certs"
```

The issuer must name Let's Encrypt staging (an `(STAGING)` issuer) and `ls` must list the name.

## 2. A wildcard per provider (DNS-01)

Stop anvil. Use a new store (repeat step 0) or the same one, and add the provider section and one
suffix rule for each zone you are testing. A suffix with a leading dot plans the wildcard only.

```toml
[acme]
email = "you@example.com"
ca = "letsencrypt-staging"
store = "/var/tmp/anvil-staging.XXXXXX"   # the value of $store

[acme.dns.cf]
provider = "cloudflare"
credentials_file = "/etc/anvil/cloudflare.token"

[acme.dns.aws]
provider = "route53"
credentials_file = "/etc/anvil/route53.keys"

[acme.dns.oci]
provider = "oci"
compartment = "ocid1.compartment.oc1..example"

[[listeners]]
name = "https"
bind = ["127.0.0.1:8443"]
tls = "auto"

[[listeners.rules]]
match = { host = { suffix = ".anvil-test.zone-cf.example.com" } }
then = [{ respond = { status = 200, content_type = "text/plain", body = "cf\n" } }]

[[listeners.rules]]
match = { host = { suffix = ".anvil-test.zone-aws.example.com" } }
then = [{ respond = { status = 200, content_type = "text/plain", body = "aws\n" } }]

[[listeners.rules]]
match = { host = { suffix = ".anvil-test.zone-oci.example.com" } }
then = [{ respond = { status = 200, content_type = "text/plain", body = "oci\n" } }]
```

Drop the provider sections and rules you are not testing. The credentials files must be mode 600 or
anvil refuses to start, naming the file. `anvil validate -v` should list each wildcard with `dns-01`
as its only challenge. Run one provider at a time the first time, so a failure points at one API.

Start anvil and watch the log. Each wildcard takes the time DNS needs: the TXT record has a 60 second
TTL and anvil polls every 5 seconds for up to 10 minutes before telling the CA to validate.

### What to look for in the log

```json
{"ts":"...","event":"acme_order","cert":"_wildcard.anvil-test.zone-cf.example.com","names":["*.anvil-test.zone-cf.example.com"],"challenge":"dns-01","ca":"production","result":"issued","error":null,"next_attempt":null}
```

- `challenge` is `"dns-01"`, `result` is `"issued"`, `error` and `next_attempt` are `null`.
- A `failed` line with `error` one of:
  - `no_dns_provider`: no section serves the zone. Check the zone's nameservers: Route53 is an
    `awsdns-` host, Cloudflare ends `.ns.cloudflare.com`, OCI ends `.dns.oraclecloud.net`, and every
    nameserver of the zone must agree.
  - `zone_not_found`: the zone is on the provider's nameservers but its account does not hold it
    (or, on OCI, the policy lacks `read dns-zones`).
  - `dns_discovery`: the zone's nameservers could not be found through `dns_resolvers`, or the
    provider refused the question whether it holds the zone.
  - `dns_provider`: the provider's API refused or failed. This is where a wrong token scope, a bad
    key or an OCI policy problem shows. The log carries no secret; read the provider's own audit log.
  - `dns_propagation`: a nameserver never served the TXT value within 10 minutes. The error text names
    the lagging nameserver hosts.
  - a `urn:ietf:params:acme:error:...` type: the CA refused. Note it.
- No `dns_cleanup_failed` line. If one appears, a TXT record was left behind: remove it by hand
  (step 3 shows how to find it).

Confirm what is served and stored:

```sh
echo | openssl s_client -connect 127.0.0.1:8443 -servername x.anvil-test.zone-cf.example.com 2>/dev/null \
  | openssl x509 -noout -issuer -subject -ext subjectAltName
ls "$store/certs"
```

The subject alternative name must be `*.anvil-test.<zone>` and the issuer a staging one.

## 3. Confirm the TXT record was removed

Anvil removes its TXT record after the order, on success and on failure. Do not trust a resolver
for this: a workstation network can answer every DNS query from a cache whatever server you name.
From the server (or another host on a clean network) ask an authoritative nameserver directly and
check the `aa` flag:

```sh
dig NS zone-cf.example.com +short                 # the zone's nameserver hosts
dig +short A ns1.example-ns-host.example          # one host's address, from the previous line
dig +norecurse TXT _acme-challenge.anvil-test.zone-cf.example.com @<nameserver-ip>
```

In the answer:

- `flags:` must contain `aa`. An answer with `ra` and no `aa` is a cache, not the zone: ignore it
  and try another host.
- The record is removed when the answer has no TXT data (status `NOERROR` with an empty answer
  section, or `NXDOMAIN`). A value left in the answer section is a leftover.

Ask every nameserver of the zone, since each is a separate answer. To read what the provider holds,
use its own console or API as well (Cloudflare DNS records, the Route53 hosted zone, the OCI zone's
records). A leftover TXT record is harmless to the next order but remove it at the provider and note
what caused it: it means cleanup failed or anvil was stopped mid-order.

## 4. Stop anvil and remove the store

Stop the anvil process (Ctrl-C or SIGTERM). Shutdown waits up to 10 seconds for TXT removals, so
let it finish; do not kill it with SIGKILL during an order.

Then remove the scratch store. Build the path in a variable and check it before the delete:

```sh
target="$store"
echo "$target"
case "$target" in
  /var/tmp/anvil-staging.??????) test -d "$target" && rm -rf -- "${target:?}" ;;
  *) echo "refusing: $target" ;;
esac
rm -f -- "$store.log"
```

The check must print the path you made in step 0 and not `refusing`. Also remove the throwaway DNS
records for the test names, and the credentials files you made for the run.

## What to record

For the follow-ups doc, write down what differed from the expectations above:

- the CA's problem types and any `Retry-After` it sent (a failed line's `next_attempt`);
- how long each wildcard took from start to `issued`, and which nameservers lagged;
- any `dns_provider` failure and the permission or setting that fixed it, per provider;
- whether OCI's token exchange and signed requests worked on the first run (the one part checked only
  against the documented format).
