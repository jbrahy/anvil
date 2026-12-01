# Automatic certificates demo (Pebble, loopback only)

This walks anvil through ordering a certificate from [Pebble](https://github.com/letsencrypt/pebble),
Let's Encrypt's local test CA, with `pebble-challtestsrv` standing in for DNS. Everything binds
to `127.0.0.1`. Nothing contacts a real CA. For the feature itself see
[Automatic certificates](running.md#automatic-certificates).

## What you need

- `pebble` and `pebble-challtestsrv`, version v2.10.3. `scripts/check.sh` installs the pinned
  versions into `$(go env GOPATH)/bin`. To install them alone:
  `GOBIN="$(go env GOPATH)/bin" go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3`,
  and the same for `cmd/pebble-challtestsrv`.
- `curl` and `openssl`.
- Free loopback ports 5001, 5002, 14000, 15000, 8053 (UDP) and 8055.

Run every command from the repository root, in one shell, so the variables persist.

## 1. A scratch directory and Pebble's configuration

The demo config, `examples/acme-demo/anvil.toml`, trusts Pebble's test CA
(`examples/acme-demo/pebble.minica.pem`, a public certificate) and binds anvil's listeners on the
ports Pebble validates on: `tls_port = 5001` (TLS-ALPN-01) and `http_port = 5002` (HTTP-01).

```sh
export PATH="$(go env GOPATH)/bin:$PATH"
scratch=$(mktemp -d /tmp/anvil-acme-demo.XXXXXX)
certs="$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3/test/certs"
cat > "$scratch/pebble.json" <<PEBBLECONF
{ "pebble": {
  "listenAddress": "127.0.0.1:14000",
  "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$certs/localhost/cert.pem",
  "privateKey": "$certs/localhost/key.pem",
  "httpPort": 5002,
  "tlsPort": 5001,
  "ocspResponderURL": "",
  "externalAccountBindingRequired": false,
  "retryAfter": { "authz": 1, "order": 1 },
  "keyAlgorithm": "ecdsa",
  "profiles": { "default": { "description": "default", "validityPeriod": 7776000 } }
} }
PEBBLECONF
```

Pebble's API certificate is its own published test certificate, read from the Pebble module in your
Go module cache. That is why the demo config trusts `pebble.minica.pem`.

## 2. Start the test DNS server and Pebble

`pebble-challtestsrv` answers every name with `127.0.0.1`, so Pebble connects back to anvil. Its
own challenge responders are switched off, because anvil answers the challenges.

```sh
pebble-challtestsrv -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" > "$scratch/challtestsrv.log" 2>&1 &
echo $! > "$scratch/challtestsrv.pid"
PEBBLE_VA_NOSLEEP=1 pebble -config "$scratch/pebble.json" -dnsserver 127.0.0.1:8053 \
  > "$scratch/pebble.log" 2>&1 &
echo $! > "$scratch/pebble.pid"
```

## 3. Check the config and start anvil

```sh
cargo build -p anvil
target/debug/anvil validate -v examples/acme-demo/anvil.toml
```

It prints an `ok:` line, then `certificates: 1 names in 1 certificates, 0 cannot be issued`, then
`demo.test: tls-alpn-01, http-01`. The name comes from the host matcher of the `tls = "auto"`
listener, and both challenges are available.

Run anvil on a copy whose `store` is in the scratch directory (the checked-in line points at
`/tmp/anvil-acme-demo/store`):

```sh
sed "s|^store = .*|store = \"$scratch/store\"|" examples/acme-demo/anvil.toml > "$scratch/anvil.toml"
target/debug/anvil run "$scratch/anvil.toml" > "$scratch/anvil.out" 2> "$scratch/anvil.err" &
echo $! > "$scratch/anvil.pid"
sleep 8
cat "$scratch/anvil.err"
```

Within a few seconds stderr shows the order line, one JSON object:

```
{"ca":"production","cert":"demo.test","challenge":"tls-alpn-01","error":null,"event":"acme_order","names":["demo.test"],"next_attempt":null,"result":"issued","ts":"2026-11-25T14:15:13.933Z"}
```

`result` is `issued`, and `ca` is `production` (Pebble, as far as anvil knows). If stderr instead
shows `acme account ... retrying`, Pebble was not up yet. Anvil retries by itself.

The store now holds the certificate:

```sh
ls -l "$scratch/store/certs"          # demo.test -> ../versions/demo.test/current
cat "$scratch/store/certs/demo.test/meta.toml"
```

## 4. Fetch it with Pebble's root

The certificate is signed by Pebble's freshly generated root, which Pebble serves on its
management port (reached through the test CA that signed its API certificate):

```sh
curl -s --cacert examples/acme-demo/pebble.minica.pem https://localhost:15000/roots/0 \
  -o "$scratch/pebble-root.pem"
curl -si --cacert "$scratch/pebble-root.pem" --resolve demo.test:5001:127.0.0.1 \
  https://demo.test:5001/
```

Expected: `HTTP/2 200` and the body `hello from anvil`. The cleartext listener, which also answers
HTTP-01 challenges, redirects everything else:

```sh
curl -si http://127.0.0.1:5002/ -H 'Host: demo.test' | head -3   # 301, location https://demo.test:5001/
```

To see the certificate anvil presents:

```sh
echo | openssl s_client -connect 127.0.0.1:5001 -servername demo.test \
  -CAfile "$scratch/pebble-root.pem" 2>&1 | grep -i verification   # Verification: OK
```

## 5. Try HTTP-01 instead (optional)

Stop anvil. In `$scratch/anvil.toml` change `tls_port = 5001` to a port no `tls = "auto"` listener
binds, for example `tls_port = 5443`, and remove the store (`rm -rf -- "$scratch/store"`). Now
`anvil validate -v "$scratch/anvil.toml"` lists only `http-01` for `demo.test`. Start anvil again
as in step 3 and the order line shows `"challenge":"http-01"`. Keep `http_port = 5002`, because
that is where Pebble validates.

## 6. Stop and clean up

```sh
kill "$(cat "$scratch/anvil.pid")" "$(cat "$scratch/pebble.pid")" "$(cat "$scratch/challtestsrv.pid")"
target="$scratch"
case "$target" in /tmp/anvil-acme-demo.?*) rm -rf -- "${target:?}" ;; *) echo "refusing: $target" ;; esac
```

The store holds a private key (mode 600 in a mode 700 directory). The guarded delete removes it.
