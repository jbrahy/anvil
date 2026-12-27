# Migration: cutover

**This is the operator's own action on a real host. It is never run by an anvil agent.**

Cutover stops HAProxy and starts anvil on ports 80 and 443, then watches it for a week. Do
the [shadow run](migration-shadow-run.md) first, and have the
[rollback](migration-rollback.md) open before you begin.

**There is downtime.** The procedure is stop, then start: usually seconds, longer if
something fails. There is no gapless handoff from HAProxy to anvil:

- anvil cannot bind a port HAProxy holds (`error: bind ...: Address already in use`).
- anvil's [binary upgrade](running.md#binary-upgrade) takes sockets from a running **anvil**
  only. Under systemd it is **not supported** as you would naturally run it: the new process
  must be inside the unit's cgroup with `NotifyAccess=all`, and nothing arranges that.
- [Socket activation](running.md#systemd) serves sockets systemd itself bound. It cannot take
  over HAProxy's sockets, has not been tested against a real systemd, and needs a `.socket`
  unit kept in step with every bind. This procedure does not use it.

So changing the anvil binary later also means `systemctl restart anvil`, with a short gap.

The commands assume Linux with systemd, a service user `anvil`, the config in `/etc/anvil/`,
the store in `/var/lib/anvil/acme` and the binary in `/usr/bin/anvil`. Adjust paths, unit
names and the certbot timer name to your host. The anvil unit has not been tested against a
real systemd.

## Preconditions

All of these, before choosing a date:

- [ ] Your own end to end testing of anvil is finished. Shadow-run results feed it and do not
      replace it.
- [ ] Every shadow-run mismatch is fixed or accepted in writing, and every `SECURITY:` entry
      in `unsupported.txt` is resolved.
- [ ] You have read the
      [open issues](https://github.com/jbrahy/anvil/issues), every
      "BLOCKER" and "Decide before an edge trial" item included. Among them:
  - Two Linux bugs from review, **open** as of this writing:
    `anvil-acme` `store::live_load_never_sees_a_mismatched_pair` (a live certificate store
    load can miss a certificate being rewritten) and
    `proxy_e2e::early_upstream_answer_body_not_truncated` (a client can receive a truncated
    body when the upstream answers early). Check their status in the build you deploy.
  - anvil must run as a non-root user (`User=`). It does not switch to `[global] user`.
  - Name service modules other than `files` and `dns` have not run under the sandbox. Check
    `/etc/nsswitch.conf`.
  - Binary upgrade under systemd (above).
  - If you use `click_redirect`: its click server protocol is an **unconfirmed assumption**.
    Confirm it against your existing implementation first.
  - If you use `x402`: it has never run against a real facilitator.
- [ ] Certificate issuance has been tried against the CA's staging service
      ([`acme-staging-run.md`](acme-staging-run.md)). Until then it is tested only against
      local stand-ins.

## 1. Prepare, with HAProxy still serving

- [ ] Install the binary, create the `anvil` user, and put the reviewed config and its map
      and list files in `/etc/anvil/`, readable by that user. The converter writes files mode
      600.
- [ ] Turn the shadow config into the production config:
  - Set every `bind` to the real addresses and ports.
  - Set `[global] admin_socket = "/run/anvil/admin.sock"`.
  - For anvil to renew certificates, add `[acme]`. In the `[tls]` table **already in the
    file** (a second `[tls]` table is an error), delete the `cert_dir` line (setting it
    together with `[acme]` is an error) and keep `default_cert`. Leave `http_port` and
    `tls_port` at their defaults (80 and 443) unless port forwarding says otherwise.
    Wildcards need a DNS provider section. See
    [Automatic certificates](running.md#automatic-certificates). The two tables then read:

    ```toml
    [tls]
    default_cert = "shop.example.com"

    [acme]
    email = "ops@example.com"
    store = "/var/lib/anvil/acme"
    ```

    `expect_addresses`, set to this host's public addresses, keeps anvil from ordering for a
    name that resolves elsewhere ([the address check](running.md#the-address-check)).
  - Without `[acme]` (certbot keeps renewing), change the `cert_dir` the converter wrote,
    which is relative (`anvil-store/certs`), to the absolute path of the production store:
    `cert_dir = "/var/lib/anvil/acme/certs"`.
  - Either way, set `default_cert` to a directory name in that store. The converter writes
    none, and without one a client that sends no SNI fails the handshake.

- [ ] **Name every host that needs a certificate. A converted config usually names none.**
      With `[acme]`, anvil renews only names found in `host` matchers of rules on
      `tls = "auto"` listeners.
      `default_site` and a `use_backend` map lookup (`site = { from_map = ... }`) do not
      count. A name that is not found is **never renewed**, with no `cannot_renew` line. Add
      the names to a list file, and a rule that matches them and changes nothing, on each TLS
      listener that serves them. Declare the list once:

  ```toml
  [lists.cert_names]
  file = "cert-names.list"    # one host name per line, beside the config
  kind = "host"
  ```

      Add the rule below the TLS listener's own keys (`name`, `bind`, `tls`,
      `default_site`) and before the next `[[listeners]]` line (`[[listeners.rules]]` belongs
      to the listener above it):

  ```toml
  [[listeners.rules]]
  match = { host = "@cert_names" }
  then = [{ set_var = { name = "cert_name", value = "yes" } }]
  ```

  The rules for which matchers count are in
  [Which names get certificates](running.md#which-names-get-certificates).

- [ ] Install this unit as `/etc/systemd/system/anvil.service`, then
      `systemctl daemon-reload`. Do not start or enable it yet. It is the unit in
      [systemd](running.md#systemd) with what a production host also needs; the `[Install]`
      section is required, or `systemctl enable` has nothing to do and anvil does not come
      back after a reboot.

  ```ini
  [Unit]
  Description=anvil edge proxy
  Wants=network-online.target
  After=network-online.target
  StartLimitIntervalSec=60
  StartLimitBurst=5

  [Service]
  Type=notify
  ExecStart=/usr/bin/anvil run /etc/anvil/anvil.toml
  ExecReload=/usr/bin/anvil reload
  WorkingDirectory=/etc/anvil
  RuntimeDirectory=anvil
  User=anvil
  AmbientCapabilities=CAP_NET_BIND_SERVICE
  TimeoutStopSec=60
  Restart=on-failure
  RestartSec=2s
  LimitNOFILE=65536
  LogRateLimitIntervalSec=0

  [Install]
  WantedBy=multi-user.target
  ```

  - `AmbientCapabilities` lets the unprivileged user bind ports 80 and 443. anvil drops the
    capability once they are bound, on Linux in every sandbox mode.
  - `Restart=on-failure` brings anvil back after a crash or a sandbox kill. The start limit
    (5 starts in 60 seconds, manual ones included) makes systemd give up on an anvil that
    keeps failing quickly, such as with a config that does not load; fix the cause, then
    `systemctl reset-failed anvil` before starting it. systemd's defaults (5 in 10 seconds)
    would never be reached with `RestartSec=2s`. A failure that takes longer than about 10
    seconds each time is not stopped by this limit either.
  - `LimitNOFILE` must be well above twice `[global.limits] max_connections` (8000 unless
    set; each proxied connection can need a second socket to an upstream) plus the
    `max_connections` of every upstream (1024 each unless set). Raise 65536 if your sum
    comes near it. With `forward_auth`, count an upstream twice for a reload that changes its
    role under one name: for up to 90s after it (longer while old requests run), up to twice
    the cap can be open.
  - `LogRateLimitIntervalSec=0` (systemd 240 or later) stops journald from dropping access
    log lines. Check that the journal's size limits keep at least the week you are going to
    watch.
  - If `TimeoutStopSec` or `drain_cap` change, keep the first about 30 seconds above the
    second.

- [ ] Record the HAProxy error rate now, from its logs, to compare against later.

## 2. Import certificates

Do this shortly before the window. HAProxy keeps serving.

- [ ] Create the store's parent directory for the service user first. An import run as root
      would otherwise create it private to root:

  ```sh
  install -d -o anvil -g anvil -m 700 /var/lib/anvil
  ```

- [ ] Import into the production store with anvil stopped, following
      [Importing from certbot](running.md#importing-from-certbot). Do not use the shadow
      run's store. certbot's directory is only read.

  ```sh
  anvil import certbot /etc/letsencrypt --store /var/lib/anvil/acme --dry-run
  anvil import certbot /etc/letsencrypt --store /var/lib/anvil/acme
  chown -R anvil:anvil /var/lib/anvil/acme
  ```

- [ ] Read `N imported, M skipped` and every reason. The exit status is 0 even with skips.

## 3. Validate on the host, then stop certificate renewal

`validate` needs the admin socket's directory to exist, and systemd removes `/run/anvil`
while the unit is stopped. Create it, then validate as the service user from the unit's
working directory:

```sh
install -d -o anvil -g anvil -m 755 /run/anvil
cd /etc/anvil && sudo -u anvil anvil validate -v /etc/anvil/anvil.toml
```

- [ ] Exit 0.
- [ ] No `anvil run would stop with:` line (the exit status does not reflect it). Read the
      sandbox warnings and paths.
- [ ] The store is readable by the service user, and the default certificate is in it
      (`<default_cert>` is the directory name you configured):

  ```sh
  sudo -u anvil test -r /var/lib/anvil/acme/certs/<default_cert>/fullchain.pem && echo ok
  sudo -u anvil test -r /var/lib/anvil/acme/certs/<default_cert>/privkey.pem && echo ok
  ```

  Both must print `ok`. `validate` does not check this.

### Check the names of every lineage (with `[acme]`)

**anvil renews an imported certificate with only those of its names that the config plans.
Any other name on it is silently dropped from the new certificate.** If none of its names is
planned, it is never renewed. Do this before the first start and before any `renew-cert`.

- [ ] List the names (SANs) of every lineage. `-ext` needs OpenSSL 1.1.1 or later; with an
      older tool use `-text` and read the `Subject Alternative Name` line.

  ```sh
  for chain in /etc/letsencrypt/live/*/fullchain.pem; do
    echo "$chain"
    openssl x509 -noout -ext subjectAltName -in "$chain"
  done
  ```

- [ ] Compare each name with the list under `certificates:` in `validate -v`, where a name
      shows either its challenges or `cannot be issued: <why>`. Every lineage must be in one
      of the first three rows:

  | A lineage's names in `validate -v` | What happens | Who renews |
  |---|---|---|
  | **All** listed with challenges, or one label under a wildcard listed with challenges (see below) | Renewed with the names listed themselves | anvil |
  | At least one listed as `cannot be issued` (or one label or more under a wildcard listed that way) | While unexpired it is kept whole and not renewed; a `cannot_renew` line appears daily once it is due. After it expires anvil orders the listed names without the stuck ones, and any name not listed at all is dropped too. | certbot |
  | **None** listed at all | Never renewed; only expiry lines | certbot |
  | Some listed with challenges, others **not listed at all**, none `cannot be issued` | The unlisted names are dropped at the next renewal. **Not acceptable** unless you mean to retire them: add them to the config. | |

  A name that is not listed itself but is one label under a listed wildcard is **left out of
  the renewed lineage**. It is covered only by the wildcard certificate, which must be issued
  over DNS-01: confirm that its `show-certs` row is `valid`. A lineage holding only such
  names, stored under a directory that is not in anvil's plan, is never renewed. In the last
  row, "not listed at all" does not include such names.

- [ ] Wildcard lineages. Listing only the apex (`example.com`) **drops `*.example.com`**.
      Choose one:
  - anvil renews it: add a DNS provider (`[acme.dns.<label>]`) and a suffix matcher, for
    example `match = { host = { suffix = "example.com" } }` in the same kind of rule as
    above (without a leading dot it covers the apex too). `validate -v` must list
    `*.example.com: dns-01`. A `*.*.example.com: cannot be issued` line is expected: it
    stands for names two or more labels down, and a lineage holding such a name needs that
    name listed itself.
  - certbot renews it, anvil knows it is stuck: the suffix matcher without a DNS provider.
    `validate -v` must list `*.example.com: cannot be issued`.
  - certbot renews it, anvil ignores it: no suffix matcher, and none of its names in any
    host matcher.

- [ ] Names under `cannot be issued` or missing altogether are the lineages certbot keeps.
      `certificates: 0 names` means anvil renews nothing.

### Stop certificate renewal

- [ ] Find what renews certificates (`systemctl list-timers`, cron) and what its hooks run:

  ```sh
  grep -H hook /etc/letsencrypt/renewal/*.conf
  ls /etc/letsencrypt/renewal-hooks/*/
  ```

  A hook that stops, starts or reloads HAProxy (common with the standalone method) must not
  run once anvil holds the ports. Change it, or mask HAProxy in step 4.
- [ ] If anvil renews every lineage, stop certbot's renewal, for example
      `systemctl disable --now certbot.timer`. Write down everything you stop or change.
- [ ] For lineages certbot keeps (without `[acme]`, all of them): keep certbot renewing them
      with a challenge that works without ports 80 and 443, such as DNS, and stop it from
      renewing the others (record the renewal settings you change). After each renewal, and
      well before anvil's copy expires, stop anvil, import again, repeat the `chown`, and
      start anvil.
- [ ] An import prints `skipped <name>: the store holds a certificate that expires later`
      when anvil's copy is newer, for example one it ordered without the stuck names. anvil
      then keeps serving its own. Compare the names of both certificates; if the store's is
      missing names, with anvil stopped remove that one link (not the directory behind it)
      and import again, then repeat the `chown`:

  ```sh
  rm -- /var/lib/anvil/acme/certs/<name>
  ```

  If the config still plans some of those names, anvil can do the same again.
- [ ] If certbot renewed anything since the import, import again (and repeat the `chown`).

If you postpone the cutover, restore the renewal you stopped or changed.

## 4. Switch

**With `[acme]`, the first start contacts the real CA at once**: it registers or loads the
account, orders a certificate for every planned name that no certificate in the store holds,
and renews any imported certificate that is due. Before you start:

- [ ] Every listed name resolves to this host (or has a DNS provider for DNS-01).
- [ ] Every listed name that no imported certificate holds is one you want ordered now.
      Failed orders spend the CA's rate limits.

Then:

- [ ] Stop HAProxy and start anvil:

  ```sh
  systemctl stop haproxy
  systemctl start anvil
  systemctl status anvil
  ```

- [ ] If anvil does not start (`anvil run` exits 1 on a config or bind error), or any check
      below fails and you cannot fix it at once, [roll back](migration-rollback.md) now.
- [ ] `journalctl -u anvil` shows an `anvil: listener` line for every bind and no
      `... skipped:` sandbox line you did not expect.
- [ ] The file limit is what the unit says:

  ```sh
  grep 'open files' "/proc/$(systemctl show -p MainPID --value anvil)/limits"
  ```

- [ ] From another machine, request each important host over HTTP and HTTPS and check the
      status, redirects and certificate (its names and expiry). Test a rule that must deny.
- [ ] Check certificates and backends, as root or the `anvil` user (the admin socket admits
      no one else):

  ```sh
  anvil admin show-certs
  anvil admin show-server
  ```

  With `[acme]`, `planned` must match the number of certificates `validate -v` showed.
  Not every row has to be `valid`: anvil plans one directory per name, and a name that a
  certificate in **another** directory already holds (a lineage with several names) is not
  ordered, so its own row has `not_after` null and status `error`. For each such row, find
  the name among the SANs of a `valid` certificate:

  ```sh
  openssl x509 -noout -enddate -ext subjectAltName \
    -in /var/lib/anvil/acme/certs/<directory>/fullchain.pem
  ```

  Here `<directory>` is the `name` of the `valid` row, not of the row showing `error`.

  A name on no unexpired certificate is not covered.
- [ ] Only now make it permanent, so a reboot starts anvil and not HAProxy:

  ```sh
  systemctl enable anvil
  systemctl is-enabled anvil     # must print: enabled
  ```

  **Do not disable HAProxy until that prints `enabled`.** Then:

  ```sh
  systemctl disable haproxy
  ```

  If any hook or other tool can start HAProxy, also `systemctl mask haproxy` (rollback
  unmasks it). Leave HAProxy installed, with its config and certificates as they are.

## 5. Watch for a week

The access log is JSON on stdout; certificate events and errors are on stderr. Under systemd
both are in the journal.

- [ ] Daily, error rate. Server errors and requests that did not end cleanly:

  ```sh
  journalctl -u anvil -o cat --since yesterday | jq -R -c \
    'fromjson? | select(.listener != null and (.status == null or .status >= 500 or .term != "ok"))'
  journalctl -u anvil -o cat --since yesterday | jq -R -r \
    'fromjson? | select(.listener != null) | [.status, .outcome, .term] | @tsv' | sort | uniq -c
  ```

  Compare with the HAProxy figure. [Log fields](running.md#log-fields) explains `outcome` and
  `term`. 421, 501 and 400 can be anvil being stricter than HAProxy.
- [ ] Daily, certificates:

  ```sh
  anvil admin show-certs
  journalctl -u anvil -o cat --since yesterday | grep -E \
    'acme account|acme_order|cert_expiring|cert_expired|cannot_renew|acme_given_up|dns_cleanup_failed'
  ```

  A `failed` order, `cannot_renew`, `acme_given_up`, or a `status` of `error` on a name no
  certificate covers (step 4) needs action. For lineages certbot keeps, check that the
  import after each renewal happened. While the ACME account cannot be loaded
  (`anvil: acme account at ...: retrying`), no order runs and **no expiry line is written**,
  so silence is not proof. See
  [Log lines](running.md#log-lines).
- [ ] Once, prove that renewal works, because none may fall due in the week. This places a
      real order, which counts against the CA's limits, and the new certificate holds only
      the planned names (check the table in step 3 first).

  ```sh
  anvil admin renew-cert --name <directory>
  ```

  `<directory>` must be a directory of anvil's **plan**: the name itself, `example.com` for
  an apex shared with its wildcard, or `_wildcard.example.com` for a wildcard alone. Pick one
  that `show-certs` lists with a `not_after`. `unknown certificate` means the plan has no
  such directory; that includes an imported lineage stored under another name (such as
  `example.com-0001`), which anvil renews on schedule but cannot be asked to. Success is an
  `acme_order` line for it with `"result":"issued"`. No such line, or `"started":false`,
  means no order was placed or it failed: another directory holds its names (then it is never
  ordered), the certificate in the directory holds a stuck name (one that `cannot be issued`;
  while unexpired it gets no order, and the `cannot_renew` line appears only once it is due),
  backoff or an order limit is holding it, the account is not loaded, or the order failed (a
  `failed` line).
- [ ] Daily, restarts. `systemctl show -p NRestarts anvil` should stay at 0. Also look for
      suppressed log messages (`journalctl -u systemd-journald`).
- [ ] Unit restarts: `status=31/SYS` is the sandbox killing anvil
      ([diagnosis](running.md#diagnosing-a-seccomp-kill)). `Permission denied` on a readable
      file is [Landlock](running.md#diagnosing-a-landlock-denial). A replaced system file such
      as `/etc/resolv.conf` needs a restart.
- [ ] Changes during the week: `anvil reload` applies rules, maps and certificates. `[acme]`,
      `[global.limits]`, the admin socket and new ports need `systemctl restart anvil`.
- [ ] At the end of the week, decide: keep anvil, or roll back. Keep HAProxy's files until
      you are sure. The longer certificate renewal for HAProxy has been off, the closer its
      certificates are to expiry (see [rollback](migration-rollback.md)).
