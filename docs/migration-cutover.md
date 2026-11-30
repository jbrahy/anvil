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
      [follow-ups](superpowers/plans/2026-11-23-anvil-1a-followups.md), every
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
  - For anvil to renew certificates, add `[acme]` and **remove `[tls] cert_dir`** (setting
    both is an error). Keep `default_cert`. Leave `http_port` and `tls_port` at their
    defaults (80 and 443) unless port forwarding says otherwise. Wildcards need a DNS
    provider section. See [Automatic certificates](running.md#automatic-certificates).

    ```toml
    [tls]
    default_cert = "shop.example.com"

    [acme]
    email = "ops@example.com"
    store = "/var/lib/anvil/acme"
    ```

- [ ] **Name every host that needs a certificate. A converted config usually names none.**
      anvil renews only names found in `host` matchers of rules on `tls = "auto"` listeners.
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

- [ ] Install the unit from [systemd](running.md#systemd) (`Type=notify`, `User=anvil`,
      `WorkingDirectory=/etc/anvil`, `RuntimeDirectory=anvil`, the bind capability,
      `TimeoutStopSec`), then `systemctl daemon-reload`. Do not start or enable it yet.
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
- [ ] With `[acme]`: the `certificates: N names ...` line and the list under it show **every
      name you imported**. `0 names` means nothing will be renewed. Fix the config before
      going on.
- [ ] Only then find what renews certificates (`systemctl list-timers`, cron) and stop it,
      for example `systemctl disable --now certbot.timer`. Write down what you stopped. For a
      lineage anvil cannot renew, keep certbot for it (it then needs a challenge that works
      without ports 80 and 443, such as DNS), and repeat the import, with anvil stopped,
      after each renewal. Without `[acme]` that applies to every lineage, and `[tls]
      cert_dir` names a directory you keep filled.
- [ ] If certbot renewed anything since the import, import again (and repeat the `chown`).

If you postpone the cutover, re-enable the renewal you stopped.

## 4. Switch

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
- [ ] From another machine, request each important host over HTTP and HTTPS and check the
      status, redirects and certificate. Test a rule that must deny.
- [ ] Check certificates and backends, as root or the `anvil` user (the admin socket admits
      no one else):

  ```sh
  anvil admin show-certs
  anvil admin show-server
  ```

  With `[acme]`, `planned` must match what `validate -v` showed, and each certificate should
  be `valid`.
- [ ] Only now make it permanent, so a reboot starts anvil and not HAProxy:

  ```sh
  systemctl disable haproxy
  systemctl enable anvil
  ```

  Leave HAProxy installed, with its config and certificates as they are.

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

  `status` `error`, a `failed` order, `cannot_renew` or `acme_given_up` needs action. While
  the ACME account cannot be loaded (`anvil: acme account at ...: retrying`), no order runs
  and **no expiry line is written**, so silence is not proof. See
  [Log lines](running.md#log-lines).
- [ ] Once, prove that renewal works, because none may fall due in the week. This places a
      real order, which counts against the CA's limits. `<name>` is the `name` that
      `show-certs` prints:

  ```sh
  anvil admin renew-cert --name <name>
  ```

  `unknown certificate` means anvil does not plan it (step 1). Then watch for its
  `acme_order` line with `"result":"issued"`.
- [ ] Unit restarts: `status=31/SYS` is the sandbox killing anvil
      ([diagnosis](running.md#diagnosing-a-seccomp-kill)). `Permission denied` on a readable
      file is [Landlock](running.md#diagnosing-a-landlock-denial). A replaced system file such
      as `/etc/resolv.conf` needs a restart.
- [ ] Changes during the week: `anvil reload` applies rules, maps and certificates. `[acme]`,
      `[global.limits]`, the admin socket and new ports need `systemctl restart anvil`.
- [ ] At the end of the week, decide: keep anvil, or roll back. Keep HAProxy's files until
      you are sure. The longer certificate renewal for HAProxy has been off, the closer its
      certificates are to expiry (see [rollback](migration-rollback.md)).
