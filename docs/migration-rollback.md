# Migration: rollback

**This is the operator's own action on a real host. It is never run by an anvil agent.**

Rollback stops anvil and starts HAProxy again. It follows a
[cutover](migration-cutover.md) and has the same kind of short downtime. Do not wait for a
diagnosis if clients are affected: roll back, then investigate.

## What the migration tools touch

HAProxy's config and certificates are left untouched by every migration tool and by anvil, so
**rollback never depends on anything anvil wrote**.

| Tool | Reads | Writes |
|---|---|---|
| `anvil import haproxy` | `haproxy.cfg` and the map and list files it names | Only the `--out` directory, which may not be the config's own. It overwrites only files it generated earlier. |
| `anvil import certbot` | certbot's directory | Only the `--store` directory |
| `anvil-log-sample` | the log file you give it | Standard output |
| `anvil-shadow-diff` | the sample | Standard output. It sends requests to both servers. |
| `anvil run`, `reload`, `admin`, binary upgrade | its config, data files and certificates | The `[acme]` store, the admin socket, its logs on stdout and stderr, and any `extra_read_write` path you grant |

This holds as long as you did not point `--out`, `--store` or an `extra_read_write` path at
HAProxy's or certbot's directories.

What **can** differ from before the migration, and is not undone by starting HAProxy:

- Changes you made by hand: the log capture added for the shadow run, disabled or masked
  units and timers, certbot renewal settings and hooks, the anvil unit, user and
  directories, firewall or other host changes.
- **The ACME account.** If the import brought certbot's account into anvil's store, both use
  the same account at the CA: anvil's orders, failed validations and rate limits are
  certbot's too. Do not deactivate that account. Otherwise anvil registered its own.
- **Certificates age.** If you stopped certbot's renewal at cutover, HAProxy's certificates
  have not been renewed since. Certificates anvil issued are only in anvil's store; HAProxy
  does not see them. anvil's orders count against the CA's limits for your domains, and a
  failed DNS-01 cleanup can leave a TXT record behind (`dns_cleanup_failed` in the log).
- Whatever replayed or live requests did in your backends.
- In-memory state, such as rate-limit counters, starts empty.

## Steps

- [ ] Optionally check the HAProxy config before the switch:

  ```sh
  haproxy -c -f /etc/haproxy/haproxy.cfg
  ```

- [ ] Stop anvil and keep it from starting at boot:

  ```sh
  systemctl stop anvil
  systemctl disable anvil
  ```

  anvil drains for up to `drain_cap` (30s by default); a second SIGTERM cuts what is left.
  `anvil admin drain` alone is **not** enough: it closes the listeners but the process stays.
  If you added a socket activation unit, stop and disable it too, or systemd keeps the ports.
  An anvil started outside systemd (a binary upgrade from a shell) must be stopped with
  SIGTERM: look with `pgrep -fl 'anvil run'`.

- [ ] Confirm nothing still listens on ports 80 and 443:

  ```sh
  ss -ltnp '( sport = :80 or sport = :443 )'
  ```

- [ ] Start HAProxy:

  ```sh
  systemctl unmask haproxy     # only needed if you masked it
  systemctl enable haproxy
  systemctl start haproxy
  systemctl status haproxy
  ```

- [ ] From another machine, request each important host over HTTP and HTTPS. Check status,
      redirects and the certificate served.
- [ ] Restore certbot as it was: the renewal settings and hooks you changed, then the
      renewal you stopped, for example `systemctl enable --now certbot.timer`.
- [ ] Check the expiry of every certificate HAProxy serves:

  ```sh
  openssl x509 -noout -subject -enddate -in <certificate file>
  ```

  If any is due or expired, run `certbot renew` now, with whatever hook builds HAProxy's
  certificate files, reload HAProxy, and check again.
- [ ] There is nothing of HAProxy's to restore. Leave `/etc/anvil`, the store and the journal
      in place for diagnosis. The store holds private keys: delete it once you are done with
      it.
- [ ] Write down why you rolled back: the failing request, the log lines
      (`journalctl -u anvil`) and the config used.

## Trying again

Fix the cause, repeat the [shadow run](migration-shadow-run.md), then the
[cutover](migration-cutover.md) from the start. Import the certificates again, with anvil
stopped: certbot's may be newer. The import keeps whichever certificate of a lineage expires
later, so **a lineage anvil renewed is skipped**
(`the store holds a certificate that expires later`) and anvil would serve its own copy, which
may hold fewer names. For every such skip, compare the names of both certificates, and if the
store's is not the one you want, remove its link and import again as in
[cutover step 3](migration-cutover.md#stop-certificate-renewal). See also
[Importing from certbot](running.md#importing-from-certbot).
