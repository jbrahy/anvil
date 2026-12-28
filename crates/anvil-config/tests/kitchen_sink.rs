//! Keeps `examples/kitchen-sink/anvil.toml` in step with the schema.
//!
//! The file is parsed and the parsed structs are walked with exhaustive destructuring (no
//! `..`) and exhaustive matches (no `_` arm), so a new field or variant fails to compile
//! here until it is handled. Each option the example sets is recorded under a label, and the
//! labels recorded must equal `EXPECTED`. Comments in the file cannot satisfy it.
//!
//! Adding a field or variant: the compile error is only the first step. Record a label for it
//! in the walk AND add that label to `EXPECTED`, then give it an example. Binding it to `_`
//! alone would leave it unchecked.

use anvil_config::schema::*;
use std::collections::BTreeSet;
use std::path::Path;

const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/kitchen-sink/anvil.toml"
);

/// Every label the walk must record. Not listed, because they cannot be in this config (the
/// walk asserts they are absent, and the example says why in a comment): `global.admin_group`,
/// `tls.cert_dir`, `x402.credentials_file`, `x402.challenge_key_file`, x402 `auth = "cdp"`, DNS `credentials_file` and
/// `compartment`, the cloudflare and route53 providers, and sandbox modes other than
/// best-effort.
const EXPECTED: &str = "
    global.user global.admin_socket
    limits.header_timeout limits.idle_timeout limits.body_timeout limits.body_min_rate
    limits.body_rate_grace limits.max_body limits.max_header_bytes limits.max_headers
    limits.max_connections limits.max_connections_per_ip limits.max_tarpit limits.h2_handler_room
    limits.h2_handler_room_per_client limits.h2_connection_window limits.drain_cap
    limits.upgrade_timeout
    sandbox.mode sandbox.extra_read sandbox.extra_read_write
    tls.default_cert
    acme.email acme.ca acme.staging_ca acme.store acme.ca_roots_file acme.http_port
    acme.tls_port acme.orders_per_hour acme.concurrent_orders acme.per_domain_per_week
    acme.alert_days acme.expect_addresses acme.dns_resolvers acme.nameserver_port
    acme.dns dns.provider=oci dns.endpoint dns.metadata_endpoint dns.auth_endpoint
    x402.price x402.network x402.asset x402.asset_decimals x402.asset_name x402.asset_version
    x402.pay_to x402.facilitator x402.auth=none x402.max_timeout_seconds
    x402.max_authorization_seconds x402.payment_auth x402.replay_capacity x402.bot_list x402.bot_list_extra
    click.click_server_url click.token_prefix click.token_params click.blocked_domains
    click.insecure_hosts
    static.root static.fallback static.index static.try_files static.precompressed=br
    static.precompressed=zst static.precompressed=gz static.error_pages static.deny
    asn.database asn.asn_cache_size asn.asn_cache_ttl
    map.file map.match=exact map.match=suffix
    list.file list.kind=host list.kind=cidr list.kind=string
    trusted_proxy.list trusted_proxy.header
    stick.key=src_ip stick.key=header stick.key=var stick.store=http_req_rate
    stick.store=http_err_rate stick.store=conn_cur stick.store=gpc stick.size stick.expire
    stick.ipv6_prefix stick.shared
    peers.name peers.bind peers.cert peers.key peers.ca peers.nodes peers.node.addr
    upstream.servers upstream.health upstream.connect_timeout upstream.timeout upstream.tls
    upstream.max_connections upstream.max_requests_per_client upstream.adaptive_limit=false server.literal server.hostname server.dns_ttl
    server.backup upstream.all_backups
    tls_up.verify=true tls_up.verify=false tls_up.sni=host tls_up.sni=name tls_up.ca_file
    health.kind=http health.kind=tcp health.path health.interval health.timeout health.method
    health.host health.headers health.expect_status health.rise health.fall
    site.upstream site.rules site.response site.access_log.file site.access_log.skip
    listener.name listener.bind listener.tls listener.cleartext listener.default_site
    listener.upgrade_idle_timeout listener.rules listener.response
    rule.match rule.then
    match.host match.path match.method match.header match.query match.src_ip match.var
    match.bot=true match.bot=false match.rate match.asn match.all match.any match.not
    host.exact host.list host.suffix host.map
    path.exact path.prefix path.regex
    method.one method.many
    header.name header.exact header.contains header.contains_any header.regex
    header.present=true header.present=false
    query.param query.exact query.present=true query.present=false
    src_ip.list src_ip.cidrs
    var.name var.equals
    rate.table rate.counter=http_req_rate rate.counter=http_err_rate rate.counter=conn_cur
    rate.counter=gpc rate.above
    asn.in asn.not_in
    action.set_header action.del_header action.set_var action.set_real_ip action.site.named
    action.site.from_map action.proxy action.redirect action.respond
    action.respond.content_type action.respond.body action.deny action.track action.inc_gpc action.tarpit
    action.tarpit.status action.tarpit.delay action.tarpit.defaults action.x402
    action.x402.price action.x402.default_price action.handler
    action.forward_auth action.forward_auth.copy_request action.forward_auth.copy_response
    action.forward_auth.timeout action.forward_auth.on_deny=respond
    action.forward_auth.on_deny=redirect
    response.set_header response.set_header.always response.set_header.not_always
    response.del_header response.replace_header
";

struct Walk {
    seen: BTreeSet<String>,
    raw: toml::Value,
}

/// Whether `v` has the key at `path` (`*` is any key of a table; any element of an array).
fn has_key(v: &toml::Value, path: &[&str]) -> bool {
    let Some((first, rest)) = path.split_first() else {
        return true;
    };
    match v {
        toml::Value::Array(a) => a.iter().any(|v| has_key(v, path)),
        toml::Value::Table(t) if *first == "*" => t.values().any(|v| has_key(v, rest)),
        toml::Value::Table(t) => t.get(*first).is_some_and(|v| has_key(v, rest)),
        _ => false,
    }
}

impl Walk {
    fn see(&mut self, label: &str, present: bool) {
        if present {
            self.seen.insert(label.to_string());
        }
    }

    /// For a field with a serde default, which the parsed value cannot show was written:
    /// records `label` when the file has the key at `path`.
    fn written(&mut self, label: &str, path: &[&str]) {
        let present = has_key(&self.raw, path);
        self.see(label, present);
    }

    fn config(&mut self, c: &Config) {
        let Config {
            global,
            trusted_proxies,
            stick_tables,
            maps,
            lists,
            upstreams,
            sites,
            tls,
            acme,
            x402,
            handlers,
            asn,
            peers,
            listeners,
            // Set by the load, never written in a file.
            resolved_log_dir: _,
        } = c;
        self.global(global);
        for TrustedProxy { list, header } in trusted_proxies.values() {
            self.see("trusted_proxy.list", !list.is_empty());
            self.see("trusted_proxy.header", !header.is_empty());
        }
        for t in stick_tables.values() {
            self.stick(t);
        }
        if let Some(Peers {
            name,
            bind,
            cert,
            key,
            ca,
            nodes,
        }) = peers
        {
            self.see("peers.name", !name.is_empty());
            self.see("peers.bind", !bind.is_empty());
            self.see("peers.cert", !cert.as_os_str().is_empty());
            self.see("peers.key", !key.as_os_str().is_empty());
            self.see("peers.ca", !ca.as_os_str().is_empty());
            self.see("peers.nodes", !nodes.is_empty());
            for PeerNode { addr } in nodes.values() {
                self.see("peers.node.addr", !addr.is_empty());
            }
        }
        for (name, MapDef { file, match_kind }) in maps {
            self.see("map.file", !file.as_os_str().is_empty());
            // `match` has a default, so the map of each kind must write it.
            let label = match match_kind {
                MapMatch::Exact => "map.match=exact",
                MapMatch::Suffix => "map.match=suffix",
            };
            self.written(label, &["maps", name, "match"]);
        }
        for ListDef { file, kind } in lists.values() {
            self.see("list.file", !file.as_os_str().is_empty());
            let label = match kind {
                ListKind::Host => "list.kind=host",
                ListKind::Cidr => "list.kind=cidr",
                ListKind::String => "list.kind=string",
            };
            self.see(label, true);
        }
        for (name, u) in upstreams {
            self.upstream(name, u);
        }
        for Site {
            upstream,
            rules,
            response,
            access_log,
        } in sites.values()
        {
            self.see("site.upstream", upstream.is_some());
            self.see("site.rules", !rules.is_empty());
            self.see("site.response", !response.is_empty());
            if let Some(SiteAccessLog { file, skip }) = access_log {
                self.see("site.access_log.file", file.is_some());
                for LogSkip { path_prefix } in skip {
                    self.see("site.access_log.skip", !path_prefix.is_empty());
                }
            }
            self.rules(rules);
            self.responses(response);
        }
        if let Some(Tls {
            cert_dir,
            default_cert,
        }) = tls
        {
            assert!(cert_dir.is_none(), "tls.cert_dir cannot coexist with acme");
            self.see("tls.default_cert", default_cert.is_some());
        }
        if let Some(a) = acme {
            self.acme(a);
        }
        if let Some(x) = x402 {
            self.x402(x);
        }
        let Handlers {
            click_redirect,
            static_files,
        } = handlers;
        for StaticFiles {
            root,
            fallback,
            index: _,
            try_files: _,
            precompressed,
            error_pages: _,
            deny: _,
        } in static_files.values()
        {
            self.see("static.root", !root.as_os_str().is_empty());
            self.see("static.fallback", fallback.is_some());
            self.written("static.index", &["handlers", "static_files", "*", "index"]);
            self.written(
                "static.try_files",
                &["handlers", "static_files", "*", "try_files"],
            );
            self.written(
                "static.error_pages",
                &["handlers", "static_files", "*", "error_pages"],
            );
            self.written("static.deny", &["handlers", "static_files", "*", "deny"]);
            for p in precompressed {
                match p {
                    Precompressed::Br => self.see("static.precompressed=br", true),
                    Precompressed::Zst => self.see("static.precompressed=zst", true),
                    Precompressed::Gz => self.see("static.precompressed=gz", true),
                }
            }
        }
        if let Some(ClickRedirect {
            click_server_url,
            token_prefix: _,
            token_params: _,
            blocked_domains: _,
            insecure_hosts,
        }) = click_redirect
        {
            self.see("click.click_server_url", !click_server_url.is_empty());
            for key in ["token_prefix", "token_params", "blocked_domains"] {
                self.written(
                    &format!("click.{key}"),
                    &["handlers", "click_redirect", key],
                );
            }
            self.see("click.insecure_hosts", !insecure_hosts.is_empty());
        }
        if let Some(Asn {
            database,
            asn_cache_size,
            asn_cache_ttl,
        }) = asn
        {
            self.see("asn.database", !database.as_os_str().is_empty());
            self.see("asn.asn_cache_size", asn_cache_size.is_some());
            self.see("asn.asn_cache_ttl", asn_cache_ttl.is_some());
        }
        for Listener {
            name,
            bind,
            tls,
            default_site,
            upgrade_idle_timeout,
            rules,
            response,
        } in listeners
        {
            self.see("listener.name", !name.is_empty());
            self.see("listener.bind", !bind.is_empty());
            self.see("listener.tls", tls.is_some());
            self.see("listener.cleartext", tls.is_none());
            self.see("listener.default_site", default_site.is_some());
            self.see(
                "listener.upgrade_idle_timeout",
                upgrade_idle_timeout.is_some(),
            );
            self.see("listener.rules", !rules.is_empty());
            self.see("listener.response", !response.is_empty());
            self.rules(rules);
            self.responses(response);
        }
    }

    fn global(&mut self, g: &Global) {
        let Global {
            user,
            admin_socket,
            admin_group,
            limits,
            sandbox,
        } = g;
        self.see("global.user", user.is_some());
        self.see("global.admin_socket", admin_socket.is_some());
        assert!(admin_group.is_none(), "no admin_group suits every host");

        // Every limit has a default, so each key must be written. The destructuring makes a
        // new limit fail to compile here: add it to the list below too.
        let Limits {
            header_timeout: _,
            idle_timeout: _,
            body_timeout: _,
            body_min_rate: _,
            body_rate_grace: _,
            max_body: _,
            max_header_bytes: _,
            max_headers: _,
            max_connections: _,
            max_connections_per_ip: _,
            max_tarpit: _,
            h2_handler_room: _,
            h2_handler_room_per_client: _,
            h2_connection_window: _,
            drain_cap: _,
            upgrade_timeout: _,
        } = limits;
        for key in [
            "header_timeout",
            "idle_timeout",
            "body_timeout",
            "body_min_rate",
            "body_rate_grace",
            "max_body",
            "max_header_bytes",
            "max_headers",
            "max_connections",
            "max_connections_per_ip",
            "max_tarpit",
            "h2_handler_room",
            "h2_handler_room_per_client",
            "h2_connection_window",
            "drain_cap",
            "upgrade_timeout",
        ] {
            self.written(&format!("limits.{key}"), &["global", "limits", key]);
        }

        let Sandbox {
            mode,
            extra_read,
            extra_read_write,
        } = sandbox;
        match mode {
            SandboxMode::BestEffort => self.see("sandbox.mode", true),
            SandboxMode::Enforce | SandboxMode::Off => {
                panic!("the local-dev example uses best-effort")
            }
        }
        self.see("sandbox.extra_read", !extra_read.is_empty());
        self.see("sandbox.extra_read_write", !extra_read_write.is_empty());
    }

    fn acme(&mut self, a: &Acme) {
        let Acme {
            email,
            ca: _,
            staging_ca,
            store,
            ca_roots_file,
            http_port: _,
            tls_port: _,
            orders_per_hour: _,
            concurrent_orders: _,
            per_domain_per_week: _,
            alert_days: _,
            expect_addresses,
            dns_resolvers,
            nameserver_port: _,
            dns,
        } = a;
        self.see("acme.email", !email.is_empty());
        self.see("acme.staging_ca", staging_ca.is_some());
        self.see("acme.store", !store.as_os_str().is_empty());
        self.see("acme.ca_roots_file", ca_roots_file.is_some());
        // These have defaults.
        for key in [
            "ca",
            "http_port",
            "tls_port",
            "orders_per_hour",
            "concurrent_orders",
            "per_domain_per_week",
            "alert_days",
            "nameserver_port",
        ] {
            self.written(&format!("acme.{key}"), &["acme", key]);
        }
        self.see("acme.expect_addresses", !expect_addresses.is_empty());
        self.see("acme.dns_resolvers", !dns_resolvers.is_empty());
        self.see("acme.dns", !dns.is_empty());
        for DnsProviderConfig {
            provider,
            credentials_file,
            endpoint,
            compartment,
            metadata_endpoint,
            auth_endpoint,
        } in dns.values()
        {
            match provider {
                ProviderKind::Oci => self.see("dns.provider=oci", true),
                ProviderKind::Cloudflare | ProviderKind::Route53 => {
                    panic!("these providers need a credentials file")
                }
            }
            assert!(credentials_file.is_none(), "forbidden for oci");
            assert!(compartment.is_none(), "no OCID is committed");
            self.see("dns.endpoint", endpoint.is_some());
            self.see("dns.metadata_endpoint", metadata_endpoint.is_some());
            self.see("dns.auth_endpoint", auth_endpoint.is_some());
        }
    }

    fn x402(&mut self, x: &X402) {
        let X402 {
            price: _,
            network: _,
            asset: _,
            asset_decimals: _,
            asset_name: _,
            asset_version: _,
            pay_to,
            facilitator,
            auth,
            credentials_file,
            max_timeout_seconds: _,
            max_authorization_seconds,
            payment_auth,
            challenge_key_file,
            replay_capacity: _,
            bot_list,
            bot_list_extra,
        } = x;
        // These have defaults.
        for key in [
            "price",
            "network",
            "asset",
            "asset_decimals",
            "asset_name",
            "asset_version",
            "max_timeout_seconds",
            "replay_capacity",
        ] {
            self.written(&format!("x402.{key}"), &["x402", key]);
        }
        self.see("x402.pay_to", !pay_to.is_empty());
        self.see("x402.facilitator", !facilitator.is_empty());
        match auth {
            X402Auth::None => self.written("x402.auth=none", &["x402", "auth"]),
            X402Auth::Cdp => panic!("cdp needs a credentials file"),
        }
        assert!(credentials_file.is_none(), "never committed");
        assert!(challenge_key_file.is_none(), "never committed");
        self.see("x402.payment_auth", *payment_auth);
        self.see(
            "x402.max_authorization_seconds",
            max_authorization_seconds.is_some(),
        );
        self.see("x402.bot_list", bot_list.is_some());
        self.see("x402.bot_list_extra", bot_list_extra.is_some());
    }

    fn stick(&mut self, t: &StickTable) {
        let StickTable {
            key,
            store,
            size,
            expire: _, // required by the schema
            ipv6_prefix,
            shared,
        } = t;
        let label = match key {
            StickKey::SrcIp => "stick.key=src_ip",
            StickKey::Header(_) => "stick.key=header",
            StickKey::Var(_) => "stick.key=var",
        };
        self.see(label, true);
        for item in store {
            let label = match item {
                StoreItem::ReqRate(_) => "stick.store=http_req_rate",
                StoreItem::ErrRate(_) => "stick.store=http_err_rate",
                StoreItem::ConnCur => "stick.store=conn_cur",
                StoreItem::Gpc(_) => "stick.store=gpc",
            };
            self.see(label, true);
        }
        self.see("stick.size", *size > 0);
        self.see("stick.expire", true);
        self.see("stick.ipv6_prefix", ipv6_prefix.is_some());
        self.see("stick.shared", *shared == Some(true));
    }

    fn upstream(&mut self, name: &str, u: &Upstream) {
        let Upstream {
            servers,
            health,
            connect_timeout,
            timeout,
            tls,
            max_connections,
            max_requests_per_client,
            adaptive_limit,
            all_backups,
        } = u;
        self.see("upstream.servers", !servers.is_empty());
        for ServerSpec {
            addr,
            dns_ttl,
            backup,
        } in servers
        {
            let label = match addr {
                ServerAddr::Literal(_) => "server.literal",
                ServerAddr::Hostname(_) => "server.hostname",
            };
            self.see(label, true);
            self.see("server.dns_ttl", dns_ttl.is_some());
            self.see("server.backup", *backup);
        }
        self.see("upstream.health", health.is_some());
        self.see("upstream.connect_timeout", connect_timeout.is_some());
        self.see("upstream.timeout", timeout.is_some());
        self.see("upstream.tls", tls.is_some());
        self.see("upstream.max_connections", max_connections.is_some());
        self.see(
            "upstream.max_requests_per_client",
            max_requests_per_client.is_some(),
        );
        self.see(
            "upstream.adaptive_limit=false",
            *adaptive_limit == Some(false),
        );
        self.see("upstream.all_backups", *all_backups == Some(true));
        if let Some(HealthCheck {
            kind,
            path,
            interval: _,
            timeout: _,
            method,
            host,
            headers,
            expect_status,
            rise: _,
            fall: _,
        }) = health
        {
            // The default kind must be written to count.
            match kind {
                HealthKind::Http => {
                    self.written("health.kind=http", &["upstreams", name, "health", "kind"])
                }
                HealthKind::Tcp => self.see("health.kind=tcp", true),
            }
            self.see("health.path", path.is_some());
            self.see("health.method", method.is_some());
            self.see("health.host", host.is_some());
            self.see(
                "health.headers",
                headers.as_ref().is_some_and(|h| !h.is_empty()),
            );
            self.see("health.expect_status", expect_status.is_some());
            // These have defaults.
            for key in ["interval", "timeout", "rise", "fall"] {
                self.written(
                    &format!("health.{key}"),
                    &["upstreams", name, "health", key],
                );
            }
        }
        if let Some(UpstreamTls {
            verify,
            sni,
            ca_file,
        }) = tls
        {
            // Both have defaults; the upstream with each value must write it.
            let label = if *verify {
                "tls_up.verify=true"
            } else {
                "tls_up.verify=false"
            };
            self.written(label, &["upstreams", name, "tls", "verify"]);
            let label = if sni == "host" {
                "tls_up.sni=host"
            } else {
                "tls_up.sni=name"
            };
            self.written(label, &["upstreams", name, "tls", "sni"]);
            self.see("tls_up.ca_file", ca_file.is_some());
        }
    }

    fn rules(&mut self, rules: &[Rule]) {
        for Rule { matcher, then } in rules {
            self.see("rule.match", *matcher != Match::default());
            self.see("rule.then", !then.is_empty());
            self.matcher(matcher);
            for a in then {
                self.action(a);
            }
        }
    }

    fn matcher(&mut self, m: &Match) {
        let Match {
            host,
            path,
            method,
            header,
            query,
            src_ip,
            var,
            bot,
            rate,
            asn,
            all,
            any,
            not,
        } = m;
        if let Some(h) = host {
            self.see("match.host", true);
            let label = match h {
                HostMatch::Exact(s) if s.starts_with('@') => "host.list",
                HostMatch::Exact(_) => "host.exact",
                HostMatch::Suffix { suffix: _ } => "host.suffix",
                HostMatch::Map { map: _ } => "host.map",
            };
            self.see(label, true);
        }
        if let Some(p) = path {
            self.see("match.path", true);
            let label = match p {
                PathMatch::Exact(_) => "path.exact",
                PathMatch::Prefix { prefix: _ } => "path.prefix",
                PathMatch::Regex { regex: _ } => "path.regex",
            };
            self.see(label, true);
        }
        if let Some(m) = method {
            self.see("match.method", true);
            let label = match m {
                OneOrMany::One(_) => "method.one",
                OneOrMany::Many(_) => "method.many",
            };
            self.see(label, true);
        }
        if let Some(HeaderMatch {
            name,
            exact,
            contains,
            contains_any,
            regex,
            present,
        }) = header
        {
            self.see("match.header", true);
            self.see("header.name", !name.is_empty());
            self.see("header.exact", exact.is_some());
            self.see("header.contains", contains.is_some());
            self.see("header.contains_any", contains_any.is_some());
            self.see("header.regex", regex.is_some());
            self.see("header.present=true", *present == Some(true));
            self.see("header.present=false", *present == Some(false));
        }
        if let Some(QueryMatch {
            param,
            exact,
            present,
        }) = query
        {
            self.see("match.query", true);
            self.see("query.param", !param.is_empty());
            self.see("query.exact", exact.is_some());
            self.see("query.present=true", *present == Some(true));
            self.see("query.present=false", *present == Some(false));
        }
        if let Some(ip) = src_ip {
            self.see("match.src_ip", true);
            let label = match ip {
                IpMatch::List(_) => "src_ip.list",
                IpMatch::Cidrs(_) => "src_ip.cidrs",
            };
            self.see(label, true);
        }
        if let Some(VarMatch { name, equals }) = var {
            self.see("match.var", true);
            self.see("var.name", !name.is_empty());
            self.see("var.equals", !equals.is_empty());
        }
        self.see("match.bot=true", *bot == Some(true));
        self.see("match.bot=false", *bot == Some(false));
        if let Some(RateMatch {
            table,
            counter,
            above,
        }) = rate
        {
            self.see("match.rate", true);
            self.see("rate.table", !table.is_empty());
            // A string in the schema; `anvil validate` refuses any other spelling.
            let kind = counter.split('[').next().unwrap_or(counter);
            self.see(&format!("rate.counter={kind}"), true);
            self.see("rate.above", *above > 0);
        }
        if let Some(AsnMatch { r#in, not_in }) = asn {
            self.see("match.asn", true);
            self.see("asn.in", r#in.is_some());
            self.see("asn.not_in", not_in.is_some());
        }
        if let Some(all) = all {
            self.see("match.all", !all.is_empty());
            all.iter().for_each(|m| self.matcher(m));
        }
        if let Some(any) = any {
            self.see("match.any", !any.is_empty());
            any.iter().for_each(|m| self.matcher(m));
        }
        if let Some(not) = not {
            self.see("match.not", true);
            self.matcher(not);
        }
    }

    fn action(&mut self, a: &Action) {
        let label = match a {
            Action::SetHeader { name: _, value: _ } => "action.set_header",
            Action::DelHeader(_) => "action.del_header",
            Action::SetVar { name: _, value: _ } => "action.set_var",
            Action::SetRealIp(_) => "action.set_real_ip",
            Action::Site(SiteTarget::Named(_)) => "action.site.named",
            Action::Site(SiteTarget::FromMap { from_map: _ }) => "action.site.from_map",
            Action::Proxy(_) => "action.proxy",
            Action::Redirect {
                status: _,
                location: _,
            } => "action.redirect",
            Action::Respond {
                status: _,
                content_type,
                body,
            } => {
                self.see("action.respond.content_type", content_type.is_some());
                self.see("action.respond.body", !body.is_empty());
                "action.respond"
            }
            Action::Deny(_) => "action.deny",
            Action::Track(_) => "action.track",
            Action::IncGpc { table: _, index: _ } => "action.inc_gpc",
            Action::Tarpit(TarpitAction { status, delay }) => {
                self.see("action.tarpit.status", status.is_some());
                self.see("action.tarpit.delay", delay.is_some());
                self.see(
                    "action.tarpit.defaults",
                    status.is_none() && delay.is_none(),
                );
                "action.tarpit"
            }
            Action::X402(X402Action { price }) => {
                self.see("action.x402.price", price.is_some());
                self.see("action.x402.default_price", price.is_none());
                "action.x402"
            }
            Action::Handler(_) => "action.handler",
            Action::ForwardAuth(ForwardAuthAction {
                upstream: _,
                uri: _,
                copy_request,
                copy_response,
                on_deny,
                timeout,
            }) => {
                self.see("action.forward_auth.copy_request", !copy_request.is_empty());
                self.see(
                    "action.forward_auth.copy_response",
                    !copy_response.is_empty(),
                );
                self.see("action.forward_auth.timeout", timeout.is_some());
                self.see(
                    match on_deny {
                        OnDeny::Respond => "action.forward_auth.on_deny=respond",
                        OnDeny::Redirect(_) => "action.forward_auth.on_deny=redirect",
                    },
                    true,
                );
                "action.forward_auth"
            }
        };
        self.see(label, true);
    }

    fn responses(&mut self, actions: &[ResponseAction]) {
        for a in actions {
            let label = match a {
                ResponseAction::SetHeader {
                    name: _,
                    value: _,
                    always,
                } => {
                    self.see("response.set_header.always", *always);
                    self.see("response.set_header.not_always", !*always);
                    "response.set_header"
                }
                ResponseAction::DelHeader(_) => "response.del_header",
                ResponseAction::ReplaceHeader {
                    name: _,
                    regex: _,
                    replace: _,
                } => "response.replace_header",
            };
            self.see(label, true);
        }
    }
}

/// Regression caught: an option is removed from the kitchen-sink example (or commented
/// out), or a schema field or variant is added without an example there.
#[test]
fn the_kitchen_sink_example_covers_every_option() {
    let src = std::fs::read_to_string(EXAMPLE).unwrap();
    let config = anvil_config::parse_str(&src, Path::new(EXAMPLE)).unwrap();
    let mut walk = Walk {
        seen: BTreeSet::new(),
        raw: toml::Value::Table(toml::from_str(&src).unwrap()),
    };
    walk.config(&config);
    let expected: BTreeSet<String> = EXPECTED.split_whitespace().map(String::from).collect();
    let missing: Vec<_> = expected.difference(&walk.seen).collect();
    let unlisted: Vec<_> = walk.seen.difference(&expected).collect();
    assert!(
        missing.is_empty() && unlisted.is_empty(),
        "examples/kitchen-sink/anvil.toml lacks: {missing:?}\nrecorded but not in EXPECTED: {unlisted:?}"
    );
}

/// Regression caught: the admin socket shares its directory with the certificate store or an
/// extra sandbox path, so a sandboxed `run` refuses to start on Linux. Checked here because
/// anvil itself checks it only where Landlock applies.
#[test]
fn the_kitchen_sink_admin_socket_has_a_directory_of_its_own() {
    let src = std::fs::read_to_string(EXAMPLE).unwrap();
    let config = anvil_config::parse_str(&src, Path::new(EXAMPLE)).unwrap();
    let socket = config.global.admin_socket.unwrap();
    let dir = socket.parent().unwrap();
    let sandbox = config.global.sandbox;
    let store = config.acme.unwrap().store;
    for path in std::iter::once(&store)
        .chain(&sandbox.extra_read)
        .chain(&sandbox.extra_read_write)
    {
        assert!(
            !path.starts_with(dir),
            "{} lies under the admin socket's directory {}",
            path.display(),
            dir.display()
        );
    }
}
