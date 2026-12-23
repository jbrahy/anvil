//! Which handlers the server registers, and compiling a policy against their names.
//! `validate`, `explain`, startup and reload all compile through here, so they agree on
//! which handler names exist.

use anvil_config::schema::Action;
use anvil_config::{Config, Diagnostic, LoadedConfig};
use anvil_handlers::{Builder, HandlerRegistry, MAX_IN_FLIGHT, TIME_LIMIT, builtin};
use anvil_policy::Policy;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

/// The handlers of a server, and the bounds on calling them. Anything but the default is
/// for tests.
#[doc(hidden)]
pub struct HandlerSetup {
    /// Builds each config snapshot's registry.
    pub build: Builder,
    pub max_in_flight: usize,
    pub time_limit: Duration,
}

impl Default for HandlerSetup {
    fn default() -> HandlerSetup {
        HandlerSetup {
            build: Arc::new(builtin),
            max_in_flight: MAX_IN_FLIGHT,
            time_limit: TIME_LIMIT,
        }
    }
}

/// `Policy::compile` against the built-in handlers `loaded` configures: what `anvil run`
/// serves, so what `validate` and `explain` check.
pub fn compile_policy(loaded: &LoadedConfig) -> Result<Policy, Vec<Diagnostic>> {
    compile_with(loaded, &HandlerSetup::default().build).map(|(policy, _)| policy)
}

/// The registry `build` makes of `loaded`, and the policy compiled against its names.
/// When the registry cannot be built, the config's other problems are reported with it.
/// A site's `access_log` is refused here, with every other problem, until its file is
/// written ([`access_log_refusals`]).
pub(crate) fn compile_with(
    loaded: &LoadedConfig,
    build: &Builder,
) -> Result<(Policy, HandlerRegistry), Vec<Diagnostic>> {
    let mut refused = access_log_refusals(loaded);
    let registry = match build(&loaded.config) {
        Ok(registry) => registry,
        Err(message) => {
            let mut diagnostics = vec![Diagnostic {
                file: loaded.config_path.clone(),
                line: None,
                message: format!("handlers: {message}"),
            }];
            diagnostics.append(&mut refused);
            // Which names would exist is unknown: each one the config uses is taken as
            // known, so only its other problems are added.
            let used = used_names(&loaded.config);
            if let Err(rest) = Policy::compile_with_handlers(loaded, &used) {
                diagnostics.extend(rest);
            }
            return Err(diagnostics);
        }
    };
    match Policy::compile_with_handlers(loaded, &registry.names()) {
        Ok(policy) if refused.is_empty() => Ok((policy, registry)),
        Ok(_) => Err(refused),
        Err(rest) => {
            refused.extend(rest);
            Err(refused)
        }
    }
}

/// One refusal for each site that sets `access_log`, in the shape of a compile error. The
/// key parses and its paths are checked, but nothing writes a site's file yet: accepting
/// it would send the site's lines to stdout without a word. It is refused here because
/// `validate`, `explain`, `run` and a config reload all compile through [`compile_with`].
/// Removed by the change that routes lines to site files.
fn access_log_refusals(loaded: &LoadedConfig) -> Vec<Diagnostic> {
    let sites = loaded.config.sites.iter();
    sites
        .filter(|(_, site)| site.access_log.is_some())
        .map(|(name, _)| Diagnostic {
            file: loaded.config_path.clone(),
            line: None,
            message: format!(
                "site {name:?}: access_log is not available in this build: per-site log \
                 files are not written yet, so this site's lines would still go to stdout; \
                 remove the key"
            ),
        })
        .collect()
}

/// Every name a `handler` action of `config` uses.
fn used_names(config: &Config) -> BTreeSet<String> {
    let sites = config.sites.values().flat_map(|s| &s.rules);
    let listeners = config.listeners.iter().flat_map(|l| &l.rules);
    sites
        .chain(listeners)
        .flat_map(|rule| &rule.then)
        .filter_map(|action| match action {
            Action::Handler(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn loaded(src: &str) -> LoadedConfig {
        LoadedConfig {
            config: anvil_config::parse_str(src, "t.toml".as_ref()).unwrap(),
            config_path: PathBuf::from("t.toml"),
            data: Default::default(),
        }
    }

    fn failing() -> Builder {
        Arc::new(|_| Err("cannot build".to_owned()))
    }

    /// Regression: a handler registry that cannot be built hides every other problem of
    /// the config, or reports each handler it would have held as unknown too.
    #[test]
    fn a_registry_error_keeps_the_other_diagnostics() {
        let config = loaded(
            "[sites.s]\nupstream = \"nowhere\"\n[[sites.s.rules]]\n\
             then = [{ handler = \"in_site\" }]\n[[listeners]]\nname = \"l\"\n\
             bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nmatch = { path = \"/h\" }\n\
             then = [{ handler = \"in_listener\" }]\n[[listeners.rules]]\n\
             then = [{ site = \"s\" }]\n",
        );
        let Err(diagnostics) = compile_with(&config, &failing()) else {
            panic!("compiled without its handlers");
        };
        let text: Vec<String> = diagnostics.iter().map(ToString::to_string).collect();
        assert_eq!(text.len(), 2, "{text:?}");
        assert!(text[0].contains("handlers: cannot build"), "{text:?}");
        assert!(text[1].contains("unknown upstream \"nowhere\""), "{text:?}");
    }

    /// Regression: a config that is otherwise good compiles although its registry failed.
    #[test]
    fn a_registry_error_alone_fails_the_compile() {
        let config = loaded("[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n");
        let Err(diagnostics) = compile_with(&config, &failing()) else {
            panic!("compiled without its handlers");
        };
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    }

    /// The four forms `[sites.<name>] access_log` can take.
    const ACCESS_LOG_FORMS: [&str; 4] = [
        r#"{ file = "/var/log/anvil/b.log", skip = [{ path_prefix = "/healthz" }] }"#,
        r#"{ file = "/var/log/anvil/b.log" }"#,
        r#"{ skip = [{ path_prefix = "/healthz" }] }"#,
        "{}",
    ];

    /// How many of `diagnostics` are the refusal of `site`'s `access_log`, whole and in
    /// the shape of every other compile error (the config file, no line).
    fn refusals(diagnostics: &[Diagnostic], site: &str) -> usize {
        let message = format!(
            "site {site:?}: access_log is not available in this build: per-site log files \
             are not written yet, so this site's lines would still go to stdout; remove the key"
        );
        diagnostics
            .iter()
            .filter(|d| d.message == message)
            .inspect(|d| {
                assert_eq!(d.file, PathBuf::from("t.toml"), "{d:?}");
                assert_eq!(d.line, None, "{d:?}");
            })
            .count()
    }

    /// Regression caught: a config that sets `[sites.<name>] access_log` compiles while
    /// nothing writes the file yet, so the site's lines would go to stdout with no word to
    /// the operator. The key is refused in every form, once per site that sets it, by the
    /// compile `validate`, `explain`, `run` and a config reload share; the task that
    /// routes lines to site files removes the refusal and these tests.
    #[test]
    fn access_log_is_refused_until_site_files_are_written() {
        for value in ACCESS_LOG_FORMS {
            let config = loaded(&format!(
                "[sites.a]\n[sites.b]\naccess_log = {value}\n[sites.c]\naccess_log = {value}\n\
                 [[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n"
            ));
            let Err(diagnostics) = compile_policy(&config) else {
                panic!("{value}: compiled");
            };
            assert_eq!(refusals(&diagnostics, "b"), 1, "{value}: {diagnostics:?}");
            assert_eq!(refusals(&diagnostics, "c"), 1, "{value}: {diagnostics:?}");
            // A site without the key is not refused for it.
            assert!(
                diagnostics
                    .iter()
                    .all(|d| !d.message.starts_with("site \"a\"")),
                "{value}: {diagnostics:?}"
            );
        }
        let config = loaded("[sites.a]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n");
        assert!(compile_policy(&config).is_ok());
    }

    /// Regression: the refusal of `access_log` is lost, or hides the config's other
    /// problems, when the policy does not compile or the handler registry cannot be built.
    #[test]
    fn the_access_log_refusal_comes_with_the_other_diagnostics() {
        let config = loaded(
            "[sites.b]\nupstream = \"nowhere\"\naccess_log = {}\n\
             [[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n",
        );
        for build in [HandlerSetup::default().build, failing()] {
            let Err(diagnostics) = compile_with(&config, &build) else {
                panic!("compiled");
            };
            let text: Vec<String> = diagnostics.iter().map(ToString::to_string).collect();
            assert_eq!(refusals(&diagnostics, "b"), 1, "{text:?}");
            assert!(
                text.iter()
                    .any(|t| t.contains("unknown upstream \"nowhere\"")),
                "{text:?}"
            );
        }
        // With the registry failing: its own error, the refusal and the unknown upstream.
        let Err(diagnostics) = compile_with(&config, &failing()) else {
            panic!("compiled");
        };
        assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
        assert!(diagnostics[0].message.contains("handlers: cannot build"));
    }
}
