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
pub(crate) fn compile_with(
    loaded: &LoadedConfig,
    build: &Builder,
) -> Result<(Policy, HandlerRegistry), Vec<Diagnostic>> {
    let registry = match build(&loaded.config) {
        Ok(registry) => registry,
        Err(message) => {
            let mut diagnostics = vec![Diagnostic {
                file: loaded.config_path.clone(),
                line: None,
                message: format!("handlers: {message}"),
            }];
            // Which names would exist is unknown: each one the config uses is taken as
            // known, so only its other problems are added.
            let used = used_names(&loaded.config);
            if let Err(rest) = Policy::compile_with_handlers(loaded, &used) {
                diagnostics.extend(rest);
            }
            return Err(diagnostics);
        }
    };
    let policy = Policy::compile_with_handlers(loaded, &registry.names())?;
    Ok((policy, registry))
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
}
