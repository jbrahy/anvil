//! Which handlers the server registers, and compiling a policy against their names.
//! `validate`, `explain`, startup and reload all compile through here, so they agree on
//! which handler names exist.

use anvil_config::{Diagnostic, LoadedConfig};
use anvil_handlers::{Builder, HandlerRegistry, MAX_IN_FLIGHT, TIME_LIMIT, builtin};
use anvil_policy::Policy;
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
pub(crate) fn compile_with(
    loaded: &LoadedConfig,
    build: &Builder,
) -> Result<(Policy, HandlerRegistry), Vec<Diagnostic>> {
    let registry = build(&loaded.config).map_err(|message| {
        vec![Diagnostic {
            file: loaded.config_path.clone(),
            line: None,
            message: format!("handlers: {message}"),
        }]
    })?;
    let policy = Policy::compile_with_handlers(loaded, &registry.names())?;
    Ok((policy, registry))
}
