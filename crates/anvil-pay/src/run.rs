//! `anvil-pay run`: everything is read and made while one thread runs, then the sandbox,
//! and only then the runtime that serves.

use crate::chain::{Chain, ChainError};
use crate::config::Config;
use crate::confine;
use crate::engine::{Engine, WALLET_AHEAD};
use crate::eth::Domain;
use crate::journal::{self, Journal, State};
use crate::key::GasKey;
use crate::sender::now;
use crate::server::{self, Server};
use crate::status::{eth, providers};
use rustls::RootCertStore;
use std::os::unix::net::UnixListener;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

/// A start that no restart can cure: the owner has to act, so the unit is not to start it
/// again.
const LASTING: u8 = 78;
/// One that may pass, a fault of the program among them: the unit starts it again.
const PASSING: u8 = 1;
/// How often chain, token and gas money are looked at; a failed look is repeated sooner.
const CHECK_EVERY: Duration = Duration::from_secs(3600);
const CHECK_AGAIN: Duration = Duration::from_secs(60);
/// A start that takes longer has each provider asked on its own, to say which one fails.
const SLOW_START: Duration = Duration::from_secs(5);

/// Everything a start needs before the sandbox.
struct Opened {
    config: Config,
    key: GasKey,
    roots: RootCertStore,
    client: u32,
    journal: Journal,
    state: State,
    listener: UnixListener,
}

/// Why `run` ends, and the exit code that says whether to try again.
struct Cannot {
    code: u8,
    why: String,
}

fn lasting(why: String) -> Cannot {
    Cannot { code: LASTING, why }
}

fn passing(why: impl ToString) -> Cannot {
    Cannot {
        code: PASSING,
        why: why.to_string(),
    }
}

fn open(path: &Path) -> Result<Opened, Cannot> {
    #[cfg(debug_assertions)]
    crate::hooks::panic_at_start();
    let config = Config::load(path).map_err(|problems| lasting(problems.join("; ")))?;
    let key = GasKey::read(&config.key_file).map_err(lasting)?;
    if confine::inside_state(&config, path).map_err(passing)? {
        let why = "the config file is inside state_dir: the helper may write there";
        return Err(lasting(why.to_owned()));
    }
    let roots = anvil_x402::system_roots();
    if roots.is_empty() {
        return Err(passing(
            "no trust root found for the providers' certificates",
        ));
    }
    let user = &config.client_user;
    let client = nix::unistd::User::from_name(user)
        .map_err(|e| passing(format!("client_user {user:?} cannot be looked up: {e}")))?
        .ok_or_else(|| lasting(format!("client_user {user:?}: no such user on this host")))?;
    #[allow(unused_mut)]
    let (mut journal, state) =
        Journal::open(&config.state_dir, key.address(), config.chain_id, now()).map_err(|why| {
            match journal::lasting(&why) {
                true => lasting(why),
                false => passing(why),
            }
        })?;
    #[cfg(debug_assertions)]
    crate::hooks::journal_faults(&mut journal);
    let listener = server::bind(&config.socket).map_err(passing)?;
    Ok(Opened {
        client: client.uid.as_raw(),
        config,
        key,
        roots,
        journal,
        state,
        listener,
    })
}

pub(crate) fn run(path: &Path) -> ExitCode {
    // A panic has said why itself. It is a fault that may not come again.
    let ran = catch_unwind(AssertUnwindSafe(|| start_and_serve(path)));
    match ran.unwrap_or_else(|_| Err(passing("stopped on a fault"))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(cannot) => {
            eprintln!("anvil-pay: cannot run: {}", cannot.why);
            ExitCode::from(cannot.code)
        }
    }
}

fn start_and_serve(path: &Path) -> Result<(), Cannot> {
    let opened = open(path)?;
    confine::confine(&opened.config).map_err(passing)?;
    #[cfg(debug_assertions)]
    crate::hooks::probe(&opened.config);
    // One thread: the work is waiting on the providers and the disk.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(passing)?;
    let done = runtime.block_on(serve(opened));
    // Not for ever on a lookup that does not return.
    runtime.shutdown_timeout(Duration::from_secs(1));
    done
}

async fn serve(opened: Opened) -> Result<(), Cannot> {
    let Opened {
        config,
        key,
        roots,
        client,
        journal,
        state,
        listener,
    } = opened;
    let mut term = signal(SignalKind::terminate()).map_err(passing)?;
    let listener = tokio::net::UnixListener::from_std(listener).map_err(passing)?;
    let chain = Chain::new(&config.rpc, roots.clone()).map_err(passing)?;
    let wallet = key.address();
    let hosts: Vec<String> = config.rpc.iter().map(ToString::to_string).collect();
    let settings = Arc::new(Settings {
        rpc: config.rpc.clone(),
        roots,
        domain: config.domain(),
        wallet,
        low_gas: config.low_gas,
    });
    let socket = config.socket.clone();
    let chain_id = config.chain_id;
    let engine = start(config, chain.clone(), key, journal, state);
    let server = Arc::new(Server::new(engine.clone(), chain_id, client));
    eprintln!(
        "anvil-pay: wallet {wallet}, providers {}, listening on {}",
        hosts.join(", "),
        socket.display()
    );
    let (failed, fails) = oneshot::channel();
    tokio::spawn(follow_start(
        engine,
        server.clone(),
        settings.clone(),
        failed,
    ));
    tokio::spawn(watch(chain, server.clone(), settings));
    let ended = server::serve(server, listener, stop(&mut term, fails)).await;
    // Another chain or token may be a node that is catching up, so that passes too.
    ended.map_err(|why| match why.contains(WALLET_AHEAD) {
        true => lasting(why),
        false => passing(why),
    })
}

fn start(config: Config, chain: Chain, key: GasKey, journal: Journal, state: State) -> Arc<Engine> {
    #[cfg(debug_assertions)]
    if let Some(timing) = crate::hooks::timing() {
        return Arc::new(Engine::with_timing(
            config, chain, key, journal, state, timing,
        ));
    }
    Arc::new(Engine::start(config, chain, key, journal, state))
}

/// SIGTERM, or a start that cannot work.
async fn stop(term: &mut Signal, fails: oneshot::Receiver<String>) -> Result<(), String> {
    tokio::select! {
        _ = term.recv() => Ok(()),
        Ok(why) = fails => Err(why),
    }
}

/// What the looks at the providers need of the config, which the engine takes.
struct Settings {
    rpc: Vec<crate::config::RpcUrl>,
    roots: RootCertStore,
    domain: Domain,
    wallet: crate::eth::Address,
    low_gas: u128,
}

impl Settings {
    /// Names each provider that does not answer as it should, by its host.
    async fn report(&self) {
        for (host, seen) in providers(&self.rpc, &self.roots, &self.domain, self.wallet).await {
            if let Err(why) = seen {
                eprintln!("anvil-pay: WARN provider {host}: {why}");
            }
        }
    }
}

async fn follow_start(
    engine: Arc<Engine>,
    server: Arc<Server>,
    settings: Arc<Settings>,
    failed: oneshot::Sender<String>,
) {
    let started = match timeout(SLOW_START, engine.started()).await {
        Ok(started) => started,
        Err(_) => {
            settings.report().await;
            engine.started().await
        }
    };
    match started {
        Ok(()) => {
            server.started.store(true, Ordering::Relaxed);
            eprintln!("anvil-pay: started");
        }
        Err(why) => {
            settings.report().await;
            let _ = failed.send(why);
        }
    }
}

/// At the start and every hour: chain and token, and the gas money.
async fn watch(chain: Chain, server: Arc<Server>, settings: Arc<Settings>) {
    #[allow(unused_mut)]
    let (mut every, mut again) = (CHECK_EVERY, CHECK_AGAIN);
    #[cfg(debug_assertions)]
    if let Some(short) = crate::hooks::check_every() {
        (every, again) = (short, short);
    }
    loop {
        let right = match chain.check(&settings.domain).await {
            Ok(()) => true,
            Err(e @ (ChainError::WrongChain | ChainError::WrongToken)) => {
                // Refused before anything else is done about it.
                server.wrong_chain.store(true, Ordering::Relaxed);
                eprintln!(
                    "anvil-pay: ERROR the providers name another chain or token ({e}): new \
                     payments are refused until they agree again"
                );
                settings.report().await;
                false
            }
            // Too few answer: that says nothing, and nothing is collected without them.
            Err(_) => false,
        };
        if right && server.wrong_chain.swap(false, Ordering::Relaxed) {
            eprintln!("anvil-pay: the providers agree again, payments are taken");
        }
        let view = chain.view(settings.wallet).await;
        if let Ok(view) = &view
            && view.balance < settings.low_gas
        {
            eprintln!(
                "anvil-pay: WARN low gas: {} holds {} ETH, below {} ETH",
                settings.wallet,
                eth(view.balance),
                eth(settings.low_gas)
            );
        }
        let well = right && view.is_ok();
        sleep(if well { every } else { again }).await;
    }
}
