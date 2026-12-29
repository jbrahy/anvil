//! `anvil-pay run`: everything is read and made while one thread runs, then the sandbox,
//! and only then the runtime that serves.

use crate::chain::{Chain, ChainError};
use crate::config::Config;
use crate::confine;
use crate::engine::Engine;
use crate::eth::Domain;
use crate::journal::{Journal, State};
use crate::key::GasKey;
use crate::sender::now;
use crate::server::{self, Server};
use crate::status::{eth, providers};
use rustls::RootCertStore;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

/// A start that cannot work: the owner has to act, so the unit is not to start it again.
const CANNOT_RUN: u8 = 78;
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

fn open(path: &Path) -> Result<Opened, String> {
    let config = Config::load(path).map_err(|problems| problems.join("; "))?;
    let key = GasKey::read(&config.key_file)?;
    let roots = anvil_x402::system_roots();
    if roots.is_empty() {
        return Err("no trust root found for the providers' certificates".to_owned());
    }
    let user = &config.client_user;
    let client = nix::unistd::User::from_name(user)
        .map_err(|e| format!("client_user {user:?} cannot be looked up: {e}"))?
        .ok_or_else(|| format!("client_user {user:?}: no such user on this host"))?;
    #[allow(unused_mut)]
    let (mut journal, state) =
        Journal::open(&config.state_dir, key.address(), config.chain_id, now())?;
    #[cfg(debug_assertions)]
    crate::hooks::stop_at_write(&mut journal);
    let listener = server::bind(&config.socket)?;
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
    let cannot = |why: String| {
        eprintln!("anvil-pay: cannot run: {why}");
        ExitCode::from(CANNOT_RUN)
    };
    let opened = match open(path).and_then(|o| confine::confine(&o.config).map(|()| o)) {
        Ok(opened) => opened,
        Err(why) => return cannot(why),
    };
    #[cfg(debug_assertions)]
    crate::hooks::probe(&opened.config);
    // One thread: the work is waiting on the providers and the disk.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(e) => return cannot(e.to_string()),
    };
    let done = runtime.block_on(serve(opened));
    // Not for ever on a lookup that does not return.
    runtime.shutdown_timeout(Duration::from_secs(1));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => cannot(why),
    }
}

async fn serve(opened: Opened) -> Result<(), String> {
    let Opened {
        config,
        key,
        roots,
        client,
        journal,
        state,
        listener,
    } = opened;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?;
    let chain = Chain::new(&config.rpc, roots.clone())?;
    let wallet = key.address();
    let hosts: Vec<String> = config.rpc.iter().map(ToString::to_string).collect();
    let settings = Arc::new(Settings {
        rpc: config.rpc.clone(),
        roots,
        domain: config.domain(),
        wallet,
        low_gas: config.low_gas,
    });
    let (socket, state_dir) = (config.socket.clone(), config.state_dir.clone());
    let chain_id = config.chain_id;
    let engine = start(config, chain.clone(), key, journal, state);
    let server = Arc::new(Server::new(engine.clone(), state_dir, chain_id, client));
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
    server::serve(server, listener, stop(&mut term, fails)).await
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
