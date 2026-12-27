//! The admin API on a Unix socket, and the client side of `anvil admin`.
//!
//! One connection is one request and one response, each one line of JSON. Every limit is
//! fixed: the request line, the time to send it and take the answer, and the connections
//! served at once.
//!
//! Nothing here puts a stick table key, a credential or key material in a response or a
//! log line, and no error text repeats what a client sent. `show-peers` answers with node
//! names and numbers only: no key, no peer address, no file path. A map or list entry reaches a
//! response only inside the diagnostics of a `reload` or `reload-map` that failed to
//! compile it (`bad map key ...`), the same text `anvil validate` and a SIGHUP reload
//! print: the operator's own config, never a client's data.

use crate::access_log::{AccessLog, rfc3339_millis};
use crate::runtime::{DataKind, MapError, ReloadHandle};
use crate::server::spawn_conn;
use crate::site_log::{REOPEN_WAIT, SHUTDOWN_MARGIN};
use anvil_acme::scheduler::Activity;
use anvil_peers::{LinkState, PeerStatus};
use anvil_policy::DataFile;
use anvil_proxy::{AdminState, UnknownServer};
use anvil_stick::{SharedStats, TableStats};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, renameat};
use nix::sys::stat::{FchmodatFlags, Mode, SFlag, fchmodat, fstatat};
use nix::unistd::{Gid, fchownat, geteuid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

/// The socket's name in the private directory it is made in.
const MADE: &str = "s";
/// Where `anvil admin` connects without `--socket`.
pub const DEFAULT_ADMIN_SOCKET: &str = "/run/anvil/admin.sock";
/// Most bytes of a request line, the newline excluded.
const MAX_REQUEST: usize = 64 * 1024;
/// Connections served at once; one more is closed unanswered.
const MAX_CONNECTIONS: usize = 64;
/// How long a client has to send its request, and again to take the response.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long startup waits to learn whether a socket already at the path is served.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause after a failed accept (for example out of file descriptors).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// How long `anvil admin` waits for the server.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);
/// Most bytes of a response `anvil admin` reads.
const MAX_RESPONSE: u64 = 64 * 1024 * 1024;

/// One request: the command and its fields.
#[derive(Serialize, Deserialize)]
pub struct AdminRequest {
    pub cmd: String,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

impl fmt::Debug for AdminRequest {
    /// Shows how many fields there are, never what a client sent.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminRequest")
            .field("fields", &self.fields.len())
            .finish_non_exhaustive()
    }
}

/// One response: `{"ok": true, ...}` or `{"ok": false, "error": "..."}`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AdminResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten)]
    pub body: Map<String, Value>,
}

impl AdminResponse {
    /// A success carrying the fields of `body`, which serializes as a JSON object.
    fn success(body: &impl Serialize) -> AdminResponse {
        match serde_json::to_value(body) {
            Ok(Value::Object(body)) => AdminResponse {
                ok: true,
                error: None,
                body,
            },
            _ => AdminResponse::failure("the response could not be built"),
        }
    }

    fn failure(error: impl Into<String>) -> AdminResponse {
        AdminResponse {
            ok: false,
            error: Some(error.into()),
            body: Map::new(),
        }
    }

    /// A failure with the diagnostics that explain it.
    fn failure_with(error: &str, diagnostics: &[String]) -> AdminResponse {
        let mut response = AdminResponse::failure(error);
        response
            .body
            .insert("diagnostics".to_string(), Value::from(diagnostics.to_vec()));
        response
    }
}

/// What every connection reads and writes.
struct Context {
    handle: ReloadHandle,
    log: AccessLog,
}

/// Creates the admin socket at `socket_path` (mode 600, or 660 and owned by `group`) and
/// returns the future that serves it until dropped. The socket is made in a private
/// directory and renamed into place, so it is never reachable with a looser mode. A stale
/// socket at the path is replaced; a served one, or anything that is not a socket, is an
/// error. The socket file is left behind on exit (another process may own the path by
/// then). The socket's directory must belong to this user or root and be writable by no
/// one else, and nothing above it may let another user move it. State-changing commands
/// are logged to `log`. Needs a tokio runtime.
pub async fn admin_listen(
    socket_path: &Path,
    group: Option<&str>,
    handle: ReloadHandle,
    log: AccessLog,
) -> io::Result<impl Future<Output = io::Result<()>> + use<>> {
    let listener = stage(socket_path, group, false)
        .and_then(Staged::place)
        .map_err(|e| {
            let path = socket_path.display();
            io::Error::new(e.kind(), format!("admin socket {path}: {e}"))
        })?;
    Ok(admin_serve(listener, handle, log))
}

/// The future that serves the admin API on `listener` until dropped.
pub(crate) fn admin_serve(
    listener: UnixListener,
    handle: ReloadHandle,
    log: AccessLog,
) -> impl Future<Output = io::Result<()>> + use<> {
    accept(listener, Arc::new(Context { handle, log }))
}

/// An admin socket made, with its group and mode, but not yet at its path. Made without an
/// async runtime (before capabilities are dropped: giving it to `admin_group` may need one);
/// `place` needs one.
pub(crate) struct Staged {
    listener: std::os::unix::net::UnixListener,
    /// Removed when dropped, with whatever is left in it.
    _private: tempfile::TempDir,
    held: std::fs::File,
    directory: std::fs::File,
    name: std::ffi::OsString,
}

impl Staged {
    /// Moves the socket to its path (replacing what is there) and returns it. Needs a tokio
    /// runtime.
    pub(crate) fn place(self) -> io::Result<UnixListener> {
        self.listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(self.listener)?;
        // Between the two held directories, so neither is looked up again.
        renameat(&self.held, MADE, &self.directory, self.name.as_os_str())?;
        Ok(listener)
    }
}

/// Everything that can fail in making the admin socket at `path`, short of putting it
/// there: the directory checks, the bind in a private directory, the group and mode.
/// `takeover`: the socket at the path belongs to the anvil this one is taking over from,
/// so that it is served is expected; anything there that is not a socket is still
/// refused. Needs no async runtime and starts no thread.
pub(crate) fn stage(path: &Path, group: Option<&str>, takeover: bool) -> io::Result<Staged> {
    let gid = group
        .map(anvil_policy::group_id)
        .transpose()
        .map_err(io::Error::other)?;
    let (Some(parent), Some(name)) = (
        path.parent().filter(|_| path.is_absolute()),
        path.file_name(),
    ) else {
        return Err(io::Error::other("is not an absolute path to a file"));
    };
    let directory = check_directory(parent, geteuid().as_raw())?;
    if takeover {
        only_a_socket(path)?;
    } else {
        check_existing(path)?;
    }
    // Removed when dropped, with whatever a failure left in it.
    let private = tempfile::Builder::new()
        .prefix(".a")
        .rand_bytes(6)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let held = open_directory(private.path(), false)?;
    let listener = std::os::unix::net::UnixListener::bind(private.path().join(MADE))?;
    set_access(&held, gid)?;
    Ok(Staged {
        listener,
        _private: private,
        held,
        directory,
        name: name.to_owned(),
    })
}

/// Ok when `path` is free or holds a socket (a link to one is not).
fn only_a_socket(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the path exists and is not a socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Why the owner of a directory (or link) with `mode` leaves someone other than `euid` and
/// root in control of the socket. `above`: it is not the directory of the socket itself,
/// where the sticky bit keeps others from moving entries that are not theirs. In the
/// socket's own directory it does not: they could create the path before anvil does.
fn others_control(owner: u32, mode: u32, euid: u32, above: bool) -> Option<&'static str> {
    if owner != euid && owner != 0 {
        Some("owned by another user")
    } else if mode & 0o022 != 0 && !(above && mode & 0o1000 != 0) {
        Some("writable by group or others")
    } else {
        None
    }
}

/// Opens the socket's directory `parent`, refusing it unless only `euid` and root can
/// change it, every directory above it, and every link on the way. POSIX modes only: ACLs
/// are not read.
fn check_directory(parent: &Path, euid: u32) -> io::Result<std::fs::File> {
    let judge = |path: &Path, owner: u32, mode: u32, above: bool| match others_control(
        owner, mode, euid, above,
    ) {
        Some(why) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is {why}", path.display()),
        )),
        None => Ok(()),
    };
    // The directory that is opened is the one judged, and the one renamed into.
    let held = open_directory(parent, true)?;
    let meta = held.metadata()?;
    judge(parent, meta.uid(), meta.mode(), false)?;
    // As written: whoever owns a link can point it elsewhere.
    for path in parent.ancestors() {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            judge(path, meta.uid(), 0, true)?;
        }
    }
    // As resolved: whoever controls a directory above can move this one aside.
    for path in std::fs::canonicalize(parent)?.ancestors().skip(1) {
        let meta = std::fs::metadata(path)?;
        judge(path, meta.uid(), meta.mode(), true)?;
    }
    Ok(held)
}

/// A handle on a directory; `follow` allows `path` itself to be a link to one.
fn open_directory(path: &Path, follow: bool) -> io::Result<std::fs::File> {
    let mut flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    if !follow {
        flags |= OFlag::O_NOFOLLOW;
    }
    Ok(open(path, flags, Mode::empty())?.into())
}

/// Gives the socket just bound in `private` its group and mode, naming it relative to that
/// handle and never through a link.
fn set_access(private: &std::fs::File, gid: Option<u32>) -> io::Result<()> {
    require_socket(private)?;
    apply_access(private, gid)
}

/// Ok when what stands where the socket was bound is a socket (a link to one is not).
fn require_socket(private: &std::fs::File) -> io::Result<()> {
    let found = fstatat(private, MADE, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    if SFlag::from_bits_truncate(found.st_mode) & SFlag::S_IFMT != SFlag::S_IFSOCK {
        return Err(io::Error::other("what was bound is not a socket"));
    }
    Ok(())
}

/// The changes of `set_access`, which do not follow a link even without its check.
fn apply_access(private: &std::fs::File, gid: Option<u32>) -> io::Result<()> {
    if let Some(gid) = gid {
        let gid = Some(Gid::from_raw(gid));
        fchownat(private, MADE, None, gid, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|e| {
            let e = io::Error::from(e);
            io::Error::new(e.kind(), format!("cannot give it to the group: {e}"))
        })?;
    }
    let mut mode = Mode::S_IRUSR | Mode::S_IWUSR;
    if gid.is_some() {
        mode |= Mode::S_IRGRP | Mode::S_IWGRP;
    }
    match fchmodat(private, MADE, mode, FchmodatFlags::NoFollowSymlink) {
        // Some Linux systems (no /proc, an old libc) cannot chmod without following: only
        // a socket, in a directory only this user can change, is then followed.
        Err(e) if e == Errno::EOPNOTSUPP || e == Errno::ENOTSUP => {
            require_socket(private)?;
            fchmodat(private, MADE, mode, FchmodatFlags::FollowSymlink)?;
        }
        other => other?,
    }
    Ok(())
}

/// Ok when `path` is free or holds a socket nothing serves. Blocks up to `PROBE_TIMEOUT`.
fn check_existing(path: &Path) -> io::Result<()> {
    use rustix::io::Errno as E;
    // Not following links: a symlink is not a socket.
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the path exists and is not a socket",
        ));
    }
    let address = rustix::net::SocketAddrUnix::new(path)?;
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    loop {
        // Non-blocking: a server whose backlog is full is asked again until the deadline.
        let probe = crate::server::new_socket(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
        )?;
        match rustix::net::connect(&probe, &address) {
            Ok(()) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process is listening on it",
                ));
            }
            Err(E::CONNREFUSED | E::NOENT) => return Ok(()),
            Err(E::AGAIN | E::INPROGRESS) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(E::AGAIN | E::INPROGRESS) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process holds it and does not answer",
                ));
            }
            Err(e) => {
                let e = io::Error::from(e);
                return Err(io::Error::new(
                    e.kind(),
                    format!("cannot tell whether another process is listening on it: {e}"),
                ));
            }
        }
    }
}

async fn accept(listener: UnixListener, context: Arc<Context>) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("anvil: accept on the admin socket: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // Over the cap: close at once. Admin connections are not admitted through the
        // capacity check and not counted as held sockets: their descriptors, at most
        // MAX_CONNECTIONS of them, fall in the descriptor reserve.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let context = context.clone();
        spawn_conn(async move {
            let _permit = permit;
            serve_one(&context, stream).await;
        });
    }
}

/// Reads one line, answers it with one line and closes. `upgrade-handoff` goes on with
/// the handoff protocol on the same connection instead.
async fn serve_one(context: &Context, stream: UnixStream) {
    let peer = stream.peer_cred().ok().map(|c| c.uid());
    let (read, mut write) = stream.into_split();
    // One byte past the bound for the newline.
    let mut read = BufReader::new(read.take(MAX_REQUEST as u64 + 1));
    let mut line = Vec::new();
    let response = match tokio::time::timeout(IO_TIMEOUT, read.read_until(b'\n', &mut line)).await {
        Err(_) => AdminResponse::failure("timed out reading the request"),
        Ok(Err(_)) => return,
        Ok(Ok(_)) => match line.strip_suffix(b"\n") {
            // A parser's message can quote the input, so it is not passed on.
            Some(request) => match serde_json::from_slice::<AdminRequest>(request) {
                Ok(request) if request.cmd == "upgrade-handoff" => {
                    let leftover = !read.buffer().is_empty();
                    let Ok(stream) = read.into_inner().into_inner().reunite(write) else {
                        return;
                    };
                    let (handle, log) = (&context.handle, &context.log);
                    crate::upgrade::serve_handoff(handle, log, stream, &request, peer, leftover)
                        .await;
                    return;
                }
                Ok(request) => dispatch(context, &request).await,
                Err(_) => {
                    AdminResponse::failure("the request is not a JSON object with a string \"cmd\"")
                }
            },
            None if line.len() > MAX_REQUEST => {
                AdminResponse::failure(format!("the request line is over {MAX_REQUEST} bytes"))
            }
            // Never acted on: the client may have stopped half way.
            None => AdminResponse::failure("the request line has no newline"),
        },
    };
    let Ok(mut out) = serde_json::to_vec(&response) else {
        return;
    };
    out.push(b'\n');
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        write.write_all(&out).await?;
        write.shutdown().await
    })
    .await;
}

async fn dispatch(context: &Context, request: &AdminRequest) -> AdminResponse {
    let handle = &context.handle;
    match request.cmd.as_str() {
        "show-config" => show(request, "show-config", || show_config(handle)),
        "show-certs" => show(request, "show-certs", || show_certs(handle)),
        "show-maps" => show(request, "show-maps", || show_maps(handle)),
        "show-stick" => show(request, "show-stick", || show_stick(handle)),
        "show-server" => show(request, "show-server", || show_server(handle)),
        "show-capacity" => show(request, "show-capacity", || show_capacity(handle)),
        "show-upstreams" => show(request, "show-upstreams", || show_upstreams(handle)),
        "show-peers" => show(request, "show-peers", || show_peers(handle)),
        "reload" => reload(context, request).await,
        "reload-map" => reload_map(context, request).await,
        "renew-cert" => renew_cert(context, request).await,
        "set-server" => set_server(context, request),
        "drain" => drain(context, request).await,
        "reopen-logs" => reopen_logs(context, request).await,
        _ => AdminResponse::failure("unknown command"),
    }
}

/// A read-only command: it takes no fields and is not logged.
fn show(
    request: &AdminRequest,
    name: &'static str,
    run: impl FnOnce() -> AdminResponse,
) -> AdminResponse {
    if request.fields.is_empty() {
        run()
    } else {
        AdminResponse::failure(format!("{name} takes no fields"))
    }
}

/// The only field of `request` when it is `name` with a string value.
fn only_field<'a>(request: &'a AdminRequest, name: &str) -> Option<&'a str> {
    match request.fields.iter().next() {
        Some((k, Value::String(v))) if request.fields.len() == 1 && k == name => Some(v),
        _ => None,
    }
}

/// `reload`: the reload SIGHUP runs, listeners included. Its line carries the number of
/// diagnostics.
async fn reload(context: &Context, request: &AdminRequest) -> AdminResponse {
    let (response, diagnostics) = if !request.fields.is_empty() {
        (AdminResponse::failure("reload takes no fields"), 0)
    } else {
        match context.handle.reload().await {
            Ok(outcome) => (AdminResponse::success(&outcome), outcome.diagnostics.len()),
            Err(errors) => (
                AdminResponse::failure_with("reload failed, keeping the running config", &errors),
                errors.len(),
            ),
        }
    };
    context.log.admin_reload(response.ok, diagnostics);
    response
}

/// `reload-map` with `map` or `list` naming one: that file is read again and swapped in.
async fn reload_map(context: &Context, request: &AdminRequest) -> AdminResponse {
    let target = only_field(request, "map")
        .map(|n| (DataKind::Map, n))
        .or_else(|| only_field(request, "list").map(|n| (DataKind::List, n)));
    let response = match target {
        None => AdminResponse::failure("reload-map takes one field, map or list, naming one"),
        Some((kind, name)) => match context.handle.reload_map(kind, name.to_owned()).await {
            Ok((entries, diagnostics)) => AdminResponse::success(
                &serde_json::json!({ "entries": entries, "diagnostics": diagnostics }),
            ),
            Err(MapError::Unknown) if kind == DataKind::Map => {
                AdminResponse::failure("unknown map")
            }
            Err(MapError::Unknown) => AdminResponse::failure("unknown list"),
            Err(MapError::Failed(d)) => {
                AdminResponse::failure_with("reload-map failed, keeping the running data", &d)
            }
        },
    };
    context.log.admin("reload-map", response.ok);
    response
}

/// How long `renew-cert` waits to see its attempt start.
const RENEW_WAIT: Duration = Duration::from_secs(5);

/// `renew-cert` with `name`, a certificate as `show-certs` names it: an attempt now,
/// within the order limits and backoff. Answers once the attempt has started, or after
/// `RENEW_WAIT` with `started: false` when they hold it back (it starts once they allow).
async fn renew_cert(context: &Context, request: &AdminRequest) -> AdminResponse {
    let handle = &context.handle;
    let response = match only_field(request, "name") {
        None => AdminResponse::failure("renew-cert takes one field, name, a certificate"),
        Some(name) => {
            let asked = OffsetDateTime::now_utc();
            match handle.renew(name) {
                Err(why) => AdminResponse::failure(why),
                Ok(()) => {
                    let started = async {
                        loop {
                            let a = handle.acme_activity().get(name).copied();
                            if a.is_some_and(|a| {
                                a.in_flight || a.last_attempt.is_some_and(|t| t >= asked)
                            }) {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    };
                    let started = tokio::time::timeout(RENEW_WAIT, started).await.is_ok();
                    AdminResponse::success(&serde_json::json!({ "started": started }))
                }
            }
        }
    };
    context.log.admin("renew-cert", response.ok);
    response
}

/// `set-server` with `upstream`, `addr` (the server as written in the config) and
/// `state` (`up`, `down` or `drain`). Takes effect from the next request.
fn set_server(context: &Context, request: &AdminRequest) -> AdminResponse {
    let field = |name| match request.fields.get(name) {
        Some(Value::String(v)) => Some(v.as_str()),
        _ => None,
    };
    let response = match (field("upstream"), field("addr"), field("state")) {
        (Some(upstream), Some(addr), Some(state)) if request.fields.len() == 3 => {
            let state = [AdminState::Up, AdminState::Down, AdminState::Drain]
                .into_iter()
                .find(|s| admin_state_name(*s) == state);
            match state {
                None => AdminResponse::failure("state must be up, down or drain"),
                Some(state) => {
                    let runtime = context.handle.runtime().load_full();
                    match runtime.upstreams.set_admin_state(upstream, addr, state) {
                        Ok(()) => AdminResponse::success(&serde_json::json!({})),
                        Err(UnknownServer::Upstream) => AdminResponse::failure("unknown upstream"),
                        Err(UnknownServer::Address) => AdminResponse::failure("unknown server"),
                    }
                }
            }
        }
        _ => AdminResponse::failure("set-server takes three fields: upstream, addr and state"),
    };
    context.log.admin("set-server", response.ok);
    response
}

fn admin_state_name(state: AdminState) -> &'static str {
    match state {
        AdminState::Up => "up",
        AdminState::Down => "down",
        AdminState::Drain => "drain",
    }
}

/// `drain`: starts the process drain and answers once the listening sockets are closed.
/// The drain then runs on its own for up to `drain_cap`; `show-config` says when it has
/// ended. The process and this socket stay.
async fn drain(context: &Context, request: &AdminRequest) -> AdminResponse {
    let response = if request.fields.is_empty() {
        let handle = context.handle.clone();
        if handle.begin_drain() {
            let cap = handle.limits().drain_cap.0;
            spawn_conn(async move { handle.graceful_drain(cap).await });
        }
        context.handle.listeners_closed().await;
        AdminResponse::success(&serde_json::json!({}))
    } else {
        AdminResponse::failure("drain takes no fields")
    };
    context.log.admin("drain", response.ok);
    response
}

/// `reopen-logs`: every site log file is opened again, for after logrotate renamed it.
/// The answer has one entry per file, in name order: `reopened`, `failed` (the file at
/// the path was refused and the writer keeps the one it had) or `pending` (the writer is
/// stuck in a write or an open), each with the file's two counters. Anything but all
/// `reopened` is `ok: false`. Unlike `reload` it is not refused during a drain: a
/// draining process still writes lines, and logrotate still rotates.
async fn reopen_logs(context: &Context, request: &AdminRequest) -> AdminResponse {
    let response = reopen_logs_within(&context.handle, request, REOPEN_WAIT).await;
    context.log.admin("reopen-logs", response.ok);
    response
}

/// `reopen_logs` with its two waits, each at most `wait`: first for a reload in progress
/// (when it has not ended by then, nothing is reopened), then for the writers. Nothing
/// here opens a file or touches the disk: each writer opens its own file on its own
/// thread, so a disk that hangs can hold neither this answer nor the reload lock past
/// `wait`. Should the blocking pool have no thread to wait on, the answer comes
/// [`SHUTDOWN_MARGIN`] later and says what each writer has done by then.
async fn reopen_logs_within(
    handle: &ReloadHandle,
    request: &AdminRequest,
    wait: Duration,
) -> AdminResponse {
    if !request.fields.is_empty() {
        return AdminResponse::failure("reopen-logs takes no fields");
    }
    // No reload changes which files there are while they are asked and waited for.
    let Ok(_no_reload) = tokio::time::timeout(wait, handle.reload_lock()).await else {
        return AdminResponse::failure("a reload is in progress; log files were not reopened");
    };
    // Asked here, not on the blocking pool: the request reaches every writer even when
    // no thread is free to wait for the answers.
    let asked = handle.site_logs().ask_reopen();
    let files = if asked.is_empty() {
        Vec::new()
    } else {
        let until = std::time::Instant::now() + wait;
        let waiting = {
            let asked = asked.clone();
            tokio::task::spawn_blocking(move || asked.wait(until))
        };
        match tokio::time::timeout(wait.saturating_add(SHUTDOWN_MARGIN), waiting).await {
            Ok(Ok(files)) => files,
            Ok(Err(_)) | Err(_) => asked.so_far(),
        }
    };
    let not_reopened = files.iter().filter(|f| f.result != "reopened").count();
    let all = files.len();
    let mut response = AdminResponse::success(&serde_json::json!({ "files": files }));
    if response.ok && not_reopened > 0 {
        response.ok = false;
        response.error = Some(format!(
            "{not_reopened} of {all} log files were not reopened"
        ));
    }
    response
}

#[derive(Serialize)]
struct ConfigReport {
    config: String,
    loaded_at: String,
    listeners: usize,
    sites: usize,
    upstreams: usize,
    maps: usize,
    map_entries: usize,
    lists: usize,
    list_entries: usize,
    policy_hash: String,
    /// `serving`, `draining` or `drained`.
    drain: &'static str,
    /// Client connections open now.
    client_connections: usize,
    /// `none`, `under_way` or `committed`: a binary upgrade handoff of the listeners.
    upgrade: &'static str,
    /// This process's random instance id: tells an upgrading process whether the socket
    /// still belongs to the process it took over from.
    instance: String,
}

fn show_config(handle: &ReloadHandle) -> AdminResponse {
    let (upgrade, drain) = handle.upgrade_snapshot();
    let runtime = handle.runtime().load_full();
    let s = runtime.policy.summary();
    AdminResponse::success(&ConfigReport {
        config: handle.config_path().display().to_string(),
        loaded_at: rfc3339_millis(runtime.loaded_at),
        listeners: s.listeners,
        sites: s.sites,
        upstreams: s.upstreams,
        maps: s.maps,
        map_entries: s.map_entries,
        lists: s.lists,
        list_entries: s.list_entries,
        policy_hash: runtime.policy.digest().to_owned(),
        drain,
        client_connections: handle.drain().connections(),
        upgrade,
        instance: handle.instance().to_string(),
    })
}

/// A map or list: its name, file and entry count, never an entry.
#[derive(Serialize)]
struct FileReport {
    name: String,
    file: String,
    entries: usize,
}

#[derive(Serialize)]
struct MapsReport {
    maps: Vec<FileReport>,
    lists: Vec<FileReport>,
}

fn show_maps(handle: &ReloadHandle) -> AdminResponse {
    let runtime = handle.runtime().load_full();
    let rows = |files: &[DataFile]| {
        files
            .iter()
            .map(|f| FileReport {
                name: f.name.clone(),
                file: f.file.display().to_string(),
                entries: f.entries,
            })
            .collect()
    };
    AdminResponse::success(&MapsReport {
        maps: rows(runtime.policy.map_files()),
        lists: rows(runtime.policy.list_files()),
    })
}

#[derive(Serialize)]
struct ServerReport<'a> {
    upstream: &'a str,
    address: &'a str,
    /// Health: `up` or `down`.
    state: &'static str,
    /// `set-server`'s: `up`, `down` or `drain`. New requests need both `up`.
    admin_state: &'static str,
    /// Connections open to the server, pooled idle ones included.
    open_connections: usize,
    /// `normal` or `backup`.
    role: &'static str,
}

#[derive(Serialize)]
struct ServersReport<'a> {
    servers: Vec<ServerReport<'a>>,
}

fn show_server(handle: &ReloadHandle) -> AdminResponse {
    let runtime = handle.runtime().load_full();
    let servers = runtime
        .upstreams
        .servers()
        .map(|s| ServerReport {
            upstream: s.upstream,
            address: s.address,
            state: if s.healthy { "up" } else { "down" },
            admin_state: admin_state_name(s.admin),
            open_connections: s.open_connections,
            role: if s.backup { "backup" } else { "normal" },
        })
        .collect();
    AdminResponse::success(&ServersReport { servers })
}

/// The admission state: `CapacityReport` under the same names, and the configured ceiling.
#[derive(Serialize)]
struct CapacityJson {
    fd_limit: Option<usize>,
    fd_reserve: Option<usize>,
    sockets_held: usize,
    memory_source: &'static str,
    memory_limit: Option<u64>,
    memory_available: Option<u64>,
    memory_sample_age_ms: Option<u64>,
    memory_samples: u64,
    refused_ceiling: u64,
    refused_descriptors: u64,
    refused_memory: u64,
    max_connections: Option<usize>,
}

fn show_capacity(handle: &ReloadHandle) -> AdminResponse {
    let r = handle.capacity().report();
    AdminResponse::success(&CapacityJson {
        fd_limit: r.fd_limit,
        fd_reserve: r.fd_reserve,
        sockets_held: r.sockets_held,
        memory_source: r.memory_source,
        memory_limit: r.memory_limit,
        memory_available: r.memory_available,
        memory_sample_age_ms: r.memory_sample_age_ms,
        memory_samples: r.memory_samples,
        refused_ceiling: r.refused_ceiling,
        refused_descriptors: r.refused_descriptors,
        refused_memory: r.refused_memory,
        max_connections: handle.limits().max_connections,
    })
}

/// One upstream's live limit state: `LimiterReport` and the upstream's counters, with the
/// microsecond figures in milliseconds.
#[derive(Serialize)]
struct UpstreamJson<'a> {
    name: &'a str,
    limit: usize,
    in_flight: usize,
    connections: usize,
    connection_cap: usize,
    /// The ceiling on the live limit (`max_connections`), or null when unset.
    max_connections: Option<usize>,
    client_share: usize,
    baseline_ms: Option<f64>,
    last_p50_ms: Option<f64>,
    state: &'static str,
    refused_overload: u64,
    refused_client: u64,
    refused_connections: u64,
    overload_signals: u64,
    probes: u64,
    /// Whether the upstream is on its backups: from a request given to a backup server
    /// until a normal server that is still usable answers one (observed per request).
    on_backups: bool,
}

#[derive(Serialize)]
struct UpstreamsReport<'a> {
    upstreams: Vec<UpstreamJson<'a>>,
}

fn show_upstreams(handle: &ReloadHandle) -> AdminResponse {
    let runtime = handle.runtime().load_full();
    let upstreams = runtime
        .upstreams
        .limiter_report()
        .map(|(name, r, c)| UpstreamJson {
            name,
            limit: r.limit,
            in_flight: r.in_flight,
            connections: c.connections,
            connection_cap: r.connection_cap,
            max_connections: r.ceiling,
            client_share: r.client_share,
            baseline_ms: r.baseline_us.map(|us| us as f64 / 1000.0),
            last_p50_ms: r.last_p50_us.map(|us| us as f64 / 1000.0),
            state: r.state,
            refused_overload: r.refused_overload,
            refused_client: c.refused_client,
            refused_connections: c.refused_connections,
            overload_signals: r.overload_signals,
            probes: r.probes,
            on_backups: runtime.upstreams.on_backups(name).unwrap_or(false),
        })
        .collect();
    AdminResponse::success(&UpstreamsReport { upstreams })
}

/// One stick table: its configured name and numbers. No field can hold a key.
#[derive(Serialize)]
struct StickTableReport {
    table: String,
    size: usize,
    entries: usize,
    evictions: u64,
    totals: StickTotals,
    /// Only for a `shared` table, so an unshared table's row is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    shared: Option<StickShared>,
}

/// What a shared table's merges did since the table was made. Numbers only.
#[derive(Serialize)]
struct StickShared {
    /// Windows dropped for being more than one ahead of this clock (the
    /// clock was stepped back): the one way a shared count is lost.
    resets: u64,
    /// Counts ignored for being more than one window ahead of this clock.
    too_far_ahead: u64,
    /// Counts refused by an entry already holding 16 live origins.
    origins_full: u64,
    /// Times an origin of a node lost its own place and was kept with
    /// another of that node, as the larger count of the two.
    folds: u64,
}

/// Per stored counter; a counter the table does not store is left out.
#[derive(Serialize)]
struct StickTotals {
    #[serde(skip_serializing_if = "Option::is_none")]
    http_req: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_err: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conn_cur: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    gpc: Vec<u64>,
}

impl StickTableReport {
    fn new(table: String, stats: TableStats, shared: Option<SharedStats>) -> StickTableReport {
        // Taken apart without `..`: a field added to `SharedStats` does not
        // compile until someone has decided whether it may be shown.
        let shared = shared.map(
            |SharedStats {
                 origins_full,
                 too_far_ahead,
                 resets,
                 folds,
                 changed_pending: _,
             }| StickShared {
                resets,
                too_far_ahead,
                origins_full,
                folds,
            },
        );
        StickTableReport {
            table,
            size: stats.capacity,
            entries: stats.entries,
            evictions: stats.evictions,
            totals: StickTotals {
                http_req: stats.req,
                http_err: stats.err,
                conn_cur: stats.conn_cur,
                gpc: stats.gpc,
            },
            shared,
        }
    }
}

#[derive(Serialize)]
struct StickReport {
    tables: Vec<StickTableReport>,
}

fn show_stick(handle: &ReloadHandle) -> AdminResponse {
    let tables = handle
        .runtime()
        .load()
        .tables
        .iter()
        .map(|(name, table)| {
            let shared = table.is_shared().then(|| table.shared_stats());
            StickTableReport::new(name.clone(), table.stats(), shared)
        })
        .collect();
    AdminResponse::success(&StickReport { tables })
}

/// One peer: its configured node name, one of three states, and numbers. No field can
/// hold a table key, an address or a path.
#[derive(Serialize)]
struct PeerJson {
    node: String,
    /// `connecting`, `up` or `down`.
    state: &'static str,
    since_last_message_ms: Option<u64>,
    clock_offset_ms: Option<i64>,
    queue: usize,
    resyncs: u64,
    tables_agreed: usize,
    tables_refused: usize,
    updates_ignored: u64,
    disconnects: u64,
}

impl PeerJson {
    /// Taken apart without `..`: a field added to `PeerStatus` does not compile until it
    /// is looked at here.
    fn new(status: PeerStatus) -> PeerJson {
        let PeerStatus {
            node,
            state,
            since_last_message_ms,
            clock_offset_ms,
            queue,
            resyncs,
            tables_agreed,
            tables_refused,
            updates_ignored,
            disconnects,
        } = status;
        PeerJson {
            node,
            state: match state {
                LinkState::Connecting => "connecting",
                LinkState::Up => "up",
                LinkState::Down => "down",
            },
            since_last_message_ms,
            clock_offset_ms,
            queue,
            resyncs,
            tables_agreed,
            tables_refused,
            updates_ignored,
            disconnects,
        }
    }
}

/// `show-peers`: this node's name, this process's incarnation and every peer. Without
/// `[peers]`, only an empty `peers`.
#[derive(Serialize)]
struct PeersJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incarnation: Option<u64>,
    peers: Vec<PeerJson>,
}

fn show_peers(handle: &ReloadHandle) -> AdminResponse {
    let report = match handle.peers_report() {
        Some(r) => PeersJson {
            node: Some(r.node),
            incarnation: Some(r.incarnation),
            peers: r.peers.into_iter().map(PeerJson::new).collect(),
        },
        None => PeersJson {
            node: None,
            incarnation: None,
            peers: Vec::new(),
        },
    };
    AdminResponse::success(&report)
}

#[derive(Serialize)]
struct IssuableName {
    name: String,
    challenges: Vec<&'static str>,
}

#[derive(Serialize)]
struct UnissuableName {
    name: String,
    reason: &'static str,
}

/// One certificate directory.
#[derive(Serialize)]
struct CertReport {
    name: String,
    /// `valid`, `renewing` or `error`.
    status: &'static str,
    not_after: Option<String>,
    last_attempt: Option<String>,
}

/// The `[acme]` plan as `validate -v` prints it, and every certificate planned or loaded.
#[derive(Serialize)]
struct CertsReport {
    acme: bool,
    /// Names in the planned certificates.
    names: usize,
    /// Planned certificates.
    planned: usize,
    issuable: Vec<IssuableName>,
    unissuable: Vec<UnissuableName>,
    certificates: Vec<CertReport>,
}

fn show_certs(handle: &ReloadHandle) -> AdminResponse {
    let runtime = handle.runtime().load_full();
    let plan = anvil_policy::cert_names(&runtime.policy);
    let issuable: Vec<IssuableName> = plan
        .certs
        .iter()
        .flat_map(|c| {
            c.names.iter().map(|n| IssuableName {
                name: n.clone(),
                challenges: c.challenges.iter().map(|ch| ch.name()).collect(),
            })
        })
        .collect();
    let mut expiry: BTreeMap<String, Option<SystemTime>> =
        plan.certs.iter().map(|c| (c.dir.clone(), None)).collect();
    for (name, not_after) in handle.certificates() {
        expiry.insert(name, Some(not_after));
    }
    let activity = handle.acme_activity();
    let now = SystemTime::now();
    let certificates = expiry
        .into_iter()
        .map(|(name, not_after)| {
            let activity = activity.get(&name).copied();
            CertReport {
                status: status(not_after, activity, now),
                not_after: not_after.map(|t| rfc3339_millis(OffsetDateTime::from(t))),
                last_attempt: activity.and_then(|a| a.last_attempt).map(rfc3339_millis),
                name,
            }
        })
        .collect();
    AdminResponse::success(&CertsReport {
        acme: runtime.policy.has_acme(),
        names: issuable.len(),
        planned: plan.certs.len(),
        issuable,
        unissuable: plan
            .unissuable
            .into_iter()
            .map(|(name, reason)| UnissuableName { name, reason })
            .collect(),
        certificates,
    })
}

/// `renewing` while an order runs; else `error` when the last round failed or there is no
/// unexpired certificate; else `valid`.
fn status(
    not_after: Option<SystemTime>,
    activity: Option<Activity>,
    now: SystemTime,
) -> &'static str {
    if activity.is_some_and(|a| a.in_flight) {
        "renewing"
    } else if activity.is_some_and(|a| a.failures > 0) || not_after.is_none_or(|t| t <= now) {
        "error"
    } else {
        "valid"
    }
}

/// `anvil admin <cmd> [--field value ...] [--socket <path>]`: the request the arguments
/// after the command spell, and the socket if they name one. Every field is a string.
pub fn parse_admin_args(
    cmd: String,
    args: &[String],
) -> Result<(AdminRequest, Option<PathBuf>), String> {
    let mut fields = Map::new();
    let mut socket = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let name = arg
            .strip_prefix("--")
            .filter(|n| !n.is_empty() && !n.starts_with('='))
            .ok_or("arguments after the command are --field value pairs")?;
        let (name, value) = match name.split_once('=') {
            Some((name, value)) => (name, value.to_owned()),
            None => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("--{name} needs a value"))?;
                (name, value.clone())
            }
        };
        let repeated = if name == "socket" {
            socket.replace(PathBuf::from(value)).is_some()
        } else if name == "cmd" {
            return Err("--cmd is not a field: the command comes first".to_string());
        } else {
            fields
                .insert(name.to_owned(), Value::String(value))
                .is_some()
        };
        if repeated {
            return Err(format!("--{name} is given twice"));
        }
    }
    Ok((AdminRequest { cmd, fields }, socket))
}

/// Sends `request` to the admin socket and returns the response object.
pub fn admin_send(socket: &Path, request: &AdminRequest) -> io::Result<Value> {
    let fail = |what: &str, e: &io::Error| {
        let path = socket.display();
        io::Error::new(e.kind(), format!("{what} admin socket {path}: {e}"))
    };
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|e| fail("cannot connect to", &e))?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
    line.push(b'\n');
    // A server that refuses the request may close before taking all of it: its answer,
    // if there is one, says why.
    let sent = stream.write_all(&line);
    let mut answer = Vec::new();
    let read = stream.take(MAX_RESPONSE).read_to_end(&mut answer);
    if let Ok(value @ Value::Object(_)) = serde_json::from_slice(&answer) {
        return Ok(value);
    }
    sent.map_err(|e| fail("cannot write to", &e))?;
    read.map_err(|e| fail("cannot read from", &e))?;
    Err(io::Error::other(format!(
        "no response from admin socket {}",
        socket.display()
    )))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A handle over a config whose site `a` logs to `a.log` in a log directory made as
    /// an operator makes it (dedicated, mode 0750), and that file's path. The first
    /// value keeps the directory. Needs a tokio runtime.
    pub(crate) fn logged() -> (tempfile::TempDir, ReloadHandle, PathBuf) {
        let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let logs = base.join("logs");
        std::fs::create_dir(&logs).unwrap();
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
        let file = logs.join("a.log");
        // In a directory of its own: the log directory may not be inside the config's.
        std::fs::create_dir(base.join("conf")).unwrap();
        let path = base.join("conf/anvil.toml");
        std::fs::write(
            &path,
            format!(
                "[sites.a]\naccess_log = {{ file = {:?} }}\n\n[[sites.a.rules]]\n\
                 then = [{{ respond = {{ status = 200, body = \"a\" }} }}]\n\n\
                 [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n\
                 default_site = \"a\"\n",
                file.display().to_string()
            ),
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
        let policy = anvil_policy::Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
        let handle = ReloadHandle::new(&loaded, policy, None).unwrap();
        (tmp, handle, file)
    }

    fn reopen_request() -> AdminRequest {
        AdminRequest {
            cmd: "reopen-logs".to_string(),
            fields: Map::new(),
        }
    }

    /// L1. While a reload holds the reload lock, `reopen-logs` waits its limit (here
    /// 100 ms) and then answers that nothing was reopened: no `files`, and no writer was
    /// asked, so the file that was renamed away is not made again and stays the one
    /// written to. Once the reload is over the same command reopens.
    /// Regression: the command waiting for the reload lock without a limit (a reload
    /// stuck on a slow disk then holds every rotation, and this test fails at its own
    /// second), or reopening without the lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reopen_logs_does_not_wait_for_ever_behind_a_reload() {
        const LIMIT: Duration = Duration::from_millis(100);
        let (_tmp, handle, file) = logged();
        let rotated = file.with_extension("log.1");
        std::fs::rename(&file, &rotated).unwrap();
        let held = std::fs::metadata(&rotated).unwrap().ino();
        let reloading = handle.reload_lock().await;
        let start = std::time::Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            reopen_logs_within(&handle, &reopen_request(), LIMIT),
        )
        .await
        .expect("reopen-logs waited for the reload");
        assert!(start.elapsed() >= LIMIT, "{:?}", start.elapsed());
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            serde_json::json!({
                "ok": false,
                "error": "a reload is in progress; log files were not reopened",
            })
        );
        // Nothing was asked of the writer: it keeps the file it had, and made no new one.
        let logs = handle.site_logs();
        let sink = logs.sink_for("a").unwrap();
        sink.push_for_tests(b"{\"n\":1}\n".to_vec());
        let flushing = logs.clone();
        tokio::task::spawn_blocking(move || flushing.flush_for_tests())
            .await
            .unwrap();
        assert!(!file.exists(), "a file was opened without the reload lock");
        assert_eq!(std::fs::metadata(&rotated).unwrap().ino(), held);
        assert_eq!(std::fs::read_to_string(&rotated).unwrap(), "{\"n\":1}\n");
        // The reload is over: the same command reopens.
        drop(reloading);
        let response = reopen_logs_within(&handle, &reopen_request(), LIMIT * 50).await;
        assert!(response.ok, "{response:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "");
    }

    /// The command has a limit of its own when no thread of the blocking pool is free to
    /// wait for the writers: it answers `SHUTDOWN_MARGIN` after its wait, with what each
    /// writer has done by then. The writers were asked all the same, so the file did
    /// reopen, and the answer says so.
    /// Regression: the wait on the blocking pool awaited without a limit (the command,
    /// and the reload lock it holds, then hang for as long as the pool is stuck); or the
    /// request to the writers made on the pool, where it is never made.
    #[test]
    fn reopen_logs_answers_when_no_pool_thread_is_free() {
        const LIMIT: Duration = Duration::from_millis(200);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // Held until the checks are made: the pool's one thread is taken.
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let (response, took, file, _tmp) = runtime.block_on(async move {
            let (tmp, handle, file) = logged();
            std::fs::rename(&file, file.with_extension("log.1")).unwrap();
            let (started, running) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = held.recv();
            });
            running.await.unwrap();
            let start = std::time::Instant::now();
            let response = tokio::time::timeout(
                LIMIT + SHUTDOWN_MARGIN + Duration::from_secs(1),
                reopen_logs_within(&handle, &reopen_request(), LIMIT),
            )
            .await
            .expect("reopen-logs waited for a pool thread");
            // The lock is free again: the command did not leave it held.
            let free = tokio::time::timeout(Duration::from_secs(1), handle.reload_lock()).await;
            drop(free.expect("the reload lock was left held"));
            (response, start.elapsed(), file, tmp)
        });
        drop(hold);
        assert!(took >= LIMIT + SHUTDOWN_MARGIN, "{took:?}");
        let response = serde_json::to_value(&response).unwrap();
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["files"][0]["result"], "reopened", "{response}");
        assert_eq!(
            response["files"][0]["file"],
            file.display().to_string(),
            "{response}"
        );
        assert!(file.exists());
    }

    /// Security. Regression that fails it: a field that could hold a table key is added to
    /// the `show-stick` report or to the table statistics it is built from. Both are taken
    /// apart without `..`, so a new field does not compile until it is looked at here.
    #[test]
    fn show_stick_report_has_only_a_name_and_numbers() {
        let stats = TableStats {
            capacity: 1,
            entries: 2,
            evictions: 3,
            req: Some(4),
            err: Some(5),
            conn_cur: Some(6),
            gpc: vec![7],
        };
        let TableStats {
            capacity: _,
            entries: _,
            evictions: _,
            req: _,
            err: _,
            conn_cur: _,
            gpc: _,
        } = stats.clone();
        let unshared = StickTableReport::new("plain".to_string(), stats.clone(), None);
        assert!(
            unshared.shared.is_none(),
            "an unshared table's row is as before"
        );
        let events = SharedStats {
            origins_full: 8,
            too_far_ahead: 9,
            resets: 10,
            folds: 11,
            changed_pending: 12,
        };
        let SharedStats {
            origins_full: _,
            too_far_ahead: _,
            resets: _,
            folds: _,
            changed_pending: _,
        } = events.clone();
        let StickTableReport {
            table,
            size,
            entries,
            evictions,
            totals,
            shared,
        } = StickTableReport::new("configured".to_string(), stats, Some(events));
        let Some(StickShared {
            resets,
            too_far_ahead,
            origins_full,
            folds,
        }) = shared
        else {
            panic!("a shared table's row has no shared events");
        };
        let events: [u64; 4] = [resets, too_far_ahead, origins_full, folds];
        assert_eq!(events, [10, 9, 8, 11]);
        let StickTotals {
            http_req,
            http_err,
            conn_cur,
            gpc,
        } = totals;
        // The one string is the configured table name.
        assert_eq!(table, "configured");
        let numbers: (usize, usize, u64) = (size, entries, evictions);
        assert_eq!(numbers, (1, 2, 3));
        let counters: [Option<u64>; 3] = [http_req, http_err, conn_cur];
        assert_eq!(counters, [Some(4), Some(5), Some(6)]);
        let gpc: Vec<u64> = gpc;
        assert_eq!(gpc, [7]);
    }

    /// Security. Regression that fails it: a field that could hold a table key, a peer's
    /// address or a path is added to the `show-peers` report. `PeerJson::new` takes
    /// `PeerStatus` apart without `..`, and the report is taken apart the same way here.
    #[test]
    fn show_peers_report_has_only_a_node_name_and_numbers() {
        let status = PeerStatus {
            node: "edge-b".to_string(),
            state: LinkState::Up,
            since_last_message_ms: Some(1),
            clock_offset_ms: Some(-2),
            queue: 3,
            resyncs: 4,
            tables_agreed: 5,
            tables_refused: 6,
            updates_ignored: 7,
            disconnects: 8,
        };
        let PeerJson {
            node,
            state,
            since_last_message_ms,
            clock_offset_ms,
            queue,
            resyncs,
            tables_agreed,
            tables_refused,
            updates_ignored,
            disconnects,
        } = PeerJson::new(status);
        // The two strings are the configured node name and one of three fixed words.
        assert_eq!((node.as_str(), state), ("edge-b", "up"));
        let times: (Option<u64>, Option<i64>) = (since_last_message_ms, clock_offset_ms);
        assert_eq!(times, (Some(1), Some(-2)));
        let sizes: [usize; 3] = [queue, tables_agreed, tables_refused];
        assert_eq!(sizes, [3, 5, 6]);
        let counts: [u64; 3] = [resyncs, updates_ignored, disconnects];
        assert_eq!(counts, [4, 7, 8]);
    }

    #[test]
    fn certificate_status() {
        let now = SystemTime::now();
        let later = Some(now + Duration::from_secs(60));
        let activity = |in_flight, failures| {
            Some(Activity {
                in_flight,
                failures,
                last_attempt: None,
            })
        };
        assert_eq!(status(later, None, now), "valid");
        assert_eq!(status(later, activity(false, 0), now), "valid");
        assert_eq!(status(later, activity(true, 3), now), "renewing");
        assert_eq!(status(None, activity(true, 0), now), "renewing");
        assert_eq!(status(later, activity(false, 1), now), "error");
        assert_eq!(status(None, None, now), "error");
        assert_eq!(status(Some(now), None, now), "error");
    }

    /// Security. Regression that fails it: a socket directory owned by another user (who
    /// could swap what anvil makes in it) is accepted.
    #[test]
    fn socket_directory_of_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut owner = std::fs::metadata(path).unwrap().uid();
        if owner == 0 {
            // Run as root: give the directory away so that it is another user's.
            std::os::unix::fs::chown(path, Some(1), None).unwrap();
            check_directory(path, 0).unwrap_err();
            return;
        }
        check_directory(path, owner).unwrap();
        owner += 1;
        let error = check_directory(path, owner).unwrap_err().to_string();
        assert!(error.contains("owned by another user"), "{error}");
    }

    /// Security. Regression that fails it: the owner or the write bits of a directory (or
    /// of a link) on the way to the socket are not judged.
    #[test]
    fn who_else_controls_a_directory() {
        const ME: u32 = 501;
        // The socket's own directory: sticky does not excuse it.
        assert_eq!(others_control(ME, 0o700, ME, false), None);
        assert_eq!(others_control(0, 0o755, ME, false), None);
        assert!(others_control(502, 0o700, ME, false).is_some());
        for mode in [0o720, 0o702, 0o1770, 0o1777] {
            assert!(others_control(ME, mode, ME, false).is_some(), "{mode:o}");
        }
        // Above it: a sticky directory keeps others from moving what is not theirs.
        assert_eq!(others_control(0, 0o1777, ME, true), None);
        assert_eq!(others_control(ME, 0o755, ME, true), None);
        assert!(others_control(502, 0o755, ME, true).is_some());
        assert!(others_control(502, 0o1777, ME, true).is_some());
        assert!(others_control(0, 0o775, ME, true).is_some());
        assert!(others_control(0, 0o757, ME, true).is_some());
    }

    fn private_directory(path: &Path) -> std::fs::File {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        open_directory(path, false).unwrap()
    }

    /// Security. Regression that fails it: the socket's group or mode is set through a
    /// symlink standing where the socket was bound, changing whatever it points at.
    #[test]
    fn access_is_never_set_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o400)).unwrap();
        let before = std::fs::metadata(&victim).unwrap();
        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::os::unix::fs::symlink(&victim, private.join("s")).unwrap();
        let held = private_directory(&private);
        for gid in [None, Some(before.gid())] {
            set_access(&held, gid).unwrap_err();
            let after = std::fs::metadata(&victim).unwrap();
            assert_eq!(after.permissions().mode(), before.permissions().mode());
            assert_eq!(after.gid(), before.gid());
        }
    }

    /// Security. Regression that fails it: the group or mode change itself follows a link
    /// (put there after the socket check).
    #[test]
    fn access_changes_do_not_follow_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o400)).unwrap();
        let before = std::fs::metadata(&victim).unwrap();
        // A group of this user the victim does not have, so a followed chown shows.
        let out = std::process::Command::new("id").arg("-G").output().unwrap();
        let other = String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .map(|g| g.parse::<u32>().unwrap())
            .find(|&g| {
                g != before.gid() && std::os::unix::fs::chown(dir.path(), None, Some(g)).is_ok()
            })
            .expect("cannot test this: run the tests as a user with a secondary group");
        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::os::unix::fs::symlink(&victim, private.join("s")).unwrap();
        let held = private_directory(&private);
        // Changing the link itself or refusing are both fine: only the target matters.
        let _ = apply_access(&held, Some(other));
        let after = std::fs::metadata(&victim).unwrap();
        assert_eq!(after.gid(), before.gid());
        assert_eq!(after.permissions().mode(), before.permissions().mode());
    }

    /// Security. Regression that fails it: `Debug` of a request prints what a client sent.
    #[test]
    fn request_debug_hides_content() {
        let (request, _) = parse_admin_args(
            "secret-command".to_string(),
            &["--name".to_string(), "secret-value".to_string()],
        )
        .unwrap();
        assert!(!format!("{request:?}").contains("secret"));
    }
}
