//! Binary upgrade by listening-socket handoff, over the admin socket.
//!
//! The new process (`anvil run --upgrade-from <socket>`) asks; the old one answers. One
//! JSON object per line, in lock step, so the descriptor carried by a listener record can
//! only belong to that record:
//!
//! 1. new: `{"cmd":"upgrade-handoff"}`
//! 2. old: `{"ok":true,"listeners":N}` (or `{"ok":false,"error":...}` and close)
//! 3. new: `{"ack":true}`
//! 4. N times, old: `{"listener":..,"bind":..,"tls":..}` with one listening socket attached
//!    (`SCM_RIGHTS`); new: `{"ack":true}`
//! 5. new, once it serves on them with its config and certificates loaded: `{"ready":true}`
//! 6. old, at once: `{"committed":true}`; once it no longer accepts: `{"closed":true}`;
//!    once its ACME scheduler has stopped: `{"acme_stopped":true}`; then it closes. On
//!    every path where it did not commit it says `{"ok":false,"error":...}` instead.
//!
//! Until the old process reads `ready` it serves unchanged, and the whole exchange up to
//! there is bounded by its `[global.limits] upgrade_timeout`. Once the new process said
//! `ready`, only an explicit refusal makes it give up. Any other answer (none in time, the
//! connection closing, garbage) leaves the outcome unknown: it serves on beside the old
//! process, without taking the admin socket path, systemd's main pid or ACME, and asks the
//! old process's admin socket (`show-config`'s `upgrade` and `drain`) until it learns:
//! gone (take over), committed or draining (wait for it to be gone), or not committed and
//! serving (drain and exit). Every line is bounded in size
//! and every read in time on both sides. A descriptor arriving anywhere but on a listener
//! record, or more than one on one, is closed and fails the handoff. Only root and the
//! user anvil runs as may take the sockets, and the new process only takes them from one
//! of those. No `unsafe`: descriptors travel as `OwnedFd` through rustix.
//!
//! Only client listeners are handed over. The `[peers]` listener never is: the new
//! process binds its own on the same address before it asks (`server::open`), and the old
//! one keeps its listener, its peer links and its origin until it exits, so peers see two
//! origins for the node for the length of the drain.

use crate::access_log::AccessLog;
use crate::admin::AdminRequest;
use crate::drain::note;
use crate::runtime::ReloadHandle;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType,
};
use serde::{Deserialize, Serialize};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::UnixStream;
use tokio::time::Instant;

/// Most bytes of one protocol line, the newline excluded.
const MAX_LINE: usize = 4096;
/// Most listening sockets one handoff carries.
const MAX_LISTENERS: usize = 1024;
/// Descriptors one read can take in; more is a truncated read, which fails.
const MAX_FDS_PER_READ: usize = 4;
/// How long the old process takes to say anything after the handoff is done or failed.
const LAST_WORD: Duration = Duration::from_secs(1);
/// How long the new process waits to connect to the old one.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a peer with `peer` uid may take the listening sockets of a process running as
/// `euid`, or hand its own to it: root, or the same user.
pub(crate) fn same_user_or_root(peer: Option<u32>, euid: u32) -> bool {
    peer.is_some_and(|uid| uid == 0 || uid == euid)
}

fn euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

fn fail(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

/// One end of the handoff connection: lines in, lines out, descriptors alongside.
struct Wire {
    stream: UnixStream,
    /// Read past the last line taken.
    buf: Vec<u8>,
}

impl Wire {
    fn new(stream: UnixStream) -> Wire {
        Wire {
            stream,
            buf: Vec::new(),
        }
    }

    /// Writes one line, by `deadline`.
    async fn send(&mut self, value: &impl Serialize, deadline: Instant) -> io::Result<()> {
        let mut line = serde_json::to_vec(value).map_err(io::Error::other)?;
        line.push(b'\n');
        tokio::time::timeout_at(deadline, self.stream.write_all(&line))
            .await
            .map_err(|_| fail("timed out writing"))?
    }

    /// Writes one line with `fd` attached to its first byte, by `deadline`.
    async fn send_with(
        &mut self,
        value: &impl Serialize,
        fd: &OwnedFd,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut line = serde_json::to_vec(value).map_err(io::Error::other)?;
        line.push(b'\n');
        let fds = [fd.as_fd()];
        let stream = &self.stream;
        let sent = stream.async_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(fail("no room for the descriptor"));
            }
            let iov = [IoSlice::new(&line)];
            Ok(rustix::net::sendmsg(
                stream,
                &iov,
                &mut control,
                SendFlags::empty(),
            )?)
        });
        let sent = tokio::time::timeout_at(deadline, sent)
            .await
            .map_err(|_| fail("timed out writing"))??;
        // The descriptor went with the first byte; the rest is plain data.
        let rest = &line[sent.min(line.len())..];
        tokio::time::timeout_at(deadline, self.stream.write_all(rest))
            .await
            .map_err(|_| fail("timed out writing"))?
    }

    /// The next line and every descriptor that arrived while reading it, by `deadline`.
    /// Every descriptor taken in is close-on-exec, and closed when dropped.
    async fn recv(&mut self, deadline: Instant) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
        let mut fds = Vec::new();
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=i).collect();
                line.pop();
                return Ok((line, fds));
            }
            if self.buf.len() > MAX_LINE {
                return Err(fail(format!("a line is over {MAX_LINE} bytes")));
            }
            let read = tokio::time::timeout_at(deadline, self.recv_some(&mut fds))
                .await
                .map_err(|_| fail("timed out reading"))??;
            if read == 0 {
                return Err(fail("the other side closed the connection"));
            }
        }
    }

    /// One read into `buf`, collecting descriptors into `fds`. 0 at EOF.
    async fn recv_some(&mut self, fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
        let mut chunk = [0u8; 1024];
        let stream = &self.stream;
        let (n, got) = stream
            .async_io(Interest::READABLE, || {
                let mut space =
                    [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_READ))];
                let mut control = RecvAncillaryBuffer::new(&mut space);
                let mut iov = [IoSliceMut::new(&mut chunk)];
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let flags = RecvFlags::CMSG_CLOEXEC;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let flags = RecvFlags::empty();
                let msg = rustix::net::recvmsg(stream, &mut iov, &mut control, flags)?;
                let mut got = Vec::new();
                for m in control.drain() {
                    if let RecvAncillaryMessage::ScmRights(r) = m {
                        got.extend(r);
                    }
                }
                Ok((msg, got))
            })
            .await
            .map(|(msg, got)| {
                // Truncated: some descriptor was not taken in, so this is not the message
                // that was sent. What did arrive is closed with `got`.
                if msg.flags.contains(ReturnFlags::CTRUNC) {
                    return Err(fail("more descriptors than the protocol allows"));
                }
                Ok((msg.bytes, got))
            })??;
        for fd in got {
            // Where the kernel cannot set it on receipt (macOS), right away. Anvil never
            // forks, so nothing can inherit it in between.
            fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
            fds.push(fd);
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// The next line, which must carry no descriptor, parsed as `T`.
    async fn expect<T: for<'a> Deserialize<'a>>(&mut self, deadline: Instant) -> io::Result<T> {
        let (line, fds) = self.recv(deadline).await?;
        if !fds.is_empty() {
            return Err(fail("a descriptor came where none belongs"));
        }
        serde_json::from_slice(&line).map_err(|_| fail("a line that is not the expected one"))
    }
}

/// `{"ack":true}`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    ack: True,
}

/// Deserializes only from `true`.
#[derive(Clone, Copy)]
struct True;

impl Serialize for True {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<True, D::Error> {
        if bool::deserialize(d)? {
            Ok(True)
        } else {
            Err(serde::de::Error::custom("expected true"))
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    ready: True,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Committed {
    committed: True,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Closed {
    closed: True,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcmeStopped {
    acme_stopped: True,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listeners: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The old process's instance id, with the listener count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance: Option<String>,
}

/// What travels with each listening socket. The new process trusts none of it for
/// serving: it matches the socket by its bound address and serves its own config.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    listener: String,
    bind: String,
    tls: bool,
}

/// One listening socket of the old process, duplicated for the handoff.
pub(crate) struct Handed {
    pub(crate) name: String,
    pub(crate) bind: String,
    pub(crate) tls: bool,
    pub(crate) fd: OwnedFd,
}

/// A failed handoff on the old side: the reason, a fixed text.
struct Refused(String);

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        Refused(e.to_string())
    }
}

/// The old process's side, once `request` (`upgrade-handoff`) was read from `stream`:
/// `peer` is the client's uid, `leftover` whether it sent more than the request line.
/// Logs one admin line. On success the old process has stopped accepting and is draining
/// to exit; on any failure it serves exactly as before and keeps no descriptor.
pub(crate) async fn serve_handoff(
    handle: &ReloadHandle,
    log: &AccessLog,
    stream: UnixStream,
    request: &AdminRequest,
    peer: Option<u32>,
    leftover: bool,
) {
    let mut wire = Wire::new(stream);
    match hand_over(handle, &mut wire, request, peer, leftover).await {
        Err(Refused(why)) => {
            log.admin("upgrade-handoff", false);
            note(format!(
                "anvil: upgrade handoff failed, serving on unchanged: {why}"
            ));
            let answer = Hello {
                ok: false,
                listeners: None,
                error: Some(why),
                instance: None,
            };
            let _ = wire.send(&answer, Instant::now() + LAST_WORD).await;
        }
        Ok(()) => {
            // `run` exits only once this is dropped, so these last words are not cut off.
            let _finished = Finished(handle);
            log.admin("upgrade-handoff", true);
            note("anvil: upgrade handoff committed; draining, then exiting".to_string());
            // At once: the new process must learn it serves alone now.
            let _ = wire
                .send(&Committed { committed: True }, Instant::now() + LAST_WORD)
                .await;
            // Then once this process no longer accepts anywhere.
            handle.listeners_closed().await;
            let _ = wire
                .send(&Closed { closed: True }, Instant::now() + LAST_WORD)
                .await;
            // Two schedulers must not order against one store: this one stops now, not
            // at the end of the drain.
            handle.shutdown_acme().await;
            let _ = wire
                .send(
                    &AcmeStopped { acme_stopped: True },
                    Instant::now() + LAST_WORD,
                )
                .await;
        }
    }
}

async fn hand_over(
    handle: &ReloadHandle,
    wire: &mut Wire,
    request: &AdminRequest,
    peer: Option<u32>,
    leftover: bool,
) -> Result<(), Refused> {
    if !request.fields.is_empty() {
        return Err(Refused("upgrade-handoff takes no fields".to_string()));
    }
    if leftover {
        return Err(Refused(
            "nothing may follow the request line before the answer".to_string(),
        ));
    }
    if !same_user_or_root(peer, euid()) {
        return Err(Refused(
            "upgrade-handoff is only for root and the user anvil runs as".to_string(),
        ));
    }
    let _busy = handle.begin_handoff().map_err(|e| Refused(e.to_string()))?;
    let deadline = Instant::now() + handle.limits().upgrade_timeout.0;
    // Held to the end: no reload changes the listener set under the handoff.
    let _reloads = tokio::time::timeout_at(deadline, handle.reload_lock())
        .await
        .map_err(|_| Refused("timed out waiting for a reload to finish".to_string()))?;
    let handed = handle
        .handoff_sockets()
        .map_err(|e| Refused(e.to_string()))?;
    let hello = Hello {
        ok: true,
        listeners: Some(handed.len()),
        error: None,
        instance: Some(handle.instance().to_string()),
    };
    wire.send(&hello, deadline).await?;
    wire.expect::<Ack>(deadline).await?;
    for h in handed {
        let record = Record {
            listener: h.name,
            bind: h.bind,
            tls: h.tls,
        };
        wire.send_with(&record, &h.fd, deadline).await?;
        // This process's duplicate: the new process holds its own now.
        drop(h.fd);
        wire.expect::<Ack>(deadline).await?;
    }
    wire.expect::<Ready>(deadline).await?;
    // The point of no return: stop accepting, and drain to exit.
    handle.commit_handoff();
    Ok(())
}

/// Marks the old side of a committed handoff as finished when dropped, on every way out.
struct Finished<'a>(&'a ReloadHandle);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        self.0.finish_handoff();
    }
}

/// How long `run` waits for the old side of a committed handoff to finish: its two last
/// lines and the ACME shutdown, each bounded.
pub(crate) const FINISH_WAIT: Duration = Duration::from_secs(15);

/// One listening socket received in a handoff.
pub(crate) struct Received {
    pub(crate) name: String,
    pub(crate) listener: std::net::TcpListener,
}

/// The new process's open handoff, after the sockets were received.
pub(crate) struct Handoff {
    wire: Wire,
    pub(crate) received: Vec<Received>,
    /// The process the sockets came from.
    pub(crate) old: Old,
}

/// The new process's side up to holding the sockets: connects to `socket`, asks for the
/// handoff and takes every listening socket, each checked to be a listening TCP socket.
/// Bounded by `within`. The old process serves on unchanged until `Handoff::ready`.
pub(crate) async fn request_handoff(socket: &Path, within: Duration) -> io::Result<Handoff> {
    let deadline = Instant::now() + within;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| fail("timed out connecting"))??;
    let cred = stream.peer_cred().ok();
    let peer = cred.map(|c| c.uid());
    if !same_user_or_root(peer, euid()) {
        return Err(fail(
            "the admin socket is served by neither root nor this user",
        ));
    }
    let mut wire = Wire::new(stream);
    let request = serde_json::json!({ "cmd": "upgrade-handoff" });
    wire.send(&request, deadline).await?;
    let hello: Hello = wire.expect(deadline).await?;
    if !hello.ok {
        let why = hello.error.unwrap_or_default();
        return Err(fail(format!("the running anvil refused: {why}")));
    }
    let count = hello.listeners.ok_or_else(|| fail("no listener count"))?;
    let instance = hello
        .instance
        .filter(|i| !i.is_empty() && i.len() <= 64)
        .ok_or_else(|| fail("no instance id"))?;
    let old = Old {
        pid: peer_pid(cred.and_then(|c| c.pid())),
        uid: peer.unwrap_or(0),
        instance,
        socket: socket.to_path_buf(),
        going: None,
        blind_wait: BLIND_WAIT,
    };
    if count > MAX_LISTENERS {
        return Err(fail(format!("more than {MAX_LISTENERS} listening sockets")));
    }
    wire.send(&Ack { ack: True }, deadline).await?;
    let mut received = Vec::with_capacity(count);
    for _ in 0..count {
        let (line, mut fds) = wire.recv(deadline).await?;
        let record: Record =
            serde_json::from_slice(&line).map_err(|_| fail("a malformed listener record"))?;
        let (Some(fd), true) = (fds.pop(), fds.is_empty()) else {
            return Err(fail("a listener record without exactly one socket"));
        };
        let listener = listening_tcp(fd)?;
        received.push(Received {
            name: record.listener,
            listener,
        });
        wire.send(&Ack { ack: True }, deadline).await?;
    }
    Ok(Handoff {
        wire,
        received,
        old,
    })
}

/// What the old process answered to `ready`.
pub(crate) enum Outcome {
    /// It stopped accepting and drains: this process serves alone.
    Committed,
    /// It said it did not commit (an explicit `{"ok":false,...}`): it serves on.
    Refused(String),
    /// Anything else (no answer in time, the connection closed, a line that is neither):
    /// it may have committed or not.
    Unknown(String),
}

impl Handoff {
    /// Tells the old process this one serves, and waits (within `within`) for its answer.
    /// Only an explicit refusal means it did not commit.
    pub(crate) async fn ready(&mut self, within: Duration) -> Outcome {
        let deadline = Instant::now() + within;
        if let Err(e) = self.wire.send(&Ready { ready: True }, deadline).await {
            return Outcome::Unknown(e.to_string());
        }
        let line = match self.wire.recv(deadline).await {
            Ok((line, fds)) if fds.is_empty() => line,
            Ok(_) => return Outcome::Unknown("a descriptor came with the answer".to_string()),
            Err(e) => return Outcome::Unknown(e.to_string()),
        };
        if serde_json::from_slice::<Committed>(&line).is_ok() {
            return Outcome::Committed;
        }
        match serde_json::from_slice::<Hello>(&line) {
            Ok(Hello {
                ok: false,
                listeners: None,
                error,
                instance: None,
            }) => Outcome::Refused(error.unwrap_or_default()),
            _ => Outcome::Unknown("an answer that is neither a commit nor a refusal".to_string()),
        }
    }

    /// After `Committed`: waits (within `within`) until the old process says it no longer
    /// accepts. Returns whether it said so.
    pub(crate) async fn closed(&mut self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        self.wire.expect::<Closed>(deadline).await.is_ok()
    }

    /// Waits (within `within`) until the old process says its ACME scheduler stopped, or
    /// is gone. Returns whether it said so.
    pub(crate) async fn acme_stopped(mut self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        self.wire.expect::<AcmeStopped>(deadline).await.is_ok()
    }
}

/// The old process as the new one knows it, after a handoff whose outcome it waits on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OldState {
    /// Its process no longer exists.
    Gone,
    /// It committed the handoff (it drains to exit).
    Committed,
    /// Its handoff is still under way.
    UnderWay,
    /// No handoff under way or committed, and it serves: it did not commit.
    NotCommitted,
    /// No handoff committed, but it drains (a signal or the `drain` command): it goes.
    Draining,
    /// It lives, but its admin socket says nothing about it: no answer, a refusal, no
    /// socket, or an answer from another process (this one, or a third anvil). Look again.
    Unclear,
}

/// The process this one upgraded from, identified positively: the pid and uid the kernel
/// gave for the handoff connection's peer, and the random instance id it sent.
#[derive(Clone, Debug)]
pub(crate) struct Old {
    /// `None` when the kernel gave none (or one of 0 or below: another pid namespace).
    pid: Option<i32>,
    uid: u32,
    instance: String,
    socket: std::path::PathBuf,
    /// Without a pid: since when it is known to be exiting (it committed, or drains).
    going: Option<Instant>,
    /// Without a pid: how long after `going` it is taken as gone (`BLIND_WAIT`).
    blind_wait: Duration,
}

#[cfg(test)]
impl Old {
    /// An old process of this user with `pid` and the instance id `instance`, asked on
    /// `socket` (tests of what follows each of its states).
    pub(crate) fn for_tests(pid: u32, instance: &str, socket: std::path::PathBuf) -> Old {
        Old {
            pid: i32::try_from(pid).ok(),
            uid: euid(),
            instance: instance.to_string(),
            socket,
            going: None,
            blind_wait: BLIND_WAIT,
        }
    }
}

/// The peer pid as the kernel gave it, when it names one process: 0 (a peer in another
/// pid namespace) and below are no pid (signal 0 to them reaches a process group, which
/// would read as alive forever).
fn peer_pid(pid: Option<i32>) -> Option<i32> {
    pid.filter(|p| *p > 0)
}

/// How long one look at the old process's admin socket may take.
const PROBE_WAIT: Duration = Duration::from_secs(2);

/// Without its pid, how long after an old process began to exit (it committed, or
/// drains) it is taken as gone even if nothing shows it: once this process holds the
/// admin socket path, nothing can. It exits within its `drain_cap` (at most 10 minutes)
/// and its last bounded steps (`FINISH_WAIT`, the tarpit release, the ACME shutdown); its
/// ACME is stopped by then. Waiting longer only delays ACME here.
const BLIND_WAIT: Duration = Duration::from_secs(11 * 60);

impl Old {
    /// Whether the old process may still exist. Signal 0 to its pid: no such process is
    /// gone; a refusal (EPERM) is a process of another user, which is the old one only if
    /// that ran as another user (root), else its pid was reused; anything else counts as
    /// alive. A pid reused by a process of the same user (or the old one a zombie) keeps
    /// this waiting: never too early, only too long. Without a pid (a platform that gives
    /// none) the socket decides: nothing listening is gone.
    fn alive(&self) -> Option<bool> {
        let pid = self.pid?;
        Some(
            match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None) {
                Ok(()) => true,
                Err(nix::errno::Errno::ESRCH) => false,
                Err(nix::errno::Errno::EPERM) => self.uid != euid(),
                Err(_) => true,
            },
        )
    }

    /// Where the old process stands. Only an answer carrying its instance id counts as
    /// its own; nothing about the socket alone makes it gone while its pid lives. Without
    /// a pid, it is also gone `BLIND_WAIT` after it was first seen exiting (committed or
    /// draining), unless it shows it serves on without a commit.
    pub(crate) async fn look(&mut self) -> OldState {
        let state = self.probe().await;
        if self.pid.is_some() {
            return state;
        }
        if matches!(state, OldState::Committed | OldState::Draining) {
            self.going.get_or_insert_with(Instant::now);
        }
        match self.going {
            Some(since)
                if state != OldState::NotCommitted && since.elapsed() >= self.blind_wait =>
            {
                note(format!(
                    "anvil: the old anvil's pid is unknown; taking it as gone {}s after it \
                     began to exit",
                    self.blind_wait.as_secs()
                ));
                OldState::Gone
            }
            _ => state,
        }
    }

    /// `look`, once.
    async fn probe(&self) -> OldState {
        let alive = self.alive();
        if alive == Some(false) {
            return OldState::Gone;
        }
        let stream = match tokio::time::timeout(PROBE_WAIT, UnixStream::connect(&self.socket)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e))
                if alive.is_none()
                    && matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
            {
                return OldState::Gone;
            }
            _ => return OldState::Unclear,
        };
        let mut wire = Wire::new(stream);
        let deadline = Instant::now() + PROBE_WAIT;
        let request = serde_json::json!({ "cmd": "show-config" });
        if wire.send(&request, deadline).await.is_err() {
            return OldState::Unclear;
        }
        let Ok((line, fds)) = wire.recv(deadline).await else {
            return OldState::Unclear;
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&line) else {
            return OldState::Unclear;
        };
        if !fds.is_empty() || v["ok"] != true || v["instance"] != self.instance.as_str() {
            return OldState::Unclear;
        }
        match (v["upgrade"].as_str(), v["drain"].as_str()) {
            (Some("committed"), _) => OldState::Committed,
            (Some("under_way"), _) => OldState::UnderWay,
            (Some("none"), Some("serving")) => OldState::NotCommitted,
            (Some("none"), Some(_)) => OldState::Draining,
            _ => OldState::Unclear,
        }
    }

    /// Waits until the old process, which committed the handoff, is gone.
    pub(crate) async fn wait_gone(&mut self) {
        if self.pid.is_none() {
            self.going.get_or_insert_with(Instant::now);
        }
        while self.look().await != OldState::Gone {
            tokio::time::sleep(POLL).await;
        }
    }

    /// The old process's pid, for messages.
    pub(crate) fn pid(&self) -> Option<i32> {
        self.pid
    }
}

/// How often the new process looks at an old one whose state it waits on.
pub(crate) const POLL: Duration = Duration::from_millis(250);

/// `fd` as a listener, once checked to be a TCP socket (IPv4 or IPv6) that listens.
fn listening_tcp(fd: OwnedFd) -> io::Result<std::net::TcpListener> {
    let bad = || fail("a handed descriptor is not a listening TCP socket");
    if rustix::net::sockopt::socket_type(&fd)? != SocketType::STREAM {
        return Err(bad());
    }
    let family = rustix::net::getsockname(&fd)?.address_family();
    if family != rustix::net::AddressFamily::INET && family != rustix::net::AddressFamily::INET6 {
        return Err(bad());
    }
    // Apple declares SO_ACCEPTCONN but does not implement it: there a bound stream socket
    // that does not listen passes, and its accept loop then reports errors.
    #[cfg(not(target_vendor = "apple"))]
    if !rustix::net::sockopt::socket_acceptconn(&fd)? {
        return Err(bad());
    }
    Ok(std::net::TcpListener::from(fd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn old(pid: Option<i32>, uid: u32) -> Old {
        Old {
            pid,
            uid,
            instance: "x".to_string(),
            socket: std::path::PathBuf::from("/nonexistent/anvil-test.sock"),
            going: None,
            blind_wait: BLIND_WAIT,
        }
    }

    /// An admin socket in a private directory that answers every `show-config` with
    /// `drain` and the instance id `instance`, with no upgrade under way.
    async fn answering(instance: &'static str, drain: &'static str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::UnixListener::bind(dir.path().join("s")).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut w = Wire::new(stream);
                let _ = w.recv(soon()).await;
                let upgrade = if drain == "serving" {
                    "none"
                } else {
                    "committed"
                };
                let answer = serde_json::json!({
                    "ok": true, "upgrade": upgrade, "drain": drain, "instance": instance
                });
                let _ = w.send(&answer, soon()).await;
            }
        });
        dir
    }

    /// M1. Regression that fails it: a peer pid of 0 or below is taken for a pid (signal 0
    /// to it reaches a process group, so the old process reads as alive forever); or,
    /// without a pid, the new process waits forever once the admin socket path leads to
    /// itself after a commit (ACME never starts), or takes the old one as gone at once.
    #[tokio::test]
    async fn an_unknown_pid_converges() {
        assert_eq!(peer_pid(Some(0)), None);
        assert_eq!(peer_pid(Some(-1)), None);
        assert_eq!(peer_pid(None), None);
        assert_eq!(peer_pid(Some(4242)), Some(4242));

        // Committed (the wire said so), then its own socket at the path: never the old one.
        let dir = answering("me", "serving").await;
        let mut o = old(None, euid());
        o.socket = dir.path().join("s");
        o.blind_wait = Duration::from_millis(600);
        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), o.wait_gone())
            .await
            .expect("waited forever for an old process without a pid");
        assert!(start.elapsed() >= Duration::from_millis(600));

        // Seen committed on its own socket: gone only once the bound passed.
        let dir = answering("x", "draining").await;
        let mut o = old(None, euid());
        o.socket = dir.path().join("s");
        o.blind_wait = Duration::from_millis(600);
        assert_eq!(o.look().await, OldState::Committed);
        let start = Instant::now();
        while o.look().await != OldState::Gone {
            assert!(start.elapsed() < Duration::from_secs(5), "never gone");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(start.elapsed() >= Duration::from_millis(500));
    }

    /// N1, N5. Regression that fails it: liveness of the old process is judged by
    /// anything but its pid: a process that ended (and was reaped) reads as alive, a live
    /// one as gone, or a refusal (EPERM) is read the wrong way: alive when the old process
    /// ran as another user (root), reused when it ran as this one.
    #[test]
    fn old_process_liveness_is_its_pid() {
        let me = std::process::id() as i32;
        assert_eq!(old(Some(me), euid()).alive(), Some(true));
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let ended = child.id() as i32;
        child.wait().unwrap();
        assert_eq!(old(Some(ended), euid()).alive(), Some(false));
        assert_eq!(old(None, euid()).alive(), None);
        // Where pid 1 belongs to another user (not in a container run as its user), the
        // refusal decides by the old process's uid.
        let probe = nix::sys::signal::kill(nix::unistd::Pid::from_raw(1), None);
        if probe == Err(nix::errno::Errno::EPERM) {
            assert_eq!(old(Some(1), euid().wrapping_add(1)).alive(), Some(true));
            assert_eq!(old(Some(1), euid()).alive(), Some(false));
        }
    }

    /// Security. Regression that fails it: another local user (an `admin_group` member
    /// included) may take the listening sockets, or a peer whose uid is unknown may.
    #[test]
    fn handoff_needs_root_or_the_same_user() {
        assert!(same_user_or_root(Some(0), 501));
        assert!(same_user_or_root(Some(501), 501));
        assert!(!same_user_or_root(Some(502), 501));
        assert!(!same_user_or_root(None, 501));
        assert!(same_user_or_root(Some(0), 0));
        assert!(!same_user_or_root(Some(501), 0));
    }

    fn pair() -> (Wire, Wire) {
        let (a, b) = UnixStream::pair().unwrap();
        (Wire::new(a), Wire::new(b))
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn record() -> Record {
        Record {
            listener: "l".to_string(),
            bind: "127.0.0.1:1".to_string(),
            tls: false,
        }
    }

    /// Security. Regression that fails it: a received socket is not close-on-exec, so a
    /// child process would inherit a listening socket.
    #[tokio::test]
    async fn received_fds_are_close_on_exec() {
        let (mut a, mut b) = pair();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = OwnedFd::from(l.try_clone().unwrap());
        rustix::io::fcntl_setfd(&fd, FdFlags::empty()).unwrap();
        a.send_with(&record(), &fd, soon()).await.unwrap();
        let (_, fds) = b.recv(soon()).await.unwrap();
        assert_eq!(fds.len(), 1);
        let flags = rustix::io::fcntl_getfd(&fds[0]).unwrap();
        assert!(flags.contains(FdFlags::CLOEXEC));
    }

    /// A fake old process on a socket in a private directory: answers the handoff request
    /// for one listener and sends its record with `fds` attached, then waits for the other
    /// side to go. Drops its own copies of `fds` once sent.
    async fn fake_old(fds: Vec<OwnedFd>) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut old = Wire::new(stream);
            let _ = old.recv(soon()).await;
            let hello = Hello {
                ok: true,
                listeners: Some(1),
                error: None,
                instance: Some("fake".to_string()),
            };
            old.send(&hello, soon()).await.unwrap();
            let _ = old.recv(soon()).await;
            let mut line = serde_json::to_vec(&record()).unwrap();
            line.push(b'\n');
            let borrowed: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !borrowed.is_empty() {
                assert!(control.push(SendAncillaryMessage::ScmRights(&borrowed)));
            }
            old.stream.writable().await.unwrap();
            rustix::net::sendmsg(
                &old.stream,
                &[IoSlice::new(&line)],
                &mut control,
                SendFlags::empty(),
            )
            .unwrap();
            drop(borrowed);
            drop(fds);
            let _ = old.recv(soon()).await;
        });
        (dir, path)
    }

    /// Whether every copy of a pipe's write end is closed: its read end then sees EOF.
    async fn all_closed(reader: std::io::PipeReader) -> bool {
        let read = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut reader, &mut out).map(|_| out.is_empty())
        });
        matches!(
            tokio::time::timeout(Duration::from_secs(5), read).await,
            Ok(Ok(Ok(true)))
        )
    }

    /// Security. Regression that fails it: a listener record with no socket, or with more
    /// than one, is accepted, or a descriptor beyond the one a record may carry is kept
    /// open (a leak, or a socket the new process never meant to hold).
    #[tokio::test]
    async fn a_record_must_carry_exactly_one_socket() {
        let (dir, path) = fake_old(Vec::new()).await;
        let e = request_handoff(&path, Duration::from_secs(5)).await.err();
        assert!(e.is_some_and(|e| e.to_string().contains("exactly one")));
        drop(dir);

        let (reader, writer) = std::io::pipe().unwrap();
        let writer = OwnedFd::from(writer);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fds = vec![OwnedFd::from(l), writer.try_clone().unwrap()];
        drop(writer);
        let (_dir, path) = fake_old(fds).await;
        let e = request_handoff(&path, Duration::from_secs(5)).await.err();
        assert!(e.is_some_and(|e| e.to_string().contains("exactly one")));
        assert!(
            all_closed(reader).await,
            "a refused descriptor was kept open"
        );
    }

    /// Security. Regression that fails it: a handed descriptor that is not a listening TCP
    /// socket is taken as a listener.
    #[tokio::test]
    async fn a_record_must_carry_a_listening_tcp_socket() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_dir, path) = fake_old(vec![OwnedFd::from(udp)]).await;
        let e = request_handoff(&path, Duration::from_secs(5)).await.err();
        assert!(e.is_some_and(|e| e.to_string().contains("not a listening TCP socket")));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (_dir, path) = fake_old(vec![OwnedFd::from(l)]).await;
        let h = request_handoff(&path, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(h.received.len(), 1);
        assert_eq!(h.received[0].listener.local_addr().unwrap().port(), port);
    }

    /// Security. Regression that fails it: more descriptors than the read can hold are
    /// silently truncated instead of failing the handoff.
    #[tokio::test]
    async fn too_many_fds_fail() {
        let (a, mut b) = pair();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let many = [l.as_fd(); MAX_FDS_PER_READ + 4];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&many)));
        rustix::net::sendmsg(
            &a.stream,
            &[IoSlice::new(b"{}\n")],
            &mut control,
            SendFlags::empty(),
        )
        .unwrap();
        assert!(b.recv(soon()).await.is_err());
    }

    /// Security. Regression that fails it: a descriptor that is not a listening TCP socket
    /// (a pipe, a UDP socket or, off Apple, a bound socket that does not listen) is
    /// served as a listener.
    #[test]
    fn only_listening_tcp_sockets_are_taken() {
        let (_, writer) = std::io::pipe().unwrap();
        assert!(listening_tcp(OwnedFd::from(writer)).is_err());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(listening_tcp(OwnedFd::from(udp)).is_err());
        #[cfg(not(target_vendor = "apple"))]
        {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let fd = s.as_fd().try_clone_to_owned().unwrap();
            assert!(listening_tcp(fd).is_err());
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let taken = listening_tcp(OwnedFd::from(l)).unwrap();
        assert_eq!(taken.local_addr().unwrap().port(), port);
        assert!(taken.as_raw_fd() >= 0);
    }

    /// Security. Regression that fails it: a line with no end is buffered without bound.
    #[tokio::test]
    async fn lines_are_bounded() {
        let (mut a, mut b) = pair();
        let long = vec![b'x'; MAX_LINE * 4];
        let sending = tokio::spawn(async move {
            let _ = a.stream.write_all(&long).await;
            a
        });
        let e = b.recv(soon()).await.unwrap_err();
        assert!(e.to_string().contains("over"), "{e}");
        drop(sending);
    }

    /// Regression that fails it: a read waits for a silent peer without a bound.
    #[tokio::test]
    async fn reads_are_bounded_in_time() {
        let (_a, mut b) = pair();
        let read = b.recv(Instant::now() + Duration::from_millis(200));
        let e = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .expect("the read was not bounded")
            .unwrap_err();
        assert!(e.to_string().contains("timed out"), "{e}");
    }
}
