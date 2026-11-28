//! systemd socket activation (`LISTEN_FDS`) and readiness notification (`NOTIFY_SOCKET`).

use crate::drain::note;
use std::io;
use std::net::TcpListener;

/// Most sockets anvil takes from systemd.
const MAX_FDS: usize = 1024;

/// The listening sockets systemd passed to this process: `None` unless `LISTEN_PID` is
/// set and is this process's pid (sockets passed to another process are not taken, and
/// their presence is no error). Each must be a listening TCP socket; `LISTEN_FDS` must be
/// a count from 1 to 1024, and descriptors start at 3 (`LISTEN_FDS_FIRST_FD` is refused).
/// Removes `LISTEN_PID` and `LISTEN_FDS` from the environment, so call it once, before any
/// other thread runs.
pub fn systemd_listeners() -> io::Result<Option<Vec<TcpListener>>> {
    let Some(pid) = std::env::var_os("LISTEN_PID") else {
        return Ok(None);
    };
    if pid.to_str().and_then(|p| p.parse::<u32>().ok()) != Some(std::process::id()) {
        return Ok(None);
    }
    let bad = |why: &str| io::Error::other(format!("systemd socket activation: {why}"));
    if std::env::var_os("LISTEN_FDS_FIRST_FD").is_some() {
        return Err(bad("LISTEN_FDS_FIRST_FD is not supported"));
    }
    let count = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| (1..=MAX_FDS).contains(n))
        .ok_or_else(|| bad("LISTEN_FDS is not a count from 1 to 1024"))?;
    let mut fds = listenfd::ListenFd::from_env();
    if fds.len() != count {
        return Err(bad("LISTEN_FDS changed while it was read"));
    }
    let mut listeners = Vec::with_capacity(count);
    for i in 0..count {
        let fd = 3 + i;
        let listener = fds
            .take_tcp_listener(i)
            .map_err(|e| bad(&format!("descriptor {fd}: {e}")))?
            .ok_or_else(|| bad(&format!("descriptor {fd} is missing")))?;
        #[cfg(not(target_vendor = "apple"))]
        if !rustix::net::sockopt::socket_acceptconn(&listener)? {
            return Err(bad(&format!("descriptor {fd} is not listening")));
        }
        listener.set_nonblocking(true)?;
        listeners.push(listener);
    }
    Ok(Some(listeners))
}

/// Sends `state` (lines such as `READY=1`) to systemd's `NOTIFY_SOCKET`: an absolute path,
/// or `@name` for an abstract socket (Linux). No `NOTIFY_SOCKET` does nothing. Never
/// blocks, and a failure is only reported on stderr: serving goes on.
pub(crate) fn notify(state: &str) {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(e) = send(&target, state.as_bytes()) {
        note(format!("anvil: systemd notification not sent: {e}"));
    }
}

fn send(target: &std::ffi::OsStr, message: &[u8]) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let socket = std::os::unix::net::UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    let bytes = target.as_bytes();
    if let Some(name) = bytes.strip_prefix(b"@") {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            socket.send_to_addr(message, &addr)?;
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            return Err(io::Error::other("abstract sockets are Linux only"));
        }
    }
    if !bytes.starts_with(b"/") {
        return Err(io::Error::other("NOTIFY_SOCKET is not an absolute path"));
    }
    socket.send_to(message, std::path::Path::new(target))?;
    Ok(())
}
