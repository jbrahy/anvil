//! The open-file limit: read once at startup and raised from soft to hard.
//! After `confine`, seccomp forbids `prlimit64`, so nothing here runs later.

use std::io;

fn get() -> io::Result<libc::rlimit> {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a valid, writable rlimit for the duration of the call.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
    if rc == 0 {
        Ok(rl)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set(rl: &libc::rlimit) -> io::Result<()> {
    // SAFETY: `rl` is a valid rlimit that the call only reads.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, rl) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// macOS refuses a soft limit above `kern.maxfilesperproc`, even when the
/// hard limit is unlimited.
#[cfg(target_os = "macos")]
fn per_process_cap() -> Option<libc::rlim_t> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated, `value` and `len` are valid and
    // `len` is the size of `value`; no new value is written.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || value <= 0 {
        return None;
    }
    libc::rlim_t::try_from(value).ok()
}

#[cfg(not(target_os = "macos"))]
fn per_process_cap() -> Option<libc::rlim_t> {
    None
}

fn to_usize(v: libc::rlim_t) -> usize {
    if v == libc::RLIM_INFINITY {
        return usize::MAX;
    }
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// The highest soft limit this process may set.
fn ceiling(rl: &libc::rlimit) -> libc::rlim_t {
    match per_process_cap() {
        Some(cap) => rl.rlim_max.min(cap),
        None => rl.rlim_max,
    }
}

/// The soft open-file limit in force now.
pub fn soft_fd_limit() -> io::Result<usize> {
    Ok(to_usize(get()?.rlim_cur))
}

/// The hard open-file limit, capped on macOS at `kern.maxfilesperproc`.
pub fn hard_fd_limit() -> io::Result<usize> {
    Ok(to_usize(ceiling(&get()?)))
}

/// Raise the soft open-file limit to the hard limit (capped on macOS at
/// `kern.maxfilesperproc`) and return the soft limit now in force.
///
/// An `Err` means either the limit could not be read or the raise failed. In
/// the second case the old soft limit still holds: log the error, then call
/// `soft_fd_limit()` for the value in force, before `confine`.
pub fn raise_fd_limit() -> io::Result<usize> {
    let rl = get()?;
    let target = ceiling(&rl);
    if rl.rlim_cur != libc::RLIM_INFINITY && rl.rlim_cur < target {
        set(&libc::rlimit {
            rlim_cur: target,
            rlim_max: rl.rlim_max,
        })?;
    }
    soft_fd_limit()
}
