//! Seccomp: an allowlist of the system calls anvil makes once it is confined, one list per
//! architecture, derived from strace of the real server (see the Task 4 report).
//!
//! Two filters are installed, in this order, on the single thread before any other exists:
//! 1. `clone3` answers ENOSYS (on musl builds `tkill` too, see below) and everything else
//!    is allowed. glibc then falls back to `clone`, whose flags (unlike `clone3`'s, which
//!    sit in memory) a filter can check.
//! 2. The allowlist: any other call, or a call from another ABI (audit architecture, or the
//!    x32 bit on x86_64), kills the whole process (`SECCOMP_RET_KILL_PROCESS`). It allows
//!    `clone3`, because the strictest answer of all filters wins and a kill there would
//!    override the ENOSYS.
//!
//! The kernel logs a kill as audit type 1326 (`kill_process` is in
//! `/proc/sys/kernel/seccomp/actions_logged` by default), with the call's number, and the
//! process ends by SIGSYS (systemd: `status=31/SYS`). The allowlist is installed after
//! Landlock, so neither the Landlock calls nor `seccomp` itself need to be allowed.

/// What installing the filters did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Installed {
    /// System calls the allowlist lets through, some only with given arguments.
    pub syscalls: usize,
    /// Set when this architecture's list has not been run under a real kernel of it.
    pub unverified: Option<String>,
}

/// Why this build has no allowlist for the architecture it runs on, `None` when it has one.
/// Seccomp is then skipped as a whole, never applied in part.
pub(crate) fn unsupported_arch() -> Option<String> {
    if cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        None
    } else {
        Some(format!(
            "this build has no seccomp allowlist for the {} architecture",
            std::env::consts::ARCH
        ))
    }
}

/// What [`apply_seccomp`] would report, installing nothing.
pub(crate) fn planned() -> Result<Installed, String> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    {
        Ok(linux::planned())
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )))]
    {
        Err(unsupported_arch().unwrap_or_else(|| "not Linux".to_owned()))
    }
}

/// Installs both filters on the calling thread (inherited by every thread it starts).
pub(crate) fn apply_seccomp() -> Result<Installed, String> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    {
        linux::apply()
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )))]
    {
        Err(unsupported_arch().unwrap_or_else(|| "not Linux".to_owned()))
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub(crate) mod linux {
    use std::collections::BTreeMap;

    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    /// (number, name) pairs.
    pub(crate) type Table = &'static [(i64, &'static str)];

    macro_rules! table {
        ($($name:ident),* $(,)?) => {
            &[$((libc::$name as i64, stringify!($name)),)*]
        };
    }

    /// Allowed with any arguments, on both architectures. Files and sockets are reached
    /// only through descriptors and paths Landlock confines; the evidence for each entry is
    /// in the Task 4 report.
    const COMMON: Table = table![
        // Files.
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_pread64,
        SYS_lseek,
        SYS_close,
        SYS_openat,
        SYS_fstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_getdents64,
        SYS_readlinkat,
        SYS_unlinkat,
        SYS_mkdirat,
        SYS_symlinkat,
        SYS_fsync,
        SYS_fdatasync,
        SYS_getcwd,
        // Sockets (creation is filtered below).
        SYS_accept4,
        SYS_bind,
        SYS_listen,
        SYS_connect,
        SYS_getsockname,
        SYS_getsockopt,
        SYS_setsockopt,
        SYS_shutdown,
        SYS_sendto,
        SYS_recvfrom,
        SYS_sendmsg,
        SYS_recvmsg,
        SYS_sendmmsg,
        // Event loop and the glibc resolver.
        SYS_epoll_create1,
        SYS_epoll_ctl,
        SYS_epoll_pwait,
        SYS_epoll_pwait2,
        SYS_eventfd2,
        SYS_ppoll,
        // Memory (mmap and mprotect are filtered below).
        SYS_brk,
        SYS_munmap,
        SYS_madvise,
        SYS_mremap,
        // Threads. clone3 only ever answers ENOSYS (the first filter).
        SYS_clone3,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_exit,
        SYS_exit_group,
        SYS_futex,
        SYS_sched_yield,
        SYS_sched_getaffinity,
        SYS_gettid,
        SYS_getpid,
        SYS_geteuid,
        SYS_uname,
        SYS_getrandom,
        // Signals.
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_restart_syscall,
        // Time: the vDSO answers these, and falls back to the call on some clock sources.
        SYS_clock_gettime,
        SYS_clock_getres,
        SYS_gettimeofday,
        SYS_clock_nanosleep,
        SYS_nanosleep,
    ];

    /// glibc's `rename` uses `renameat` where the kernel has it; the libc crate lacks the
    /// constant for aarch64 (asm/unistd_64.h: `__NR_renameat 38`).
    #[cfg(target_arch = "aarch64")]
    const ARCH_ONLY: Table = &[(38, "SYS_renameat")];

    /// glibc and musl call the older call wherever `__NR_<name>` exists, so on x86_64 the
    /// same operations arrive by these numbers (musl's `open`, `stat`, `lstat`, `rename`,
    /// `readlink` in realpath, `poll` in its resolver). Each grants nothing its `*at`,
    /// `ppoll` or `epoll_pwait` form above does not.
    #[cfg(target_arch = "x86_64")]
    const ARCH_ONLY: Table = table![
        SYS_open,
        SYS_renameat,
        SYS_rename,
        SYS_unlink,
        SYS_rmdir,
        SYS_mkdir,
        SYS_symlink,
        SYS_readlink,
        SYS_stat,
        SYS_lstat,
        SYS_poll,
        SYS_epoll_wait,
        SYS_time,
    ];

    #[cfg(target_arch = "aarch64")]
    pub(crate) const ARCH: TargetArch = TargetArch::aarch64;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const ARCH: TargetArch = TargetArch::x86_64;

    /// The audit architecture the filters accept (the tests evaluate the programs with it).
    #[cfg(all(test, target_arch = "aarch64"))]
    pub(crate) const AUDIT_ARCH: u32 = 183 | 0x8000_0000 | 0x4000_0000;
    #[cfg(all(test, target_arch = "x86_64"))]
    pub(crate) const AUDIT_ARCH: u32 = 62 | 0x8000_0000 | 0x4000_0000;

    /// aarch64 with glibc and with musl: derived from, and run by, the full suite on a real
    /// kernel (the musl build in an Alpine container, see the Task 4 fix report).
    #[cfg(target_arch = "aarch64")]
    const UNVERIFIED: Option<&str> = None;
    /// x86_64 (glibc or musl): derived from the aarch64 evidence and the C library's x86_64
    /// sources, and checked by evaluating the compiled program, but no x86_64 kernel has run
    /// it: the emulator available (Rosetta) refuses seccomp.
    #[cfg(all(target_arch = "x86_64", target_env = "musl"))]
    const UNVERIFIED: Option<&str> = Some(
        "the x86_64 musl allowlist has not been run under a real x86_64 kernel: a call it \
         lacks kills the process (SIGSYS, audit type 1326 names the call)",
    );
    #[cfg(all(target_arch = "x86_64", not(target_env = "musl")))]
    const UNVERIFIED: Option<&str> = Some(
        "the x86_64 allowlist has not been run under a real x86_64 kernel: a call it lacks \
         kills the process (SIGSYS, audit type 1326 names the call)",
    );

    /// Calls allowed only with the arguments shown, on both architectures. `Dword` compares
    /// the low 32 bits, which is what the kernel reads for each of these arguments (int,
    /// unsigned int, or flags it truncates), so stale high bits never cause a kill.
    // libc::Ioctl is c_ulong on glibc (a no-op cast here) and c_int on musl.
    #[allow(clippy::unnecessary_cast)]
    fn conditioned(pid: u32) -> Vec<(i64, Vec<SeccompRule>)> {
        let exec = libc::PROT_EXEC as u64;
        let wx = (libc::PROT_WRITE | libc::PROT_EXEC) as u64;
        let anonymous = libc::MAP_ANONYMOUS as u64;
        let thread = libc::CLONE_THREAD as u64;
        let mut socket = vec![rule(&[eq(0, libc::AF_UNIX as u64)])];
        // IPv4 and IPv6 with the default protocol, TCP or UDP only: an ICMP "ping" socket
        // (SOCK_DGRAM, IPPROTO_ICMP or ICMPV6, open to unprivileged users where
        // net.ipv4.ping_group_range allows it) is refused, as are raw protocols.
        for family in [libc::AF_INET, libc::AF_INET6] {
            for protocol in [0, libc::IPPROTO_TCP, libc::IPPROTO_UDP] {
                socket.push(rule(&[eq(0, family as u64), eq(2, protocol as u64)]));
            }
        }
        // Route netlink, which glibc's getaddrinfo uses to order addresses (RFC 3484).
        socket.push(rule(&[
            eq(0, libc::AF_NETLINK as u64),
            eq(2, libc::NETLINK_ROUTE as u64),
        ]));
        #[cfg_attr(not(target_env = "musl"), allow(unused_mut))]
        let mut all = vec![
            // Threads only: a new process (fork, vfork, posix_spawn) lacks CLONE_THREAD.
            (libc::SYS_clone, vec![rule(&[masked(0, thread, thread)])]),
            // Unix (admin socket, upgrade, sd_notify), IPv4 and IPv6 (listeners, upstreams,
            // DNS) and route netlink. Packet sockets and other netlink families are refused.
            (libc::SYS_socket, socket),
            // The commands std, tokio, glibc and musl use on descriptors (seen: GETFD, SETFD,
            // GETFL, SETFL, DUPFD_CLOEXEC; DUPFD is musl's dup fallback). Refused among the
            // rest: F_SETOWN, F_SETOWN_EX and F_SETSIG (they redirect SIGIO and SIGURG to
            // any process, which would bypass the kill rule), leases, notify, locks and
            // pipe sizes. 64-bit targets have no fcntl64.
            (
                libc::SYS_fcntl,
                one_of(
                    1,
                    &[
                        libc::F_DUPFD as u64,
                        libc::F_DUPFD_CLOEXEC as u64,
                        libc::F_GETFD as u64,
                        libc::F_SETFD as u64,
                        libc::F_GETFL as u64,
                        libc::F_SETFL as u64,
                    ],
                ),
            ),
            // tokio's signal and wakeup pipes.
            (
                libc::SYS_socketpair,
                vec![rule(&[eq(0, libc::AF_UNIX as u64)])],
            ),
            // FIONBIO: non-blocking sockets. FIONREAD: glibc's resolver sizes each answer.
            // FIOCLEX and FIONCLEX: std's close-on-exec fallback. TCGETS (glibc) and
            // TIOCGWINSZ (musl, also its stdout line buffering check): isatty, reads.
            (
                libc::SYS_ioctl,
                one_of(
                    1,
                    &[
                        libc::FIONBIO as u64,
                        libc::FIONREAD as u64,
                        libc::FIOCLEX as u64,
                        libc::FIONCLEX as u64,
                        libc::TCGETS as u64,
                        libc::TIOCGWINSZ as u64,
                    ],
                ),
            ),
            // Thread names (std, tokio) and, when glibc.mem.decorate_maps is set, glibc's
            // names for thread stacks and arenas. Nothing else (dumpable, ptracer, mm,
            // seccomp, capabilities) is reachable.
            (
                libc::SYS_prctl,
                one_of(
                    0,
                    &[
                        libc::PR_SET_NAME as u64,
                        libc::PR_GET_NAME as u64,
                        libc::PR_SET_VMA as u64,
                    ],
                ),
            ),
            // No new executable memory except a file mapped read and execute: glibc maps an
            // NSS module (dlopen) that way on the first lookup after startup. Anonymous
            // executable memory, writable and executable at once, and mprotect to
            // executable (map writable, write, then make it executable) are refused.
            (
                libc::SYS_mmap,
                vec![
                    rule(&[masked(2, exec, 0)]),
                    rule(&[masked(2, wx, exec), masked(3, anonymous, 0)]),
                ],
            ),
            (libc::SYS_mprotect, vec![rule(&[masked(2, exec, 0)])]),
            // Signal 0 only: the binary upgrade's liveness probe of the old process.
            (libc::SYS_kill, vec![rule(&[eq(1, 0)])]),
            // This process only: abort (a panic with panic=abort, a failed allocation, a
            // stack overflow) raises SIGABRT with tgkill on itself.
            (libc::SYS_tgkill, vec![rule(&[eq(0, u64::from(pid))])]),
        ];
        // musl's raise and abort signal with tkill(own tid). tkill takes a bare thread id,
        // which a filter cannot tie to this process, so it is never delivered: the first
        // filter answers it with an error (see `ERRNO_FIRST`), and it is allowed here only so
        // that this answer wins over the kill. musl's abort then falls through to its
        // built-in crash, and the process still dies by a fault signal, never by SIGSYS.
        #[cfg(target_env = "musl")]
        all.push((libc::SYS_tkill, Vec::new()));
        all
    }

    fn eq(index: u8, value: u64) -> SeccompCondition {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
            .expect("argument index below 6")
    }

    fn masked(index: u8, mask: u64, value: u64) -> SeccompCondition {
        SeccompCondition::new(
            index,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(mask),
            value,
        )
        .expect("argument index below 6")
    }

    fn rule(conditions: &[SeccompCondition]) -> SeccompRule {
        SeccompRule::new(conditions.to_vec()).expect("at least one condition")
    }

    fn one_of(index: u8, values: &[u64]) -> Vec<SeccompRule> {
        values.iter().map(|v| rule(&[eq(index, *v)])).collect()
    }

    /// Every allowed call, with the rules of the conditioned ones (empty: any arguments).
    pub(crate) fn rules(pid: u32) -> BTreeMap<i64, Vec<SeccompRule>> {
        let mut all = BTreeMap::new();
        for (nr, _) in COMMON.iter().chain(ARCH_ONLY) {
            all.insert(*nr, Vec::new());
        }
        for (nr, rules) in conditioned(pid) {
            let previous = all.insert(nr, rules);
            debug_assert!(previous.is_none(), "{nr} listed twice");
        }
        all
    }

    /// Plain entries, by name, for the tests.
    #[cfg(test)]
    pub(crate) fn plain() -> impl Iterator<Item = (i64, &'static str)> {
        COMMON
            .iter()
            .chain(ARCH_ONLY)
            .map(|(nr, name)| (*nr, name.trim_start_matches("SYS_")))
    }

    /// What the first filter answers with ENOSYS: clone3 (glibc falls back to clone), and on
    /// musl tkill (no signal delivered; musl's abort then crashes on its own).
    #[cfg(not(target_env = "musl"))]
    pub(crate) const ERRNO_FIRST: &[i64] = &[libc::SYS_clone3];
    #[cfg(target_env = "musl")]
    pub(crate) const ERRNO_FIRST: &[i64] = &[libc::SYS_clone3, libc::SYS_tkill];

    /// The two programs, in installation order: `ERRNO_FIRST` answers ENOSYS, then the
    /// allowlist. `pid` is the process's own, for tgkill.
    pub(crate) fn programs(pid: u32) -> Result<[BpfProgram; 2], String> {
        let enosys = SeccompFilter::new(
            ERRNO_FIRST.iter().map(|nr| (*nr, Vec::new())).collect(),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::ENOSYS as u32),
            ARCH,
        )
        .and_then(BpfProgram::try_from)
        .map_err(|e| format!("building the ENOSYS filter: {e}"))?;
        let allow = SeccompFilter::new(
            rules(pid),
            SeccompAction::KillProcess,
            SeccompAction::Allow,
            ARCH,
        )
        .and_then(BpfProgram::try_from)
        .map_err(|e| format!("building the allowlist: {e}"))?;
        Ok([enosys, allow])
    }

    pub(super) fn apply() -> Result<super::Installed, String> {
        // Both are built before either is installed, so a build error changes nothing.
        let [enosys, allow] = programs(std::process::id())?;
        seccompiler::apply_filter(&enosys)
            .map_err(|e| format!("installing the ENOSYS filter: {e}"))?;
        seccompiler::apply_filter(&allow).map_err(|e| {
            format!(
                "installing the allowlist: {e} (only the first filter is in place, which \
                 allows every call but the ones it answers with ENOSYS)"
            )
        })?;
        Ok(planned())
    }

    /// What installing the filters in this process reports.
    pub(super) fn planned() -> super::Installed {
        super::Installed {
            syscalls: rules(std::process::id()).len(),
            unverified: UNVERIFIED.map(str::to_owned),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_architecture_without_a_list_is_unsupported() {
        let expected = !cfg!(any(target_arch = "aarch64", target_arch = "x86_64"));
        assert_eq!(super::unsupported_arch().is_some(), expected);
    }

    /// The compiled programs as the kernel would run them. Linux on aarch64 or x86_64 only
    /// (the lists use that target's call numbers); reported ignored elsewhere.
    macro_rules! on_the_programs {
        ($($(#[$doc:meta])* $name:ident),* $(,)?) => {$(
            $(#[$doc])*
            #[test]
            #[cfg_attr(
                not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
                ignore = "Linux on aarch64 or x86_64 only"
            )]
            fn $name() {
                #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
                eval::$name();
            }
        )*};
    }

    on_the_programs!(
        /// Regression: a listed call killed, or clone3 allowed (it would bypass the clone
        /// flag check) instead of answering ENOSYS.
        every_plain_entry_is_allowed_and_clone3_answers_enosys,
        /// Regression: any of exec, fork, ptrace, mount, module, bpf, io_uring and the other
        /// listed calls added to the allowlist.
        never_allowed_calls_kill,
        /// Regression: the architecture check missing, or x32 numbers accepted.
        other_abis_are_killed,
        /// Regression: an argument condition dropped or widened (clone without
        /// CLONE_THREAD, other socket families, ioctl requests, prctl options, W and X
        /// together, real signals, signals to other processes).
        arguments_are_checked,
        the_programs_fit_and_are_installed_in_order,
    );

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    mod eval {
        //! The compiled programs, run by a small interpreter of the instructions seccompiler
        //! emits. Pure computation: under an emulator that refuses seccomp (Rosetta), this
        //! still checks what an x86_64 kernel would be given.
        use super::super::linux::{AUDIT_ARCH, plain, programs, rules};
        use seccompiler::sock_filter;

        const ALLOW: u32 = 0x7fff_0000;
        const KILL: u32 = 0x8000_0000;
        const ENOSYS: u32 = 0x0005_0000 | libc::ENOSYS as u32;
        const PID: u32 = 4242;

        /// One program's answer for a call.
        fn run(program: &[sock_filter], arch: u32, nr: i64, args: [u64; 6]) -> u32 {
            let mut data = [0u8; 64];
            data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
            data[4..8].copy_from_slice(&arch.to_le_bytes());
            for (i, a) in args.iter().enumerate() {
                data[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes());
            }
            let word = |k: u32| {
                let k = k as usize;
                u32::from_le_bytes(data[k..k + 4].try_into().unwrap())
            };
            let (mut acc, mut pc) = (0u32, 0usize);
            loop {
                let i = &program[pc];
                let jump = |taken: bool| 1 + usize::from(if taken { i.jt } else { i.jf });
                pc += match i.code {
                    0x20 => {
                        acc = word(i.k);
                        1
                    }
                    0x54 => {
                        acc &= i.k;
                        1
                    }
                    0x05 => 1 + i.k as usize,
                    0x15 => jump(acc == i.k),
                    0x25 => jump(acc > i.k),
                    0x35 => jump(acc >= i.k),
                    0x06 => return i.k,
                    other => panic!("instruction {other:#x} not interpreted"),
                };
            }
        }

        /// The kernel's answer with both filters: the strictest action wins.
        fn verdict(arch: u32, nr: i64, args: [u64; 6]) -> u32 {
            programs(PID)
                .unwrap()
                .iter()
                .map(|p| run(p, arch, nr, args))
                .min_by_key(|r| (r & 0xffff_0000) as i32)
                .unwrap()
        }

        fn call(nr: i64, args: [u64; 6]) -> u32 {
            verdict(AUDIT_ARCH, nr, args)
        }

        const NONE: [u64; 6] = [0; 6];

        fn with(index: usize, value: u64) -> [u64; 6] {
            let mut a = NONE;
            a[index] = value;
            a
        }

        pub(super) fn every_plain_entry_is_allowed_and_clone3_answers_enosys() {
            for (nr, name) in plain() {
                let expected = if nr == libc::SYS_clone3 {
                    ENOSYS
                } else {
                    ALLOW
                };
                assert_eq!(call(nr, NONE), expected, "{name}");
            }
            // Outside the loop, so removing clone3 from the table cannot hide it.
            assert_eq!(call(libc::SYS_clone3, NONE), ENOSYS);
            // The calls a static musl build makes on x86_64 by their older numbers (from
            // the audit of its binary); likewise named, so dropping one is seen.
            #[cfg(target_arch = "x86_64")]
            for nr in [
                libc::SYS_open,
                libc::SYS_stat,
                libc::SYS_lstat,
                libc::SYS_poll,
                libc::SYS_rename,
                libc::SYS_unlink,
                libc::SYS_rmdir,
                libc::SYS_mkdir,
                libc::SYS_symlink,
                libc::SYS_readlink,
            ] {
                assert_eq!(call(nr, NONE), ALLOW, "{nr}");
            }
        }

        /// Fails if one of these is ever added: anvil starts no program and needs none.
        pub(super) fn never_allowed_calls_kill() {
            let mut never = vec![
                libc::SYS_execve,
                libc::SYS_execveat,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
                libc::SYS_mount,
                libc::SYS_umount2,
                libc::SYS_pivot_root,
                libc::SYS_chroot,
                libc::SYS_init_module,
                libc::SYS_finit_module,
                libc::SYS_delete_module,
                libc::SYS_bpf,
                libc::SYS_perf_event_open,
                libc::SYS_userfaultfd,
                libc::SYS_kexec_load,
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                libc::SYS_personality,
                libc::SYS_unshare,
                libc::SYS_setns,
                libc::SYS_keyctl,
                libc::SYS_add_key,
                libc::SYS_request_key,
                libc::SYS_seccomp,
                libc::SYS_landlock_create_ruleset,
                libc::SYS_landlock_add_rule,
                libc::SYS_landlock_restrict_self,
                libc::SYS_setuid,
                libc::SYS_setgid,
                libc::SYS_setresuid,
                libc::SYS_setresgid,
                libc::SYS_capset,
                libc::SYS_pidfd_open,
                libc::SYS_pidfd_getfd,
                libc::SYS_kcmp,
                libc::SYS_open_by_handle_at,
                libc::SYS_name_to_handle_at,
                libc::SYS_memfd_create,
                libc::SYS_memfd_secret,
                libc::SYS_pkey_mprotect,
                libc::SYS_remap_file_pages,
                libc::SYS_shmat,
                libc::SYS_swapon,
                libc::SYS_reboot,
                libc::SYS_settimeofday,
                libc::SYS_clock_settime,
                libc::SYS_sethostname,
                libc::SYS_syslog,
                libc::SYS_acct,
                libc::SYS_mbind,
                libc::SYS_move_pages,
                libc::SYS_migrate_pages,
                libc::SYS_process_madvise,
                libc::SYS_rt_sigqueueinfo,
                libc::SYS_rt_tgsigqueueinfo,
                libc::SYS_wait4,
                libc::SYS_waitid,
                libc::SYS_mknodat,
                libc::SYS_fchmodat,
                libc::SYS_fchownat,
                libc::SYS_linkat,
            ];
            // On musl the first filter answers tkill with ENOSYS and the allowlist lets it
            // through only so that answer wins (checked in arguments_are_checked).
            #[cfg(not(target_env = "musl"))]
            never.push(libc::SYS_tkill);
            // The libc crate has no musl aarch64 constant for it.
            #[cfg(not(all(target_env = "musl", target_arch = "aarch64")))]
            never.push(libc::SYS_kexec_file_load);
            #[cfg(target_arch = "x86_64")]
            never.extend([
                libc::SYS_fork,
                libc::SYS_vfork,
                libc::SYS_iopl,
                libc::SYS_ioperm,
                libc::SYS_modify_ldt,
                libc::SYS_uselib,
                libc::SYS_arch_prctl,
            ]);
            never.sort();
            let allowed = rules(PID);
            for nr in never {
                assert!(!allowed.contains_key(&nr), "{nr} is allowed");
                assert_eq!(call(nr, NONE), KILL, "{nr}");
            }
        }

        /// Regression: a filter without the architecture check lets a call of another ABI
        /// through under a number that means something else there. Each program is checked
        /// on its own, so one filter's check cannot hide the other's missing.
        pub(super) fn other_abis_are_killed() {
            const I386: u32 = 3 | 0x4000_0000;
            const ARM: u32 = 40 | 0x4000_0000;
            const X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
            const AARCH64: u32 = 183 | 0x8000_0000 | 0x4000_0000;
            for program in programs(PID).unwrap() {
                for arch in [I386, ARM, X86_64, AARCH64] {
                    let got = run(&program, arch, libc::SYS_getpid, NONE);
                    if arch == AUDIT_ARCH {
                        assert_eq!(got, ALLOW, "{arch:#x}");
                    } else {
                        assert_eq!(got, KILL, "{arch:#x}");
                    }
                }
            }
            // x32 on x86_64: the same audit architecture, the number with bit 30 set.
            assert_eq!(call(libc::SYS_getpid | 0x4000_0000, NONE), KILL);
            assert_eq!(call(libc::SYS_read | 0x4000_0000, NONE), KILL);
        }

        // libc::Ioctl is c_ulong on glibc (a no-op cast here) and c_int on musl.
        #[allow(clippy::unnecessary_cast)]
        pub(super) fn arguments_are_checked() {
            let flags = (libc::CLONE_VM
                | libc::CLONE_FS
                | libc::CLONE_FILES
                | libc::CLONE_SIGHAND
                | libc::CLONE_THREAD
                | libc::CLONE_SYSVSEM
                | libc::CLONE_SETTLS
                | libc::CLONE_PARENT_SETTID
                | libc::CLONE_CHILD_CLEARTID) as u64;
            // asm-generic/fcntl.h, the same on aarch64 and x86_64 (not in the libc crate).
            const F_SETSIG: u64 = 10;
            const F_SETOWN_EX: u64 = 15;
            let anon = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
            let private = libc::MAP_PRIVATE as u64;
            let inet = libc::AF_INET as u64;
            let inet6 = libc::AF_INET6 as u64;
            let cases: &[(&str, i64, [u64; 6], u32)] = &[
                ("clone thread", libc::SYS_clone, with(0, flags), ALLOW),
                (
                    "clone process",
                    libc::SYS_clone,
                    with(0, flags & !(libc::CLONE_THREAD as u64)),
                    KILL,
                ),
                (
                    "posix_spawn clone",
                    libc::SYS_clone,
                    with(
                        0,
                        (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64,
                    ),
                    KILL,
                ),
                (
                    "socket inet",
                    libc::SYS_socket,
                    with(0, libc::AF_INET as u64),
                    ALLOW,
                ),
                (
                    "socket inet6",
                    libc::SYS_socket,
                    with(0, libc::AF_INET6 as u64),
                    ALLOW,
                ),
                (
                    "socket unix",
                    libc::SYS_socket,
                    with(0, libc::AF_UNIX as u64),
                    ALLOW,
                ),
                (
                    "socket packet",
                    libc::SYS_socket,
                    with(0, libc::AF_PACKET as u64),
                    KILL,
                ),
                (
                    "socket netlink route",
                    libc::SYS_socket,
                    with(0, libc::AF_NETLINK as u64),
                    ALLOW,
                ),
                (
                    "socket netlink audit",
                    libc::SYS_socket,
                    [
                        libc::AF_NETLINK as u64,
                        3,
                        libc::NETLINK_AUDIT as u64,
                        0,
                        0,
                        0,
                    ],
                    KILL,
                ),
                (
                    "socketpair unix",
                    libc::SYS_socketpair,
                    with(0, libc::AF_UNIX as u64),
                    ALLOW,
                ),
                (
                    "socketpair inet",
                    libc::SYS_socketpair,
                    with(0, libc::AF_INET as u64),
                    KILL,
                ),
                (
                    "ioctl FIONBIO",
                    libc::SYS_ioctl,
                    with(1, libc::FIONBIO as u64),
                    ALLOW,
                ),
                (
                    "ioctl FIONREAD",
                    libc::SYS_ioctl,
                    with(1, libc::FIONREAD as u64),
                    ALLOW,
                ),
                (
                    "ioctl TIOCSTI",
                    libc::SYS_ioctl,
                    with(1, libc::TIOCSTI as u64),
                    KILL,
                ),
                (
                    "ioctl SIOCSIFADDR",
                    libc::SYS_ioctl,
                    with(1, libc::SIOCSIFADDR as u64),
                    KILL,
                ),
                (
                    "prctl PR_SET_NAME",
                    libc::SYS_prctl,
                    with(0, libc::PR_SET_NAME as u64),
                    ALLOW,
                ),
                (
                    "prctl PR_SET_DUMPABLE",
                    libc::SYS_prctl,
                    with(0, libc::PR_SET_DUMPABLE as u64),
                    KILL,
                ),
                (
                    "prctl PR_SET_SECCOMP",
                    libc::SYS_prctl,
                    with(0, libc::PR_SET_SECCOMP as u64),
                    KILL,
                ),
                (
                    "prctl PR_SET_NO_NEW_PRIVS",
                    libc::SYS_prctl,
                    with(0, libc::PR_SET_NO_NEW_PRIVS as u64),
                    KILL,
                ),
                ("mmap rw", libc::SYS_mmap, with(2, 3), ALLOW),
                (
                    "mmap anonymous rw",
                    libc::SYS_mmap,
                    [0, 4096, 3, anon, 0, 0],
                    ALLOW,
                ),
                (
                    "mmap file rx",
                    libc::SYS_mmap,
                    [0, 4096, 5, private, 3, 0],
                    ALLOW,
                ),
                (
                    "mmap anonymous rx",
                    libc::SYS_mmap,
                    [0, 4096, 5, anon, 0, 0],
                    KILL,
                ),
                (
                    "mmap anonymous x",
                    libc::SYS_mmap,
                    [0, 4096, 4, anon, 0, 0],
                    KILL,
                ),
                ("mmap none", libc::SYS_mmap, with(2, 0), ALLOW),
                (
                    "mmap file rwx",
                    libc::SYS_mmap,
                    [0, 4096, 7, private, 3, 0],
                    KILL,
                ),
                (
                    "mmap file wx",
                    libc::SYS_mmap,
                    [0, 4096, 6, private, 3, 0],
                    KILL,
                ),
                ("mprotect none", libc::SYS_mprotect, with(2, 0), ALLOW),
                ("mprotect r", libc::SYS_mprotect, with(2, 1), ALLOW),
                ("mprotect rw", libc::SYS_mprotect, with(2, 3), ALLOW),
                ("mprotect rx", libc::SYS_mprotect, with(2, 5), KILL),
                ("mprotect x", libc::SYS_mprotect, with(2, 4), KILL),
                ("mprotect rwx", libc::SYS_mprotect, with(2, 7), KILL),
                (
                    "fcntl F_GETFD",
                    libc::SYS_fcntl,
                    with(1, libc::F_GETFD as u64),
                    ALLOW,
                ),
                (
                    "fcntl F_SETFL",
                    libc::SYS_fcntl,
                    with(1, libc::F_SETFL as u64),
                    ALLOW,
                ),
                (
                    "fcntl F_DUPFD_CLOEXEC",
                    libc::SYS_fcntl,
                    with(1, libc::F_DUPFD_CLOEXEC as u64),
                    ALLOW,
                ),
                (
                    "fcntl F_SETOWN",
                    libc::SYS_fcntl,
                    with(1, libc::F_SETOWN as u64),
                    KILL,
                ),
                (
                    "fcntl F_SETOWN_EX",
                    libc::SYS_fcntl,
                    with(1, F_SETOWN_EX),
                    KILL,
                ),
                ("fcntl F_SETSIG", libc::SYS_fcntl, with(1, F_SETSIG), KILL),
                (
                    "fcntl F_SETLEASE",
                    libc::SYS_fcntl,
                    with(1, libc::F_SETLEASE as u64),
                    KILL,
                ),
                (
                    "fcntl F_NOTIFY",
                    libc::SYS_fcntl,
                    with(1, libc::F_NOTIFY as u64),
                    KILL,
                ),
                (
                    "fcntl F_SETLK",
                    libc::SYS_fcntl,
                    with(1, libc::F_SETLK as u64),
                    KILL,
                ),
                (
                    "fcntl F_SETPIPE_SZ",
                    libc::SYS_fcntl,
                    with(1, libc::F_SETPIPE_SZ as u64),
                    KILL,
                ),
                (
                    "socket inet tcp",
                    libc::SYS_socket,
                    [inet, 1, 6, 0, 0, 0],
                    ALLOW,
                ),
                (
                    "socket inet udp",
                    libc::SYS_socket,
                    [inet, 2, 17, 0, 0, 0],
                    ALLOW,
                ),
                (
                    "socket inet6 udp",
                    libc::SYS_socket,
                    [inet6, 2, 17, 0, 0, 0],
                    ALLOW,
                ),
                (
                    "socket inet ping",
                    libc::SYS_socket,
                    [inet, 2, 1, 0, 0, 0],
                    KILL,
                ),
                (
                    "socket inet6 ping",
                    libc::SYS_socket,
                    [inet6, 2, 58, 0, 0, 0],
                    KILL,
                ),
                (
                    "socket inet raw",
                    libc::SYS_socket,
                    [inet, 3, 255, 0, 0, 0],
                    KILL,
                ),
                (
                    "socket inet sctp",
                    libc::SYS_socket,
                    [inet, 1, 132, 0, 0, 0],
                    KILL,
                ),
                (
                    "ioctl TIOCGWINSZ",
                    libc::SYS_ioctl,
                    with(1, libc::TIOCGWINSZ as u64),
                    ALLOW,
                ),
                // musl: tkill answers ENOSYS (never delivered, whatever the signal);
                // glibc builds never use it, so it kills.
                (
                    "tkill abort",
                    libc::SYS_tkill,
                    [77, libc::SIGABRT as u64, 0, 0, 0, 0],
                    if cfg!(target_env = "musl") {
                        ENOSYS
                    } else {
                        KILL
                    },
                ),
                (
                    "tkill term",
                    libc::SYS_tkill,
                    [77, 15, 0, 0, 0, 0],
                    if cfg!(target_env = "musl") {
                        ENOSYS
                    } else {
                        KILL
                    },
                ),
                ("kill probe", libc::SYS_kill, [1234, 0, 0, 0, 0, 0], ALLOW),
                ("kill term", libc::SYS_kill, [1234, 15, 0, 0, 0, 0], KILL),
                (
                    "kill self term",
                    libc::SYS_kill,
                    [u64::from(PID), 15, 0, 0, 0, 0],
                    KILL,
                ),
                // The kernel reads an int: high bits left over in the register are ignored.
                (
                    "kill probe high bits",
                    libc::SYS_kill,
                    [1234, 0xffff_ffff_0000_0000, 0, 0, 0, 0],
                    ALLOW,
                ),
                (
                    "tgkill self",
                    libc::SYS_tgkill,
                    [u64::from(PID), 7, 6, 0, 0, 0],
                    ALLOW,
                ),
                (
                    "tgkill other",
                    libc::SYS_tgkill,
                    [1234, 1234, 6, 0, 0, 0],
                    KILL,
                ),
            ];
            for (what, nr, args, expected) in cases {
                assert_eq!(call(*nr, *args), *expected, "{what}");
            }
        }

        pub(super) fn the_programs_fit_and_are_installed_in_order() {
            let [enosys, allow] = programs(PID).unwrap();
            assert!(allow.len() < 4096, "{}", allow.len());
            // The first answers clone3 (and musl's tkill), the second never with ENOSYS.
            assert_eq!(run(&enosys, AUDIT_ARCH, libc::SYS_clone3, NONE), ENOSYS);
            assert_eq!(run(&enosys, AUDIT_ARCH, libc::SYS_execve, NONE), ALLOW);
            assert_eq!(run(&allow, AUDIT_ARCH, libc::SYS_clone3, NONE), ALLOW);
        }
    }
}
