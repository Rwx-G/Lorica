// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The seccomp filter every Lorica server process installs first thing
//! in `main` (Story 12.13): the supervisor, the single-process mode and
//! each worker after its `execv`, before any thread, listener or socket
//! exists. Raw IP sockets, packet sockets and `io_uring` are refused with
//! `EPERM`, whatever capabilities the process holds.
//!
//! Transparent streams need `CAP_NET_RAW` in the workers, and the unit's
//! ambient set grants it to the supervisor too. That capability also
//! opens raw IP sockets, which receive a copy of every inbound TCP or UDP
//! datagram addressed to the host (`raw(7)`) and can forge any packet.
//! No Lorica process needs either, so each takes them away from itself,
//! capability or not:
//!
//! - `io_uring_setup(2)` fails with `EPERM`: an `io_uring` socket
//!   operation creates its socket without a `socket(2)` call this filter
//!   could inspect. Lorica and its dependencies never use `io_uring`.
//! - `socket(2)` and `socketpair(2)` with the type `SOCK_RAW` or
//!   `SOCK_PACKET` (`SOCK_NONBLOCK` and `SOCK_CLOEXEC` masked off, as the
//!   kernel masks them) fail with `EPERM`, on every domain but
//!   `AF_NETLINK`; every `AF_PACKET` socket fails the same way.
//!   `AF_NETLINK` keeps `SOCK_RAW` because a netlink socket of that type
//!   is the ordinary routing socket `getifaddrs(3)` opens, which the
//!   stream engine's local check reads the host's addresses through, and
//!   which needs no capability.
//! - Any other system call is allowed.
//! - A call made under another architecture's convention than the
//!   process's own (an `int 0x80` from an x86_64 process, which is how
//!   `socketcall(2)` would be reached) fails with `EPERM`. On x86_64 the
//!   x32 numbering of `socket` is matched as the native one.
//!
//! It is installed with `prctl(PR_SET_SECCOMP)`, not `seccomp(2)`: the
//! shipped unit's `SystemCallFilter=@system-service` allows `prctl` and
//! not `seccomp`, and kills the process on a call it does not allow.
//! `prctl` filters only the calling thread and the threads it starts
//! afterwards, so [`install_process_filter`] refuses to install when the
//! process already runs a second thread: one started earlier would stay
//! unfiltered. It is built by hand from classic BPF for x86_64 and
//! aarch64; on any other architecture the process logs that it runs
//! unfiltered.
//!
//! A child inherits the filter across `fork` and `execv`, so a worker,
//! which installs it again, runs under two identical filters, and each
//! hot upgrade adds one more to the successor's lineage. Both are
//! harmless: every filter answers the same, and the kernel refuses a new
//! filter only once a process's filters total `MAX_INSNS_PER_PATH`
//! (32768) instructions, each counting its length plus four
//! (`kernel/seccomp.c`). The shipped unit's own filters take a fixed
//! share of that, measured at about 15300 instructions on Debian 12
//! (systemd 252); what is left holds more than 800 hot upgrades without
//! a restart (a test holds that bound). Past it, the next process that
//! installs the filter refuses to start; a restart clears the lineage.
//!
//! What it leaves: `CAP_NET_RAW` also permits `SO_BINDTODEVICE`, which
//! this filter does not cover; the hardening guide and the threat model
//! say so.

use std::io;

/// What [`install_process_filter`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFilter {
    /// The filter covers the process.
    Installed,
    /// No filter is written for this architecture: the process runs
    /// unfiltered.
    Unsupported {
        /// The architecture, as `std::env::consts::ARCH` names it.
        arch: &'static str,
    },
}

/// Install the filter on the calling process, which must still be
/// single-threaded, after setting `no_new_privs` (which a filter
/// installed without `CAP_SYS_ADMIN` requires, and which the packaged
/// unit sets anyway). Irreversible, and inherited by every thread the
/// process starts later and by any child.
///
/// # Errors
///
/// The process already runs more than one thread (checked before
/// anything is changed), its thread count could not be read from
/// `/proc/self/status`, or `prctl(PR_SET_NO_NEW_PRIVS)` or
/// `prctl(PR_SET_SECCOMP)` failed.
pub fn install_process_filter() -> io::Result<ProcessFilter> {
    imp::install()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod imp {
    use std::io;

    use nix::libc;

    use super::ProcessFilter;

    /// `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT |
    /// __AUDIT_ARCH_LE`, `include/uapi/linux/audit.h`); `libc` does not
    /// carry the audit constants.
    #[cfg(target_arch = "x86_64")]
    const NATIVE_ARCH: u32 = 0xC000_003E;
    /// `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT |
    /// __AUDIT_ARCH_LE`).
    #[cfg(target_arch = "aarch64")]
    const NATIVE_ARCH: u32 = 0xC000_00B7;

    /// The bit x32 system call numbers carry (`__X32_SYSCALL_BIT`): an
    /// x86_64 process can make x32 calls, which the kernel reports under
    /// the x86_64 architecture with this bit set.
    #[cfg(target_arch = "x86_64")]
    const NUMBER_MASK: Option<u32> = Some(!0x4000_0000);
    #[cfg(target_arch = "aarch64")]
    const NUMBER_MASK: Option<u32> = None;

    /// `SOCK_TYPE_MASK`: the type bits of `socket(2)`'s second argument,
    /// below `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
    const SOCK_TYPE_MASK: u32 = 0xf;

    /// `SOCK_PACKET` (`include/linux/net.h`), the obsolete packet socket
    /// type `AF_INET` still accepts. `libc` deprecates its constant to
    /// steer callers to `AF_PACKET`, which is the reason to refuse it here.
    pub(super) const SOCK_PACKET: libc::c_int = 10;

    // Offsets in `struct seccomp_data`: `nr` (int), `arch` (u32),
    // `instruction_pointer` (u64), then `args[6]` (u64 each). Both
    // supported architectures are little-endian, so the low 32 bits of an
    // argument, all an `int` argument holds, are at its own offset.
    const NR_OFFSET: u32 = 0;
    const ARCH_OFFSET: u32 = 4;
    const ARG0_OFFSET: u32 = 16;
    const ARG1_OFFSET: u32 = 24;

    /// Where a conditional jump goes.
    #[derive(Clone, Copy)]
    enum Target {
        /// Over the next `n` instructions (0 is the next one).
        Skip(u8),
        /// To the final `allow`.
        Allow,
        /// To the final `EPERM`.
        Deny,
    }

    enum Op {
        /// `A = seccomp_data[offset]` (32 bits).
        Load(u32),
        /// `A &= mask`.
        And(u32),
        /// `if A == value then .. else ..`.
        JumpIfEqual {
            value: u32,
            then: Target,
            otherwise: Target,
        },
    }

    /// The program for this architecture: see the module doc.
    pub(super) fn program() -> Vec<libc::sock_filter> {
        let mut ops = vec![
            Op::Load(ARCH_OFFSET),
            Op::JumpIfEqual {
                value: NATIVE_ARCH,
                then: Target::Skip(0),
                otherwise: Target::Deny,
            },
            Op::Load(NR_OFFSET),
        ];
        if let Some(mask) = NUMBER_MASK {
            ops.push(Op::And(mask));
        }
        ops.extend([
            Op::JumpIfEqual {
                value: libc::SYS_io_uring_setup as u32,
                then: Target::Deny,
                otherwise: Target::Skip(0),
            },
            Op::JumpIfEqual {
                value: libc::SYS_socket as u32,
                then: Target::Skip(1),
                otherwise: Target::Skip(0),
            },
            Op::JumpIfEqual {
                value: libc::SYS_socketpair as u32,
                then: Target::Skip(0),
                otherwise: Target::Allow,
            },
            Op::Load(ARG0_OFFSET),
            Op::JumpIfEqual {
                value: libc::AF_PACKET as u32,
                then: Target::Deny,
                otherwise: Target::Skip(0),
            },
            Op::JumpIfEqual {
                value: libc::AF_NETLINK as u32,
                then: Target::Allow,
                otherwise: Target::Skip(0),
            },
            Op::Load(ARG1_OFFSET),
            Op::And(SOCK_TYPE_MASK),
            Op::JumpIfEqual {
                value: libc::SOCK_RAW as u32,
                then: Target::Deny,
                otherwise: Target::Skip(0),
            },
            Op::JumpIfEqual {
                value: SOCK_PACKET as u32,
                then: Target::Deny,
                otherwise: Target::Allow,
            },
        ]);
        assemble(&ops)
    }

    /// `ops`, then `allow` and `EPERM`, with every jump resolved.
    fn assemble(ops: &[Op]) -> Vec<libc::sock_filter> {
        let allow = ops.len();
        let deny = allow + 1;
        let offset = |at: usize, target: Target| -> u8 {
            let to = match target {
                Target::Skip(n) => at + 1 + usize::from(n),
                Target::Allow => allow,
                Target::Deny => deny,
            };
            u8::try_from(to - at - 1).expect("a seccomp jump fits in 8 bits")
        };
        let statement = |code: u32, k: u32| libc::sock_filter {
            code: code as u16,
            jt: 0,
            jf: 0,
            k,
        };
        let mut program: Vec<libc::sock_filter> = ops
            .iter()
            .enumerate()
            .map(|(at, op)| match *op {
                Op::Load(offset) => statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset),
                Op::And(mask) => statement(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, mask),
                Op::JumpIfEqual {
                    value,
                    then,
                    otherwise,
                } => libc::sock_filter {
                    code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                    jt: offset(at, then),
                    jf: offset(at, otherwise),
                    k: value,
                },
            })
            .collect();
        program.push(statement(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_ALLOW,
        ));
        program.push(statement(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA),
        ));
        program
    }

    /// The `Threads:` count of `/proc/self/status`.
    pub(super) fn thread_count() -> io::Result<usize> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .and_then(|count| count.trim().parse().ok())
            .ok_or_else(|| io::Error::other("/proc/self/status carries no Threads: line"))
    }

    pub(super) fn install() -> io::Result<ProcessFilter> {
        let threads = thread_count()?;
        if threads != 1 {
            return Err(io::Error::other(format!(
                "{threads} threads already run in this process, and a seccomp filter \
                 installed with prctl covers only the calling thread and those it \
                 starts later: install it before anything starts a thread"
            )));
        }
        nix::sys::prctl::set_no_new_privs().map_err(io::Error::from)?;
        let mut program = program();
        let fprog = libc::sock_fprog {
            len: u16::try_from(program.len()).expect("a seccomp program fits in 16 bits"),
            filter: program.as_mut_ptr(),
        };
        // SAFETY: `fprog` points at `program`, which outlives the call;
        // the kernel copies the program before `prctl` returns.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &fprog as *const libc::sock_fprog,
            )
        };
        if rc == 0 {
            Ok(ProcessFilter::Installed)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod imp {
    use std::io;

    use super::ProcessFilter;

    pub(super) fn install() -> io::Result<ProcessFilter> {
        Ok(ProcessFilter::Unsupported {
            arch: std::env::consts::ARCH,
        })
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use nix::libc;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{fork, ForkResult};

    use super::*;

    /// One call the filter is checked against, and the errno it must end
    /// with (`None`: it must succeed).
    struct Case {
        name: &'static str,
        call: fn() -> Result<(), i32>,
        refused_with: Option<i32>,
    }

    fn close(fd: libc::c_int) {
        // SAFETY: `fd` was just returned to this test and is closed once.
        unsafe { libc::close(fd) };
    }

    fn socket(domain: libc::c_int, ty: libc::c_int, protocol: libc::c_int) -> Result<(), i32> {
        // SAFETY: plain system call, no pointer argument.
        let fd = unsafe { libc::socket(domain, ty, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        close(fd);
        Ok(())
    }

    fn socketpair(domain: libc::c_int, ty: libc::c_int) -> Result<(), i32> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` holds the two descriptors the call writes.
        let rc = unsafe { libc::socketpair(domain, ty, 0, fds.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        fds.into_iter().for_each(close);
        Ok(())
    }

    const ETH_P_ALL: libc::c_int = 0x0003_u16.to_be() as libc::c_int;
    const EPERM: Option<i32> = Some(libc::EPERM);

    fn cases() -> Vec<Case> {
        let mut cases = vec![
            Case {
                name: "socket(AF_INET, SOCK_RAW, IPPROTO_TCP)",
                call: || socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP),
                refused_with: EPERM,
            },
            Case {
                name: "socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6)",
                call: || {
                    socket(
                        libc::AF_INET6,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                        libc::IPPROTO_ICMPV6,
                    )
                },
                refused_with: EPERM,
            },
            Case {
                name: "socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)",
                call: || socket(libc::AF_PACKET, libc::SOCK_RAW, ETH_P_ALL),
                refused_with: EPERM,
            },
            Case {
                name: "socket(AF_PACKET, SOCK_DGRAM, ETH_P_ALL)",
                call: || socket(libc::AF_PACKET, libc::SOCK_DGRAM, ETH_P_ALL),
                refused_with: EPERM,
            },
            Case {
                name: "socket(AF_INET, SOCK_PACKET, ETH_P_ALL)",
                call: || socket(libc::AF_INET, imp::SOCK_PACKET, ETH_P_ALL),
                refused_with: EPERM,
            },
            Case {
                name: "io_uring_setup(1, params)",
                call: io_uring_setup,
                refused_with: EPERM,
            },
            Case {
                name: "socketpair(AF_UNIX, SOCK_RAW)",
                call: || socketpair(libc::AF_UNIX, libc::SOCK_RAW),
                refused_with: EPERM,
            },
            Case {
                name: "socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)",
                call: || {
                    socket(
                        libc::AF_INET,
                        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        0,
                    )
                },
                refused_with: None,
            },
            Case {
                name: "socket(AF_INET6, SOCK_STREAM, 0)",
                call: || socket(libc::AF_INET6, libc::SOCK_STREAM, 0),
                refused_with: None,
            },
            Case {
                name: "socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)",
                call: || socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0),
                refused_with: None,
            },
            Case {
                name: "socket(AF_INET6, SOCK_DGRAM, 0)",
                call: || socket(libc::AF_INET6, libc::SOCK_DGRAM, 0),
                refused_with: None,
            },
            Case {
                name: "socket(AF_UNIX, SOCK_STREAM, 0)",
                call: || socket(libc::AF_UNIX, libc::SOCK_STREAM, 0),
                refused_with: None,
            },
            Case {
                name: "socket(AF_UNIX, SOCK_SEQPACKET, 0)",
                call: || socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0),
                refused_with: None,
            },
            Case {
                name: "socketpair(AF_UNIX, SOCK_STREAM)",
                call: || socketpair(libc::AF_UNIX, libc::SOCK_STREAM),
                refused_with: None,
            },
            Case {
                name: "socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)",
                call: || {
                    socket(
                        libc::AF_NETLINK,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                        libc::NETLINK_ROUTE,
                    )
                },
                refused_with: None,
            },
            Case {
                name: "the host's interface addresses (getifaddrs over netlink)",
                call: || {
                    crate::stream_sockets::interface_addresses()
                        .map(drop)
                        .map_err(|e| e as i32)
                },
                refused_with: None,
            },
        ];
        cases.extend(x32_case());
        cases
    }

    #[cfg(target_arch = "aarch64")]
    fn x32_case() -> Option<Case> {
        None
    }

    #[cfg(target_arch = "x86_64")]
    fn x32_case() -> Option<Case> {
        Some(Case {
            name: "socket(AF_INET, SOCK_RAW, IPPROTO_TCP) by its x32 number",
            call: || {
                // SAFETY: plain system call, no pointer argument.
                let fd = unsafe {
                    libc::syscall(
                        0x4000_0000 | libc::SYS_socket,
                        libc::AF_INET,
                        libc::SOCK_RAW,
                        libc::IPPROTO_TCP,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
                }
                close(fd as libc::c_int);
                Ok(())
            },
            refused_with: EPERM,
        })
    }

    /// `io_uring_setup(1, &params)`, the ring's descriptor closed.
    fn io_uring_setup() -> Result<(), i32> {
        // `struct io_uring_params` is 120 bytes, all zero for defaults.
        let mut params = [0_u64; 15];
        // SAFETY: `params` is a writable buffer of the struct's size.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1_u32, params.as_mut_ptr()) };
        if fd < 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        close(fd as libc::c_int);
        Ok(())
    }

    /// The exit code of a child that installs the filter `installs` times
    /// (a worker under its supervisor's filter installs it a second
    /// time), then runs `check`: `check`'s code, or 100 when an install
    /// failed. Forked, so the filter never reaches this test binary's
    /// other threads.
    fn in_filtered_child(installs: usize, check: impl FnOnce() -> i32) -> i32 {
        in_child(|| {
            let installed = (0..installs)
                .all(|_| matches!(install_process_filter(), Ok(ProcessFilter::Installed)));
            if installed {
                check()
            } else {
                100
            }
        })
    }

    /// The exit code of `body`, run in a forked child: single-threaded,
    /// as a freshly executed Lorica process is when `main` installs the
    /// filter.
    fn in_child(body: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child only makes system calls, starts threads and
        // allocates through glibc's fork-safe allocator before `_exit`;
        // it never returns into the test harness.
        match unsafe { fork() }.expect("fork") {
            ForkResult::Child => {
                let code = body();
                // SAFETY: ends the child without running the harness's
                // destructors.
                unsafe { libc::_exit(code) }
            }
            ForkResult::Parent { child } => match waitpid(child, None).expect("waitpid") {
                WaitStatus::Exited(_, code) => code,
                other => panic!("the filtered child ended {other:?}"),
            },
        }
    }

    /// Run `cases` under the filter: 0 when every case ends as expected,
    /// `1 + i` at the first case `i` that does not.
    fn run_filtered(cases: &[Case], installs: usize) -> i32 {
        in_filtered_child(installs, || {
            cases
                .iter()
                .position(|case| match ((case.call)(), case.refused_with) {
                    (Err(errno), Some(expected)) => errno != expected,
                    (Ok(()), None) => false,
                    _ => true,
                })
                .map_or(0, |i| i32::try_from(i).unwrap_or(98) + 1)
        })
    }

    fn assert_cases_hold(installs: usize) {
        let cases = cases();
        let code = run_filtered(&cases, installs);
        assert_ne!(code, 100, "the filter could not be installed");
        assert!(
            code == 0,
            "{} did not end as the filter requires",
            cases[usize::try_from(code - 1).unwrap()].name
        );
    }

    #[test]
    fn raw_and_packet_sockets_and_io_uring_are_refused_with_eperm_and_the_rest_allowed() {
        // Without the filter, a raw socket opens when this process holds
        // CAP_NET_RAW (a root container) and is refused otherwise (a CI
        // runner user), and a ring opens unless the host or the container
        // runtime already refuses io_uring: the filter's EPERM is proven
        // against a call that would have succeeded wherever it did.
        let unfiltered = |result: Result<(), i32>| match result {
            Ok(()) => "opened".to_string(),
            Err(errno) => format!("refused, errno {errno}"),
        };
        eprintln!(
            "unfiltered raw socket: {}; unfiltered io_uring: {}",
            unfiltered(socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP)),
            unfiltered(io_uring_setup()),
        );
        assert_cases_hold(1);
    }

    #[test]
    fn a_filter_installed_over_the_same_filter_answers_the_same() {
        assert_cases_hold(2);
    }

    #[test]
    fn the_transparent_capability_probe_answers_under_the_filter_as_without_it() {
        let unfiltered =
            crate::stream_sockets::probe_transparent_capability().map_err(|e| e.raw_os_error());
        let code = in_filtered_child(1, || {
            let filtered =
                crate::stream_sockets::probe_transparent_capability().map_err(|e| e.raw_os_error());
            i32::from(filtered != unfiltered)
        });
        assert_eq!(code, 0, "unfiltered probe: {unfiltered:?}");
    }

    fn seccomp_mode() -> String {
        std::fs::read_to_string("/proc/self/status")
            .expect("/proc/self/status")
            .lines()
            .find(|line| line.starts_with("Seccomp:"))
            .map(str::to_string)
            .expect("a Seccomp: line")
    }

    #[test]
    fn a_process_already_running_a_second_thread_is_refused_and_left_unchanged() {
        let code = in_child(|| {
            let before = seccomp_mode();
            let (_hold, parked) = std::sync::mpsc::channel::<()>();
            std::thread::spawn(move || parked.recv());
            let refused = match install_process_filter() {
                Err(e) => e.to_string().starts_with("2 threads already run"),
                Ok(_) => false,
            };
            i32::from(!refused) + 2 * i32::from(seccomp_mode() != before)
        });
        assert_eq!(
            code, 0,
            "1: not refused as expected, 2: the filter was installed"
        );
    }

    #[test]
    fn a_thread_started_after_the_filter_runs_under_it() {
        let code = in_filtered_child(1, || {
            let raw =
                std::thread::spawn(|| socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP))
                    .join()
                    .expect("join");
            i32::from(raw != Err(libc::EPERM))
        });
        assert_eq!(code, 0);
    }

    #[test]
    fn every_jump_lands_inside_the_program_and_it_ends_on_returns() {
        let program = imp::program();
        let ret = (libc::BPF_RET | libc::BPF_K) as u16;
        let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        for (at, instruction) in program.iter().enumerate() {
            if instruction.code == jeq {
                for offset in [instruction.jt, instruction.jf] {
                    assert!(at + 1 + usize::from(offset) < program.len(), "{at}");
                }
            }
        }
        let tail: Vec<(u16, u32)> = program[program.len() - 2..]
            .iter()
            .map(|i| (i.code, i.k))
            .collect();
        assert_eq!(
            tail,
            [
                (ret, libc::SECCOMP_RET_ALLOW),
                (ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32)
            ]
        );
    }

    #[test]
    fn more_than_800_hot_upgrades_fit_what_the_shipped_unit_leaves() {
        // `MAX_INSNS_PER_PATH` and the four-instruction penalty per filter,
        // `kernel/seccomp.c`.
        let max_insns_per_path = (1 << 18) / std::mem::size_of::<libc::sock_filter>();
        // Measured, not derivable here: a process started by
        // `dist/lorica.service` on Debian 12 (systemd 252) inherits 35
        // filters and could then stack 3496 one-instruction filters
        // (5 counted each) before ENOMEM.
        let unit_share = max_insns_per_path - 1 - 5 * 3496;
        let per_filter = imp::program().len() + 4;
        // A worker of the N-th successor carries N + 2 of this filter: one
        // per supervisor generation, and its own.
        let hot_upgrades = (max_insns_per_path - unit_share) / per_filter - 2;
        assert!(hot_upgrades > 800, "{hot_upgrades}");
    }
}
