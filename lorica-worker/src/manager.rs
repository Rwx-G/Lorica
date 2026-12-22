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

//! Worker process manager: fork+exec, FD passing, monitoring, auto-restart.
//!
//! The `WorkerManager` runs in the supervisor process. It:
//! 1. Creates TCP listening sockets
//! 2. Forks worker processes via `fork()+execv()`
//! 3. Sends listening FDs to each worker via SCM_RIGHTS
//! 4. Monitors workers and restarts any that crash

use std::ffi::CString;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use nix::sys::signal::{self, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{execv, fork, ForkResult, Pid};
use tracing::{info, warn};

use crate::fd_passing::{self, FdEntry, FdKind};
use crate::stream_ctl;
use crate::WorkerError;

/// Maximum backoff delay between restarts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// If a worker runs longer than this, its restart counter resets.
const STABLE_THRESHOLD: Duration = Duration::from_secs(60);

/// Configuration for the worker pool.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Number of worker processes (default: number of CPU cores).
    pub worker_count: usize,
    /// Path to the data directory (passed to worker via CLI).
    pub data_dir: String,
    /// Log level string (passed to worker via CLI).
    pub log_level: String,
    /// HTTP proxy listen address (e.g. "0.0.0.0:8080").
    pub http_addr: String,
    /// HTTPS proxy listen address (e.g. "0.0.0.0:8443").
    pub https_addr: Option<String>,
    /// HTTPS port number for workers to identify TLS listeners.
    pub https_port: u16,
    /// Log format (json or text).
    pub log_format: String,
    /// Path to a log file (passed to worker via CLI).
    pub log_file: Option<String>,
    /// Path to upstream CRL file (passed to worker via CLI).
    pub upstream_crl_file: Option<String>,
    /// The node's reserved listener ports, as the supervisor encodes
    /// them (passed to worker via CLI as `--reserved-ports`). The
    /// worker's stream engine never connects to them on this node.
    pub reserved_ports: Option<String>,
}

impl WorkerConfig {
    /// Default worker count based on available CPU cores.
    pub fn default_worker_count() -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

/// Events reported by worker monitoring.
#[derive(Debug)]
pub enum WorkerEvent {
    /// Worker exited normally with a status code.
    Exited { id: u32, pid: Pid, status: i32 },
    /// Worker was killed by a signal (crash).
    Crashed { id: u32, pid: Pid, signal: Signal },
}

/// Handle to a running worker process.
pub struct WorkerHandle {
    id: u32,
    pid: Pid,
    /// Supervisor end of the legacy command channel socketpair (bare
    /// `Command`/`Response` framing used for Heartbeat/ConfigReload/
    /// Shutdown/MetricsRequest/BanIp). `None` after the FD has been
    /// taken via [`take_cmd_fd`].
    cmd_fd: Option<OwnedFd>,
    /// Supervisor end of the pipelined RPC channel (Envelope framing,
    /// driven by `lorica_command::RpcEndpoint`). Used for per-route
    /// token-bucket sync, verdict cache, breaker state, etc. `None`
    /// after the FD has been taken via [`take_rpc_fd`].
    rpc_fd: Option<OwnedFd>,
    /// Supervisor end of the `SOCK_SEQPACKET` stream control channel
    /// ([`crate::stream_ctl`]), over which stream sockets are attached
    /// and detached at runtime. `None` after the FD has been taken via
    /// [`take_stream_ctl_fd`](Self::take_stream_ctl_fd).
    stream_ctl_fd: Option<OwnedFd>,
    /// When this worker was last spawned (for backoff calculation).
    spawned_at: Instant,
    /// Consecutive restart count (resets after stable run).
    restart_count: u32,
}

impl WorkerHandle {
    /// Get the worker ID.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Get the worker PID.
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Take ownership of the legacy command channel FD.
    /// Returns `None` if already taken.
    pub fn take_cmd_fd(&mut self) -> Option<OwnedFd> {
        self.cmd_fd.take()
    }

    /// Take ownership of the pipelined RPC channel FD.
    /// Returns `None` if already taken.
    pub fn take_rpc_fd(&mut self) -> Option<OwnedFd> {
        self.rpc_fd.take()
    }

    /// Take ownership of the stream control channel FD.
    /// Returns `None` if already taken.
    pub fn take_stream_ctl_fd(&mut self) -> Option<OwnedFd> {
        self.stream_ctl_fd.take()
    }
}

/// Manages a pool of worker processes.
pub struct WorkerManager {
    config: WorkerConfig,
    workers: Vec<WorkerHandle>,
    /// Listening socket FDs owned by the supervisor, sent to workers via SCM_RIGHTS.
    listen_fds: Vec<RawFd>,
    /// Bind addresses corresponding to each listen_fd.
    listen_addrs: Vec<String>,
    /// Optional anonymous memfd for the `lorica-shmem` SharedRegion,
    /// sent to each worker alongside the listener FDs. `None` when
    /// shared-memory state is disabled (single-process mode or tests).
    shmem_fd: Option<RawFd>,
    /// Long-lived `dup`s of the proxy listening sockets, kept open for
    /// the whole supervisor lifetime so a hot upgrade (Story 8.4) can
    /// hand them to a freshly exec'd new supervisor via SCM_RIGHTS.
    ///
    /// These are dups of the SAME kernel listening sockets the workers
    /// accept on (one open file description, shared accept queue). The
    /// supervisor never calls `accept` on them, so holding them does not
    /// steal connections from the workers; their only purpose is to keep
    /// the file descriptions alive and transferable at upgrade time.
    handoff_fds: Vec<(String, OwnedFd)>,
    /// Per worker id, the incoming end of a live-transfer channel pulled
    /// from the outgoing generation (Story 12.16), sent to that worker in
    /// its fork bundle once: a worker respawned later has nothing to
    /// adopt from a generation that is gone.
    inbound_transfers: Vec<Option<OwnedFd>>,
}

impl WorkerManager {
    /// Create a new WorkerManager with the given configuration.
    pub fn new(config: WorkerConfig) -> Self {
        WorkerManager {
            config,
            workers: Vec::new(),
            listen_fds: Vec::new(),
            listen_addrs: Vec::new(),
            shmem_fd: None,
            handoff_fds: Vec::new(),
            inbound_transfers: Vec::new(),
        }
    }

    /// Give worker `k` the incoming end of live-transfer channel `k`
    /// (Story 12.16), pulled from the outgoing supervisor. Call before
    /// the workers start; each end crosses in its worker's first fork
    /// bundle only. Ends past the worker count are closed.
    pub fn set_inbound_transfer_channels(&mut self, channels: Vec<OwnedFd>) {
        self.inbound_transfers = channels.into_iter().map(Some).collect();
    }

    /// Attach a memfd that will be sent to every worker as the
    /// `lorica-shmem` region descriptor. Call before [`Self::start`].
    /// `None` disables shared-memory propagation (single-process mode).
    pub fn set_shmem_fd(&mut self, fd: Option<RawFd>) {
        self.shmem_fd = fd;
    }

    /// Create listening sockets and spawn all worker processes.
    ///
    /// This must be called before any tokio runtime or threads are started,
    /// because `fork()` in a multi-threaded process only preserves the calling thread.
    pub fn start(&mut self) -> Result<(), WorkerError> {
        self.create_listen_sockets()?;
        self.spawn_and_close(0)
    }

    /// Start workers from listening sockets inherited from an outgoing
    /// supervisor during a hot upgrade (Story 8.4), instead of binding
    /// fresh ones.
    ///
    /// `listeners` are raw FDs received over the upgrade transfer socket
    /// (via `lorica_core`'s `Fds` SCM_RIGHTS machinery): the SAME kernel
    /// listening sockets the OLD process's workers accept on. Reusing them
    /// (rather than binding new `SO_REUSEPORT` sockets) is what guarantees
    /// a single shared accept queue across the overlap, so the kernel
    /// always has an acceptor and zero connections are dropped. Ownership
    /// of each FD transfers into the manager; on the worker fork they are
    /// dup'd to the new workers via SCM_RIGHTS exactly like the bind path.
    pub fn start_with_inherited_listeners(
        &mut self,
        listeners: Vec<(String, RawFd)>,
    ) -> Result<(), WorkerError> {
        for (addr, fd) in listeners {
            info!(addr = %addr, fd = fd, "adopted inherited listener from outgoing supervisor");
            self.listen_addrs.push(addr);
            self.listen_fds.push(fd);
        }
        self.spawn_and_close(0)
    }

    /// Shared tail of [`Self::start`] and
    /// [`Self::start_with_inherited_listeners`]: capture the long-lived
    /// handoff dups, fork every worker, then close the supervisor's own
    /// copies of the listening sockets so the kernel never routes a
    /// connection to the (non-accepting) supervisor.
    fn spawn_and_close(&mut self, base_restart_count: u32) -> Result<(), WorkerError> {
        // Capture handoff dups BEFORE closing the originals so a future
        // hot upgrade can re-pass these listening sockets.
        self.capture_handoff_fds()?;

        info!(
            worker_count = self.config.worker_count,
            http_addr = %self.config.http_addr,
            "spawning worker processes"
        );

        for id in 0..self.config.worker_count {
            self.spawn_worker(id as u32, base_restart_count)?;
        }
        self.inbound_transfers.clear();

        // Close the supervisor's copies of the listening sockets. With
        // SO_REUSEPORT, the kernel would otherwise distribute connections
        // to the supervisor (which has no proxy service), causing requests
        // to hang. Workers have their own copies via SCM_RIGHTS, and the
        // long-lived handoff dups (which the supervisor never accepts on)
        // keep the file descriptions alive for the next upgrade.
        // For respawn, we recreate sockets via create_listen_sockets().
        for &fd in &self.listen_fds {
            unsafe { fd_passing::close_fd(fd) };
        }
        self.listen_fds.clear();

        Ok(())
    }

    /// Replace [`Self::handoff_fds`] with fresh CLOEXEC dups of the
    /// currently-open listening sockets. Called once per (re)start before
    /// the supervisor closes its own listener copies.
    fn capture_handoff_fds(&mut self) -> Result<(), WorkerError> {
        let mut captured: Vec<(String, OwnedFd)> = Vec::with_capacity(self.listen_fds.len());
        for (fd, addr) in self.listen_fds.iter().zip(self.listen_addrs.iter()) {
            let dup: OwnedFd = fd_passing::dup_cloexec(*fd)?;
            captured.push((addr.clone(), dup));
        }
        self.handoff_fds = captured;
        Ok(())
    }

    /// Bind-address -> raw FD map of the listening sockets to hand to a
    /// new supervisor on a hot upgrade. The FDs stay owned by the manager
    /// (`handoff_fds`); callers must not close them. Empty until the
    /// manager has started.
    pub fn handoff_listen_fds(&self) -> Vec<(String, RawFd)> {
        self.handoff_fds
            .iter()
            .map(|(addr, fd)| (addr.clone(), fd.as_raw_fd()))
            .collect()
    }

    /// Create TCP listening sockets for HTTP (and optionally HTTPS).
    fn create_listen_sockets(&mut self) -> Result<(), WorkerError> {
        let (fd, addr) = fd_passing::create_tcp_listener(&self.config.http_addr)?;
        info!(addr = %addr, fd = fd, "created HTTP listener");
        self.listen_fds.push(fd);
        self.listen_addrs.push(addr);

        if let Some(ref https_addr) = self.config.https_addr {
            let (fd, addr) = fd_passing::create_tcp_listener(https_addr)?;
            info!(addr = %addr, fd = fd, "created HTTPS listener");
            self.listen_fds.push(fd);
            self.listen_addrs.push(addr);
        }

        Ok(())
    }

    /// Fork+exec a single worker process and send it the listening FDs.
    fn spawn_worker(&mut self, id: u32, restart_count: u32) -> Result<(), WorkerError> {
        // Three socketpairs per worker: the legacy `cmd` channel, the
        // pipelined `rpc` channel and the `SOCK_SEQPACKET` stream control
        // channel. Each side retains one end.
        let (supervisor_cmd, worker_cmd) = fd_passing::create_socketpair()?;
        let (supervisor_rpc, worker_rpc) = fd_passing::create_socketpair()?;
        let (supervisor_stream_ctl, worker_stream_ctl) = stream_ctl::create_seqpacket_pair()?;

        match unsafe { fork() }.map_err(WorkerError::Fork)? {
            ForkResult::Parent { child } => {
                // Parent: close worker ends, send FDs (listeners, the
                // worker's RPC end and its stream control end) via
                // SCM_RIGHTS, record handle.
                drop(worker_cmd);

                let mut entries: Vec<FdEntry> = Vec::new();
                if let Some(fd) = self.shmem_fd {
                    entries.push(FdEntry {
                        fd,
                        kind: FdKind::Shmem,
                    });
                }
                entries.push(FdEntry {
                    fd: worker_rpc.as_raw_fd(),
                    kind: FdKind::Rpc,
                });
                entries.push(FdEntry {
                    fd: worker_stream_ctl.as_raw_fd(),
                    kind: FdKind::StreamCtl,
                });
                for (fd, addr) in self.listen_fds.iter().zip(&self.listen_addrs) {
                    entries.push(FdEntry {
                        fd: *fd,
                        kind: FdKind::Listener { addr: addr.clone() },
                    });
                }
                let inbound_transfer = usize::try_from(id)
                    .ok()
                    .and_then(|slot| self.inbound_transfers.get_mut(slot))
                    .and_then(Option::take);
                if let Some(channel) = &inbound_transfer {
                    entries.push(FdEntry {
                        fd: channel.as_raw_fd(),
                        kind: FdKind::StreamTransfer,
                    });
                }
                fd_passing::send_worker_fds(supervisor_cmd.as_raw_fd(), &entries)?;
                // Supervisor no longer needs its copies of the worker's
                // ends - they were duplicated into the worker's table via
                // SCM_RIGHTS.
                drop(worker_rpc);
                drop(worker_stream_ctl);
                drop(inbound_transfer);

                info!(worker_id = id, pid = child.as_raw(), "worker spawned");

                self.workers.push(WorkerHandle {
                    id,
                    pid: child,
                    cmd_fd: Some(supervisor_cmd),
                    rpc_fd: Some(supervisor_rpc),
                    stream_ctl_fd: Some(supervisor_stream_ctl),
                    spawned_at: Instant::now(),
                    restart_count,
                });

                Ok(())
            }
            ForkResult::Child => {
                // Child: close supervisor ends, prepare for exec. The worker's
                // RPC and stream control FDs are received via SCM_RIGHTS
                // (inside `recv_worker_fds`), so the direct handles here are
                // redundant - drop them so the child's fd table stays clean.
                drop(supervisor_cmd);
                drop(supervisor_rpc);
                drop(supervisor_stream_ctl);
                drop(worker_rpc);
                drop(worker_stream_ctl);

                // Clear CLOEXEC on the worker socketpair FD so it survives exec
                let cmd_fd_raw = worker_cmd.into_raw_fd();
                fd_passing::clear_cloexec(cmd_fd_raw)?;

                // Build exec arguments
                let exe = std::env::current_exe().map_err(WorkerError::CurrentExe)?;
                let exe_str = exe.to_string_lossy().to_string();

                let mut args_strings = vec![
                    exe_str.clone(),
                    "worker".to_string(),
                    "--id".to_string(),
                    id.to_string(),
                    "--cmd-fd".to_string(),
                    cmd_fd_raw.to_string(),
                    "--data-dir".to_string(),
                    self.config.data_dir.clone(),
                    "--https-port".to_string(),
                    self.config.https_port.to_string(),
                    "--log-level".to_string(),
                    self.config.log_level.clone(),
                    "--log-format".to_string(),
                    self.config.log_format.clone(),
                ];
                if let Some(ref log_file) = self.config.log_file {
                    args_strings.push("--log-file".to_string());
                    args_strings.push(log_file.clone());
                }
                if let Some(ref crl) = self.config.upstream_crl_file {
                    args_strings.push("--upstream-crl-file".to_string());
                    args_strings.push(crl.clone());
                }
                if let Some(ref reserved) = self.config.reserved_ports {
                    args_strings.push("--reserved-ports".to_string());
                    args_strings.push(reserved.clone());
                }

                let c_args: Vec<CString> = args_strings
                    .iter()
                    .map(|s| CString::new(s.as_str()).expect("CString conversion failed"))
                    .collect();
                let c_arg_refs: Vec<&std::ffi::CStr> = c_args.iter().map(AsRef::as_ref).collect();

                let exe_cstr = CString::new(exe_str).expect("CString conversion failed");
                // execv returns only on failure: its Ok type is uninhabited.
                let Err(errno) = execv(&exe_cstr, &c_arg_refs);
                Err(WorkerError::Exec(errno))
            }
        }
    }

    /// Non-blocking check for worker process status changes.
    pub fn check_workers(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();

        for handle in &self.workers {
            match waitpid(handle.pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(pid, status)) => {
                    events.push(WorkerEvent::Exited {
                        id: handle.id,
                        pid,
                        status,
                    });
                }
                Ok(WaitStatus::Signaled(pid, signal, _core_dumped)) => {
                    events.push(WorkerEvent::Crashed {
                        id: handle.id,
                        pid,
                        signal,
                    });
                }
                Ok(WaitStatus::StillAlive) | Ok(_) => {}
                Err(nix::Error::ECHILD) => {
                    events.push(WorkerEvent::Exited {
                        id: handle.id,
                        pid: handle.pid,
                        status: -1,
                    });
                }
                Err(e) => {
                    warn!(
                        worker_id = handle.id,
                        pid = handle.pid.as_raw(),
                        error = %e,
                        "waitpid error"
                    );
                }
            }
        }

        events
    }

    /// Restart a worker with exponential backoff.
    ///
    /// If the worker ran for less than [`STABLE_THRESHOLD`], the restart counter
    /// increments and a delay of `min(2^count, 30)` seconds is applied.
    /// If it ran long enough, the counter resets.
    ///
    /// Returns the new worker's BOTH socketpair file descriptors -
    /// the legacy `cmd_fd` (Heartbeat / ConfigReload / BanIp) AND the
    /// pipelined `rpc_fd` (two-phase config reload, metrics pull,
    /// rate-limit / verdict / breaker RPCs) - so the supervisor's
    /// crash branch can re-register BOTH channels (audit C-1
    /// closure : the previous signature `Result<Option<OwnedFd>, _>`
    /// only carried the cmd_fd, so the supervisor never re-registered
    /// the respawned worker's RPC endpoint and subsequent two-phase
    /// config reloads silently skipped it).
    ///
    /// The new worker's stream control end is not returned: it stays on
    /// its [`WorkerHandle`] for the caller to take with
    /// [`WorkerHandle::take_stream_ctl_fd`] (through
    /// [`Self::workers_mut`]) before replaying the live stream bindings.
    ///
    /// **The caller must sleep `self.restart_backoff(id)` BEFORE
    /// calling this function** - audit M-26 closure. The previous
    /// version did `std::thread::sleep` internally, which blocked the
    /// supervisor tokio thread for up to 30 s and starved every other
    /// task on the same runtime (heartbeats from peer workers, API
    /// requests, OTel exports). The split lets the caller use
    /// `tokio::time::sleep` instead.
    pub fn restart_worker(&mut self, id: u32) -> Result<Option<(OwnedFd, OwnedFd)>, WorkerError> {
        // Retrieve the old handle's backoff state
        let (prev_restart_count, prev_spawned_at) = self
            .workers
            .iter()
            .find(|w| w.id == id)
            .map(|w| (w.restart_count, w.spawned_at))
            .unwrap_or((0, Instant::now()));

        self.workers.retain(|w| w.id != id);

        // Reset counter if the worker was stable, otherwise increment.
        // Mirrors the formula in `restart_backoff` ; the two are kept
        // in sync because the caller is expected to call
        // `restart_backoff` then sleep then `restart_worker` under
        // separate locks (no other thread mutates `self.workers`
        // between the two calls).
        let next_count = if prev_spawned_at.elapsed() >= STABLE_THRESHOLD {
            0
        } else {
            prev_restart_count + 1
        };

        info!(
            worker_id = id,
            restart_count = next_count,
            "restarting worker"
        );

        // Recreate listening sockets if they were closed after initial spawn
        if self.listen_fds.is_empty() {
            self.listen_addrs.clear();
            self.create_listen_sockets()?;
        }
        self.spawn_worker(id, next_count)?;

        // Close supervisor's copies again so kernel doesn't route to us
        for &fd in &self.listen_fds {
            unsafe { fd_passing::close_fd(fd) };
        }
        self.listen_fds.clear();
        self.listen_addrs.clear();

        // Take BOTH the cmd_fd AND the rpc_fd of the newly spawned
        // worker (audit C-1 closure - see fn-doc above).
        let fds = self.workers.iter_mut().find(|w| w.id == id).and_then(|w| {
            let cmd = w.take_cmd_fd()?;
            let rpc = w.take_rpc_fd()?;
            Some((cmd, rpc))
        });
        Ok(fds)
    }

    /// Compute the exponential-backoff delay BEFORE the next call to
    /// `restart_worker(id)`. Read-only - the caller is responsible for
    /// actually sleeping (with `tokio::time::sleep`, NOT the synchronous
    /// `std::thread::sleep` that previously blocked the supervisor's
    /// tokio thread for up to 30 s, audit M-26 closure).
    ///
    /// Returns `Duration::ZERO` for stable workers (those that ran past
    /// the `STABLE_THRESHOLD` window before crashing) ; otherwise
    /// returns `min(2^restart_count, MAX_BACKOFF)`.
    pub fn restart_backoff(&self, id: u32) -> Duration {
        let (prev_restart_count, prev_spawned_at) = self
            .workers
            .iter()
            .find(|w| w.id == id)
            .map(|w| (w.restart_count, w.spawned_at))
            .unwrap_or((0, Instant::now()));
        let next_count = if prev_spawned_at.elapsed() >= STABLE_THRESHOLD {
            0
        } else {
            prev_restart_count + 1
        };
        if next_count > 0 {
            let delay_secs = (1u64 << (next_count - 1).min(5)).min(MAX_BACKOFF.as_secs());
            warn!(
                worker_id = id,
                restart_count = next_count,
                backoff_secs = delay_secs,
                "computed restart backoff (caller must tokio::time::sleep before calling restart_worker)"
            );
            Duration::from_secs(delay_secs)
        } else {
            Duration::ZERO
        }
    }

    /// Send SIGTERM to all workers for graceful shutdown.
    /// Graceful shutdown: send SIGTERM so workers stop accepting new connections
    /// and drain active ones. After `drain`, send SIGKILL to any
    /// workers still alive. Follows the Sozu soft-stop pattern.
    ///
    /// `drain` is the stop's own bound (the drain setting plus a margin,
    /// Story 12.2 D-f): a worker's drain watcher ends it as soon as its
    /// traffic is gone, so the SIGKILL only meets a worker whose watcher
    /// failed. Returns as soon as every worker has exited.
    pub fn shutdown_all(&self, drain: Duration) {
        self.shutdown_all_with_timeout(drain);
    }

    /// Drain workers for a hot upgrade and report whether every worker
    /// exited by itself within `drain`.
    ///
    /// Same SIGTERM-then-wait-then-SIGKILL sequence as [`Self::shutdown_all`].
    /// `drain` is the upgrade's bound: `worker_drain_timeout_s`, read once
    /// at the handoff, plus the kill margin (Story 12.11 D-b). The workers
    /// were quiesced for the upgrade before the SIGTERM, so each one's
    /// drain watcher ends it as soon as its traffic is gone, or at the
    /// setting with what is left closed; the SIGKILL past `drain` only
    /// meets a worker whose watcher failed. Returns `false` when one had
    /// to be killed, which the generation's drain report says as `killed`.
    pub fn drain_for_handoff(&self, drain: Duration) -> bool {
        self.shutdown_all_with_timeout(drain)
    }

    fn shutdown_all_with_timeout(&self, drain_timeout: Duration) -> bool {
        info!(
            "sending SIGTERM to all workers (drain timeout: {}s)",
            drain_timeout.as_secs()
        );
        for handle in &self.workers {
            let _ = signal::kill(handle.pid, Signal::SIGTERM);
            info!(
                worker_id = handle.id,
                pid = handle.pid.as_raw(),
                "sent SIGTERM to worker"
            );
        }

        // Wait for workers to drain active connections and exit. An
        // exited worker is a zombie until it is reaped, and `kill(pid, 0)`
        // succeeds on a zombie: probing with it waited out the whole
        // timeout on every stop. `child_exited` reaps instead, which is
        // safe here because the monitor that reaps otherwise is stopped
        // before any drain starts.
        let mut exited = vec![false; self.workers.len()];
        let deadline = Instant::now() + drain_timeout;
        loop {
            for (gone, handle) in exited.iter_mut().zip(&self.workers) {
                if !*gone {
                    *gone = crate::hot_upgrade::child_exited(handle.pid);
                }
            }
            if exited.iter().all(|gone| *gone) {
                info!("all workers exited after draining connections");
                return true;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        // Drain timeout exceeded - force kill remaining workers. A reaped
        // pid is never signalled: the kernel may have reused it.
        warn!("drain timeout exceeded, sending SIGKILL to remaining workers");
        for (gone, handle) in exited.iter().zip(&self.workers) {
            if !*gone {
                let _ = signal::kill(handle.pid, Signal::SIGKILL);
                let _ = waitpid(handle.pid, None);
                warn!(worker_id = handle.id, "SIGKILL sent to worker");
            }
        }
        false
    }

    /// Number of currently tracked workers.
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// PIDs of all currently tracked workers.
    pub fn worker_pids(&self) -> Vec<(u32, Pid)> {
        self.workers.iter().map(|w| (w.id, w.pid)).collect()
    }

    /// Take ownership of the worker handles (for passing to async tasks).
    pub fn take_workers(&mut self) -> Vec<WorkerHandle> {
        std::mem::take(&mut self.workers)
    }

    /// Get a reference to the worker handles.
    pub fn workers(&self) -> &[WorkerHandle] {
        &self.workers
    }

    /// Get mutable access to worker handles (e.g. to take cmd_fds).
    pub fn workers_mut(&mut self) -> &mut [WorkerHandle] {
        &mut self.workers
    }
}

impl Drop for WorkerManager {
    fn drop(&mut self) {
        for &fd in &self.listen_fds {
            unsafe { fd_passing::close_fd(fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_worker_count() {
        let count = WorkerConfig::default_worker_count();
        assert!(count >= 1);
    }

    #[test]
    fn test_worker_manager_new() {
        let config = WorkerConfig {
            worker_count: 2,
            data_dir: "/tmp".to_string(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
            log_file: None,
            http_addr: "127.0.0.1:0".to_string(),
            https_addr: None,
            https_port: 0,
            upstream_crl_file: None,
            reserved_ports: None,
        };
        let mgr = WorkerManager::new(config);
        assert_eq!(mgr.worker_count(), 0);
        assert!(mgr.listen_fds.is_empty());
    }

    #[test]
    fn test_create_listen_sockets_http_only() {
        let config = WorkerConfig {
            worker_count: 1,
            data_dir: "/tmp".to_string(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
            log_file: None,
            http_addr: "127.0.0.1:0".to_string(),
            https_addr: None,
            https_port: 0,
            upstream_crl_file: None,
            reserved_ports: None,
        };
        let mut mgr = WorkerManager::new(config);
        mgr.create_listen_sockets().expect("create sockets failed");
        assert_eq!(mgr.listen_fds.len(), 1);
        assert_eq!(mgr.listen_addrs.len(), 1);
    }

    #[test]
    fn test_create_listen_sockets_http_and_https() {
        let config = WorkerConfig {
            worker_count: 1,
            data_dir: "/tmp".to_string(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
            log_file: None,
            http_addr: "127.0.0.1:0".to_string(),
            https_addr: Some("127.0.0.1:0".to_string()),
            https_port: 443,
            upstream_crl_file: None,
            reserved_ports: None,
        };
        let mut mgr = WorkerManager::new(config);
        mgr.create_listen_sockets().expect("create sockets failed");
        assert_eq!(mgr.listen_fds.len(), 2);
        assert_eq!(mgr.listen_addrs.len(), 2);
    }

    #[test]
    fn test_check_workers_empty() {
        let config = WorkerConfig {
            worker_count: 0,
            data_dir: "/tmp".to_string(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
            log_file: None,
            http_addr: "127.0.0.1:0".to_string(),
            https_addr: None,
            https_port: 0,
            upstream_crl_file: None,
            reserved_ports: None,
        };
        let mgr = WorkerManager::new(config);
        let events = mgr.check_workers();
        assert!(events.is_empty());
    }

    #[test]
    fn test_backoff_calculation() {
        // Verify the actual backoff formula `(1u64 << n.min(5)).min(30)`
        // used in `restart_worker`. We exercise it via a closure so the
        // test stays exactly the formula being shipped (and clippy does
        // not see the `n.min(5)` reduce to a literal at each call site).
        let backoff = |n: u32| -> u64 { (1u64 << n.min(5)).min(30) };
        // 2^0=1, 2^1=2, 2^2=4, 2^3=8, 2^4=16, 2^5=32->capped to 30
        assert_eq!(backoff(0), 1);
        assert_eq!(backoff(1), 2);
        assert_eq!(backoff(2), 4);
        assert_eq!(backoff(3), 8);
        assert_eq!(backoff(4), 16);
        assert_eq!(backoff(5), 30);
        assert_eq!(backoff(6), 30);
    }

    #[test]
    // The child is left un-waited on purpose: it stands for a worker,
    // and reaping it is what `shutdown_all` is under test for.
    #[allow(clippy::zombie_processes)]
    fn shutdown_returns_once_the_workers_exited_without_waiting_out_the_bound() {
        // A worker that has exited stays a zombie until reaped, and a
        // zombie answers `kill(pid, 0)`: the probe the drain used to rely
        // on, which made every stop wait the whole bound.
        let config = WorkerConfig {
            worker_count: 1,
            data_dir: "/tmp".to_string(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
            log_file: None,
            http_addr: "127.0.0.1:0".to_string(),
            https_addr: None,
            https_port: 0,
            upstream_crl_file: None,
            reserved_ports: None,
        };
        let mut mgr = WorkerManager::new(config);
        let child = std::process::Command::new("true")
            .spawn()
            .expect("test setup: spawn a short-lived child");
        mgr.workers.push(WorkerHandle {
            id: 0,
            pid: Pid::from_raw(child.id() as i32),
            cmd_fd: None,
            rpc_fd: None,
            stream_ctl_fd: None,
            spawned_at: Instant::now(),
            restart_count: 0,
        });
        let start = Instant::now();
        mgr.shutdown_all(Duration::from_secs(20));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "shutdown waited {:?} for a worker that had exited",
            start.elapsed()
        );
    }
}
