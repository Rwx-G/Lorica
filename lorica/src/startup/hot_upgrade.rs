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

//! Zero-downtime hot binary-upgrade handoff (Story 8.4 chunk 2).
//!
//! # Why this works with zero dropped connections
//!
//! The old supervisor keeps long-lived `dup`s of its proxy listening
//! sockets (see `WorkerManager::handoff_listen_fds`). On upgrade it serves
//! those exact FDs to a freshly exec'd new supervisor over a Unix socket
//! (`<data_dir>/upgrade/transfer.sock`) as an `SCM_RIGHTS` table
//! ([`super::fd_transfer`]). The new supervisor hands the SAME kernel
//! listening sockets to its own workers. Because both processes' workers
//! now `accept` from the same single kernel accept queue, every incoming
//! connection is delivered to exactly one of them - there is ALWAYS an
//! acceptor during the overlap, so no connection is dropped. The old
//! process only stops accepting (and closes its copies) AFTER it has
//! drained its in-flight worker connections, on the success path; on the
//! rollback path it never stops accepting at all.
//!
//! # The handshake
//!
//! 1. Old: spawn a task serving the listener FDs on `transfer.sock`.
//! 2. Old: bind a Unix datagram readiness socket `ready.sock`, then
//!    `fork`+`execv` the staged `lorica.new` with `--hot-upgrade`.
//! 3. New: pull the FDs from `transfer.sock`, build its workers from
//!    them, start accepting + the management API, then run the readiness
//!    handshake: bind `ack.sock`, and repeatedly send a "ready" datagram
//!    to `ready.sock` until it receives an "ack" back (or its deadline
//!    elapses, in which case it exits so the old rolls back cleanly).
//! 4. Old: wait up to 10 s for the readiness datagram while watching the
//!    child for an early exit. On ready -> ack the new side, stop
//!    serving the APIs, quiesce the workers for the upgrade and drain
//!    them for `worker_drain_timeout_s`, write the drain report, exit(0)
//!    (Story 12.11 D-b). On early exit / timeout -> roll back (kill the
//!    child, quarantine the staged binary, resume).
//! 5. New: only AFTER the ack does it `sd_notify` `READY=1` +
//!    `MAINPID=<newpid>` (systemd main-PID handover) and record the
//!    terminal `completed` outcome. Deferring the MAINPID reassignment
//!    until the old has committed to draining is what prevents a lost
//!    readiness datagram from stranding systemd on a killed PID (H3).
//!    It then waits for the old generation's [`DrainReport`] and records
//!    the drain's metrics, which the old process's registry would lose.

use std::net::SocketAddr;
use std::os::fd::{IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lorica_config::models::GlobalSettings;
use lorica_core::server::Fds;
use lorica_worker::transfer::{
    BrokerPeer, Brokered, TransferBroker, TransferChannel, TransferChannelError,
};

use super::fd_transfer;

/// Deadline for the freshly exec'd supervisor to signal readiness before
/// the old side rolls back (Story 8.4 AC #6).
pub const READY_DEADLINE: Duration = Duration::from_secs(10);

/// Deadline for the NEW supervisor to get an ack back from the old before
/// it gives up and exits so the old rolls back. Set slightly above
/// [`READY_DEADLINE`]: if the old is going to ack at all it does so within
/// its own readiness window, and the new must not give up first (audit H3).
pub const READY_ACK_DEADLINE: Duration = Duration::from_secs(12);

/// Datagram an up new supervisor sends to the old over `ready.sock`.
const READY_TOKEN: &[u8] = b"ready";

/// Datagram the old supervisor sends back over `ack.sock` to confirm it
/// received the readiness signal and has committed to draining. The new
/// side waits for this before reassigning the systemd MAINPID, so a lost
/// readiness datagram can never leave the old rolling back (SIGKILLing the
/// new) after the new already claimed MAINPID (audit H3 split-brain).
const ACK_TOKEN: &[u8] = b"ack";

/// Restrict a just-bound Unix socket to owner-only (0600). Defence in
/// depth on top of the 0700 `upgrade/` directory: the handoff sockets
/// carry live listening-socket FDs and the MAINPID handshake, so no other
/// local user should be able to reach them even if the directory mode
/// were ever relaxed (audit L1/L2). Best-effort: a chmod failure is logged
/// and the directory mode remains the primary control.
fn restrict_socket_perms(path: &Path) {
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        tracing::warn!(path = %path.display(), error = %e, "hot upgrade: could not tighten socket perms to 0600");
    }
}

/// `Fds` table key prefix marking the management-API listener, so the
/// new supervisor can tell it apart from the proxy (HTTP/HTTPS) listeners
/// after pulling the FD set. The proxy listeners are keyed by their bind
/// address (e.g. `0.0.0.0:8080`) so the worker manager can re-tag them.
const MANAGEMENT_KEY_PREFIX: &str = "management:";

/// `Fds` table key prefix for cluster-plane listeners (Story 9.1
/// AC #7). The listeners themselves arrive with Story 9.2's
/// `--cluster-listen`; the handoff seam is extended here first so the
/// FD-transfer wire format is settled before any cluster deployment
/// exists, and a control-plane node never loses its accept queues
/// across a hot binary upgrade. Story 9.2 mandates TWO distinct
/// listeners (operational mTLS plane and enrollment), and this table
/// is exchanged between two different binary versions, so the key
/// carries the role now: widening the format later would be a
/// hot-upgrade compatibility event, not a refactor.
const CLUSTER_KEY_PREFIX: &str = "cluster:";

/// `Fds` table key prefix for the automation-API listener (Story 10.3).
///
/// It needs a prefix of its own for one reason: `partition_inherited_fds`
/// files every key it does not recognise into the proxy set, because a
/// proxy listener is keyed by its bare bind address. Without this arm
/// the automation socket would be adopted as a proxy listener on the
/// first hot upgrade, silently, with no error anywhere.
const AUTOMATION_KEY_PREFIX: &str = "automation:";

/// `Fds` table key prefix for the TCP stream listeners (Story 12.2 D-j),
/// keyed `stream-tcp:<stream_id>:<bind_gen>:<addr>`.
///
/// A TCP stream listener holds its port without `SO_REUSEPORT`, so the
/// new generation cannot bind it while the old one holds it: it must
/// inherit the socket. Like the automation family, it needs its arm
/// above the proxy catch-all of `partition_inherited_fds`.
const STREAM_TCP_KEY_PREFIX: &str = "stream-tcp:";

/// `Fds` table key prefix for the UDP stream slot sockets (Story 12.11
/// D-e), keyed `stream-udp:<stream_id>:<bind_gen>:<slot>:<addr>`, slot `k`
/// being worker `k`'s socket of the binding's `SO_REUSEPORT` group.
///
/// The group is handed over rather than joined by a fresh one, so its
/// size never changes and no client is remapped. Its arm sits above the
/// proxy catch-all of `partition_inherited_fds`, like every family.
const STREAM_UDP_KEY_PREFIX: &str = "stream-udp:";

/// Role of a cluster-plane listener in the FD-handoff table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterListenerRole {
    /// The operational mTLS cluster plane (Story 9.2 AC #2).
    Operational,
    /// The enrollment listener (Story 9.2 AC #2).
    Enrollment,
}

impl ClusterListenerRole {
    /// Wire token inside the `cluster:<role>:<bind>` key.
    fn key_part(self) -> &'static str {
        match self {
            ClusterListenerRole::Operational => "op",
            ClusterListenerRole::Enrollment => "enroll",
        }
    }

    fn from_key_part(part: &str) -> Option<Self> {
        match part {
            "op" => Some(ClusterListenerRole::Operational),
            "enroll" => Some(ClusterListenerRole::Enrollment),
            _ => None,
        }
    }
}

/// `Fds` table key for the cluster listener with `role` bound at
/// `bind_addr`: `cluster:<role>:<bind>`.
pub fn cluster_fds_key(role: ClusterListenerRole, bind_addr: &str) -> String {
    format!("{CLUSTER_KEY_PREFIX}{}:{bind_addr}", role.key_part())
}

/// `Fds` table key of a TCP stream listener.
pub fn stream_tcp_fds_key(stream_id: &str, bind_gen: u64, addr: SocketAddr) -> String {
    format!("{STREAM_TCP_KEY_PREFIX}{stream_id}:{bind_gen}:{addr}")
}

/// Split the part of a `stream-tcp:` key after its prefix into stream id,
/// `bind_gen` and address. The stream id is an unvalidated string that
/// may itself hold colons, so the first split that leaves a well-formed
/// `<bind_gen>:<addr>` tail wins.
fn parse_stream_tcp_key(rest: &str) -> Option<(String, u64, SocketAddr)> {
    rest.match_indices(':').find_map(|(i, _)| {
        let (stream_id, tail) = (&rest[..i], &rest[i + 1..]);
        let (bind_gen, addr) = tail.split_once(':')?;
        if stream_id.is_empty() || !bind_gen.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((
            stream_id.to_string(),
            bind_gen.parse().ok()?,
            addr.parse().ok()?,
        ))
    })
}

/// `Fds` table key of one UDP stream slot socket.
pub fn stream_udp_fds_key(stream_id: &str, bind_gen: u64, slot: u32, addr: SocketAddr) -> String {
    format!("{STREAM_UDP_KEY_PREFIX}{stream_id}:{bind_gen}:{slot}:{addr}")
}

/// Split the part of a `stream-udp:` key after its prefix into stream id,
/// `bind_gen`, slot and address, with the rule of
/// [`parse_stream_tcp_key`]: the stream id may hold colons, so the first
/// split that leaves a well-formed `<bind_gen>:<slot>:<addr>` tail wins.
fn parse_stream_udp_key(rest: &str) -> Option<(String, u64, u32, SocketAddr)> {
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    rest.match_indices(':').find_map(|(i, _)| {
        let (stream_id, tail) = (&rest[..i], &rest[i + 1..]);
        let (bind_gen, tail) = tail.split_once(':')?;
        let (slot, addr) = tail.split_once(':')?;
        if stream_id.is_empty() || !decimal(bind_gen) || !decimal(slot) {
            return None;
        }
        Some((
            stream_id.to_string(),
            bind_gen.parse().ok()?,
            slot.parse().ok()?,
            addr.parse().ok()?,
        ))
    })
}

/// One UDP stream slot socket crossing a hot upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamUdpFd {
    /// The stream it serves.
    pub stream_id: String,
    /// The outgoing supervisor's generation of the binding.
    pub bind_gen: u64,
    /// The worker index the socket belongs to in the group.
    pub slot: u32,
    /// The bound address and port, shared by every slot of the group.
    pub addr: SocketAddr,
    /// The UDP socket.
    pub fd: RawFd,
}

/// One TCP stream listener crossing a hot upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTcpFd {
    /// The stream it listens for.
    pub stream_id: String,
    /// The outgoing supervisor's generation of the binding.
    pub bind_gen: u64,
    /// The bound address and port.
    pub addr: SocketAddr,
    /// The listening socket.
    pub fd: RawFd,
}

/// The stream sockets an outgoing supervisor hands over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamHandoffFds {
    /// One per TCP stream listener.
    pub tcp: Vec<StreamTcpFd>,
    /// One per UDP slot socket: every slot of every port of each group.
    pub udp: Vec<StreamUdpFd>,
}

/// `Fds` table key for the automation listener bound at `bind_addr`:
/// `automation:<bind>`.
pub fn automation_fds_key(bind_addr: &str) -> String {
    format!("{AUTOMATION_KEY_PREFIX}{bind_addr}")
}

/// `<data_dir>/upgrade` - the operator-only staging directory shared with
/// the verify+stage path in `lorica_api::upgrade`.
pub fn upgrade_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("upgrade")
}

/// Path of the Unix socket the old supervisor serves listener FDs on and
/// the new one pulls them from.
pub fn transfer_sock_path(data_dir: &Path) -> PathBuf {
    upgrade_dir(data_dir).join("transfer.sock")
}

/// Path of the Unix datagram socket the old supervisor binds to receive
/// the new supervisor's readiness signal.
pub fn ready_sock_path(data_dir: &Path) -> PathBuf {
    upgrade_dir(data_dir).join("ready.sock")
}

/// Path of the Unix datagram socket the NEW supervisor binds to receive
/// the old supervisor's ack of its readiness signal (audit H3).
pub fn ack_sock_path(data_dir: &Path) -> PathBuf {
    upgrade_dir(data_dir).join("ack.sock")
}

/// Path of the `SOCK_SEQPACKET` socket the old supervisor brokers the
/// live-transfer channels on (Story 12.16), one per worker slot, apart
/// from the listener table.
pub fn xfer_sock_path(data_dir: &Path) -> PathBuf {
    upgrade_dir(data_dir).join("xfer.sock")
}

/// How long one brokering exchange may take once both supervisors are
/// on the socket.
const XFER_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the outgoing supervisor's worker `k` may take, after the new
/// worker `k`'s `HELLO`, to start sending: the new supervisor's start
/// and readiness handshake, the outgoing one's steps before its drain,
/// and the outgoing worker's park.
const TRANSFER_FIRST_FRAME_MARGIN: Duration = Duration::from_secs(20);

/// The bounds of the incoming side of a live transfer
/// ([`lorica::stream_transfer::run_incoming`]): it cannot know the
/// outgoing generation's `stream_transfer_timeout_ms`, so each wait
/// takes the longest the setting allows.
pub fn incoming_transfer_bounds() -> lorica::stream_transfer::IncomingBounds {
    let longest = Duration::from_millis(u64::from(GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX));
    lorica::stream_transfer::IncomingBounds {
        first_frame: READY_ACK_DEADLINE + longest + TRANSFER_FIRST_FRAME_MARGIN,
        step: longest,
        decision: longest.saturating_mul(2),
    }
}

/// The new supervisor's pull of its live-transfer channels (BLOCKING),
/// one per worker of `workers`, in slot order. Empty when there is
/// nothing to take, which a failure logs: the workers then adopt
/// nothing, and every connection of the outgoing generation drains.
pub fn pull_transfer_channels(data_dir: &Path, workers: usize) -> Vec<OwnedFd> {
    let path = xfer_sock_path(data_dir);
    match lorica_worker::transfer::pull_transfer_channels(
        &path,
        workers,
        Instant::now() + XFER_IO_TIMEOUT,
    ) {
        Ok(Some(ends)) => ends,
        Ok(None) => {
            tracing::info!(
                "hot upgrade: no live-transfer channel offered; the previous generation drains"
            );
            Vec::new()
        }
        Err(e) => {
            tracing::warn!(error = %e, "hot upgrade: the live-transfer channels could not be pulled; the previous generation drains");
            Vec::new()
        }
    }
}

/// The outgoing supervisor's brokering of the live-transfer channels,
/// running on a blocking thread from before the fork of the new
/// supervisor until [`TransferBrokering::finish`].
pub struct TransferBrokering {
    give_up: Arc<AtomicBool>,
    peer: BrokerPeer,
    task: tokio::task::JoinHandle<Result<Brokered, TransferChannelError>>,
}

impl TransferBrokering {
    /// Bind the broker socket and serve `slots` pairs on it, until the
    /// new supervisor took them, refused them, or [`READY_DEADLINE`]
    /// passed. `None` without workers (nothing could cross) or when the
    /// socket cannot be bound: no transfer.
    pub fn start(data_dir: &Path, slots: usize) -> Option<TransferBrokering> {
        if slots == 0 {
            return None;
        }
        let broker = match TransferBroker::bind(&xfer_sock_path(data_dir)) {
            Ok(broker) => broker,
            Err(e) => {
                tracing::warn!(error = %e, "hot upgrade: the live-transfer broker socket did not bind; no transfer");
                return None;
            }
        };
        let give_up = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&give_up);
        let peer = BrokerPeer::new();
        let served = peer.clone();
        let task = tokio::task::spawn_blocking(move || {
            broker.serve(
                slots,
                &served,
                &stop,
                Instant::now() + READY_DEADLINE,
                XFER_IO_TIMEOUT,
            )
        });
        Some(TransferBrokering {
            give_up,
            peer,
            task,
        })
    }

    /// The new supervisor was forked as `child`: the only process the
    /// broker serves.
    pub fn expect_peer(&self, child: lorica_worker::Pid) {
        self.peer.expect(child);
    }

    /// Stop waiting for the new supervisor and say what the brokering
    /// gave: this generation's channel ends, in slot order, when the new
    /// supervisor took its own; `None` otherwise, every end closed.
    pub async fn finish(self) -> Option<Vec<TransferChannel>> {
        self.give_up.store(true, Ordering::Release);
        match self.task.await {
            Ok(Ok(Brokered::Taken(ends))) => Some(ends),
            Ok(Ok(Brokered::Refused { asked })) => {
                tracing::info!(
                    new_workers = asked,
                    "hot upgrade: the new generation runs another worker count; no live transfer"
                );
                None
            }
            Ok(Ok(Brokered::NotPulled)) => None,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "hot upgrade: the live-transfer brokering failed; no transfer");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "hot upgrade: the live-transfer brokering task failed; no transfer");
                None
            }
        }
    }
}

/// The node's live-transfer switch and `stream_transfer_timeout_ms`
/// (within its bounds) as stored, read once at the handoff (Story
/// 12.16). An unreadable store reads as the switch off: draining is what
/// every earlier generation did, and is always safe.
pub fn stored_transfer_settings(store: &lorica_config::ConfigStore) -> (bool, u32) {
    match store.get_global_settings() {
        Ok(settings) => (
            settings.stream_transfer_on_upgrade,
            settings.stream_transfer_timeout_ms.clamp(
                GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MIN,
                GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX,
            ),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "hot upgrade: settings unreadable; no live transfer");
            (false, GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS)
        }
    }
}

/// Whether a handoff transfers: the node switch `node_on`, and channels
/// the new generation `pulled`. The node switch is named first: it
/// decides whatever the new binary could do.
pub fn decide_transfer(node_on: bool, pulled: bool, timeout_ms: u32) -> GenerationTransfer {
    let skipped = if !node_on {
        Some(TransferSkip::NodeSwitch)
    } else if !pulled {
        Some(TransferSkip::NotPulled)
    } else {
        None
    };
    GenerationTransfer {
        applied: skipped.is_none(),
        skipped,
        timeout_ms,
        ..GenerationTransfer::default()
    }
}

/// The channel ends a handoff transfers on: `channels` when `transfer`
/// applies, none otherwise. Ends not transferred on are closed here, not
/// at the process exit after the drain: until its end closes, each new
/// worker holds its UDP slot reads for the whole first-frame wait of
/// [`incoming_transfer_bounds`].
pub fn ends_to_transfer(
    channels: Option<Vec<TransferChannel>>,
    transfer: &GenerationTransfer,
) -> Option<Vec<TransferChannel>> {
    channels.filter(|_| transfer.applied)
}

/// Quarantine name for a staged binary whose handoff failed:
/// `<data_dir>/upgrade/lorica.failed.<unix_ts>`.
pub fn failed_binary_path(data_dir: &Path, unix_ts: u64) -> PathBuf {
    upgrade_dir(data_dir).join(format!("lorica.failed.{unix_ts}"))
}

/// `Fds` table key for the management listener on `port`.
pub fn management_fds_key(port: u16) -> String {
    format!("{MANAGEMENT_KEY_PREFIX}127.0.0.1:{port}")
}

/// Why a handoff rolled back, mapped 1:1 to a
/// `lorica_hot_upgrade_total{outcome=...}` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackReason {
    /// The new process exited before signalling ready, or never signalled
    /// ready within [`READY_DEADLINE`].
    ExecFailed,
    /// Not a rollback: the (otherwise successful) handoff's drain reached
    /// `worker_drain_timeout_s` with traffic still open, as the outgoing
    /// generation's [`DrainReport`] says. Shares this enum for its label.
    DrainTimeout,
}

impl RollbackReason {
    /// Metric `outcome` label for this reason.
    pub fn metric_outcome(self) -> &'static str {
        match self {
            RollbackReason::ExecFailed => "exec_failed",
            RollbackReason::DrainTimeout => "drain_timeout",
        }
    }
}

/// Verdict of the readiness wait: drain the old process or roll back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffDecision {
    /// The new process is accepting: drain the old workers and exit.
    Drain,
    /// The new process failed to come up: roll back and keep serving.
    Rollback(RollbackReason),
}

/// Pure decision function for the readiness wait loop (unit-tested).
///
/// Returns `None` while the wait should continue, or `Some(decision)`
/// once a terminal state is reached:
/// - new signalled ready -> [`HandoffDecision::Drain`];
/// - child no longer alive -> rollback ([`RollbackReason::ExecFailed`]);
/// - deadline reached without readiness -> rollback (`ExecFailed`).
///
/// Readiness is checked first so a child that signals ready and then
/// exits in the same instant is still treated as up.
pub fn decide_readiness(
    new_ready: bool,
    child_alive: bool,
    elapsed: Duration,
    deadline: Duration,
) -> Option<HandoffDecision> {
    if new_ready {
        return Some(HandoffDecision::Drain);
    }
    if !child_alive {
        return Some(HandoffDecision::Rollback(RollbackReason::ExecFailed));
    }
    if elapsed >= deadline {
        return Some(HandoffDecision::Rollback(RollbackReason::ExecFailed));
    }
    None
}

/// `sd_notify` payload reassigning the systemd unit's main PID to the new
/// supervisor and marking it ready. Hand-rolled (no crate) - the wire
/// format is newline-separated `KEY=VALUE` pairs.
pub fn notify_payload(main_pid: i32) -> String {
    format!("READY=1\nMAINPID={main_pid}\n")
}

/// `sd_notify` payload asking systemd for `usec` more microseconds on the
/// job in progress (`EXTEND_TIMEOUT_USEC`, systemd 236 and later). Sent
/// during a stop, it extends the stop job past `TimeoutStopSec` for as
/// long as the sender keeps renewing it (Story 12.2 D-f).
pub fn extend_timeout_payload(usec: u64) -> String {
    format!("EXTEND_TIMEOUT_USEC={usec}\n")
}

/// Listener FDs pulled from an outgoing supervisor during a hot upgrade.
#[derive(Debug)]
pub struct InheritedListeners {
    /// Proxy listeners keyed by bind address (HTTP, optionally HTTPS).
    pub proxy: Vec<(String, RawFd)>,
    /// The management-API listener FD, if it was handed over.
    pub management: Option<RawFd>,
    /// Cluster-plane listeners (role, bind address, FD), if the
    /// outgoing supervisor ran with `--cluster-listen` (Story 9.1
    /// AC #7; the listeners themselves land in Story 9.2).
    pub cluster: Vec<(ClusterListenerRole, String, RawFd)>,
    /// Automation-API listeners (bind address, FD), if the outgoing
    /// supervisor ran with `--automation-listen` (Story 10.3).
    pub automation: Vec<(String, RawFd)>,
    /// TCP stream listeners (Story 12.2 D-j), adopted by the stream
    /// plane before its first reconcile.
    pub stream_tcp: Vec<StreamTcpFd>,
    /// UDP stream slot sockets (Story 12.11 D-e), adopted slot by slot
    /// by the stream plane before its first reconcile.
    pub stream_udp: Vec<StreamUdpFd>,
}

/// Build the `Fds` table the old supervisor serves: every proxy listener
/// keyed by its bind address, the management listener under the
/// [`MANAGEMENT_KEY_PREFIX`] key, each cluster listener (when present)
/// under its role-qualified [`CLUSTER_KEY_PREFIX`] key, and the
/// automation listener under its [`AUTOMATION_KEY_PREFIX`] key, each
/// TCP stream listener under its [`STREAM_TCP_KEY_PREFIX`] key and each
/// UDP stream slot socket under its [`STREAM_UDP_KEY_PREFIX`] key.
fn build_fds_table(
    proxy: &[(String, RawFd)],
    management_fd: RawFd,
    management_port: u16,
    cluster: &[(ClusterListenerRole, String, RawFd)],
    automation: &[(String, RawFd)],
    streams: &StreamHandoffFds,
) -> Fds {
    let mut fds = Fds::new();
    for (addr, fd) in proxy {
        fds.add(addr.clone(), *fd);
    }
    fds.add(management_fds_key(management_port), management_fd);
    for (role, bind, fd) in cluster {
        fds.add(cluster_fds_key(*role, bind), *fd);
    }
    for (bind, fd) in automation {
        fds.add(automation_fds_key(bind), *fd);
    }
    for s in &streams.tcp {
        fds.add(stream_tcp_fds_key(&s.stream_id, s.bind_gen, s.addr), s.fd);
    }
    for s in &streams.udp {
        fds.add(
            stream_udp_fds_key(&s.stream_id, s.bind_gen, s.slot, s.addr),
            s.fd,
        );
    }
    fds
}

/// Whether every release from 1.8.0 to 1.10.x adopts `key`'s descriptor
/// as what it is when it pulls the legacy single message.
///
/// Those receivers know the management, cluster and automation prefixes
/// and file every other key with their HTTP listeners, which are keyed by
/// a bare bind address. Any other key, a stream listener's or a family
/// added later, would have its socket served as an HTTP listener: HTTP
/// routes answering on a port the operator opened for a TCP service.
fn legacy_receivers_file(key: &str) -> bool {
    [
        MANAGEMENT_KEY_PREFIX,
        CLUSTER_KEY_PREFIX,
        AUTOMATION_KEY_PREFIX,
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
        || key.parse::<SocketAddr>().is_ok()
}

/// Serve the listening-socket FDs on `transfer.sock` (BLOCKING).
///
/// Runs on a blocking thread (the transfer sleeps between connect
/// attempts). Returns once the new supervisor has connected and pulled
/// the FDs, or on error/timeout. The table goes as the legacy single
/// message when it fits and holds only keys [`legacy_receivers_file`],
/// so a 1.10.x binary can still take a node without streams, and chunked
/// otherwise, which a 1.10.x binary refuses: the handoff rolls back
/// (`exec_failed`) and this generation keeps serving
/// ([`super::fd_transfer`]).
pub fn serve_listener_fds_blocking(
    data_dir: &Path,
    proxy: &[(String, RawFd)],
    management_fd: RawFd,
    management_port: u16,
    cluster: &[(ClusterListenerRole, String, RawFd)],
    automation: &[(String, RawFd)],
    streams: &StreamHandoffFds,
) -> Result<(), String> {
    let table = build_fds_table(
        proxy,
        management_fd,
        management_port,
        cluster,
        automation,
        streams,
    );
    let sock = transfer_sock_path(data_dir);
    fd_transfer::send_table(&table, &sock, legacy_receivers_file)
        .map_err(|e| format!("failed to serve listener FDs on {}: {e}", sock.display()))
}

/// Pull the inherited listening sockets from `transfer.sock` (BLOCKING).
///
/// Called by the NEW supervisor before it starts its tokio runtime,
/// mirroring the bind-then-fork ordering of a fresh start. Reads either
/// transfer format ([`super::fd_transfer`]) and partitions the pulled FD
/// set by key family. A failed transfer has closed every descriptor it
/// received.
pub fn pull_inherited_listeners(
    data_dir: &Path,
    management_port: u16,
) -> Result<InheritedListeners, String> {
    let sock = transfer_sock_path(data_dir);
    let table = fd_transfer::receive_table(&sock).map_err(|e| {
        format!(
            "failed to pull inherited listeners from {}: {e}",
            sock.display()
        )
    })?;
    let (keys, fds): (Vec<String>, Vec<RawFd>) = table
        .into_iter()
        .map(|(key, fd)| (key, fd.into_raw_fd()))
        .unzip();
    partition_inherited_fds(keys, fds, management_port)
}

/// Partition a pulled FD table into proxy / management / cluster /
/// automation listeners by key prefix. Pure (no socket ops), so the
/// wire-format partitioning is unit-testable without an SCM_RIGHTS
/// round-trip.
///
/// The final arm is a catch-all: a proxy listener is keyed by its bare
/// bind address, so anything without a known prefix is taken for one.
/// Every new listener family therefore needs its arm added ABOVE that
/// catch-all, or its socket is adopted as a proxy listener with no
/// error raised anywhere.
///
/// The table's only producer is the outgoing supervisor's own
/// `build_fds_table`, so a duplicate management/cluster/automation key
/// or an unknown cluster role means the two binaries disagree about
/// the wire format - failing the pull (which rolls the upgrade back)
/// beats silently dropping a descriptor.
fn partition_inherited_fds(
    keys: Vec<String>,
    fds: Vec<RawFd>,
    management_port: u16,
) -> Result<InheritedListeners, String> {
    let management_key = management_fds_key(management_port);
    let mut proxy: Vec<(String, RawFd)> = Vec::new();
    let mut management: Option<RawFd> = None;
    let mut cluster: Vec<(ClusterListenerRole, String, RawFd)> = Vec::new();
    let mut automation: Vec<(String, RawFd)> = Vec::new();
    let mut stream_tcp: Vec<StreamTcpFd> = Vec::new();
    let mut stream_udp: Vec<StreamUdpFd> = Vec::new();
    for (key, fd) in keys.into_iter().zip(fds) {
        if key.starts_with(MANAGEMENT_KEY_PREFIX) {
            if management.is_some() {
                return Err(format!(
                    "inherited FD table carries a duplicate management key `{key}`"
                ));
            }
            if key != management_key {
                tracing::warn!(
                    key = %key,
                    expected = %management_key,
                    "hot upgrade: inherited management listener does not match \
                     the configured management port; adopting it anyway"
                );
            }
            management = Some(fd);
        } else if let Some(rest) = key.strip_prefix(CLUSTER_KEY_PREFIX) {
            let (role_part, bind) = rest.split_once(':').ok_or_else(|| {
                format!("inherited FD table carries a malformed cluster key `{key}`")
            })?;
            let role = ClusterListenerRole::from_key_part(role_part).ok_or_else(|| {
                format!("inherited FD table carries an unknown cluster role in `{key}`")
            })?;
            if cluster.iter().any(|(r, b, _)| *r == role && b == bind) {
                return Err(format!(
                    "inherited FD table carries a duplicate cluster key `{key}`"
                ));
            }
            cluster.push((role, bind.to_string(), fd));
        } else if let Some(bind) = key.strip_prefix(AUTOMATION_KEY_PREFIX) {
            if automation.iter().any(|(b, _)| b == bind) {
                return Err(format!(
                    "inherited FD table carries a duplicate automation key `{key}`"
                ));
            }
            automation.push((bind.to_string(), fd));
        } else if let Some(rest) = key.strip_prefix(STREAM_TCP_KEY_PREFIX) {
            let (stream_id, bind_gen, addr) = parse_stream_tcp_key(rest).ok_or_else(|| {
                format!("inherited FD table carries a malformed stream key `{key}`")
            })?;
            if stream_tcp
                .iter()
                .any(|s| s.stream_id == stream_id && s.bind_gen == bind_gen && s.addr == addr)
            {
                return Err(format!(
                    "inherited FD table carries a duplicate stream key `{key}`"
                ));
            }
            stream_tcp.push(StreamTcpFd {
                stream_id,
                bind_gen,
                addr,
                fd,
            });
        } else if let Some(rest) = key.strip_prefix(STREAM_UDP_KEY_PREFIX) {
            let (stream_id, bind_gen, slot, addr) =
                parse_stream_udp_key(rest).ok_or_else(|| {
                    format!("inherited FD table carries a malformed UDP stream key `{key}`")
                })?;
            if stream_udp.iter().any(|s| {
                s.stream_id == stream_id
                    && s.bind_gen == bind_gen
                    && s.slot == slot
                    && s.addr == addr
            }) {
                return Err(format!(
                    "inherited FD table carries a duplicate UDP stream key `{key}`"
                ));
            }
            stream_udp.push(StreamUdpFd {
                stream_id,
                bind_gen,
                slot,
                addr,
                fd,
            });
        } else {
            proxy.push((key, fd));
        }
    }
    Ok(InheritedListeners {
        proxy,
        management,
        cluster,
        automation,
        stream_tcp,
        stream_udp,
    })
}

/// NEW-side readiness handshake: repeatedly announce readiness to the old
/// supervisor on `ready.sock` and wait for its ack on `ack.sock`, up to
/// `deadline`. Returns `Ok(true)` once acked, `Ok(false)` if the deadline
/// elapses with no ack.
///
/// This is the robust half of audit H3: the caller (new supervisor) must
/// NOT reassign the systemd MAINPID until this returns `true`. A single
/// dropped readiness datagram no longer strands the handoff - the new side
/// keeps resending until the old acks (or gives up and exits so the old
/// rolls back cleanly, having never lost MAINPID).
pub async fn handshake_ready_with_old(
    data_dir: &Path,
    deadline: Duration,
) -> std::io::Result<bool> {
    let ack_path = ack_sock_path(data_dir);
    let _ = std::fs::remove_file(&ack_path);
    let sock = tokio::net::UnixDatagram::bind(&ack_path)?;
    restrict_socket_perms(&ack_path);

    let ready_path = ready_sock_path(data_dir);
    let start = Instant::now();
    let mut buf = [0u8; 64];
    while start.elapsed() < deadline {
        // (Re)announce readiness; ignore transient send errors (the old
        // may not have bound ready.sock in the same instant).
        let _ = sock.send_to(READY_TOKEN, &ready_path).await;
        match tokio::time::timeout(Duration::from_millis(200), sock.recv(&mut buf)).await {
            Ok(Ok(n)) if buf.get(..n) == Some(ACK_TOKEN) => {
                let _ = std::fs::remove_file(&ack_path);
                return Ok(true);
            }
            // Timeout tick or a spurious datagram: resend and keep waiting.
            _ => {}
        }
    }
    let _ = std::fs::remove_file(&ack_path);
    Ok(false)
}

/// OLD-side ack burst: fire several `ACK_TOKEN` datagrams at the new
/// supervisor's `ack.sock`. Called the instant a readiness datagram
/// arrives, before the old commits to draining. The new side stops
/// resending on the first ack it receives, so a short burst on loopback
/// (where a bound, actively-receiving peer effectively never drops)
/// reliably delivers at least one even if an individual datagram is lost
/// (audit H3).
async fn send_ack_burst(ack_target: &Path) {
    let Ok(sock) = tokio::net::UnixDatagram::unbound() else {
        return;
    };
    for _ in 0..10 {
        if sock.send_to(ACK_TOKEN, ack_target).await.is_err() {
            // ack.sock not bound yet or gone; a later tick may still land.
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The socket `sd_notify` datagrams go to: `$NOTIFY_SOCKET`, or `None`
/// when it is unset (not under systemd: Docker, a manual run) or names
/// an abstract socket (`@` prefix), which stable std cannot address;
/// systemd's default is a filesystem path.
pub fn notify_socket() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("NOTIFY_SOCKET")?);
    if path.as_os_str().to_string_lossy().starts_with('@') {
        return None;
    }
    Some(path)
}

/// Send one `sd_notify` datagram carrying `payload` to `socket`.
pub fn sd_notify_to(socket: &Path, payload: &str) -> std::io::Result<()> {
    let dgram = std::os::unix::net::UnixDatagram::unbound()?;
    dgram.send_to(payload.as_bytes(), socket)?;
    Ok(())
}

/// Send `payload` to [`notify_socket`]. Returns `Ok(true)` when sent,
/// `Ok(false)` when there is no socket to send to, so the caller can log
/// "skipped" rather than error.
pub fn sd_notify(payload: &str) -> std::io::Result<bool> {
    let Some(socket) = notify_socket() else {
        return Ok(false);
    };
    sd_notify_to(&socket, payload)?;
    Ok(true)
}

/// Send the `sd_notify` `READY=1` + `MAINPID` datagram (NEW side, and
/// every cold start), through [`sd_notify`].
pub fn sd_notify_ready(main_pid: i32) -> std::io::Result<bool> {
    sd_notify(&notify_payload(main_pid))
}

/// Quarantine a staged binary whose handoff failed by renaming it to
/// `lorica.failed.<unix_ts>` so a retry stages a fresh `lorica.new` and
/// the failed image is preserved for inspection (Story 8.4 AC #6).
pub fn quarantine_failed_binary(
    data_dir: &Path,
    staged_path: &Path,
    unix_ts: u64,
) -> std::io::Result<PathBuf> {
    let dest = failed_binary_path(data_dir, unix_ts);
    std::fs::rename(staged_path, &dest)?;
    Ok(dest)
}

/// Await the new supervisor's readiness on `ready_listener` (a bound Unix
/// datagram socket), polling the child PID for an early exit and honoring
/// `deadline`.
///
/// Polls in short ticks so child-liveness is re-checked even while no
/// datagram arrives. The terminal verdict comes from [`decide_readiness`].
/// On the first readiness datagram it fires an ack burst at `ack_target`
/// (the new side's `ack.sock`) so the new supervisor can safely reassign
/// the systemd MAINPID; only THEN does this return [`HandoffDecision::Drain`]
/// (audit H3). No ack is sent on the rollback paths.
pub async fn wait_for_new_ready(
    ready_listener: &tokio::net::UnixDatagram,
    ack_target: &Path,
    child: lorica_worker::Pid,
    deadline: Duration,
) -> HandoffDecision {
    let start = Instant::now();
    let mut new_ready = false;
    let mut buf = [0u8; 64];
    loop {
        match tokio::time::timeout(Duration::from_millis(200), ready_listener.recv(&mut buf)).await
        {
            Ok(Ok(n)) if buf.get(..n) == Some(READY_TOKEN) => {
                if !new_ready {
                    // First readiness signal: ack it so the new side can
                    // take over MAINPID before we drain and exit.
                    send_ack_burst(ack_target).await;
                }
                new_ready = true;
            }
            // Other datagram, recv error, or tick timeout: re-check the
            // child + deadline and keep waiting.
            _ => {}
        }
        let child_alive = !lorica_worker::hot_upgrade::child_exited(child);
        if let Some(decision) = decide_readiness(new_ready, child_alive, start.elapsed(), deadline)
        {
            return decision;
        }
    }
}

/// Inputs to [`run_old_side_handoff`].
pub struct HandoffArgs {
    /// Lorica data directory (holds the `upgrade/` working files).
    pub data_dir: PathBuf,
    /// Staged, verified new binary to exec (`upgrade/lorica.new`).
    pub staged_binary: PathBuf,
    /// Proxy listening sockets to hand over, keyed by bind address.
    pub proxy_fds: Vec<(String, RawFd)>,
    /// Management-API listening socket to hand over.
    pub management_fd: RawFd,
    /// Management port (used to key the management FD in the table).
    pub management_port: u16,
    /// Cluster-plane listeners (role, bind address, FD) to hand over,
    /// when the node runs with `--cluster-listen` (Story 9.1 AC #7;
    /// wired by Story 9.2, always empty until then).
    pub cluster_fds: Vec<(ClusterListenerRole, String, RawFd)>,
    /// Automation-API listeners (bind address, FD) to hand over, when
    /// the node runs with `--automation-listen` (Story 10.3).
    pub automation_fds: Vec<(String, RawFd)>,
    /// Stream sockets to hand over: the TCP listeners (Story 12.2 D-j)
    /// and the UDP slot sockets (Story 12.11 D-e).
    pub stream_fds: StreamHandoffFds,
    /// Full argv for the new binary, `argv[0]` first.
    pub child_argv: Vec<String>,
    /// Worker slots to broker a live-transfer channel for (Story 12.16):
    /// this generation's worker count.
    pub transfer_slots: usize,
}

/// Result of the old-side handoff up to the readiness decision.
pub struct HandoffRun {
    /// Drain-or-rollback verdict.
    pub decision: HandoffDecision,
    /// PID of the exec'd new supervisor, if the fork succeeded. The
    /// caller SIGKILLs it on rollback and lets it run on success.
    pub child: Option<lorica_worker::Pid>,
    /// The blocking task serving the listener FDs. The caller aborts it
    /// on rollback; on success it has already completed (FDs pulled).
    pub serve_task: tokio::task::JoinHandle<Result<(), String>>,
    /// The live-transfer brokering, `None` when its socket did not bind
    /// or the handoff failed before the fork. The caller finishes it on
    /// either decision.
    pub transfer: Option<TransferBrokering>,
}

/// Drive the outgoing supervisor's side of the handoff: serve the
/// listening sockets, fork+exec the staged binary, and wait for it to
/// signal readiness (or fail) within [`READY_DEADLINE`].
///
/// Returns once a [`HandoffDecision`] is reached. This function performs
/// NO drain and NO teardown: the caller owns the worker manager and the
/// background-task tracker, so it runs the drain (on `Drain`) or the
/// quarantine + child kill (on `Rollback`) with that state in scope.
pub async fn run_old_side_handoff(args: HandoffArgs) -> HandoffRun {
    // Bind the readiness datagram socket BEFORE forking the child so a
    // very fast new process cannot send "ready" before we are listening.
    let ready_path = ready_sock_path(&args.data_dir);
    let _ = std::fs::remove_file(&ready_path);
    let ready_listener = match tokio::net::UnixDatagram::bind(&ready_path) {
        Ok(l) => {
            restrict_socket_perms(&ready_path);
            l
        }
        Err(e) => {
            // Cannot observe readiness: spawn a no-op completed serve task
            // so the return type holds, and roll back.
            let serve_task = tokio::task::spawn_blocking(move || -> Result<(), String> {
                Err(format!("readiness socket bind failed: {e}"))
            });
            return HandoffRun {
                decision: HandoffDecision::Rollback(RollbackReason::ExecFailed),
                child: None,
                serve_task,
                transfer: None,
            };
        }
    };

    // Bound before the fork, as the readiness socket, so the new
    // process's pull never meets a socket not bound yet and reads it as
    // a generation without live transfer.
    let transfer = TransferBrokering::start(&args.data_dir, args.transfer_slots);

    // Serve the listener FDs on the transfer socket (blocking; the new
    // process connects and pulls them).
    let serve_data_dir = args.data_dir.clone();
    let serve_proxy = args.proxy_fds.clone();
    let serve_mgmt = args.management_fd;
    let serve_port = args.management_port;
    let serve_cluster = args.cluster_fds.clone();
    let serve_automation = args.automation_fds.clone();
    let serve_streams = args.stream_fds.clone();
    let serve_task = tokio::task::spawn_blocking(move || {
        serve_listener_fds_blocking(
            &serve_data_dir,
            &serve_proxy,
            serve_mgmt,
            serve_port,
            &serve_cluster,
            &serve_automation,
            &serve_streams,
        )
    });

    // Fork + exec the staged binary.
    let exe = args.staged_binary.to_string_lossy().into_owned();
    let child = match lorica_worker::hot_upgrade::fork_exec(&exe, &args.child_argv) {
        Ok(pid) => pid,
        Err(e) => {
            tracing::error!(error = %e, "hot upgrade: fork/exec of staged binary failed");
            return HandoffRun {
                decision: HandoffDecision::Rollback(RollbackReason::ExecFailed),
                child: None,
                serve_task,
                transfer,
            };
        }
    };
    tracing::info!(
        child_pid = child.as_raw(),
        "hot upgrade: forked new supervisor, awaiting readiness"
    );
    if let Some(transfer) = &transfer {
        transfer.expect_peer(child);
    }

    let ack_target = ack_sock_path(&args.data_dir);
    let decision = wait_for_new_ready(&ready_listener, &ack_target, child, READY_DEADLINE).await;
    // Clean up the readiness socket regardless of outcome (the new side
    // owns and removes ack.sock).
    let _ = std::fs::remove_file(&ready_path);

    HandoffRun {
        decision,
        child: Some(child),
        serve_task,
        transfer,
    }
}

// ---- The generation drain report (Story 12.11 D-g) ----
//
// The outgoing supervisor's registry dies with it, so what its drain did
// travels to the new generation as a file: written once its workers are
// gone, read by the new supervisor, which records the metrics and
// deletes it.

/// How long a new supervisor waits for its predecessor's drain report,
/// and how old a report addressed to another process must be before a
/// starting supervisor deletes it: the longest drain, the kill margin,
/// and a minute for the old side to collect and write.
pub const DRAIN_REPORT_WAIT: Duration = Duration::from_secs(
    GlobalSettings::WORKER_DRAIN_TIMEOUT_MAX_S as u64
        + crate::startup::drain::WORKER_KILL_MARGIN.as_secs()
        + 60,
);

/// How often the new supervisor looks for its predecessor's report.
pub const DRAIN_REPORT_POLL: Duration = Duration::from_secs(1);

const DRAIN_REPORT_PREFIX: &str = "drain-report.";
const DRAIN_REPORT_SUFFIX: &str = ".json";
const DRAIN_REPORT_TMP_SUFFIX: &str = ".json.tmp";

/// `<data_dir>/upgrade/drain-report.<new_pid>.json`: the report the
/// generation that handed over to `new_pid` writes for it.
pub fn drain_report_path(data_dir: &Path, new_pid: u32) -> PathBuf {
    upgrade_dir(data_dir).join(format!(
        "{DRAIN_REPORT_PREFIX}{new_pid}{DRAIN_REPORT_SUFFIX}"
    ))
}

// The report's types live with the API, which serves the last one
// received (Story 12.16).
pub use lorica_api::upgrade::{
    DrainReport, GenerationDrainEnd, GenerationTransfer, StreamDrainCounts, TransferSkip,
};

/// Write `report` where its new supervisor reads it, 0600, through a
/// temp file and a rename so the reader never sees half of it.
pub fn write_drain_report(data_dir: &Path, report: &DrainReport) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = drain_report_path(data_dir, report.new_pid);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec(report).map_err(std::io::Error::other)?;
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// The report addressed to `new_pid`, or `None` while there is none.
pub fn read_drain_report(data_dir: &Path, new_pid: u32) -> std::io::Result<Option<DrainReport>> {
    let body = match std::fs::read(drain_report_path(data_dir, new_pid)) {
        Ok(body) => body,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// The pid a report file name is addressed to, the finished file or its
/// temp file alike.
fn drain_report_addressee(file_name: &str) -> Option<u32> {
    let rest = file_name.strip_prefix(DRAIN_REPORT_PREFIX)?;
    let pid = rest
        .strip_suffix(DRAIN_REPORT_TMP_SUFFIX)
        .or_else(|| rest.strip_suffix(DRAIN_REPORT_SUFFIX))?;
    pid.parse().ok()
}

/// Delete the report files left by a crash: those addressed to another
/// process than `self_pid` and last written more than `max_age` ago. A
/// younger one is never touched, since a chained upgrade's new
/// supervisor may still be waiting for it. Returns what was deleted.
pub fn remove_stale_drain_reports(
    data_dir: &Path,
    self_pid: u32,
    max_age: Duration,
) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(upgrade_dir(data_dir)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(addressee) = name.to_str().and_then(drain_report_addressee) else {
            continue;
        };
        if addressee == self_pid {
            continue;
        }
        let age = entry
            .metadata()?
            .modified()?
            .elapsed()
            .unwrap_or(Duration::ZERO);
        if age > max_age {
            std::fs::remove_file(entry.path())?;
            removed.push(entry.path());
        }
    }
    Ok(removed)
}

/// What [`record_drain_report`] did with a report's streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedDrain {
    /// Streams whose counts were recorded.
    pub recorded: Vec<String>,
    /// Streams the node's table no longer holds: logged, not recorded,
    /// so no series outlives its stream.
    pub skipped: Vec<String>,
}

/// Record `report` in this process's registry, the new generation's:
/// `lorica_hot_upgrade_stream_connections_total` for every stream `held`
/// accepts, `lorica_hot_upgrade_stream_slot_overflow_total` for those of
/// them whose replaced generation counted a drop,
/// `lorica_hot_upgrade_drain_seconds`, and
/// `lorica_hot_upgrade_total{outcome="drain_timeout"}` when the drain
/// reached the deadline.
pub fn record_drain_report(report: &DrainReport, held: impl Fn(&str) -> bool) -> RecordedDrain {
    use lorica_api::metrics::{
        observe_hot_upgrade_drain, record_hot_upgrade, record_hot_upgrade_stream_connections,
        record_hot_upgrade_stream_slot_overflow, HotUpgradeStreamOutcome,
    };

    let mut out = RecordedDrain::default();
    for (stream_id, counts) in &report.streams {
        if !held(stream_id) {
            out.skipped.push(stream_id.clone());
            continue;
        }
        for outcome in HotUpgradeStreamOutcome::ALL {
            let connections = match outcome {
                HotUpgradeStreamOutcome::Drained => counts.closed,
                HotUpgradeStreamOutcome::Finished => counts.finished,
                HotUpgradeStreamOutcome::Transferred => counts.transferred,
            };
            record_hot_upgrade_stream_connections(stream_id, outcome, connections);
        }
        // A TCP stream never overflows: no series for it.
        if counts.slot_overflow > 0 {
            record_hot_upgrade_stream_slot_overflow(stream_id, counts.slot_overflow);
        }
        out.recorded.push(stream_id.clone());
    }
    observe_hot_upgrade_drain(report.drain_secs);
    if report.end.reached_the_deadline() {
        record_hot_upgrade(RollbackReason::DrainTimeout.metric_outcome());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::startup::fd_transfer::fixtures::{close_received, path_of, DescriptorFixture};

    #[test]
    fn the_incoming_side_outwaits_the_longest_transfer_the_setting_allows() {
        let bounds = incoming_transfer_bounds();
        let longest =
            Duration::from_millis(u64::from(GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX));
        assert!(bounds.step >= longest);
        assert!(bounds.decision > longest);
        assert!(bounds.first_frame > READY_ACK_DEADLINE + longest);
    }

    #[test]
    fn the_node_switch_is_named_before_a_missing_pull() {
        assert_eq!(
            decide_transfer(false, false, 7).skipped,
            Some(TransferSkip::NodeSwitch)
        );
        assert_eq!(
            decide_transfer(false, true, 7).skipped,
            Some(TransferSkip::NodeSwitch)
        );
        assert_eq!(
            decide_transfer(true, false, 7).skipped,
            Some(TransferSkip::NotPulled)
        );
        let applied = decide_transfer(true, true, 7);
        assert_eq!(
            (applied.applied, applied.skipped, applied.timeout_ms),
            (true, None, 7)
        );
        for node_on in [false, true] {
            for pulled in [false, true] {
                let decided = decide_transfer(node_on, pulled, 7);
                assert_eq!(decided.applied, decided.skipped.is_none());
            }
        }
    }

    #[test]
    fn a_transfer_timeout_is_read_within_its_bounds() {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test store");
        let mut settings = store.get_global_settings().expect("test settings");
        settings.stream_transfer_on_upgrade = true;
        settings.stream_transfer_timeout_ms = u32::MAX;
        store
            .update_global_settings(&settings)
            .expect("test settings");
        assert_eq!(
            stored_transfer_settings(&store),
            (true, GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX)
        );
    }

    #[test]
    fn a_new_generation_finds_no_broker_and_does_not_wait() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let started = Instant::now();
        assert!(pull_transfer_channels(data_dir.path(), 2).is_empty());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_brokering_nobody_pulls_ends_at_once_when_finished() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        assert!(TransferBrokering::start(data_dir.path(), 0).is_none());
        let brokering = TransferBrokering::start(data_dir.path(), 2).expect("a broker");
        assert!(xfer_sock_path(data_dir.path()).exists());
        let started = Instant::now();
        assert!(brokering.finish().await.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!xfer_sock_path(data_dir.path()).exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_brokering_pulled_by_the_same_worker_count_gives_both_generations_their_ends() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let brokering = TransferBrokering::start(data_dir.path(), 2).expect("a broker");
        // This process plays the child the supervisor forked.
        brokering.expect_peer(lorica_worker::Pid::this());
        let path = data_dir.path().to_path_buf();
        let theirs = tokio::task::spawn_blocking(move || pull_transfer_channels(&path, 2))
            .await
            .expect("the pull");
        let ours = brokering.finish().await.expect("our ends");
        assert_eq!((ours.len(), theirs.len()), (2, 2));

        let refused = TransferBrokering::start(data_dir.path(), 2).expect("a broker");
        refused.expect_peer(lorica_worker::Pid::this());
        let path = data_dir.path().to_path_buf();
        let none = tokio::task::spawn_blocking(move || pull_transfer_channels(&path, 3))
            .await
            .expect("the pull");
        assert!(none.is_empty());
        assert!(refused.finish().await.is_none());
    }

    /// Never built: the incoming side builds its adoption at the first
    /// item, and a closed channel carries none.
    enum NeverAdopted {}

    impl lorica::stream_transfer::IncomingAdoption for NeverAdopted {
        type Committed = ();
        fn offer(&mut self, _: &[u8], _: Vec<OwnedFd>) {
            match *self {}
        }
        fn offer_failing(&mut self, _: &[u8], _: Vec<OwnedFd>) {
            match *self {}
        }
        fn refuse_item(&mut self) {
            match *self {}
        }
        fn items(&self) -> u32 {
            match *self {}
        }
        fn ready_frame(&self) -> lorica_stream::transfer::Frame {
            match *self {}
        }
        fn refusals(&self) -> BTreeMap<&'static str, u32> {
            match *self {}
        }
        fn commit(self, _: Vec<lorica_stream::transfer::UdpSessionKey>) {
            match self {}
        }
        fn abort(self) {
            match self {}
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handoff_that_does_not_transfer_closes_the_new_workers_ends_at_once() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let brokering = TransferBrokering::start(data_dir.path(), 2).expect("a broker");
        brokering.expect_peer(lorica_worker::Pid::this());
        let path = data_dir.path().to_path_buf();
        let theirs = tokio::task::spawn_blocking(move || pull_transfer_channels(&path, 2))
            .await
            .expect("the pull");
        let ours = brokering.finish().await;
        assert!(ours.is_some());
        // The node switch is off although the new generation pulled.
        let transfer = decide_transfer(false, true, 7);
        assert!(ends_to_transfer(ours, &transfer).is_none());

        let bounds = incoming_transfer_bounds();
        let started = Instant::now();
        let outcomes = tokio::task::spawn_blocking(move || {
            theirs
                .into_iter()
                .zip(0u32..)
                .map(|(end, slot)| {
                    let channel = TransferChannel::from(end);
                    lorica::stream_transfer::run_incoming(
                        &channel,
                        slot,
                        bounds,
                        None,
                        || -> NeverAdopted { unreachable!("a closed channel offers no item") },
                        |_| {},
                    )
                    .0
                })
                .collect::<Vec<_>>()
        })
        .await
        .expect("the incoming sides");
        assert_eq!(
            outcomes,
            vec![lorica::stream_transfer::IncomingOutcome::NoTransfer; 2]
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn partition_routes_cluster_listeners_by_role_key() {
        // Story 9.1 AC #7: the FD-transfer wire format carries the
        // role-qualified cluster listeners alongside proxy +
        // management, and the new supervisor partitions them back out
        // by key prefix. Two roles because Story 9.2 mandates distinct
        // operational and enrollment listeners.
        let keys = vec![
            "0.0.0.0:8080".to_string(),
            "0.0.0.0:8443".to_string(),
            management_fds_key(9443),
            cluster_fds_key(ClusterListenerRole::Operational, "10.0.0.10:7443"),
            cluster_fds_key(ClusterListenerRole::Enrollment, "10.0.0.10:7444"),
        ];
        let fds: Vec<RawFd> = vec![10, 11, 12, 13, 14];
        let inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.proxy.len(), 2);
        assert_eq!(inherited.management, Some(12));
        assert_eq!(
            inherited.cluster,
            vec![
                (
                    ClusterListenerRole::Operational,
                    "10.0.0.10:7443".to_string(),
                    13
                ),
                (
                    ClusterListenerRole::Enrollment,
                    "10.0.0.10:7444".to_string(),
                    14
                ),
            ]
        );

        // Without a cluster key the slot stays empty (every pre-9.2
        // deployment).
        let inherited = partition_inherited_fds(
            vec!["0.0.0.0:8080".to_string(), management_fds_key(9443)],
            vec![20, 21],
            9443,
        )
        .expect("partition succeeds");
        assert!(inherited.cluster.is_empty());
        assert_eq!(inherited.management, Some(21));
    }

    #[test]
    fn an_automation_key_never_falls_into_the_proxy_set() {
        // The failure this guards is silent, not loud: the last arm of
        // `partition_inherited_fds` takes every unrecognised key for a
        // proxy listener, because that is how a proxy listener is
        // keyed. Without the automation arm the automation socket is
        // adopted as a proxy listener on the first hot upgrade, with
        // no error and no log line anywhere.
        let keys = vec![
            "0.0.0.0:8080".to_string(),
            management_fds_key(9443),
            automation_fds_key("192.0.2.10:9600"),
        ];
        let inherited =
            partition_inherited_fds(keys, vec![40, 41, 42], 9443).expect("partition succeeds");
        assert_eq!(
            inherited.automation,
            vec![("192.0.2.10:9600".to_string(), 42)]
        );
        assert_eq!(inherited.proxy, vec![("0.0.0.0:8080".to_string(), 40)]);

        // An unknown prefix is still a proxy listener: the catch-all is
        // the wire format, not an oversight.
        let inherited = partition_inherited_fds(
            vec![
                "0.0.0.0:8080".to_string(),
                "mystery:192.0.2.10:1".to_string(),
            ],
            vec![43, 44],
            9443,
        )
        .expect("partition succeeds");
        assert!(inherited.automation.is_empty());
        assert_eq!(inherited.proxy.len(), 2);

        // A duplicate is a version disagreement, like the other
        // families: fail the pull rather than leak a descriptor.
        let key = automation_fds_key("192.0.2.10:9600");
        let err = partition_inherited_fds(vec![key.clone(), key], vec![45, 46], 9443)
            .expect_err("duplicate automation key must fail");
        assert!(err.contains("duplicate automation key"), "{err}");
    }

    #[test]
    fn automation_handoff_entries_round_trip_through_the_fds_table() {
        // What the supervisor puts in `HandoffArgs::automation_fds`
        // must come back out of the new side's partition unchanged,
        // IPv6 binds (which carry colons of their own) included.
        let automation = vec![
            ("192.0.2.10:9600".to_string(), 50),
            ("[2001:db8::1]:9600".to_string(), 51),
        ];
        let table = build_fds_table(
            &[("0.0.0.0:8080".to_string(), 10)],
            12,
            9443,
            &[],
            &automation,
            &no_streams(),
        );
        let (keys, fds) = table.serialize();
        let mut inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.proxy, vec![("0.0.0.0:8080".to_string(), 10)]);
        assert_eq!(inherited.management, Some(12));
        // The table is a map: compare order-independently.
        inherited.automation.sort_by_key(|(_, fd)| *fd);
        assert_eq!(inherited.automation, automation);
    }

    #[test]
    fn an_automation_fd_produced_on_the_old_side_reaches_the_new_side() {
        // The producer half of the automation handoff, end to end:
        // `prepare_automation_listener` publishes a dup of the live
        // socket in the slot, the supervisor fills
        // `HandoffArgs::automation_fds` from it, and the new side must
        // partition that descriptor back into the automation field -
        // not into the proxy catch-all, and not into nothing at all,
        // which is what an empty `automation_fds` used to guarantee.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("test listener");
        let bind = listener.local_addr().expect("test bind address");
        let handoff = crate::startup::automation::AutomationHandoff::default();
        handoff.publish(bind, listener.try_clone().expect("test dup"));

        let produced: Vec<(String, RawFd)> = handoff.fds();
        assert_eq!(produced.len(), 1);
        assert_eq!(produced[0].0, bind.to_string());

        let table = build_fds_table(&[], 12, 9443, &[], &produced, &no_streams());
        let (keys, fds) = table.serialize();
        let inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.automation, produced);
        assert_eq!(inherited.management, Some(12));
        assert!(inherited.proxy.is_empty());
    }

    #[test]
    fn cluster_handoff_entries_round_trip_through_the_fds_table() {
        // What `ClusterPlane::handoff_fds()` produces goes through
        // `build_fds_table` on the old side and `partition_inherited_fds`
        // on the new one; the (role, bind, fd) triple must survive the
        // trip byte for byte, IPv6 binds included (the bind carries
        // colons of its own).
        let cluster = vec![
            (
                ClusterListenerRole::Operational,
                "192.0.2.1:9444".to_string(),
                31,
            ),
            (
                ClusterListenerRole::Operational,
                "[2001:db8::1]:9444".to_string(),
                32,
            ),
        ];
        let table = build_fds_table(
            &[("0.0.0.0:8080".to_string(), 10)],
            12,
            9443,
            &cluster,
            &[],
            &no_streams(),
        );
        let (keys, fds) = table.serialize();
        let mut inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.proxy, vec![("0.0.0.0:8080".to_string(), 10)]);
        assert_eq!(inherited.management, Some(12));
        // The table is a map: compare order-independently.
        inherited.cluster.sort_by_key(|(_, _, fd)| *fd);
        assert_eq!(inherited.cluster, cluster);
    }

    #[test]
    fn partition_rejects_duplicate_and_malformed_keys() {
        // A duplicate management key would silently leak the earlier
        // descriptor; the wire format's only producer is our own
        // build_fds_table, so this means version disagreement - fail
        // the pull and let the upgrade roll back.
        let err = partition_inherited_fds(
            vec![management_fds_key(9443), management_fds_key(9443)],
            vec![30, 31],
            9443,
        )
        .expect_err("duplicate management key must fail");
        assert!(err.contains("duplicate management key"), "{err}");

        let key = cluster_fds_key(ClusterListenerRole::Operational, "10.0.0.10:7443");
        let err = partition_inherited_fds(vec![key.clone(), key], vec![32, 33], 9443)
            .expect_err("duplicate cluster key must fail");
        assert!(err.contains("duplicate cluster key"), "{err}");

        let err = partition_inherited_fds(
            vec!["cluster:mesh:10.0.0.10:7443".to_string()],
            vec![34],
            9443,
        )
        .expect_err("unknown cluster role must fail");
        assert!(err.contains("unknown cluster role"), "{err}");

        let err = partition_inherited_fds(vec!["cluster:oops".to_string()], vec![35], 9443)
            .expect_err("role-less cluster key must fail");
        assert!(err.contains("malformed cluster key"), "{err}");
    }

    #[test]
    fn notify_payload_is_well_formed() {
        assert_eq!(notify_payload(4321), "READY=1\nMAINPID=4321\n");
    }

    #[test]
    fn extend_timeout_payload_is_well_formed() {
        assert_eq!(
            extend_timeout_payload(30_000_000),
            "EXTEND_TIMEOUT_USEC=30000000\n"
        );
    }

    #[test]
    fn a_stream_tcp_key_never_falls_into_the_proxy_set() {
        // Same silent failure as the automation family: without its arm
        // above the catch-all, a stream listener would be adopted as an
        // HTTP proxy listener on the first hot upgrade.
        let streams = vec![
            StreamTcpFd {
                stream_id: "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d".to_string(),
                bind_gen: 7,
                addr: "0.0.0.0:5432".parse().unwrap(),
                fd: 60,
            },
            // An IPv6 address carries colons of its own, and the stream
            // id is not validated: neither may confuse the split.
            StreamTcpFd {
                stream_id: "odd:id".to_string(),
                bind_gen: u64::MAX,
                addr: "[2001:db8::1]:6000".parse().unwrap(),
                fd: 61,
            },
        ];
        let table = build_fds_table(
            &[("0.0.0.0:8080".to_string(), 10)],
            12,
            9443,
            &[],
            &[],
            &tcp_streams(&streams),
        );
        let (keys, fds) = table.serialize();
        let mut inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.proxy, vec![("0.0.0.0:8080".to_string(), 10)]);
        inherited.stream_tcp.sort_by_key(|s| s.fd);
        assert_eq!(inherited.stream_tcp, streams);
    }

    /// The stream part of a table that holds no stream.
    fn no_streams() -> StreamHandoffFds {
        StreamHandoffFds::default()
    }

    /// The stream part of a table that holds the TCP listeners `tcp`.
    fn tcp_streams(tcp: &[StreamTcpFd]) -> StreamHandoffFds {
        StreamHandoffFds {
            tcp: tcp.to_vec(),
            udp: Vec::new(),
        }
    }

    #[test]
    fn a_malformed_or_duplicate_stream_tcp_key_fails_the_pull() {
        for bad in [
            "stream-tcp:",
            "stream-tcp:s1",
            "stream-tcp:s1:notanumber:0.0.0.0:5432",
            "stream-tcp:s1:7:not-an-address",
            "stream-tcp::7:0.0.0.0:5432",
        ] {
            let err = partition_inherited_fds(vec![bad.to_string()], vec![70], 9443)
                .expect_err("a malformed stream key must fail");
            assert!(err.contains("malformed stream key"), "{bad}: {err}");
        }
        let key = stream_tcp_fds_key("s1", 7, "0.0.0.0:5432".parse().unwrap());
        let err = partition_inherited_fds(vec![key.clone(), key], vec![71, 72], 9443)
            .expect_err("duplicate stream key must fail");
        assert!(err.contains("duplicate stream key"), "{err}");
    }

    /// Serve a table through `serve_listener_fds_blocking` and pull it
    /// back through `pull_inherited_listeners`, as the outgoing and the
    /// incoming supervisor do across a hot upgrade.
    fn transfer_through_the_upgrade_socket(
        proxy: &[(String, RawFd)],
        management_fd: RawFd,
        stream_tcp: &[StreamTcpFd],
    ) -> InheritedListeners {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let receiver_dir = data_dir.path().to_path_buf();
        let receiver = std::thread::spawn(move || pull_inherited_listeners(&receiver_dir, 9443));
        serve_listener_fds_blocking(
            data_dir.path(),
            proxy,
            management_fd,
            9443,
            &[],
            &[],
            &tcp_streams(stream_tcp),
        )
        .expect("the old side serves the table");
        receiver
            .join()
            .expect("the new side does not panic")
            .expect("the new side pulls the table")
    }

    /// `proxy_count` proxy listeners and the management listener cross
    /// the upgrade socket, each received descriptor naming the file sent
    /// under its key.
    fn assert_proxy_table_round_trips(proxy_count: usize) {
        let fixture = DescriptorFixture::new(proxy_count + 1);
        let proxy: Vec<(String, RawFd)> = (0..proxy_count)
            .map(|i| (format!("192.0.2.10:{}", 10_000 + i), fixture.fd(i)))
            .collect();
        let inherited = transfer_through_the_upgrade_socket(&proxy, fixture.fd(proxy_count), &[]);

        let management = inherited.management.expect("management listener received");
        assert_eq!(path_of(management), fixture.path(proxy_count));
        close_received(management);
        assert_eq!(
            inherited.proxy.len(),
            proxy_count,
            "every proxy listener received"
        );
        for (key, fd) in inherited.proxy {
            let i = proxy
                .iter()
                .position(|(sent, _)| *sent == key)
                .unwrap_or_else(|| panic!("received key `{key}` was never sent"));
            assert_eq!(path_of(fd), fixture.path(i), "descriptor of `{key}`");
            close_received(fd);
        }
    }

    #[test]
    fn a_table_of_33_descriptors_crosses_the_upgrade_socket() {
        // 32 proxy listeners and the management one: one past the single
        // message's receive buffer.
        assert_proxy_table_round_trips(32);
    }

    #[test]
    fn tables_of_1_32_and_1100_descriptors_cross_the_upgrade_socket() {
        for total in [1, 32, 1_100] {
            assert_proxy_table_round_trips(total - 1);
        }
    }

    #[test]
    fn a_table_whose_keys_exceed_2048_bytes_crosses_the_upgrade_socket() {
        // 20 stream listeners keyed by long stream ids: well under the
        // descriptor limit, well over the single message's key buffer.
        let fixture = DescriptorFixture::new(21);
        let streams: Vec<StreamTcpFd> = (0..20)
            .map(|i| StreamTcpFd {
                stream_id: format!("{i:02}-{}", "x".repeat(120)),
                bind_gen: 7,
                addr: SocketAddr::from(([192, 0, 2, 10], 5_000 + i as u16)),
                fd: fixture.fd(i),
            })
            .collect();
        let keys_len: usize = streams
            .iter()
            .map(|s| stream_tcp_fds_key(&s.stream_id, s.bind_gen, s.addr).len() + 1)
            .sum();
        assert!(keys_len > 2_048, "the fixture must overflow the key buffer");

        let inherited = transfer_through_the_upgrade_socket(&[], fixture.fd(20), &streams);

        let management = inherited.management.expect("management listener received");
        assert_eq!(path_of(management), fixture.path(20));
        close_received(management);
        assert!(inherited.proxy.is_empty(), "{:?}", inherited.proxy);
        assert_eq!(inherited.stream_tcp.len(), streams.len());
        for received in inherited.stream_tcp {
            let i = streams
                .iter()
                .position(|s| s.stream_id == received.stream_id)
                .unwrap_or_else(|| {
                    panic!("received stream `{}` was never sent", received.stream_id)
                });
            assert_eq!(received.bind_gen, streams[i].bind_gen);
            assert_eq!(received.addr, streams[i].addr);
            assert_eq!(path_of(received.fd), fixture.path(i));
            close_received(received.fd);
        }
    }

    /// Pull `transfer.sock` under `data_dir` as every release from 1.8.0
    /// to 1.10.x does: the fork's `get_from_sock`, then that release's
    /// partition, whose last arm files every key without a management,
    /// cluster or automation prefix with the HTTP listeners. Returns the
    /// keys it would serve as HTTP listeners, every received descriptor
    /// closed.
    fn pull_as_a_released_receiver(data_dir: &Path) -> Result<Vec<String>, String> {
        let sock = transfer_sock_path(data_dir);
        let mut fds = Fds::new();
        fds.get_from_sock(sock.to_string_lossy().as_ref())
            .map_err(|e| format!("{e:?}"))?;
        let (keys, received) = fds.serialize();
        received.into_iter().for_each(close_received);
        Ok(keys
            .into_iter()
            .filter(|k| {
                !["management:", "cluster:", "automation:"]
                    .iter()
                    .any(|prefix| k.starts_with(prefix))
            })
            .collect())
    }

    /// Serve `streams` with one proxy and the management listener to a
    /// released receiver, returning what the old side and the receiver
    /// each made of it.
    fn hand_down_to_a_released_receiver(
        fixture: &DescriptorFixture,
        streams: &StreamHandoffFds,
    ) -> (Result<(), String>, Result<Vec<String>, String>) {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let receiver_dir = data_dir.path().to_path_buf();
        let receiver = std::thread::spawn(move || pull_as_a_released_receiver(&receiver_dir));
        let sent = serve_listener_fds_blocking(
            data_dir.path(),
            &[("0.0.0.0:8080".to_string(), fixture.fd(0))],
            fixture.fd(1),
            9443,
            &[],
            &[],
            streams,
        );
        let pulled = receiver
            .join()
            .expect("the released receiver refuses without a panic");
        (sent, pulled)
    }

    #[test]
    fn a_released_receiver_never_takes_a_stream_socket_for_an_http_listener() {
        // The hot downgrade to 1.10.7 with one TCP stream bound: a table
        // that small fits the legacy message, and 1.10.x would serve the
        // stream's port as an HTTP listener. It must be refused instead,
        // before any descriptor reaches the receiver, for TCP listeners
        // and UDP slot sockets alike.
        let tcp = StreamHandoffFds {
            tcp: vec![StreamTcpFd {
                stream_id: "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d".to_string(),
                bind_gen: 1,
                addr: "0.0.0.0:7801".parse().unwrap(),
                fd: 0,
            }],
            udp: Vec::new(),
        };
        let udp = StreamHandoffFds {
            tcp: Vec::new(),
            udp: vec![StreamUdpFd {
                stream_id: "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d".to_string(),
                bind_gen: 1,
                slot: 0,
                addr: "0.0.0.0:5353".parse().unwrap(),
                fd: 0,
            }],
        };
        for mut streams in [tcp, udp] {
            let fixture = DescriptorFixture::new(3);
            streams.tcp.iter_mut().for_each(|s| s.fd = fixture.fd(2));
            streams.udp.iter_mut().for_each(|s| s.fd = fixture.fd(2));
            let (sent, pulled) = hand_down_to_a_released_receiver(&fixture, &streams);
            assert_eq!(pulled, Err("EINVAL".to_string()), "{streams:?}");
            let err = sent.expect_err("the released receiver acknowledges nothing");
            assert!(err.contains("before 1.11.0"), "{err}");
            assert_eq!(
                fixture.open_descriptors(),
                3,
                "no descriptor reached the receiver"
            );
        }
    }

    #[test]
    fn a_table_without_streams_still_hands_down_to_a_released_receiver() {
        // Every family a released receiver knows still goes as the legacy
        // message, so a node without streams keeps its hot downgrade.
        let fixture = DescriptorFixture::new(2);
        let (sent, pulled) = hand_down_to_a_released_receiver(&fixture, &no_streams());
        sent.expect("the released receiver takes the table");
        assert_eq!(pulled, Ok(vec!["0.0.0.0:8080".to_string()]));
    }

    #[test]
    fn only_the_families_released_receivers_know_take_the_legacy_message() {
        let addr: SocketAddr = "0.0.0.0:7801".parse().unwrap();
        for known in [
            "0.0.0.0:8080".to_string(),
            "[::]:8443".to_string(),
            management_fds_key(9443),
            cluster_fds_key(ClusterListenerRole::Operational, "192.0.2.10:9444"),
            cluster_fds_key(ClusterListenerRole::Enrollment, "[2001:db8::1]:9445"),
            automation_fds_key("192.0.2.10:9600"),
        ] {
            assert!(legacy_receivers_file(&known), "{known}");
        }
        for unknown in [
            stream_tcp_fds_key("s1", 1, addr),
            stream_udp_fds_key("s1", 1, 0, addr),
            "mystery:192.0.2.10:1".to_string(),
        ] {
            assert!(!legacy_receivers_file(&unknown), "{unknown}");
        }
    }

    #[test]
    fn a_stream_udp_key_never_falls_into_the_proxy_set() {
        let slots = vec![
            StreamUdpFd {
                stream_id: "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d".to_string(),
                bind_gen: 3,
                slot: 0,
                addr: "0.0.0.0:53".parse().unwrap(),
                fd: 80,
            },
            StreamUdpFd {
                stream_id: "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d".to_string(),
                bind_gen: 3,
                slot: 1,
                addr: "0.0.0.0:53".parse().unwrap(),
                fd: 81,
            },
            // The stream id is not validated and an IPv6 address carries
            // colons of its own: neither may confuse the split.
            StreamUdpFd {
                stream_id: "odd:1:2".to_string(),
                bind_gen: u64::MAX,
                slot: u32::MAX,
                addr: "[2001:db8::1]:6000".parse().unwrap(),
                fd: 82,
            },
        ];
        // Through the producer, as `HandoffArgs::stream_fds` carries them.
        let streams = StreamHandoffFds {
            tcp: Vec::new(),
            udp: slots.clone(),
        };
        let table = build_fds_table(
            &[("0.0.0.0:8080".to_string(), 10)],
            12,
            9443,
            &[],
            &[],
            &streams,
        );
        let (keys, fds) = table.serialize();
        let mut inherited = partition_inherited_fds(keys, fds, 9443).expect("partition succeeds");
        assert_eq!(inherited.proxy, vec![("0.0.0.0:8080".to_string(), 10)]);
        assert!(inherited.stream_tcp.is_empty());
        inherited.stream_udp.sort_by_key(|s| s.fd);
        assert_eq!(inherited.stream_udp, slots);
    }

    fn report(new_pid: u32, end: GenerationDrainEnd) -> DrainReport {
        DrainReport {
            old_pid: 100,
            new_pid,
            drain_timeout_s: 120,
            drain_secs: 42.5,
            end,
            workers_unreported: 1,
            http_cut: 3,
            streams: BTreeMap::from([
                (
                    "s1211c-db".to_string(),
                    StreamDrainCounts {
                        closed: 2,
                        finished: 5,
                        transferred: 9,
                        slot_overflow: 11,
                    },
                ),
                (
                    "s1211c-gone".to_string(),
                    StreamDrainCounts {
                        closed: 1,
                        finished: 0,
                        transferred: 0,
                        slot_overflow: 3,
                    },
                ),
            ]),
            transfer: Some(GenerationTransfer {
                applied: true,
                skipped: None,
                timeout_ms: 1_000,
                ..GenerationTransfer::default()
            }),
        }
    }

    /// A drain report as a 1.11.2 generation writes it: no `transferred`
    /// in any stream's counts.
    const DRAIN_REPORT_AS_1_11_2_WRITES_IT: &str = r#"{
        "old_pid": 100,
        "new_pid": 4242,
        "drain_timeout_s": 30,
        "drain_secs": 12.5,
        "end": "idle",
        "workers_unreported": 0,
        "http_cut": 0,
        "streams": {
            "s1211c-db": {"closed": 2, "finished": 5},
            "s1211c-dns": {"closed": 0, "finished": 1}
        }
    }"#;

    #[test]
    fn a_report_a_1_11_2_generation_wrote_reads_with_nothing_transferred() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        std::fs::write(
            drain_report_path(data_dir.path(), 4242),
            DRAIN_REPORT_AS_1_11_2_WRITES_IT,
        )
        .expect("test setup: the old generation's report");
        let read = read_drain_report(data_dir.path(), 4242)
            .expect("reads")
            .expect("addressed to this process");
        assert_eq!(read.end, GenerationDrainEnd::Idle);
        assert_eq!(read.transfer, None, "a 1.11.2 generation never transfers");
        assert_eq!(
            read.streams,
            BTreeMap::from([
                (
                    "s1211c-db".to_string(),
                    StreamDrainCounts {
                        closed: 2,
                        finished: 5,
                        ..StreamDrainCounts::default()
                    },
                ),
                (
                    "s1211c-dns".to_string(),
                    StreamDrainCounts {
                        finished: 1,
                        ..StreamDrainCounts::default()
                    },
                ),
            ])
        );
    }

    /// A drain report as a generation written before the slot overflow
    /// count writes it: `transferred` and `transfer`, no `slot_overflow`.
    const DRAIN_REPORT_WITHOUT_SLOT_OVERFLOW: &str = r#"{
        "old_pid": 100,
        "new_pid": 4242,
        "drain_timeout_s": 30,
        "drain_secs": 2.5,
        "end": "idle",
        "workers_unreported": 0,
        "http_cut": 0,
        "streams": {
            "s1216-dns": {"closed": 0, "finished": 1, "transferred": 6}
        },
        "transfer": {"applied": true, "skipped": null, "timeout_ms": 1000}
    }"#;

    #[test]
    fn a_report_without_slot_overflow_reads_as_none_counted() {
        let read: DrainReport =
            serde_json::from_str(DRAIN_REPORT_WITHOUT_SLOT_OVERFLOW).expect("reads");
        assert_eq!(
            read.streams,
            BTreeMap::from([(
                "s1216-dns".to_string(),
                StreamDrainCounts {
                    finished: 1,
                    transferred: 6,
                    ..StreamDrainCounts::default()
                },
            )])
        );
        assert!(read.transfer.is_some_and(|t| t.applied));
    }

    #[test]
    fn a_report_this_release_writes_carries_transferred_and_reads_back_whole() {
        let sent = report(4242, GenerationDrainEnd::Idle);
        let body = serde_json::to_value(&sent).expect("serialises");
        assert_eq!(body["streams"]["s1211c-db"]["transferred"], 9);
        assert_eq!(body["streams"]["s1211c-db"]["slot_overflow"], 11);
        assert_eq!(body["transfer"]["applied"], true);
        let read: DrainReport = serde_json::from_value(body.clone()).expect("reads back");
        assert_eq!(read, sent);

        // 1.11.2's `StreamDrainCounts`, derive and fields as it shipped:
        // a hot rollback's new generation reads its two counts and skips
        // the third.
        #[derive(Debug, PartialEq, serde::Deserialize)]
        struct StreamDrainCountsOf1_11_2 {
            closed: u64,
            finished: u64,
        }
        let older: BTreeMap<String, StreamDrainCountsOf1_11_2> =
            serde_json::from_value(body["streams"].clone()).expect("1.11.2 reads it");
        assert_eq!(
            older["s1211c-db"],
            StreamDrainCountsOf1_11_2 {
                closed: 2,
                finished: 5
            }
        );
    }

    #[test]
    fn a_drain_report_round_trips_through_its_file_owner_only() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        assert_eq!(read_drain_report(data_dir.path(), 4242).unwrap(), None);

        let sent = report(4242, GenerationDrainEnd::Deadline);
        let path = write_drain_report(data_dir.path(), &sent).expect("the report is written");

        assert_eq!(path, drain_report_path(data_dir.path(), 4242));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            read_drain_report(data_dir.path(), 4242).unwrap(),
            Some(sent)
        );
        assert_eq!(
            read_drain_report(data_dir.path(), 4243).unwrap(),
            None,
            "a report is read by the process it is addressed to only"
        );
        let leftovers: Vec<_> = std::fs::read_dir(upgrade_dir(data_dir.path()))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers.len(), 1, "no temp file left: {leftovers:?}");
    }

    #[test]
    fn a_drain_report_end_serializes_as_its_token() {
        for end in [
            GenerationDrainEnd::Idle,
            GenerationDrainEnd::Deadline,
            GenerationDrainEnd::Killed,
        ] {
            assert_eq!(
                serde_json::to_value(end).unwrap(),
                serde_json::Value::from(end.as_str())
            );
        }
    }

    #[test]
    fn stale_report_deletion_spares_a_young_file_and_our_own() {
        let data_dir = tempfile::tempdir().expect("test data dir");
        std::fs::create_dir(upgrade_dir(data_dir.path())).expect("test upgrade dir");
        let age = |path: &Path, ago: Duration| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(std::time::SystemTime::now() - ago)
                .unwrap();
        };
        let old_other =
            write_drain_report(data_dir.path(), &report(11, GenerationDrainEnd::Idle)).unwrap();
        let young_other =
            write_drain_report(data_dir.path(), &report(12, GenerationDrainEnd::Idle)).unwrap();
        let old_own =
            write_drain_report(data_dir.path(), &report(13, GenerationDrainEnd::Idle)).unwrap();
        let old_tmp = upgrade_dir(data_dir.path()).join("drain-report.14.json.tmp");
        std::fs::write(&old_tmp, b"{").unwrap();
        let unrelated = upgrade_dir(data_dir.path()).join("lorica.failed.1");
        std::fs::write(&unrelated, b"x").unwrap();
        for path in [&old_other, &old_own, &old_tmp, &unrelated] {
            age(path, DRAIN_REPORT_WAIT + Duration::from_secs(60));
        }
        age(&young_other, DRAIN_REPORT_WAIT - Duration::from_secs(60));

        let mut removed =
            remove_stale_drain_reports(data_dir.path(), 13, DRAIN_REPORT_WAIT).unwrap();

        removed.sort();
        let mut expected = vec![old_other, old_tmp];
        expected.sort();
        assert_eq!(removed, expected);
        assert!(
            young_other.exists(),
            "a chained upgrade may still wait for it"
        );
        assert!(old_own.exists(), "this process's own report is never stale");
        assert!(unrelated.exists());
        assert_eq!(
            remove_stale_drain_reports(Path::new("/nonexistent/s1211c"), 1, DRAIN_REPORT_WAIT)
                .unwrap(),
            Vec::<PathBuf>::new()
        );
    }

    fn drain_timeout_count() -> u64 {
        lorica_api::metrics::hot_upgrade_value(RollbackReason::DrainTimeout.metric_outcome())
    }

    #[test]
    fn a_report_records_its_streams_and_drain_timeout_follows_its_end() {
        use lorica_api::metrics::{
            hot_upgrade_stream_connections_value, hot_upgrade_stream_slot_overflow_value,
            HotUpgradeStreamOutcome,
        };
        // The only test of this binary that records `drain_timeout`: the
        // deltas below are this test's own.
        for (end, ticks) in [
            (GenerationDrainEnd::Idle, 0),
            (GenerationDrainEnd::Deadline, 1),
            (GenerationDrainEnd::Killed, 1),
        ] {
            let before = drain_timeout_count();
            let drained_before =
                hot_upgrade_stream_connections_value("s1211c-db", HotUpgradeStreamOutcome::Drained)
                    .unwrap_or(0);
            let finished_before = hot_upgrade_stream_connections_value(
                "s1211c-db",
                HotUpgradeStreamOutcome::Finished,
            )
            .unwrap_or(0);
            let overflow_before = hot_upgrade_stream_slot_overflow_value("s1211c-db").unwrap_or(0);

            let recorded = record_drain_report(&report(7, end), |id| id == "s1211c-db");

            assert_eq!(recorded.recorded, vec!["s1211c-db".to_string()]);
            assert_eq!(recorded.skipped, vec!["s1211c-gone".to_string()]);
            assert_eq!(drain_timeout_count() - before, ticks, "{end:?}");
            assert_eq!(
                hot_upgrade_stream_connections_value("s1211c-db", HotUpgradeStreamOutcome::Drained),
                Some(drained_before + 2),
                "drained counts the report's closed"
            );
            assert_eq!(
                hot_upgrade_stream_connections_value(
                    "s1211c-db",
                    HotUpgradeStreamOutcome::Finished
                ),
                Some(finished_before + 5),
                "finished counts the report's finished"
            );
            assert_eq!(
                hot_upgrade_stream_slot_overflow_value("s1211c-db"),
                Some(overflow_before + 11),
                "the slot overflow family counts the report's slot_overflow"
            );
            assert_eq!(
                hot_upgrade_stream_slot_overflow_value("s1211c-gone"),
                None,
                "nor its slot overflow"
            );
            assert_eq!(
                hot_upgrade_stream_connections_value(
                    "s1211c-gone",
                    HotUpgradeStreamOutcome::Drained
                ),
                None,
                "a stream the table no longer holds is not recorded"
            );
        }
    }

    #[test]
    fn a_malformed_or_duplicate_stream_udp_key_fails_the_pull() {
        for bad in [
            "stream-udp:",
            "stream-udp:s1",
            "stream-udp:s1:3:0.0.0.0:53",
            "stream-udp:s1:x:0:0.0.0.0:53",
            "stream-udp:s1:3:x:0.0.0.0:53",
            "stream-udp:s1:3:-1:0.0.0.0:53",
            "stream-udp:s1:3:4294967296:0.0.0.0:53",
            "stream-udp:s1:3:0:not-an-address",
            "stream-udp::3:0:0.0.0.0:53",
        ] {
            let err = partition_inherited_fds(vec![bad.to_string()], vec![90], 9443)
                .expect_err("a malformed UDP stream key must fail");
            assert!(err.contains("malformed UDP stream key"), "{bad}: {err}");
        }
        let key = stream_udp_fds_key("s1", 3, 0, "0.0.0.0:53".parse().unwrap());
        let err = partition_inherited_fds(vec![key.clone(), key], vec![91, 92], 9443)
            .expect_err("duplicate UDP stream key must fail");
        assert!(err.contains("duplicate UDP stream key"), "{err}");
    }

    #[test]
    fn rollback_reason_metric_labels() {
        assert_eq!(RollbackReason::ExecFailed.metric_outcome(), "exec_failed");
        assert_eq!(
            RollbackReason::DrainTimeout.metric_outcome(),
            "drain_timeout"
        );
    }

    #[test]
    fn decide_ready_drains_even_if_child_just_exited() {
        // Readiness wins over a same-instant child exit.
        assert_eq!(
            decide_readiness(true, false, Duration::from_secs(1), READY_DEADLINE),
            Some(HandoffDecision::Drain)
        );
    }

    #[test]
    fn decide_child_gone_rolls_back_before_deadline() {
        assert_eq!(
            decide_readiness(false, false, Duration::from_secs(1), READY_DEADLINE),
            Some(HandoffDecision::Rollback(RollbackReason::ExecFailed))
        );
    }

    #[test]
    fn decide_deadline_exceeded_rolls_back() {
        assert_eq!(
            decide_readiness(false, true, Duration::from_secs(10), READY_DEADLINE),
            Some(HandoffDecision::Rollback(RollbackReason::ExecFailed))
        );
    }

    #[test]
    fn decide_keeps_waiting_while_alive_and_in_window() {
        assert_eq!(
            decide_readiness(false, true, Duration::from_secs(2), READY_DEADLINE),
            None
        );
    }

    #[test]
    fn failed_binary_path_includes_timestamp() {
        let p = failed_binary_path(Path::new("/var/lib/lorica"), 1_700_000_000);
        assert_eq!(
            p,
            PathBuf::from("/var/lib/lorica/upgrade/lorica.failed.1700000000")
        );
    }

    #[test]
    fn management_key_is_distinct_from_proxy_addrs() {
        let key = management_fds_key(9443);
        assert!(key.starts_with(MANAGEMENT_KEY_PREFIX));
        // Must not collide with a plausible proxy bind-address key.
        assert_ne!(key, "0.0.0.0:9443");
        assert_ne!(key, "127.0.0.1:9443");
    }

    #[test]
    fn transfer_and_ready_socks_live_under_upgrade_dir() {
        let d = Path::new("/data");
        assert_eq!(
            transfer_sock_path(d),
            PathBuf::from("/data/upgrade/transfer.sock")
        );
        assert_eq!(
            ready_sock_path(d),
            PathBuf::from("/data/upgrade/ready.sock")
        );
    }

    #[test]
    fn sd_notify_skips_when_socket_unset() {
        // SAFETY of the env mutation: this test does not run concurrently
        // with code that reads NOTIFY_SOCKET; it only asserts the unset
        // branch returns Ok(false).
        std::env::remove_var("NOTIFY_SOCKET");
        assert!(!sd_notify_ready(1234).unwrap());
    }
}
