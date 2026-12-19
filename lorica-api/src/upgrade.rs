//! Hot binary-upgrade verification + staging (Story 8.4).
//!
//! This module owns the operator-facing `POST /api/v1/system/upgrade`
//! endpoint and the Ed25519 verification it gates uploads with. The
//! operator uploads the new `lorica` executable plus a detached
//! Ed25519 signature over the executable bytes; the server verifies
//! the signature against a configured public key, then STAGES the
//! verified binary at `<data_dir>/upgrade/lorica.new`.
//!
//! Scope boundary: this chunk verifies + stages only. The actual
//! zero-downtime handoff (execve + listening-socket FD passing +
//! connection drain) lands in Story 8.4 chunk 2 and wires into the
//! [`trigger_handoff`] seam left at the end of the staging path.
//!
//! ## Encoding contract
//!
//! - Public key file ([`GlobalSettings::upgrade_signing_pubkey_path`]):
//!   the 32-byte Ed25519 verifying key, hex-encoded as a single
//!   64-character line. Trailing whitespace is tolerated.
//! - `signature` multipart part: the 64-byte detached signature,
//!   hex-encoded (128 characters).
//! - `binary` multipart part: the raw executable bytes (not encoded).
//!
//! [`GlobalSettings::upgrade_signing_pubkey_path`]: lorica_config::models::GlobalSettings::upgrade_signing_pubkey_path

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use std::time::Duration;

use axum::extract::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use lorica_config::models::{GlobalSettings, Stream, StreamProtocol, UpgradePolicy};
use lorica_stream::BindState;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::{multipart_refusal, MultipartBody};
use crate::metrics::record_hot_upgrade;
use crate::middleware::auth::Session;
use crate::server::AppState;
use crate::stream_metrics::{stream_metrics, StreamMetricsCollector};

/// Length in bytes of an Ed25519 verifying key.
const PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 detached signature.
const SIGNATURE_LEN: usize = 64;

/// File name of the staged, verified binary inside `<data_dir>/upgrade/`.
const STAGED_BINARY_NAME: &str = "lorica.new";

/// Temp file the staged binary is written to before the atomic rename
/// onto [`STAGED_BINARY_NAME`].
const STAGED_BINARY_TMP_NAME: &str = ".lorica.new.tmp";

/// Errors raised by the hot binary-upgrade verification + staging path.
#[derive(Debug, Error)]
pub enum UpgradeError {
    /// No `upgrade_signing_pubkey_path` is configured, so the endpoint
    /// has no key to verify against and refuses every upload rather
    /// than trusting an unsigned binary.
    #[error("no upgrade signing key configured")]
    NoSigningKey,

    /// The configured public-key file does not hold a 32-byte Ed25519
    /// verifying key hex-encoded as 64 characters.
    #[error(
        "upgrade signing public key is malformed (expected 64 hex chars / 32-byte Ed25519 key)"
    )]
    BadPublicKey,

    /// The detached signature is not a 64-byte Ed25519 signature.
    #[error("detached signature is malformed (expected 64-byte Ed25519 signature)")]
    BadSignature,

    /// The signature does not verify against the configured key for the
    /// uploaded binary bytes (tampered binary, wrong key, or wrong sig).
    #[error("binary signature does not match the configured signing key")]
    SignatureMismatch,

    /// Reading the key file or staging the binary failed at the I/O
    /// boundary.
    #[error("upgrade I/O error: {0}")]
    Io(String),

    /// The staged binary on disk no longer matches the SHA-256 computed
    /// at verify+stage time. Raised by the supervisor's re-check just
    /// before `fork`/`exec` so a binary swapped in the staging directory
    /// between staging and exec is never run (TOCTOU defence-in-depth).
    #[error("staged binary digest does not match the verified upload")]
    StagedDigestMismatch,
}

/// A verified, staged binary handed to the supervisor for the handoff.
///
/// Carries the SHA-256 computed at verify+stage time alongside the path
/// so the supervisor can re-hash the file on disk immediately before
/// `fork`/`exec` and refuse to run a binary that was swapped in the
/// staging directory after staging (audit M7 TOCTOU defence-in-depth).
#[derive(Debug, Clone)]
pub struct StagedBinary {
    /// Absolute path of the staged binary (`<data_dir>/upgrade/lorica.new`).
    pub path: PathBuf,
    /// Lower-case hex SHA-256 of the verified bytes at stage time.
    pub sha256: String,
}

/// The pid of this node's previous generation while it still drains
/// after the hot upgrade that started this process (Story 12.11 D-h).
static PREVIOUS_GENERATION: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// Record that the generation `pid` is still draining, or with `None`
/// that it is done: its drain report arrived, or it is no longer this
/// process's parent. Set by the supervisor only.
pub fn set_previous_generation(pid: Option<u32>) {
    *PREVIOUS_GENERATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = pid;
}

/// The pid of a previous generation of this node still draining, the
/// upgrade preview's `previous_generation`. A further upgrade is allowed
/// meanwhile; the preview only warns.
pub fn previous_generation() -> Option<u32> {
    *PREVIOUS_GENERATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---- The generation drain report (Story 12.11 D-g, Story 12.16) ----
//
// The outgoing supervisor writes it as a file for the new one, which
// records its metrics, keeps the last one for
// `GET /api/v1/system/upgrade/report`, and deletes the file.

/// How a generation's drain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationDrainEnd {
    /// Every worker ran out of traffic before the deadline.
    Idle,
    /// A worker reached the deadline and closed what was left.
    Deadline,
    /// A worker outlived the deadline and its margin and was SIGKILLed.
    Killed,
}

impl GenerationDrainEnd {
    /// Whether the drain reached `worker_drain_timeout_s` with traffic
    /// still open, which `lorica_hot_upgrade_total{outcome="drain_timeout"}`
    /// counts.
    pub fn reached_the_deadline(self) -> bool {
        matches!(
            self,
            GenerationDrainEnd::Deadline | GenerationDrainEnd::Killed
        )
    }

    /// The token the summary log line uses, the serialized form.
    pub fn as_str(self) -> &'static str {
        match self {
            GenerationDrainEnd::Idle => "idle",
            GenerationDrainEnd::Deadline => "deadline",
            GenerationDrainEnd::Killed => "killed",
        }
    }
}

/// One stream's counts in a drain report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDrainCounts {
    /// Connections and sessions the upgrade ended, `drained_by_upgrade`.
    pub closed: u64,
    /// Those the upgrade marked draining that ended on their own.
    pub finished: u64,
    /// Those handed to the new generation (Story 12.16). Defaulted so
    /// this release reads a report a 1.11.x generation wrote, which
    /// never transfers; a 1.11.x reader ignores the field.
    #[serde(default)]
    pub transferred: u64,
    /// Datagrams the kernel dropped on the stream's slot sockets that the
    /// generation counted `slot_overflow` over its life, summed over its
    /// workers (Story 12.16). When the transfer reached the park, each
    /// drop is counted by one generation only, so this plus what the
    /// next generation serves is every drop across the handover; without
    /// one, both count the drops of their overlap (the rule is in
    /// `lorica_stream::transfer::slots`). Defaulted so a report written
    /// before the field reads as none counted.
    #[serde(default)]
    pub slot_overflow: u64,
}

/// Why a hot upgrade ran no live transfer (Story 12.16 AC #11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferSkip {
    /// The node's `stream_transfer_on_upgrade` was off.
    NodeSwitch,
    /// The new generation took no transfer channel: a binary without
    /// live transfer, another worker count, or a brokering that failed.
    NotPulled,
}

impl TransferSkip {
    /// Every reason, for the published schema's test.
    pub const ALL: [TransferSkip; 2] = [TransferSkip::NodeSwitch, TransferSkip::NotPulled];

    /// The serialized word.
    pub fn as_str(self) -> &'static str {
        match self {
            TransferSkip::NodeSwitch => "node_switch",
            TransferSkip::NotPulled => "not_pulled",
        }
    }
}

/// Why one worker pair's live transfer kept everything on the old side
/// (Story 12.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairAbort {
    /// The new worker never said `HELLO`, or one the old does not speak.
    NoPeer,
    /// An item or `END` could not be sent in time.
    SendFailed,
    /// No `READY` in time.
    NoReady,
    /// `READY` counted other items than were sent.
    ReadyMismatch,
    /// A kept session or `COMMIT` could not be sent, or no `COMMITTED`
    /// was read.
    NotCommitted,
    /// More UDP sessions to declare kept than the protocol allows.
    TooManyKept,
    /// The new worker broke the protocol.
    Violation,
    /// The old worker did not run it: already quiesced, or its run
    /// failed.
    NotRun,
    /// The old worker did not answer in time, or its slot had none.
    NoAnswer,
}

impl PairAbort {
    /// Every reason, for the published schema's test.
    pub const ALL: [PairAbort; 9] = [
        PairAbort::NoPeer,
        PairAbort::SendFailed,
        PairAbort::NoReady,
        PairAbort::ReadyMismatch,
        PairAbort::NotCommitted,
        PairAbort::TooManyKept,
        PairAbort::Violation,
        PairAbort::NotRun,
        PairAbort::NoAnswer,
    ];

    /// The serialized word.
    pub fn as_str(self) -> &'static str {
        match self {
            PairAbort::NoPeer => "no_peer",
            PairAbort::SendFailed => "send_failed",
            PairAbort::NoReady => "no_ready",
            PairAbort::ReadyMismatch => "ready_mismatch",
            PairAbort::NotCommitted => "not_committed",
            PairAbort::TooManyKept => "too_many_kept",
            PairAbort::Violation => "violation",
            PairAbort::NotRun => "not_run",
            PairAbort::NoAnswer => "no_answer",
        }
    }
}

/// How one worker pair's live transfer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairEnd {
    /// The new worker took what crossed.
    Committed,
    /// The old worker had nothing to hand over.
    Idle,
    /// Everything stayed on the old side, to drain.
    Aborted(PairAbort),
}

/// The worker pairs a live transfer aborted for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairAborts {
    /// Why.
    pub reason: PairAbort,
    /// How many pairs.
    pub pairs: u32,
}

/// Whether an outgoing generation handed connections over (Story 12.16
/// AC #11), and how each of its worker pairs ended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationTransfer {
    /// The transfer ran: the node switch was on and the new generation
    /// took its channels. How far it went is the pair counts; what each
    /// stream handed over is its `transferred`, a stream's own setting
    /// or its TLS keeping its connections out.
    pub applied: bool,
    /// What decided against it, when it did not run.
    pub skipped: Option<TransferSkip>,
    /// `stream_transfer_timeout_ms` as read at the handoff.
    pub timeout_ms: u32,
    /// Worker pairs the transfer ran on, one per worker slot: the sum of
    /// the three counts after it. 0 when it did not run.
    #[serde(default)]
    pub worker_pairs: u32,
    /// Pairs whose new worker took what crossed.
    #[serde(default)]
    pub pairs_committed: u32,
    /// Pairs whose old worker had nothing to hand over.
    #[serde(default)]
    pub pairs_idle: u32,
    /// Pairs that kept everything on the old side, to drain.
    #[serde(default)]
    pub pairs_aborted: u32,
    /// The aborted pairs per reason, reasons in [`PairAbort`] order, only
    /// those with a pair.
    #[serde(default)]
    pub pair_aborts: Vec<PairAborts>,
}

impl GenerationTransfer {
    /// Count how each worker pair of the transfer ended.
    pub fn record_pairs(&mut self, ends: impl IntoIterator<Item = PairEnd>) {
        let mut aborts: BTreeMap<PairAbort, u32> = BTreeMap::new();
        for end in ends {
            self.worker_pairs = self.worker_pairs.saturating_add(1);
            match end {
                PairEnd::Committed => self.pairs_committed = self.pairs_committed.saturating_add(1),
                PairEnd::Idle => self.pairs_idle = self.pairs_idle.saturating_add(1),
                PairEnd::Aborted(reason) => {
                    self.pairs_aborted = self.pairs_aborted.saturating_add(1);
                    *aborts.entry(reason).or_default() += 1;
                }
            }
        }
        for existing in std::mem::take(&mut self.pair_aborts) {
            *aborts.entry(existing.reason).or_default() += existing.pairs;
        }
        self.pair_aborts = aborts
            .into_iter()
            .map(|(reason, pairs)| PairAborts { reason, pairs })
            .collect();
    }
}

/// What an outgoing generation's drain did, as its supervisor writes it
/// for the new one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrainReport {
    /// The outgoing supervisor.
    pub old_pid: u32,
    /// The supervisor it handed over to, which the file is addressed to.
    pub new_pid: u32,
    /// `worker_drain_timeout_s` as read at the handoff.
    pub drain_timeout_s: u64,
    /// From the SIGTERM to the last worker's exit.
    pub drain_secs: f64,
    /// How the drain ended.
    pub end: GenerationDrainEnd,
    /// Workers that sent no `drained_end`: killed, crashed, or whose
    /// channel was full. Their streams are counted from what they sent.
    pub workers_unreported: u32,
    /// HTTP requests in flight at the deadline, cut by the exits.
    pub http_cut: u64,
    /// Per stream id, summed over the workers.
    pub streams: BTreeMap<String, StreamDrainCounts>,
    /// Whether the generation transferred (Story 12.16). Absent from a
    /// report a 1.11.x generation wrote, which never transfers.
    #[serde(default)]
    pub transfer: Option<GenerationTransfer>,
}

/// The last drain report this process received, with when.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceivedDrainReport {
    /// When the new supervisor read it.
    pub received_at: DateTime<Utc>,
    /// The report.
    pub report: DrainReport,
}

/// The answer of `GET /api/v1/system/upgrade/report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpgradeReport {
    /// The last drain report of this node's previous generation, `None`
    /// until a hot upgrade started this process and its predecessor's
    /// report arrived. Kept in memory: a restart forgets it.
    pub last: Option<ReceivedDrainReport>,
}

static LAST_DRAIN_REPORT: std::sync::Mutex<Option<ReceivedDrainReport>> =
    std::sync::Mutex::new(None);

/// Keep `report` as the one `GET /api/v1/system/upgrade/report` serves.
/// Set by the supervisor only, when its predecessor's report arrives.
pub fn record_last_drain_report(report: DrainReport) {
    *LAST_DRAIN_REPORT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ReceivedDrainReport {
        received_at: Utc::now(),
        report,
    });
}

/// The report [`record_last_drain_report`] kept, if any.
pub fn last_drain_report() -> Option<ReceivedDrainReport> {
    LAST_DRAIN_REPORT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// GET /api/v1/system/upgrade/report - the last drain report of this
/// node's previous generation (Story 12.16 AC #7, #11): what each stream
/// had drained, finished and transferred, and whether the transfer ran.
///
/// Authorization: `SuperAdmin`, as the preview beside it.
pub async fn get_upgrade_report() -> Json<serde_json::Value> {
    json_data(UpgradeReport {
        last: last_drain_report(),
    })
}

/// What a hot upgrade started now would do on this node (Story 12.11
/// D-f), the answer of `GET /api/v1/system/upgrade/preview`.
///
/// An upgrade is node-local, so is its preview: the figures are those
/// of the node whose API answers. The CLI deserialises the same type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePreview {
    /// `worker_drain_timeout_s` as stored, the drain the old generation
    /// will apply. The supervisor reads it again at the handoff, so a
    /// setting changed after this answer is the one that applies.
    pub drain_timeout_s: u32,
    /// Whether an upload starts a live handoff: false in single-process
    /// mode, where it only stages the binary for the next restart.
    pub handoff_available: bool,
    /// An earlier generation of this node still draining from the
    /// upgrade that started this process (D-h). A further upgrade is
    /// allowed; that generation keeps its connections until its own
    /// deadline.
    pub previous_generation: Option<PreviousGeneration>,
    /// One entry per stream this node binds, in the store's order.
    pub streams: Vec<UpgradePreviewStream>,
    /// When the figures were read.
    pub as_of: DateTime<Utc>,
}

/// A previous generation of this node still draining.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousGeneration {
    /// Its supervisor's pid.
    pub pid: u32,
}

/// One bound stream in an [`UpgradePreview`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePreviewStream {
    /// The stream's id.
    pub stream_id: String,
    /// The stream's name.
    pub name: String,
    /// `tcp` or `udp`.
    pub protocol: StreamProtocol,
    /// Connections (TCP) or sessions (UDP) open on this node now: the
    /// `lorica_stream_active` aggregate.
    pub established: u64,
    /// What the upgrade does to them, [`lorica_config::models::Stream::upgrade_policy`]
    /// with the node's transfer switch and whether a handoff exists.
    pub on_upgrade: UpgradePolicy,
    /// What decided whether its connections cross (Story 12.16 AC #11).
    pub transfer: TransferDecision,
    /// Of `established`, those a transfer would hand over now: in a
    /// forwarding loop over two plain sockets on a stream that
    /// transfers. 0 when `transfer` is not `transfer`.
    pub transfer_eligible: u64,
    /// Of `established`, those the old generation would drain:
    /// `established` minus `transfer_eligible`, so every one on a stream
    /// that does not transfer, and on one that does, every one not in a
    /// loop that can park now.
    pub draining: u64,
    /// Whether the stream drains whatever the transfer settings say
    /// (TLS terminated or originated, [`lorica_config::models::Stream::drains_on_upgrade`]).
    pub drains_on_upgrade: bool,
}

/// What decided whether a stream's connections cross a hot upgrade
/// (Story 12.16 AC #11), the first switch that says no, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDecision {
    /// Every switch allows it: its eligible connections transfer.
    Transfer,
    /// Single-process mode: no new generation to hand anything to.
    SingleProcess,
    /// The node's `stream_transfer_on_upgrade` is off.
    NodeSwitch,
    /// The stream terminates or originates TLS, whose state no other
    /// process can take over.
    NotEligible,
    /// The stream's own `transfer_on_upgrade` is off.
    StreamSetting,
}

impl TransferDecision {
    /// Every decision, for the published schema's test.
    pub const ALL: [TransferDecision; 5] = [
        TransferDecision::Transfer,
        TransferDecision::SingleProcess,
        TransferDecision::NodeSwitch,
        TransferDecision::NotEligible,
        TransferDecision::StreamSetting,
    ];

    /// The serialized word.
    pub fn as_str(self) -> &'static str {
        match self {
            TransferDecision::Transfer => "transfer",
            TransferDecision::SingleProcess => "single_process",
            TransferDecision::NodeSwitch => "node_switch",
            TransferDecision::NotEligible => "not_eligible",
            TransferDecision::StreamSetting => "stream_setting",
        }
    }

    /// The decision for `stream` on a node that hands off when
    /// `handoff_available`, its switch `node_switch`. `Transfer` exactly
    /// when [`Stream::upgrade_policy`] says [`UpgradePolicy::Transfer`].
    pub fn of(stream: &Stream, handoff_available: bool, node_switch: bool) -> TransferDecision {
        if !handoff_available {
            TransferDecision::SingleProcess
        } else if !node_switch {
            TransferDecision::NodeSwitch
        } else if stream.drains_on_upgrade() {
            TransferDecision::NotEligible
        } else if !stream.transfer_on_upgrade {
            TransferDecision::StreamSetting
        } else {
            TransferDecision::Transfer
        }
    }
}

/// How long the preview waits for the workers' counters, the budget the
/// `/metrics` scrape gives the same refresher. On timeout the last
/// pulled figures answer.
const PREVIEW_REFRESH_BUDGET: Duration = Duration::from_millis(1_000);

/// The upgrade preview of this node, its counters read from `collector`.
///
/// A stream is listed when this node holds its sockets
/// ([`BindState::Bound`]); a pending or failed one has no connection an
/// upgrade could drain.
///
/// # Errors
///
/// The store's error.
pub(crate) async fn upgrade_preview(
    state: &AppState,
    collector: &StreamMetricsCollector,
) -> Result<UpgradePreview, ApiError> {
    let (settings, streams) = db_blocking(&state.store, |store| {
        Ok::<_, ApiError>((store.get_global_settings()?, store.list_streams()?))
    })
    .await?;
    let counters = collector.live_counters();
    let eligible = collector.transfer_eligible();
    let handoff_available = state.upgrade_trigger().is_some();
    // Single-process mode has no new generation to hand anything to.
    let node_transfers = settings.stream_transfer_on_upgrade && handoff_available;
    let streams: Vec<UpgradePreviewStream> = streams
        .into_iter()
        .filter(|stream| {
            matches!(
                state.stream_plane.bind_state(&stream.id),
                Some(BindState::Bound { .. })
            )
        })
        .map(|stream| {
            let established = counters.get(&stream.id).map_or(0, |live| live.active);
            let transfer = TransferDecision::of(
                &stream,
                handoff_available,
                settings.stream_transfer_on_upgrade,
            );
            // Read from two reports apart, the eligible gauge may run
            // ahead of the open count: it never exceeds it here.
            let transfer_eligible = match transfer {
                TransferDecision::Transfer => eligible
                    .get(&stream.id)
                    .copied()
                    .unwrap_or(0)
                    .min(established),
                _ => 0,
            };
            UpgradePreviewStream {
                established,
                on_upgrade: stream.upgrade_policy(node_transfers),
                transfer,
                transfer_eligible,
                draining: established - transfer_eligible,
                drains_on_upgrade: stream.drains_on_upgrade(),
                stream_id: stream.id,
                name: stream.name,
                protocol: stream.protocol,
            }
        })
        .collect();
    Ok(UpgradePreview {
        // The cap the supervisor's `drain_timeout` applies at the handoff.
        drain_timeout_s: settings
            .worker_drain_timeout_s
            .min(GlobalSettings::WORKER_DRAIN_TIMEOUT_MAX_S),
        handoff_available,
        previous_generation: previous_generation().map(|pid| PreviousGeneration { pid }),
        streams,
        as_of: Utc::now(),
    })
}

/// GET /api/v1/system/upgrade/preview - what an upgrade started now would
/// do on this node (Story 12.11 D-f).
///
/// Pulls the workers' counters first, as a `/metrics` scrape does, so
/// `established` is as of the request rather than of the last pull.
///
/// Authorization: `SuperAdmin`, the floor of the upload it previews
/// (`required_role`). Management plane only, never the automation API
/// or MCP.
pub async fn get_upgrade_preview(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(refresher) = state.metrics_refresher() {
        let _ = tokio::time::timeout(PREVIEW_REFRESH_BUDGET, refresher()).await;
    }
    let preview = upgrade_preview(&state, stream_metrics()).await?;
    Ok(json_data(preview))
}

/// Whether the successful verify+stage actually kicked off a live
/// zero-downtime handoff, so the CLI / dashboard can report honestly
/// instead of always claiming a swap happened (audit H1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffSignal {
    /// A supervisor received the handoff signal; the live swap is running.
    Triggered,
    /// Single-process mode: no supervisor to fork a replacement, so the
    /// binary is staged only and takes effect on the next restart.
    StagedOnly,
    /// Supervisor mode but the signal could not be delivered (a handoff is
    /// already in flight or the supervisor is gone); binary left staged.
    Unavailable,
}

impl HandoffSignal {
    /// Stable machine-readable token surfaced in the API JSON response.
    pub fn as_str(self) -> &'static str {
        match self {
            HandoffSignal::Triggered => "triggered",
            HandoffSignal::StagedOnly => "staged_only",
            HandoffSignal::Unavailable => "trigger_unavailable",
        }
    }
}

/// Verify a detached Ed25519 `signature` over `binary` against
/// `public_key`.
///
/// `public_key` must be the 32 raw bytes of an Ed25519 verifying key
/// and `signature` the 64 raw bytes of a detached signature (the
/// caller decodes any transport encoding first). Uses `verify_strict`
/// to reject the small-order / non-canonical edge cases that plain
/// `verify` accepts.
///
/// ```
/// use ed25519_dalek::{Signer, SigningKey};
/// use lorica_api::upgrade::verify_binary_signature;
///
/// let signing = SigningKey::from_bytes(&[7u8; 32]);
/// let verifying = signing.verifying_key();
/// let binary = b"new lorica binary bytes";
/// let sig = signing.sign(binary);
///
/// verify_binary_signature(binary, &sig.to_bytes(), verifying.as_bytes())
///     .expect("a freshly produced signature must verify");
/// ```
pub fn verify_binary_signature(
    binary: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), UpgradeError> {
    let key_bytes: [u8; PUBLIC_KEY_LEN] = public_key
        .try_into()
        .map_err(|_| UpgradeError::BadPublicKey)?;
    let verifying_key: VerifyingKey =
        VerifyingKey::from_bytes(&key_bytes).map_err(|_| UpgradeError::BadPublicKey)?;
    let signature: Signature =
        Signature::from_slice(signature).map_err(|_| UpgradeError::BadSignature)?;
    verifying_key
        .verify_strict(binary, &signature)
        .map_err(|_| UpgradeError::SignatureMismatch)
}

/// Load the configured Ed25519 verifying key as 32 raw bytes.
///
/// Reads `upgrade_signing_pubkey_path` from the global settings; when
/// unset (or blank) returns [`UpgradeError::NoSigningKey`] so the
/// endpoint can 400 with a clear "not configured" message. Otherwise
/// reads the file and hex-decodes the single 64-character line into 32
/// bytes. No key is compiled into the binary, by design: a dev key
/// must never be trusted in production.
///
/// Async because the path lives behind the store's async mutex; the
/// file read itself is a small one-shot.
pub async fn load_signing_public_key(state: &AppState) -> Result<Vec<u8>, UpgradeError> {
    let path: Option<String> = db_blocking(&state.store, |store| store.get_global_settings())
        .await
        .map_err(|e| UpgradeError::Io(e.to_string()))?
        .upgrade_signing_pubkey_path;

    let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
        return Err(UpgradeError::NoSigningKey);
    };

    let raw: String =
        std::fs::read_to_string(&path).map_err(|e| UpgradeError::Io(e.to_string()))?;
    decode_public_key_hex(raw.trim())
}

/// Decode a hex-encoded Ed25519 verifying key (64 hex chars -> 32 bytes).
fn decode_public_key_hex(s: &str) -> Result<Vec<u8>, UpgradeError> {
    decode_hex(s)
        .filter(|bytes| bytes.len() == PUBLIC_KEY_LEN)
        .ok_or(UpgradeError::BadPublicKey)
}

/// Decode an even-length hex string into bytes. Returns `None` on a
/// non-ASCII input, an odd length, or any non-hex character.
///
/// The ASCII guard is load-bearing: the operator-supplied `signature`
/// field reaches here unvalidated, and a multibyte UTF-8 character would
/// make the `&s[i..i + 2]` slice fall on a non-char boundary and panic.
/// A hex string is ASCII by definition, so a non-ASCII input is rejected
/// up front, after which every byte index is a valid char boundary.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Lower-case hex encoding, used for the staged binary's SHA-256 in the
/// response body.
fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// SHA-256 the file at `path` and confirm it still matches
/// `expected_sha256_hex` (the digest computed at verify+stage time).
///
/// Called by the supervisor immediately before `fork`/`exec` of the
/// staged binary. The staging directory is 0700 and owned by the service
/// user, so a swap requires an already-compromised service account or
/// root; re-hashing closes that residual TOCTOU window rather than
/// trusting the path blindly (audit M7). The comparison is byte-exact on
/// the 64-char lower-case hex form.
pub fn verify_staged_digest(path: &Path, expected_sha256_hex: &str) -> Result<(), UpgradeError> {
    let bytes: Vec<u8> = std::fs::read(path).map_err(|e| UpgradeError::Io(e.to_string()))?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    let actual: String = encode_hex(digest.as_ref());
    if actual == expected_sha256_hex {
        Ok(())
    } else {
        Err(UpgradeError::StagedDigestMismatch)
    }
}

/// Hand the staged binary off to the supervisor's zero-downtime restart
/// (Story 8.4 chunk 2): execve of the new binary, listening-socket FD
/// passing, connection drain.
///
/// The verify+stage path runs inside the API server, which has no access
/// to the listening sockets or the worker manager; those live in the
/// supervisor process that owns this API task. So rather than perform the
/// handoff here, we signal the supervisor over the
/// [`AppState::upgrade_trigger`] channel with the staged path and let its
/// main control loop drive the fork/exec/drain/rollback state machine.
///
/// In single-process mode (and tests) `upgrade_trigger` is `None`: there
/// is no supervisor to fork a replacement, so the binary is staged only
/// and a warning is logged. The HTTP response is unchanged either way -
/// staging succeeded - so the operator always learns the binary is in
/// place; only the live swap is conditional on running under a
/// supervisor. The returned [`HandoffSignal`] tells the caller which of
/// the three happened so the API response (and thus the CLI / dashboard)
/// reports honestly instead of always claiming a swap (audit H1).
pub async fn trigger_handoff(state: &AppState, staged: &StagedBinary) -> HandoffSignal {
    match state.upgrade_trigger() {
        Some(trigger) => match trigger.try_send(staged.clone()) {
            Ok(()) => {
                tracing::info!(
                    staged_path = %staged.path.display(),
                    "hot upgrade staged; signalled supervisor to begin handoff"
                );
                HandoffSignal::Triggered
            }
            Err(e) => {
                // A full/closed channel means a handoff is already in
                // flight or the supervisor is gone. Surface it; the
                // binary is staged and the operator can retry.
                tracing::error!(
                    error = %e,
                    staged_path = %staged.path.display(),
                    "hot upgrade staged but the handoff signal could not be delivered \
                     (a handoff may already be in progress); binary left staged"
                );
                HandoffSignal::Unavailable
            }
        },
        None => {
            tracing::warn!(
                staged_path = %staged.path.display(),
                "hot upgrade staged but no handoff trigger is wired (single-process mode); \
                 the binary is staged only and will take effect on the next restart"
            );
            HandoffSignal::StagedOnly
        }
    }
}

/// Stage `binary` at `<data_dir>/upgrade/lorica.new` with mode 0755,
/// writing to a temp file first and atomically renaming into place so a
/// crash mid-write never leaves a half-written `lorica.new`. The
/// `upgrade` directory is created 0700 (operator-only).
fn stage_binary(data_dir: &Path, binary: &[u8]) -> Result<PathBuf, UpgradeError> {
    let upgrade_dir: PathBuf = data_dir.join("upgrade");
    std::fs::create_dir_all(&upgrade_dir).map_err(|e| UpgradeError::Io(e.to_string()))?;
    std::fs::set_permissions(&upgrade_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| UpgradeError::Io(e.to_string()))?;

    let final_path: PathBuf = upgrade_dir.join(STAGED_BINARY_NAME);
    let tmp_path: PathBuf = upgrade_dir.join(STAGED_BINARY_TMP_NAME);

    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(&tmp_path)
            .map_err(|e| UpgradeError::Io(e.to_string()))?;
        file.write_all(binary)
            .map_err(|e| UpgradeError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| UpgradeError::Io(e.to_string()))?;
    }

    // Re-assert the mode explicitly: the umask masks the OpenOptions
    // mode at creation, so a 0022 umask would otherwise drop the
    // group/other execute bits we want on an executable.
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| UpgradeError::Io(e.to_string()))?;
    std::fs::rename(&tmp_path, &final_path).map_err(|e| UpgradeError::Io(e.to_string()))?;

    Ok(final_path)
}

/// POST /api/v1/system/upgrade - verify + stage a new `lorica` binary.
///
/// Accepts a `multipart/form-data` body with two parts: `binary` (the
/// raw new-executable bytes) and `signature` (the detached Ed25519
/// signature over those bytes, hex-encoded). Pipeline:
///
/// 1. Load the configured signing public key. Not configured -> 400.
/// 2. Read both parts; a missing part -> 400.
/// 3. Verify the signature over the binary bytes. Mismatch -> 400 and
///    `lorica_hot_upgrade_total{outcome="signature_failed"}` ticks.
/// 4. Stage the verified binary atomically at
///    `<data_dir>/upgrade/lorica.new` (0755). Success ->
///    `lorica_hot_upgrade_total{outcome="ok"}` ticks and the handler
///    returns `200 {data:{staged_path, size, sha256}}`.
///
/// This chunk STAGES only; the execve / FD-handoff / drain is wired in
/// Story 8.4 chunk 2 at the [`trigger_handoff`] seam.
///
/// Authorization: mounted behind `require_auth` and gated `SuperAdmin`
/// by the `authorize` middleware (Story 8.3), which pairs this endpoint
/// with the `upgrade_signing_pubkey_path` settings write at the same role.
pub async fn upgrade_binary(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    MultipartBody(mut multipart): MultipartBody,
) -> Result<Json<serde_json::Value>, ApiError> {
    let public_key: Vec<u8> = match load_signing_public_key(&state).await {
        Ok(key) => key,
        Err(UpgradeError::NoSigningKey) => {
            return Err(ApiError::BadRequest(
                "no upgrade signing key configured".to_string(),
            ));
        }
        Err(e) => {
            // Log the detail (which may include the configured key path)
            // server-side only; the operator-facing error stays generic
            // so a failed load never leaks the filesystem layout (audit L3).
            tracing::error!(error = %e, "hot upgrade: failed to load the signing public key");
            return Err(ApiError::Internal(
                "upgrade signing key could not be loaded".to_string(),
            ));
        }
    };

    let mut binary: Option<axum::body::Bytes> = None;
    let mut signature_hex: Option<String> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| multipart_refusal("malformed multipart upload", e))?
    {
        let name: Option<String> = field.name().map(str::to_string);
        match name.as_deref() {
            Some("binary") => {
                // Keep the multipart `Bytes` as-is: it is already a single
                // contiguous owned buffer, so a `.to_vec()` here would
                // duplicate the whole (up to 128 MiB) upload for no reason
                // (audit M5). `Bytes` derefs to `&[u8]` for every consumer.
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| multipart_refusal("failed to read binary part", e))?;
                binary = Some(bytes);
            }
            Some("signature") => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| multipart_refusal("failed to read signature part", e))?;
                signature_hex = Some(text);
            }
            _ => {}
        }
    }

    let binary: axum::body::Bytes =
        binary.ok_or_else(|| ApiError::BadRequest("missing `binary` upload part".to_string()))?;
    let signature_hex: String = signature_hex
        .ok_or_else(|| ApiError::BadRequest("missing `signature` upload part".to_string()))?;
    let signature: Vec<u8> = decode_hex(signature_hex.trim())
        .filter(|s| s.len() == SIGNATURE_LEN)
        .ok_or_else(|| {
            ApiError::BadRequest(
                "malformed detached signature (expected 128 hex chars / 64 bytes)".to_string(),
            )
        })?;

    if let Err(e) = verify_binary_signature(binary.as_ref(), &signature, &public_key) {
        record_hot_upgrade("signature_failed");
        return Err(ApiError::BadRequest(format!(
            "binary signature verification failed: {e}"
        )));
    }

    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, binary.as_ref());
    let sha256: String = encode_hex(digest.as_ref());
    let size: u64 = binary.len() as u64;

    let staged_path: PathBuf = stage_binary(&state.data_dir, binary.as_ref())
        .map_err(|e| ApiError::Internal(format!("failed to stage uploaded binary: {e}")))?;

    record_hot_upgrade("ok");

    // Stage succeeded: signal the supervisor to begin the zero-downtime
    // handoff (fork the staged binary, pass listening sockets, drain).
    // The "ok" outcome above records a successful verify+stage; the
    // handoff's own terminal outcome ("completed" on success, or
    // "exec_failed" / "drain_timeout" on rollback) is recorded by the
    // supervisor. Signalling AFTER building the success response below
    // would race the supervisor's drain against this task being torn
    // down, so we signal here and return. The staged SHA-256 travels with
    // the signal so the supervisor can re-verify the on-disk binary just
    // before exec (audit M7).
    let staged = StagedBinary {
        path: staged_path.clone(),
        sha256: sha256.clone(),
    };
    let handoff: HandoffSignal = trigger_handoff(&state, &staged).await;

    let payload = serde_json::json!({
        "staged_path": staged_path.display().to_string(),
        "size": size,
        "sha256": sha256,
        "handoff": handoff.as_str(),
    });
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "system.upgrade",
        ("system", &sha256),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data(payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn verify_good_signature_ok() {
        let key = signing_key(1);
        let binary = b"the next lorica release binary";
        let sig = key.sign(binary);
        let result =
            verify_binary_signature(binary, &sig.to_bytes(), key.verifying_key().as_bytes());
        assert!(result.is_ok(), "a valid signature must verify: {result:?}");
    }

    #[test]
    fn verify_tampered_binary_fails() {
        let key = signing_key(2);
        let binary = b"original binary bytes";
        let sig = key.sign(binary);
        let tampered = b"original binary bytez";
        let err =
            verify_binary_signature(tampered, &sig.to_bytes(), key.verifying_key().as_bytes())
                .expect_err("a tampered binary must not verify");
        assert!(matches!(err, UpgradeError::SignatureMismatch));
    }

    #[test]
    fn verify_wrong_key_fails() {
        let signer = signing_key(3);
        let other = signing_key(4);
        let binary = b"binary signed by signer";
        let sig = signer.sign(binary);
        let err =
            verify_binary_signature(binary, &sig.to_bytes(), other.verifying_key().as_bytes())
                .expect_err("a signature from a different key must not verify");
        assert!(matches!(err, UpgradeError::SignatureMismatch));
    }

    #[test]
    fn verify_malformed_key_length_errors_cleanly() {
        let key = signing_key(5);
        let binary = b"some binary";
        let sig = key.sign(binary);
        // 31-byte key: wrong length, must error rather than panic.
        let short_key = vec![0u8; PUBLIC_KEY_LEN - 1];
        let err = verify_binary_signature(binary, &sig.to_bytes(), &short_key)
            .expect_err("a wrong-length public key must error");
        assert!(matches!(err, UpgradeError::BadPublicKey));
    }

    #[test]
    fn verify_malformed_signature_length_errors_cleanly() {
        let key = signing_key(6);
        let binary = b"some binary";
        // 10-byte signature: wrong length, must error rather than panic.
        let short_sig = vec![0u8; 10];
        let err = verify_binary_signature(binary, &short_sig, key.verifying_key().as_bytes())
            .expect_err("a wrong-length signature must error");
        assert!(matches!(err, UpgradeError::BadSignature));
    }

    #[test]
    fn decode_hex_round_trips() {
        let bytes = [0xde, 0xad, 0xbe, 0xef];
        let hex = encode_hex(&bytes);
        assert_eq!(hex, "deadbeef");
        assert_eq!(decode_hex(&hex), Some(bytes.to_vec()));
    }

    #[test]
    fn decode_hex_rejects_odd_length_and_non_hex() {
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn decode_hex_rejects_multibyte_without_panicking() {
        // A multibyte UTF-8 char (2 bytes) would make a naive
        // `&s[i..i + 2]` slice land off a char boundary and panic; the
        // ASCII guard must reject it as `None` instead (audit M1). Prefix
        // with an ASCII byte so the string is even-length in bytes.
        assert_eq!(decode_hex("a\u{00e9}"), None);
        assert_eq!(decode_hex("\u{1f600}"), None);
    }

    #[test]
    fn verify_staged_digest_matches_and_detects_tampering() {
        let dir = tempfile::tempdir().expect("test tempdir");
        let payload = b"a staged lorica binary";
        let staged = stage_binary(dir.path(), payload).expect("staging must succeed");
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload);
        let good = encode_hex(digest.as_ref());
        assert!(verify_staged_digest(&staged, &good).is_ok());
        // A different expected digest (as if the file was swapped) fails.
        let bad = encode_hex(&[0u8; 32]);
        assert!(matches!(
            verify_staged_digest(&staged, &bad),
            Err(UpgradeError::StagedDigestMismatch)
        ));
    }

    #[test]
    fn handoff_signal_tokens_are_stable() {
        assert_eq!(HandoffSignal::Triggered.as_str(), "triggered");
        assert_eq!(HandoffSignal::StagedOnly.as_str(), "staged_only");
        assert_eq!(HandoffSignal::Unavailable.as_str(), "trigger_unavailable");
    }

    #[test]
    fn decode_public_key_hex_enforces_length() {
        let valid = encode_hex(&[0x11; PUBLIC_KEY_LEN]);
        assert!(decode_public_key_hex(&valid).is_ok());
        let too_short = encode_hex(&[0x11; PUBLIC_KEY_LEN - 1]);
        assert!(matches!(
            decode_public_key_hex(&too_short),
            Err(UpgradeError::BadPublicKey)
        ));
    }

    #[test]
    fn stage_binary_writes_executable_and_is_atomic() {
        let dir = tempfile::tempdir().expect("test tempdir");
        let payload = b"#!/bin/sh\necho lorica\n";
        let staged = stage_binary(dir.path(), payload).expect("staging must succeed");
        assert_eq!(staged, dir.path().join("upgrade").join(STAGED_BINARY_NAME));
        let written = std::fs::read(&staged).expect("staged file must be readable");
        assert_eq!(written, payload);
        let mode = std::fs::metadata(&staged)
            .expect("staged file metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "staged binary must be 0755");
        // No leftover temp file after the rename.
        assert!(!dir
            .path()
            .join("upgrade")
            .join(STAGED_BINARY_TMP_NAME)
            .exists());
    }
}
