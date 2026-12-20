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

//! Protobuf message types for the command channel protocol.
//!
//! Defined using prost derive macros to avoid requiring protoc at build time.
//! See `proto/command.proto` for the canonical schema documentation.

use std::time::{SystemTime, UNIX_EPOCH};

/// Command types exchanged between supervisor and worker.
///
/// Each variant says which channel it travels on: the legacy
/// supervisor -> worker request/reply channel ([`crate::CommandChannel`])
/// or the pipelined RPC framework ([`crate::RpcEndpoint`]), whose
/// commands flow in either direction depending on the operation (see
/// `docs/architecture/worker-shared-state.md` § 4.2). The number is not
/// a guide to the channel: `UnbanIp` and `BlocklistChunk` came after the
/// RPC variants and travel on the legacy channel.
///
/// A number is the variant's for good: it never moves, and a number no
/// longer in use is never given to another variant
/// ([`RETIRED_COMMAND_TYPES`]). A supervisor and a worker of two
/// releases can meet (a worker respawned after a package upgrade runs
/// the new binary under the old supervisor), and a reused number would
/// have one read a command as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum CommandType {
    Unspecified = 0,
    ConfigReload = 1,
    Heartbeat = 2,
    Shutdown = 3,
    MetricsRequest = 4,
    BanIp = 5,
    /// Worker -> supervisor: query the authoritative rate-limit bucket.
    RateLimitQuery = 6,
    /// Worker -> supervisor: push accumulated consumption deltas.
    RateLimitDelta = 7,
    /// Worker -> supervisor: look up a cached forward-auth verdict.
    VerdictLookup = 8,
    /// Worker -> supervisor: push a freshly computed verdict into the cache.
    VerdictPush = 9,
    /// Worker -> supervisor: ask whether a request should be admitted.
    BreakerQuery = 10,
    /// Worker -> supervisor: report request outcome to update breaker state.
    BreakerReport = 11,
    /// Supervisor -> worker: prepare a new ProxyConfig generation.
    ConfigReloadPrepare = 12,
    /// Supervisor -> worker: commit the prepared generation via ArcSwap.
    ConfigReloadCommit = 13,
    /// Supervisor -> worker: abandon the prepared generation. Sent when
    /// Prepare succeeded on this worker but the coordinator is giving up
    /// (peer worker failed Prepare, timeout, etc.). The worker drops
    /// its `pending_proxy_config` entry if its generation matches, so
    /// the orphan `Arc<ProxyConfig>` is freed instead of pinning memory
    /// until the next reload (audit M-7).
    ConfigReloadAbort = 14,
    /// Supervisor -> worker, legacy channel: drop one IP from the
    /// worker's ban map (`ban_ip` carries it). The operator's unban
    /// from `DELETE /api/v1/bans/{ip}`, which in supervisor mode has no
    /// map of its own to remove it from.
    UnbanIp = 15,
    /// Supervisor -> worker, pipelined RPC: the supervisor is about to
    /// clear stored telemetry; hand over or drop what this worker still
    /// holds of it ([`TelemetryClear`]), then reply.
    TelemetryClear = 17,
    /// Supervisor -> worker, legacy channel: one part of the IP
    /// blocklist the supervisor enforces ([`BlocklistChunk`], in
    /// `payload`). The supervisor is the only process that fetches the
    /// list; each worker installs the copy these parts carry.
    BlocklistChunk = 18,
}

/// The command type numbers no longer in use, with what each meant and
/// until when. [`CommandType::from_i32`] reads them as
/// [`CommandType::Unspecified`], which a worker answers with an error,
/// and no variant may take one of them again.
pub const RETIRED_COMMAND_TYPES: &[(i32, &str)] = &[(
    16,
    "BlocklistRefresh, 1.11.0 and 1.11.1: supervisor -> worker on the legacy \
     channel, fetch the IP blocklist now. Workers no longer fetch the list; \
     the supervisor sends it in BlocklistChunk parts.",
)];

impl CommandType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::ConfigReload,
            2 => Self::Heartbeat,
            3 => Self::Shutdown,
            4 => Self::MetricsRequest,
            5 => Self::BanIp,
            6 => Self::RateLimitQuery,
            7 => Self::RateLimitDelta,
            8 => Self::VerdictLookup,
            9 => Self::VerdictPush,
            10 => Self::BreakerQuery,
            11 => Self::BreakerReport,
            12 => Self::ConfigReloadPrepare,
            13 => Self::ConfigReloadCommit,
            14 => Self::ConfigReloadAbort,
            15 => Self::UnbanIp,
            17 => Self::TelemetryClear,
            18 => Self::BlocklistChunk,
            _ => Self::Unspecified,
        }
    }
}

/// Forward-auth verdict for a (route, cookie) pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Verdict {
    Unspecified = 0,
    Allow = 1,
    Deny = 2,
}

impl Verdict {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Allow,
            2 => Self::Deny,
            _ => Self::Unspecified,
        }
    }
}

/// Circuit breaker decision returned to a worker on `BreakerQuery`.
///
/// `AllowProbe` is used to admit a single HalfOpen probe; on success
/// the supervisor's state machine transitions to Closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum BreakerDecision {
    Unspecified = 0,
    Allow = 1,
    Deny = 2,
    AllowProbe = 3,
}

impl BreakerDecision {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Allow,
            2 => Self::Deny,
            3 => Self::AllowProbe,
            _ => Self::Unspecified,
        }
    }
}

/// Response status codes from worker to supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ResponseStatus {
    Unspecified = 0,
    Ok = 1,
    Error = 2,
    Processing = 3,
}

impl ResponseStatus {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Ok,
            2 => Self::Error,
            3 => Self::Processing,
            _ => Self::Unspecified,
        }
    }
}

/// Command message. Flows supervisor -> worker for legacy variants and
/// supervisor <-> worker for the pipelined RPC framework.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Command {
    #[prost(int32, tag = "1")]
    pub command_type: i32,
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    #[prost(uint64, tag = "3")]
    pub timestamp_ms: u64,
    /// IP address to ban (only used with BanIp command type).
    #[prost(string, tag = "4")]
    pub ban_ip: ::prost::alloc::string::String,
    /// Ban duration in seconds (only used with BanIp command type).
    #[prost(uint64, tag = "5")]
    pub ban_duration_s: u64,
    /// Ban reason (only used with BanIp command type). Encodes
    /// `lorica_api::ban::BanReason` as an i32; defaults to 0 for legacy
    /// encoders, which the worker maps back to its forward-compat reason.
    #[prost(int32, tag = "6")]
    pub ban_reason: i32,
    /// Typed payload: the pipelined RPC variants carry one, and so does
    /// `BlocklistChunk` on the legacy channel. None for the other legacy
    /// variants, whose arguments are the fields above.
    #[prost(
        oneof = "command::Payload",
        tags = "100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110"
    )]
    pub payload: ::core::option::Option<command::Payload>,
}

/// Typed payload variants for pipelined RPC commands.
pub mod command {
    use super::{
        BlocklistChunk, BreakerQuery, BreakerReport, ConfigReloadAbort, ConfigReloadCommit,
        ConfigReloadPrepare, RateLimitDelta, RateLimitQuery, TelemetryClear, VerdictLookup,
        VerdictPush,
    };

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "100")]
        RateLimitQuery(RateLimitQuery),
        #[prost(message, tag = "101")]
        RateLimitDelta(RateLimitDelta),
        #[prost(message, tag = "102")]
        VerdictLookup(VerdictLookup),
        #[prost(message, tag = "103")]
        VerdictPush(VerdictPush),
        #[prost(message, tag = "104")]
        BreakerQuery(BreakerQuery),
        #[prost(message, tag = "105")]
        BreakerReport(BreakerReport),
        #[prost(message, tag = "106")]
        ConfigReloadPrepare(ConfigReloadPrepare),
        #[prost(message, tag = "107")]
        ConfigReloadCommit(ConfigReloadCommit),
        #[prost(message, tag = "108")]
        ConfigReloadAbort(ConfigReloadAbort),
        #[prost(message, tag = "109")]
        TelemetryClear(TelemetryClear),
        #[prost(message, tag = "110")]
        BlocklistChunk(BlocklistChunk),
    }
}

impl Command {
    /// Create a new command with auto-populated timestamp.
    pub fn new(command_type: CommandType, sequence: u64) -> Self {
        Self {
            command_type: command_type as i32,
            sequence,
            timestamp_ms: now_ms(),
            ban_ip: String::new(),
            ban_duration_s: 0,
            ban_reason: 0,
            payload: None,
        }
    }

    /// Create a BanIp command with the specified IP, duration, and
    /// reason. `ban_reason` encodes `lorica_api::ban::BanReason` as an
    /// i32 (`BanReason::as_i32`); the worker decodes it on apply.
    pub fn ban_ip(sequence: u64, ip: impl Into<String>, duration_s: u64, ban_reason: i32) -> Self {
        Self {
            command_type: CommandType::BanIp as i32,
            sequence,
            timestamp_ms: now_ms(),
            ban_ip: ip.into(),
            ban_duration_s: duration_s,
            ban_reason,
            payload: None,
        }
    }

    /// Create an UnbanIp command for `ip`, carried in the `ban_ip`
    /// field the BanIp command uses.
    pub fn unban_ip(sequence: u64, ip: impl Into<String>) -> Self {
        Self {
            command_type: CommandType::UnbanIp as i32,
            sequence,
            timestamp_ms: now_ms(),
            ban_ip: ip.into(),
            ban_duration_s: 0,
            ban_reason: 0,
            payload: None,
        }
    }

    /// Build a typed RPC command. `command_type` must match `payload`;
    /// the two are kept in sync for wire-compat routing by old readers.
    pub fn rpc(sequence: u64, command_type: CommandType, payload: command::Payload) -> Self {
        Self {
            command_type: command_type as i32,
            sequence,
            timestamp_ms: now_ms(),
            ban_ip: String::new(),
            ban_duration_s: 0,
            ban_reason: 0,
            payload: Some(payload),
        }
    }

    /// Get the typed command type.
    pub fn typed_command(&self) -> CommandType {
        CommandType::from_i32(self.command_type)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Response message. Flows worker -> supervisor for legacy variants and
/// supervisor <-> worker for the pipelined RPC framework. Match by
/// `sequence` against the originating `Command`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Response {
    #[prost(int32, tag = "1")]
    pub status: i32,
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    #[prost(string, tag = "3")]
    pub message: ::prost::alloc::string::String,
    /// Typed payload for RPC responses (verdict, breaker decision, rate
    /// limit snapshot, metrics report). None for legacy status-only
    /// responses.
    #[prost(oneof = "response::Payload", tags = "100, 101, 102, 103, 104")]
    pub payload: ::core::option::Option<response::Payload>,
}

/// Typed payload variants for pipelined RPC responses.
pub mod response {
    use super::{
        BreakerResult, MetricsReport, RateLimitDeltaResult, RateLimitResult, VerdictResult,
    };

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "100")]
        VerdictResult(VerdictResult),
        #[prost(message, tag = "101")]
        BreakerResult(BreakerResult),
        #[prost(message, tag = "102")]
        RateLimitResult(RateLimitResult),
        #[prost(message, tag = "103")]
        RateLimitDeltaResult(RateLimitDeltaResult),
        /// Worker-provided metrics snapshot in reply to a
        /// `MetricsRequest`, on either channel. The pipelined one serves
        /// the /metrics pull-on-scrape path (WPAR-7), which dedups and
        /// aggregates concurrent Prometheus scrapes into a single
        /// supervisor fan-out; the legacy one the periodic pull after
        /// each heartbeat.
        #[prost(message, tag = "104")]
        MetricsReport(MetricsReport),
    }
}

impl Response {
    /// Create an Ok response with no typed payload.
    pub fn ok(sequence: u64) -> Self {
        Self {
            status: ResponseStatus::Ok as i32,
            sequence,
            message: String::new(),
            payload: None,
        }
    }

    /// Create an Ok response carrying a typed RPC payload.
    pub fn ok_with(sequence: u64, payload: response::Payload) -> Self {
        Self {
            status: ResponseStatus::Ok as i32,
            sequence,
            message: String::new(),
            payload: Some(payload),
        }
    }

    /// Create an Error response.
    pub fn error(sequence: u64, message: impl Into<String>) -> Self {
        Self {
            status: ResponseStatus::Error as i32,
            sequence,
            message: message.into(),
            payload: None,
        }
    }

    /// Create a Processing response.
    pub fn processing(sequence: u64, message: impl Into<String>) -> Self {
        Self {
            status: ResponseStatus::Processing as i32,
            sequence,
            message: message.into(),
            payload: None,
        }
    }

    /// Get the typed response status.
    pub fn typed_status(&self) -> ResponseStatus {
        ResponseStatus::from_i32(self.status)
    }
}

/// A single banned IP entry in a metrics report.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BanReportEntry {
    /// Banned IP address.
    #[prost(string, tag = "1")]
    pub ip: String,
    /// Seconds remaining before the ban expires.
    #[prost(uint64, tag = "2")]
    pub remaining_seconds: u64,
    /// Total ban duration in seconds.
    #[prost(uint64, tag = "3")]
    pub ban_duration_seconds: u64,
    /// Why the IP was banned. Encodes `lorica_api::ban::BanReason` as an
    /// i32 (`BanReason::as_i32`); 0 from a legacy worker.
    #[prost(int32, tag = "4")]
    pub reason: i32,
}

/// Per-route/status HTTP request count entry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RequestCountEntry {
    #[prost(string, tag = "1")]
    pub route_id: String,
    #[prost(uint32, tag = "2")]
    pub status_code: u32,
    #[prost(uint64, tag = "3")]
    pub count: u64,
}

/// One route's request latency histogram in a metrics report,
/// cumulative since the worker started.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RequestLatencyEntry {
    #[prost(string, tag = "1")]
    pub route_id: String,
    /// The count of requests at or under each bucket bound, in the
    /// order of the bounds the exporter registers the histogram with.
    /// Worker and supervisor are the same binary, so the bounds
    /// themselves do not travel.
    #[prost(uint64, repeated, tag = "2")]
    pub cumulative_counts: Vec<u64>,
    /// The sum of every observed latency, in seconds.
    #[prost(double, tag = "3")]
    pub sum_seconds: f64,
    /// Every observed request.
    #[prost(uint64, tag = "4")]
    pub count: u64,
}

/// Per-category/action WAF event count entry.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WafCountEntry {
    #[prost(string, tag = "1")]
    pub category: String,
    #[prost(string, tag = "2")]
    pub action: String,
    #[prost(uint64, tag = "3")]
    pub count: u64,
}

/// A single backend active connection count in a metrics report.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BackendConnEntry {
    /// Backend address (e.g. "10.0.0.1:8080").
    #[prost(string, tag = "1")]
    pub backend_address: String,
    /// Active connections to this backend.
    #[prost(uint64, tag = "2")]
    pub connections: u64,
}

/// A single backend EWMA latency entry in a metrics report.
#[derive(Clone, PartialEq, prost::Message)]
pub struct EwmaReportEntry {
    /// Backend address (e.g. "10.0.0.1:8080").
    #[prost(string, tag = "1")]
    pub backend_address: String,
    /// EWMA latency score in microseconds.
    #[prost(double, tag = "2")]
    pub score_us: f64,
}

/// Metrics data sent from worker to supervisor for aggregation.
///
/// Workers report their metrics on MetricsRequest.
/// The supervisor aggregates them into the global /metrics and API endpoints.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricsReport {
    /// Worker ID.
    #[prost(uint32, tag = "1")]
    pub worker_id: u32,
    /// Total requests processed by this worker.
    #[prost(uint64, tag = "2")]
    pub total_requests: u64,
    /// Active connections on this worker.
    #[prost(uint64, tag = "3")]
    pub active_connections: u64,
    /// Timestamp of the report.
    #[prost(uint64, tag = "4")]
    pub timestamp_ms: u64,
    /// Cumulative cache hits.
    #[prost(uint64, tag = "5")]
    pub cache_hits: u64,
    /// Cumulative cache misses.
    #[prost(uint64, tag = "6")]
    pub cache_misses: u64,
    /// Active ban entries (non-expired).
    #[prost(message, repeated, tag = "7")]
    pub ban_entries: Vec<BanReportEntry>,
    /// Per-backend EWMA latency scores.
    #[prost(message, repeated, tag = "8")]
    pub ewma_entries: Vec<EwmaReportEntry>,
    /// Per-backend active connection counts.
    #[prost(message, repeated, tag = "9")]
    pub backend_conn_entries: Vec<BackendConnEntry>,
    /// Per-route/status HTTP request counts (cumulative).
    #[prost(message, repeated, tag = "10")]
    pub request_entries: Vec<RequestCountEntry>,
    /// Per-category/action WAF event counts (cumulative).
    #[prost(message, repeated, tag = "11")]
    pub waf_entries: Vec<WafCountEntry>,
    /// Generic per-worker counter deltas (v1.4.0 follow-up
    /// closing the cross-worker counter-aggregation gap). Each
    /// entry is `{metric_name, label_values, value}` where
    /// `label_values` mirrors the label order the supervisor's
    /// `IntCounterVec` declared at registration. The supervisor
    /// applies these deltas to its own metrics registry on each
    /// scrape so Prometheus sees the union across all workers
    /// for counters the typed fields above do not cover
    /// (`lorica_geoip_block_total`, `lorica_bot_challenge_total`,
    /// `lorica_forward_auth_cache_total`,
    /// `lorica_header_rule_match_total`,
    /// `lorica_canary_split_selected_total`,
    /// `lorica_mirror_outcome_total`,
    /// `lorica_cache_predictor_bypass_total`).
    #[prost(message, repeated, tag = "12")]
    pub generic_counters: Vec<GenericCounterEntry>,
    /// Capture rules this worker currently has armed
    /// (`lorica_capture_rules_active`). Every worker compiles the same
    /// configuration snapshot, so the supervisor takes the maximum
    /// rather than the sum: summing would multiply the operator's rule
    /// count by the worker count.
    #[prost(uint64, tag = "13")]
    pub capture_rules_active: u64,
    /// Bytes this worker holds in in-flight capture buffers
    /// (`lorica_capture_inflight_bytes`). Each worker reserves against
    /// its own ceiling, so the supervisor sums these.
    #[prost(uint64, tag = "14")]
    pub capture_inflight_bytes: u64,
    /// Bytes this worker holds in in-flight WAF body-scan buffers
    /// (`lorica_waf_body_scan_inflight_bytes`). Same shape as
    /// `capture_inflight_bytes`: each worker reserves against its own
    /// copy of the ceiling, so the supervisor sums these.
    #[prost(uint64, tag = "15")]
    pub waf_body_scan_inflight_bytes: u64,
    /// This worker's stream counters (Story 12.9 D-e), cumulative, as its
    /// stream engines count them. Worker and supervisor are always the
    /// same binary, so the field needs no version negotiation; a report
    /// without it reads as no stream counted. Boxed: a report rides in
    /// `Response`'s payload enum, which it would otherwise widen for
    /// every other variant.
    #[prost(message, optional, boxed, tag = "16")]
    pub stream_counters: Option<Box<StreamCountersReport>>,
    /// Per-route request latency histograms
    /// (`lorica_http_request_duration_seconds`), cumulative. The
    /// requests are timed in the workers, so without this field the
    /// supervisor's `/metrics` carries no latency at all. Boxed, as
    /// `stream_counters` is: a bare list would widen `Response`'s
    /// payload enum for every other variant.
    #[prost(message, optional, boxed, tag = "17")]
    pub request_latency: Option<Box<RequestLatencyReport>>,
}

/// A worker's request latency histograms on the wire, one entry per
/// route.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RequestLatencyReport {
    #[prost(message, repeated, tag = "1")]
    pub routes: Vec<RequestLatencyEntry>,
}

/// A process's stream counters on the wire: `lorica_stream::CountersSnapshot`
/// with every map keyed by the word of its enum, so this crate needs no
/// dependency on the stream engines. The binary converts both ways.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamCountersReport {
    /// One entry per stream.
    #[prost(message, repeated, tag = "1")]
    pub streams: Vec<StreamCountersEntry>,
    /// One entry per (stream, backend).
    #[prost(message, repeated, tag = "2")]
    pub links: Vec<StreamLinkCountersEntry>,
    /// One entry per backend.
    #[prost(message, repeated, tag = "3")]
    pub backends: Vec<StreamBackendCountersEntry>,
    /// One entry per (stream, rule) of a TLS stream.
    #[prost(message, repeated, tag = "4")]
    pub rules: Vec<StreamRuleCountersEntry>,
}

/// One stream's counters. Keyed families map an enum word to its count.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamCountersEntry {
    #[prost(string, tag = "1")]
    pub stream_id: String,
    /// A gauge: open connections or live sessions now.
    #[prost(uint64, tag = "2")]
    pub active: u64,
    #[prost(uint64, tag = "3")]
    pub accepted: u64,
    #[prost(btree_map = "string, uint64", tag = "4")]
    pub ended: std::collections::BTreeMap<String, u64>,
    #[prost(btree_map = "string, uint64", tag = "5")]
    pub refused: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "6")]
    pub bytes_upload: u64,
    #[prost(uint64, tag = "7")]
    pub bytes_download: u64,
    #[prost(uint64, tag = "8")]
    pub connect_attempts: u64,
    #[prost(uint64, tag = "9")]
    pub retries: u64,
    #[prost(uint64, tag = "10")]
    pub breaker_denied: u64,
    #[prost(btree_map = "string, uint64", tag = "11")]
    pub proxy_header: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "12")]
    pub local_destination_refused: u64,
    #[prost(uint64, tag = "13")]
    pub source_family_mismatch: u64,
    #[prost(uint64, tag = "14")]
    pub source_bind_failed: u64,
    #[prost(uint64, tag = "15")]
    pub datagrams_upload: u64,
    #[prost(uint64, tag = "16")]
    pub datagrams_download: u64,
    #[prost(btree_map = "string, uint64", tag = "17")]
    pub dropped: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "18")]
    pub ceiling_reached: u64,
    #[prost(btree_map = "string, uint64", tag = "19")]
    pub clienthello: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "20")]
    pub no_sni_matched: u64,
    #[prost(uint64, tag = "21")]
    pub ech_offered: u64,
    #[prost(btree_map = "string, uint64", tag = "22")]
    pub handshakes: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "23")]
    pub sni_mismatch: u64,
    /// A gauge: connections in their pre-forwarding reads now.
    #[prost(uint64, tag = "24")]
    pub pending: u64,
    #[prost(uint64, tag = "25")]
    pub geoip_unknown: u64,
    #[prost(uint64, tag = "26")]
    pub transparent_fallback: u64,
    #[prost(uint64, tag = "27")]
    pub silent_client_matched: u64,
    /// A gauge, not a counter: connections a live transfer could park
    /// now, in a forwarding loop over two plain sockets and not draining
    /// (Story 12.16), the upgrade preview's eligible count. Read from the
    /// worker's tracker, not its counters.
    #[prost(uint64, tag = "28")]
    pub transfer_eligible: u64,
    /// A gauge: the receive buffer in force on the stream's UDP slot
    /// sockets in the reporting process, the least of them, in bytes as
    /// the kernel reports it; 0 when it holds none.
    #[prost(uint64, tag = "29")]
    pub udp_slot_rcvbuf_bytes: u64,
}

/// One (stream, backend)'s counters, the connect latency histogram
/// included.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamLinkCountersEntry {
    #[prost(string, tag = "1")]
    pub stream_id: String,
    #[prost(string, tag = "2")]
    pub backend_id: String,
    /// A gauge: open connections now.
    #[prost(uint64, tag = "3")]
    pub active: u64,
    #[prost(uint64, tag = "4")]
    pub connects: u64,
    #[prost(btree_map = "string, uint64", tag = "5")]
    pub connect_failures: std::collections::BTreeMap<String, u64>,
    /// Cumulative observations at or below each histogram bound, in the
    /// order of the bounds.
    #[prost(uint64, repeated, tag = "6")]
    pub latency_le: Vec<u64>,
    /// Every observation, `+Inf` included.
    #[prost(uint64, tag = "7")]
    pub latency_count: u64,
    /// The sum of the observations, in nanoseconds.
    #[prost(uint64, tag = "8")]
    pub latency_sum_ns: u64,
    #[prost(btree_map = "string, uint64", tag = "9")]
    pub upstream_tls_failures: std::collections::BTreeMap<String, u64>,
    #[prost(uint64, tag = "10")]
    pub bytes_upload: u64,
    #[prost(uint64, tag = "11")]
    pub bytes_download: u64,
}

/// One backend's counters.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamBackendCountersEntry {
    #[prost(string, tag = "1")]
    pub backend_id: String,
    #[prost(uint64, tag = "2")]
    pub dns_failures: u64,
    #[prost(uint64, tag = "3")]
    pub dns_local_excluded: u64,
}

/// One rule's counters.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamRuleCountersEntry {
    #[prost(string, tag = "1")]
    pub stream_id: String,
    #[prost(string, tag = "2")]
    pub rule: String,
    #[prost(uint64, tag = "3")]
    pub matched: u64,
}

/// One generic counter delta in a [`MetricsReport`]. `labels` is
/// an ordered list of label values matching the registration order
/// the supervisor uses when it declared the counter. `value` is
/// the cumulative count on the worker (not a delta) - the
/// supervisor reconciles by replacing the per-worker snapshot and
/// re-summing on every scrape.
#[derive(Clone, PartialEq, prost::Message)]
pub struct GenericCounterEntry {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, repeated, tag = "2")]
    pub labels: Vec<String>,
    #[prost(uint64, tag = "3")]
    pub value: u64,
}

impl MetricsReport {
    pub fn new(worker_id: u32, total_requests: u64, active_connections: u64) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            worker_id,
            total_requests,
            active_connections,
            timestamp_ms,
            cache_hits: 0,
            cache_misses: 0,
            ban_entries: Vec::new(),
            ewma_entries: Vec::new(),
            backend_conn_entries: Vec::new(),
            request_entries: Vec::new(),
            waf_entries: Vec::new(),
            generic_counters: Vec::new(),
            capture_rules_active: 0,
            capture_inflight_bytes: 0,
            waf_body_scan_inflight_bytes: 0,
            stream_counters: None,
            request_latency: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Envelope: top-level wire frame for the pipelined RPC channel.
//
// A duplex stream interleaves `Command` and `Response` messages originating
// from either endpoint. Because `Command` and `Response` share the same
// leading prost tags at the byte level, we cannot distinguish them without
// a discriminator. `Envelope` provides one. All pipelined traffic uses
// `Envelope` as the framed message; legacy `CommandChannel` users that
// send bare `Command`/`Response` are not compatible with `RpcEndpoint`
// and vice versa.
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
pub struct Envelope {
    #[prost(oneof = "envelope::Kind", tags = "1, 2")]
    pub kind: ::core::option::Option<envelope::Kind>,
}

pub mod envelope {
    use super::{Command, Response};

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Kind {
        #[prost(message, tag = "1")]
        Command(Command),
        #[prost(message, tag = "2")]
        Response(Response),
    }
}

impl Envelope {
    pub fn command(cmd: Command) -> Self {
        Self {
            kind: Some(envelope::Kind::Command(cmd)),
        }
    }

    pub fn response(resp: Response) -> Self {
        Self {
            kind: Some(envelope::Kind::Response(resp)),
        }
    }
}

// ---------------------------------------------------------------------------
// RPC payload message types (CommandType 6+, used with `command::Payload`).
// See docs/architecture/worker-shared-state.md § 4.2.
// ---------------------------------------------------------------------------

/// Worker -> supervisor: query the authoritative rate-limit bucket.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitQuery {
    /// Composite key: `{route_id}:{ip}` or route-scoped identifier.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Number of tokens the worker wants to consume.
    #[prost(uint32, tag = "2")]
    pub cost: u32,
}

/// Single key/consumed pair for a batched rate-limit delta push.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(uint32, tag = "2")]
    pub consumed: u32,
}

/// Worker -> supervisor: push accumulated consumption since last sync.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitDelta {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<RateLimitEntry>,
}

/// Worker -> supervisor: look up a cached forward-auth verdict.
#[derive(Clone, PartialEq, prost::Message)]
pub struct VerdictLookup {
    #[prost(string, tag = "1")]
    pub route_id: String,
    #[prost(string, tag = "2")]
    pub cookie: String,
}

/// Worker -> supervisor: cache a freshly computed verdict.
#[derive(Clone, PartialEq, prost::Message)]
pub struct VerdictPush {
    #[prost(string, tag = "1")]
    pub route_id: String,
    #[prost(string, tag = "2")]
    pub cookie: String,
    /// Encoded as `Verdict` enum.
    #[prost(int32, tag = "3")]
    pub verdict: i32,
    #[prost(uint64, tag = "4")]
    pub ttl_ms: u64,
    /// Forward-auth response headers captured from the upstream auth
    /// service (Remote-User, Remote-Groups, etc.). Stored alongside the
    /// verdict so a subsequent lookup can inject them without a fresh
    /// auth round trip.
    #[prost(message, repeated, tag = "5")]
    pub response_headers: Vec<ForwardAuthHeader>,
}

/// Single header pair propagated from a cached forward-auth verdict.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ForwardAuthHeader {
    #[prost(string, tag = "1")]
    pub name: String,
    /// The value's bytes as the auth service sent them. Not a string: a
    /// header value may hold obs-text (RFC 9110 section 5.5), such as a
    /// UTF-8 display name.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// Worker -> supervisor: ask whether a request should be admitted.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BreakerQuery {
    #[prost(string, tag = "1")]
    pub route_id: String,
    #[prost(string, tag = "2")]
    pub backend: String,
}

/// Worker -> supervisor: report request outcome to drive breaker state.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BreakerReport {
    #[prost(string, tag = "1")]
    pub route_id: String,
    #[prost(string, tag = "2")]
    pub backend: String,
    #[prost(bool, tag = "3")]
    pub success: bool,
    /// True if this report is for a request admitted via `AllowProbe`.
    /// On `success == true`, supervisor transitions HalfOpen -> Closed.
    #[prost(bool, tag = "4")]
    pub was_probe: bool,
}

/// Supervisor -> worker: prepare a new ProxyConfig generation.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ConfigReloadPrepare {
    #[prost(uint64, tag = "1")]
    pub generation: u64,
}

/// Supervisor -> worker: commit the prepared generation via ArcSwap.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ConfigReloadCommit {
    #[prost(uint64, tag = "1")]
    pub generation: u64,
}

/// Supervisor -> worker: discard the prepared generation if it matches.
///
/// Sent when the coordinator gives up on a reload after a peer worker
/// failed Prepare; the receiving worker drops its pending slot so the
/// orphan `Arc<ProxyConfig>` isn't pinned until the next reload
/// (audit M-7).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ConfigReloadAbort {
    #[prost(uint64, tag = "1")]
    pub generation: u64,
}

/// Supervisor -> worker: what to hand over or drop before the
/// supervisor clears stored telemetry.
///
/// A worker batches its access-log rows and holds its SLA minutes in
/// memory until a flush. Cleared only on the supervisor, those rows and
/// minutes land after the clear and bring back what it removed, so the
/// supervisor asks every worker first and clears the store after.
#[derive(Clone, PartialEq, prost::Message)]
pub struct TelemetryClear {
    /// Flush the access-log writer, so its queued rows land before the
    /// supervisor's delete rather than after it.
    #[prost(bool, tag = "1")]
    pub access_logs: bool,
    /// Drop the unflushed SLA minutes of this route; empty for none.
    #[prost(string, tag = "2")]
    pub sla_route_id: ::prost::alloc::string::String,
    /// Drop the unflushed SLA minutes of this stream; empty for none.
    #[prost(string, tag = "3")]
    pub sla_stream_id: ::prost::alloc::string::String,
}

/// Supervisor -> worker: part `index` of the `total` parts of one IP
/// blocklist, list `list_id`.
///
/// A list of a million addresses does not fit one frame of the legacy
/// channel ([`crate::channel::MAX_MESSAGE_SIZE`]), so the supervisor
/// sends it in parts, in order, and the worker installs the list when
/// the last part of one `list_id` arrives. Addresses travel packed:
/// `ipv4` holds 4 bytes per address and `ipv6` 16, network order.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BlocklistChunk {
    /// Which list this part belongs to; a new list restarts the count.
    #[prost(uint64, tag = "1")]
    pub list_id: u64,
    /// This part's place, from 0.
    #[prost(uint32, tag = "2")]
    pub index: u32,
    /// How many parts the list has, at least one.
    #[prost(uint32, tag = "3")]
    pub total: u32,
    /// IPv4 addresses, 4 bytes each.
    #[prost(bytes = "vec", tag = "4")]
    pub ipv4: ::prost::alloc::vec::Vec<u8>,
    /// IPv6 addresses, 16 bytes each.
    #[prost(bytes = "vec", tag = "5")]
    pub ipv6: ::prost::alloc::vec::Vec<u8>,
}

// ---------------------------------------------------------------------------
// RPC response payload types (used with `response::Payload`).
// ---------------------------------------------------------------------------

/// Supervisor -> worker: result of a `VerdictLookup`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct VerdictResult {
    /// True if the cache held a non-expired entry for the (route, cookie).
    #[prost(bool, tag = "1")]
    pub found: bool,
    /// Encoded as `Verdict` enum. Meaningful only when `found == true`.
    #[prost(int32, tag = "2")]
    pub verdict: i32,
    /// Remaining TTL in milliseconds (informative).
    #[prost(uint64, tag = "3")]
    pub ttl_ms: u64,
    /// Headers the worker injects on an Allow hit. Empty on miss / Deny.
    #[prost(message, repeated, tag = "4")]
    pub response_headers: Vec<ForwardAuthHeader>,
}

/// Supervisor -> worker: result of a `BreakerQuery`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BreakerResult {
    /// Encoded as `BreakerDecision` enum.
    #[prost(int32, tag = "1")]
    pub decision: i32,
}

/// Supervisor -> worker: result of a `RateLimitQuery`. Worker uses this
/// to overwrite its local view of the bucket.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitResult {
    #[prost(bool, tag = "1")]
    pub allowed: bool,
    /// Tokens remaining in the authoritative bucket.
    #[prost(uint32, tag = "2")]
    pub remaining: u32,
}

/// One authoritative-bucket snapshot entry returned by
/// [`RateLimitDeltaResult`]. Pairs by `key` with the `RateLimitDelta`
/// request; absent keys default to the initial capacity client-side.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitSnapshot {
    #[prost(string, tag = "1")]
    pub key: String,
    /// Tokens remaining in the authoritative bucket after applying the
    /// worker's pushed delta. Meaningless when `untracked` is set.
    #[prost(uint32, tag = "2")]
    pub remaining: u32,
    /// The supervisor keeps no authoritative bucket for this key: the
    /// route is gone, carries no rate limit, or resolves to a limit
    /// other than the one the key was built for (a reload in flight).
    /// The worker drops its local bucket rather than refreshing it, so
    /// "no limit" can never read as "0 tokens left". A separate field
    /// rather than a sentinel `remaining` so a reader that predates it
    /// decodes the snapshot unchanged.
    #[prost(bool, tag = "3")]
    pub untracked: bool,
}

/// Supervisor -> worker: batched authoritative snapshots in reply to a
/// `RateLimitDelta` push. Worker matches each entry by `key` and calls
/// `LocalBucket::refresh(remaining)`, or drops the bucket when the entry
/// is `untracked`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RateLimitDeltaResult {
    #[prost(message, repeated, tag = "1")]
    pub snapshots: Vec<RateLimitSnapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_command_new() {
        let cmd = Command::new(CommandType::ConfigReload, 42);
        assert_eq!(cmd.typed_command(), CommandType::ConfigReload);
        assert_eq!(cmd.sequence, 42);
        assert!(cmd.timestamp_ms > 0);
    }

    /// Every command type with the number it travels as, typed out on
    /// purpose: this is the pin. A number that moves, or a retired one
    /// given to a new variant, fails here rather than between a
    /// supervisor and a worker of two releases.
    const WIRE_NUMBERS: &[(CommandType, i32)] = &[
        (CommandType::Unspecified, 0),
        (CommandType::ConfigReload, 1),
        (CommandType::Heartbeat, 2),
        (CommandType::Shutdown, 3),
        (CommandType::MetricsRequest, 4),
        (CommandType::BanIp, 5),
        (CommandType::RateLimitQuery, 6),
        (CommandType::RateLimitDelta, 7),
        (CommandType::VerdictLookup, 8),
        (CommandType::VerdictPush, 9),
        (CommandType::BreakerQuery, 10),
        (CommandType::BreakerReport, 11),
        (CommandType::ConfigReloadPrepare, 12),
        (CommandType::ConfigReloadCommit, 13),
        (CommandType::ConfigReloadAbort, 14),
        (CommandType::UnbanIp, 15),
        (CommandType::TelemetryClear, 17),
        (CommandType::BlocklistChunk, 18),
    ];

    #[test]
    fn every_command_type_keeps_its_wire_number() {
        for &(command_type, number) in WIRE_NUMBERS {
            assert_eq!(command_type as i32, number, "{command_type:?} moved");
            assert_eq!(CommandType::from_i32(number), command_type);
        }
        let decoded: std::collections::HashSet<i32> = (1..=i32::from(u8::MAX))
            .filter(|&number| CommandType::from_i32(number) != CommandType::Unspecified)
            .collect();
        let pinned: std::collections::HashSet<i32> = WIRE_NUMBERS
            .iter()
            .map(|&(_, number)| number)
            .filter(|&number| number != 0)
            .collect();
        assert_eq!(decoded, pinned, "a number decodes that is not pinned here");
    }

    #[test]
    fn a_retired_command_type_number_decodes_to_no_command() {
        for &(number, meaning) in RETIRED_COMMAND_TYPES {
            assert_eq!(
                CommandType::from_i32(number),
                CommandType::Unspecified,
                "{number} was retired ({meaning})"
            );
            assert!(
                WIRE_NUMBERS.iter().all(|&(_, pinned)| pinned != number),
                "{number} was retired ({meaning}) and is given again"
            );
        }
    }

    #[test]
    fn test_response_ok() {
        let resp = Response::ok(1);
        assert_eq!(resp.typed_status(), ResponseStatus::Ok);
        assert_eq!(resp.sequence, 1);
        assert!(resp.message.is_empty());
    }

    #[test]
    fn test_response_error() {
        let resp = Response::error(5, "config load failed");
        assert_eq!(resp.typed_status(), ResponseStatus::Error);
        assert_eq!(resp.sequence, 5);
        assert_eq!(resp.message, "config load failed");
    }

    #[test]
    fn test_response_processing() {
        let resp = Response::processing(3, "draining connections");
        assert_eq!(resp.typed_status(), ResponseStatus::Processing);
    }

    #[test]
    fn test_response_status_roundtrip() {
        for rs in [
            ResponseStatus::Unspecified,
            ResponseStatus::Ok,
            ResponseStatus::Error,
            ResponseStatus::Processing,
        ] {
            assert_eq!(ResponseStatus::from_i32(rs as i32), rs);
        }
    }

    #[test]
    fn test_command_prost_encode_decode() {
        use prost::Message;

        let cmd = Command::new(CommandType::Heartbeat, 99);
        let encoded = cmd.encode_to_vec();
        let decoded = Command::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn test_ban_ip_command() {
        use prost::Message;

        let cmd = Command::ban_ip(42, "192.168.1.100", 3600, 3);
        assert_eq!(cmd.typed_command(), CommandType::BanIp);
        assert_eq!(cmd.sequence, 42);
        assert_eq!(cmd.ban_ip, "192.168.1.100");
        assert_eq!(cmd.ban_duration_s, 3600);
        assert_eq!(cmd.ban_reason, 3);
        assert!(cmd.timestamp_ms > 0);

        // Verify protobuf roundtrip
        let encoded = cmd.encode_to_vec();
        let decoded = Command::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn test_unban_ip_command() {
        use prost::Message;

        let cmd = Command::unban_ip(7, "192.0.2.10");
        assert_eq!(cmd.typed_command(), CommandType::UnbanIp);
        assert_eq!(cmd.ban_ip, "192.0.2.10");
        let decoded = Command::decode(&cmd.encode_to_vec()[..]).expect("decode failed");
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn test_metrics_report_prost_encode_decode() {
        use prost::Message;

        let report = MetricsReport {
            worker_id: 1,
            total_requests: 5000,
            active_connections: 42,
            timestamp_ms: 1234567890,
            cache_hits: 3000,
            cache_misses: 2000,
            ban_entries: vec![BanReportEntry {
                ip: "192.168.1.100".into(),
                remaining_seconds: 300,
                ban_duration_seconds: 600,
                reason: 1,
            }],
            ewma_entries: vec![
                EwmaReportEntry {
                    backend_address: "10.0.0.1:8080".into(),
                    score_us: 1500.5,
                },
                EwmaReportEntry {
                    backend_address: "10.0.0.2:8080".into(),
                    score_us: 2300.0,
                },
            ],
            backend_conn_entries: Vec::new(),
            request_entries: Vec::new(),
            waf_entries: Vec::new(),
            generic_counters: Vec::new(),
            capture_rules_active: 3,
            capture_inflight_bytes: 4096,
            waf_body_scan_inflight_bytes: 8192,
            stream_counters: None,
            request_latency: Some(Box::new(RequestLatencyReport {
                routes: vec![RequestLatencyEntry {
                    route_id: "route-a".into(),
                    cumulative_counts: vec![1, 3, 3, 4],
                    sum_seconds: 0.125,
                    count: 5,
                }],
            })),
        };
        let encoded = report.encode_to_vec();
        let decoded = MetricsReport::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, report);
        assert_eq!(decoded.ban_entries.len(), 1);
        assert_eq!(decoded.ewma_entries.len(), 2);
        assert_eq!(decoded.cache_hits, 3000);
        assert_eq!(decoded.capture_rules_active, 3);
        assert_eq!(decoded.capture_inflight_bytes, 4096);
        assert_eq!(decoded.waf_body_scan_inflight_bytes, 8192);
        let latency = decoded.request_latency.as_deref().expect("latency");
        assert_eq!(latency.routes[0].cumulative_counts, [1, 3, 3, 4]);
    }

    /// Every map and list of the stream counters non-empty, each value
    /// distinct, so a field the codec dropped or swapped shows.
    fn stream_counters_fixture() -> StreamCountersReport {
        let words = |base: u64| -> std::collections::BTreeMap<String, u64> {
            [
                ("first".to_string(), base),
                ("second".to_string(), base + 1),
            ]
            .into()
        };
        StreamCountersReport {
            streams: vec![StreamCountersEntry {
                stream_id: "s1".into(),
                active: 1,
                accepted: 2,
                ended: words(3),
                refused: words(5),
                bytes_upload: 7,
                bytes_download: 8,
                connect_attempts: 9,
                retries: 10,
                breaker_denied: 11,
                proxy_header: words(12),
                local_destination_refused: 14,
                source_family_mismatch: 15,
                source_bind_failed: 16,
                datagrams_upload: 17,
                datagrams_download: 18,
                dropped: words(19),
                ceiling_reached: 21,
                clienthello: words(22),
                no_sni_matched: 24,
                ech_offered: 25,
                handshakes: words(26),
                sni_mismatch: 28,
                pending: 29,
                geoip_unknown: 30,
                transparent_fallback: 47,
                silent_client_matched: 48,
                transfer_eligible: 49,
                udp_slot_rcvbuf_bytes: 50,
            }],
            links: vec![StreamLinkCountersEntry {
                stream_id: "s1".into(),
                backend_id: "b1".into(),
                active: 31,
                connects: 32,
                connect_failures: words(33),
                latency_le: vec![35, 36, 37],
                latency_count: 38,
                latency_sum_ns: 39,
                upstream_tls_failures: words(40),
                bytes_upload: 42,
                bytes_download: 43,
            }],
            backends: vec![StreamBackendCountersEntry {
                backend_id: "b1".into(),
                dns_failures: 44,
                dns_local_excluded: 45,
            }],
            rules: vec![StreamRuleCountersEntry {
                stream_id: "s1".into(),
                rule: "r1".into(),
                matched: 46,
            }],
        }
    }

    #[test]
    fn stream_counters_round_trip_in_a_metrics_report() {
        use prost::Message;

        let mut report = MetricsReport::new(3, 0, 0);
        report.stream_counters = Some(Box::new(stream_counters_fixture()));
        let decoded = MetricsReport::decode(&report.encode_to_vec()[..]).expect("a report decodes");
        assert_eq!(decoded, report);
    }

    #[test]
    fn a_report_without_stream_counters_reads_as_none() {
        use prost::Message;

        let report = MetricsReport::new(3, 0, 0);
        let decoded = MetricsReport::decode(&report.encode_to_vec()[..]).expect("a report decodes");
        assert_eq!(decoded.stream_counters, None);
    }

    #[test]
    fn test_response_prost_encode_decode() {
        use prost::Message;

        let resp = Response::error(7, "test error");
        let encoded = resp.encode_to_vec();
        let decoded = Response::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn test_command_type_rpc_variants_roundtrip() {
        for ct in [
            CommandType::RateLimitQuery,
            CommandType::RateLimitDelta,
            CommandType::VerdictLookup,
            CommandType::VerdictPush,
            CommandType::BreakerQuery,
            CommandType::BreakerReport,
            CommandType::ConfigReloadPrepare,
            CommandType::ConfigReloadCommit,
            CommandType::ConfigReloadAbort,
            CommandType::TelemetryClear,
        ] {
            assert_eq!(CommandType::from_i32(ct as i32), ct);
        }
    }

    #[test]
    fn test_verdict_enum_roundtrip() {
        for v in [Verdict::Unspecified, Verdict::Allow, Verdict::Deny] {
            assert_eq!(Verdict::from_i32(v as i32), v);
        }
    }

    #[test]
    fn test_breaker_decision_enum_roundtrip() {
        for d in [
            BreakerDecision::Unspecified,
            BreakerDecision::Allow,
            BreakerDecision::Deny,
            BreakerDecision::AllowProbe,
        ] {
            assert_eq!(BreakerDecision::from_i32(d as i32), d);
        }
    }

    #[test]
    fn test_rate_limit_query_roundtrip() {
        use prost::Message;

        let cmd = Command::rpc(
            42,
            CommandType::RateLimitQuery,
            command::Payload::RateLimitQuery(RateLimitQuery {
                key: "route-1:10.0.0.1".into(),
                cost: 3,
            }),
        );
        let encoded = cmd.encode_to_vec();
        let decoded = Command::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, cmd);
        assert_eq!(decoded.typed_command(), CommandType::RateLimitQuery);
        match decoded.payload {
            Some(command::Payload::RateLimitQuery(q)) => {
                assert_eq!(q.key, "route-1:10.0.0.1");
                assert_eq!(q.cost, 3);
            }
            _ => panic!("expected RateLimitQuery payload"),
        }
    }

    #[test]
    fn test_rate_limit_delta_roundtrip() {
        use prost::Message;

        let cmd = Command::rpc(
            7,
            CommandType::RateLimitDelta,
            command::Payload::RateLimitDelta(RateLimitDelta {
                entries: vec![
                    RateLimitEntry {
                        key: "k1".into(),
                        consumed: 5,
                    },
                    RateLimitEntry {
                        key: "k2".into(),
                        consumed: 1,
                    },
                ],
            }),
        );
        let encoded = cmd.encode_to_vec();
        let decoded = Command::decode(&encoded[..]).expect("decode failed");
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn test_verdict_lookup_and_push_roundtrip() {
        use prost::Message;

        let lookup = Command::rpc(
            1,
            CommandType::VerdictLookup,
            command::Payload::VerdictLookup(VerdictLookup {
                route_id: "r".into(),
                cookie: "c".into(),
            }),
        );
        let roundtrip = Command::decode(&lookup.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, lookup);

        let push = Command::rpc(
            2,
            CommandType::VerdictPush,
            command::Payload::VerdictPush(VerdictPush {
                route_id: "r".into(),
                cookie: "c".into(),
                verdict: Verdict::Allow as i32,
                ttl_ms: 60_000,
                response_headers: vec![ForwardAuthHeader {
                    name: "Remote-User".into(),
                    value: "alice".into(),
                }],
            }),
        );
        let roundtrip = Command::decode(&push.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, push);
    }

    #[test]
    fn test_breaker_query_and_report_roundtrip() {
        use prost::Message;

        let q = Command::rpc(
            1,
            CommandType::BreakerQuery,
            command::Payload::BreakerQuery(BreakerQuery {
                route_id: "r".into(),
                backend: "10.0.0.1:8080".into(),
            }),
        );
        assert_eq!(Command::decode(&q.encode_to_vec()[..]).unwrap(), q);

        let r = Command::rpc(
            2,
            CommandType::BreakerReport,
            command::Payload::BreakerReport(BreakerReport {
                route_id: "r".into(),
                backend: "10.0.0.1:8080".into(),
                success: true,
                was_probe: true,
            }),
        );
        assert_eq!(Command::decode(&r.encode_to_vec()[..]).unwrap(), r);
    }

    #[test]
    fn test_config_reload_prepare_commit_roundtrip() {
        use prost::Message;

        let p = Command::rpc(
            10,
            CommandType::ConfigReloadPrepare,
            command::Payload::ConfigReloadPrepare(ConfigReloadPrepare { generation: 42 }),
        );
        assert_eq!(Command::decode(&p.encode_to_vec()[..]).unwrap(), p);

        let c = Command::rpc(
            11,
            CommandType::ConfigReloadCommit,
            command::Payload::ConfigReloadCommit(ConfigReloadCommit { generation: 42 }),
        );
        assert_eq!(Command::decode(&c.encode_to_vec()[..]).unwrap(), c);
    }

    #[test]
    fn test_telemetry_clear_roundtrip() {
        use prost::Message;

        let clear = Command::rpc(
            12,
            CommandType::TelemetryClear,
            command::Payload::TelemetryClear(TelemetryClear {
                access_logs: true,
                sla_route_id: "route-1".into(),
                sla_stream_id: String::new(),
            }),
        );
        let decoded = Command::decode(&clear.encode_to_vec()[..]).unwrap();
        assert_eq!(decoded, clear);
        assert_eq!(decoded.typed_command(), CommandType::TelemetryClear);
    }

    #[test]
    fn test_response_with_verdict_result_roundtrip() {
        use prost::Message;

        let resp = Response::ok_with(
            7,
            response::Payload::VerdictResult(VerdictResult {
                found: true,
                verdict: Verdict::Deny as i32,
                ttl_ms: 30_000,
                response_headers: Vec::new(),
            }),
        );
        let roundtrip = Response::decode(&resp.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, resp);
        match roundtrip.payload {
            Some(response::Payload::VerdictResult(v)) => {
                assert!(v.found);
                assert_eq!(Verdict::from_i32(v.verdict), Verdict::Deny);
            }
            _ => panic!("expected VerdictResult payload"),
        }
    }

    #[test]
    fn test_response_with_breaker_result_roundtrip() {
        use prost::Message;

        let resp = Response::ok_with(
            8,
            response::Payload::BreakerResult(BreakerResult {
                decision: BreakerDecision::AllowProbe as i32,
            }),
        );
        let roundtrip = Response::decode(&resp.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, resp);
    }

    #[test]
    fn test_response_with_rate_limit_result_roundtrip() {
        use prost::Message;

        let resp = Response::ok_with(
            9,
            response::Payload::RateLimitResult(RateLimitResult {
                allowed: true,
                remaining: 17,
            }),
        );
        let roundtrip = Response::decode(&resp.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, resp);
    }

    #[test]
    fn test_response_with_rate_limit_delta_result_roundtrip() {
        use prost::Message;

        let resp = Response::ok_with(
            10,
            response::Payload::RateLimitDeltaResult(RateLimitDeltaResult {
                snapshots: vec![
                    RateLimitSnapshot {
                        key: "r1:1.2.3.4".into(),
                        remaining: 42,
                        untracked: false,
                    },
                    RateLimitSnapshot {
                        key: "r1:5.6.7.8".into(),
                        remaining: 0,
                        untracked: false,
                    },
                    RateLimitSnapshot {
                        key: "r2:5.6.7.8".into(),
                        remaining: 0,
                        untracked: true,
                    },
                ],
            }),
        );
        let roundtrip = Response::decode(&resp.encode_to_vec()[..]).unwrap();
        assert_eq!(roundtrip, resp);
    }

    #[test]
    fn test_rate_limit_snapshot_untracked_is_additive() {
        use prost::Message;

        // A snapshot encoded before the field existed decodes it as
        // `false`, so such a reply keeps meaning "refresh to `remaining`".
        #[derive(Clone, PartialEq, prost::Message)]
        struct SnapshotWithoutUntracked {
            #[prost(string, tag = "1")]
            key: String,
            #[prost(uint32, tag = "2")]
            remaining: u32,
        }
        let old = SnapshotWithoutUntracked {
            key: "r|-|5:20|10.0.0.1".into(),
            remaining: 4,
        };
        let decoded = RateLimitSnapshot::decode(&old.encode_to_vec()[..]).unwrap();
        assert_eq!(decoded.key, old.key);
        assert_eq!(decoded.remaining, 4);
        assert!(!decoded.untracked);

        // And a reader that predates the field still gets key + remaining.
        let new = RateLimitSnapshot {
            key: "r|-|5:20|10.0.0.1".into(),
            remaining: 0,
            untracked: true,
        };
        let seen_by_old = SnapshotWithoutUntracked::decode(&new.encode_to_vec()[..]).unwrap();
        assert_eq!(seen_by_old.key, new.key);
        assert_eq!(seen_by_old.remaining, 0);
    }

    #[test]
    fn test_legacy_command_decodes_into_extended_schema() {
        // An old encoder (pre-RPC) never sets the oneof; make sure we
        // can still decode such a payload as the extended Command.
        use prost::Message;

        // Manually build "legacy" wire bytes by encoding a Command with
        // payload=None (no oneof field serialized by prost).
        let legacy = Command {
            command_type: CommandType::Heartbeat as i32,
            sequence: 1,
            timestamp_ms: 123,
            ban_ip: String::new(),
            ban_duration_s: 0,
            ban_reason: 0,
            payload: None,
        };
        let bytes = legacy.encode_to_vec();
        let decoded = Command::decode(&bytes[..]).expect("decode");
        assert_eq!(decoded.typed_command(), CommandType::Heartbeat);
        assert!(decoded.payload.is_none());
    }
}
