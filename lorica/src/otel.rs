//! OpenTelemetry tracing integration.
//!
//! This module has two layers:
//!
//! 1. **Wire-format helpers** (always compiled): parse and build W3C
//!    `traceparent` / `tracestate` headers. These run on every request
//!    regardless of the `otel` feature so Lorica always forwards an
//!    existing trace context untouched. The overhead of parsing a
//!    well-formed traceparent is ~50 ns (one split + two hex decodes).
//!
//! 2. **Exporter + span creation** (feature-gated behind `otel`): build
//!    the OTLP exporter, install the global tracer provider, create
//!    spans per request, and flush on shutdown. Stub no-ops when the
//!    feature is disabled so call sites do not need their own `#[cfg]`
//!    guards.
//!
//! The init / shutdown lifecycle is driven from `main.rs` with values
//! from `GlobalSettings.otlp_*`. A config reload that changes the
//! endpoint / protocol / service name / sampling ratio triggers a
//! `shutdown()` + `init()` cycle so the new settings take effect.

// ---- Wire-format helpers (always compiled) ----

/// Parsed W3C `traceparent` header, as defined by the Trace Context
/// Level 2 spec (2021). We only accept version `00`, the only version
/// defined to date.
///
/// Version 00 layout:
///   `00-{trace_id:32 hex}-{parent_id:16 hex}-{flags:2 hex}`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    /// 128-bit trace identifier, lower-case hex, 32 chars. Non-zero.
    pub trace_id: String,
    /// 64-bit parent-span identifier, lower-case hex, 16 chars. Non-zero.
    pub parent_id: String,
    /// 8-bit trace flags. Bit 0 is the sampled flag; other bits are reserved.
    pub flags: u8,
}

impl TraceParent {
    /// Parse a `traceparent` header value. Returns `None` for any
    /// malformed input so the caller can fall back to generating a
    /// fresh trace without propagating client-injected garbage.
    ///
    /// Spec reference: https://www.w3.org/TR/trace-context/#traceparent-header
    pub fn parse(header: &str) -> Option<Self> {
        let header = header.trim();
        let parts: Vec<&str> = header.split('-').collect();
        if parts.len() != 4 {
            return None;
        }
        let version = parts[0];
        let trace_id = parts[1];
        let parent_id = parts[2];
        let flags = parts[3];

        if version != "00" {
            // Future versions MAY have more fields after the four we know;
            // but v00 is the only one defined and we reject unknown
            // versions rather than silently mistreating them.
            return None;
        }
        if trace_id.len() != 32 || !trace_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if parent_id.len() != 16 || !parent_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if flags.len() != 2 || !flags.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        // Reject all-zero trace_id / parent_id (reserved per spec).
        if trace_id.bytes().all(|b| b == b'0') || parent_id.bytes().all(|b| b == b'0') {
            return None;
        }

        let flags_u8 = u8::from_str_radix(flags, 16).ok()?;
        Some(Self {
            trace_id: trace_id.to_ascii_lowercase(),
            parent_id: parent_id.to_ascii_lowercase(),
            flags: flags_u8,
        })
    }

    /// Is this trace sampled (bit 0 of flags)?
    pub fn is_sampled(&self) -> bool {
        self.flags & 0x01 != 0
    }

    /// Render back to the wire format (version `00`).
    pub fn to_header_value(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.parent_id, self.flags)
    }

    /// Derive a new traceparent that shares the same trace_id but
    /// rolls a new parent_id. Use on the egress side (upstream) so
    /// the backend sees Lorica as its parent in the trace tree.
    ///
    /// The new parent_id is the first 16 hex chars of a SHA-256 of
    /// `{trace_id}{seed}`. Deterministic so two workers observing the
    /// same request produce the same id, keeping the trace tree
    /// well-formed under multi-worker fan-out (WPAR). `seed` is
    /// typically the request_id.
    pub fn child(&self, seed: &str) -> Self {
        // SipHash via DefaultHasher would be stable for the life of
        // the process but not stable across processes - we need
        // cross-process determinism so workers agree on the parent-span
        // id. FNV-1a 64 is the cheapest hash that meets that bar.
        let mixed = fnv1a_64(format!("{}{}", self.trace_id, seed).as_bytes());
        let parent_id = format!("{mixed:016x}");
        Self {
            trace_id: self.trace_id.clone(),
            parent_id,
            flags: self.flags,
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Build a brand-new traceparent rooted on a request_id. Used when the
/// client did not send a `traceparent`, so Lorica becomes the trace
/// origin. The trace_id is a deterministic 128-bit hash of the
/// request_id (double FNV on both halves, using different seeds so the
/// two halves are independent).
///
/// Default `flags = 0x01` (sampled). The actual sampling decision lives
/// in the OTel SDK sampler when the feature is enabled; this header is
/// forwarded to the backend regardless so an in-backend agent can still
/// reconstruct the trace even when Lorica itself is not exporting.
pub fn traceparent_from_request_id(request_id: &str) -> TraceParent {
    // Two independent FNV-1a hashes seeded differently. `_HI` uses the
    // request_id prefixed with 0x00, `_LO` with 0xff: cheap seed
    // diversification so the two 64-bit halves do not correlate.
    let mut hi_input = Vec::with_capacity(request_id.len() + 1);
    hi_input.push(0x00);
    hi_input.extend_from_slice(request_id.as_bytes());
    let hi = fnv1a_64(&hi_input);

    let mut lo_input = Vec::with_capacity(request_id.len() + 1);
    lo_input.push(0xff);
    lo_input.extend_from_slice(request_id.as_bytes());
    let lo = fnv1a_64(&lo_input);

    // Guard against the rare all-zero output (reserved by spec). A
    // single bit flip keeps determinism without a collision risk that
    // matters in practice.
    let trace_hi = if hi == 0 { 1 } else { hi };
    let trace_lo = if lo == 0 { 1 } else { lo };
    let trace_id = format!("{trace_hi:016x}{trace_lo:016x}");

    // Parent-span id from a third hash so a client that sent just a
    // request_id does not get a trace_id whose low 64 bits equal the
    // parent_id (which would be a cosmetic oddity).
    let mut span_input = Vec::with_capacity(request_id.len() + 1);
    span_input.push(0x7f);
    span_input.extend_from_slice(request_id.as_bytes());
    let span_raw = fnv1a_64(&span_input);
    let parent_raw = if span_raw == 0 { 1 } else { span_raw };
    let parent_id = format!("{parent_raw:016x}");

    TraceParent {
        trace_id,
        parent_id,
        flags: 0x01,
    }
}

// ---- OTLP lifecycle (feature-gated) ----

/// OTLP transport protocol selector.
///
/// Mirrors the three wire formats the OpenTelemetry collector accepts.
/// `HttpProto` is the interop default (Tempo, Jaeger v2, Datadog agent
/// all accept it). `Grpc` is preferred for high-volume deployments.
/// `HttpJson` is useful for quick debugging with tools like `curl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpProtocol {
    Grpc,
    HttpProto,
    HttpJson,
}

impl OtlpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            OtlpProtocol::Grpc => "grpc",
            OtlpProtocol::HttpProto => "http-proto",
            OtlpProtocol::HttpJson => "http-json",
        }
    }

    /// Parse the stored-config string back to an enum. Returns
    /// `HttpProto` for any unrecognised value to match API validation,
    /// which rejects invalid protocols at write time.
    pub fn from_settings(value: &str) -> Self {
        match value {
            "grpc" => OtlpProtocol::Grpc,
            "http-json" => OtlpProtocol::HttpJson,
            _ => OtlpProtocol::HttpProto,
        }
    }
}

/// Runtime configuration for the OTLP exporter, derived from
/// `GlobalSettings` at startup and frozen for the life of the process.
///
/// A config change (endpoint, protocol, service name, sampling ratio)
/// triggers a full OTel shutdown + re-init on the next reload.
#[derive(Debug, Clone)]
pub struct OtelConfig {
    pub endpoint: String,
    pub protocol: OtlpProtocol,
    pub service_name: String,
    pub sampling_ratio: f64,
}

/// Runtime configuration for the OTLP **logs** exporter (Story 9.8
/// AC #2). Shares the collector endpoint / protocol / service name
/// with the trace exporter; `auth_header` is the optional
/// `Authorization` value from `otlp_logs_auth_header`.
#[derive(Debug, Clone)]
pub struct OtelLogsConfig {
    /// Collector base URL (the `/v1/logs` path is appended for HTTP
    /// transports).
    pub endpoint: String,
    /// Wire protocol, shared with the trace exporter.
    pub protocol: OtlpProtocol,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// Optional `Authorization` header value.
    pub auth_header: Option<String>,
    /// Which event kinds the lane ships, from the
    /// `otlp_logs_{access,waf,audit,capture}_enabled` settings
    /// (backlog #50). Applied at `register_lane` time, so a change
    /// takes effect on the reload that re-installs the sinks.
    pub kinds: lorica_api::log_sinks::SinkKindToggles,
}

/// Hook installed by `init_logging` when the `otel` feature is built
/// in. Called from `otel::init` once the global tracer provider is
/// live so the `tracing_opentelemetry` bridge layer's embedded tracer
/// is swapped from its startup noop to a real `BoxedTracer` that
/// points at the freshly installed provider. The type-erased closure
/// hides the subscriber-chain type parameters that would otherwise
/// leak into every call site (see story 1.4c).
#[cfg(feature = "otel")]
pub static OTEL_RELOAD_HOOK: std::sync::OnceLock<
    Box<dyn Fn(opentelemetry::global::BoxedTracer) + Send + Sync>,
> = std::sync::OnceLock::new();

#[cfg(feature = "otel")]
mod imp {
    //! Real implementation; compiled only when `otel` is enabled.

    use std::sync::Mutex;

    use once_cell::sync::Lazy;
    use opentelemetry::global;
    use opentelemetry::KeyValue;
    use opentelemetry_otlp::{Protocol, SpanExporter, WithExportConfig, WithTonicConfig};
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
    use opentelemetry_sdk::Resource;

    use super::{OtelConfig, OtlpProtocol};

    /// Handle to the currently installed provider. Held globally so
    /// `shutdown()` can flush + drop it, and `init()` can tear down a
    /// previous provider when settings change at runtime. `Mutex`
    /// because init can race with shutdown during a config reload.
    static PROVIDER: Lazy<Mutex<Option<SdkTracerProvider>>> = Lazy::new(|| Mutex::new(None));

    /// The HTTP client of the OTLP/HTTP exporters, on the workspace's
    /// outbound TLS policy (`lorica_tls::http_client`). Left to build
    /// its own, the exporter would take reqwest's built-in TLS: the
    /// platform verifier on whatever crypto provider the process
    /// installed, or a panic when none is.
    ///
    /// The per-request timeout is the one the exporter would have given
    /// the client it builds itself ([`otlp_request_timeout`] for
    /// `signal_timeout_var`). Built on a thread of its own, as the
    /// exporter builds its client: the blocking client starts a runtime,
    /// which a thread already driving one must not do.
    fn otlp_http_client(signal_timeout_var: &str) -> Result<reqwest::blocking::Client, String> {
        let tls = lorica_tls::http_client::public()
            .map_err(|e| format!("OTLP HTTP client trust roots: {e}"))?;
        let timeout = otlp_request_timeout(signal_timeout_var, |var| std::env::var(var).ok());
        std::thread::spawn(move || {
            lorica_tls::http_client::blocking_client_builder(tls)
                .timeout(timeout)
                .build()
        })
        .join()
        .map_err(|_| "the thread building the OTLP HTTP client panicked".to_string())?
        .map_err(|e| format!("OTLP HTTP client build failed: {e}"))
    }

    /// The TLS settings of the OTLP/gRPC exporters: the public trust of
    /// every outbound client (`lorica_tls::http_client::public_roots`).
    ///
    /// Left alone, the exporter hands an `https` endpoint tonic's default
    /// `ClientTlsConfig`, which enables no roots whatever the `tls-*-roots`
    /// features say, so it verified every collector against an empty
    /// store and refused them all. tonic takes trust anchors rather than
    /// a finished rustls configuration, so the provider is its own: the
    /// process default (aws-lc-rs, which `main` installs), else aws-lc-rs
    /// by its `tls-aws-lc` feature. An `http` endpoint ignores the setting.
    fn otlp_grpc_tls() -> Result<opentelemetry_otlp::tonic_types::transport::ClientTlsConfig, String>
    {
        let roots: lorica_tls::RootCertStore = lorica_tls::http_client::public_roots()
            .map_err(|e| format!("OTLP gRPC trust roots: {e}"))?;
        Ok(
            opentelemetry_otlp::tonic_types::transport::ClientTlsConfig::new()
                .trust_anchors(roots.roots),
        )
    }

    /// The timeout opentelemetry-otlp gives the HTTP client it builds
    /// for a signal when no timeout is set in code, which Lorica never
    /// sets: the signal's variable (`OTEL_EXPORTER_OTLP_TRACES_TIMEOUT`,
    /// `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT`), else
    /// `OTEL_EXPORTER_OTLP_TIMEOUT`, in milliseconds, a value that does
    /// not parse counting as unset; else the crate's default. `env` reads
    /// a variable, so a test needs no process environment.
    fn otlp_request_timeout(
        signal_timeout_var: &str,
        env: impl Fn(&str) -> Option<String>,
    ) -> std::time::Duration {
        [
            signal_timeout_var,
            opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT,
        ]
        .into_iter()
        .find_map(|var| env(var)?.parse::<u64>().ok())
        .map(std::time::Duration::from_millis)
        .unwrap_or(opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT)
    }

    /// Initialise the global OpenTelemetry tracer provider with an
    /// OTLP exporter. Returns `Ok(())` on success; on failure the
    /// caller should log and continue without tracing rather than
    /// abort startup (tracing is observability, not a critical path).
    ///
    /// Safe to call repeatedly: a subsequent `init()` tears down the
    /// previous provider before installing the new one, so a config
    /// reload that changes endpoint / protocol / service name /
    /// sampling ratio takes effect without a process restart.
    ///
    /// Empty endpoint = disabled at runtime (the caller should not
    /// even call `init()` in that case, but we guard defensively).
    pub fn init(cfg: &OtelConfig) -> Result<(), String> {
        if cfg.endpoint.trim().is_empty() {
            return Ok(());
        }

        // Tear down any previous provider under the same lock so two
        // concurrent reloads cannot leak exporters.
        let mut slot = PROVIDER
            .lock()
            .map_err(|e| format!("otel mutex poisoned: {e}"))?;
        if let Some(old) = slot.take() {
            let _ = old.shutdown();
        }

        // OTLP/HTTP needs the signal path on the URL; the gRPC
        // transport does not (the path is implicit in the proto).
        let http_endpoint =
            || -> String { lorica_api::settings::otlp_signal_url(&cfg.endpoint, "/v1/traces") };

        let exporter = match cfg.protocol {
            OtlpProtocol::HttpProto => SpanExporter::builder()
                .with_http()
                .with_http_client(otlp_http_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
                )?)
                .with_endpoint(http_endpoint())
                .with_protocol(Protocol::HttpBinary)
                .build()
                .map_err(|e| format!("OTLP HTTP/protobuf exporter build failed: {e}"))?,
            OtlpProtocol::HttpJson => SpanExporter::builder()
                .with_http()
                .with_http_client(otlp_http_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
                )?)
                .with_endpoint(http_endpoint())
                .with_protocol(Protocol::HttpJson)
                .build()
                .map_err(|e| format!("OTLP HTTP/JSON exporter build failed: {e}"))?,
            OtlpProtocol::Grpc => SpanExporter::builder()
                .with_tonic()
                .with_tls_config(otlp_grpc_tls()?)
                .with_endpoint(&cfg.endpoint)
                .build()
                .map_err(|e| format!("OTLP gRPC exporter build failed: {e}"))?,
        };

        let resource = Resource::builder()
            .with_attribute(KeyValue::new("service.name", cfg.service_name.clone()))
            .with_attribute(KeyValue::new(
                "service.version",
                env!("CARGO_PKG_VERSION").to_string(),
            ))
            .build();

        // TraceIdRatioBased is head-sampled and bit-accurate: the same
        // trace_id always makes the same decision across Lorica hops,
        // so re-sampling on the backend sees a consistent view.
        // Ratio 0.0 -> drop everything (ParentBased short-circuits);
        // ratio 1.0 -> AlwaysOn equivalent.
        let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            cfg.sampling_ratio.clamp(0.0, 1.0),
        )));

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(resource)
            .with_sampler(sampler)
            .build();

        global::set_tracer_provider(provider.clone());
        *slot = Some(provider);

        // Story 1.4c: if the tracing_subscriber's reload slot was
        // populated at init_logging time (it is, unconditionally,
        // when the `otel` feature is on), swap the noop
        // `BoxedTracer` for a real one bound to the freshly
        // installed provider. After this call, every `#[instrument]`
        // span created on the proxy hot path gets mirrored to an
        // OTel span via the tracing_opentelemetry bridge - without
        // this swap the bridge would keep sending spans into the
        // per-process noop tracer and nothing would reach the
        // collector.
        if let Some(hook) = super::OTEL_RELOAD_HOOK.get() {
            let tracer = global::tracer("lorica");
            hook(tracer);
        }
        Ok(())
    }

    /// Flush and shut down the global tracer provider. Called from
    /// the supervisor drain hook before the 10 s worker drain so
    /// in-flight spans reach the collector. Idempotent: calling
    /// `shutdown()` on an already-shut-down provider is a no-op.
    /// Also drains the log-export sink hub and tears down the logs
    /// provider (Story 9.8) so both signals flush on the same exit
    /// hook - without the drain, a restart or hot binary upgrade
    /// silently discarded up to a queue's worth of exported events
    /// (QA finding).
    pub fn shutdown() {
        lorica_api::log_sinks::shutdown_and_drain(std::time::Duration::from_secs(3));
        shutdown_logs();
        // Poisoned mutex during shutdown is non-fatal; we're tearing
        // down anyway and the OS will reclaim everything on exit.
        let Ok(mut slot) = PROVIDER.lock() else {
            return;
        };
        if let Some(provider) = slot.take() {
            // Provider shutdown flushes the batch exporter. After this
            // call, the globally installed tracer returns no-op spans.
            let _ = provider.shutdown();
        }
    }

    // ---- OTLP logs signal (Story 9.8 AC #2) ----

    use opentelemetry::logs::{
        AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity,
    };
    use opentelemetry::trace::{SpanId, TraceFlags, TraceId};
    use opentelemetry_otlp::{LogExporter, WithHttpConfig};
    use opentelemetry_sdk::logs::SdkLoggerProvider;

    use super::OtelLogsConfig;
    use lorica_api::log_sinks::{SinkEvent, SinkPayload};

    /// Handle to the installed logs provider, mirroring [`PROVIDER`].
    static LOGS_PROVIDER: Lazy<Mutex<Option<SdkLoggerProvider>>> = Lazy::new(|| Mutex::new(None));

    /// Latest OTLP logs consumer thread, joined by [`shutdown_logs`]
    /// so queued events reach the provider before its final flush.
    static LOGS_CONSUMER: Lazy<Mutex<Option<std::thread::JoinHandle<()>>>> =
        Lazy::new(|| Mutex::new(None));

    /// The generation of the installed logs exporter: an exporter being
    /// replaced still exports its last batch, and its outcome must not
    /// overwrite the state its successor publishes.
    static LOGS_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// The SDK's logs exporter with its export outcome observed (Story
    /// 12.9 D-f): `lorica_log_sink_up{sink="otlp"}` is 1 when the last
    /// export call returned `Ok`, 0 when it failed. The batch processor
    /// calls [`ObservedLogExporter::export`]; everything else delegates.
    #[derive(Debug)]
    pub(super) struct ObservedLogExporter<E> {
        inner: E,
        generation: u64,
    }

    impl<E> ObservedLogExporter<E> {
        /// Wrap `inner` as the current generation, which publishes from
        /// now on.
        pub(super) fn current(inner: E) -> Self {
            let generation = LOGS_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
            ObservedLogExporter { inner, generation }
        }

        fn publish(&self, up: bool) {
            if LOGS_GENERATION.load(std::sync::atomic::Ordering::Acquire) == self.generation {
                lorica_api::metrics::set_log_sink_up("otlp", up);
            }
        }
    }

    impl<E: opentelemetry_sdk::logs::LogExporter> opentelemetry_sdk::logs::LogExporter
        for ObservedLogExporter<E>
    {
        async fn export(
            &self,
            batch: opentelemetry_sdk::logs::LogBatch<'_>,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            let outcome = self.inner.export(batch).await;
            if let Err(e) = &outcome {
                // The SDK reports the error itself; this line names the
                // sink the gauge now reads down.
                tracing::debug!(error = %e, "OTLP logs export failed; the otlp sink reads down");
            }
            self.publish(outcome.is_ok());
            outcome
        }

        fn shutdown_with_timeout(
            &self,
            timeout: std::time::Duration,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.inner.shutdown_with_timeout(timeout)
        }

        fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
            self.inner.event_enabled(level, target, name)
        }

        fn set_resource(&mut self, resource: &Resource) {
            self.inner.set_resource(resource);
        }
    }

    /// Install the OTLP logs exporter and spawn the consumer that
    /// drains the sink hub's otlp lane (Story 9.8). The consumer is a
    /// plain OS thread using `blocking_recv` - it never needs a tokio
    /// runtime, so it behaves identically in supervisor, worker and
    /// single-process modes; the SDK batch processor does its own I/O
    /// on a dedicated thread. The thread exits when the lane's sender
    /// side is dropped (hub replaced or process teardown).
    ///
    /// Safe to call repeatedly: a previous provider is flushed and
    /// replaced, and the previous consumer thread exits with its
    /// closed lane.
    pub fn init_logs(cfg: &OtelLogsConfig) -> Result<(), String> {
        if cfg.endpoint.trim().is_empty() {
            return Ok(());
        }

        let http_endpoint =
            || -> String { lorica_api::settings::otlp_signal_url(&cfg.endpoint, "/v1/logs") };
        let headers = || -> std::collections::HashMap<String, String> {
            cfg.auth_header
                .as_ref()
                .map(|auth| {
                    std::collections::HashMap::from([("authorization".to_string(), auth.clone())])
                })
                .unwrap_or_default()
        };

        let exporter = match cfg.protocol {
            OtlpProtocol::HttpProto => LogExporter::builder()
                .with_http()
                .with_http_client(otlp_http_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_LOGS_TIMEOUT,
                )?)
                .with_endpoint(http_endpoint())
                .with_protocol(Protocol::HttpBinary)
                .with_headers(headers())
                .build()
                .map_err(|e| format!("OTLP HTTP/protobuf logs exporter build failed: {e}"))?,
            OtlpProtocol::HttpJson => LogExporter::builder()
                .with_http()
                .with_http_client(otlp_http_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_LOGS_TIMEOUT,
                )?)
                .with_endpoint(http_endpoint())
                .with_protocol(Protocol::HttpJson)
                .with_headers(headers())
                .build()
                .map_err(|e| format!("OTLP HTTP/JSON logs exporter build failed: {e}"))?,
            OtlpProtocol::Grpc => {
                // The tonic transport takes metadata, not headers, so
                // gRPC ships without the header rather than pulling tonic
                // types in here. The constraint is that an authenticated
                // collector is reached over http-proto or http-json: the
                // settings validation refuses a gRPC endpoint combined
                // with `otlp_logs_auth_header`
                // (`lorica_config::validation::settings::validate_otlp_logs_transport`). A
                // stored pair that predates that check still lands here,
                // hence the warning.
                if cfg.auth_header.is_some() {
                    tracing::warn!(
                        "otlp_logs_auth_header is not applied over grpc; \
                         use http-proto or http-json for an authenticated collector"
                    );
                }
                LogExporter::builder()
                    .with_tonic()
                    .with_tls_config(otlp_grpc_tls()?)
                    .with_endpoint(&cfg.endpoint)
                    .build()
                    .map_err(|e| format!("OTLP gRPC logs exporter build failed: {e}"))?
            }
        };

        let resource = Resource::builder()
            .with_attribute(KeyValue::new("service.name", cfg.service_name.clone()))
            .with_attribute(KeyValue::new(
                "service.version",
                env!("CARGO_PKG_VERSION").to_string(),
            ))
            .build();

        let provider = SdkLoggerProvider::builder()
            .with_batch_exporter(ObservedLogExporter::current(exporter))
            .with_resource(resource)
            .build();

        let logger = provider.logger("lorica");
        // Everything that can fail has succeeded: only now does a lane
        // exist to publish into. Registering earlier is what left a
        // queue with no reader behind it (backlog #51).
        let kinds = cfg.kinds;
        let mut rx = lorica_api::log_sinks::register_lane("otlp", kinds);
        let spawned = std::thread::Builder::new()
            .name("lorica-otlp-logs-sink".into())
            .spawn(move || {
                while let Some(event) = rx.blocking_recv() {
                    emit_sink_event(&logger, &event);
                }
            });
        let handle = match spawned {
            Ok(handle) => handle,
            Err(e) => {
                let _ = provider.shutdown();
                return Err(format!("failed to spawn OTLP logs consumer thread: {e}"));
            }
        };

        if let Ok(mut consumer) = LOGS_CONSUMER.lock() {
            // The previous consumer exits on its own once its lane's
            // sender is dropped by the hub reinstall; detach it.
            *consumer = Some(handle);
        }
        let mut slot = LOGS_PROVIDER
            .lock()
            .map_err(|e| format!("otel logs mutex poisoned: {e}"))?;
        if let Some(old) = slot.take() {
            let _ = old.shutdown();
        }
        *slot = Some(provider);
        // Up from a working install until the first export says
        // otherwise (D-f).
        lorica_api::metrics::set_log_sink_up("otlp", true);
        Ok(())
    }

    /// Join the consumer (bounded) so queued events are emitted, then
    /// flush and drop the logs provider. Idempotent; called on the
    /// settings-disable transition and from [`shutdown`]. The caller
    /// (reload or the exit hook) has already replaced or torn down the
    /// hub, so the consumer's lane sender is gone and it exits after
    /// draining.
    pub fn shutdown_logs() {
        if let Ok(mut consumer) = LOGS_CONSUMER.lock() {
            if let Some(handle) = consumer.take() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while !handle.is_finished() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                if handle.is_finished() {
                    let _ = handle.join();
                }
            }
        }
        let Ok(mut slot) = LOGS_PROVIDER.lock() else {
            return;
        };
        if let Some(provider) = slot.take() {
            let _ = provider.shutdown();
        }
    }

    /// Convert one sink event into an OTel log record. The trace
    /// context captured at publish time on the hot path becomes the
    /// record's trace correlation (Story 9.8 AC #2).
    ///
    /// `lorica_log_sink_sent_total{sink="otlp"}` counts the record once
    /// it is handed to the SDK's batch processor, not once the collector
    /// has it: `emit` returns no outcome, so a batch the exporter fails
    /// to deliver, or a record the processor's full queue drops, is
    /// still counted as sent and never as dropped. The syslog lane, by
    /// contrast, counts after its socket write succeeds.
    fn emit_sink_event(logger: &opentelemetry_sdk::logs::SdkLogger, event: &SinkEvent) {
        let kind = event.kind();
        let (severity, severity_text, raw_ts) = match &*event.payload {
            SinkPayload::Access(entry) => (Severity::Info, "INFO", entry.timestamp.as_str()),
            SinkPayload::Waf(waf) => (Severity::Warn, "WARN", waf.timestamp.as_str()),
            SinkPayload::Audit(audit) => (Severity::Info, "INFO", audit.timestamp.as_str()),
            SinkPayload::Capture(capture) => (Severity::Info, "INFO", capture.timestamp.as_str()),
            SinkPayload::Stream(row) => (Severity::Info, "INFO", row.timestamp.as_str()),
        };
        let mut record = logger.create_log_record();
        record.set_severity_number(severity);
        record.set_severity_text(severity_text);
        if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(raw_ts) {
            record.set_timestamp(std::time::SystemTime::from(ts));
        }
        record.set_observed_timestamp(std::time::SystemTime::now());
        // Shared versioned body (`v` + `kind` keys) so the OTLP and
        // syslog wire formats cannot drift.
        record.set_body(AnyValue::from(lorica_api::log_sinks::body_json(event)));
        record.add_attribute("lorica.kind", kind.as_str());
        if let (Some(trace_id), Some(span_id)) = (&event.trace_id, &event.span_id) {
            if let (Ok(tid), Ok(sid)) = (TraceId::from_hex(trace_id), SpanId::from_hex(span_id)) {
                record.set_trace_context(tid, sid, Some(TraceFlags::SAMPLED));
            }
        }
        logger.emit(record);
        lorica_api::metrics::inc_log_sink_sent("otlp", kind.as_str());
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;

        use lorica_api::log_sinks::{CaptureSinkRecord, SinkEvent, SinkPayload};
        use opentelemetry::logs::LoggerProvider as _;
        use opentelemetry_sdk::logs::SdkLoggerProvider;

        fn otlp_capture_sent() -> u64 {
            lorica_api::metrics::snapshot_per_worker_counters()
                .into_iter()
                .find(|(name, labels, _)| {
                    name == "lorica_log_sink_sent_total"
                        && labels.iter().any(|(k, v)| k == "sink" && v == "otlp")
                        && labels.iter().any(|(k, v)| k == "kind" && v == "capture")
                })
                .map_or(0, |(_, _, value)| value)
        }

        /// An event handed to the OTLP exporter counts as sent, or
        /// `lorica_log_sink_sent_total{sink="otlp"}` stays at zero on a
        /// healthy collector and reads as a dead sink. What it counts is
        /// the hand-off, not a delivery (see `emit_sink_event`).
        #[test]
        fn emitted_event_counts_as_sent_on_the_otlp_lane() {
            let provider = SdkLoggerProvider::builder().build();
            let logger = provider.logger("lorica-unit-test");
            let event = SinkEvent {
                payload: Arc::new(SinkPayload::Capture(CaptureSinkRecord {
                    rule_id: "otlp-sent-test".to_string(),
                    request_id: "req-otlp-sent-test".to_string(),
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    document: serde_json::json!({ "request_id": "req-otlp-sent-test" }),
                })),
                trace_id: None,
                span_id: None,
            };

            let before = otlp_capture_sent();
            super::emit_sink_event(&logger, &event);
            assert_eq!(otlp_capture_sent(), before + 1);
            let _ = provider.shutdown();
        }

        /// The gRPC exporters are handed the public trust; tonic's own
        /// default, which they took before, holds no root at all.
        #[test]
        fn the_grpc_exporters_trust_the_public_roots() {
            use opentelemetry_otlp::tonic_types::transport::ClientTlsConfig;
            assert!(
                format!("{:?}", ClientTlsConfig::new()).contains("trust_anchors: []"),
                "tonic's default changed: re-check what an https collector is verified against"
            );
            let ours: String = format!("{:?}", super::otlp_grpc_tls().expect("public roots"));
            assert!(!ours.contains("trust_anchors: []"), "{ours}");
            assert!(ours.contains("TrustAnchor"), "{ours}");
        }

        /// The client handed to the exporter keeps the per-request bound
        /// the exporter's own client had: the signal variable first, the
        /// generic one second, a value that does not parse skipped, the
        /// crate default last.
        #[test]
        fn the_http_client_timeout_is_read_as_the_exporter_reads_it() {
            use opentelemetry_otlp::{
                OTEL_EXPORTER_OTLP_LOGS_TIMEOUT, OTEL_EXPORTER_OTLP_TIMEOUT,
                OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT, OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
            };
            use std::time::Duration;

            fn env(vars: Vec<(&'static str, &'static str)>) -> impl Fn(&str) -> Option<String> {
                move |name: &str| {
                    vars.iter()
                        .find(|(key, _)| *key == name)
                        .map(|(_, value)| value.to_string())
                }
            }
            let generic = OTEL_EXPORTER_OTLP_TIMEOUT;
            for signal in [
                OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
                OTEL_EXPORTER_OTLP_LOGS_TIMEOUT,
            ] {
                let timeout = |vars| super::otlp_request_timeout(signal, env(vars));
                assert_eq!(timeout(vec![]), OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT);
                assert_eq!(
                    timeout(vec![(generic, "2500")]),
                    Duration::from_millis(2500)
                );
                assert_eq!(
                    timeout(vec![(signal, "700"), (generic, "2500")]),
                    Duration::from_millis(700)
                );
                assert_eq!(
                    timeout(vec![(signal, "5s"), (generic, "2500")]),
                    Duration::from_millis(2500)
                );
            }
            // The other signal's variable is not this one's.
            assert_eq!(
                super::otlp_request_timeout(
                    OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
                    env(vec![(OTEL_EXPORTER_OTLP_LOGS_TIMEOUT, "700")])
                ),
                OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT
            );
        }

        /// An exporter whose every export answers `ok`.
        #[derive(Debug)]
        struct Answers(bool);

        impl opentelemetry_sdk::logs::LogExporter for Answers {
            async fn export(
                &self,
                _batch: opentelemetry_sdk::logs::LogBatch<'_>,
            ) -> opentelemetry_sdk::error::OTelSdkResult {
                if self.0 {
                    Ok(())
                } else {
                    Err(opentelemetry_sdk::error::OTelSdkError::InternalFailure(
                        "collector unreachable".into(),
                    ))
                }
            }
        }

        fn otlp_up() -> Option<u64> {
            lorica_api::metrics::snapshot_per_worker_gauges()
                .into_iter()
                .find(|(name, labels, _)| {
                    name.ends_with("log_sink_up")
                        && labels.iter().any(|(k, v)| k == "sink" && v == "otlp")
                })
                .map(|(_, _, value)| value)
        }

        /// `lorica_log_sink_up{sink="otlp"}` follows the last export of
        /// the current exporter, and a replaced exporter's last batch
        /// does not overwrite it (Story 12.9 D-f).
        #[test]
        fn the_otlp_sink_reads_up_from_the_last_export_of_the_current_exporter() {
            use opentelemetry_sdk::logs::{LogBatch, LogExporter as _};

            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("test setup: runtime");
            let export = |exporter: &super::ObservedLogExporter<Answers>| -> bool {
                runtime
                    .block_on(exporter.export(LogBatch::new(&[])))
                    .is_ok()
            };
            let replaced = super::ObservedLogExporter::current(Answers(true));
            let failing = super::ObservedLogExporter::current(Answers(false));
            assert!(!export(&failing));
            assert_eq!(otlp_up(), Some(0));
            assert!(export(&replaced));
            assert_eq!(otlp_up(), Some(0), "a replaced exporter publishes nothing");
            let recovered = super::ObservedLogExporter::current(Answers(true));
            assert!(export(&recovered));
            assert_eq!(otlp_up(), Some(1));
            lorica_api::metrics::clear_log_sink_up("otlp");
        }
    }
}

#[cfg(not(feature = "otel"))]
mod imp {
    //! No-op stubs; compiled when `otel` is disabled.

    use super::{OtelConfig, OtelLogsConfig};

    pub fn init(_cfg: &OtelConfig) -> Result<(), String> {
        Ok(())
    }

    /// Even without the `otel` feature, the exit hook must drain the
    /// log-export sink hub (the syslog sink is feature-independent).
    pub fn shutdown() {
        lorica_api::log_sinks::shutdown_and_drain(std::time::Duration::from_secs(3));
    }

    /// No-op stub. The reload path never requests an OTLP logs lane
    /// when the `otel` feature is off (`LogSinksConfig::from_settings`
    /// is called with `otlp_available = false`), so this only exists so
    /// call sites compile. It registers no lane, which is now the same
    /// statement as "it consumes nothing".
    pub fn init_logs(_cfg: &OtelLogsConfig) -> Result<(), String> {
        Ok(())
    }

    pub fn shutdown_logs() {}
}

pub use imp::{init, init_logs, shutdown, shutdown_logs};

/// Serialises every test in this crate that touches the process-global
/// hub of `lorica_api::log_sinks`, which `lorica_api`'s own test lock
/// cannot reach from here because it is `pub(crate)` to that crate.
///
/// Every test that emits takes it, not only the ones that register a
/// lane: [`shutdown`] empties the hub, and a lane one test has registered
/// and let die is torn out by the NEXT publish, so a test running in the
/// window between another's `register_lane` and its assertion either
/// removes that lane or inherits its `Gone` drop. An async mutex because
/// some holders keep it across an await.
#[cfg(test)]
pub(crate) fn log_sink_hub_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(all(test, feature = "otel"))]
mod shutdown_tests {
    //! Lifecycle coverage for the `imp::shutdown` path that the
    //! supervisor drain hook calls right before the runtime drops
    //! (see `main.rs` for the SIGTERM handler). The contract is:
    //!
    //! - `shutdown()` without a prior `init()` is a legal no-op (the
    //!   supervisor path MUST tolerate the "otel feature on, endpoint
    //!   never configured" case).
    //! - `shutdown()` after a successful `init()` drops the provider
    //!   so a subsequent `init()` rebuilds from scratch.
    //! - `shutdown()` is idempotent: calling it twice in a row does
    //!   not panic.
    //!
    //! The full batch-exporter flush contract is covered by the Jaeger
    //! E2E smoke (`run-otel-smoke.sh`) which observes spans landing
    //! in the collector AFTER the proxy process was signalled. This
    //! module keeps the contract honest at unit-test time so a
    //! refactor of the shutdown path does not regress the flush
    //! guarantee unnoticed until the E2E profile runs.
    //!
    //! Every test here holds [`log_sink_hub_test_lock`]: `shutdown()`
    //! empties the process-global log-sink hub, which used to remove a
    //! lane a `capture::sink` test had just registered and failed its
    //! drop count intermittently.

    use super::{imp, log_sink_hub_test_lock, OtelConfig, OtlpProtocol};

    fn dummy_cfg(endpoint: &str) -> OtelConfig {
        OtelConfig {
            endpoint: endpoint.to_string(),
            protocol: OtlpProtocol::HttpProto,
            service_name: "lorica-unit-test".to_string(),
            sampling_ratio: 1.0,
        }
    }

    #[test]
    fn shutdown_is_noop_before_init() {
        let _guard = log_sink_hub_test_lock().blocking_lock();
        // Must not panic when PROVIDER has never held a value.
        imp::shutdown();
    }

    #[test]
    fn shutdown_is_idempotent() {
        let _guard = log_sink_hub_test_lock().blocking_lock();
        // Calling shutdown twice in a row is legal: the drain hook
        // calls it unconditionally, and a reload may already have
        // torn the provider down. Idempotence is a hard requirement.
        imp::shutdown();
        imp::shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn init_then_shutdown_round_trips() {
        let _guard = log_sink_hub_test_lock().lock().await;
        // Pointing at a nonexistent endpoint is fine - the batch
        // exporter build is lazy wrt connectivity, so init() succeeds
        // as long as the URL parses. shutdown() then flushes + drops
        // the provider without panicking, which is the entire
        // contract the drain hook relies on.
        let cfg = dummy_cfg("http://127.0.0.1:1");
        imp::init(&cfg).expect("init must succeed for a parseable URL");
        imp::shutdown();
        // Second init after shutdown must also succeed: the reload
        // path calls init() repeatedly on settings changes.
        imp::init(&cfg).expect("re-init after shutdown must succeed");
        imp::shutdown();
    }

    #[test]
    fn init_rejects_empty_endpoint_without_installing_provider() {
        let _guard = log_sink_hub_test_lock().blocking_lock();
        // Design-doc contract: "Empty endpoint = disabled at runtime".
        // Must return Ok(()) so the caller's log line on failure
        // does not fire, and MUST NOT install a provider (a follow-up
        // shutdown then has nothing to flush).
        let cfg = dummy_cfg("");
        imp::init(&cfg).expect("empty endpoint must be Ok no-op");
        // No direct way to assert "no provider installed" without
        // exposing the static; shutdown() being a no-op under this
        // condition is the observable guarantee.
        imp::shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parses_well_formed() {
        let raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tp = TraceParent::parse(raw).expect("well-formed traceparent parses");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_id, "00f067aa0ba902b7");
        assert_eq!(tp.flags, 0x01);
        assert!(tp.is_sampled());
        assert_eq!(tp.to_header_value(), raw);
    }

    #[test]
    fn traceparent_rejects_malformed() {
        // Wrong version
        assert!(
            TraceParent::parse("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        // Short trace_id
        assert!(TraceParent::parse("00-4bf92f3577b34da6a3ce-00f067aa0ba902b7-01").is_none());
        // Non-hex char in parent_id
        assert!(
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0bXX02b7-01").is_none()
        );
        // All-zero trace_id (reserved)
        assert!(
            TraceParent::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        // All-zero parent_id (reserved)
        assert!(
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
        );
        // Extra fields (future versions not supported)
        assert!(
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ff")
                .is_none()
        );
        // Empty
        assert!(TraceParent::parse("").is_none());
    }

    #[test]
    fn traceparent_is_case_normalised() {
        // W3C spec requires lowercase hex; we normalise on the way in
        // so downstream consumers do not have to care.
        let tp = TraceParent::parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01")
            .expect("uppercase hex is valid, just gets normalised");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_id, "00f067aa0ba902b7");
    }

    #[test]
    fn traceparent_child_preserves_trace_id_and_flags() {
        let parent = TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .expect("well-formed");
        let child = parent.child("req-abc-123");
        assert_eq!(child.trace_id, parent.trace_id);
        assert_ne!(child.parent_id, parent.parent_id);
        assert_eq!(child.flags, parent.flags);
        // Determinism: same inputs produce same child.
        assert_eq!(child.parent_id, parent.child("req-abc-123").parent_id);
    }

    #[test]
    fn traceparent_from_request_id_is_deterministic() {
        let tp1 = traceparent_from_request_id("req-xyz-42");
        let tp2 = traceparent_from_request_id("req-xyz-42");
        assert_eq!(tp1, tp2, "same request_id must produce same traceparent");
        // And round-trips through parse().
        let parsed = TraceParent::parse(&tp1.to_header_value())
            .expect("generated traceparent must round-trip through parse");
        assert_eq!(parsed, tp1);
        // Different request_id produces different trace_id (collisions
        // are possible but vanishingly unlikely on sensible inputs).
        let tp3 = traceparent_from_request_id("req-other-99");
        assert_ne!(tp1.trace_id, tp3.trace_id);
    }

    #[test]
    fn traceparent_from_request_id_is_sampled_by_default() {
        let tp = traceparent_from_request_id("anything");
        assert!(tp.is_sampled());
    }

    #[test]
    fn otlp_protocol_round_trip() {
        assert_eq!(OtlpProtocol::from_settings("grpc"), OtlpProtocol::Grpc);
        assert_eq!(
            OtlpProtocol::from_settings("http-proto"),
            OtlpProtocol::HttpProto
        );
        assert_eq!(
            OtlpProtocol::from_settings("http-json"),
            OtlpProtocol::HttpJson
        );
        // Unknown falls back to http-proto (API validation rejects bad values anyway).
        assert_eq!(
            OtlpProtocol::from_settings("bogus"),
            OtlpProtocol::HttpProto
        );
        assert_eq!(OtlpProtocol::Grpc.as_str(), "grpc");
        assert_eq!(OtlpProtocol::HttpProto.as_str(), "http-proto");
        assert_eq!(OtlpProtocol::HttpJson.as_str(), "http-json");
    }
}
