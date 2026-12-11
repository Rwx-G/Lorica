use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::automation_environment::ManagedBy;
use super::compression::{
    default_compression_encodings, default_compression_level, validate_compression_settings,
    CompressionEncoding,
};
use super::enums::{HeaderMatchType, LoadBalancing, PathMatchType, WafMode};

/// Per-path override that layers on top of a [`Route`]. A matching rule
/// can re-target backends, swap caching/rate-limit settings, force a
/// redirect, or short-circuit with `return_status` for the requests
/// whose path matches `path` under [`PathMatchType`] semantics.
///
/// Rules are evaluated in declaration order; the first match wins.
/// `None` fields leave the underlying route value unchanged - see
/// [`Route::with_path_rule_overrides`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PathRule {
    /// Request-path pattern matched under `match_type`.
    pub path: String,
    /// Prefix / exact-match semantics for `path`.
    #[serde(default)]
    pub match_type: PathMatchType,
    /// If set, swap the route's default backend pool to these IDs
    /// when the rule matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_ids: Option<Vec<String>>,
    /// Override `Route.cache_enabled` for matching requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_enabled: Option<bool>,
    /// Override `Route.cache_ttl_s` for matching requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_s: Option<i32>,
    /// Replace `Route.response_headers` for matching requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<HashMap<String, String>>,
    /// Replace `Route.response_headers_remove` for matching requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_headers_remove: Option<Vec<String>>,
    /// Override the route-level RPS rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_rps: Option<u32>,
    /// Override the route-level burst token cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_burst: Option<u32>,
    /// Short-circuit : redirect matching requests to this URL instead
    /// of proxying. Applied verbatim at the path-rule layer (the
    /// request path / query are NOT appended).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    /// Short-circuit : terminate matching requests with this HTTP
    /// status instead of proxying. Combines with `error_page_html`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_status: Option<u16>,
}

impl PathRule {
    /// Test the rule's `path` against an incoming request path under the
    /// configured [`PathMatchType`], ASCII case folded when
    /// `case_insensitive` (the rule's route's
    /// [`Route::case_insensitive_paths`]), and the hex digits of a
    /// percent-encoded octet in any case either way
    /// ([`crate::route_selection::path_starts_with`]).
    pub fn matches(&self, request_path: &str, case_insensitive: bool) -> bool {
        self.matches_as(&self.path, request_path, case_insensitive)
    }

    /// [`PathRule::matches`] with `pattern` standing for the rule's
    /// `path`: the rule as another reading of the request spells it
    /// (`crate::route_selection::selects_alike_once_normalised`).
    pub(crate) fn matches_as(
        &self,
        pattern: &str,
        request_path: &str,
        case_insensitive: bool,
    ) -> bool {
        match self.match_type {
            PathMatchType::Prefix => {
                crate::route_selection::path_starts_with(request_path, pattern, case_insensitive)
            }
            PathMatchType::Exact => {
                crate::route_selection::path_equals(request_path, pattern, case_insensitive)
            }
        }
    }

    /// Whether this rule sets either rate-limit field. A rule that does
    /// gets a token bucket of its own instead of drawing from the
    /// route-level one; see [`Route::effective_rate_limit_with`] for the
    /// limit it resolves to.
    pub fn overrides_rate_limit(&self) -> bool {
        self.rate_limit_rps.is_some() || self.rate_limit_burst.is_some()
    }
}

/// Route a request to a specific backend group based on one of its HTTP
/// request headers. Enables A/B testing (`X-Version: beta`), tenant
/// isolation (`X-Tenant: acme`), and similar content-negotiation-adjacent
/// patterns without changing upstream URLs.
///
/// Rules are evaluated in declaration order; first match wins. Header
/// names are matched case-insensitively as required by RFC 7230. An
/// empty `backend_ids` is allowed and means "match this rule but keep
/// the route's default backends" - useful when future fields (canary
/// split, headers override) extend this struct without requiring an
/// explicit backend set.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HeaderRule {
    /// HTTP header name to test (matched case-insensitively).
    pub header_name: String,
    /// Exact / prefix / regex semantics for `value`.
    #[serde(default)]
    pub match_type: HeaderMatchType,
    /// Literal string (or regex source when `match_type = Regex`)
    /// compared against the header's value.
    pub value: String,
    /// Backends serving the matched request. Empty = match but
    /// fall through to the route's default backend selection.
    #[serde(default)]
    pub backend_ids: Vec<String>,
}

impl HeaderRule {
    /// Test this rule against a single header value. The `regex_match`
    /// closure is invoked only for `HeaderMatchType::Regex` rules; the
    /// proxy engine passes a closure wrapping a precompiled `regex::Regex`,
    /// and tests that don't care about regex semantics can pass
    /// `|_| false`. `lorica-config` deliberately does not depend on the
    /// `regex` crate so the schema stays light.
    pub fn matches<F: FnOnce(&str) -> bool>(&self, value: &str, regex_match: F) -> bool {
        match self.match_type {
            HeaderMatchType::Exact => value == self.value,
            HeaderMatchType::Prefix => value.starts_with(&self.value),
            HeaderMatchType::Regex => regex_match(value),
        }
    }
}

/// Single response-body rewrite rule (Nginx `sub_filter` equivalent).
///
/// `pattern` is treated as a literal string by default; setting
/// `is_regex = true` compiles it with the `regex` crate and runs it
/// against the response body as bytes (so non-UTF-8 content like
/// tightly encoded binary JSON still works predictably).
///
/// `max_replacements` caps how many matches are substituted per
/// response. Useful defence against pathological rules like
/// `pattern: "a" replacement: "aa"` which would otherwise double the
/// body length on every pass. `None` = unlimited.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseRewriteRule {
    /// Literal string or regex (see `is_regex`) searched against the
    /// buffered response body.
    pub pattern: String,
    /// Replacement string. For regex rules `$N` references capture
    /// groups (1-indexed).
    pub replacement: String,
    /// Whether `pattern` is compiled as a regex (default literal).
    #[serde(default)]
    pub is_regex: bool,
    /// Cap on the number of matches replaced per response. `None`
    /// = unlimited. Protects against pathological blow-up rules.
    #[serde(default)]
    pub max_replacements: Option<u32>,
}

/// Per-route response-body rewriting. Buffers the response body up to
/// `max_body_bytes`, then applies each rule in declaration order to
/// the full buffered body before streaming it to the client. Responses
/// with compressed encodings (`Content-Encoding: gzip` etc.) are NOT
/// rewritten - doing so would need to decode/re-encode, which is out
/// of v1 scope. Operators who want rewriting on compressed upstreams
/// should disable compression on the route or upstream.
///
/// Content-type filtering: rewrite only applies when the response
/// `Content-Type` starts with one of `content_type_prefixes` (e.g.
/// `text/`, `application/json`). An empty list matches
/// [`RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT`] alone.
///
/// # Stream-by-design content-types are unconditionally bypassed
///
/// Regardless of `content_type_prefixes`, responses whose `Content-Type`
/// is `text/event-stream` (SSE), `multipart/x-mixed-replace`
/// (multipart server-push / MJPEG), or any `application/grpc` flavour
/// (gRPC, gRPC-Web, gRPC-Web-Text) are NEVER buffered for rewriting.
/// Buffering an indefinite-length stream would hold every chunk
/// hostage until upstream closes the connection (forever, on a
/// long-poll), and rewrite rules have no semantically correct
/// application to these wire formats. The bypass overrides any
/// operator opt-in. See
/// `lorica/src/proxy_wiring/mirror_rewrite.rs::STREAM_CONTENT_TYPE_PREFIXES`.
///
/// Responses whose body exceeds `max_body_bytes` stream through
/// verbatim (no partial rewrite) - a half-rewritten body would be
/// worse than none. Matches the mirror-body-overflow stance.
///
/// # Caching wins over rewriting
///
/// On a route with both a rewrite and the cache (`cache_enabled =
/// true`), a response the cache handles is not rewritten: the origin
/// body passes through verbatim, with a debug log. A request the cache
/// does not take (a method other than GET or HEAD, a `Cookie` or
/// `Authorization` header, a client `no-cache` or `no-store`) is still
/// rewritten. The cache does not hold rewritten bytes because:
/// - Caching rewritten bytes risks serving stale rewrites after a
///   rule edit without an explicit purge.
/// - Stripping `Content-Length` on rewrite breaks the cache writer's
///   framing expectations.
///
/// A route whose every response must be rewritten (e.g. stripping
/// internal hostnames from the origin body) leaves the cache off. To
/// serve cached rewritten content, put Lorica behind a cache (or in
/// front of a cache).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseRewriteConfig {
    /// Ordered list of rewrite rules. Each rule runs against the body
    /// after the previous one, so composition is possible (rule A
    /// renames an internal host, rule B strips a trailing marker).
    pub rules: Vec<ResponseRewriteRule>,
    /// Maximum buffered body size, in bytes. Responses larger than
    /// this stream through unchanged. Default
    /// [`RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT`].
    #[serde(default = "default_rewrite_max_body_bytes")]
    pub max_body_bytes: u32,
    /// Response Content-Type prefixes that enable rewriting. Empty
    /// list falls back to
    /// [`RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT`]. Matches are
    /// prefix-insensitive.
    #[serde(default)]
    pub content_type_prefixes: Vec<String>,
}

/// `response_rewrite.max_body_bytes` when a write leaves it out: 1 MiB.
pub const RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT: u32 = 1024 * 1024;

/// The `Content-Type` prefix a response rewrite applies to when its
/// `content_type_prefixes` list is empty.
pub const RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT: &str = "text/";

fn default_rewrite_max_body_bytes() -> u32 {
    RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT
}

/// Request mirroring: duplicate incoming requests to one or more
/// secondary backends for shadow testing. Fire-and-forget - the mirror
/// responses are discarded, and any mirror failure must never affect
/// the primary request.
///
/// # Trust model
///
/// The shadow backend receives a byte-for-byte clone of the primary
/// request INCLUDING Cookie, Authorization, and any custom session
/// headers. This is industry-standard behaviour (Nginx `mirror`,
/// Traefik `Mirroring`, Envoy `request_mirror_policies`) because
/// shadow testing only produces meaningful results when the shadow
/// sees the same authentication context as the primary. The
/// consequence: **shadow backends must be part of the same trust
/// boundary as the primary**. Do not mirror traffic to a backend
/// you would not trust with a production session cookie. The
/// `X-Lorica-Mirror: 1` marker is for log/metric filtering, not a
/// security boundary - an attacker on the shadow can still replay
/// the session against the primary.
///
/// # Behaviour
///
/// Typical use case: validate a new service version against real
/// production traffic before promoting it. The shadow backend receives
/// a clone of the request with an identifying `X-Lorica-Mirror: 1`
/// header so its logs and metrics can be distinguished from primary
/// traffic.
///
/// Sampling is deterministic per-request (hash of `X-Request-Id`) so a
/// given request is mirrored to every configured shadow backend or to
/// none - never split between them.
///
/// Request bodies on POST/PUT/PATCH are forwarded in full up to
/// `max_body_bytes`. Requests whose body exceeds that cap are NOT
/// mirrored - the shadow would see truncated data and report
/// misleading behaviour, so it's safer to skip. The cap is also what
/// prevents a single large upload from pinning memory for the length
/// of the mirror timeout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// One or more backend IDs that receive shadow copies of the
    /// request. Each eligible request spawns one sub-request per
    /// backend in this list. Must be non-empty.
    pub backend_ids: Vec<String>,
    /// Percentage of eligible requests to mirror. 0..=100. 0 disables
    /// the mirror without removing the config (useful for staged
    /// rollouts); 100 mirrors every request.
    #[serde(default = "default_mirror_sample_percent")]
    pub sample_percent: u8,
    /// Per-mirror-request timeout in milliseconds. Mirrors slower than
    /// this are dropped silently. Default [`MIRROR_TIMEOUT_MS_DEFAULT`].
    #[serde(default = "default_mirror_timeout_ms")]
    pub timeout_ms: u32,
    /// Maximum request body size to buffer for mirroring, in bytes.
    /// Requests with bodies larger than this are sent to the primary
    /// normally but NOT mirrored (a truncated body would produce
    /// misleading shadow behaviour). Default
    /// [`MIRROR_MAX_BODY_BYTES_DEFAULT`]. Set to 0 to
    /// explicitly skip body mirroring (headers-only mode).
    #[serde(default = "default_mirror_max_body_bytes")]
    pub max_body_bytes: u32,
}

/// `mirror.sample_percent` when a write leaves it out: every request.
pub const MIRROR_SAMPLE_PERCENT_DEFAULT: u8 = 100;

/// `mirror.timeout_ms` when a write leaves it out.
pub const MIRROR_TIMEOUT_MS_DEFAULT: u32 = 5_000;

/// `mirror.max_body_bytes` when a write leaves it out: 1 MiB.
pub const MIRROR_MAX_BODY_BYTES_DEFAULT: u32 = 1024 * 1024;

fn default_mirror_sample_percent() -> u8 {
    MIRROR_SAMPLE_PERCENT_DEFAULT
}

fn default_mirror_timeout_ms() -> u32 {
    MIRROR_TIMEOUT_MS_DEFAULT
}

fn default_mirror_max_body_bytes() -> u32 {
    MIRROR_MAX_BODY_BYTES_DEFAULT
}

/// Forward-authentication config: before proxying to upstream, issue a
/// sub-request to an external authentication service (Authelia,
/// Authentik, Keycloak, oauth2-proxy, ...) and honour its verdict.
///
/// Semantics (matches Traefik / Nginx `auth_request` / Caddy
/// `forward_auth` conventions):
///
/// - A `GET` request is sent to [`address`] with a standard header set
///   (Host as `X-Forwarded-Host`, client IP as `X-Forwarded-For`, the
///   original method and path as `X-Forwarded-Method`/`-Uri`, plus
///   cookies, `Authorization`, and `User-Agent` verbatim). These are
///   the five bits Authelia/Authentik need to identify the session and
///   make a decision.
/// - 2xx: the request is allowed to continue to the upstream. Any
///   header named in [`response_headers`] is copied from the auth
///   response into the upstream request (common: `Remote-User`,
///   `Remote-Groups`, `Remote-Email`).
/// - 3xx, 401 and 403: the verdict is forwarded verbatim to the client,
///   status, body and headers (hop-by-hop ones aside). Critical for
///   Authelia's login redirect, a 302 with a `Location`.
/// - Timeout, connection error or any other status: fail closed with
///   503.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuthConfig {
    /// Absolute URL of the auth service endpoint (scheme + host +
    /// optional port + path). Example: `http://authelia.internal:9091/api/verify`.
    pub address: String,
    /// Per-sub-request timeout in milliseconds. Applies to the total
    /// round-trip (connect + response). Default
    /// [`FORWARD_AUTH_TIMEOUT_MS_DEFAULT`].
    #[serde(default = "default_forward_auth_timeout_ms")]
    pub timeout_ms: u32,
    /// Header names to copy from the auth service's 2xx response into
    /// the upstream request. Empty = do not copy any (default).
    #[serde(default)]
    pub response_headers: Vec<String>,
    /// Cache successful (`Allow`) verdicts for this many milliseconds,
    /// keyed on everything the sub-request sends the auth service
    /// (method, host, URI, client address, `Cookie`, `Authorization`,
    /// `User-Agent`), and only for a request carrying a cookie: a
    /// verdict is reused only for a request the service would have been
    /// asked about identically. `0` (default) disables
    /// caching so every request is verified by the auth service - the
    /// correct behavior for strict zero-trust deployments.
    ///
    /// Only 2xx (`Allow`) verdicts are cached. `Deny` / `FailClosed`
    /// are always re-evaluated so a newly revoked session starts
    /// being denied immediately.
    ///
    /// Hard-capped at 60000 ms (60 s). Longer TTLs are rejected at
    /// the API validator because "revoked-session still allowed"
    /// grows more dangerous with TTL. Most Authelia / Authentik
    /// deployments use session lifetimes in the minutes-to-hours
    /// range; caching for up to 60 s is a good balance between
    /// removing the auth-service round-trip on hot paths and
    /// keeping revocation latency bounded.
    #[serde(default = "default_forward_auth_verdict_cache_ttl_ms")]
    pub verdict_cache_ttl_ms: u32,
}

/// `forward_auth.timeout_ms` when a write leaves it out.
pub const FORWARD_AUTH_TIMEOUT_MS_DEFAULT: u32 = 5_000;

/// `forward_auth.verdict_cache_ttl_ms` when a write leaves it out: no
/// verdict is reused.
pub const FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT: u32 = 0;

fn default_forward_auth_timeout_ms() -> u32 {
    FORWARD_AUTH_TIMEOUT_MS_DEFAULT
}

fn default_forward_auth_verdict_cache_ttl_ms() -> u32 {
    FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT
}

/// `mtls.required` when a write leaves it out.
pub const MTLS_REQUIRED_DEFAULT: bool = false;

fn default_mtls_required() -> bool {
    MTLS_REQUIRED_DEFAULT
}

/// Per-route token-bucket rate limit. Cross-worker under `--workers N`
/// via the lorica-limits `LocalBucket` + supervisor-synced
/// `AuthoritativeBucket` pair. See
/// `docs/architecture/worker-shared-state.md` § 6.
///
/// `capacity` is the burst allowance (tokens in the bucket); every
/// request consumes one token. `refill_per_sec` is the steady-state
/// admission rate. A request whose worker finds the local cache empty
/// is rejected with 429 `Too Many Requests`. Inter-worker drift is
/// bounded at `100 ms * N_workers` worth of tokens (sync interval).
///
/// When `scope = PerIp`, each client IP gets its own bucket. When
/// `scope = PerRoute`, a single shared bucket caps aggregate route
/// traffic regardless of client - useful to protect an origin that
/// cannot handle more than X rps total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Burst / token-bucket capacity. Must be `> 0`; the API rejects 0.
    pub capacity: u32,
    /// Refill rate in tokens/second. `0` disables refill (one-shot).
    pub refill_per_sec: u32,
    /// Keying strategy for per-client isolation.
    #[serde(default)]
    pub scope: RateLimitScope,
}

impl RateLimit {
    /// Synthesise a [`RateLimit`] from the legacy `rate_limit_rps` +
    /// optional `rate_limit_burst` fields (Story 8.10 AC #3). This is the
    /// single compatibility shim that lets the legacy per-route knobs run
    /// through the unified token-bucket path instead of the old sliding-
    /// window limiter.
    ///
    /// `capacity` follows the AC formula `burst.unwrap_or(rps)`, with one
    /// degenerate-input guard: a `Some(0)` burst is treated like an unset
    /// burst (so it never collapses the bucket to zero tokens, which would
    /// reject every request). `refill_per_sec` is the steady admission
    /// rate `rps`, and the scope is always `PerIp` to match the legacy
    /// per-`(route, ip)` keying.
    ///
    /// ```
    /// use lorica_config::models::{RateLimit, RateLimitScope};
    /// let rl = RateLimit::from_legacy(10, Some(25));
    /// assert_eq!(rl.capacity, 25);
    /// assert_eq!(rl.refill_per_sec, 10);
    /// assert_eq!(rl.scope, RateLimitScope::PerIp);
    /// ```
    pub fn from_legacy(rps: u32, burst: Option<u32>) -> RateLimit {
        RateLimit {
            capacity: burst.filter(|&b| b > 0).unwrap_or(rps).max(1),
            refill_per_sec: rps,
            scope: RateLimitScope::PerIp,
        }
    }
}

/// How a `RateLimit` partitions traffic across clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitScope {
    /// One bucket per `(route_id, client_ip)`. Default: protects
    /// against a single abusive client without penalising the rest.
    #[default]
    PerIp,
    /// Single bucket for the whole route. All clients compete for the
    /// same tokens. Use to cap aggregate traffic to a fragile origin.
    PerRoute,
}

/// Mutual-TLS client verification.
///
/// # HTTP-only listeners
///
/// mTLS enforcement is keyed on the downstream TLS digest
/// (`session.as_downstream().digest().ssl_digest`). Plaintext HTTP
/// connections have no TLS digest, so a route with `mtls.required =
/// true` served over an HTTP listener returns 496 unconditionally -
/// the request never carries a client cert to verify. This is
/// intentional (fail-closed), but confusing if the operator forgot
/// to also set `force_https = true` / `redirect_to`. Pair mTLS with
/// either an HTTPS-only listener or `force_https` so plaintext
/// clients are redirected to the TLS-terminating port.
///
/// # Requirements and constraints
///
/// Require connecting clients to present an X.509 certificate signed
/// by the configured CA bundle and, optionally, constrain which
/// certificate subjects are allowed.
///
/// The HTTPS listener trusts the union of every mTLS route's bundle,
/// with `allow_unauthenticated` so a client without a cert still
/// completes the handshake. A certificate it accepts may therefore come
/// from another route's CA, so the proxy layer verifies the chain again
/// against THIS route's bundle before it reads anything from the
/// certificate. A certificate that does not chain to this bundle is no
/// client identity on this route.
///
/// Two enforcement levels:
/// - `required = true`: the request is denied with 496 ("SSL
///   certificate required") if the client did not present a cert, and
///   with 495 ("SSL certificate error") if its cert does not chain to
///   this bundle. This is the zero-trust mode. Either becomes 421
///   ("Misdirected Request") when the request names another host than
///   the connection's TLS handshake did, so a client that coalesced or
///   reused a connection retries on one opened for this host.
/// - `required = false`: requests without a cert, or with one that does
///   not chain to this bundle, pass through as anonymous; requests with
///   a cert that does chain still get their organization checked
///   against the allowlist if one is configured. Useful for routes that
///   want to prefer-but-not-require client certs (mixed public + B2B).
///
/// `allowed_organizations` is an optional allowlist matched against the
/// cert subject's `O=` values. An empty list accepts any cert that
/// chains to the bundle. When non-empty, each `O=` value is compared
/// whole, case-sensitively, and a subject with several matches when one
/// of them is listed. On a route that is not `required`, the allowlist
/// refuses only certificates of this bundle that miss it: a client
/// without a certificate, or with another CA's, passes as anonymous, so
/// the allowlist restricts nobody who presents none.
///
/// Every certificate of `ca_cert_pem` is a trust anchor. A bundle that
/// carries a root trusts every CA that root signed, not only the
/// issuing CAs pasted beside it; to trust specific issuing CAs, the
/// bundle holds those and not their root. The dashboard's PEM
/// validation warns about such a bundle.
///
/// A change to `ca_cert_pem` reaches this route's check on reload. The
/// listener's union only changes on restart, because rustls server
/// configs are immutable after build: until then a certificate from a
/// CA no route trusted at startup fails the handshake. Toggling
/// `required` and editing `allowed_organizations` are both
/// hot-reloadable since those are enforced in the request path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtlsConfig {
    /// Concatenated PEM-encoded CA certificates that are allowed to
    /// issue client certs. Must contain at least one valid CERTIFICATE
    /// block. Empty / garbage PEM is rejected by the API validator.
    pub ca_cert_pem: String,
    /// When true, requests without a client certificate are rejected
    /// with 496, and requests whose certificate does not chain to
    /// `ca_cert_pem` with 495 (421 for either over a connection opened
    /// for another host). When false, both pass through as
    /// anonymous, and a certificate that does chain must still match
    /// the allowlist.
    #[serde(default = "default_mtls_required")]
    pub required: bool,
    /// Optional subject-organization allowlist. Empty = accept any
    /// cert that chains to `ca_cert_pem`. Each `O=` value of the
    /// subject is matched whole and case-sensitively; one listed value
    /// is enough.
    #[serde(default)]
    pub allowed_organizations: Vec<String>,
}

/// Whether a verified client certificate whose subject carries the
/// `O=` values `presented` passes the allowlist `allowed`: an empty
/// allowlist admits every verified certificate, otherwise one presented
/// value must equal one listed value, whole and case-sensitively.
///
/// The one predicate a route's mTLS check (`evaluate_mtls` in the binary)
/// and a terminating stream's client verification (Story 12.4, D-h)
/// share. Neither applies it to a client that presented no certificate.
///
/// ```
/// use lorica_config::models::organizations_admitted;
/// let allowed = vec!["Acme".to_string()];
/// assert!(organizations_admitted(&[], &["Anyone".to_string()]));
/// assert!(organizations_admitted(&allowed, &["Other".to_string(), "Acme".to_string()]));
/// assert!(!organizations_admitted(&allowed, &["acme".to_string()]));
/// assert!(!organizations_admitted(&allowed, &[]));
/// ```
pub fn organizations_admitted(allowed: &[String], presented: &[String]) -> bool {
    allowed.is_empty()
        || allowed
            .iter()
            .any(|listed| presented.iter().any(|value| value == listed))
}

/// Canary traffic split: send `weight_percent` of a route's requests to
/// a specific backend group, the rest fall through to the next split or
/// (if cumulative weights < 100) to the route's default backends.
///
/// Splits are evaluated in cumulative order with buckets assigned by
/// hashing the client IP together with the route ID:
///
/// ```text
///   splits = [A: 5%, B: 10%]
///   buckets = 0..=4 -> A, 5..=14 -> B, 15..=99 -> default
/// ```
///
/// Using the client IP (not a per-request random) makes the assignment
/// *sticky*: the same user stays on the same version across multiple
/// requests on the same route. Mixing the route ID prevents an unlucky
/// client from being in every service's canary bucket simultaneously
/// (which would happen if we hashed the IP alone).
///
/// Requests with no client IP - e.g. Unix-socket listeners used in
/// tests - skip the canary entirely and serve from the route defaults.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrafficSplit {
    /// Human-readable label; surfaced in dashboards and access logs.
    /// Optional but recommended so on-call can answer "which bucket?"
    /// at a glance.
    #[serde(default)]
    pub name: String,
    /// Percentage of eligible traffic that should hit this split.
    /// Valid range 0..=100. 0 is allowed (rule kept but inactive -
    /// useful while preparing a rollout).
    pub weight_percent: u8,
    /// Backends that serve this split. Must be non-empty for the split
    /// to actually divert traffic; an empty list means "match but do
    /// nothing" and is rejected by the API.
    #[serde(default)]
    pub backend_ids: Vec<String>,
}

/// A virtual host served by the proxy: hostname (+ optional aliases),
/// associated TLS certificate, the pool of backends behind it, and the
/// per-route policy knobs (timeouts, headers, WAF, cache, mTLS, ...).
///
/// `hostname` (and any entry in `hostname_aliases`) must be unique across
/// the whole route table - `ConfigStore::create_route` /
/// `update_route` reject inserts that would create a conflict.
/// `certificate_id` is a soft reference: if it points to a missing
/// [`Certificate`] the route will simply fail to terminate TLS at runtime
/// rather than at insert time.
///
/// Backends are linked separately through `route_backends`; see
/// `ConfigStore::link_route_backend`.
///
/// [`Certificate`]: super::certificate::Certificate
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Stable UUID; primary key for `ConfigStore::get_route` and the
    /// `route_backends` join table. Generated by the API on create.
    pub id: String,
    /// Primary hostname the route answers on (lowercase DNS name).
    /// Unique across the route table.
    pub hostname: String,
    /// URL path prefix the route answers under (e.g. `"/api"`).
    /// Requests to `https://{hostname}{path_prefix}...` land here.
    pub path_prefix: String,
    /// The route's backend treats paths case-insensitively (IIS, a
    /// case-insensitive file system). On, `path_prefix` and each path
    /// rule's `path` match a request path with ASCII case folded, under
    /// both readings the selection compares
    /// (`crate::route_selection::selects_alike_once_normalised`), so
    /// `/ADMIN` is served by a route on `/admin` and its controls rather
    /// than by a broader route without them. Off, case is significant,
    /// as it always was. The path the backend receives never changes.
    #[serde(default = "default_case_insensitive_paths")]
    pub case_insensitive_paths: bool,
    /// ID of the [`Certificate`] used to terminate TLS for this
    /// route. `None` means plaintext-only (HTTP listener).
    ///
    /// [`Certificate`]: super::certificate::Certificate
    pub certificate_id: Option<String>,
    /// Load-balancing policy across `route_backends`.
    pub load_balancing: LoadBalancing,
    /// Enables the WAF filter chain for this route.
    pub waf_enabled: bool,
    /// `Monitor` (log only) vs `Block` (reject 403) when a WAF rule
    /// fires.
    pub waf_mode: WafMode,
    /// Admin toggle. Disabled routes keep their config but are
    /// skipped by the router (404 for traffic hitting the host).
    pub enabled: bool,
    /// Force redirect to HTTPS on the plaintext port.
    #[serde(default = "default_force_https")]
    pub force_https: bool,
    /// Redirect host for route-level redirects (schema-less DNS
    /// name, validated via `validate_redirect_hostname`).
    #[serde(default)]
    pub redirect_hostname: Option<String>,
    /// Redirect target URL at route level. When set, every request
    /// on this route is rewritten to `{redirect_to}{path}{query}`.
    #[serde(default)]
    pub redirect_to: Option<String>,
    /// Extra hostnames the route answers on (DNS CNAME pattern).
    /// Must be unique across the route table, same rule as
    /// `hostname`. Wildcard entries (`*.example.com`) allowed.
    #[serde(default)]
    pub hostname_aliases: Vec<String>,
    /// Request headers added on the way to the upstream.
    #[serde(default)]
    pub proxy_headers: HashMap<String, String>,
    /// Response headers set on the way back to the client, replacing
    /// the upstream's header of the same name. A name the
    /// `security_headers` preset or the route's CORS answer also sets
    /// is sent with this value: the operator's own header wins. Only
    /// the `X-RateLimit-*` headers the rate limiter computes for the
    /// request override it.
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    /// Named security-header preset (`"strict"`, `"moderate"`,
    /// `"relaxed"`, `"none"`, or a custom preset's name). Its headers
    /// apply to every response except those `response_headers` names,
    /// which keep the route's own value.
    #[serde(default = "default_security_headers")]
    pub security_headers: String,
    /// Upstream connect timeout in seconds.
    #[serde(default = "default_connect_timeout_s")]
    pub connect_timeout_s: i32,
    /// Upstream read timeout in seconds.
    #[serde(default = "default_read_timeout_s")]
    pub read_timeout_s: i32,
    /// Upstream send timeout in seconds.
    #[serde(default = "default_send_timeout_s")]
    pub send_timeout_s: i32,
    /// If set, strip this prefix from the request path before
    /// forwarding (e.g. `"/api"` turns `/api/foo` into `/foo`).
    #[serde(default)]
    pub strip_path_prefix: Option<String>,
    /// If set, prepend this prefix to the request path before
    /// forwarding. Applied after `strip_path_prefix`.
    #[serde(default)]
    pub add_path_prefix: Option<String>,
    /// Regex pattern for path rewriting (e.g. `^/api/v1/(.*)`).
    /// Applied after strip/add prefix. Rust regex crate (linear time, ReDoS-safe).
    #[serde(default)]
    pub path_rewrite_pattern: Option<String>,
    /// Replacement string for regex rewrite (e.g. `/v2/$1`).
    #[serde(default)]
    pub path_rewrite_replacement: Option<String>,
    /// Whether the proxy emits an access log line per request on
    /// this route.
    #[serde(default = "default_access_log_enabled")]
    pub access_log_enabled: bool,
    /// Request headers removed before forwarding to the upstream.
    #[serde(default)]
    pub proxy_headers_remove: Vec<String>,
    /// Response headers removed before returning to the client.
    #[serde(default)]
    pub response_headers_remove: Vec<String>,
    /// Hard cap on request body size in bytes. `None` = no limit.
    #[serde(default)]
    pub max_request_body_bytes: Option<u64>,
    /// How many bytes of an inspectable request body the WAF may
    /// buffer on this route before the oversize path takes over.
    /// `None` = the crate default in `lorica-waf`.
    ///
    /// Per route rather than global because the memory cost is
    /// `value x concurrent inspectable requests on this route`: an
    /// API that legitimately posts 5 MB of JSON needs a wider window
    /// than the default, and granting it fleet-wide would multiply
    /// the worst case across every route that never needed it. It is
    /// not a body size limit; `max_request_body_bytes` is, and the
    /// two are independent. Content-Type gating decides whether a
    /// body is buffered at all, so this only widens the window for
    /// bodies the engine can actually parse.
    #[serde(default)]
    pub waf_body_scan_max_bytes: Option<u64>,
    /// Whether `Upgrade: websocket` requests are proxied.
    #[serde(default = "default_websocket_enabled")]
    pub websocket_enabled: bool,
    /// Per-client RPS rate-limit (see also the richer `rate_limit`
    /// struct below). `None` = unlimited.
    #[serde(default)]
    pub rate_limit_rps: Option<u32>,
    /// Burst / token-bucket capacity paired with `rate_limit_rps`.
    #[serde(default)]
    pub rate_limit_burst: Option<u32>,
    /// Per-route IP allow-list (CIDRs). Non-empty list rejects any
    /// client IP not in it.
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    /// Per-route IP deny-list (CIDRs). Rejects matching clients
    /// with 403.
    #[serde(default)]
    pub ip_denylist: Vec<String>,
    /// CORS `Access-Control-Allow-Origin` values (`*`, `null`, or
    /// explicit origins).
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    /// CORS `Access-Control-Allow-Methods` values (uppercase HTTP
    /// verbs).
    #[serde(default)]
    pub cors_allowed_methods: Vec<String>,
    /// CORS preflight `Access-Control-Max-Age` in seconds.
    #[serde(default)]
    pub cors_max_age_s: Option<i32>,
    /// Compresses eligible responses with one of
    /// `compression_encodings`, at that encoding's level.
    #[serde(default = "default_compression_enabled")]
    pub compression_enabled: bool,
    /// The content codings compression may use, most preferred first.
    /// A response is encoded with the first of them the client accepts
    /// (a quality above zero in its `Accept-Encoding`), whatever order
    /// the client lists them in. Never empty, never a coding twice
    /// ([`validate_compression_settings`]).
    #[serde(default = "default_compression_encodings")]
    pub compression_encodings: Vec<CompressionEncoding>,
    /// The gzip level, within [`CompressionEncoding::levels`].
    #[serde(default = "default_compression_level")]
    pub compression_gzip_level: u32,
    /// The Brotli quality, within [`CompressionEncoding::levels`].
    #[serde(default = "default_compression_level")]
    pub compression_brotli_level: u32,
    /// The zstd level, within [`CompressionEncoding::levels`].
    #[serde(default = "default_compression_level")]
    pub compression_zstd_level: u32,
    /// Retries after a failed upstream attempt: `N` makes up to `N + 1`
    /// attempts and `0` never retries. A failed connection is retried
    /// for any listed method; a reused keep-alive connection the backend
    /// closed before answering, only for an idempotent one. A response,
    /// 5xx included, and a timeout after the request was sent are never
    /// retried. `None` leaves the proxy's own fail-safe.
    #[serde(default)]
    pub retry_attempts: Option<u32>,
    /// Enables the in-proxy response cache on this route.
    #[serde(default = "default_cache_enabled")]
    pub cache_enabled: bool,
    /// Default cache entry TTL in seconds when the origin does not
    /// set one.
    #[serde(default = "default_cache_ttl_s")]
    pub cache_ttl_s: i32,
    /// Cap on cached response body size in bytes. Responses larger
    /// than this bypass the cache and stream through.
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: i64,
    /// Hard cap on concurrent connections on this route. `None` =
    /// unlimited.
    #[serde(default)]
    pub max_connections: Option<u32>,
    /// Slow-HTTP mitigation: a request whose header took longer than
    /// this many milliseconds to arrive, from its first byte to the end
    /// of the header block, is answered 408 and never reaches a backend.
    /// The route is only known once the header is complete, so this is
    /// judged then; the global `header_timeout_s` is what cuts a header
    /// that never completes. HTTP/1.x only. `0` disables it.
    #[serde(default = "default_slowloris_threshold_ms")]
    pub slowloris_threshold_ms: i32,
    /// Number of abusive requests over a sliding window before the
    /// auto-banner blocks the client IP. `None` = auto-ban off.
    #[serde(default)]
    pub auto_ban_threshold: Option<u32>,
    /// Ban duration in seconds applied by the auto-banner.
    #[serde(default = "default_auto_ban_duration_s")]
    pub auto_ban_duration_s: i32,
    /// Per-path overrides evaluated in declaration order after
    /// `header_rules` and `traffic_splits`.
    #[serde(default)]
    pub path_rules: Vec<PathRule>,
    /// Route-level short-circuit : respond with this HTTP status
    /// instead of proxying. Combine with `error_page_html`.
    #[serde(default)]
    pub return_status: Option<u16>,
    /// Enable cookie-based sticky sessions (session affinity).
    /// When enabled, a `LORICA_SRV` cookie is set with the backend ID.
    #[serde(default = "default_sticky_session")]
    pub sticky_session: bool,
    /// Username for the optional HTTP Basic auth gate. `None` =
    /// disabled.
    #[serde(default)]
    pub basic_auth_username: Option<String>,
    /// Argon2id hash of the Basic-auth password. Compared with
    /// constant-time verify on each request.
    #[serde(default)]
    pub basic_auth_password_hash: Option<String>,
    /// Cache-Control `stale-while-revalidate` window in seconds.
    #[serde(default = "default_stale_while_revalidate_s")]
    pub stale_while_revalidate_s: i32,
    /// Cache-Control `stale-if-error` window in seconds.
    #[serde(default = "default_stale_if_error_s")]
    pub stale_if_error_s: i32,
    /// HTTP methods `retry_attempts` applies to; a method not listed
    /// is never retried. Empty lists every method.
    #[serde(default)]
    pub retry_on_methods: Vec<String>,
    /// When true, the route returns 503 on every request without
    /// hitting the upstream. Combine with `error_page_html` for a
    /// custom maintenance page.
    #[serde(default)]
    pub maintenance_mode: bool,
    /// Operator-supplied HTML served for terminal status codes on
    /// this route. Sanitised through `ammonia` before rendering.
    #[serde(default)]
    pub error_page_html: Option<String>,
    /// Request header names that partition the cache for this route.
    /// Each listed header contributes its value to a variance key so
    /// different values get separate cache entries (e.g.
    /// `["Accept-Encoding"]` keeps gzip and identity responses separate).
    /// Merged with any `Vary` header the origin returns.
    #[serde(default)]
    pub cache_vary_headers: Vec<String>,
    /// Header-based routing rules. Evaluated before path rules; first match
    /// selects `matched_backends`. A later path rule with its own
    /// `backend_ids` overrides the header rule's selection.
    #[serde(default)]
    pub header_rules: Vec<HeaderRule>,
    /// Canary traffic splits. Evaluated AFTER header rules (header rules
    /// are explicit opt-in and should win) and BEFORE path rules (path
    /// rules are URL-specific and should win).
    #[serde(default)]
    pub traffic_splits: Vec<TrafficSplit>,
    /// Forward-auth config. When set, every request on this route is
    /// gated by a sub-request to the configured auth service. Evaluated
    /// after route match but before any backend selection, so a denied
    /// request never touches the upstream.
    #[serde(default)]
    pub forward_auth: Option<ForwardAuthConfig>,
    /// Request mirroring: fire-and-forget shadow copies to alternate
    /// backends. Evaluated after the primary upstream is committed;
    /// mirror failures never affect the primary response.
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    /// Response-body rewriting: buffer and apply search-and-replace
    /// rules to the upstream response body before it reaches the
    /// client (Nginx `sub_filter` equivalent). `None` = disabled.
    #[serde(default)]
    pub response_rewrite: Option<ResponseRewriteConfig>,
    /// mTLS client verification. When set, the TLS listener requires
    /// or accepts client certs signed by `ca_cert_pem`; the proxy then
    /// gates the request per route based on `required` and
    /// `allowed_organizations`. `None` = disabled (current default).
    #[serde(default)]
    pub mtls: Option<MtlsConfig>,
    /// Token-bucket rate limit. When set, every request on this route
    /// passes through a `LocalBucket::try_consume`. In worker mode the
    /// bucket is synced cross-worker via the supervisor (see
    /// `lorica_limits::AuthoritativeBucket`). `None` = unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
    /// Per-route GeoIP country filter. When set and the supervisor
    /// has loaded a `.mmdb` database, Lorica resolves the client IP
    /// to an ISO 3166-1 alpha-2 country code and enforces the
    /// configured mode (Allowlist / Denylist). Unknown country
    /// (reserved / private ranges, missing from the DB) falls
    /// through without blocking so legitimate clients behind a
    /// corporate NAT are not accidentally denied. `None` = filter
    /// disabled for this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<GeoIpConfig>,
    /// Per-route bot-protection challenge (v1.4.0 Epic 3). When set,
    /// `request_filter` evaluates the five bypass categories, then
    /// either issues / verifies the HMAC-signed verdict cookie or
    /// serves the mode-specific challenge page (Cookie refresh, JS
    /// proof-of-work, or image captcha). See
    /// `docs/architecture/bot-protection.md` for the full design.
    /// `None` = filter disabled for this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_protection: Option<BotProtectionConfig>,
    /// Per-route AI / LLM crawler deny-list policy (Story 8.2 AC #2).
    /// `None` and `Some(AiBotPolicy::Off)` are equivalent at the
    /// request-filter layer (no behaviour change). When `Some(Deny)`,
    /// matched AI crawlers receive 403 + `Retry-After: 86400` + the
    /// route's `error_page_html` (if set, else a hardcoded plain-text
    /// fallback). When `Some(Log)`, matches are allowed but counter +
    /// structured-log entries fire so operators can size up bot
    /// traffic before flipping to `Deny`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_bot_policy: Option<AiBotPolicy>,
    /// Per-route override for the global `ai_bot_treat_spoofed_as`
    /// setting (Story 8.2 AC #3). Applies only when the matched
    /// crawler's verification is `Rdns` or `IpRanges` and the
    /// verification fails (rDNS suffix mismatch / IP outside vendor
    /// CIDR list). `UaOnly` crawlers have no spoof signal and skip
    /// this fallback. `None` defers to the global setting (default
    /// `Deny`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_bot_spoofed_fallback: Option<SpoofedFallback>,
    /// Per-route opt-in to Lorica auto-serving `/robots.txt` (Story
    /// 8.2 AC #10). Default `false` preserves backward compatibility
    /// (existing deployments keep passthrough to backend). When
    /// `true`, GET `/robots.txt` is intercepted on this route and
    /// served from the merged crawler registry (built-in + custom
    /// enabled-on-this-route, filtered to entries with
    /// `ai_bot_policy != Off`).
    #[serde(default = "default_serve_robots_txt")]
    pub serve_robots_txt: bool,
    /// Free-form classification label so an operator can filter /
    /// group routes in the dashboard (e.g. `prod`, `staging`,
    /// `homelab`, `legacy`). Mirrors the `group_name` convention on
    /// Backend. Pure metadata: the proxy hot path never reads it, it
    /// is not in Prometheus labels (bounded-cardinality concern), it
    /// is not in the trace tags. Empty string = ungrouped. Same
    /// character rule as `Backend.group_name`: ASCII lowercase +
    /// digits + `-` / `_`, 1..=64 chars.
    #[serde(default)]
    pub group_name: String,
    /// Node names (Story 9.3 `cluster_nodes.name`) this route applies
    /// to. Empty means every node: a fleet-wide route. A follower
    /// whose own name is absent from a non-empty selector does not
    /// serve the route and deletes it on apply (Story 9.4 D11), and
    /// the same predicate scopes certificate distribution in Story
    /// 9.5. Same character rule as `group_name` per entry
    /// (ASCII lowercase + digits + `-` / `_`, 1..=64 chars), at most
    /// [`NODE_SELECTOR_MAX_ENTRIES`] entries.
    #[serde(default)]
    pub node_selector: Vec<String>,
    /// Who manages this route when it is not the operator (Story 10.4
    /// AC #8). `None` is operator-managed: every row written before
    /// the mark existed, and every row the dashboard creates. A
    /// `Some` is shown as a badge and refused in-place edits, so a
    /// manual fix is not silently overwritten by the next pipeline
    /// `PUT`. Replicates with the row so a follower's dashboard
    /// applies the same refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<ManagedBy>,
    /// First-insert timestamp (DB-assigned).
    pub created_at: DateTime<Utc>,
    /// Last-write timestamp (refreshed on every UPDATE).
    pub updated_at: DateTime<Utc>,
}

/// Per-route AI / LLM crawler deny-list policy (Story 8.2 AC #2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiBotPolicy {
    /// Disabled : no behaviour change, the AI-bot filter is a
    /// no-op for this route. Matches the absent-field semantic.
    #[default]
    Off,
    /// Reject matched AI crawlers with HTTP 403 + `Retry-After:
    /// 86400` + the route's `error_page_html` (if set, else a
    /// hardcoded plain-text fallback).
    Deny,
    /// Allow matched AI crawlers but increment the
    /// `lorica_ai_bot_total{action="log"}` counter and emit a
    /// structured log entry. Useful for sizing up bot traffic
    /// before flipping to `Deny`.
    Log,
}

/// Spoofed-bot fallback policy applied when a `Verification::Rdns`
/// or `Verification::IpRanges` crawler's verification fails (rDNS
/// suffix mismatch / IP outside vendor CIDR list). `UaOnly`
/// crawlers have no spoof signal and skip this fallback.
///
/// Used by both `GlobalSettings.ai_bot_treat_spoofed_as` (default
/// `Deny`) and per-route `Route.ai_bot_spoofed_fallback` override
/// (`None` defers to the global). Story 8.2 AC #3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpoofedFallback {
    /// Reject the request with the same 403 / `Retry-After`
    /// shape as the matched-crawler `Deny` path. Default global
    /// value : the typical operator deploying Story 8.2 wants to
    /// block spoofers.
    #[default]
    Deny,
    /// Allow the request but increment
    /// `lorica_ai_bot_total{action="spoofed"}` for visibility.
    Log,
    /// Allow the request silently (no Decision, no counter
    /// increment with `action="spoofed"`). Useful for
    /// high-noise environments where vendor IP-list staleness
    /// between Lorica patch releases generates frequent
    /// false-positives.
    Allow,
}

/// Mode for the per-route GeoIP filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpMode {
    /// Only countries in `countries` pass; everything else returns 403.
    Allowlist,
    /// Countries in `countries` return 403; everything else passes.
    Denylist,
}

/// Per-route GeoIP filter. Evaluated after connection pre-filter and
/// IP blocklist, before WAF (so cheap geographic rejection happens
/// before expensive regex matching). See `lorica::proxy_wiring`
/// request_filter for exact placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    /// Allowlist vs denylist semantics for `countries`.
    pub mode: GeoIpMode,
    /// ISO 3166-1 alpha-2 country codes (uppercase two-letter).
    /// API validation enforces the shape; empty list with
    /// `mode: Allowlist` would block everything and is rejected at
    /// write time.
    pub countries: Vec<String>,
}

impl GeoIpConfig {
    /// The most country codes a list holds once normalised: every ISO
    /// 3166-1 code fits, with room to spare.
    pub const COUNTRIES_MAX: usize = 300;

    /// The list in the form it is stored and matched in, or why it is
    /// refused: each code two ASCII letters, uppercased, deduplicated,
    /// blank entries dropped, at most [`GeoIpConfig::COUNTRIES_MAX`]; an
    /// allowlist left empty is refused, since it would block every
    /// client. The one rule the route handlers and `Stream::validate`
    /// apply, so a GeoIP list reaching the store by import or
    /// replication is held to what the API holds it to.
    ///
    /// # Errors
    ///
    /// The refusal, naming `geoip.countries`.
    ///
    /// ```rust
    /// use lorica_config::models::{GeoIpConfig, GeoIpMode};
    ///
    /// let raw = GeoIpConfig { mode: GeoIpMode::Denylist, countries: vec![" us ".into(), "US".into(), "fr".into()] };
    /// assert_eq!(raw.normalised().unwrap().countries, vec!["US", "FR"]);
    /// let empty = GeoIpConfig { mode: GeoIpMode::Allowlist, countries: Vec::new() };
    /// assert!(empty.normalised().is_err());
    /// ```
    pub fn normalised(&self) -> Result<GeoIpConfig, String> {
        let mut countries: Vec<String> = Vec::with_capacity(self.countries.len());
        for raw in &self.countries {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() != 2 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(format!(
                    "geoip.countries: '{trimmed}' is not a valid ISO 3166-1 alpha-2 code"
                ));
            }
            let upper = trimmed.to_ascii_uppercase();
            if !countries.contains(&upper) {
                countries.push(upper);
            }
        }
        if self.mode == GeoIpMode::Allowlist && countries.is_empty() {
            return Err(
                "geoip.countries: allowlist mode with empty country list would block every \
                 request. Use denylist mode or add at least one country"
                    .to_string(),
            );
        }
        if countries.len() > Self::COUNTRIES_MAX {
            return Err(format!(
                "geoip.countries: at most {} entries allowed",
                Self::COUNTRIES_MAX
            ));
        }
        Ok(GeoIpConfig {
            mode: self.mode,
            countries,
        })
    }

    /// Decide whether a given `country` (ISO 3166-1 alpha-2, any case)
    /// should be blocked by this filter. Pure / side-effect-free so
    /// the request filter can call it directly and unit tests can
    /// exhaustively exercise the allow / deny branches without
    /// standing up a proxy session.
    ///
    /// Semantics:
    /// - Allowlist: country MUST appear in `self.countries`; miss = block.
    /// - Denylist:  country MUST NOT appear in `self.countries`; hit = block.
    ///
    /// Case-insensitive: the persisted form is already uppercased by
    /// API validation but callers that get the country from another
    /// source (GeoIP DB reader returns uppercase ISO codes too) still
    /// get consistent behaviour if the comparison arms diverge.
    pub fn blocks(&self, country: &str) -> bool {
        let matched = self
            .countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(country));
        match self.mode {
            GeoIpMode::Allowlist => !matched,
            GeoIpMode::Denylist => matched,
        }
    }
}

/// Mode for the per-route bot-protection challenge. Ordered by
/// increasing user friction: `Cookie` is a passive refresh redirect,
/// `Javascript` runs a SHA-256 PoW in the browser, `Captcha` shows
/// an image the user types. Serialised lowercase on the API wire.
/// See `docs/architecture/bot-protection.md` § 3 for the rationale
/// behind the graded model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BotProtectionMode {
    /// Passive verdict-cookie refresh (no interactive step).
    Cookie,
    /// JavaScript proof-of-work run in the browser.
    Javascript,
    /// Image captcha typed by the user.
    Captcha,
}

/// Five-category bypass rule set. Each non-empty field is a
/// separate early-exit to the backend - the order of evaluation is
/// documented in the architecture doc § 6.3. A request matching ANY
/// rule skips the challenge entirely. Rules are additive: setting
/// `ip_cidrs` does not disable the other categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BotBypassRules {
    /// CIDRs (e.g. `"10.0.0.0/8"`, `"2001:db8::/32"`) that skip the
    /// challenge when the client IP matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidrs: Vec<String>,
    /// Autonomous System Numbers. Bypass when the client's resolved
    /// ASN (via rDNS + ASN database lookup; see story 3.5 for the
    /// lookup plumbing) is in this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asns: Vec<u32>,
    /// ISO 3166-1 alpha-2 country codes. Bypass when the GeoIP
    /// resolver returns one of these codes. Case-normalised
    /// uppercase by the API validator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    /// Regular expressions matched against the `User-Agent` request
    /// header. Each pattern must compile as a Rust `regex` crate
    /// regex (no lookahead / backreference). Operator typically
    /// pairs this with `rdns` for safety: UA alone is trivially
    /// spoofable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_agents: Vec<String>,
    /// Reverse-DNS suffixes (e.g. `"googlebot.com"`). Bypass when
    /// the client IP's PTR lookup returns a hostname ending in one
    /// of these suffixes AND a forward A/AAAA lookup on the PTR
    /// result returns the same client IP (forward confirmation is
    /// enforced by the request-filter implementation; see story
    /// 3.5. Without it a hostile resolver can spoof any PTR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rdns: Vec<String>,
}

impl BotBypassRules {
    /// True iff every category is empty. Used by the request-filter
    /// to short-circuit the bypass matrix evaluation.
    pub fn is_empty(&self) -> bool {
        self.ip_cidrs.is_empty()
            && self.asns.is_empty()
            && self.countries.is_empty()
            && self.user_agents.is_empty()
            && self.rdns.is_empty()
    }
}

/// Per-route bot-protection filter. Evaluated after GeoIP, before
/// forward_auth. See `docs/architecture/bot-protection.md` for the
/// wire format and threat model. Default field values match what
/// the dashboard offers when the operator enables the feature
/// without customising every knob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotProtectionConfig {
    /// Which challenge mode the proxy issues when the bypass matrix
    /// does not match.
    pub mode: BotProtectionMode,
    /// Verdict cookie lifetime in seconds. Default
    /// [`BOT_COOKIE_TTL_S_DEFAULT`]; the API validator caps it
    /// (`validation::route::BOT_COOKIE_TTL_MAX`) so a compromised
    /// cookie cannot outlive the cap regardless of operator
    /// misconfiguration.
    #[serde(default = "default_cookie_ttl_s")]
    pub cookie_ttl_s: u32,
    /// PoW difficulty (leading-zero bits of the SHA-256 result).
    /// Held to `validation::route::BOT_POW_DIFFICULTY_MIN..=MAX`.
    /// Default [`BOT_POW_DIFFICULTY_DEFAULT`], about an 800 ms median
    /// solve on desktop and 2 s on mobile. Ignored for non-Javascript modes
    /// but persisted so flipping modes does not lose the tuning.
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    /// Captcha code alphabet. Default excludes confusables and the
    /// two glyphs the default `captcha` crate font cannot render.
    /// API validator rejects a length outside
    /// `validation::route::BOT_CAPTCHA_ALPHABET_MIN..=MAX`, non-
    /// ASCII-printable chars, and duplicates. Ignored for non-
    /// Captcha modes but persisted.
    #[serde(default = "default_captcha_alphabet")]
    pub captcha_alphabet: String,
    /// Bypass matrix. All categories default to empty lists - the
    /// feature starts in "challenge every request" mode and the
    /// operator whitelists over time.
    #[serde(default)]
    pub bypass: BotBypassRules,
    /// Inverse country gate. When `Some(list)`, the challenge fires
    /// ONLY for requests whose resolved country is in the list;
    /// all other traffic passes through with no challenge. `None`
    /// means the filter applies to all traffic (the bypass rules
    /// are the only escape hatch). Codes normalised uppercase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_country: Option<Vec<String>>,
}

/// `bot_protection.cookie_ttl_s` when a write leaves it out: a day.
pub const BOT_COOKIE_TTL_S_DEFAULT: u32 = 86_400;

/// `bot_protection.pow_difficulty` when a write leaves it out.
pub const BOT_POW_DIFFICULTY_DEFAULT: u8 = 18;

/// `bot_protection.captcha_alphabet` when a write leaves it out: no
/// confusables (`0/O/1/l/I`), and none of the glyphs the bundled font
/// cannot render (`L/o`).
pub const BOT_CAPTCHA_ALPHABET_DEFAULT: &str =
    "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ";

fn default_cookie_ttl_s() -> u32 {
    BOT_COOKIE_TTL_S_DEFAULT
}

fn default_pow_difficulty() -> u8 {
    BOT_POW_DIFFICULTY_DEFAULT
}

fn default_captcha_alphabet() -> String {
    BOT_CAPTCHA_ALPHABET_DEFAULT.to_string()
}

/// Hard cap on [`Route::node_selector`] length. A selector names the
/// nodes a route is pinned to; a fleet large enough to need more than
/// this is better served by leaving the selector empty (fleet-wide)
/// and disabling the route where it must not run.
pub const NODE_SELECTOR_MAX_ENTRIES: usize = 64;

/// The ONE rule for a `node_selector` list: at most
/// [`NODE_SELECTOR_MAX_ENTRIES`] entries, each a node name over the
/// same alphabet as `group_name` (ASCII lowercase letters, digits, `-`
/// and `_`, 1..=64 characters).
///
/// A free function rather than only a method, because the rule is
/// enforced on both sides of the replication boundary: the management
/// API validates what an operator submits, and the follower validates
/// what arrives in a blob. Two copies would let the two drift, and a
/// selector the control plane accepts but a follower refuses aborts
/// the replication round for the entire fleet.
///
/// # Errors
///
/// Returns a human-readable message describing the first violated
/// rule, suitable for a `400 Bad Request` body.
pub fn validate_node_selector_names(names: &[String]) -> Result<(), String> {
    if names.len() > NODE_SELECTOR_MAX_ENTRIES {
        return Err(format!(
            "node_selector may not carry more than {NODE_SELECTOR_MAX_ENTRIES} node names"
        ));
    }
    for name in names {
        if name.is_empty() || name.len() > 64 {
            return Err("node_selector entries must be 1..=64 characters long".to_string());
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(
                "node_selector entries may only contain ASCII lowercase letters, \
                 digits, `-` and `_`"
                    .to_string(),
            );
        }
    }
    Ok(())
}

impl Route {
    /// The level `encoding` is compressed at on this route, brought into
    /// [`CompressionEncoding::levels`]. Every writer validates the
    /// stored value; the clamp is for a row that reached the database
    /// some other way, so it reaches no encoder out of range.
    pub fn compression_level(&self, encoding: CompressionEncoding) -> u32 {
        let levels = encoding.levels();
        self.stored_compression_level(encoding)
            .clamp(*levels.start(), *levels.end())
    }

    /// Applies [`validate_compression_settings`] to this route's
    /// compression fields.
    ///
    /// # Errors
    ///
    /// Returns the rule's message for the first field that breaks it.
    pub fn validate_compression(&self) -> Result<(), String> {
        validate_compression_settings(&self.compression_encodings, |encoding| {
            self.stored_compression_level(encoding)
        })
    }

    fn stored_compression_level(&self, encoding: CompressionEncoding) -> u32 {
        match encoding {
            CompressionEncoding::Gzip => self.compression_gzip_level,
            CompressionEncoding::Brotli => self.compression_brotli_level,
            CompressionEncoding::Zstd => self.compression_zstd_level,
        }
    }

    /// The route as an operator names it: its hostname, followed by its
    /// path prefix unless the route answers on the whole host:
    /// `app.example.com`, `app.example.com/api`.
    pub fn display_name(&self) -> String {
        match self.path_prefix.as_str() {
            "" | "/" => self.hostname.clone(),
            prefix => format!("{}{prefix}", self.hostname),
        }
    }

    /// Rewrite `hostname` and every alias to the form the store keeps
    /// and the proxy looks a request up by
    /// ([`crate::route_selection::canonical_hostname`]), dropping an
    /// alias that is then the hostname or an earlier alias again.
    ///
    /// ```
    /// use lorica_config::models::Route;
    /// # fn demo(mut route: Route) {
    /// route.hostname = "App.Example.com.".to_string();
    /// route.hostname_aliases = vec!["app.example.com".to_string()];
    /// route.canonicalise_names();
    /// assert_eq!(route.hostname, "app.example.com");
    /// assert!(route.hostname_aliases.is_empty());
    /// # }
    /// ```
    pub fn canonicalise_names(&mut self) {
        let mut names = [crate::route_selection::RouteNames::of(self)];
        crate::route_selection::canonicalise_route_names(&mut names);
        let [names] = names;
        self.hostname = names.hostname;
        self.hostname_aliases = names.aliases;
    }

    /// Whether this route is served by the node called `node_name`
    /// (Story 9.4 D11, AC #13): true when the selector is empty
    /// (fleet-wide) or names the node.
    ///
    /// ```
    /// use lorica_config::models::Route;
    /// # fn demo(mut route: Route) {
    /// route.node_selector = vec!["edge-1".to_string()];
    /// assert!(route.applies_to_node("edge-1"));
    /// assert!(!route.applies_to_node("edge-2"));
    /// route.node_selector.clear();
    /// assert!(route.applies_to_node("edge-2"));
    /// # }
    /// ```
    pub fn applies_to_node(&self, node_name: &str) -> bool {
        self.node_selector.is_empty() || self.node_selector.iter().any(|n| n == node_name)
    }

    /// Validate [`Route::node_selector`]: at most
    /// [`NODE_SELECTOR_MAX_ENTRIES`] entries, each one a non-empty
    /// node name over the same alphabet as `group_name` (ASCII
    /// lowercase letters, digits, `-` and `_`, 1..=64 chars).
    ///
    /// Returns a human-readable message suitable for a `400 Bad
    /// Request` body, the same shape as
    /// `GlobalSettings::validate_cross_fields`.
    ///
    /// # Errors
    ///
    /// Returns `Err` describing the first violated rule.
    pub fn validate_node_selector(&self) -> Result<(), String> {
        validate_node_selector_names(&self.node_selector)
    }

    /// Every backend the route's own fields name, each once: the
    /// `backend_ids` of its path rules, header rules, traffic splits and
    /// mirror. The route's default pool is not among them: it is linked
    /// through `route_backends`, outside the row.
    ///
    /// The fleet cut that decides which backends a node receives and the
    /// backend delete guard both read this list, so a backend a route
    /// selects through a rule is neither withheld from a node serving
    /// the route nor deleted from under it.
    pub fn backend_references(&self) -> Vec<&str> {
        let path_rules = self
            .path_rules
            .iter()
            .flat_map(|rule| rule.backend_ids.iter().flatten());
        let header_rules = self
            .header_rules
            .iter()
            .flat_map(|rule| rule.backend_ids.iter());
        let traffic_splits = self
            .traffic_splits
            .iter()
            .flat_map(|split| split.backend_ids.iter());
        let mirror = self
            .mirror
            .iter()
            .flat_map(|mirror| mirror.backend_ids.iter());
        let mut references: Vec<&str> = Vec::new();
        for id in path_rules
            .chain(header_rules)
            .chain(traffic_splits)
            .chain(mirror)
        {
            if !references.contains(&id.as_str()) {
                references.push(id.as_str());
            }
        }
        references
    }

    /// Return a clone of this route with any `Some(_)` field of `rule`
    /// merged on top (cache, rate-limit, headers, redirect, return
    /// status). `None` fields on the rule leave the route unchanged.
    /// Used by the proxy to resolve the effective config for a request
    /// once a [`PathRule`] has matched.
    pub fn with_path_rule_overrides(&self, rule: &PathRule) -> Route {
        let mut r = self.clone();
        if let Some(ref h) = rule.response_headers {
            r.response_headers = h.clone();
        }
        if let Some(ref h) = rule.response_headers_remove {
            r.response_headers_remove = h.clone();
        }
        if let Some(v) = rule.cache_enabled {
            r.cache_enabled = v;
        }
        if let Some(v) = rule.cache_ttl_s {
            r.cache_ttl_s = v;
        }
        let (rps, burst, structured) = self.rate_limit_fields_with(rule);
        r.rate_limit_rps = rps;
        r.rate_limit_burst = burst;
        r.rate_limit = structured;
        if rule.redirect_to.is_some() {
            r.redirect_to = rule.redirect_to.clone();
        }
        if rule.return_status.is_some() {
            r.return_status = rule.return_status;
        }
        r
    }

    /// Resolve the effective token-bucket rate limit for this route
    /// (Story 8.10 AC #3). The structured `rate_limit` struct wins when
    /// present; otherwise the legacy `rate_limit_rps` / `rate_limit_burst`
    /// pair is synthesised through [`RateLimit::from_legacy`]. A legacy
    /// `rate_limit_rps` of `0` (or absent) means "no limit" and yields
    /// `None`, so both engines now share a single admission path.
    pub fn effective_rate_limit(&self) -> Option<RateLimit> {
        resolve_rate_limit(
            self.rate_limit.clone(),
            self.rate_limit_rps,
            self.rate_limit_burst,
        )
    }

    /// The effective rate limit of a request that matched `rule`: the
    /// same answer as `self.with_path_rule_overrides(rule)
    /// .effective_rate_limit()`, without cloning the whole route on the
    /// request path. Both go through one private merge, so the limiter
    /// and the route snapshot later stages read cannot disagree.
    pub fn effective_rate_limit_with(&self, rule: &PathRule) -> Option<RateLimit> {
        let (rps, burst, structured) = self.rate_limit_fields_with(rule);
        resolve_rate_limit(structured, rps, burst)
    }

    /// The first path rule matching `request_path`, with its position in
    /// [`Route::path_rules`]. First match wins, as everywhere rules are
    /// evaluated.
    pub fn matching_path_rule(&self, request_path: &str) -> Option<(usize, &PathRule)> {
        self.path_rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(request_path, self.case_insensitive_paths))
    }

    /// Whether `path` falls under this route's `path_prefix`, ASCII case
    /// folded when [`Route::case_insensitive_paths`] is on: the test the
    /// route selection, and everything that asks which paths a route
    /// serves, applies.
    pub fn covers_path(&self, path: &str) -> bool {
        crate::route_selection::path_starts_with(
            path,
            &self.path_prefix,
            self.case_insensitive_paths,
        )
    }

    /// `(rate_limit_rps, rate_limit_burst, rate_limit)` once `rule` is
    /// layered on top of this route.
    fn rate_limit_fields_with(
        &self,
        rule: &PathRule,
    ) -> (Option<u32>, Option<u32>, Option<RateLimit>) {
        let rps = rule.rate_limit_rps.or(self.rate_limit_rps);
        let burst = rule.rate_limit_burst.or(self.rate_limit_burst);
        // Story 8.10 AC #5. The structured `rate_limit` wins over the
        // legacy pair, so a rule overriding `rate_limit_rps` must replace
        // it too; otherwise a route carrying a `rate_limit` struct would
        // keep enforcing the route-level bucket and silently ignore the
        // per-path override.
        let structured = if rule.rate_limit_rps.is_some() {
            rps.filter(|&r| r > 0)
                .map(|r| RateLimit::from_legacy(r, burst))
        } else {
            self.rate_limit.clone()
        };
        (rps, burst, structured)
    }
}

/// Structured limit first, then the legacy pair, where an `rps` of `0`
/// means no limit.
fn resolve_rate_limit(
    structured: Option<RateLimit>,
    rps: Option<u32>,
    burst: Option<u32>,
) -> Option<RateLimit> {
    structured.or_else(|| {
        rps.filter(|&r| r > 0)
            .map(|r| RateLimit::from_legacy(r, burst))
    })
}

/// `path_prefix` when a create leaves it out: the whole host.
pub const PATH_PREFIX_DEFAULT: &str = "/";

/// `security_headers` when a write leaves it out.
pub const SECURITY_HEADERS_DEFAULT: &str = "moderate";

/// `waf_enabled` when a create leaves it out.
pub const WAF_ENABLED_DEFAULT: bool = false;

/// `force_https` when a write leaves it out.
pub const FORCE_HTTPS_DEFAULT: bool = false;

/// `access_log_enabled` when a write leaves it out.
pub const ACCESS_LOG_ENABLED_DEFAULT: bool = true;

/// `websocket_enabled` when a write leaves it out.
pub const WEBSOCKET_ENABLED_DEFAULT: bool = true;

/// `compression_enabled` when a write leaves it out.
pub const COMPRESSION_ENABLED_DEFAULT: bool = false;

/// `cache_enabled` when a write leaves it out.
pub const CACHE_ENABLED_DEFAULT: bool = false;

/// `sticky_session` when a write leaves it out.
pub const STICKY_SESSION_DEFAULT: bool = false;

/// `serve_robots_txt` when a write leaves it out.
pub const SERVE_ROBOTS_TXT_DEFAULT: bool = false;

/// `case_insensitive_paths` when a write leaves it out.
pub const CASE_INSENSITIVE_PATHS_DEFAULT: bool = false;

fn default_security_headers() -> String {
    SECURITY_HEADERS_DEFAULT.to_string()
}

fn default_force_https() -> bool {
    FORCE_HTTPS_DEFAULT
}

fn default_cache_enabled() -> bool {
    CACHE_ENABLED_DEFAULT
}

fn default_sticky_session() -> bool {
    STICKY_SESSION_DEFAULT
}

fn default_serve_robots_txt() -> bool {
    SERVE_ROBOTS_TXT_DEFAULT
}

fn default_case_insensitive_paths() -> bool {
    CASE_INSENSITIVE_PATHS_DEFAULT
}

/// `stale_while_revalidate_s` when a write leaves it out.
pub const STALE_WHILE_REVALIDATE_S_DEFAULT: i32 = 10;

/// `stale_if_error_s` when a write leaves it out.
pub const STALE_IF_ERROR_S_DEFAULT: i32 = 60;

/// `connect_timeout_s` when a write leaves it out.
pub const CONNECT_TIMEOUT_S_DEFAULT: i32 = 5;

/// `read_timeout_s` when a write leaves it out.
pub const READ_TIMEOUT_S_DEFAULT: i32 = 60;

/// `send_timeout_s` when a write leaves it out.
pub const SEND_TIMEOUT_S_DEFAULT: i32 = 60;

/// `cache_ttl_s` when a write leaves it out.
pub const CACHE_TTL_S_DEFAULT: i32 = 300;

/// `cache_max_bytes` when a write leaves it out: 50 MiB.
pub const CACHE_MAX_BYTES_DEFAULT: i64 = 50 * 1024 * 1024;

/// `slowloris_threshold_ms` when a write leaves it out.
pub const SLOWLORIS_THRESHOLD_MS_DEFAULT: i32 = 5_000;

/// `auto_ban_duration_s` when a write leaves it out: an hour.
pub const AUTO_BAN_DURATION_S_DEFAULT: i32 = 3_600;

/// How much of an inspectable request body the WAF scans on a route
/// whose `waf_body_scan_max_bytes` is unset: 1 MiB. Applied by the
/// proxy at request time, not stored on the route.
pub const WAF_BODY_SCAN_MAX_BYTES_DEFAULT: u64 = 1024 * 1024;

fn default_stale_while_revalidate_s() -> i32 {
    STALE_WHILE_REVALIDATE_S_DEFAULT
}

fn default_stale_if_error_s() -> i32 {
    STALE_IF_ERROR_S_DEFAULT
}

fn default_connect_timeout_s() -> i32 {
    CONNECT_TIMEOUT_S_DEFAULT
}

fn default_read_timeout_s() -> i32 {
    READ_TIMEOUT_S_DEFAULT
}

fn default_send_timeout_s() -> i32 {
    SEND_TIMEOUT_S_DEFAULT
}

fn default_access_log_enabled() -> bool {
    ACCESS_LOG_ENABLED_DEFAULT
}

fn default_websocket_enabled() -> bool {
    WEBSOCKET_ENABLED_DEFAULT
}

fn default_compression_enabled() -> bool {
    COMPRESSION_ENABLED_DEFAULT
}

fn default_cache_ttl_s() -> i32 {
    CACHE_TTL_S_DEFAULT
}

fn default_cache_max_bytes() -> i64 {
    CACHE_MAX_BYTES_DEFAULT
}

fn default_slowloris_threshold_ms() -> i32 {
    SLOWLORIS_THRESHOLD_MS_DEFAULT
}

fn default_auto_ban_duration_s() -> i32 {
    AUTO_BAN_DURATION_S_DEFAULT
}

/// A default of this module under its constant's name: an integer
/// (the type's default), a flag or a text.
#[derive(Debug, Clone, Copy)]
pub struct NamedDefault<T = i64> {
    /// The constant's name in this module.
    pub name: &'static str,
    /// Its value.
    pub value: T,
}

/// `$constant` under its own name, so the name a surface exports cannot
/// drift from the value it reads; an integer is widened to `i64`.
macro_rules! named_default {
    ($constant:ident) => {
        NamedDefault {
            name: stringify!($constant),
            value: $constant as i64,
        }
    };
    ($constant:ident as is) => {
        NamedDefault {
            name: stringify!($constant),
            value: $constant,
        }
    };
}

/// The value each numeric field of a route, and of its nested
/// configurations, takes when a write leaves it out: every public
/// integer constant of this module named `*_DEFAULT`. The dashboard's
/// route form starts a new route from them and marks a field that
/// differs (`route-bounds.generated.ts`, rendered from this table by
/// `lorica-api/tests/route_bounds_fixture.rs`, which also refuses such
/// a constant left out of it).
pub const ROUTE_NUMERIC_DEFAULTS: &[NamedDefault] = &[
    named_default!(CONNECT_TIMEOUT_S_DEFAULT),
    named_default!(READ_TIMEOUT_S_DEFAULT),
    named_default!(SEND_TIMEOUT_S_DEFAULT),
    named_default!(CACHE_TTL_S_DEFAULT),
    named_default!(CACHE_MAX_BYTES_DEFAULT),
    named_default!(SLOWLORIS_THRESHOLD_MS_DEFAULT),
    named_default!(AUTO_BAN_DURATION_S_DEFAULT),
    named_default!(WAF_BODY_SCAN_MAX_BYTES_DEFAULT),
    named_default!(STALE_WHILE_REVALIDATE_S_DEFAULT),
    named_default!(STALE_IF_ERROR_S_DEFAULT),
    named_default!(FORWARD_AUTH_TIMEOUT_MS_DEFAULT),
    named_default!(FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT),
    named_default!(MIRROR_SAMPLE_PERCENT_DEFAULT),
    named_default!(MIRROR_TIMEOUT_MS_DEFAULT),
    named_default!(MIRROR_MAX_BODY_BYTES_DEFAULT),
    named_default!(RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT),
    named_default!(BOT_COOKIE_TTL_S_DEFAULT),
    named_default!(BOT_POW_DIFFICULTY_DEFAULT),
];

/// The value each on/off field of a route, and of its nested
/// configurations, takes when a write leaves it out: every public
/// `bool` constant of this module named `*_DEFAULT`, rendered for the
/// dashboard's route form as [`ROUTE_NUMERIC_DEFAULTS`] is.
pub const ROUTE_FLAG_DEFAULTS: &[NamedDefault<bool>] = &[
    named_default!(WAF_ENABLED_DEFAULT as is),
    named_default!(FORCE_HTTPS_DEFAULT as is),
    named_default!(ACCESS_LOG_ENABLED_DEFAULT as is),
    named_default!(WEBSOCKET_ENABLED_DEFAULT as is),
    named_default!(COMPRESSION_ENABLED_DEFAULT as is),
    named_default!(CACHE_ENABLED_DEFAULT as is),
    named_default!(STICKY_SESSION_DEFAULT as is),
    named_default!(SERVE_ROBOTS_TXT_DEFAULT as is),
    named_default!(CASE_INSENSITIVE_PATHS_DEFAULT as is),
    named_default!(MTLS_REQUIRED_DEFAULT as is),
];

/// The value each text field of a route, and of its nested
/// configurations, takes when a write leaves it out: every public
/// `&str` constant of this module named `*_DEFAULT`, rendered for the
/// dashboard's route form as [`ROUTE_NUMERIC_DEFAULTS`] is.
pub const ROUTE_TEXT_DEFAULTS: &[NamedDefault<&str>] = &[
    named_default!(PATH_PREFIX_DEFAULT as is),
    named_default!(SECURITY_HEADERS_DEFAULT as is),
    named_default!(RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT as is),
    named_default!(BOT_CAPTCHA_ALPHABET_DEFAULT as is),
];

#[cfg(test)]
mod geoip_config_tests {
    use super::{GeoIpConfig, GeoIpMode};

    fn cfg(mode: GeoIpMode, countries: &[&str]) -> GeoIpConfig {
        GeoIpConfig {
            mode,
            countries: countries.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn denylist_blocks_listed_country() {
        let c = cfg(GeoIpMode::Denylist, &["US", "CN"]);
        assert!(c.blocks("US"));
        assert!(c.blocks("CN"));
    }

    #[test]
    fn denylist_passes_unlisted_country() {
        let c = cfg(GeoIpMode::Denylist, &["US", "CN"]);
        assert!(!c.blocks("FR"));
        assert!(!c.blocks("JP"));
    }

    #[test]
    fn allowlist_passes_listed_country() {
        let c = cfg(GeoIpMode::Allowlist, &["FR", "DE"]);
        assert!(!c.blocks("FR"));
        assert!(!c.blocks("DE"));
    }

    #[test]
    fn allowlist_blocks_unlisted_country() {
        let c = cfg(GeoIpMode::Allowlist, &["FR", "DE"]);
        assert!(c.blocks("US"));
        assert!(c.blocks("CN"));
    }

    #[test]
    fn case_insensitive_match() {
        // The GeoIP reader returns uppercase codes and the API
        // validator uppercases on write, but this guarantees callers
        // that somehow pass lowercase still get consistent behaviour.
        let c = cfg(GeoIpMode::Denylist, &["US"]);
        assert!(c.blocks("us"));
        assert!(c.blocks("uS"));
        assert!(c.blocks("Us"));
    }

    #[test]
    fn denylist_with_empty_list_passes_everything() {
        // Legal no-op, kept as a shape so the route can be toggled
        // on quickly by adding entries later.
        let c = cfg(GeoIpMode::Denylist, &[]);
        assert!(!c.blocks("US"));
        assert!(!c.blocks("FR"));
    }

    #[test]
    fn allowlist_with_empty_list_blocks_everything() {
        // API validation rejects this shape at write time; the
        // runtime would still have to cope if a migration or manual
        // edit bypasses the API. Verifies the safe-by-default
        // behaviour.
        let c = cfg(GeoIpMode::Allowlist, &[]);
        assert!(c.blocks("US"));
        assert!(c.blocks("FR"));
    }
}
