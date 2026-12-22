// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Pure helpers extracted from `proxy_wiring.rs` (audit M-8 step 5).
//!
//! Stateless / single-static functions that are unit-testable in
//! isolation. Grouped here rather than spread across many tiny
//! modules:
//!   - HTML sanitization regexes + `sanitize_html` (used to render
//!     custom error pages and the WAF block page without XSS).
//!   - `extract_host` (Host header / URI authority pick) and
//!     `request_host` (the name in it, as routes are looked up).
//!   - `match_header_rule_backends` (header-based routing override
//!     selection).
//!   - `route_client_cert` + `evaluate_mtls` (per-route mTLS chain
//!     verification and policy gate).
//!   - `canary_bucket` + `pick_traffic_split_backends` (canary
//!     traffic split assignment, FNV-1a deterministic).
//!   - `cache_vary_for_request` + `compute_cache_variance` (cache
//!     partitioning by request headers).

// `Arc` + `Backend` are only consumed by the `#[cfg(test)]` helpers
// below (`match_header_rule_backends`, `pick_traffic_split_backends`).
// Gating their `use`s keeps `-D unused-imports` clean in lib builds.
#[cfg(test)]
use std::sync::Arc;

use lorica_cache::key::HashBinary;
use lorica_cache::{CacheMeta, VarianceBuilder};
use lorica_config::models::{organizations_admitted, Route};
use lorica_proxy::Session;
use once_cell::sync::Lazy;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::compression::cached_accept_encoding;
#[cfg(test)]
use super::Backend;
use super::MtlsEnforcer;

/// Singleton `ammonia::Builder` configured for the operator-supplied
/// `error_page_html` use case. Built once at first access (Lazy) so the
/// `HashMap` allocations happen outside the hot path.
///
/// Replaces the regex-based sanitizer that used to live in this module
/// (3-pass strip of `<script>`, `on*=`, `javascript:`). Regex HTML
/// filters are historically contournable via `<svg onload>`, HTML
/// malformé, encoded bypasses. ammonia parses the input through
/// `html5ever` and walks the DOM against an allow-list, so the attack
/// surface collapses onto what the Servo team already hardens (v1.5.0
/// audit finding HIGH-1).
///
/// Policy:
/// - Default ammonia allow-list covers the structural + inline tags
///   operators need for readable error pages (h1..h6, p, div, span,
///   strong, em, code, pre, ul, ol, li, br, hr, a, blockquote, etc).
/// - Explicitly allows the document-level tags (`html`, `head`, `body`,
///   `title`) so an operator can supply a full standalone document.
///   These carry no scripting semantics on their own.
/// - `<style>`, `<link>`, `<script>`, `<iframe>`, `<object>`, `<embed>`,
///   `<meta>`, `<base>`, `<form>`, `<input>` are rejected (kept out of
///   the default allow-list and not re-added here).
/// - URL schemes on `href` / `src` restricted to `http`, `https`,
///   `mailto`. `javascript:`, `data:`, `file:`, `vbscript:` are
///   rejected. (Ammonia defaults already reject `javascript:`; we
///   tighten to an explicit allow-list.)
/// - Event handler attributes (`on*=`) never survive parsing.
/// - `<a>` gets `rel="noopener noreferrer"` forced + target-restricted
///   (ammonia default for external links).
static SANITIZER: Lazy<ammonia::Builder<'static>> = Lazy::new(|| {
    let mut b = ammonia::Builder::default();

    // Structural document tags. ammonia's default strips these because
    // in a CMS-comment / wiki-edit context they are noise; here we
    // serve the sanitized HTML as the FULL response body, so an
    // operator who supplies `<html><body>...` should see it preserved.
    let mut extra_tags: HashSet<&'static str> = HashSet::new();
    extra_tags.insert("html");
    extra_tags.insert("head");
    extra_tags.insert("body");
    extra_tags.insert("title");
    b.add_tags(extra_tags);

    // Tighten URL schemes: ammonia default is fairly permissive
    // (http, https, mailto, tel, ...). For an error page served from
    // a reverse proxy, `tel:` and friends have no business use, so we
    // cap to the minimum set.
    let mut schemes: HashSet<&'static str> = HashSet::new();
    schemes.insert("http");
    schemes.insert("https");
    schemes.insert("mailto");
    b.url_schemes(schemes);

    // Lock down `href` / `src` to the scheme allow-list above and
    // keep relative URLs disabled - the error page is served from
    // an arbitrary origin and a relative link would chase that.
    b.url_relative(ammonia::UrlRelative::Deny);

    // Per-tag attribute allow-list stays on the default. We do NOT
    // re-add `style` on any tag - inline CSS is a known XSS vector
    // via `background-image: url(javascript:...)` on some old
    // browsers and `expression()` on IE. Operators who need styling
    // should ship the CSS externally in a dedicated hosted page.
    let _ = HashMap::<&str, HashSet<&str>>::new();

    b
});

/// Sanitize operator-supplied HTML before rendering it as an error
/// page body. Whitelist-based via ammonia; rejects scripts, event
/// handlers, `javascript:` / `data:` URIs, `<style>`, `<link>`,
/// `<iframe>`, etc.
///
/// Input size is capped upstream by `validate_error_page_html`
/// (128 KiB, see `lorica-api`). We do NOT re-check the size here;
/// the API has already rejected oversize payloads before they are
/// persisted.
pub(crate) fn sanitize_html(html: &str) -> String {
    SANITIZER.clean(html).to_string()
}

pub(crate) fn extract_host(req: &lorica_http::RequestHeader) -> &str {
    req.headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri.authority().map(|a| a.as_str()))
        .unwrap_or("")
}

/// A `Host` (or URI authority) that is not a host followed by nothing or
/// a port, or that opens an IPv6 literal with `[` and is not
/// `[address]`. Refused with 400: routed by the host alone, it would
/// reach that route's backend, and its forward-auth service as
/// `X-Forwarded-Host`, carrying whatever followed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MalformedHost;

/// The host a request names, as routes are looked up: [`extract_host`]
/// without its port, in `route_selection::canonical_hostname` form.
/// Borrowed when the client sent it canonical, as browsers do, and
/// without an allocation for a DNS name. An IPv6 literal is reduced to
/// its RFC 5952 spelling, the one a route stores it in. What is
/// forwarded upstream is [`extract_host`], untouched.
///
/// `request_filter` computes it once and keeps it in
/// `RequestCtx::request_host` for every later stage.
///
/// # Errors
///
/// [`MalformedHost`] when what follows the host is not nothing or `:`
/// and a port from 1 to 65535 in decimal digits (`app.example.com:junk`,
/// `192.0.2.10:443junk`, `host:`, `host:0`, `host:+80`), when a port
/// follows no host (`:443`; an empty value still names no host and
/// falls to the catch-all), when the host holds a byte that starts another
/// part of a URL (`app.example.com/reports`), or when it starts with `[` and is not
/// an IPv6 address in brackets (`[2001:db8::1]junk`,
/// `[fe80::1%25eth0]`). The value is the `Host`
/// header, or on HTTP/2 the `:authority` it must equal, as
/// [`extract_host`] reads it.
pub(crate) fn request_host(
    req: &lorica_http::RequestHeader,
) -> Result<Cow<'_, str>, MalformedHost> {
    let authority = extract_host(req);
    let host = host_without_port(authority);
    let port_is_valid = match &authority[host.len()..] {
        "" => true,
        rest => rest.strip_prefix(':').is_some_and(|port| {
            (1..=5).contains(&port.len())
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        }),
    };
    let host_is_only_a_host = !host
        .bytes()
        .any(|b| b.is_ascii_control() || b" /\\?#@".contains(&b));
    let bracket_is_an_address = !host.starts_with('[')
        || host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
    let host_is_named = !host.is_empty() || authority.is_empty();
    if !port_is_valid || !bracket_is_an_address || !host_is_named || !host_is_only_a_host {
        return Err(MalformedHost);
    }
    Ok(lorica_config::route_selection::canonical_hostname(host))
}

/// `path` as the backend receives it once `route.strip_path_prefix` is
/// cut off: unchanged unless it starts with that prefix, compared as the
/// route's own prefix is ([`lorica_config::route_selection::path_starts_with`]),
/// so a route that folds case strips every spelling it was selected
/// for; `/` added in front of what is left when that does not start
/// with one.
pub(crate) fn path_after_strip<'a>(path: &'a str, route: &Route) -> Cow<'a, str> {
    let Some(strip) = route.strip_path_prefix.as_deref() else {
        return Cow::Borrowed(path);
    };
    if !lorica_config::route_selection::path_starts_with(path, strip, route.case_insensitive_paths)
    {
        return Cow::Borrowed(path);
    }
    // `path_starts_with` folds ASCII bytes only, so the prefix ends on a
    // character boundary of `path` too.
    let rest = &path[strip.len()..];
    if rest.starts_with('/') {
        Cow::Borrowed(rest)
    } else {
        Cow::Owned(format!("/{rest}"))
    }
}

/// `authority` without its `:port`. An IPv6 literal keeps its brackets
/// and every colon inside them (`[2001:db8::1]:8443` is
/// `[2001:db8::1]`); a bracket left open is returned whole. Whatever
/// follows the closing bracket is dropped unread: [`request_host`] is
/// where a malformed one is refused.
pub(crate) fn host_without_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        return match authority.find(']') {
            Some(close) => &authority[..=close],
            None => authority,
        };
    }
    authority
        .split_once(':')
        .map_or(authority, |(host, _port)| host)
}

/// The address a request is attributed to, and whether it was read
/// from `X-Forwarded-For` rather than taken from the TCP peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForwardedClient {
    /// The client address every per-IP control keys on.
    pub ip: std::net::IpAddr,
    /// Whether `ip` came from an `X-Forwarded-For` entry.
    pub via_forwarded_for: bool,
}

impl ForwardedClient {
    /// The connection's own client address, `X-Forwarded-For` unread.
    /// An IPv4-mapped address is the IPv4 address it carries.
    pub(crate) fn peer(peer: std::net::IpAddr) -> Self {
        Self {
            ip: peer.to_canonical(),
            via_forwarded_for: false,
        }
    }
}

/// Resolve the client of a request that reached Lorica from `peer`.
///
/// A request reaches this walk only once `filters::forwarded_for_is_trusted`
/// admits its connection, which also refuses one whose client address
/// came from a PROXY header (Story 12.8 D-g).
///
/// `X-Forwarded-For` is read only when `peer` is in `trusted`, and then
/// from the right: each entry was written by the hop to its right, so an
/// entry is believed only while its writer is trusted. The walk stops at
/// the first entry that is not a trusted proxy, which is the client. The
/// leftmost entry is never taken on its own: a proxy that appends to the
/// header (nginx `$proxy_add_x_forwarded_for`, most load balancers)
/// leaves whatever the client sent on the left, so reading it there
/// would let any client choose the address its bans, rate limits and
/// WAF whitelist are checked against.
///
/// Every `X-Forwarded-For` field line counts, in order, as one list, and
/// each comma-separated entry is decoded on its own: proxies merge the
/// client's value and their own append into one line, so a byte the
/// client sent that is not text must spoil only the client's entries,
/// never the trusted hop's. An entry is an IP literal, optionally with a
/// port (`192.0.2.1:4711`, `[2001:db8::1]:4711`); an IPv4-mapped IPv6
/// entry is read as the IPv4 address it carries. An entry that is not an
/// address ends the walk at the trusted hop that wrote it: that hop is
/// the last address known not to come from the client. Only the entries
/// the walk reaches are parsed.
pub(crate) fn forwarded_client(
    peer: std::net::IpAddr,
    req: &lorica_http::RequestHeader,
    trusted: &[ipnet::IpNet],
) -> ForwardedClient {
    let is_trusted = |ip: &std::net::IpAddr| trusted.iter().any(|net| net.contains(ip));
    let mut client = ForwardedClient::peer(peer);
    if !is_trusted(&client.ip) {
        return client;
    }
    let entries = req
        .headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|entry| !entry.is_empty());
    for entry in entries {
        let Some(ip) = parse_forwarded_entry(entry) else {
            break;
        };
        client = ForwardedClient {
            ip,
            via_forwarded_for: true,
        };
        if !is_trusted(&ip) {
            break;
        }
    }
    client
}

fn parse_forwarded_entry(entry: &[u8]) -> Option<std::net::IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?;
    entry
        .parse::<std::net::IpAddr>()
        .or_else(|_| entry.parse::<std::net::SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// The `X-Forwarded-For` value sent upstream: every field line the
/// request carried, in order, joined into one list, then `peer`. Reading
/// only the first line would drop a line a front proxy added, leaving the
/// backend the client-written entries alone.
pub(crate) fn upstream_forwarded_for(req: &lorica_http::RequestHeader, peer: &str) -> Vec<u8> {
    let mut value: Vec<u8> = Vec::new();
    for line in req.headers.get_all("x-forwarded-for") {
        value.extend_from_slice(line.as_bytes());
        value.extend_from_slice(b", ");
    }
    value.extend_from_slice(peer.as_bytes());
    value
}

/// The one `Cookie` field line sent upstream when the request carried
/// several, as HTTP/2 allows (RFC 9113 section 8.2.3): every line, in
/// order, joined with `"; "`. `None` when there is at most one line,
/// which is forwarded as it is.
///
/// Joined as bytes: a cookie value may hold obs-text, and reading each
/// line through `to_str` dropped such a line from the merge.
pub(crate) fn merged_cookie_field(req: &lorica_http::RequestHeader) -> Option<Vec<u8>> {
    let mut lines = req.headers.get_all("cookie").iter();
    let first = lines.next()?;
    let second = lines.next()?;
    let mut merged = Vec::with_capacity(first.len() + 2 + second.len());
    merged.extend_from_slice(first.as_bytes());
    for line in std::iter::once(second).chain(lines) {
        merged.extend_from_slice(b"; ");
        merged.extend_from_slice(line.as_bytes());
    }
    Some(merged)
}

/// The scheme `X-Forwarded-Proto` names in `req`. The caller reads it
/// under the same rule as `X-Forwarded-For`,
/// `filters::forwarded_for_is_trusted`: only from a socket peer in
/// `trusted_proxies`, and never on a connection whose client address came
/// from a PROXY header. From any other connection the header is the
/// client's own claim, and believing it would let a plain-HTTP client
/// skip `force_https` and tell the backend its connection was encrypted.
///
/// Only `http` or `https`, in any case, is read. Any other value is
/// ignored, so it can never become the scheme of a `Location` Lorica
/// writes.
pub(crate) fn forwarded_proto(req: &lorica_http::RequestHeader) -> Option<&'static str> {
    let value = req.headers.get("x-forwarded-proto")?.as_bytes();
    if value.eq_ignore_ascii_case(b"https") {
        Some("https")
    } else if value.eq_ignore_ascii_case(b"http") {
        Some("http")
    } else {
        None
    }
}

/// How a route's CORS origin list answers one request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CorsOriginAnswer<'a> {
    /// The `Access-Control-Allow-Origin` value, `None` to send none.
    pub allow_origin: Option<&'a str>,
    /// Whether the answer depends on the request's `Origin`, so the
    /// response must carry `Vary: Origin` for a shared cache.
    pub vary_on_origin: bool,
}

/// The CORS origin answer for a request whose `Origin` header reads
/// `request_origin`, under the route's `allowed` list.
///
/// `Access-Control-Allow-Origin` holds a single origin or `*`, never a
/// list, so a list naming several origins is answered by echoing the
/// request's own `Origin` when the list names it and with no header
/// otherwise. A `*` entry answers `*` to every request, and that answer
/// does not vary. Origins compare ASCII case-insensitively, as the
/// scheme and host they are made of do.
pub(crate) fn cors_allow_origin<'a>(
    allowed: &'a [String],
    request_origin: Option<&'a str>,
) -> CorsOriginAnswer<'a> {
    if allowed.is_empty() {
        return CorsOriginAnswer {
            allow_origin: None,
            vary_on_origin: false,
        };
    }
    if allowed.iter().any(|o| o.trim() == "*") {
        return CorsOriginAnswer {
            allow_origin: Some("*"),
            vary_on_origin: false,
        };
    }
    let allow_origin = request_origin.filter(|origin| {
        allowed
            .iter()
            .any(|o| o.trim().eq_ignore_ascii_case(origin.trim()))
    });
    CorsOriginAnswer {
        allow_origin,
        vary_on_origin: true,
    }
}

/// Whether a `Vary` header value already covers `name`: it lists the
/// header, in any case, or it is `*`.
pub(crate) fn vary_covers(vary: &str, name: &str) -> bool {
    vary.split(',')
        .map(str::trim)
        .any(|token| token == "*" || token.eq_ignore_ascii_case(name))
}

/// The headers a route writes over the upstream response, each name
/// once, with the value the client receives.
///
/// Four layers, from lowest to highest precedence: the security-header
/// `preset`, the route's `cors` answer, the route's own `operator`
/// headers (`Route::response_headers`), then the `rate_limit` headers. A
/// layer replaces any header an earlier layer set under the same name,
/// compared ASCII case-insensitively as header names are. The operator's
/// value beats the preset and the CORS answer because it is the more
/// specific statement about this one route; the rate-limit headers report
/// the bucket the request was just charged against, which a static value
/// cannot. Two names of one layer that differ only in case leave the one
/// iterated last.
pub(crate) fn assemble_response_headers<'a>(
    preset: Option<&'a HashMap<String, String>>,
    cors: &'a [(String, String)],
    operator: &'a HashMap<String, String>,
    rate_limit: &'a [(String, String)],
) -> Vec<(&'a str, &'a str)> {
    let layers = preset
        .into_iter()
        .flat_map(|headers| headers.iter())
        .chain(cors.iter().map(|(n, v)| (n, v)))
        .chain(operator.iter())
        .chain(rate_limit.iter().map(|(n, v)| (n, v)));
    let capacity = preset.map_or(0, HashMap::len) + cors.len() + operator.len() + rate_limit.len();
    let mut assembled: Vec<(&str, &str)> = Vec::with_capacity(capacity);
    for (name, value) in layers {
        assembled.retain(|(set, _)| !set.eq_ignore_ascii_case(name));
        assembled.push((name.as_str(), value.as_str()));
    }
    assembled
}

/// How many attempts the proxy makes at the upstream for a `method`
/// request on `route`: the first one plus `retry_attempts` retries, so
/// `0` is a single attempt, never retried. A method the route's
/// `retry_on_methods` does not list (an empty list lists every method)
/// gets a single attempt too. `None` when the route sets no
/// `retry_attempts`, which leaves the proxy's own fail-safe.
pub(crate) fn route_upstream_attempts(route: &Route, method: &str) -> Option<usize> {
    let retries = route.retry_attempts?;
    let method_listed = route.retry_on_methods.is_empty()
        || route
            .retry_on_methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(method));
    if method_listed {
        Some(retries as usize + 1)
    } else {
        Some(1)
    }
}

/// Pick a backend index using the Ketama consistent-hash ring keyed
/// by `client_ip`. Each input is a `(address, weight)` pair extracted
/// from the route's healthy backends, in the order the caller wants
/// indices to refer to.
///
/// An `ip:port` address is its own point on the ring, as ketama places
/// it. Any other address (a backend named by hostname) is placed by
/// [`ring_point_of_name`], so it is hashed by name rather than left off
/// the ring: such a pool used to fall back to round robin, silently
/// dropping the stickiness the route asked for.
///
/// Returns `None` when `client_ip` is `None` or empty (no key to hash
/// on), or when there is no backend; the caller falls back to another
/// strategy (round-robin) so the request is not stalled.
pub(crate) fn pick_consistent_hash(
    backends: &[(&str, i32)],
    client_ip: Option<&str>,
) -> Option<usize> {
    use lorica_ketama::{Bucket, Continuum};
    use std::net::SocketAddr;

    let key: &str = client_ip.filter(|s| !s.is_empty())?;

    let mut buckets: Vec<Bucket> = Vec::with_capacity(backends.len());
    let mut addr_to_idx: HashMap<SocketAddr, usize> = HashMap::with_capacity(backends.len());
    for (i, (addr_str, weight)) in backends.iter().enumerate() {
        let addr = addr_str
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| ring_point_of_name(addr_str));
        let w: u32 = u32::try_from((*weight).max(1)).unwrap_or(1);
        buckets.push(Bucket::new(addr, w));
        // The first parse for a given address wins; duplicate
        // addresses across backends never reach this helper
        // (the route store enforces uniqueness), but be
        // defensive about it.
        addr_to_idx.entry(addr).or_insert(i);
    }
    if buckets.is_empty() {
        return None;
    }

    let ring: Continuum = Continuum::new(&buckets);
    ring.node(key.as_bytes())
        .and_then(|addr| addr_to_idx.get(&addr).copied())
}

/// The ring point of a backend address that is not an `ip:port`: an
/// IPv6 address made of the first 16 bytes of the SHA-256 of its text,
/// port 0. Stable across processes and restarts, so every worker and
/// every reload places the name at the same point, and distinct names
/// do not meet in practice.
fn ring_point_of_name(address: &str) -> std::net::SocketAddr {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(address.as_bytes());
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&digest[..16]);
    std::net::SocketAddr::new(std::net::IpAddr::V6(octets.into()), 0)
}

/// Evaluate header-based routing rules against a request's headers.
/// Returns pre-resolved backends from the first rule that matches and
/// carries an override. A rule with an empty `backend_ids` ("match but
/// keep route defaults") is treated as not-an-override: the caller should
/// leave `matched_backends` alone when this returns `None`.
///
/// Extracted so the matching + extraction path is exercised by unit
/// tests without needing a Session or ProxyConfig. The production path
/// in `request_filter` inlines the same logic to capture the matched
/// rule index for the Prometheus metric label.
#[cfg(test)]
pub(crate) fn match_header_rule_backends<'a>(
    rules: &[lorica_config::models::HeaderRule],
    regexes: &[Option<Arc<regex::Regex>>],
    backends: &'a [Option<Vec<Backend>>],
    headers: &http::HeaderMap,
) -> Option<&'a [Backend]> {
    for (i, rule) in rules.iter().enumerate() {
        // Missing / non-UTF-8 header values act as the empty string. A
        // Prefix rule with `value = ""` would otherwise spuriously match
        // every request, so Exact and Prefix rules must set a non-empty
        // `value` to be useful - this is documented on `HeaderRule`.
        let value = headers
            .get(rule.header_name.as_str())
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let regex: Option<&regex::Regex> = regexes.get(i).and_then(|opt| opt.as_deref());
        if rule.matches(value, |v| regex.is_some_and(|re| re.is_match(v))) {
            // Matched. If this rule has an override, return it; otherwise
            // the rule matched but inherits the route's default backend
            // set, which the caller expresses by NOT touching
            // matched_backends.
            return backends.get(i).and_then(|b| b.as_deref());
        }
    }
    None
}

/// What a request's client certificate amounts to on one route.
///
/// The only way Lorica reads a client identity: the listener accepted
/// the chain against the union of every mTLS route's CA, so the raw
/// digest fields (`SslDigest::organization` and its siblings) may
/// describe a certificate from another route's CA and are never read
/// directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClientCert<'a> {
    /// No certificate: a plaintext connection, or a TLS client that sent
    /// none.
    Absent,
    /// A certificate whose chain does not verify against this route's CA
    /// bundle. It carries no identity on this route.
    Untrusted,
    /// A certificate that chains to this route's CA, with its subject
    /// organizations (none when it has no `O=`, which no non-empty
    /// allowlist then matches).
    Verified {
        /// Every `O=` value of the end-entity's subject, each whole
        /// (`SslDigest::peer_organizations`).
        organizations: &'a [String],
    },
}

/// Judge the client certificate a connection carries against one
/// route's own CA bundle.
///
/// The chain is verified at most once per connection and route: the
/// verdict is kept in the digest's `peer_chain_verdicts` under the
/// route verifier's memo key, which a reload renews.
pub fn route_client_cert<'a>(
    ssl: Option<&'a lorica_core::protocols::tls::SslDigest>,
    enforcer: &MtlsEnforcer,
) -> RouteClientCert<'a> {
    let Some(ssl) = ssl else {
        return RouteClientCert::Absent;
    };
    if !ssl.peer_cert_chain.is_presented() {
        return RouteClientCert::Absent;
    }
    // A chain over the digest's bounds is withheld: it was presented and
    // is never verified, so it can only be refused.
    let Some(chain) = ssl.peer_cert_chain.verifiable() else {
        return RouteClientCert::Untrusted;
    };
    let Some(verifier) = enforcer.client_verifier.as_ref() else {
        return RouteClientCert::Untrusted;
    };
    let verified = ssl
        .peer_chain_verdicts
        .get_or_compute(verifier.memo_key(), || verifier.verifies(chain));
    if verified {
        RouteClientCert::Verified {
            organizations: &ssl.peer_organizations,
        }
    } else {
        RouteClientCert::Untrusted
    }
}

/// The TLS digest of the downstream connection of `session`, `None` on
/// plaintext.
pub(crate) fn downstream_ssl_digest(
    session: &Session,
) -> Option<&lorica_core::protocols::tls::SslDigest> {
    session
        .as_downstream()
        .digest()
        .and_then(|d| d.ssl_digest.as_deref())
}

/// What the handshake of a request's downstream connection named, as
/// [`mtls_refusal_status`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeName<'a> {
    /// No TLS: the connection carries no certificate, and a new one
    /// would carry none either.
    Plaintext,
    /// TLS without a server name: the client dialed an address.
    NoServerName,
    /// TLS naming this host.
    ServerName(&'a str),
}

impl<'a> HandshakeName<'a> {
    /// What `ssl`, the connection's digest (`None` on plaintext), says.
    pub fn of(ssl: Option<&'a lorica_core::protocols::tls::SslDigest>) -> HandshakeName<'a> {
        match ssl {
            None => HandshakeName::Plaintext,
            Some(digest) => digest
                .server_name
                .as_deref()
                .map_or(HandshakeName::NoServerName, HandshakeName::ServerName),
        }
    }
}

/// The status a request is refused with on an mTLS route, or `None` when
/// it passes: [`evaluate_mtls`], except that a refusal for want of a
/// certificate from the route's CA (none presented, or one the CA did
/// not issue) becomes 421 Misdirected Request when the connection was
/// not opened for `request_host` (canonical, as `request_host` gives
/// it): its handshake named another host, or named none while the
/// request names a DNS host.
///
/// The certificate is fixed per connection and chosen by the client for
/// the server name of its handshake. A browser coalescing this host onto
/// an HTTP/2 connection opened for another one, or a client reusing a
/// connection, presents the certificate meant for that other host, and a
/// 495 or 496 would lock it out for the life of the connection. RFC 9110
/// section 15.5.20 has a client retry a 421 on a new connection, whose
/// handshake names this host and can present this route's certificate;
/// that retry is judged as any other request, so it gets the 495 or 496
/// a wrong certificate earns.
///
/// A connection without a server name was opened for an address, the
/// one origin a client sends no SNI for, and served the certificate of
/// the local address: a request on it naming a DNS host was coalesced
/// from that origin, and a new connection for the host would name it and
/// could present this route's certificate, so it gets 421 too. A request
/// on it naming an address ([`lorica_config::host_shape::names_an_address`]),
/// one on a connection that named this host, and one in plaintext keep
/// 495 and 496: a new connection would carry the same certificate. An allowlist refusal of
/// a certificate this route's CA did issue stays 495, the certificate
/// being one meant for this route.
pub fn mtls_refusal_status(
    enforcer: &MtlsEnforcer,
    client_cert: RouteClientCert<'_>,
    handshake: HandshakeName<'_>,
    request_host: &str,
) -> Option<u16> {
    let status = evaluate_mtls(enforcer, client_cert)?;
    let certificate_meant_for_another_host =
        !matches!(client_cert, RouteClientCert::Verified { .. })
            && match handshake {
                HandshakeName::Plaintext => false,
                HandshakeName::NoServerName => {
                    !lorica_config::host_shape::names_an_address(request_host)
                }
                HandshakeName::ServerName(server_name) => {
                    lorica_config::route_selection::canonical_hostname(server_name) != request_host
                }
            };
    Some(if certificate_meant_for_another_host {
        421
    } else {
        status
    })
}

/// Evaluate the per-route mTLS policy against what the client
/// certificate amounts to on the route. Returns `None` when the request
/// passes, and `Some(status)` with the HTTP status the caller should
/// reject with.
///
/// Status contract:
/// - no cert, `required = true` → 496 ("SSL certificate required");
///   `required = false` → pass (opportunistic).
/// - a cert that does not chain to the route's CA, `required = true` →
///   495 ("SSL certificate error"): a certificate was presented and
///   failed verification, nginx's meaning of 495, where 496 means none
///   was presented. `required = false` → pass, as anonymous: the route
///   admits clients without a certificate, and the allowlist is not
///   consulted for an identity the route does not trust.
/// - a cert that chains to the route's CA, `allowed_organizations`
///   non-empty and none of its `O=` values in the list → 495, whether
///   required is true or false: an operator who configured an allowlist
///   meant to enforce it on verified certs.
///
/// Each `O=` value is compared whole and exactly, never their
/// concatenation, so `O=Ac, O=me` does not match `Acme`. A subject with
/// several `O=` values matches when any one of them is listed: the CA
/// the route trusts asserted each of them, as much as it asserts a lone
/// one, so refusing the subject would add no assurance and would lock
/// out certificates that name a parent and a member organization.
pub fn evaluate_mtls(enforcer: &MtlsEnforcer, client_cert: RouteClientCert<'_>) -> Option<u16> {
    match client_cert {
        RouteClientCert::Absent => enforcer.required.then_some(496),
        RouteClientCert::Untrusted => enforcer.required.then_some(495),
        RouteClientCert::Verified { organizations } => {
            (!organizations_admitted(&enforcer.allowed_organizations, organizations)).then_some(495)
        }
    }
}

/// Compute a stable bucket in `0..100` for `(route_id, client_ip)`. Same
/// inputs always map to the same bucket within a single process, which
/// gives the canary its "sticky" property - one user stays on the same
/// version across multiple requests on the same route. Mixing the route
/// ID into the hash means an unlucky client IP doesn't land in every
/// service's canary bucket simultaneously.
///
/// `pub` so integration tests can pick synthetic client IPs that are
/// guaranteed to fall in a specific bucket band without running the
/// law-of-large-numbers gauntlet.
///
/// Uses FNV-1a (64-bit) with fixed constants rather than
/// `DefaultHasher`, which in Rust is seeded from a random
/// `RandomState` at process start: same inputs would land in a
/// different bucket after every restart, silently shuffling canary
/// assignments across rolling upgrades. FNV-1a gives cross-restart
/// stability and is uniform enough for a `% 100` bucketing.
pub fn canary_bucket(route_id: &str, client_ip: &str) -> u8 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for byte in route_id.as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    // NUL separator so "r1" + "ab" and "r1a" + "b" don't collide.
    h ^= 0;
    h = h.wrapping_mul(FNV_PRIME);
    for byte in client_ip.as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    (h % 100) as u8
}

/// Select the backends for a traffic split given a deterministic bucket
/// value in `0..100`. Splits are consumed in declaration order and their
/// weights accumulate: the first split whose cumulative ceiling strictly
/// exceeds `bucket` wins. When a split in the range has been normalised
/// away (e.g. dangling backend IDs, see `from_store`), it still consumes
/// its weight band but yields `None`, so the caller keeps route defaults
/// for that bucket rather than rebalancing the remaining traffic.
///
/// The caller is responsible for computing `bucket`; extracting this
/// function keeps weighted-selection math independent of the actual
/// client-IP hash, so both are trivially unit-testable. The production
/// path in `request_filter` inlines the same logic to capture the
/// matched split name for the Prometheus metric label.
#[cfg(test)]
pub(crate) fn pick_traffic_split_backends<'a>(
    splits: &[lorica_config::models::TrafficSplit],
    resolved: &'a [Option<Vec<Backend>>],
    bucket: u8,
) -> Option<&'a [Backend]> {
    let mut cumulative: u32 = 0;
    for (i, split) in splits.iter().enumerate() {
        let w = split.weight_percent.min(100) as u32;
        if w == 0 {
            continue;
        }
        cumulative = cumulative.saturating_add(w).min(100);
        if (bucket as u32) < cumulative {
            return resolved.get(i).and_then(|b| b.as_deref());
        }
    }
    None
}

/// Glue used by `cache_vary_filter`: pull the three inputs - route config,
/// response Vary, request headers+URI - out of a session-level state and
/// hand them to [`compute_cache_variance`]. Extracted from the trait method
/// so the full extraction path is exercised by unit tests, without needing
/// to build a `Session` or a `LoricaProxy` instance.
pub(crate) fn cache_vary_for_request(
    route: Option<&Route>,
    meta: &CacheMeta,
    req: &lorica_http::RequestHeader,
) -> Option<HashBinary> {
    let route_headers: &[String] = route
        .map(|r| r.cache_vary_headers.as_slice())
        .unwrap_or(&[]);
    let response_vary = meta
        .headers()
        .get_all("vary")
        .iter()
        .filter_map(|line| line.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    compute_cache_variance(route_headers, &response_vary, &req.headers)
}

/// Compute a cache variance hash from a union of operator-configured vary
/// headers (route config) and the origin response's `Vary` header.
///
/// Returns `None` when there is no variance to apply - the caller then
/// caches the asset under its primary key. Extracted from
/// `cache_vary_filter` as a pure helper so the merging and the
/// case-insensitive deduplication are unit-testable without a full
/// proxy session.
pub(crate) fn compute_cache_variance(
    route_headers: &[String],
    response_vary: &str,
    request_headers: &http::HeaderMap,
) -> Option<HashBinary> {
    // Lower-case and deduplicate header names across both sources.
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for h in route_headers {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            names.insert(trimmed.to_ascii_lowercase());
        }
    }

    for part in response_vary.split(',') {
        let t = part.trim();
        if !t.is_empty() {
            names.insert(t.to_ascii_lowercase());
        }
    }

    if names.is_empty() {
        return None;
    }

    let mut vb = VarianceBuilder::new();
    for name in names {
        if name == http::header::ACCEPT_ENCODING.as_str() {
            let accepted = cached_accept_encoding(request_headers).unwrap_or_default();
            vb.add_owned_name_value(name, accepted.into_bytes());
            continue;
        }
        // Bytes (not only valid UTF-8) so request headers carrying
        // binary-encoded values still partition the cache deterministically.
        // Every line: the compression and the backend read them all.
        let value = request_headers
            .get_all(name.as_str())
            .iter()
            .map(|line| line.as_bytes())
            .collect::<Vec<_>>()
            .join(&b","[..]);
        vb.add_owned_name_value(name, value);
    }
    vb.finalize()
}
