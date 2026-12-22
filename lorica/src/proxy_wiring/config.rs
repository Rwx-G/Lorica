// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Route-table configuration snapshot (backlog #7 step 3).
//!
//! `ProxyConfig` + `RouteEntry` construction from the config store
//! (`from_store`), hostname/path route lookup (`find_route`), the
//! smooth weighted round-robin state, and keepalive pool sizing.

use std::collections::HashMap;
use std::sync::Arc;

use lorica_config::models::{Backend, Certificate, Route};
use lorica_config::route_selection::{self, HostIndex};
use tracing::warn;

use super::{compile_rewrite_rule, CompiledRewriteRule};

/// Smooth weighted round-robin state (Nginx algorithm).
/// Each backend address has a `current_weight` that increases by `effective_weight`
/// on each selection. The backend with the highest `current_weight` is chosen, then
/// its weight is decreased by `total_weight`. This produces an interleaved distribution
/// like A,A,B,A,C,A,A for weights 5,1,1 instead of AAAAABC.
///
/// State is keyed by backend address (not position) so it works correctly when
/// unhealthy backends are filtered out between calls.
#[derive(Debug)]
pub struct SmoothWrrState {
    /// Per-backend-address current weights.
    current_weights: parking_lot::Mutex<HashMap<String, i64>>,
    /// Worker offset to avoid all workers selecting the same backend at startup.
    worker_offset: usize,
}

impl Clone for SmoothWrrState {
    fn clone(&self) -> Self {
        Self {
            current_weights: parking_lot::Mutex::new(self.current_weights.lock().clone()),
            worker_offset: self.worker_offset,
        }
    }
}

impl SmoothWrrState {
    pub fn new(worker_offset: usize) -> Self {
        Self {
            current_weights: parking_lot::Mutex::new(HashMap::new()),
            worker_offset,
        }
    }

    /// Select the next backend using smooth weighted round-robin.
    /// `backends` is a slice of (address, weight) for healthy backends only.
    /// Returns the index into the `backends` slice.
    pub fn next(&self, backends: &[(&str, i64)]) -> usize {
        if backends.is_empty() {
            return 0;
        }
        let total: i64 = backends.iter().map(|(_, w)| *w).sum();
        if total == 0 {
            return 0;
        }

        let mut cw = self.current_weights.lock();

        // Initialize new backends with offset-based head start.
        // The head start is just +1 so the offset backend wins the first
        // tie-break without skewing the overall distribution.
        // `contains_key` first so the steady state (all backends known)
        // does zero `String` allocations inside the mutex; only a
        // first-seen backend pays for the owned key (audit #41a, was
        // 2N allocations per request via `entry(addr.to_string())`).
        for (i, (addr, _)) in backends.iter().enumerate() {
            if !cw.contains_key(*addr) {
                let head_start = if i == self.worker_offset % backends.len() {
                    1 // tiny head start to win first tie-break
                } else {
                    0
                };
                cw.insert((*addr).to_string(), head_start);
            }
        }

        // Increase all current_weights by their effective weight.
        // Every address was ensured present just above, so the lookup
        // never misses.
        for (addr, weight) in backends {
            if let Some(w) = cw.get_mut(*addr) {
                *w += weight;
            }
        }

        // Find the backend with the highest current_weight
        let mut best_idx = 0;
        let mut best_weight = i64::MIN;
        for (i, (addr, _)) in backends.iter().enumerate() {
            let w = cw.get(*addr).copied().unwrap_or(0);
            if w > best_weight {
                best_weight = w;
                best_idx = i;
            }
        }

        // Decrease the selected backend's current_weight by total_weight
        let best_addr = backends[best_idx].0;
        if let Some(w) = cw.get_mut(best_addr) {
            *w -= total;
        }

        best_idx
    }
}

/// In-memory snapshot of a route and its backends for fast lookup.
/// Some fields are only read via the `Debug` derive (diagnostic
/// serialisation) or by conditional code paths; `dead_code` is
/// suppressed to keep the struct complete.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RouteEntry {
    pub route: Arc<Route>,
    pub backends: Vec<Backend>,
    pub certificate: Option<Certificate>,
    /// Smooth weighted round-robin state for this route.
    pub wrr_state: Arc<SmoothWrrState>,
    /// Precompiled regex for path rewriting (None if not configured).
    /// Wrapped in Arc to avoid expensive Regex clone on every request.
    pub path_rewrite_regex: Option<Arc<regex::Regex>>,
    /// Resolved backends per path rule (parallel to route.path_rules).
    /// None = inherit route backends, Some = override with these backends.
    pub path_rule_backends: Vec<Option<Vec<Backend>>>,
    /// Precompiled regex per header rule (parallel to route.header_rules).
    /// `None` when the rule's match_type is Exact/Prefix, or when the regex
    /// failed to compile (in which case the rule is logged-and-disabled at
    /// load time rather than failing the whole reload).
    pub header_rule_regexes: Vec<Option<Arc<regex::Regex>>>,
    /// Resolved backends per header rule (parallel to route.header_rules).
    /// None = rule matches but keeps default backends; Some = override.
    /// Empty backend_ids on a rule also yields None here.
    pub header_rule_backends: Vec<Option<Vec<Backend>>>,
    /// Resolved backends per traffic split (parallel to
    /// route.traffic_splits). Splits whose `backend_ids` are all dangling
    /// become `None` and are silently skipped at match time, so a typo in
    /// the dashboard never dead-ends live traffic.
    pub traffic_split_backends: Vec<Option<Vec<Backend>>>,
    /// Pre-resolved mirror backends (flattened from
    /// `route.mirror.backend_ids`). Empty when the feature is off or
    /// when all configured IDs dangle - either way, `spawn_mirrors` is
    /// a no-op.
    pub mirror_backends: Vec<Backend>,
    /// Pre-compiled response-rewrite rules (parallel to
    /// `route.response_rewrite.rules`). An entry is `None` when the
    /// source rule's regex failed to compile - that rule is silently
    /// skipped at runtime. Empty vec when the feature is off.
    pub response_rewrite_compiled: Vec<Option<CompiledRewriteRule>>,
    /// Pre-compiled mTLS enforcement state: the route's own client
    /// verifier, the required flag and the org allowlist. `None` when
    /// mTLS is disabled for this route. The listener-level rustls
    /// verifier trusts every mTLS route's CA at once; whether the
    /// presented chain comes from THIS route's CA, whether the route
    /// requires a cert and whether the organization matches are decided
    /// per request in `check_mtls`.
    pub mtls_enforcer: Option<MtlsEnforcer>,
    /// Pre-compiled regex set for bot-protection `bypass.user_agents`.
    /// Built once at config-reload time so the per-request evaluate()
    /// path does not re-compile patterns on every hit. `None` when
    /// bot-protection is disabled or the UA bypass list is empty.
    pub bot_ua_regex_set: Option<Arc<regex::RegexSet>>,
    /// Pre-parsed `ip_allowlist` / `ip_denylist` CIDRs (bare IPs become
    /// host routes). Built once here so `check_ip_allow_deny` does not
    /// re-parse every pattern per request. Unparseable entries are
    /// dropped; the emptiness gate still reads `route.ip_allowlist` so an
    /// all-malformed allowlist stays fail-closed.
    pub ip_allowlist_nets: Vec<ipnet::IpNet>,
    pub ip_denylist_nets: Vec<ipnet::IpNet>,
    /// The route's prefix and rule paths as a normalising backend reads
    /// them, read once here so the check of a request whose path
    /// normalises does not read them again
    /// ([`ProxyConfig::selects_alike_once_normalised`]).
    pub normalised_paths: route_selection::NormalisedPaths,
}

/// Runtime-side view of a route's mTLS policy: the bits we check at
/// request time, built with the snapshot so a reload rebuilds them.
#[derive(Debug, Clone)]
pub struct MtlsEnforcer {
    /// Refuse a request that carries no client certificate from this
    /// route's CA.
    pub required: bool,
    /// Subject organizations accepted from a verified certificate; empty
    /// accepts any.
    pub allowed_organizations: Vec<String>,
    /// The route's own CA bundle. `None` when it holds no usable
    /// certificate: then no presented chain verifies on this route.
    pub client_verifier: Option<Arc<crate::mtls::RouteClientVerifier>>,
}

impl MtlsEnforcer {
    /// Build the enforcer for one route's mTLS configuration.
    pub fn from_config(route_id: &str, config: &lorica_config::models::MtlsConfig) -> Self {
        MtlsEnforcer {
            required: config.required,
            allowed_organizations: config.allowed_organizations.clone(),
            client_verifier: crate::mtls::RouteClientVerifier::from_pem(
                route_id,
                &config.ca_cert_pem,
            )
            .map(Arc::new),
        }
    }
}

/// In-memory configuration snapshot used by the proxy.
///
/// This struct is atomically swapped via `ArcSwap` when the API triggers a reload.
#[derive(Debug, Clone, Default)]
pub struct ProxyConfig {
    /// Routes indexed by exact hostname and alias, the catch-all `_`
    /// included, each list longest `path_prefix` first.
    pub routes_by_host: HashMap<String, Vec<Arc<RouteEntry>>>,
    /// Wildcard routes (*.example.com) checked when exact lookup fails,
    /// the most specific pattern first.
    pub wildcard_routes: Vec<(String, Vec<Arc<RouteEntry>>)>,
    /// Merged security header presets (builtin + custom).
    /// Custom presets override builtins when names collide.
    pub security_presets: Vec<lorica_config::models::SecurityHeaderPreset>,
    /// Max total proxy connections. 503 when exceeded. 0 = unlimited.
    pub max_global_connections: u32,
    /// Global flood detection threshold (RPS). When exceeded, per-IP rate
    /// limits are tightened. 0 = disabled.
    pub flood_threshold_rps: u32,
    /// Story 8.10 AC #2. Per-IP admission rate enforced during flood mode.
    /// `0` = auto (resolves to `flood_threshold_rps / 2`, the historical
    /// 0.5x factor). Only consulted when `flood_threshold_rps > 0`.
    pub flood_strict_rps: u32,
    /// Story 8.10 AC #1. Global header-phase read timeout (seconds) used
    /// as a slowloris floor across every route, read by
    /// `ProxyHttp::downstream_header_timeout` before every HTTP/1.x
    /// request and enforced inside the header read. `0` = disabled.
    pub header_timeout_s: u32,
    /// Backlog #82. Downstream idle timeout (seconds), read by
    /// `ProxyHttp::downstream_idle_timeout` for every new connection and
    /// every HTTP/1.1 keepalive reuse. `0` only in a snapshot no store
    /// built (`ProxyConfig::default()`), and means the server's
    /// built-in behaviour.
    pub downstream_idle_timeout_s: u32,
    /// WAF auto-ban: ban IP after this many WAF blocks. 0 = disabled.
    pub waf_ban_threshold: u32,
    /// Duration of WAF-triggered bans in seconds.
    pub waf_ban_duration_s: u32,
    /// Parsed CIDR ranges of trusted reverse proxies. Only when the direct TCP
    /// client IP matches one of these will X-Forwarded-For be used for the
    /// real client IP, read from the right (`helpers::forwarded_client`),
    /// and X-Forwarded-Proto for the scheme (`helpers::forwarded_proto`).
    /// Empty = trust neither header (secure default).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Parsed CIDR ranges of IPs that bypass WAF, rate limiting, and auto-ban.
    pub waf_whitelist: Vec<ipnet::IpNet>,
    /// Story 8.2 AC #3 - global default applied when an AI-bot
    /// crawler's verification (Rdns / IpRanges) fails. Per-route
    /// `Route.ai_bot_spoofed_fallback` overrides this.
    pub ai_bot_treat_spoofed_as: lorica_config::models::SpoofedFallback,
    /// Story 8.2 AC #11 - inject `X-Lorica-Verified-Bot` +
    /// `X-Lorica-Bot-Verification` headers upstream when verification
    /// confirms.
    pub ai_bot_inject_headers: bool,
    /// Whether a route of this snapshot has bot protection. Without one
    /// Lorica issues no challenge, and the paths that answer one are
    /// ordinary paths.
    pub uses_bot_protection: bool,
    /// Story 8.9 AC #6 - global cap on pending bot challenges;
    /// over-cap issuance answers 503 Retry-After instead of evicting
    /// legitimate pending entries.
    pub bot_stash_max_entries: u32,
    /// Story 8.9 AC #6 - per-IP-prefix (/24 v4, /48 v6) cap on
    /// pending bot challenges.
    pub bot_stash_per_prefix_max: u32,
    /// Story 8.9 AC #7 - per-route cap on concurrent mirror
    /// sub-requests.
    pub mirror_max_concurrent_per_route: u32,
    /// Story 8.9 AC #7 - coarse global safety net across all routes'
    /// mirror sub-requests.
    pub mirror_max_concurrent_global: u32,
    /// Story 10.1 - capture predicates, compiled when this snapshot is
    /// built and only read from there on. `Arc` so swapping a snapshot
    /// (and the `Clone` a prepared reload takes) stays a pointer bump
    /// rather than a re-compile of every operator regex.
    pub capture_rules: Arc<crate::capture::CompiledCaptureRules>,
}

/// Global settings extracted from the config store for ProxyConfig construction.
#[derive(Clone)]
pub struct ProxyConfigGlobals {
    pub custom_security_presets: Vec<lorica_config::models::SecurityHeaderPreset>,
    pub max_global_connections: u32,
    pub flood_threshold_rps: u32,
    pub flood_strict_rps: u32,
    pub header_timeout_s: u32,
    pub downstream_idle_timeout_s: u32,
    pub waf_ban_threshold: u32,
    pub waf_ban_duration_s: u32,
    pub trusted_proxy_cidrs: Vec<String>,
    pub waf_whitelist_cidrs: Vec<String>,
    /// Story 8.2 AC #3 / #11. Both fields plumbed at config-load
    /// time and exposed read-only on `ProxyConfig` for filter-chain
    /// consumption (no hot-path settings lookup).
    pub ai_bot_treat_spoofed_as: lorica_config::models::SpoofedFallback,
    pub ai_bot_inject_headers: bool,
    /// Story 8.9 AC #6 / #7 caps, same plumbing rationale.
    pub bot_stash_max_entries: u32,
    pub bot_stash_per_prefix_max: u32,
    pub mirror_max_concurrent_per_route: u32,
    pub mirror_max_concurrent_global: u32,
    /// Story 10.1. The stored capture rules, compiled once by
    /// `from_store`.
    pub capture_rules: Vec<lorica_config::models::CaptureRule>,
    /// Story 10.6 AC #7. The node-wide ceiling on bytes held in WAF
    /// scan buffers. Not a `ProxyConfig` field: the budget it feeds is
    /// a process-wide static, because a reservation outlives the
    /// snapshot it was taken under. `from_store` hands it over.
    pub waf_body_scan_max_inflight_bytes: u64,
}

impl Default for ProxyConfigGlobals {
    /// Hand-written so the two mirror concurrency caps seed to the same
    /// values the production settings layer uses (`lorica-config`'s
    /// `default_mirror_max_concurrent_per_route`/`_global`, currently
    /// 32 / 4096) instead of `0`. A `0` cap is never produced in
    /// production (the store parses these with `unwrap_or(32/4096)`),
    /// and it would clamp the per-route mirror semaphore to a single
    /// permit via `route_mirror_semaphore`'s `.max(1)`, starving every
    /// shadow backend after the first. Keeping `default()` production-
    /// faithful stops that footgun from biting config built in tests
    /// and fallbacks. The WAF scan budget and the downstream idle timeout
    /// seed to their production defaults for the same reason; every other
    /// field keeps its zero/empty default.
    fn default() -> Self {
        Self {
            custom_security_presets: Vec::new(),
            max_global_connections: 0,
            flood_threshold_rps: 0,
            flood_strict_rps: 0,
            header_timeout_s: 0,
            downstream_idle_timeout_s: lorica_config::models::DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S,
            waf_ban_threshold: 0,
            waf_ban_duration_s: 0,
            trusted_proxy_cidrs: Vec::new(),
            waf_whitelist_cidrs: Vec::new(),
            ai_bot_treat_spoofed_as: lorica_config::models::SpoofedFallback::default(),
            ai_bot_inject_headers: false,
            bot_stash_max_entries: 0,
            bot_stash_per_prefix_max: 0,
            mirror_max_concurrent_per_route: 32,
            mirror_max_concurrent_global: 4096,
            capture_rules: Vec::new(),
            // Same reason as the mirror caps above: the production
            // default, not `0`, so config built in tests and fallback
            // paths runs under the ceiling a real node runs under
            // rather than one that skips every scan.
            waf_body_scan_max_inflight_bytes:
                super::waf_body_budget::WAF_BODY_SCAN_DEFAULT_INFLIGHT_BYTES as u64,
        }
    }
}

impl ProxyConfig {
    /// Build from config store data.
    ///
    /// `globals.custom_security_presets` are merged with the builtins. A custom
    /// preset whose name matches a builtin replaces it, allowing operators to
    /// override the default "strict" / "moderate" definitions.
    pub fn from_store(
        routes: Vec<Route>,
        backends: Vec<Backend>,
        certificates: Vec<Certificate>,
        route_backend_links: Vec<(String, String)>,
        globals: ProxyConfigGlobals,
    ) -> Self {
        let ProxyConfigGlobals {
            custom_security_presets,
            max_global_connections,
            flood_threshold_rps,
            flood_strict_rps,
            header_timeout_s,
            downstream_idle_timeout_s,
            waf_ban_threshold,
            waf_ban_duration_s,
            trusted_proxy_cidrs,
            waf_whitelist_cidrs,
            ai_bot_treat_spoofed_as,
            ai_bot_inject_headers,
            bot_stash_max_entries,
            bot_stash_per_prefix_max,
            mirror_max_concurrent_per_route,
            mirror_max_concurrent_global,
            capture_rules,
            waf_body_scan_max_inflight_bytes,
        } = globals;
        let backend_map: HashMap<String, Backend> = backends
            .into_iter()
            .map(|b| {
                if b.tls_skip_verify {
                    tracing::warn!(
                        backend = %b.address,
                        "tls_skip_verify enabled - upstream TLS certificate validation is disabled"
                    );
                }
                (b.id.clone(), b)
            })
            .collect();
        let cert_map: HashMap<String, Certificate> = certificates
            .into_iter()
            .map(|c| (c.id.clone(), c))
            .collect();

        // Build route_id -> backend_ids mapping
        let mut route_backends_map: HashMap<String, Vec<String>> = HashMap::new();
        for (route_id, backend_id) in route_backend_links {
            route_backends_map
                .entry(route_id)
                .or_default()
                .push(backend_id);
        }

        let mut entries: Vec<Arc<RouteEntry>> = Vec::new();

        for route in routes {
            if !route.enabled {
                continue;
            }

            let route_backends: Vec<Backend> = route_backends_map
                .get(&route.id)
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| backend_map.get(id).cloned())
                        .collect()
                })
                .unwrap_or_default();

            let certificate = route
                .certificate_id
                .as_ref()
                .and_then(|cid| cert_map.get(cid).cloned());

            let path_rule_backends: Vec<Option<Vec<Backend>>> = route
                .path_rules
                .iter()
                .map(|rule| {
                    rule.backend_ids.as_ref().map(|ids| {
                        ids.iter()
                            .filter_map(|id| backend_map.get(id).cloned())
                            .collect()
                    })
                })
                .collect();

            let path_rewrite_regex = route.path_rewrite_pattern.as_ref().and_then(|p| {
                if p.is_empty() {
                    None
                } else {
                    match regex::Regex::new(p) {
                        Ok(re) => Some(re),
                        Err(e) => {
                            tracing::warn!(
                                route_id = %route.id,
                                pattern = %p,
                                error = %e,
                                "invalid path_rewrite_pattern, skipping regex rewrite"
                            );
                            None
                        }
                    }
                }
            });

            // Precompile regex rules and pre-resolve backends so the hot
            // path in `request_filter` can iterate without allocating or
            // recompiling. A bad regex logs a warning and disables the
            // single rule - a broken header rule must not poison the rest
            // of the route's config.
            let header_rule_regexes: Vec<Option<Arc<regex::Regex>>> = route
                .header_rules
                .iter()
                .map(|rule| match rule.match_type {
                    lorica_config::models::HeaderMatchType::Regex => {
                        match regex::Regex::new(&rule.value) {
                            Ok(re) => Some(Arc::new(re)),
                            Err(e) => {
                                tracing::warn!(
                                    route_id = %route.id,
                                    header = %rule.header_name,
                                    pattern = %rule.value,
                                    error = %e,
                                    "invalid header_rule regex, disabling this rule"
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                })
                .collect();

            let header_rule_backends: Vec<Option<Vec<Backend>>> = route
                .header_rules
                .iter()
                .map(|rule| {
                    if rule.backend_ids.is_empty() {
                        None
                    } else {
                        Some(
                            rule.backend_ids
                                .iter()
                                .filter_map(|id| backend_map.get(id).cloned())
                                .collect::<Vec<_>>(),
                        )
                        .filter(|v: &Vec<_>| !v.is_empty())
                    }
                })
                .collect();

            let response_rewrite_compiled: Vec<Option<CompiledRewriteRule>> = route
                .response_rewrite
                .as_ref()
                .map(|cfg| {
                    cfg.rules
                        .iter()
                        .enumerate()
                        .map(|(i, rule)| compile_rewrite_rule(rule, &route.id, i))
                        .collect()
                })
                .unwrap_or_default();

            let mirror_backends: Vec<Backend> = route
                .mirror
                .as_ref()
                .map(|cfg| {
                    cfg.backend_ids
                        .iter()
                        .filter_map(|id| backend_map.get(id).cloned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if route.mirror.is_some()
                && mirror_backends.is_empty()
                && route
                    .mirror
                    .as_ref()
                    .map(|m| !m.backend_ids.is_empty())
                    .unwrap_or(false)
            {
                tracing::warn!(
                    route_id = %route.id,
                    "mirror.backend_ids all dangling, mirroring is inert for this route"
                );
            }

            let traffic_split_backends: Vec<Option<Vec<Backend>>> = route
                .traffic_splits
                .iter()
                .map(|split| {
                    if split.backend_ids.is_empty() || split.weight_percent == 0 {
                        None
                    } else {
                        let resolved: Vec<_> = split
                            .backend_ids
                            .iter()
                            .filter_map(|id| backend_map.get(id).cloned())
                            .collect();
                        if resolved.is_empty() {
                            // All backend IDs dangled - log once at load
                            // time so operators see the typo, but let the
                            // route keep functioning on its defaults.
                            tracing::warn!(
                                route_id = %route.id,
                                split_name = %split.name,
                                "traffic_split backend_ids all dangling, skipping this split"
                            );
                            None
                        } else {
                            Some(resolved)
                        }
                    }
                })
                .collect();

            let mtls_enforcer = route
                .mtls
                .as_ref()
                .map(|m| MtlsEnforcer::from_config(&route.id, m));

            let bot_ua_regex_set = route.bot_protection.as_ref().and_then(|bp| {
                let pats = &bp.bypass.user_agents;
                if pats.is_empty() {
                    return None;
                }
                match regex::RegexSet::new(pats) {
                    Ok(set) => Some(Arc::new(set)),
                    Err(e) => {
                        warn!(
                            route_id = %route.id,
                            error = %e,
                            "bot bypass UA regex set failed to compile; \
                             UA bypass disabled for this route"
                        );
                        None
                    }
                }
            });

            let entry = Arc::new(RouteEntry {
                route: Arc::new(route.clone()),
                backends: route_backends,
                certificate,
                wrr_state: Arc::new(SmoothWrrState::new(std::process::id() as usize)),
                path_rewrite_regex: path_rewrite_regex.map(Arc::new),
                path_rule_backends,
                header_rule_regexes,
                header_rule_backends,
                traffic_split_backends,
                mirror_backends,
                response_rewrite_compiled,
                mtls_enforcer,
                bot_ua_regex_set,
                ip_allowlist_nets: super::filters::compile_ip_patterns(&route.ip_allowlist),
                ip_denylist_nets: super::filters::compile_ip_patterns(&route.ip_denylist),
                normalised_paths: route_selection::NormalisedPaths::of(&route),
            });

            entries.push(entry);
        }

        // Only enabled routes made it here.
        let uses_bot_protection = entries
            .iter()
            .any(|entry| entry.route.bot_protection.is_some());

        // Indexed under the hostname and every alias, wildcards apart,
        // by the selection the automation plane also weighs a token's
        // route against.
        let HostIndex {
            exact: routes_by_host,
            wildcards: wildcard_routes,
            collisions,
        } = HostIndex::new(entries, |entry| entry.route.as_ref());
        // Once per build, so at startup and on every reload, until an
        // operator renames or deletes the twin.
        for collision in &collisions {
            warn!(
                hostname = %collision.name,
                served_route_id = %collision.served_route_id,
                shadowed_route_id = %collision.shadowed_route_id,
                shadowed_spelling = %collision.shadowed_spelling,
                "two routes answer to one hostname under two spellings; the hostname is served \
                 by the first, and the second serves nothing on it until it is renamed or deleted"
            );
        }

        // Merge security presets: start with builtins, let custom override by name
        let mut presets = lorica_config::models::builtin_security_presets();
        for custom in custom_security_presets {
            if let Some(existing) = presets.iter_mut().find(|p| p.name == custom.name) {
                *existing = custom;
            } else {
                presets.push(custom);
            }
        }

        // Both lists answer to the workspace's one address parser,
        // `lorica_config::connection_filter::parse_cidr`, through the
        // data plane's skip-and-warn wrapper. A CIDR, a bare address
        // promoted to its single-host network, a blank dropped in
        // silence, anything else skipped with the field named.
        let trusted_proxies: Vec<ipnet::IpNet> =
            super::filters::parse_cidrs_skipping(&trusted_proxy_cidrs, "trusted_proxies");
        let waf_whitelist: Vec<ipnet::IpNet> =
            super::filters::parse_cidrs_skipping(&waf_whitelist_cidrs, "waf_whitelist_ips");

        // Story 10.1 AC #7: every operator pattern in a capture rule is
        // compiled here, with the snapshot, so a request only ever reads
        // an automaton it did not build.
        let capture_rules = Arc::new(crate::capture::CompiledCaptureRules::compile(
            &capture_rules,
        ));
        // A budget entry outlives the snapshot that created it, on
        // purpose, so a reload cannot hand a rule its spent total back.
        // The other side of that is this: entries for rules that left
        // the configuration have to be dropped here, or the map grows
        // with every rule an operator ever created.
        crate::capture::node_budgets().retain_rules(capture_rules.rule_ids());

        // Story 10.6 AC #7, and here for the same reason the capture
        // budgets are: the WAF scan budget is a process-wide static,
        // so a reloaded ceiling is applied to it rather than carried
        // on the snapshot. Reservations taken under the old value keep
        // theirs until their requests end.
        super::waf_body_budget::set_ceiling_from_settings(waf_body_scan_max_inflight_bytes);

        ProxyConfig {
            routes_by_host,
            wildcard_routes,
            security_presets: presets,
            max_global_connections,
            flood_threshold_rps,
            flood_strict_rps,
            header_timeout_s,
            downstream_idle_timeout_s,
            waf_ban_threshold,
            waf_ban_duration_s,
            trusted_proxies,
            waf_whitelist,
            ai_bot_treat_spoofed_as,
            ai_bot_inject_headers,
            uses_bot_protection,
            bot_stash_max_entries,
            bot_stash_per_prefix_max,
            mirror_max_concurrent_per_route,
            mirror_max_concurrent_global,
            capture_rules,
        }
    }

    /// The route entry that serves `host` and `path`: an exact name
    /// first, then the most specific wildcard, then the catch-all `_`,
    /// the longest matching `path_prefix` at each level
    /// ([`lorica_config::route_selection`]).
    pub fn find_route<'a>(&'a self, host: &str, path: &str) -> Option<&'a Arc<RouteEntry>> {
        route_selection::select(
            &self.routes_by_host,
            &self.wildcard_routes,
            host,
            path,
            |entry| entry.route.as_ref(),
        )
    }

    /// The id of every route this snapshot serves, wildcard ones included.
    pub fn route_ids(&self) -> std::collections::HashSet<&str> {
        self.routes_by_host
            .values()
            .chain(self.wildcard_routes.iter().map(|(_, entries)| entries))
            .flatten()
            .map(|entry| entry.route.id.as_str())
            .collect()
    }

    /// Whether `path` selects the same route, and the same path rule of
    /// it, as it does once normalised the way a backend may normalise it
    /// ([`route_selection::selects_alike_once_normalised`]). A request
    /// for which it does not is refused before any route's policy runs:
    /// served under the route or rule its raw path selects, it could
    /// reach a resource another route guards with mTLS, Basic auth,
    /// forward auth or an IP list, or skip the deny, redirect or tighter
    /// rate limit a rule attaches to it.
    pub fn selects_alike_once_normalised(&self, host: &str, path: &str) -> bool {
        route_selection::selects_alike_once_normalised(
            &self.routes_by_host,
            &self.wildcard_routes,
            host,
            path,
            |entry| entry.route.as_ref(),
            |entry| &entry.normalised_paths,
        )
    }
}

/// Compute the upstream keepalive pool size based on the number of backends.
/// - <= 15 backends: 128 (Pingora default)
/// - 16+ backends: 8 connections per backend, capped at 1024
pub fn compute_pool_size(backend_count: usize) -> usize {
    if backend_count <= 15 {
        128
    } else {
        (backend_count * 8).min(1024)
    }
}
