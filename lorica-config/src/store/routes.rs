//! Route CRUD methods on `ConfigStore`.

use rusqlite::{params, OptionalExtension};

use super::row_helpers::{load_balancing_to_columns, row_to_route};
use super::{serialize_field, serialize_optional_field, ConfigStore};
use crate::error::{ConfigError, Result};
use crate::models::*;
use crate::route_selection;

/// A name a route would answer to that another route already holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostnameClaim {
    /// The name, as the route being written spells it.
    pub hostname: String,
    /// The route that holds it.
    pub route_id: String,
    /// Whether that route holds it as an alias rather than as its
    /// hostname.
    pub as_alias: bool,
}

/// The refusal of a write whose name `claim` says another route holds.
pub(super) fn claim_refusal(claim: HostnameClaim) -> ConfigError {
    let HostnameClaim {
        hostname,
        route_id,
        as_alias,
    } = claim;
    ConfigError::Validation(if as_alias {
        format!("hostname '{hostname}' already used as alias on route {route_id}")
    } else {
        format!("hostname '{hostname}' already used by route {route_id}")
    })
}

impl ConfigStore {
    /// The first of `hostname` and `aliases` another route than
    /// `route_id` already answers to, as its hostname or an alias: the
    /// rule [`ConfigStore::create_route`] and
    /// [`ConfigStore::update_route`] refuse a write on.
    ///
    /// Names compare as the selection compares them
    /// ([`route_selection::same_name`]), so a spelling that differs in
    /// ASCII case or a root dot is the name itself. A name two stored
    /// routes spell differently, which a store written before that rule
    /// can hold, is held by the route the selection serves it from
    /// ([`route_selection::served_spelling`]) and by no other: the route
    /// keeping it is still written freely, and the twin only once it no
    /// longer answers to it.
    ///
    /// Public so a caller that must not learn the other route's id (the
    /// automation plane, which answers a token that may not see it) can
    /// weigh the same rule before the write and word its own refusal.
    ///
    /// # Errors
    ///
    /// A database read failure.
    pub fn hostname_claimed_elsewhere(
        &self,
        route_id: &str,
        hostname: &str,
        aliases: &[String],
    ) -> Result<Option<HostnameClaim>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, hostname, hostname_aliases FROM routes ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut stored: Vec<(String, String, Vec<String>)> = Vec::new();
        for row in rows {
            let (id, host, aliases_json) = row?;
            let aliases: Vec<String> = serde_json::from_str(&aliases_json).unwrap_or_default();
            stored.push((id, host, aliases));
        }

        for name in std::iter::once(hostname).chain(aliases.iter().map(String::as_str)) {
            let key = route_selection::canonical_hostname(name);
            let holders: Vec<(&str, &str, bool)> = stored
                .iter()
                .filter_map(|(id, host, aliases)| {
                    let spelling = std::iter::once(host)
                        .chain(aliases.iter())
                        .filter(|own| route_selection::same_name(own, &key))
                        .min_by_key(|own| own.as_str() != key.as_ref())?;
                    Some((spelling.as_str(), id.as_str(), spelling != host))
                })
                .collect();
            let Some((served, _)) = route_selection::served_spelling(
                &key,
                holders.iter().map(|(spelling, id, _)| (*spelling, *id)),
            ) else {
                continue;
            };
            if let Some((_, other_id, as_alias)) = holders
                .iter()
                .find(|(spelling, id, _)| *spelling == served && *id != route_id)
            {
                return Ok(Some(HostnameClaim {
                    hostname: name.to_string(),
                    route_id: other_id.to_string(),
                    as_alias: *as_alias,
                }));
            }
        }
        Ok(None)
    }

    /// `route` as a write stores it, and the name another route holds
    /// that refuses the write, if any: the rule
    /// [`ConfigStore::create_route`] and [`ConfigStore::update_route`]
    /// apply, public so the automation plane weighs the same one.
    ///
    /// The names are canonical ([`Route::canonicalise_names`]) and
    /// unique in that form ([`ConfigStore::hostname_claimed_elsewhere`]),
    /// with one exception: the twin the upgrade kept under its own
    /// spelling of a name another route holds (migration 68) may still
    /// be written switched off with its names exactly as stored, and is
    /// then stored as it was. It serves nothing while off, so an
    /// operator can disable it and edit its other fields short of the
    /// rename; switching it on while it still answers to that name is
    /// refused, naming the route that holds it.
    ///
    /// # Errors
    ///
    /// A database read failure.
    pub fn route_as_written(&self, route: &Route) -> Result<(Route, Option<HostnameClaim>)> {
        let mut canonical = route.clone();
        canonical.canonicalise_names();
        let claim = self.hostname_claimed_elsewhere(
            &canonical.id,
            &canonical.hostname,
            &canonical.hostname_aliases,
        )?;
        if claim.is_some() && !route.enabled && self.names_unchanged(route)? {
            return Ok((route.clone(), None));
        }
        Ok((canonical, claim))
    }

    /// Whether the stored row `route.id` answers to exactly `route`'s
    /// names, byte for byte.
    fn names_unchanged(&self, route: &Route) -> Result<bool> {
        let stored: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT hostname, hostname_aliases FROM routes WHERE id = ?1",
                params![route.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(stored.is_some_and(|(hostname, aliases_json)| {
            hostname == route.hostname
                && serde_json::from_str::<Vec<String>>(&aliases_json)
                    .is_ok_and(|aliases| aliases == route.hostname_aliases)
        }))
    }

    /// `route` as [`ConfigStore::route_as_written`] stores it, or the
    /// refusal naming the conflicting hostname and route.
    fn validate_hostname_uniqueness(&self, route: &Route) -> Result<Route> {
        let (written, claim) = self.route_as_written(route)?;
        match claim {
            None => Ok(written),
            Some(claim) => Err(claim_refusal(claim)),
        }
    }

    /// Insert a new route into the database.
    ///
    /// The names are stored canonical ([`Route::canonicalise_names`]),
    /// whatever the caller sent, and held unique in that form.
    pub fn create_route(&self, route: &Route) -> Result<()> {
        let written = self.validate_hostname_uniqueness(route)?;
        self.insert_route_row(&written)
    }

    /// The INSERT half of [`ConfigStore::create_route`], without the
    /// cross-route hostname-uniqueness check.
    ///
    /// The replica apply (Story 9.4) writes a whole route set that the
    /// control plane already validated as internally consistent, and
    /// checking each row against the rows not yet rewritten would
    /// reject a legal generation that swaps two hostnames.
    pub(super) fn insert_route_row(&self, route: &Route) -> Result<()> {
        let hostname_aliases_json = serialize_field("hostname_aliases", &route.hostname_aliases)?;
        let proxy_headers_json = serialize_field("proxy_headers", &route.proxy_headers)?;
        let response_headers_json = serialize_field("response_headers", &route.response_headers)?;
        let proxy_headers_remove_json =
            serialize_field("proxy_headers_remove", &route.proxy_headers_remove)?;
        let response_headers_remove_json =
            serialize_field("response_headers_remove", &route.response_headers_remove)?;
        let ip_allowlist_json = serialize_field("ip_allowlist", &route.ip_allowlist)?;
        let ip_denylist_json = serialize_field("ip_denylist", &route.ip_denylist)?;
        let cors_allowed_origins_json =
            serialize_field("cors_allowed_origins", &route.cors_allowed_origins)?;
        let cors_allowed_methods_json =
            serialize_field("cors_allowed_methods", &route.cors_allowed_methods)?;
        let path_rules_json = serialize_field("path_rules", &route.path_rules)?;
        let retry_on_methods_json = serialize_field("retry_on_methods", &route.retry_on_methods)?;
        let cache_vary_headers_json =
            serialize_field("cache_vary_headers", &route.cache_vary_headers)?;
        let header_rules_json = serialize_field("header_rules", &route.header_rules)?;
        let traffic_splits_json = serialize_field("traffic_splits", &route.traffic_splits)?;
        let forward_auth_json =
            serialize_optional_field("forward_auth", route.forward_auth.as_ref())?;
        let mirror_json = serialize_optional_field("mirror", route.mirror.as_ref())?;
        let response_rewrite_json =
            serialize_optional_field("response_rewrite", route.response_rewrite.as_ref())?;
        let mtls_json = serialize_optional_field("mtls", route.mtls.as_ref())?;
        let rate_limit_json = serialize_optional_field("rate_limit", route.rate_limit.as_ref())?;
        let geoip_json = serialize_optional_field("geoip", route.geoip.as_ref())?;
        let bot_protection_json =
            serialize_optional_field("bot_protection", route.bot_protection.as_ref())?;

        let ai_bot_policy_str: Option<&'static str> = route.ai_bot_policy.map(|p| match p {
            AiBotPolicy::Off => "off",
            AiBotPolicy::Deny => "deny",
            AiBotPolicy::Log => "log",
        });
        let ai_bot_spoofed_fallback_str: Option<&'static str> =
            route.ai_bot_spoofed_fallback.map(|p| match p {
                SpoofedFallback::Deny => "deny",
                SpoofedFallback::Log => "log",
                SpoofedFallback::Allow => "allow",
            });
        let node_selector_json = serialize_field("node_selector", &route.node_selector)?;
        let managed_by_json = serialize_optional_field("managed_by", route.managed_by.as_ref())?;
        let compression_encodings_json =
            serialize_field("compression_encodings", &route.compression_encodings)?;
        let (load_balancing, load_balancing_ext) = load_balancing_to_columns(&route.load_balancing);

        self.conn.execute(
            "INSERT INTO routes (id, hostname, path_prefix, certificate_id, load_balancing,
             waf_enabled, waf_mode, enabled,
             force_https, redirect_hostname, redirect_to, hostname_aliases,
             proxy_headers, response_headers, security_headers,
             connect_timeout_s, read_timeout_s, send_timeout_s,
             strip_path_prefix, add_path_prefix,
             path_rewrite_pattern, path_rewrite_replacement,
             access_log_enabled,
             proxy_headers_remove, response_headers_remove,
             max_request_body_bytes, websocket_enabled,
             rate_limit_rps, rate_limit_burst,
             ip_allowlist, ip_denylist,
             cors_allowed_origins, cors_allowed_methods, cors_max_age_s,
             compression_enabled, retry_attempts,
             cache_enabled, cache_ttl_s, cache_max_bytes,
             max_connections, slowloris_threshold_ms,
             auto_ban_threshold, auto_ban_duration_s,
             created_at, updated_at,
             path_rules, return_status, sticky_session,
             basic_auth_username, basic_auth_password_hash,
             stale_while_revalidate_s, stale_if_error_s,
             retry_on_methods,
             maintenance_mode, error_page_html,
             cache_vary_headers,
             header_rules,
             traffic_splits,
             forward_auth,
             mirror,
             response_rewrite,
             mtls,
             rate_limit,
             geoip,
             bot_protection,
             group_name,
             ai_bot_policy, ai_bot_spoofed_fallback, serve_robots_txt,
             node_selector, managed_by, waf_body_scan_max_bytes,
             case_insensitive_paths,
             compression_encodings, compression_gzip_level,
             compression_brotli_level, compression_zstd_level,
             load_balancing_ext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21,
                     ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32,
                     ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45,
                     ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57, ?58, ?59, ?60, ?61, ?62, ?63, ?64, ?65, ?66,
                     ?67, ?68, ?69, ?70, ?71, ?72, ?73, ?74, ?75, ?76, ?77, ?78)",
            params![
                route.id,
                route.hostname,
                route.path_prefix,
                route.certificate_id,
                load_balancing,
                route.waf_enabled,
                route.waf_mode.as_str(),
                route.enabled,
                route.force_https,
                route.redirect_hostname,
                route.redirect_to,
                hostname_aliases_json,
                proxy_headers_json,
                response_headers_json,
                route.security_headers,
                route.connect_timeout_s,
                route.read_timeout_s,
                route.send_timeout_s,
                route.strip_path_prefix,
                route.add_path_prefix,
                route.path_rewrite_pattern,
                route.path_rewrite_replacement,
                route.access_log_enabled,
                proxy_headers_remove_json,
                response_headers_remove_json,
                route.max_request_body_bytes.map(|v| v as i64),
                route.websocket_enabled,
                route.rate_limit_rps.map(|v| v as i32),
                route.rate_limit_burst.map(|v| v as i32),
                ip_allowlist_json,
                ip_denylist_json,
                cors_allowed_origins_json,
                cors_allowed_methods_json,
                route.cors_max_age_s,
                route.compression_enabled,
                route.retry_attempts.map(|v| v as i32),
                route.cache_enabled,
                route.cache_ttl_s,
                route.cache_max_bytes,
                route.max_connections.map(|v| v as i32),
                route.slowloris_threshold_ms,
                route.auto_ban_threshold.map(|v| v as i32),
                route.auto_ban_duration_s,
                route.created_at.to_rfc3339(),
                route.updated_at.to_rfc3339(),
                path_rules_json,
                route.return_status.map(|v| v as i32),
                route.sticky_session,
                route.basic_auth_username,
                route.basic_auth_password_hash,
                route.stale_while_revalidate_s,
                route.stale_if_error_s,
                retry_on_methods_json,
                route.maintenance_mode,
                route.error_page_html,
                cache_vary_headers_json,
                header_rules_json,
                traffic_splits_json,
                forward_auth_json,
                mirror_json,
                response_rewrite_json,
                mtls_json,
                rate_limit_json,
                geoip_json,
                bot_protection_json,
                route.group_name,
                ai_bot_policy_str,
                ai_bot_spoofed_fallback_str,
                route.serve_robots_txt,
                node_selector_json,
                managed_by_json,
                route.waf_body_scan_max_bytes.map(|v| v as i64),
                route.case_insensitive_paths,
                compression_encodings_json,
                route.compression_gzip_level,
                route.compression_brotli_level,
                route.compression_zstd_level,
                load_balancing_ext,
            ],
        )?;
        Ok(())
    }

    /// Fetch a route by ID, or `None` if not found.
    pub fn get_route(&self, id: &str) -> Result<Option<Route>> {
        self.conn
            .query_row(
                "SELECT id, hostname, path_prefix, certificate_id, load_balancing,
                 waf_enabled, waf_mode, enabled,
                 force_https, redirect_hostname, redirect_to, hostname_aliases,
                 proxy_headers, response_headers, security_headers,
                 connect_timeout_s, read_timeout_s, send_timeout_s,
                 strip_path_prefix, add_path_prefix,
                 path_rewrite_pattern, path_rewrite_replacement,
                 access_log_enabled,
                 proxy_headers_remove, response_headers_remove,
                 max_request_body_bytes, websocket_enabled,
                 rate_limit_rps, rate_limit_burst,
                 ip_allowlist, ip_denylist,
                 cors_allowed_origins, cors_allowed_methods, cors_max_age_s,
                 compression_enabled, retry_attempts,
                 cache_enabled, cache_ttl_s, cache_max_bytes,
                 max_connections, slowloris_threshold_ms,
                 auto_ban_threshold, auto_ban_duration_s,
                 created_at, updated_at,
                 path_rules, return_status, sticky_session,
                 basic_auth_username, basic_auth_password_hash,
                 stale_while_revalidate_s, stale_if_error_s,
                 retry_on_methods,
                 maintenance_mode, error_page_html,
                 cache_vary_headers,
                 header_rules,
                 traffic_splits,
                 forward_auth,
                 mirror,
                 response_rewrite,
                 mtls,
                 rate_limit,
                 geoip,
                 bot_protection,
                 group_name,
                 ai_bot_policy, ai_bot_spoofed_fallback, serve_robots_txt,
                 node_selector, managed_by, waf_body_scan_max_bytes,
                 case_insensitive_paths,
                 compression_encodings, compression_gzip_level,
                 compression_brotli_level, compression_zstd_level,
                 load_balancing_ext
                 FROM routes WHERE id = ?1",
                params![id],
                |row| Ok(row_to_route(row)),
            )
            .optional()?
            .transpose()
    }

    /// List all routes, ordered by hostname and path prefix.
    pub fn list_routes(&self) -> Result<Vec<Route>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, hostname, path_prefix, certificate_id, load_balancing,
             waf_enabled, waf_mode, enabled,
             force_https, redirect_hostname, redirect_to, hostname_aliases,
             proxy_headers, response_headers, security_headers,
             connect_timeout_s, read_timeout_s, send_timeout_s,
             strip_path_prefix, add_path_prefix,
             path_rewrite_pattern, path_rewrite_replacement,
             access_log_enabled,
             proxy_headers_remove, response_headers_remove,
             max_request_body_bytes, websocket_enabled,
             rate_limit_rps, rate_limit_burst,
             ip_allowlist, ip_denylist,
             cors_allowed_origins, cors_allowed_methods, cors_max_age_s,
             compression_enabled, retry_attempts,
             cache_enabled, cache_ttl_s, cache_max_bytes,
             max_connections, slowloris_threshold_ms,
             auto_ban_threshold, auto_ban_duration_s,
             created_at, updated_at,
             path_rules, return_status, sticky_session,
             basic_auth_username, basic_auth_password_hash,
             stale_while_revalidate_s, stale_if_error_s,
             retry_on_methods,
             maintenance_mode, error_page_html,
             cache_vary_headers,
             header_rules,
             traffic_splits,
             forward_auth,
             mirror,
             response_rewrite,
             mtls,
             rate_limit,
             geoip,
             bot_protection,
             group_name,
             ai_bot_policy, ai_bot_spoofed_fallback, serve_robots_txt,
             node_selector, managed_by, waf_body_scan_max_bytes,
             case_insensitive_paths,
             compression_encodings, compression_gzip_level,
             compression_brotli_level, compression_zstd_level,
             load_balancing_ext
             FROM routes ORDER BY hostname, path_prefix",
        )?;
        let rows = stmt.query_map([], |row| Ok(row_to_route(row)))?;
        let mut routes = Vec::new();
        for r in rows {
            routes.push(r??);
        }
        Ok(routes)
    }

    /// Update an existing route. Returns `NotFound` if the ID does not exist.
    ///
    /// The names are stored canonical ([`Route::canonicalise_names`]),
    /// whatever the caller sent, and held unique in that form, but for
    /// the switched-off twin [`ConfigStore::route_as_written`] keeps as
    /// stored.
    pub fn update_route(&self, route: &Route) -> Result<()> {
        let written = self.validate_hostname_uniqueness(route)?;
        self.update_route_row(&written)
    }

    /// The UPDATE half of [`ConfigStore::update_route`], without the
    /// cross-route hostname-uniqueness check. Same rationale as
    /// [`ConfigStore::insert_route_row`].
    pub(super) fn update_route_row(&self, route: &Route) -> Result<()> {
        let hostname_aliases_json = serialize_field("hostname_aliases", &route.hostname_aliases)?;
        let proxy_headers_json = serialize_field("proxy_headers", &route.proxy_headers)?;
        let response_headers_json = serialize_field("response_headers", &route.response_headers)?;
        let proxy_headers_remove_json =
            serialize_field("proxy_headers_remove", &route.proxy_headers_remove)?;
        let response_headers_remove_json =
            serialize_field("response_headers_remove", &route.response_headers_remove)?;
        let ip_allowlist_json = serialize_field("ip_allowlist", &route.ip_allowlist)?;
        let ip_denylist_json = serialize_field("ip_denylist", &route.ip_denylist)?;
        let cors_allowed_origins_json =
            serialize_field("cors_allowed_origins", &route.cors_allowed_origins)?;
        let cors_allowed_methods_json =
            serialize_field("cors_allowed_methods", &route.cors_allowed_methods)?;
        let path_rules_json = serialize_field("path_rules", &route.path_rules)?;
        let retry_on_methods_json = serialize_field("retry_on_methods", &route.retry_on_methods)?;
        let cache_vary_headers_json =
            serialize_field("cache_vary_headers", &route.cache_vary_headers)?;
        let header_rules_json = serialize_field("header_rules", &route.header_rules)?;
        let traffic_splits_json = serialize_field("traffic_splits", &route.traffic_splits)?;
        let forward_auth_json =
            serialize_optional_field("forward_auth", route.forward_auth.as_ref())?;
        let mirror_json = serialize_optional_field("mirror", route.mirror.as_ref())?;
        let response_rewrite_json =
            serialize_optional_field("response_rewrite", route.response_rewrite.as_ref())?;
        let mtls_json = serialize_optional_field("mtls", route.mtls.as_ref())?;
        let rate_limit_json = serialize_optional_field("rate_limit", route.rate_limit.as_ref())?;
        let geoip_json = serialize_optional_field("geoip", route.geoip.as_ref())?;
        let bot_protection_json =
            serialize_optional_field("bot_protection", route.bot_protection.as_ref())?;

        let ai_bot_policy_str: Option<&'static str> = route.ai_bot_policy.map(|p| match p {
            AiBotPolicy::Off => "off",
            AiBotPolicy::Deny => "deny",
            AiBotPolicy::Log => "log",
        });
        let ai_bot_spoofed_fallback_str: Option<&'static str> =
            route.ai_bot_spoofed_fallback.map(|p| match p {
                SpoofedFallback::Deny => "deny",
                SpoofedFallback::Log => "log",
                SpoofedFallback::Allow => "allow",
            });
        let node_selector_json = serialize_field("node_selector", &route.node_selector)?;
        let managed_by_json = serialize_optional_field("managed_by", route.managed_by.as_ref())?;
        let compression_encodings_json =
            serialize_field("compression_encodings", &route.compression_encodings)?;
        let (load_balancing, load_balancing_ext) = load_balancing_to_columns(&route.load_balancing);

        let changed = self.conn.execute(
            "UPDATE routes SET hostname=?2, path_prefix=?3, certificate_id=?4,
             load_balancing=?5, waf_enabled=?6, waf_mode=?7,
             enabled=?8, force_https=?9, redirect_hostname=?10, redirect_to=?11,
             hostname_aliases=?12, proxy_headers=?13, response_headers=?14,
             security_headers=?15, connect_timeout_s=?16, read_timeout_s=?17,
             send_timeout_s=?18, strip_path_prefix=?19, add_path_prefix=?20,
             path_rewrite_pattern=?21, path_rewrite_replacement=?22,
             access_log_enabled=?23, proxy_headers_remove=?24,
             response_headers_remove=?25, max_request_body_bytes=?26,
             websocket_enabled=?27, rate_limit_rps=?28, rate_limit_burst=?29,
             ip_allowlist=?30, ip_denylist=?31,
             cors_allowed_origins=?32, cors_allowed_methods=?33, cors_max_age_s=?34,
             compression_enabled=?35, retry_attempts=?36,
             cache_enabled=?37, cache_ttl_s=?38, cache_max_bytes=?39,
             max_connections=?40, slowloris_threshold_ms=?41,
             auto_ban_threshold=?42, auto_ban_duration_s=?43,
             updated_at=?44,
             path_rules=?45, return_status=?46, sticky_session=?47,
             basic_auth_username=?48, basic_auth_password_hash=?49,
             stale_while_revalidate_s=?50, stale_if_error_s=?51,
             retry_on_methods=?52,
             maintenance_mode=?53, error_page_html=?54,
             cache_vary_headers=?55,
             header_rules=?56,
             traffic_splits=?57,
             forward_auth=?58,
             mirror=?59,
             response_rewrite=?60,
             mtls=?61,
             rate_limit=?62,
             geoip=?63,
             bot_protection=?64,
             group_name=?65,
             ai_bot_policy=?66, ai_bot_spoofed_fallback=?67, serve_robots_txt=?68,
             node_selector=?69, managed_by=?70,
             waf_body_scan_max_bytes=?71,
             case_insensitive_paths=?72,
             compression_encodings=?73, compression_gzip_level=?74,
             compression_brotli_level=?75, compression_zstd_level=?76,
             load_balancing_ext=?77
             WHERE id=?1",
            params![
                route.id,
                route.hostname,
                route.path_prefix,
                route.certificate_id,
                load_balancing,
                route.waf_enabled,
                route.waf_mode.as_str(),
                route.enabled,
                route.force_https,
                route.redirect_hostname,
                route.redirect_to,
                hostname_aliases_json,
                proxy_headers_json,
                response_headers_json,
                route.security_headers,
                route.connect_timeout_s,
                route.read_timeout_s,
                route.send_timeout_s,
                route.strip_path_prefix,
                route.add_path_prefix,
                route.path_rewrite_pattern,
                route.path_rewrite_replacement,
                route.access_log_enabled,
                proxy_headers_remove_json,
                response_headers_remove_json,
                route.max_request_body_bytes.map(|v| v as i64),
                route.websocket_enabled,
                route.rate_limit_rps.map(|v| v as i32),
                route.rate_limit_burst.map(|v| v as i32),
                ip_allowlist_json,
                ip_denylist_json,
                cors_allowed_origins_json,
                cors_allowed_methods_json,
                route.cors_max_age_s,
                route.compression_enabled,
                route.retry_attempts.map(|v| v as i32),
                route.cache_enabled,
                route.cache_ttl_s,
                route.cache_max_bytes,
                route.max_connections.map(|v| v as i32),
                route.slowloris_threshold_ms,
                route.auto_ban_threshold.map(|v| v as i32),
                route.auto_ban_duration_s,
                route.updated_at.to_rfc3339(),
                path_rules_json,
                route.return_status.map(|v| v as i32),
                route.sticky_session,
                route.basic_auth_username,
                route.basic_auth_password_hash,
                route.stale_while_revalidate_s,
                route.stale_if_error_s,
                retry_on_methods_json,
                route.maintenance_mode,
                route.error_page_html,
                cache_vary_headers_json,
                header_rules_json,
                traffic_splits_json,
                forward_auth_json,
                mirror_json,
                response_rewrite_json,
                mtls_json,
                rate_limit_json,
                geoip_json,
                bot_protection_json,
                route.group_name,
                ai_bot_policy_str,
                ai_bot_spoofed_fallback_str,
                route.serve_robots_txt,
                node_selector_json,
                managed_by_json,
                route.waf_body_scan_max_bytes.map(|v| v as i64),
                route.case_insensitive_paths,
                compression_encodings_json,
                route.compression_gzip_level,
                route.compression_brotli_level,
                route.compression_zstd_level,
                load_balancing_ext,
            ],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("route {}", route.id)));
        }
        Ok(())
    }

    /// Rebind one route to `certificate_id`, touching nothing else on
    /// the row (Story 10.4 AC #4).
    ///
    /// The configuration snapshot build re-resolves every
    /// `certificate_mode = auto` environment and lands the result here.
    /// One column rather than [`ConfigStore::update_route`]: the caller
    /// holds the route it just read, nothing else on it changed, and
    /// the hostname-uniqueness check the full update runs has nothing
    /// to say about a certificate.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` when `route_id` names no route.
    pub fn set_route_certificate(
        &self,
        route_id: &str,
        certificate_id: &str,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE routes SET certificate_id=?2, updated_at=?3 WHERE id=?1",
            params![route_id, certificate_id, updated_at.to_rfc3339()],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("route {route_id}")));
        }
        Ok(())
    }

    /// Delete a route by ID. Returns `NotFound` if the ID does not exist.
    pub fn delete_route(&self, id: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM routes WHERE id=?1", params![id])?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("route {id}")));
        }
        Ok(())
    }
}
