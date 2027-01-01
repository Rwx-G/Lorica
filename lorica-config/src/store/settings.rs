//! Global settings persistence on `ConfigStore`.
//!
//! Settings are stored as a key/value table; the typed `GlobalSettings`
//! struct is projected from/to that table here.

use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags};

use super::ConfigStore;
use crate::error::{ConfigError, Result};
use crate::models::*;

impl ConfigStore {
    /// Read the global settings of the database at `path` without
    /// opening it for writing.
    ///
    /// For a caller that inspects a database another process owns, such
    /// as the CLI reading a running node's settings as root: the file
    /// is opened read-only, a symbolic link at `path` is refused rather
    /// than followed, no pragma that writes is set and no migration
    /// runs, so the schema stays the one the running node knows,
    /// whatever version this binary is. Encrypted values are returned
    /// as stored, as [`ConfigStore::open`] without a key returns them.
    ///
    /// # Errors
    ///
    /// The database cannot be opened read-only (absent, a symbolic
    /// link, not SQLite) or holds no readable settings table.
    pub fn read_global_settings_read_only(path: &Path) -> Result<GlobalSettings> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only=ON;")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let reader = Self {
            conn,
            encryption_key: None,
        };
        reader.get_global_settings()
    }

    /// Read all global settings from the key-value table.
    pub fn get_global_settings(&self) -> Result<GlobalSettings> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM global_settings")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;

        let mut settings = GlobalSettings::default();
        for r in rows {
            let (key, value) = r?;
            match key.as_str() {
                "management_port" => {
                    settings.management_port = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored management_port {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "log_level" => settings.log_level = value,
                "default_health_check_interval_s" => {
                    settings.default_health_check_interval_s = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored default_health_check_interval_s {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "cert_warning_days" => {
                    settings.cert_warning_days = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored cert_warning_days {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "cert_critical_days" => {
                    settings.cert_critical_days = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored cert_critical_days {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "ip_blocklist_enabled" => {
                    settings.ip_blocklist_enabled = value == "true" || value == "1";
                }
                "ip_blocklist_source_url" => {
                    settings.ip_blocklist_source_url = if value.trim().is_empty() {
                        None
                    } else {
                        Some(value)
                    };
                }
                "ip_blocklist_extra_source_urls" => {
                    settings.ip_blocklist_extra_source_urls = serde_json::from_str(&value)
                        .map_err(|e| {
                            ConfigError::Corrupt(format!(
                                "invalid ip_blocklist_extra_source_urls JSON: {e}"
                            ))
                        })?;
                }
                "ip_blocklist_refresh_interval_s" => {
                    settings.ip_blocklist_refresh_interval_s =
                        parsed_or_default(&key, &value, settings.ip_blocklist_refresh_interval_s);
                }
                "max_global_connections" => {
                    settings.max_global_connections = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored max_global_connections {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "flood_threshold_rps" => {
                    settings.flood_threshold_rps = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored flood_threshold_rps {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "flood_strict_rps" => {
                    settings.flood_strict_rps =
                        parsed_or_default(&key, &value, settings.flood_strict_rps);
                }
                "header_timeout_s" => {
                    settings.header_timeout_s =
                        parsed_or_default(&key, &value, settings.header_timeout_s);
                }
                "downstream_idle_timeout_s" => {
                    settings.downstream_idle_timeout_s = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored downstream_idle_timeout_s {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "worker_drain_timeout_s" => {
                    settings.worker_drain_timeout_s = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored worker_drain_timeout_s {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "stream_listen_socket_cap" => {
                    settings.stream_listen_socket_cap = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored stream_listen_socket_cap {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "stream_transfer_on_upgrade" => {
                    settings.stream_transfer_on_upgrade = value == "true" || value == "1";
                }
                "stream_transfer_timeout_ms" => {
                    settings.stream_transfer_timeout_ms = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored stream_transfer_timeout_ms {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "max_active_probes" => {
                    settings.max_active_probes = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored max_active_probes {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "loadtest_max_concurrency" => {
                    settings.loadtest_max_concurrency = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored loadtest_max_concurrency {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "loadtest_max_duration_s" => {
                    settings.loadtest_max_duration_s = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored loadtest_max_duration_s {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "loadtest_max_rps" => {
                    settings.loadtest_max_rps = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored loadtest_max_rps {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "waf_ban_threshold" => {
                    settings.waf_ban_threshold = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored waf_ban_threshold {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "waf_ban_duration_s" => {
                    settings.waf_ban_duration_s = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored waf_ban_duration_s {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "custom_security_presets" => {
                    settings.custom_security_presets =
                        serde_json::from_str(&value).map_err(|e| {
                            ConfigError::Corrupt(format!(
                                "invalid custom_security_presets JSON: {e}"
                            ))
                        })?;
                }
                "access_log_retention" => {
                    settings.access_log_retention = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored access_log_retention {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "stream_access_log_retention" => {
                    settings.stream_access_log_retention = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored stream_access_log_retention {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "waf_event_retention" => {
                    settings.waf_event_retention = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored waf_event_retention {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "sla_purge_enabled" => {
                    settings.sla_purge_enabled = value == "true" || value == "1";
                }
                "sla_purge_retention_days" => {
                    settings.sla_purge_retention_days = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored sla_purge_retention_days {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "sla_purge_schedule" => {
                    settings.sla_purge_schedule = value;
                }
                "trusted_proxies" => {
                    settings.trusted_proxies = serde_json::from_str(&value).map_err(|e| {
                        ConfigError::Corrupt(format!("invalid trusted_proxies JSON: {e}"))
                    })?;
                }
                // Story 12.8. A mode nobody wrote is refused rather than
                // read as off: guessing would silently change which client
                // address every control of that listener sees.
                "proxy_protocol_http" | "proxy_protocol_https" => {
                    let mode: ProxyProtocolMode = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!("stored {key} {value:?} is not a mode: {e}"))
                    })?;
                    if key == "proxy_protocol_http" {
                        settings.proxy_protocol_http = mode;
                    } else {
                        settings.proxy_protocol_https = mode;
                    }
                }
                "proxy_protocol_trusted_cidrs" => {
                    settings.proxy_protocol_trusted_cidrs =
                        serde_json::from_str(&value).map_err(|e| {
                            ConfigError::Corrupt(format!(
                                "invalid proxy_protocol_trusted_cidrs JSON: {e}"
                            ))
                        })?;
                }
                "waf_whitelist_ips" => {
                    settings.waf_whitelist_ips = serde_json::from_str(&value).map_err(|e| {
                        ConfigError::Corrupt(format!("invalid waf_whitelist_ips JSON: {e}"))
                    })?;
                }
                "connection_deny_cidrs" => {
                    settings.connection_deny_cidrs = serde_json::from_str(&value).map_err(|e| {
                        ConfigError::Corrupt(format!("invalid connection_deny_cidrs JSON: {e}"))
                    })?;
                }
                "connection_allow_cidrs" => {
                    settings.connection_allow_cidrs =
                        serde_json::from_str(&value).map_err(|e| {
                            ConfigError::Corrupt(format!(
                                "invalid connection_allow_cidrs JSON: {e}"
                            ))
                        })?;
                }
                "automation_allowed_cidrs" => {
                    settings.automation_allowed_cidrs =
                        serde_json::from_str(&value).map_err(|e| {
                            ConfigError::Corrupt(format!(
                                "invalid automation_allowed_cidrs JSON: {e}"
                            ))
                        })?;
                }
                "otlp_endpoint" => {
                    settings.otlp_endpoint = if value.is_empty() { None } else { Some(value) };
                }
                "otlp_protocol" => settings.otlp_protocol = value,
                "otlp_service_name" => settings.otlp_service_name = value,
                "otlp_sampling_ratio" => {
                    settings.otlp_sampling_ratio = value.parse().map_err(|e| {
                        ConfigError::Corrupt(format!(
                            "stored otlp_sampling_ratio {value:?} is not a number: {e}"
                        ))
                    })?;
                }
                "geoip_db_path" => {
                    settings.geoip_db_path = if value.is_empty() { None } else { Some(value) };
                }
                "geoip_auto_update_enabled" => {
                    settings.geoip_auto_update_enabled = value == "true" || value == "1";
                }
                "bot_hmac_secret_hex" => {
                    settings.bot_hmac_secret_hex = value;
                }
                "asn_db_path" => {
                    settings.asn_db_path = if value.is_empty() { None } else { Some(value) };
                }
                "asn_auto_update_enabled" => {
                    settings.asn_auto_update_enabled = value == "true" || value == "1";
                }
                "cert_export_enabled" => {
                    settings.cert_export_enabled = value == "true" || value == "1";
                }
                "cert_export_dir" => {
                    settings.cert_export_dir = if value.is_empty() { None } else { Some(value) };
                }
                "cert_export_owner_uid" => {
                    settings.cert_export_owner_uid = if value.is_empty() {
                        None
                    } else {
                        parsed_or_unset(&key, &value)
                    };
                }
                "cert_export_group_gid" => {
                    settings.cert_export_group_gid = if value.is_empty() {
                        None
                    } else {
                        parsed_or_unset(&key, &value)
                    };
                }
                "cert_export_file_mode" => {
                    settings.cert_export_file_mode =
                        parsed_or_default(&key, &value, settings.cert_export_file_mode);
                }
                "cert_export_dir_mode" => {
                    settings.cert_export_dir_mode =
                        parsed_or_default(&key, &value, settings.cert_export_dir_mode);
                }
                "health_max_concurrent_probes" => {
                    settings.health_max_concurrent_probes =
                        parsed_or_default(&key, &value, settings.health_max_concurrent_probes);
                }
                "ai_bot_treat_spoofed_as" => {
                    // Story 8.2 AC #3. Lowercase serde tag matching
                    // SpoofedFallback's `rename_all = "lowercase"`. The
                    // API refuses any other value, so a foreign one is a
                    // hand-edited row: it reads as the default (Deny).
                    settings.ai_bot_treat_spoofed_as = match value.as_str() {
                        "deny" => SpoofedFallback::Deny,
                        "log" => SpoofedFallback::Log,
                        "allow" => SpoofedFallback::Allow,
                        _ => {
                            unparsed_setting(&key, &value);
                            SpoofedFallback::default()
                        }
                    };
                }
                "ai_bot_inject_headers" => {
                    settings.ai_bot_inject_headers = value == "true" || value == "1";
                }
                "upgrade_signing_pubkey_path" => {
                    settings.upgrade_signing_pubkey_path =
                        if value.is_empty() { None } else { Some(value) };
                }
                "password_min_length" => {
                    settings.password_min_length =
                        parsed_or_default(&key, &value, settings.password_min_length);
                }
                "password_require_complexity" => {
                    settings.password_require_complexity = value == "true" || value == "1";
                }
                "audit_log_retention_days" => {
                    settings.audit_log_retention_days =
                        parsed_or_default(&key, &value, settings.audit_log_retention_days);
                }
                "connection_limits_per_ip" => {
                    settings.connection_limits_per_ip = if value.is_empty() {
                        None
                    } else {
                        parsed_or_unset(&key, &value).filter(|v| *v > 0)
                    };
                }
                "bot_stash_max_entries" => {
                    settings.bot_stash_max_entries =
                        parsed_or_default(&key, &value, settings.bot_stash_max_entries);
                }
                "bot_stash_per_prefix_max" => {
                    settings.bot_stash_per_prefix_max =
                        parsed_or_default(&key, &value, settings.bot_stash_per_prefix_max);
                }
                "mirror_max_concurrent_per_route" => {
                    settings.mirror_max_concurrent_per_route =
                        parsed_or_default(&key, &value, settings.mirror_max_concurrent_per_route);
                }
                "mirror_max_concurrent_global" => {
                    settings.mirror_max_concurrent_global =
                        parsed_or_default(&key, &value, settings.mirror_max_concurrent_global);
                }
                "metrics_require_auth" => {
                    settings.metrics_require_auth = value == "true" || value == "1";
                }
                "prometheus_scrape_token" => {
                    settings.prometheus_scrape_token =
                        if value.is_empty() { None } else { Some(value) };
                }
                "management_cert_pem_path" => {
                    settings.management_cert_pem_path =
                        if value.is_empty() { None } else { Some(value) };
                }
                "management_key_pem_path" => {
                    settings.management_key_pem_path =
                        if value.is_empty() { None } else { Some(value) };
                }
                "syslog_endpoint" => {
                    settings.syslog_endpoint = if value.is_empty() { None } else { Some(value) };
                }
                "syslog_transport" => settings.syslog_transport = value,
                "syslog_facility" => {
                    settings.syslog_facility =
                        parsed_or_default(&key, &value, settings.syslog_facility);
                }
                "syslog_severity_access" => {
                    settings.syslog_severity_access =
                        parsed_or_default(&key, &value, settings.syslog_severity_access);
                }
                "syslog_severity_waf" => {
                    settings.syslog_severity_waf =
                        parsed_or_default(&key, &value, settings.syslog_severity_waf);
                }
                "syslog_severity_audit" => {
                    settings.syslog_severity_audit =
                        parsed_or_default(&key, &value, settings.syslog_severity_audit);
                }
                "syslog_access_enabled" => {
                    settings.syslog_access_enabled = value == "true" || value == "1";
                }
                "syslog_waf_enabled" => {
                    settings.syslog_waf_enabled = value == "true" || value == "1";
                }
                "syslog_audit_enabled" => {
                    settings.syslog_audit_enabled = value == "true" || value == "1";
                }
                "syslog_capture_enabled" => {
                    settings.syslog_capture_enabled = value == "true" || value == "1";
                }
                "syslog_stream_enabled" => {
                    settings.syslog_stream_enabled = value == "true" || value == "1";
                }
                "syslog_tls_ca_pem" => {
                    settings.syslog_tls_ca_pem = if value.is_empty() { None } else { Some(value) };
                }
                "syslog_tls_client_cert_pem" => {
                    settings.syslog_tls_client_cert_pem =
                        if value.is_empty() { None } else { Some(value) };
                }
                "syslog_tls_client_key_pem" => {
                    // Stored encrypted (Story 9.8 QA: a TLS client
                    // private key is the same class of material as a
                    // certificate key_pem and gets the same at-rest
                    // treatment). A decrypt failure falls back to the
                    // raw value: rows written before the encryption
                    // landed (same release cycle) are plaintext.
                    settings.syslog_tls_client_key_pem = if value.is_empty() {
                        None
                    } else {
                        Some(self.decrypt_config(&value).unwrap_or(value))
                    };
                }
                "syslog_extra_sd" => {
                    settings.syslog_extra_sd = if value.is_empty() { None } else { Some(value) };
                }
                "otlp_logs_enabled" => {
                    settings.otlp_logs_enabled = value == "true" || value == "1";
                }
                "otlp_logs_auth_header" => {
                    // Encrypted at rest like the syslog client key.
                    settings.otlp_logs_auth_header = if value.is_empty() {
                        None
                    } else {
                        Some(self.decrypt_config(&value).unwrap_or(value))
                    };
                }
                "otlp_logs_access_enabled" => {
                    settings.otlp_logs_access_enabled = value == "true" || value == "1";
                }
                "otlp_logs_waf_enabled" => {
                    settings.otlp_logs_waf_enabled = value == "true" || value == "1";
                }
                "otlp_logs_audit_enabled" => {
                    settings.otlp_logs_audit_enabled = value == "true" || value == "1";
                }
                "otlp_logs_capture_enabled" => {
                    settings.otlp_logs_capture_enabled = value == "true" || value == "1";
                }
                "otlp_logs_stream_enabled" => {
                    settings.otlp_logs_stream_enabled = value == "true" || value == "1";
                }
                "waf_body_scan_max_inflight_bytes" => {
                    settings.waf_body_scan_max_inflight_bytes =
                        parsed_or_default(&key, &value, settings.waf_body_scan_max_inflight_bytes);
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    /// Write all global settings to the key-value table (upsert), every
    /// key or none.
    ///
    /// # Errors
    ///
    /// The database error of a write; the stored settings are then what
    /// they were.
    pub fn update_global_settings(&self, settings: &GlobalSettings) -> Result<()> {
        self.within_savepoint(|| self.write_global_settings(settings))
    }

    /// The writes of [`ConfigStore::update_global_settings`], one row a
    /// key.
    fn write_global_settings(&self, settings: &GlobalSettings) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('management_port', ?1)",
            params![settings.management_port.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('log_level', ?1)",
            params![settings.log_level],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('default_health_check_interval_s', ?1)",
            params![settings.default_health_check_interval_s.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('health_max_concurrent_probes', ?1)",
            params![settings.health_max_concurrent_probes.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_warning_days', ?1)",
            params![settings.cert_warning_days.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_critical_days', ?1)",
            params![settings.cert_critical_days.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ip_blocklist_enabled', ?1)",
            params![settings.ip_blocklist_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ip_blocklist_source_url', ?1)",
            params![settings.ip_blocklist_source_url.as_deref().unwrap_or("")],
        )?;
        let blocklist_extra_json = serde_json::to_string(&settings.ip_blocklist_extra_source_urls)
            .map_err(|e| {
                ConfigError::Validation(format!(
                    "failed to serialize ip_blocklist_extra_source_urls: {e}"
                ))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ip_blocklist_extra_source_urls', ?1)",
            params![blocklist_extra_json],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ip_blocklist_refresh_interval_s', ?1)",
            params![settings.ip_blocklist_refresh_interval_s.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('max_global_connections', ?1)",
            params![settings.max_global_connections.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('flood_threshold_rps', ?1)",
            params![settings.flood_threshold_rps.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('flood_strict_rps', ?1)",
            params![settings.flood_strict_rps.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('header_timeout_s', ?1)",
            params![settings.header_timeout_s.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('downstream_idle_timeout_s', ?1)",
            params![settings.downstream_idle_timeout_s.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('worker_drain_timeout_s', ?1)",
            params![settings.worker_drain_timeout_s.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('stream_listen_socket_cap', ?1)",
            params![settings.stream_listen_socket_cap.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('stream_transfer_on_upgrade', ?1)",
            params![settings.stream_transfer_on_upgrade.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('stream_transfer_timeout_ms', ?1)",
            params![settings.stream_transfer_timeout_ms.to_string()],
        )?;
        for (key, value) in [
            ("max_active_probes", settings.max_active_probes),
            (
                "loadtest_max_concurrency",
                settings.loadtest_max_concurrency,
            ),
            ("loadtest_max_duration_s", settings.loadtest_max_duration_s),
            ("loadtest_max_rps", settings.loadtest_max_rps),
        ] {
            self.conn.execute(
                "INSERT OR REPLACE INTO global_settings (key, value) VALUES (?1, ?2)",
                params![key, value.to_string()],
            )?;
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('waf_ban_threshold', ?1)",
            params![settings.waf_ban_threshold.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('waf_ban_duration_s', ?1)",
            params![settings.waf_ban_duration_s.to_string()],
        )?;
        let presets_json =
            serde_json::to_string(&settings.custom_security_presets).map_err(|e| {
                ConfigError::Validation(format!("failed to serialize custom_security_presets: {e}"))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('custom_security_presets', ?1)",
            params![presets_json],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('access_log_retention', ?1)",
            params![settings.access_log_retention.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('stream_access_log_retention', ?1)",
            params![settings.stream_access_log_retention.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('waf_event_retention', ?1)",
            params![settings.waf_event_retention.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('sla_purge_enabled', ?1)",
            params![settings.sla_purge_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('sla_purge_retention_days', ?1)",
            params![settings.sla_purge_retention_days.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('sla_purge_schedule', ?1)",
            params![settings.sla_purge_schedule],
        )?;
        let trusted_proxies_json =
            serde_json::to_string(&settings.trusted_proxies).map_err(|e| {
                ConfigError::Validation(format!("failed to serialize trusted_proxies: {e}"))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('trusted_proxies', ?1)",
            params![trusted_proxies_json],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('proxy_protocol_http', ?1)",
            params![settings.proxy_protocol_http.as_str()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('proxy_protocol_https', ?1)",
            params![settings.proxy_protocol_https.as_str()],
        )?;
        let proxy_protocol_trusted_json =
            serde_json::to_string(&settings.proxy_protocol_trusted_cidrs).map_err(|e| {
                ConfigError::Validation(format!(
                    "failed to serialize proxy_protocol_trusted_cidrs: {e}"
                ))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('proxy_protocol_trusted_cidrs', ?1)",
            params![proxy_protocol_trusted_json],
        )?;
        let waf_whitelist_json =
            serde_json::to_string(&settings.waf_whitelist_ips).map_err(|e| {
                ConfigError::Validation(format!("failed to serialize waf_whitelist_ips: {e}"))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('waf_whitelist_ips', ?1)",
            params![waf_whitelist_json],
        )?;
        let connection_deny_json =
            serde_json::to_string(&settings.connection_deny_cidrs).map_err(|e| {
                ConfigError::Validation(format!("failed to serialize connection_deny_cidrs: {e}"))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('connection_deny_cidrs', ?1)",
            params![connection_deny_json],
        )?;
        let connection_allow_json = serde_json::to_string(&settings.connection_allow_cidrs)
            .map_err(|e| {
                ConfigError::Validation(format!("failed to serialize connection_allow_cidrs: {e}"))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('connection_allow_cidrs', ?1)",
            params![connection_allow_json],
        )?;
        let automation_allowed_json = serde_json::to_string(&settings.automation_allowed_cidrs)
            .map_err(|e| {
                ConfigError::Validation(format!(
                    "failed to serialize automation_allowed_cidrs: {e}"
                ))
            })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('automation_allowed_cidrs', ?1)",
            params![automation_allowed_json],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_endpoint', ?1)",
            params![settings.otlp_endpoint.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_protocol', ?1)",
            params![settings.otlp_protocol],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_service_name', ?1)",
            params![settings.otlp_service_name],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_sampling_ratio', ?1)",
            // `f64::to_string` renders `1.0` as `"1"` which round-trips
            // through `parse::<f64>` just fine but confuses downstream
            // consumers (the API JSON encoder emits `1.0`, so the
            // stored string and the API echo diverge). `{:?}` goes via
            // Debug's Grisu3 formatter which always keeps the decimal
            // point (`1.0` stays `"1.0"`, `0.1` stays `"0.1"`), giving
            // a canonical round-trippable form.
            params![format!("{:?}", settings.otlp_sampling_ratio)],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('geoip_db_path', ?1)",
            params![settings.geoip_db_path.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('geoip_auto_update_enabled', ?1)",
            params![settings.geoip_auto_update_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('bot_hmac_secret_hex', ?1)",
            params![settings.bot_hmac_secret_hex],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('asn_db_path', ?1)",
            params![settings.asn_db_path.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('asn_auto_update_enabled', ?1)",
            params![settings.asn_auto_update_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_enabled', ?1)",
            params![settings.cert_export_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_dir', ?1)",
            params![settings.cert_export_dir.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_owner_uid', ?1)",
            params![
                settings
                    .cert_export_owner_uid
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            ],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_group_gid', ?1)",
            params![
                settings
                    .cert_export_group_gid
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            ],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_file_mode', ?1)",
            params![settings.cert_export_file_mode.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('cert_export_dir_mode', ?1)",
            params![settings.cert_export_dir_mode.to_string()],
        )?;
        // Story 8.2 AC #3 + AC #11. Lowercase enum tag matches the
        // serde `rename_all = "lowercase"` shape, so the round-trip
        // through `get_global_settings` re-installs the same value.
        let spoofed_str: &'static str = match settings.ai_bot_treat_spoofed_as {
            SpoofedFallback::Deny => "deny",
            SpoofedFallback::Log => "log",
            SpoofedFallback::Allow => "allow",
        };
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ai_bot_treat_spoofed_as', ?1)",
            params![spoofed_str],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('ai_bot_inject_headers', ?1)",
            params![settings.ai_bot_inject_headers.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('upgrade_signing_pubkey_path', ?1)",
            params![settings
                .upgrade_signing_pubkey_path
                .as_deref()
                .unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('password_min_length', ?1)",
            params![settings.password_min_length.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('password_require_complexity', ?1)",
            params![settings.password_require_complexity.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('audit_log_retention_days', ?1)",
            params![settings.audit_log_retention_days.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('connection_limits_per_ip', ?1)",
            params![settings
                .connection_limits_per_ip
                .map(|v| v.to_string())
                .unwrap_or_default()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('bot_stash_max_entries', ?1)",
            params![settings.bot_stash_max_entries.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('bot_stash_per_prefix_max', ?1)",
            params![settings.bot_stash_per_prefix_max.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('mirror_max_concurrent_per_route', ?1)",
            params![settings.mirror_max_concurrent_per_route.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('mirror_max_concurrent_global', ?1)",
            params![settings.mirror_max_concurrent_global.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('metrics_require_auth', ?1)",
            params![settings.metrics_require_auth.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('prometheus_scrape_token', ?1)",
            params![settings.prometheus_scrape_token.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('management_cert_pem_path', ?1)",
            params![settings.management_cert_pem_path.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('management_key_pem_path', ?1)",
            params![settings.management_key_pem_path.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_endpoint', ?1)",
            params![settings.syslog_endpoint.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_transport', ?1)",
            params![settings.syslog_transport],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_facility', ?1)",
            params![settings.syslog_facility.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_severity_access', ?1)",
            params![settings.syslog_severity_access.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_severity_waf', ?1)",
            params![settings.syslog_severity_waf.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_severity_audit', ?1)",
            params![settings.syslog_severity_audit.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_access_enabled', ?1)",
            params![settings.syslog_access_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_waf_enabled', ?1)",
            params![settings.syslog_waf_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_audit_enabled', ?1)",
            params![settings.syslog_audit_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_capture_enabled', ?1)",
            params![settings.syslog_capture_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_stream_enabled', ?1)",
            params![settings.syslog_stream_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_tls_ca_pem', ?1)",
            params![settings.syslog_tls_ca_pem.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_tls_client_cert_pem', ?1)",
            params![settings.syslog_tls_client_cert_pem.as_deref().unwrap_or("")],
        )?;
        // The two sink secrets are encrypted at rest (Story 9.8 QA),
        // matching the treatment of notification configs and
        // certificate keys; every other settings value stays plain.
        let syslog_key_stored = match settings.syslog_tls_client_key_pem.as_deref() {
            Some(v) => self.encrypt_config(v)?,
            None => String::new(),
        };
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_tls_client_key_pem', ?1)",
            params![syslog_key_stored],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('syslog_extra_sd', ?1)",
            params![settings.syslog_extra_sd.as_deref().unwrap_or("")],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_enabled', ?1)",
            params![settings.otlp_logs_enabled.to_string()],
        )?;
        let otlp_auth_stored = match settings.otlp_logs_auth_header.as_deref() {
            Some(v) => self.encrypt_config(v)?,
            None => String::new(),
        };
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_auth_header', ?1)",
            params![otlp_auth_stored],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_access_enabled', ?1)",
            params![settings.otlp_logs_access_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_waf_enabled', ?1)",
            params![settings.otlp_logs_waf_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_audit_enabled', ?1)",
            params![settings.otlp_logs_audit_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_capture_enabled', ?1)",
            params![settings.otlp_logs_capture_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('otlp_logs_stream_enabled', ?1)",
            params![settings.otlp_logs_stream_enabled.to_string()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO global_settings (key, value) VALUES ('waf_body_scan_max_inflight_bytes', ?1)",
            params![settings.waf_body_scan_max_inflight_bytes.to_string()],
        )?;
        Ok(())
    }
}

/// `value` parsed, or `default` when it does not parse, with a warning
/// naming the key: a stored row the API would never have written
/// (hand-edited database, downgrade) reads as the setting's default
/// rather than as a value of the code's choosing, and the operator learns
/// which row to fix.
fn parsed_or_default<T: std::str::FromStr>(key: &str, value: &str, default: T) -> T {
    value.parse().unwrap_or_else(|_| {
        unparsed_setting(key, value);
        default
    })
}

/// `value` parsed, or `None` with the same warning: for an optional
/// setting, whose default is unset.
fn parsed_or_unset<T: std::str::FromStr>(key: &str, value: &str) -> Option<T> {
    value
        .parse()
        .inspect_err(|_| unparsed_setting(key, value))
        .ok()
}

/// The warning [`parsed_or_default`] and [`parsed_or_unset`] write.
fn unparsed_setting(key: &str, value: &str) {
    tracing::warn!(
        key,
        value,
        "stored setting does not parse; it reads as its default"
    );
}

#[cfg(test)]
mod read_only_tests {
    use super::*;

    /// A database holding nothing but a settings table, the way a node
    /// whose schema predates this binary's migrations looks to it.
    fn bare_settings_database(dir: &Path, cert_path: &str) -> std::path::PathBuf {
        let path = dir.join("lorica.db");
        let conn = Connection::open(&path).expect("create");
        conn.execute_batch(
            "CREATE TABLE global_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .expect("table");
        conn.execute(
            "INSERT INTO global_settings (key, value) VALUES ('management_cert_pem_path', ?1)",
            params![cert_path],
        )
        .expect("row");
        path
    }

    fn table_names(path: &Path) -> Vec<String> {
        let conn = Connection::open(path).expect("open");
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .expect("prepare");
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .expect("query");
        rows.collect::<std::result::Result<Vec<String>, _>>()
            .expect("rows")
    }

    #[test]
    fn the_settings_are_read_and_nothing_is_migrated_or_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = bare_settings_database(dir.path(), "/etc/lorica/management.pem");
        let bytes_before = std::fs::read(&path).expect("read");

        let settings = ConfigStore::read_global_settings_read_only(&path).expect("settings");
        assert_eq!(
            settings.management_cert_pem_path.as_deref(),
            Some("/etc/lorica/management.pem")
        );
        // `ConfigStore::open` would have created `schema_migrations` and
        // every table after it, and switched the file to WAL.
        assert_eq!(table_names(&path), vec!["global_settings".to_string()]);
        assert_eq!(std::fs::read(&path).expect("read"), bytes_before);
    }

    #[test]
    fn a_missing_database_is_not_created() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lorica.db");
        ConfigStore::read_global_settings_read_only(&path).expect_err("absent");
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused_rather_than_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = bare_settings_database(dir.path(), "/etc/lorica/management.pem");
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        ConfigStore::read_global_settings_read_only(&link).expect_err("a link is refused");
    }
}

#[cfg(test)]
mod persistence_tests {
    use super::*;

    /// The probe cap and the load-test safe limits were accepted by the
    /// settings API, answered back, and never stored: every read gave
    /// the defaults again.
    #[test]
    fn the_probe_cap_and_the_load_test_limits_round_trip() {
        let store = ConfigStore::open_in_memory().expect("in-memory store");
        let mut settings = store.get_global_settings().expect("settings");
        settings.max_active_probes = 7;
        settings.loadtest_max_concurrency = 11;
        settings.loadtest_max_duration_s = 13;
        settings.loadtest_max_rps = 17;
        store.update_global_settings(&settings).expect("write");
        let fetched = store.get_global_settings().expect("settings");
        assert_eq!(fetched.max_active_probes, 7);
        assert_eq!(fetched.loadtest_max_concurrency, 11);
        assert_eq!(fetched.loadtest_max_duration_s, 13);
        assert_eq!(fetched.loadtest_max_rps, 17);
    }

    /// Every field `GlobalSettings` serialises is named by this store,
    /// so a field added without a column reads red here rather than
    /// reverting to its default on every read.
    #[test]
    fn every_global_setting_is_named_by_the_store() {
        let source = include_str!("settings.rs");
        let fields = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        let unnamed: Vec<&String> = fields
            .as_object()
            .expect("an object")
            .keys()
            .filter(|field| {
                !source.contains(&format!("\"{field}\"")) && !source.contains(&format!("'{field}'"))
            })
            .collect();
        assert!(unnamed.is_empty(), "never stored: {unnamed:?}");
    }
}

#[cfg(test)]
mod blocklist_source_tests {
    use super::*;

    #[test]
    fn the_blocklist_source_reads_as_the_built_in_feed_until_written_then_round_trips() {
        let store = ConfigStore::open_in_memory().expect("in-memory store");
        let settings = store.get_global_settings().expect("settings");
        assert_eq!(settings.ip_blocklist_source_url, None);
        assert_eq!(
            settings.ip_blocklist_source(),
            GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL
        );
        assert_eq!(
            settings.ip_blocklist_refresh_interval_s,
            GlobalSettings::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S
        );

        let mut updated = settings;
        updated.ip_blocklist_source_url = Some("https://mirror.example.com/v4.txt".into());
        updated.ip_blocklist_refresh_interval_s = 3600;
        updated.ip_blocklist_extra_source_urls = vec!["https://lists.example.com/v4.txt".into()];
        store.update_global_settings(&updated).expect("write");
        let fetched = store.get_global_settings().expect("settings");
        assert_eq!(
            fetched.ip_blocklist_source_url.as_deref(),
            Some("https://mirror.example.com/v4.txt")
        );
        assert_eq!(fetched.ip_blocklist_refresh_interval_s, 3600);
        assert_eq!(
            fetched.ip_blocklist_sources(),
            [
                "https://mirror.example.com/v4.txt",
                "https://lists.example.com/v4.txt"
            ]
        );

        // Unset again, the node follows the built-in feed rather than the
        // value it once stored.
        let mut reset = fetched;
        reset.ip_blocklist_source_url = None;
        store.update_global_settings(&reset).expect("write");
        assert_eq!(
            store
                .get_global_settings()
                .expect("settings")
                .ip_blocklist_source_url,
            None
        );
    }
}

#[cfg(test)]
mod stream_settings_tests {
    use super::*;

    #[test]
    fn the_stream_settings_read_as_their_defaults_until_written_then_round_trip() {
        let store = ConfigStore::open_in_memory().expect("in-memory store");
        let settings = store.get_global_settings().expect("settings");
        assert_eq!(
            settings.worker_drain_timeout_s,
            GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S
        );
        assert_eq!(
            settings.stream_listen_socket_cap,
            GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP
        );
        assert!(settings.stream_transfer_on_upgrade);
        assert_eq!(
            settings.stream_transfer_timeout_ms,
            GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS
        );

        let mut updated = settings;
        updated.worker_drain_timeout_s = GlobalSettings::WORKER_DRAIN_TIMEOUT_MAX_S;
        updated.stream_listen_socket_cap = GlobalSettings::STREAM_LISTEN_SOCKET_CAP_MAX;
        updated.stream_transfer_on_upgrade = false;
        updated.stream_transfer_timeout_ms = GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX;
        store.update_global_settings(&updated).expect("write");

        let fetched = store.get_global_settings().expect("settings");
        assert_eq!(
            fetched.worker_drain_timeout_s,
            GlobalSettings::WORKER_DRAIN_TIMEOUT_MAX_S
        );
        assert_eq!(
            fetched.stream_listen_socket_cap,
            GlobalSettings::STREAM_LISTEN_SOCKET_CAP_MAX
        );
        assert!(!fetched.stream_transfer_on_upgrade);
        assert_eq!(
            fetched.stream_transfer_timeout_ms,
            GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX
        );
    }

    #[test]
    fn the_stream_observability_settings_read_as_their_defaults_until_written_then_round_trip() {
        let store = ConfigStore::open_in_memory().expect("in-memory store");
        let settings = store.get_global_settings().expect("settings");
        assert_eq!(
            settings.stream_access_log_retention,
            GlobalSettings::DEFAULT_STREAM_ACCESS_LOG_RETENTION
        );
        assert!(settings.syslog_stream_enabled);
        assert!(settings.otlp_logs_stream_enabled);

        let mut updated = settings;
        updated.stream_access_log_retention = 0;
        updated.syslog_stream_enabled = false;
        updated.otlp_logs_stream_enabled = false;
        store.update_global_settings(&updated).expect("write");

        let fetched = store.get_global_settings().expect("settings");
        assert_eq!(fetched.stream_access_log_retention, 0, "0 is unlimited");
        assert!(!fetched.syslog_stream_enabled);
        assert!(!fetched.otlp_logs_stream_enabled);
        // The HTTP kinds and the HTTP retention are separate settings.
        assert!(fetched.syslog_access_enabled);
        assert!(fetched.otlp_logs_access_enabled);
        assert_eq!(
            fetched.access_log_retention,
            GlobalSettings::default().access_log_retention
        );
    }

    #[test]
    fn a_stored_stream_setting_that_is_not_a_number_is_reported_as_corrupt() {
        for key in [
            "worker_drain_timeout_s",
            "stream_listen_socket_cap",
            "stream_transfer_timeout_ms",
            "stream_access_log_retention",
        ] {
            let store = ConfigStore::open_in_memory().expect("in-memory store");
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO global_settings (key, value) VALUES (?1, 'soon')",
                    params![key],
                )
                .expect("row");
            let err = store.get_global_settings().expect_err(key);
            assert!(
                matches!(&err, ConfigError::Corrupt(message) if message.contains(key)),
                "{key}: {err}"
            );
        }
    }
}

#[cfg(test)]
mod unparsed_value_tests {
    use super::*;

    /// Every setting that reads from a number, stored as something that
    /// is not one, reads as its model default or refuses the whole read
    /// as corrupt; never as a value of the reader's own choosing.
    #[test]
    fn a_stored_setting_that_does_not_parse_reads_as_its_default_or_is_refused() {
        let defaults = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        let defaults = defaults.as_object().expect("an object");
        let numeric = defaults
            .iter()
            .filter(|(_, value)| value.is_number())
            .map(|(key, _)| key);
        let mut checked = 0;
        for key in numeric {
            let store = ConfigStore::open_in_memory().expect("in-memory store");
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO global_settings (key, value) VALUES (?1, 'not-a-number')",
                    params![key],
                )
                .expect("raw row");
            match store.get_global_settings() {
                Err(ConfigError::Corrupt(_)) => {}
                Err(other) => panic!("{key}: {other}"),
                Ok(read) => {
                    let read = serde_json::to_value(read).expect("serialises");
                    assert_eq!(read[key], defaults[key], "{key}");
                }
            }
            checked += 1;
        }
        assert!(checked > 0, "the defaults carry numeric settings");
    }

    #[test]
    fn an_unparsed_optional_number_reads_as_unset() {
        let store = ConfigStore::open_in_memory().expect("in-memory store");
        for key in ["cert_export_owner_uid", "connection_limits_per_ip"] {
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO global_settings (key, value) VALUES (?1, 'x')",
                    params![key],
                )
                .expect("raw row");
        }
        let read = store.get_global_settings().expect("settings");
        assert_eq!(read.cert_export_owner_uid, None);
        assert_eq!(read.connection_limits_per_ip, None);
    }
}
