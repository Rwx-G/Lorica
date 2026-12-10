use std::path::Path;

use serde::Serialize;

use crate::error::{ConfigError, Result};
use crate::models::*;
use crate::store::ConfigStore;

/// The placeholder the export writes in place of a secret, which the
/// import refuses.
pub const REDACTED: &str = "**REDACTED**";

const EXPORT_FORMAT_VERSION: u32 = 1;

/// Serializable snapshot of a store's full contents emitted by
/// [`export_to_toml`]. `version` tags the export schema for
/// forward-compatible reads from [`crate::import::ImportData`].
/// Sensitive fields (admin password hashes, certificate private keys,
/// SMTP passwords) are replaced with `**REDACTED**` before
/// serialization and re-import is rejected if the placeholder remains.
///
/// The AD CS authority has no field here, on purpose (Epic 13 PRD
/// D14): it carries the service account credential and the names that
/// credential may request, and it belongs to the control plane it was
/// configured on. Certificates still carry their `adcs_*` columns; an
/// import into a node without that authority makes them manual.
#[derive(Debug, Serialize)]
pub struct ExportData {
    /// Export schema version (matches `EXPORT_FORMAT_VERSION`).
    pub version: u32,
    /// Current `GlobalSettings` snapshot.
    pub global_settings: GlobalSettings,
    /// All rows of the `routes` table.
    pub routes: Vec<Route>,
    /// All rows of the `backends` table.
    pub backends: Vec<Backend>,
    /// All rows of the `route_backends` join table.
    pub route_backends: Vec<RouteBackend>,
    /// All rows of the `streams` table (Story 12.1), `[[streams]]` in
    /// the TOML. A stream carries no secret, so nothing is redacted.
    pub streams: Vec<Stream>,
    /// All rows of the `stream_backends` join table.
    pub stream_backends: Vec<StreamBackend>,
    /// All rows of the `certificates` table (private keys redacted).
    pub certificates: Vec<Certificate>,
    /// All rows of `notification_configs`. Channel-specific secrets
    /// are redacted in the embedded JSON `config` blob : Email
    /// scrubs `smtp_password` ; Webhook + Slack scrub `url` and
    /// `auth_header` (the URL itself carries the bearer-style
    /// token in path for Slack / Discord / Teams incoming webhooks).
    pub notification_configs: Vec<NotificationConfig>,
    /// All rows of `user_preferences`.
    pub user_preferences: Vec<UserPreference>,
    /// All rows of `users` (password hashes redacted). Named
    /// `[[users]]` in the TOML since v1.6.0; pre-RBAC exports used
    /// `[[admin_users]]`, which import still accepts via alias.
    pub users: Vec<User>,
}

/// Export the full database state to a TOML string.
/// Password hashes are redacted from the export for security.
pub fn export_to_toml(store: &ConfigStore) -> Result<String> {
    let users: Vec<User> = store
        .list_users()?
        .into_iter()
        .map(|mut u| {
            u.password_hash = REDACTED.into();
            u
        })
        .collect();

    let notification_configs: Vec<NotificationConfig> = store
        .list_notification_configs()?
        .into_iter()
        .map(|mut nc| {
            // Per-channel JSON-blob redaction. v1.5.1 audit L-5 :
            // the original code only scrubbed `smtp_password` for
            // the Email channel - the Webhook + Slack `url` and
            // `auth_header` fields leaked verbatim, even though
            // a Slack incoming-webhook URL like
            // `https://hooks.slack.com/services/T0/B0/SECRET`
            // is itself a bearer-style credential (anyone with the
            // URL can post to the channel) and `auth_header` carries
            // a literal `Bearer <token>` / `Basic <base64>`.
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&nc.config) {
                let mutated = match nc.channel {
                    NotificationChannel::Email => scrub_secret_field(&mut val, "smtp_password"),
                    NotificationChannel::Webhook | NotificationChannel::Slack => {
                        // `url` carries the secret in the path for
                        // Slack / Discord / Teams webhooks.
                        // `auth_header` is the bearer / basic
                        // credential for plain HTTP webhooks. Both
                        // are scrubbed even when only one is set.
                        let a = scrub_secret_field(&mut val, "url");
                        let b = scrub_secret_field(&mut val, "auth_header");
                        a || b
                    }
                };
                if mutated {
                    nc.config = serde_json::to_string(&val).unwrap_or(nc.config);
                }
            }
            nc
        })
        .collect();

    let certificates: Vec<Certificate> = store
        .list_certificates()?
        .into_iter()
        .map(|mut c| {
            c.key_pem = REDACTED.into();
            c
        })
        .collect();

    // Redact the bot-protection HMAC secret on export (v1.5.1
    // audit H-1). A non-empty secret in a TOML file shipped to CI
    // / git / S3 is equivalent to a forgeable bot-protection cookie
    // for every IP across every route until the next certificate
    // renewal rotates it. Import rejects the placeholder so a
    // round-trip cannot accidentally clear a live secret ; an empty
    // value (never-initialised) is exported as-is and re-generated
    // on first reload after import.
    let mut global_settings = store.get_global_settings()?;
    if !global_settings.bot_hmac_secret_hex.is_empty() {
        global_settings.bot_hmac_secret_hex = REDACTED.into();
    }

    // Log-sink secrets (Story 9.8 AC #8): the syslog mTLS client key
    // and the OTLP logs Authorization header are credentials for the
    // operator's log pipeline. Same treatment as the bot HMAC secret;
    // import rejects the placeholder so a round-trip cannot clear a
    // live credential silently.
    if global_settings.syslog_tls_client_key_pem.is_some() {
        global_settings.syslog_tls_client_key_pem = Some(REDACTED.into());
    }
    if global_settings.otlp_logs_auth_header.is_some() {
        global_settings.otlp_logs_auth_header = Some(REDACTED.into());
    }
    // The `/metrics` bearer token (Story 8.8), missed when the API
    // mask was written and found at the Epic 9 close: the export is
    // the second serialisation route, and since v1.7.0 it is served
    // on every follower at the Operator floor while the token is the
    // only authentication `/metrics` has.
    if global_settings.prometheus_scrape_token.is_some() {
        global_settings.prometheus_scrape_token = Some(REDACTED.into());
    }

    let data = ExportData {
        version: EXPORT_FORMAT_VERSION,
        global_settings,
        routes: store.list_routes()?,
        backends: store.list_backends()?,
        route_backends: store.list_route_backends()?,
        streams: store.list_streams()?,
        stream_backends: store.list_stream_backends()?,
        certificates,
        notification_configs,
        user_preferences: store.list_user_preferences()?,
        users,
    };

    toml::to_string_pretty(&data)
        .map_err(|e| ConfigError::Serialization(format!("TOML serialization failed: {e}")))
}

/// Export the full database state to a TOML file.
pub fn export_to_file(store: &ConfigStore, path: &Path) -> Result<()> {
    let content = export_to_toml(store)?;
    std::fs::write(path, content)?;
    Ok(())
}

/// Replace the value of a secret field on a JSON object with the
/// `**REDACTED**` placeholder if it is currently a non-empty string.
/// Returns `true` when the JSON was mutated. Empty strings and
/// missing fields are no-ops so a never-configured channel exports
/// as-is and round-trips cleanly through the import-time validator.
fn scrub_secret_field(val: &mut serde_json::Value, field: &str) -> bool {
    if val
        .get(field)
        .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
    {
        val[field] = serde_json::json!(REDACTED);
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_secret_setting_is_redacted_and_no_other() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut document = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        for field in GlobalSettings::SECRET_FIELDS {
            document[field] = serde_json::json!("s3cret");
        }
        let settings: GlobalSettings = serde_json::from_value(document).expect("deserialises");
        store
            .update_global_settings(&settings)
            .expect("test setup: settings");

        let exported: toml::Value =
            toml::from_str(&export_to_toml(&store).expect("export")).expect("TOML");
        let table = exported["global_settings"]
            .as_table()
            .expect("the settings table");
        for (key, value) in table {
            let secret = GlobalSettings::SECRET_FIELDS.contains(&key.as_str());
            assert_eq!(value.as_str() == Some(REDACTED), secret, "{key}");
        }
    }
}
