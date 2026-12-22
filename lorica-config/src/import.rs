use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use crate::error::{ConfigError, Result};
use crate::models::*;
use crate::route_selection::{
    canonical_hostname, validate_hostname_syntax, ROUTE_ALIAS_SHAPE, ROUTE_HOSTNAME_SHAPE,
    ROUTE_REDIRECT_HOSTNAME_SHAPE,
};
use crate::store::{ConfigStore, ImportRows};

/// Deserialized counterpart of [`crate::export::ExportData`]. Each
/// collection defaults to empty on missing keys so partial imports
/// remain valid.
#[derive(Debug, Deserialize)]
pub struct ImportData {
    /// Export schema version (must be >= 1 ; 0 is rejected).
    pub version: u32,
    /// Snapshot of `GlobalSettings`.
    pub global_settings: GlobalSettings,
    /// All rows of the `routes` table.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// All rows of the `backends` table.
    #[serde(default)]
    pub backends: Vec<Backend>,
    /// All rows of the `route_backends` join table.
    #[serde(default)]
    pub route_backends: Vec<RouteBackend>,
    /// All rows of the `streams` table (Story 12.1). Absent from every
    /// export older than 1.11.0, which therefore still imports.
    #[serde(default)]
    pub streams: Vec<Stream>,
    /// All rows of the `stream_backends` join table.
    #[serde(default)]
    pub stream_backends: Vec<StreamBackend>,
    /// All rows of the `certificates` table.
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    /// All rows of the `notification_configs` table.
    #[serde(default)]
    pub notification_configs: Vec<NotificationConfig>,
    /// All rows of the `user_preferences` table.
    #[serde(default)]
    pub user_preferences: Vec<UserPreference>,
    /// All rows of the `users` table (password hashes are redacted
    /// to `**REDACTED**` on export ; import rejects those). The
    /// `admin_users` alias accepts pre-1.6.0 exports; those rows
    /// deserialize with `role = super_admin` via the model defaults.
    #[serde(default, alias = "admin_users")]
    pub users: Vec<User>,
}

/// Parse a TOML string into import data.
pub fn parse_toml(content: &str) -> Result<ImportData> {
    let data = decode(content)?;
    validate(&data)?;
    Ok(data)
}

/// Parse TOML for preview/diff only - skips redaction validation.
pub fn parse_toml_for_preview(content: &str) -> Result<ImportData> {
    let data = decode(content)?;
    validate_structure(&data)?;
    Ok(data)
}

/// Decode a TOML export, giving every UDP stream the protocol-dependent
/// defaults a serde default cannot know (Story 12.5 Interface edit E1):
/// the UDP `idle_timeout_s` when the key is absent, which only the
/// document still shows, and the UDP settings when absent; and putting
/// every TLS rule's server names (Story 12.4 D-c) and every GeoIP list
/// (Story 12.6 D-d) in their stored form, so the preview's diff compares
/// what the import would write.
fn decode(content: &str) -> Result<ImportData> {
    let parse_failed =
        |e: toml::de::Error| ConfigError::Serialization(format!("TOML parse failed: {e}"));
    let mut document: toml::Value = toml::from_str(content).map_err(parse_failed)?;
    let udp = StreamProtocol::Udp;
    if let Some(streams) = document
        .get_mut("streams")
        .and_then(toml::Value::as_array_mut)
    {
        for stream in streams.iter_mut().filter_map(toml::Value::as_table_mut) {
            let is_udp = stream.get("protocol").and_then(toml::Value::as_str) == Some(udp.as_str());
            if is_udp && !stream.contains_key("idle_timeout_s") {
                stream.insert(
                    "idle_timeout_s".to_string(),
                    toml::Value::Integer(i64::from(Stream::default_idle_timeout_s(udp))),
                );
            }
        }
    }
    let mut data: ImportData = document.try_into().map_err(parse_failed)?;
    for stream in &mut data.streams {
        stream.fill_protocol_defaults();
        stream.canonicalise_server_names();
        stream.canonicalise_geoip();
    }
    Ok(data)
}

/// Validate structural consistency (used by both import and preview).
fn validate_structure(data: &ImportData) -> Result<()> {
    if data.version == 0 {
        return Err(ConfigError::Validation(
            "export version must be >= 1".into(),
        ));
    }

    validate_unique_rows(data)?;

    // Validate route-backend references
    for rb in &data.route_backends {
        if !data.routes.iter().any(|r| r.id == rb.route_id) {
            return Err(ConfigError::Validation(format!(
                "route_backend references unknown route_id: {}",
                rb.route_id
            )));
        }
        if !data.backends.iter().any(|b| b.id == rb.backend_id) {
            return Err(ConfigError::Validation(format!(
                "route_backend references unknown backend_id: {}",
                rb.backend_id
            )));
        }
    }

    // Every primary hostname, alias and redirect host as a route write
    // sets it; the store makes the names canonical on the way in.
    for route in &data.routes {
        let refused =
            |reason: String| ConfigError::Validation(format!("route '{}': {reason}", route.id));
        validate_hostname_syntax(
            &canonical_hostname(route.hostname.trim()),
            ROUTE_HOSTNAME_SHAPE,
        )
        .map_err(refused)?;
        for alias in &route.hostname_aliases {
            validate_hostname_syntax(&canonical_hostname(alias.trim()), ROUTE_ALIAS_SHAPE)
                .map_err(refused)?;
        }
        if let Some(target) = &route.redirect_hostname {
            validate_hostname_syntax(target, ROUTE_REDIRECT_HOSTNAME_SHAPE).map_err(refused)?;
        }
        route.validate_compression().map_err(refused)?;
    }
    validate_route_backend_references(data)?;
    validate_unique_hostnames(data)?;

    // A node keeps a stored row the domain rule refuses (one written
    // before the rule), but cannot import it back from its own export: an
    // import is a write that sets the domain, and the domain names the
    // certificate's export directory. The message says which certificate
    // and what to change in the file.
    for cert in &data.certificates {
        crate::validation::certificate::validate_certificate_id(&cert.id).map_err(|reason| {
            ConfigError::Validation(format!("certificate '{}': {reason}", cert.id))
        })?;
        crate::validation::certificate::validate_certificate_domain(&cert.domain).map_err(
            |reason| {
                ConfigError::Validation(format!(
                    "certificate '{}': {reason}; a certificate stored before 1.11.2 can carry \
                     such a domain: set the name it covers in the file, or remove the \
                     certificate from it",
                    cert.id
                ))
            },
        )?;
    }

    validate_settings(data)?;
    validate_routes(data)?;
    validate_backend_health_checks(data)?;
    validate_users(data)?;
    validate_streams(data)
}

/// Refuse a file listing one id twice in a table, or one value twice in
/// a column the store keeps unique. The import upserts row by row, so the
/// last of two rows sharing an id would win while every check of the file
/// weighed both: a user listed as an enabled super admin, then again as a
/// viewer, passes the "keep an enabled super admin" rule and is stored a
/// viewer. The unique columns are the ones the import's apply steps off
/// before it rewrites a table (`ConfigStore::apply_import`); a stream's
/// name is checked with the streams ([`validate_streams`]).
fn validate_unique_rows(data: &ImportData) -> Result<()> {
    unique("routes", "id", &data.routes, |r| &r.id)?;
    unique("backends", "id", &data.backends, |b| &b.id)?;
    unique("certificates", "id", &data.certificates, |c| &c.id)?;
    unique("streams", "id", &data.streams, |s| &s.id)?;
    unique(
        "notification_configs",
        "id",
        &data.notification_configs,
        |n| &n.id,
    )?;
    unique("user_preferences", "id", &data.user_preferences, |p| &p.id)?;
    unique(
        "user_preferences",
        "preference_key",
        &data.user_preferences,
        |p| &p.preference_key,
    )?;
    unique("users", "id", &data.users, |u| &u.id)?;
    unique("users", "username", &data.users, |u| &u.username)
}

/// Refuse the first `column` value two rows of `table` share.
fn unique<'a, T>(
    table: &str,
    column: &str,
    rows: &'a [T],
    value: impl Fn(&'a T) -> &'a String,
) -> Result<()> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(rows.len());
    for row in rows {
        let value = value(row);
        if !seen.insert(value) {
            return Err(ConfigError::Validation(format!(
                "{table}: {column} `{value}` is listed twice"
            )));
        }
    }
    Ok(())
}

/// Every backend a route's path rules, header rules, traffic splits or
/// mirror name is a backend of the file
/// ([`crate::validation::references::validate_backend_references`]):
/// the import deletes the backends the file does not list, so a route
/// kept with such an id would select a backend that no longer exists.
fn validate_route_backend_references(data: &ImportData) -> Result<()> {
    let known: HashSet<&str> = data.backends.iter().map(|b| b.id.as_str()).collect();
    for route in &data.routes {
        crate::validation::references::validate_backend_references(route, &known)
            .map_err(|reason| ConfigError::Validation(format!("route '{}': {reason}", route.id)))?;
    }
    Ok(())
}

/// No name, hostname or alias, is answered to by two routes of the file
/// once the names are canonical, the rule a route write is held to
/// (`ConfigStore::hostname_claimed_elsewhere`). Every route the file
/// does not list is deleted by the import, so the file's own routes are
/// the only ones a name can be shared with.
fn validate_unique_hostnames(data: &ImportData) -> Result<()> {
    let mut holders: HashMap<String, &str> = HashMap::new();
    for route in &data.routes {
        let mut canonical = route.clone();
        canonical.canonicalise_names();
        for name in std::iter::once(canonical.hostname).chain(canonical.hostname_aliases) {
            match holders.get(&name) {
                Some(holder) if *holder != route.id => {
                    return Err(ConfigError::Validation(format!(
                        "route '{}': hostname '{name}' already used by route '{holder}' of \
                         the file",
                        route.id
                    )));
                }
                Some(_) => {}
                None => {
                    holders.insert(name, &route.id);
                }
            }
        }
    }
    Ok(())
}

/// The settings document held to the rules `PUT /api/v1/settings`
/// applies ([`crate::validation::settings::validate_settings`]).
///
/// Every custom preset name is held to the name rules, those already
/// on this node included, as a certificate's domain is: an import sets
/// the names, and nothing stored stands behind a file. The message says
/// what to change in the file, since a node's own export can carry a
/// name saved before the rules.
fn validate_settings(data: &ImportData) -> Result<()> {
    crate::validation::settings::validate_security_preset_names(
        &data.global_settings.custom_security_presets,
        &[],
    )
    .map_err(|reason| {
        ConfigError::Validation(format!(
            "global_settings: {reason}; a preset saved before 1.11.2 can carry such a name: \
             rename it in the file, with the routes naming it, or remove it"
        ))
    })?;
    crate::validation::settings::validate_settings(&data.global_settings)
        .map_err(|reason| ConfigError::Validation(format!("global_settings: {reason}")))
}

/// Refuse a user the users handlers would not have stored, by its name
/// or its password hash ([`crate::validation::user`]); a hash the export
/// redacted is left to [`validate`]. Then refuse a file whose users hold
/// no enabled super admin, the rule those handlers apply to a delete, a
/// demotion or a disable: imported, it would leave nobody able to
/// administer the node. A file listing no user at all does not carry the
/// users table and leaves it as it is (see [`import_to_store`]).
fn validate_users(data: &ImportData) -> Result<()> {
    for user in &data.users {
        crate::validation::user::validate_username(&user.username)
            .and_then(|()| match user.password_hash.as_str() {
                crate::export::REDACTED => Ok(()),
                hash => crate::validation::user::validate_password_hash(hash),
            })
            .map_err(|reason| {
                ConfigError::Validation(format!("user '{}': {reason}", user.username))
            })?;
    }
    let administered = data
        .users
        .iter()
        .any(|user| user.role == Role::SuperAdmin && user.disabled_at.is_none());
    if data.users.is_empty() || administered {
        return Ok(());
    }
    Err(ConfigError::Validation(
        "the file's users hold no enabled super_admin; importing it would leave nobody able \
         to administer this node"
            .into(),
    ))
}

/// Every route held to the rules the route write handlers apply
/// ([`crate::validation::route::validate_route`]), against the custom
/// security header presets the file itself carries, since those are the
/// presets the node will hold once it is imported.
fn validate_routes(data: &ImportData) -> Result<()> {
    let presets = &data.global_settings.custom_security_presets;
    for route in &data.routes {
        crate::validation::route::validate_route(route, presets)
            .map_err(|reason| ConfigError::Validation(format!("route '{}': {reason}", route.id)))?;
    }
    Ok(())
}

/// Every backend's health check as the store writers check it (Story
/// 12.7, D-6), so a refusal names the backend and comes before the
/// import writes anything.
///
/// The `http` path is held to the path rule whatever this node stores,
/// as a certificate's domain is: an import sets it. The message says
/// what to change in the file, since a node's own export can carry a
/// path stored before the rule.
fn validate_backend_health_checks(data: &ImportData) -> Result<()> {
    for backend in &data.backends {
        backend.validate_health_check().map_err(|reason| {
            ConfigError::Validation(format!("backend '{}': {reason}", backend.id))
        })?;
        backend.validate_http_check_path(None).map_err(|reason| {
            ConfigError::Validation(format!(
                "backend '{}': {reason}; a backend stored before 1.11.2 can carry such a \
                 path: set one the probe can send in the file, or another check kind",
                backend.id
            ))
        })?;
    }
    Ok(())
}

/// The stream half of [`validate_structure`] (Story 12.1, D-6 and D-9):
/// each stream's own rules, unique names, links naming an imported
/// stream and backend, and the attachment rule once on the whole file.
/// Not the range-stream rule of `close_on_backend_down`
/// (`check_range_close_backends`): a 1.11.x export may hold a stream that
/// breaks it, and the management writes hold it to the rule afterwards.
/// Nor the rule of which check kind fits a backend's links
/// (`check_backend_attachments_tolerating_check_fit`): an export of a
/// node a 1.11.x binary relinked may hold a backend that breaks it,
/// which the health loop does not probe, and the management writes hold
/// it to the rule afterwards.
///
/// Checked here, before any write, because [`import_to_store`] writes
/// through the store's unchecked writers: a consistent file written row
/// by row can pass through a transient violation the checked writers
/// would refuse.
fn validate_streams(data: &ImportData) -> Result<()> {
    let mut names: HashSet<&str> = HashSet::new();
    for stream in &data.streams {
        stream.validate().map_err(|reason| {
            ConfigError::Validation(format!("stream '{}': {reason}", stream.id))
        })?;
        if !names.insert(stream.name.as_str()) {
            return Err(ConfigError::Validation(format!(
                "stream '{}': the name `{}` is used by another stream of the file",
                stream.id, stream.name
            )));
        }
    }
    let mut pairs: HashSet<(&str, &str)> = HashSet::new();
    for link in &data.stream_backends {
        // The store keeps the first row of a pair, so a pair listed
        // twice, once as a backup, would be checked as one thing and
        // stored as the other.
        if !pairs.insert((link.stream_id.as_str(), link.backend_id.as_str())) {
            return Err(ConfigError::Validation(format!(
                "stream_backend {} -> {} is listed twice",
                link.stream_id, link.backend_id
            )));
        }
        link.validate().map_err(ConfigError::Validation)?;
        if !data.streams.iter().any(|s| s.id == link.stream_id) {
            return Err(ConfigError::Validation(format!(
                "stream_backend references unknown stream_id: {}",
                link.stream_id
            )));
        }
        if !data.backends.iter().any(|b| b.id == link.backend_id) {
            return Err(ConfigError::Validation(format!(
                "stream_backend references unknown backend_id: {}",
                link.backend_id
            )));
        }
    }
    check_backend_attachments_tolerating_check_fit(&AttachmentSnapshot {
        backends: &data.backends,
        streams: &data.streams,
        stream_backends: &data.stream_backends,
        route_backends: &data.route_backends,
    })
    .map_err(|conflict| ConfigError::Validation(conflict.to_string()))
}

/// Validate import data for consistency (rejects redacted data).
fn validate(data: &ImportData) -> Result<()> {
    validate_structure(data)?;

    // Reject redacted password hashes (from exports)
    for user in &data.users {
        if user.password_hash == "**REDACTED**" {
            return Err(ConfigError::Validation(format!(
                "user '{}' has a redacted password hash (from export); \
                 set a real password hash or remove the user from the import file",
                user.username
            )));
        }
    }

    // Reject redacted secrets in notification configs (v1.5.1
    // audit L-5 widened the check from Email-only to every
    // channel : Webhook + Slack now scrub `url` + `auth_header`
    // on export, and a round-tripped import must fail loudly so
    // an old TOML cannot silently swap a live webhook URL for the
    // placeholder, breaking alert delivery without trace).
    //
    // The management API's mask is refused the same way: a file built
    // from what `GET /api/v1/notifications` answers carries it in place
    // of each secret, and stored as written it would replace the live
    // credential with the mask itself.
    for nc in &data.notification_configs {
        let Ok(config) = serde_json::from_str::<serde_json::Value>(&nc.config) else {
            continue;
        };
        let placeholder = nc.channel.secret_fields().iter().find(|field| {
            config
                .get(**field)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| {
                    value == crate::export::REDACTED || value == NotificationConfig::MASKED_SECRET
                })
        });
        if let Some(field) = placeholder {
            return Err(ConfigError::Validation(format!(
                "{} notification config '{}' has its `{field}` redacted (from an export or \
                 the API's masked view); set the real value or remove the config from the \
                 import file",
                nc.channel.as_str(),
                nc.id
            )));
        }
    }

    // Reject redacted certificate private keys
    for cert in &data.certificates {
        if cert.key_pem == "**REDACTED**" {
            return Err(ConfigError::Validation(format!(
                "certificate '{}' has a redacted private key (from export); \
                 provide the real key or remove the certificate from the import file",
                cert.id
            )));
        }
    }

    // Reject redacted bot-protection HMAC secret (v1.5.1 audit H-1).
    // Forces the operator to either provide the real hex secret or
    // clear the field (which triggers regeneration on next reload),
    // so an old export cannot silently rotate a live secret on
    // re-import.
    if data.global_settings.bot_hmac_secret_hex == "**REDACTED**" {
        return Err(ConfigError::Validation(
            "global_settings.bot_hmac_secret_hex is redacted (from export); \
             set the real hex secret or clear the field (it regenerates on next reload)"
                .into(),
        ));
    }

    // Reject redacted log-sink secrets (Story 9.8 AC #8): same
    // rationale as the bot HMAC secret above.
    if data.global_settings.syslog_tls_client_key_pem.as_deref() == Some("**REDACTED**") {
        return Err(ConfigError::Validation(
            "global_settings.syslog_tls_client_key_pem is redacted (from export); \
             set the real PEM key or clear the field"
                .into(),
        ));
    }
    if data.global_settings.otlp_logs_auth_header.as_deref() == Some("**REDACTED**") {
        return Err(ConfigError::Validation(
            "global_settings.otlp_logs_auth_header is redacted (from export); \
             set the real header value or clear the field"
                .into(),
        ));
    }
    if data.global_settings.prometheus_scrape_token.as_deref() == Some("**REDACTED**") {
        return Err(ConfigError::Validation(
            "global_settings.prometheus_scrape_token is redacted (from export); \
             set the real token or clear the field"
                .into(),
        ));
    }

    // The settings document (address lists included, backlog #88) is
    // held to the API's rules by `validate_structure`.

    // Validate certificate references in routes
    for route in &data.routes {
        if let Some(cert_id) = &route.certificate_id {
            if !data.certificates.iter().any(|c| c.id == *cert_id) {
                return Err(ConfigError::Validation(format!(
                    "route '{}' references unknown certificate_id: {}",
                    route.id, cert_id
                )));
            }
        }
    }

    Ok(())
}

/// Import data into the store: the file replaces what it carries, and
/// only that, in one transaction.
///
/// Every table the export format carries is upserted by id and loses
/// only the rows the file no longer lists, so a route the file keeps
/// keeps its probes, SLA target, capture rules and automation
/// environment, and a stream its SLA target. What the format does not
/// carry is left as it is: DNS providers, the WAF disabled-rule list and
/// custom rules, and every other table the export omits. A file listing
/// no user leaves the users as they are, since deleting every account
/// would leave a node nobody can sign in to; one listing users must
/// keep an enabled super admin. A refusal at any step leaves the store
/// exactly as it was.
///
/// Returns the warnings the operator should see: the import succeeded,
/// but something in it was not taken as written, or names something
/// this node does not hold.
///
/// The AD CS authority is not part of the export (Epic 13 PRD D14) and
/// survives the import. A certificate naming an authority this node
/// does not hold is imported as a manual certificate, with its
/// `adcs_authority_id` cleared and a warning: kept as written, it would
/// be an AD CS certificate whose renewals no authority can serve. A
/// certificate naming a DNS provider this node does not hold is
/// imported as written, with a warning, since its next DNS-01 renewal
/// will fail until the provider exists.
///
/// Backends, links and streams are written through the store's
/// unchecked writers (Story 12.1, D-6): the attachment rule is checked
/// once on the whole file. The structural checks [`parse_toml`] ran (the
/// unique ids, the references between rows, the hostnames, the
/// settings', routes', users', backends' and streams' rules) run again
/// here, before any write, so an [`ImportData`] built any other way is
/// held to them too. The redaction checks of [`parse_toml`] are not
/// repeated, and neither are the rules that need a parser this crate
/// does not carry (headers, certificate bundles, notification channels,
/// stream ports and budgets): those are the caller's, and the
/// management API runs them before it calls this.
pub fn import_to_store(store: &ConfigStore, data: &ImportData) -> Result<Vec<String>> {
    validate_structure(data)?;
    let local_authority_id = store.get_adcs_authority()?.map(|authority| authority.id);
    let local_dns_providers = store.ids_in("dns_providers")?;
    let mut warnings = Vec::new();

    let mut certificates = Vec::with_capacity(data.certificates.len());
    for cert in &data.certificates {
        let mut stored = cert.clone();
        // Checked by `validate_structure` above; stored as the rule
        // returns it, trimmed, as the API stores a domain.
        stored.domain = crate::validation::certificate::validate_certificate_domain(&cert.domain)
            .map_err(ConfigError::Validation)?;
        if let Some(authority_id) = cert.adcs_authority_id.as_deref() {
            if Some(authority_id) != local_authority_id.as_deref() {
                warnings.push(format!(
                    "certificate {} ({}) references AD CS authority {authority_id}, which this \
                     node does not hold; imported as a manual certificate",
                    cert.id, cert.domain
                ));
                stored.adcs_authority_id = None;
            }
        }
        if let Some(provider_id) = cert.acme_dns_provider_id.as_deref() {
            if !local_dns_providers.contains(provider_id) {
                warnings.push(format!(
                    "certificate {} ({}) references DNS provider {provider_id}, which this node \
                     does not hold; its DNS-01 renewal will fail until the provider exists",
                    cert.id, cert.domain
                ));
            }
        }
        certificates.push(stored);
    }
    for warning in &warnings {
        tracing::warn!("{warning}");
    }

    store.in_transaction(|store| {
        store.apply_import(&ImportRows {
            settings: &data.global_settings,
            certificates: &certificates,
            backends: &data.backends,
            routes: &data.routes,
            route_backends: &data.route_backends,
            streams: &data.streams,
            stream_backends: &data.stream_backends,
            notification_configs: &data.notification_configs,
            user_preferences: &data.user_preferences,
            users: &data.users,
        })
    })?;
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::export_to_toml;
    use crate::models::{sample_stream, sample_stream_backend, sample_stream_id as sid};

    /// A store holding a TCP single-port stream and a disabled UDP range
    /// stream pinned to `edge-1`, each with its own backend.
    fn store_with_streams() -> ConfigStore {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_backend(&sample_stream_backend("b-smtp", "192.0.2.10:25"))
            .expect("test setup: backend");
        store
            .create_backend(&sample_stream_backend("b-game", "game.example.com"))
            .expect("test setup: portless backend");
        store
            .create_stream(&sample_stream("s-smtp", "smtp", StreamProtocol::Tcp, 25))
            .expect("test setup: stream");
        let mut game = sample_stream("s-game", "game", StreamProtocol::Udp, 27000);
        game.port_last = 27015;
        game.enabled = false;
        game.listen_address = "2001:db8::10".parse().expect("test setup: address");
        game.node_selector = vec!["edge-1".to_string()];
        store.create_stream(&game).expect("test setup: stream");
        store
            .set_stream_backends(&sid("s-smtp"), &["b-smtp".to_string()])
            .expect("test setup: link");
        store
            .set_stream_backends(&sid("s-game"), &["b-game".to_string()])
            .expect("test setup: link");
        store
    }

    /// The store's export, decoded as a TOML value to edit.
    fn exported(store: &ConfigStore) -> toml::Value {
        toml::from_str(&export_to_toml(store).expect("export")).expect("the export is TOML")
    }

    #[test]
    fn an_import_is_held_to_the_password_policy_bounds_the_api_enforces() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let with_min = |min: u32| {
            let mut document = exported(&store);
            document
                .get_mut("global_settings")
                .and_then(toml::Value::as_table_mut)
                .expect("test setup: the export carries the settings")
                .insert(
                    "password_min_length".into(),
                    toml::Value::Integer(min.into()),
                );
            toml::to_string(&document).expect("re-encodes")
        };
        for accepted in [
            GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR,
            GlobalSettings::PASSWORD_MAX_LENGTH,
        ] {
            parse_toml(&with_min(accepted)).expect("in bounds");
        }
        for refused in [
            GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR - 1,
            GlobalSettings::PASSWORD_MAX_LENGTH + 1,
        ] {
            let err = parse_toml(&with_min(refused)).expect_err("out of bounds");
            assert!(err.to_string().contains("password_min_length"), "{err}");
        }
    }

    #[test]
    fn streams_round_trip_through_export_and_import() {
        let source = store_with_streams();
        let toml_text = export_to_toml(&source).expect("export");
        assert!(toml_text.contains("[[streams]]"), "{toml_text}");
        assert!(toml_text.contains("[[stream_backends]]"), "{toml_text}");

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml_text).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");

        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );
    }

    #[test]
    fn tls_streams_and_rule_links_round_trip_through_export_and_import() {
        let source = ConfigStore::open_in_memory().expect("test setup: store");
        source
            .create_backend(&sample_stream_backend("b-1", "192.0.2.10:443"))
            .expect("test setup: backend");
        source
            .create_backend(&sample_stream_backend("b-2", "192.0.2.20:443"))
            .expect("test setup: backend");
        let mut tls = crate::models::sample_tls_stream("s-tls", "tls", 443);
        tls.match_rules[0].matcher = crate::models::StreamMatcher::Tls {
            server_names: vec!["App.Example.COM.".to_string(), "*.example.com".to_string()],
            alpn: vec!["h2".to_string()],
        };
        source.create_stream(&tls).expect("test setup: stream");
        source
            .set_stream_links(
                &sid("s-tls"),
                &[
                    StreamBackend {
                        rule: Some("web".to_string()),
                        ..StreamBackend::primary(&sid("s-tls"), "b-1")
                    },
                    StreamBackend {
                        backup: false,
                        rule: Some("bare".to_string()),
                        ..StreamBackend::primary(&sid("s-tls"), "b-2")
                    },
                ],
            )
            .expect("test setup: links");
        let toml_text = export_to_toml(&source).expect("export");
        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml_text).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );
        assert_eq!(
            target.list_streams().expect("streams")[0].match_rules[0]
                .matcher
                .server_names()[0],
            "app.example.com",
            "stored canonical"
        );
    }

    /// A stream with every source control set and a capped link, its
    /// GeoIP list written in lowercase by hand: the import stores the
    /// list uppercased, and a second export round-trips unchanged.
    #[test]
    fn protected_streams_and_capped_links_round_trip_through_export_and_import() {
        let source = store_with_streams();
        let mut smtp = source
            .get_stream(&sid("s-smtp"))
            .expect("test setup: get")
            .expect("test setup: kept");
        smtp.source_allow_cidrs = vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()];
        smtp.source_deny_cidrs = vec!["192.0.2.66".to_string()];
        smtp.geoip = Some(crate::models::GeoIpConfig {
            mode: crate::models::GeoIpMode::Allowlist,
            countries: vec!["FR".to_string(), "DE".to_string()],
        });
        smtp.source_max_connections = Some(8);
        smtp.max_pending_connections = 64;
        smtp.source_open_rate = Some(5);
        smtp.open_rate = Some(200);
        source.update_stream(&smtp).expect("test setup: update");
        source
            .set_stream_links(
                &sid("s-smtp"),
                &[StreamBackend {
                    max_active: Some(100),
                    ..StreamBackend::primary(&sid("s-smtp"), "b-smtp")
                }],
            )
            .expect("test setup: a capped link");

        let lowercase = export_to_toml(&source)
            .expect("export")
            .replace("\"FR\"", "\"fr\"");
        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&lowercase).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );

        let mut refused = parse_toml(&export_to_toml(&source).expect("export")).expect("parses");
        refused.stream_backends[0].max_active = Some(0);
        let err = import_to_store(&ConfigStore::open_in_memory().expect("target"), &refused)
            .expect_err("a cap of 0 is refused");
        assert!(err.to_string().contains("max_active"), "{err}");
    }

    #[test]
    fn a_stream_export_from_before_the_source_controls_imports_without_them() {
        let source = store_with_streams();
        let mut value = exported(&source);
        for stream in value
            .get_mut("streams")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: streams")
        {
            let table = stream.as_table_mut().expect("test setup: a stream table");
            // `None` settings are absent from TOML already.
            for key in crate::models::Stream::protection_field_names() {
                table.remove(key);
            }
        }
        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml::to_string(&value).expect("re-encode")).expect("parses");
        import_to_store(&target, &data).expect("imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
    }

    #[test]
    fn a_stream_export_from_before_tls_imports_without_tls() {
        let source = store_with_streams();
        let mut value = exported(&source);
        for stream in value
            .get_mut("streams")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: streams")
        {
            let table = stream.as_table_mut().expect("test setup: a stream table");
            for key in ["tls_mode", "match_rules", "no_sni_acknowledged"] {
                assert!(table.remove(key).is_some(), "{key} exported");
            }
        }
        for link in value
            .get_mut("stream_backends")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: links")
        {
            let table = link.as_table_mut().expect("test setup: a link table");
            assert!(!table.contains_key("rule"), "no rule, no key");
        }
        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml::to_string(&value).expect("re-encode")).expect("parses");
        import_to_store(&target, &data).expect("imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );
    }

    /// A 1.11.x export may hold a port-range stream setting
    /// `close_on_backend_down` over a backend without a check, which
    /// 1.11.x accepted and never acted on: it imports as written, and a
    /// management write over that stream is then held to the rule.
    #[test]
    fn a_closing_range_over_an_unchecked_backend_imports() {
        let source = store_with_streams();
        let mut value = exported(&source);
        let game = value
            .get_mut("streams")
            .and_then(toml::Value::as_array_mut)
            .and_then(|streams| {
                streams
                    .iter_mut()
                    .find(|s| s.get("name").and_then(toml::Value::as_str) == Some("game"))
            })
            .and_then(toml::Value::as_table_mut)
            .expect("test setup: the range stream is exported");
        game.insert("close_on_backend_down".into(), toml::Value::Boolean(true));

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml::to_string(&value).expect("re-encode")).expect("parses");
        import_to_store(&target, &data).expect("imports");
        let stored = target
            .get_stream(&sid("s-game"))
            .expect("reads")
            .expect("stored");
        assert!(stored.close_on_backend_down);
        let err = target
            .update_stream(&stored)
            .expect_err("a management write is held to the rule");
        assert!(err.to_string().contains("close_on_backend_down"), "{err}");
    }

    #[test]
    fn an_export_without_streams_still_imports() {
        let mut value = exported(&store_with_streams());
        let table = value.as_table_mut().expect("the export is a table");
        assert!(table.remove("streams").is_some(), "test setup: on the file");
        assert!(table.remove("stream_backends").is_some());
        let older = toml::to_string(&value).expect("re-encode");

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&older).expect("a pre-1.11.0 export parses");
        assert!(data.streams.is_empty());
        import_to_store(&target, &data).expect("and imports");
        assert!(target.list_streams().expect("streams").is_empty());
        assert_eq!(target.list_backends().expect("backends").len(), 2);
    }

    #[test]
    fn a_stream_export_from_before_the_engine_settings_imports_with_defaults() {
        let source = store_with_streams();
        let mut value = exported(&source);
        for stream in value
            .get_mut("streams")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: streams")
        {
            let table = stream.as_table_mut().expect("test setup: a stream table");
            for field in crate::models::TCP_ENGINE_FIELDS {
                // `None` settings are absent from TOML already.
                table.remove(field.name);
            }
        }
        for link in value
            .get_mut("stream_backends")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: links")
        {
            let table = link.as_table_mut().expect("test setup: a link table");
            assert!(table.remove("backup").is_some(), "backup in the export");
        }
        let older = toml::to_string(&value).expect("re-encode");

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&older).expect("a 12.1-shaped export parses");
        import_to_store(&target, &data).expect("and imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );
    }

    /// A UDP stream on a private address with its settings at their
    /// defaults, exported, then stripped of `udp` and `idle_timeout_s`
    /// as a file written before Story 12.5 would be: it imports with the
    /// UDP defaults, the UDP idle timeout included.
    #[test]
    fn a_udp_stream_without_its_udp_keys_imports_with_the_udp_defaults() {
        let source = ConfigStore::open_in_memory().expect("test setup: store");
        let mut dns = sample_stream("s-dns", "dns", StreamProtocol::Udp, 53);
        dns.listen_address = "10.0.0.53".parse().expect("test setup: address");
        dns.udp = Stream::default_udp_settings(StreamProtocol::Udp);
        source.create_stream(&dns).expect("test setup: stream");
        let mut value = exported(&source);
        let table = value
            .get_mut("streams")
            .and_then(toml::Value::as_array_mut)
            .and_then(|streams| streams[0].as_table_mut())
            .expect("test setup: the stream table");
        assert!(table.remove("udp").is_some(), "udp in the export");
        assert!(
            table.remove("idle_timeout_s").is_some(),
            "idle in the export"
        );
        let older = toml::to_string(&value).expect("re-encode");

        let data = parse_toml(&older).expect("parses");
        assert_eq!(data.streams, vec![dns.clone()]);
        assert_eq!(data.streams[0].idle_timeout_s, 10);
        let target = ConfigStore::open_in_memory().expect("target");
        import_to_store(&target, &data).expect("imports");
        assert_eq!(target.list_streams().expect("streams"), vec![dns]);
    }

    #[test]
    fn udp_settings_round_trip_through_export_and_import() {
        let source = store_with_streams();
        let mut game = source
            .get_stream(&sid("s-game"))
            .expect("test setup: read")
            .expect("test setup: stream");
        let udp = game.udp.as_mut().expect("test setup: udp");
        udp.max_sessions = 100;
        udp.source_session_cap = Some(8);
        udp.requests_per_session = None;
        udp.responses_per_request = 0;
        udp.unbounded_responses = true;
        game.idle_timeout_s = 120;
        source.update_stream(&game).expect("test setup: settings");
        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&export_to_toml(&source).expect("export")).expect("parses");
        import_to_store(&target, &data).expect("imports");
        assert_eq!(target.get_stream(&sid("s-game")).expect("read"), Some(game));
    }

    /// A route and a stream on `p2c` and a transparent TCP stream: the
    /// export writes `p2c`, not the `least_conn` the `load_balancing`
    /// column stores for a rolled-back node, and the import stores every
    /// row as it was.
    #[test]
    fn p2c_and_transparent_round_trip_through_export_and_import() {
        let source = store_with_streams();
        let route: Route = serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "p2c",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a p2c route");
        source.create_route(&route).expect("test setup: route");
        let mut pg = sample_stream("s-pg", "pg", StreamProtocol::Tcp, 5432);
        pg.load_balancing = LoadBalancing::P2c;
        source.create_stream(&pg).expect("test setup: p2c stream");
        let mut smtp = source
            .get_stream(&sid("s-smtp"))
            .expect("test setup: read")
            .expect("test setup: stream");
        smtp.transparent = true;
        source
            .update_stream(&smtp)
            .expect("test setup: transparent");

        let toml_text = export_to_toml(&source).expect("export");
        let value: toml::Value = toml::from_str(&toml_text).expect("the export is TOML");
        assert_eq!(
            value["routes"][0]["load_balancing"].as_str(),
            Some("p2c"),
            "{toml_text}"
        );
        let exported_stream = |id: &str| {
            value["streams"]
                .as_array()
                .expect("streams")
                .iter()
                .find(|s| s["id"].as_str() == Some(id))
                .cloned()
                .expect("the stream is exported")
        };
        assert_eq!(
            exported_stream(&sid("s-pg"))["load_balancing"].as_str(),
            Some("p2c")
        );
        assert_eq!(
            exported_stream(&sid("s-smtp"))["transparent"].as_bool(),
            Some(true)
        );

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml_text).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");
        // `Route` has no `PartialEq`: compared as the document it serialises to.
        assert_eq!(
            serde_json::to_value(target.list_routes().expect("routes")).expect("serialises"),
            serde_json::to_value(source.list_routes().expect("routes")).expect("serialises")
        );
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert_eq!(
            target
                .get_route("r1")
                .expect("read")
                .expect("kept")
                .load_balancing,
            LoadBalancing::P2c
        );
        let imported = target.get_stream(&sid("s-smtp")).expect("read");
        assert!(imported.expect("kept").transparent);
    }

    /// Story 12.15: detect streams export their mode, every matcher kind
    /// and both acknowledgements, not the 1.11 columns the store keeps
    /// for a rolled-back node, and import as they were, with the links
    /// naming their rules.
    #[test]
    fn detect_streams_round_trip_through_export_and_import() {
        let source = store_with_streams();
        source
            .create_backend(&sample_stream_backend("b-ssh", "192.0.2.22:22"))
            .expect("test setup: backend");
        for (label, port, silent) in [("s-wait", 4431, false), ("s-silent", 4432, true)] {
            source
                .create_stream(&crate::models::sample_detect_stream(
                    label, label, port, silent,
                ))
                .expect("test setup: a detect stream");
        }
        let link = StreamBackend {
            rule: Some("ssh".to_string()),
            ..StreamBackend::primary(&sid("s-wait"), "b-ssh")
        };
        source
            .set_stream_links(&sid("s-wait"), std::slice::from_ref(&link))
            .expect("test setup: a rule link");

        let toml_text = export_to_toml(&source).expect("export");
        let value: toml::Value = toml::from_str(&toml_text).expect("the export is TOML");
        let exported: Vec<&toml::Value> = value["streams"]
            .as_array()
            .expect("streams")
            .iter()
            .filter(|s| s["tls_mode"].as_str() == Some("detect"))
            .collect();
        assert_eq!(exported.len(), 2, "{toml_text}");
        let kinds: std::collections::BTreeSet<&str> = exported
            .iter()
            .flat_map(|s| s["match_rules"].as_array().expect("rules"))
            .filter_map(|rule| rule["matcher"]["kind"].as_str())
            .collect();
        assert_eq!(
            kinds,
            <StreamMatcherKind as strum::VariantArray>::VARIANTS
                .iter()
                .map(|kind| kind.as_str())
                .collect(),
            "every matcher kind is exported"
        );

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml_text).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");
        assert_eq!(
            target.list_streams().expect("streams"),
            source.list_streams().expect("streams")
        );
        assert!(target
            .list_stream_backends()
            .expect("links")
            .contains(&link));
    }

    /// Story 12.14: a UDP-checked backend and a port-checked one export
    /// their check, their port and their one logical enabled flag, not
    /// the pair the store keeps for a rolled-back node, and import as
    /// they were.
    #[test]
    fn udp_checks_and_check_ports_round_trip_through_export_and_import() {
        let source = ConfigStore::open_in_memory().expect("test setup: store");
        let mut dns = sample_stream_backend("b-dns", "192.0.2.53:53");
        dns.health_check_enabled = true;
        dns.set_health_check(crate::models::HealthCheck::UdpSendExpect {
            send: crate::models::Payload::Hex("0001".to_string()),
            expect: Vec::new(),
            timeout_ms: 1_500,
        });
        source
            .create_backend(&dns)
            .expect("test setup: UDP-checked");
        let mut pg = sample_stream_backend("b-pg", "192.0.2.10:5432");
        pg.health_check_enabled = true;
        pg.health_check_port = Some(9187);
        source
            .create_backend(&pg)
            .expect("test setup: port-checked");

        let toml_text = export_to_toml(&source).expect("export");
        let value: toml::Value = toml::from_str(&toml_text).expect("the export is TOML");
        let exported = |id: &str| {
            value["backends"]
                .as_array()
                .expect("backends")
                .iter()
                .find(|b| b["id"].as_str() == Some(id))
                .cloned()
                .expect("the backend is exported")
        };
        assert_eq!(
            exported("b-dns")["health_check"]["kind"].as_str(),
            Some("udp_send_expect"),
            "{toml_text}"
        );
        assert_eq!(
            exported("b-dns")["health_check_enabled"].as_bool(),
            Some(true)
        );
        assert_eq!(
            exported("b-pg")["health_check_port"].as_integer(),
            Some(9187)
        );
        assert_eq!(
            exported("b-pg")["health_check_enabled"].as_bool(),
            Some(true)
        );

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&toml_text).expect("the export parses");
        import_to_store(&target, &data).expect("the export imports");
        let read = |store: &ConfigStore| {
            serde_json::to_value(store.list_backends().expect("backends")).expect("serialises")
        };
        assert_eq!(read(&target), read(&source));
        let imported = target.get_backend("b-pg").expect("read").expect("kept");
        assert_eq!(imported.health_check_port, Some(9187));
        assert!(imported.health_check_enabled);
    }

    #[test]
    fn engine_settings_and_backups_round_trip_through_export_and_import() {
        let source = store_with_streams();
        source
            .create_backend(&sample_stream_backend("b-smtp-2", "192.0.2.11:25"))
            .expect("test setup: backend");
        let mut smtp = source
            .get_stream(&sid("s-smtp"))
            .expect("test setup: read")
            .expect("test setup: stream");
        smtp = crate::models::sample_stream_off_default(smtp);
        source.update_stream(&smtp).expect("test setup: settings");
        source
            .set_stream_backend_links(
                &sid("s-smtp"),
                &["b-smtp".to_string()],
                &["b-smtp-2".to_string()],
            )
            .expect("test setup: a backup");

        let target = ConfigStore::open_in_memory().expect("target");
        let data = parse_toml(&export_to_toml(&source).expect("export")).expect("parses");
        import_to_store(&target, &data).expect("imports");
        assert_eq!(target.get_stream(&sid("s-smtp")).expect("read"), Some(smtp));
        assert_eq!(
            target.list_stream_backends().expect("links"),
            source.list_stream_backends().expect("links")
        );
    }

    #[test]
    fn a_stream_link_listed_twice_is_refused() {
        let edited = with_link(&store_with_streams(), &sid("s-smtp"), "b-smtp");
        let err = parse_toml(&edited).expect_err("a duplicate pair");
        assert!(err.to_string().contains("twice"), "{err}");
    }

    /// The export with one more stream link, from `stream_id` to
    /// `backend_id`.
    fn with_link(store: &ConfigStore, stream_id: &str, backend_id: &str) -> String {
        let mut value = exported(store);
        let links = value
            .get_mut("stream_backends")
            .and_then(toml::Value::as_array_mut)
            .expect("test setup: links");
        let mut link = toml::map::Map::new();
        link.insert("stream_id".into(), toml::Value::String(stream_id.into()));
        link.insert("backend_id".into(), toml::Value::String(backend_id.into()));
        links.push(toml::Value::Table(link));
        toml::to_string(&value).expect("re-encode")
    }

    #[test]
    fn a_file_sharing_a_udp_backend_is_refused_before_the_store_is_cleared() {
        // The UDP stream's backend, also on the TCP stream of the file.
        let edited = with_link(&store_with_streams(), &sid("s-smtp"), "b-game");

        let err = parse_toml(&edited).expect_err("refused at parse");
        assert!(err.to_string().contains("`game`"), "{err}");

        // A caller that skips the parser is refused the same way, and
        // nothing was cleared.
        let target = store_with_streams();
        let data: ImportData = toml::from_str(&edited).expect("test setup: raw decode");
        let err = import_to_store(&target, &data).expect_err("refused before any write");
        assert!(err.to_string().contains("`game`"), "{err}");
        assert_eq!(target.list_streams().expect("streams").len(), 2);
    }

    #[test]
    fn a_stream_link_naming_nothing_in_the_file_is_refused() {
        let store = store_with_streams();
        let err = parse_toml(&with_link(&store, "s-ghost", "b-smtp")).expect_err("unknown stream");
        assert!(err.to_string().contains("s-ghost"), "{err}");
        let err =
            parse_toml(&with_link(&store, &sid("s-smtp"), "b-ghost")).expect_err("unknown backend");
        assert!(err.to_string().contains("b-ghost"), "{err}");
    }

    #[test]
    fn a_file_breaking_a_streams_own_rules_is_refused() {
        let toml_text = export_to_toml(&store_with_streams()).expect("export");
        let renamed = toml_text.replace("name = \"game\"", "name = \"smtp\"");
        assert_ne!(renamed, toml_text, "test setup: the name is on the file");
        let err = parse_toml(&renamed).expect_err("two streams named smtp");
        assert!(err.to_string().contains("`smtp`"), "{err}");

        let widened = toml_text.replace("port_last = 27015", "port_last = 29000");
        assert_ne!(widened, toml_text, "test setup: the range is on the file");
        let err = parse_toml(&widened).expect_err("a range above the cap");
        assert!(err.to_string().contains(&sid("s-game")), "{err}");
    }

    /// A route whose path rule names `backend_id`, and nothing else.
    fn route_selecting(backend_id: &str) -> Route {
        let mut route: Route = serde_json::from_value(serde_json::json!({
            "id": "r-web", "hostname": "web.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "round_robin",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a minimal route");
        route.path_rules = vec![PathRule {
            path: "/api".to_string(),
            backend_ids: Some(vec![backend_id.to_string()]),
            ..PathRule::default()
        }];
        route
    }

    #[test]
    fn a_route_naming_a_backend_the_file_drops_is_refused_before_any_write() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_backend(&sample_stream_backend("b-web", "192.0.2.20:80"))
            .expect("test setup: backend");
        store
            .create_route(&route_selecting("b-web"))
            .expect("test setup: route");
        let toml_text = export_to_toml(&store).expect("export");
        parse_toml(&toml_text).expect("the route names a backend the file carries");

        let mut dropped = parse_toml(&toml_text).expect("parses");
        dropped.backends.clear();
        let err = import_to_store(&store, &dropped).expect_err("a dangling id");
        assert!(
            err.to_string().contains("r-web") && err.to_string().contains("b-web"),
            "{err}"
        );
        assert_eq!(store.list_backends().expect("backends").len(), 1);

        let mut document = exported(&store);
        let table = document.as_table_mut().expect("the export is a table");
        assert!(
            table.remove("backends").is_some(),
            "test setup: on the file"
        );
        let without = toml::to_string(&document).expect("re-encode");
        let err = parse_toml_for_preview(&without).expect_err("the preview refuses it too");
        assert!(err.to_string().contains("b-web"), "{err}");
    }

    fn user(id: &str, username: &str, role: &str) -> User {
        serde_json::from_value(serde_json::json!({
            "id": id, "username": username, "password_hash": format!("$argon2id$hash-of-{id}"),
            "role": role, "must_change_password": false, "created_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a user")
    }

    fn certificate(id: &str, domain: &str) -> crate::models::Certificate {
        let now = chrono::Utc::now();
        serde_json::from_value(serde_json::json!({
            "id": id,
            "domain": domain,
            "san_domains": [],
            "fingerprint": id,
            "cert_pem": "---CERT---",
            "key_pem": "---KEY---",
            "issuer": "test",
            "not_before": now,
            "not_after": now + chrono::Duration::days(30),
            "is_acme": false,
            "acme_auto_renew": false,
            "created_at": now,
        }))
        .expect("test setup: a certificate")
    }

    /// A certificate's domain is stored as the rule returns it, trimmed;
    /// an id that could name another certificate's export directory and
    /// a domain the rule refuses are refused, naming the certificate.
    #[test]
    fn imported_certificates_are_held_to_the_id_and_domain_rules() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut data = parse_toml(&export_to_toml(&store).expect("export")).expect("parses");
        data.certificates = vec![certificate("c-1", "  padded.example.com ")];
        import_to_store(&store, &data).expect("imported");
        let stored = store.get_certificate("c-1").expect("read").expect("stored");
        assert_eq!(stored.domain, "padded.example.com");

        data.certificates = vec![certificate("a.example.com", "cert-a.example.com")];
        let err = import_to_store(&store, &data).expect_err("an id with a dot");
        assert!(
            err.to_string().contains("certificate 'a.example.com': id"),
            "{err}"
        );

        data.certificates = vec![certificate("c-2", "victim.example!")];
        let err = import_to_store(&store, &data).expect_err("a domain the rule refuses");
        let message = err.to_string();
        assert!(message.contains("certificate 'c-2': domain"), "{message}");
        assert!(message.contains("before 1.11.2"), "{message}");
    }

    /// A name the users handlers refuse, or a password in place of its
    /// hash, is refused naming the user and never the value.
    #[test]
    fn a_user_no_handler_would_store_is_refused() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut data = parse_toml(&export_to_toml(&store).expect("export")).expect("parses");
        for name in ["Admin", "a", "x\ty", "bad name"] {
            data.users = vec![
                user("u-1", "root", "super_admin"),
                user("u-2", name, "viewer"),
            ];
            let err = import_to_store(&store, &data).expect_err(name).to_string();
            assert!(err.contains("username must be"), "{name}: {err}");
        }
        data.users = vec![user("u-1", "root", "super_admin")];
        data.users[0].password_hash = "Cleartext-Pass-42!".into();
        let err = import_to_store(&store, &data)
            .expect_err("a password")
            .to_string();
        assert!(
            err.contains("user 'root'") && err.contains("Argon2"),
            "{err}"
        );
        assert!(!err.contains("Cleartext"), "{err}");
        assert!(store.list_users().expect("read").is_empty());
    }

    /// The same id twice: the "keep an enabled super admin" rule saw the
    /// first row, the store would have kept the second.
    #[test]
    fn a_row_listed_twice_is_refused() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut data = parse_toml(&export_to_toml(&store).expect("export")).expect("parses");
        data.users = vec![
            user("u-1", "root", "super_admin"),
            user("u-1", "root", "viewer"),
        ];
        let err = validate_structure(&data).expect_err("one id twice");
        assert!(err.to_string().contains("users: id `u-1`"), "{err}");

        data.users = vec![
            user("u-1", "root", "super_admin"),
            user("u-2", "root", "viewer"),
        ];
        let err = import_to_store(&store, &data).expect_err("one username twice");
        assert!(err.to_string().contains("username `root`"), "{err}");

        data.users = vec![user("u-1", "root", "super_admin")];
        data.backends = vec![
            sample_stream_backend("b-1", "192.0.2.10:80"),
            sample_stream_backend("b-1", "192.0.2.11:80"),
        ];
        let err = validate_structure(&data).expect_err("one backend id twice");
        assert!(err.to_string().contains("backends: id `b-1`"), "{err}");
    }

    /// Each secret of each channel, holding the export's placeholder or
    /// the management API's mask, is refused; the same value in a field
    /// that holds no secret is not.
    #[test]
    fn a_channel_secret_holding_a_placeholder_is_refused() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let with_channel = |channel: NotificationChannel, config: serde_json::Value| {
            let mut data = parse_toml(&export_to_toml(&store).expect("export")).expect("parses");
            data.notification_configs = vec![NotificationConfig {
                id: "n-1".into(),
                channel,
                enabled: true,
                config: config.to_string(),
                alert_types: vec!["*".into()],
            }];
            data
        };
        for channel in [
            NotificationChannel::Email,
            NotificationChannel::Webhook,
            NotificationChannel::Slack,
        ] {
            for field in channel.secret_fields() {
                for placeholder in [crate::export::REDACTED, NotificationConfig::MASKED_SECRET] {
                    let data =
                        with_channel(channel.clone(), serde_json::json!({ *field: placeholder }));
                    let err = validate(&data).expect_err("a placeholder secret");
                    assert!(err.to_string().contains(field), "{field}: {err}");
                }
            }
            let data = with_channel(
                channel.clone(),
                serde_json::json!({ "name": NotificationConfig::MASKED_SECRET }),
            );
            validate(&data).expect("not a secret field");
        }
    }

    #[test]
    fn a_file_carrying_a_non_canonical_stream_id_is_refused() {
        let toml_text = export_to_toml(&store_with_streams()).expect("export");
        let upper = sid("s-game").to_uppercase();
        let respelled = toml_text.replace(&sid("s-game"), &upper);
        assert_ne!(respelled, toml_text, "test setup: the id is on the file");
        let err = parse_toml(&respelled).expect_err("not the minted form");
        assert!(err.to_string().contains("stream id"), "{err}");
    }
}
