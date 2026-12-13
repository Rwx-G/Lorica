use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::error::Result;
use crate::import::ImportData;
use crate::models::*;
use crate::store::ConfigStore;

/// Summary of changes that an import would produce.
#[derive(Debug, Serialize)]
pub struct ConfigDiff {
    /// Per-entity diff for the `routes` table.
    pub routes: EntityDiff,
    /// Per-entity diff for the `backends` table.
    pub backends: EntityDiff,
    /// Per-entity diff for the `certificates` table.
    pub certificates: EntityDiff,
    /// Per-entity diff for the `route_backends` join table.
    pub route_backends: EntityDiff,
    /// Per-entity diff for the `streams` table (Story 12.1).
    pub streams: EntityDiff,
    /// Per-entity diff for the `stream_backends` join table.
    pub stream_backends: EntityDiff,
    /// Per-entity diff for `notification_configs`.
    pub notification_configs: EntityDiff,
    /// Per-entity diff for `user_preferences`.
    pub user_preferences: EntityDiff,
    /// Per-entity diff for `users`.
    pub users: EntityDiff,
    /// Key-level diff for `global_settings`.
    pub global_settings: SettingsDiff,
}

/// Per-entity type summary of adds, modifications, and removals.
#[derive(Debug, Default, Serialize)]
pub struct EntityDiff {
    /// IDs present in the import but absent from the current store.
    pub added: Vec<String>,
    /// IDs present on both sides whose values differ.
    pub modified: Vec<String>,
    /// IDs present in the store but absent from the import.
    pub removed: Vec<String>,
}

/// Diff for global settings key-value pairs.
#[derive(Debug, Serialize)]
pub struct SettingsDiff {
    /// One entry per changed key.
    pub changes: Vec<SettingChange>,
}

/// One entry of a [`SettingsDiff`]: the key whose value would change,
/// rendered both before and after as strings for display purposes.
#[derive(Debug, Serialize)]
pub struct SettingChange {
    /// Name of the changed setting.
    pub key: String,
    /// Previous value (rendered as string).
    pub old_value: String,
    /// New value from the import (rendered as string).
    pub new_value: String,
}

impl ConfigDiff {
    /// Returns true if there are no changes at all.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
            && self.backends.is_empty()
            && self.certificates.is_empty()
            && self.route_backends.is_empty()
            && self.streams.is_empty()
            && self.stream_backends.is_empty()
            && self.notification_configs.is_empty()
            && self.user_preferences.is_empty()
            && self.users.is_empty()
            && self.global_settings.changes.is_empty()
    }
}

impl EntityDiff {
    /// Returns true if nothing of this entity type is added, modified or removed.
    pub(crate) fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }
}

/// Compare import data against the current database state and produce a diff.
pub fn compute_diff(store: &ConfigStore, incoming: &ImportData) -> Result<ConfigDiff> {
    let routes = diff_by_id(
        &store.list_routes()?,
        &incoming.routes,
        |r| r.id.as_str(),
        |a, b| unchanged(&with_canonical_names(a), &with_canonical_names(b), &[]),
        |r| format!("{} ({})", r.hostname, r.id),
    );

    let backends = diff_by_id(
        &store.list_backends()?,
        &incoming.backends,
        |b| b.id.as_str(),
        |a, b| unchanged(a, b, BACKEND_OBSERVED_FIELDS),
        |b| format!("{} ({})", b.address, b.id),
    );

    let certificates = diff_by_id(
        &store.list_certificates()?,
        &incoming.certificates,
        |c| c.id.as_str(),
        |a, b| unchanged(a, b, &[]),
        |c| format!("{} ({})", c.domain, c.id),
    );

    let route_backends = diff_links(
        &store.list_route_backends()?,
        &incoming.route_backends,
        |rb| (rb.route_id.clone(), rb.backend_id.clone()),
    );

    let streams = diff_by_id(
        &store.list_streams()?,
        &incoming.streams,
        |s| s.id.as_str(),
        |a, b| unchanged(a, b, &[]),
        |s| format!("{} ({})", s.name, s.id),
    );

    let stream_backends =
        diff_stream_links(&store.list_stream_backends()?, &incoming.stream_backends);

    let notification_configs = diff_by_id(
        &store.list_notification_configs()?,
        &incoming.notification_configs,
        |n| n.id.as_str(),
        notification_unchanged,
        |n| format!("{} ({})", n.channel.as_str(), n.id),
    );

    let user_preferences = diff_by_id(
        &store.list_user_preferences()?,
        &incoming.user_preferences,
        |p| p.id.as_str(),
        |a, b| unchanged(a, b, &[]),
        |p| format!("{} ({})", p.preference_key, p.id),
    );

    // A file listing no user leaves the accounts as they are
    // (`import::import_to_store`): it does not remove them.
    let users = if incoming.users.is_empty() {
        EntityDiff::default()
    } else {
        diff_by_id(
            &store.list_users()?,
            &incoming.users,
            |u| u.id.as_str(),
            |a, b| unchanged(a, b, USER_OBSERVED_FIELDS),
            |u| format!("{} ({})", u.username, u.id),
        )
    };

    let global_settings = diff_settings(&store.get_global_settings()?, &incoming.global_settings);

    Ok(ConfigDiff {
        routes,
        backends,
        certificates,
        route_backends,
        streams,
        stream_backends,
        notification_configs,
        user_preferences,
        users,
        global_settings,
    })
}

/// Diff two sets of rows keyed by `id_fn`: each side is indexed once,
/// so a table of n rows costs n lookups rather than n scans.
fn diff_by_id<T>(
    current: &[T],
    incoming: &[T],
    id_fn: fn(&T) -> &str,
    eq_fn: impl Fn(&T, &T) -> bool,
    label_fn: impl Fn(&T) -> String,
) -> EntityDiff {
    let current_by_id: HashMap<&str, &T> = current.iter().map(|row| (id_fn(row), row)).collect();
    let incoming_ids: HashSet<&str> = incoming.iter().map(id_fn).collect();

    let mut diff = EntityDiff::default();
    for item in incoming {
        match current_by_id.get(id_fn(item)).copied() {
            None => diff.added.push(label_fn(item)),
            Some(existing) if !eq_fn(existing, item) => diff.modified.push(label_fn(item)),
            Some(_) => {}
        }
    }
    diff.removed = current
        .iter()
        .filter(|item| !incoming_ids.contains(id_fn(item)))
        .map(&label_fn)
        .collect();
    diff
}

/// Diff two sets of join rows, each read as its `(owner, backend)` pair.
fn diff_links<T>(
    current: &[T],
    incoming: &[T],
    pair: impl Fn(&T) -> (String, String),
) -> EntityDiff {
    let current_set: HashSet<(String, String)> = current.iter().map(&pair).collect();
    let incoming_set: HashSet<(String, String)> = incoming.iter().map(&pair).collect();

    let added: Vec<String> = incoming_set
        .difference(&current_set)
        .map(|(r, b)| format!("{r} -> {b}"))
        .collect();
    let removed: Vec<String> = current_set
        .difference(&incoming_set)
        .map(|(r, b)| format!("{r} -> {b}"))
        .collect();

    EntityDiff {
        added,
        modified: Vec::new(),
        removed,
    }
}

/// [`diff_links`] for stream links, which also carry the backup flag
/// (Story 12.3, D-f), the rule they serve (Story 12.4, D-d) and their
/// cap (Story 12.6, D-h): a pair present on both sides that differs in
/// any of them is modified.
fn diff_stream_links(current: &[StreamBackend], incoming: &[StreamBackend]) -> EntityDiff {
    let pair = |sb: &StreamBackend| (sb.stream_id.clone(), sb.backend_id.clone());
    let mut diff = diff_links(current, incoming, pair);
    let current_links: std::collections::HashMap<(String, String), &StreamBackend> =
        current.iter().map(|sb| (pair(sb), sb)).collect();
    diff.modified = incoming
        .iter()
        .filter(|sb| {
            current_links
                .get(&pair(sb))
                .is_some_and(|stored| *stored != *sb)
        })
        .map(|sb| format!("{} -> {}", sb.stream_id, sb.backend_id))
        .collect();
    diff
}

// ---- What a preview compares ----
//
// Every serialised field of every entity is compared, so a field added
// to a model is previewed the day it lands. The exclusions are the
// constants below and nothing else.

/// Fields no entity's preview compares: an export round trip carries
/// them and an edit moves them, and neither changes what the row does.
const TIMESTAMP_FIELDS: &[&str] = &["created_at", "updated_at"];

/// What this node observes about a backend rather than what an
/// operator configured: the last probe outcome and the live connection
/// count.
const BACKEND_OBSERVED_FIELDS: &[&str] = &["health_status", "active_connections"];

/// What this node observes about a user: when they last signed in.
const USER_OBSERVED_FIELDS: &[&str] = &["last_login_at"];

/// The value the export writes in place of a secret. An incoming
/// placeholder reads as unchanged: the import refuses it, so it can
/// never be what lands.
const REDACTED: &str = crate::export::REDACTED;

/// Whether `text` stands in for a secret rather than being one: the
/// export's [`REDACTED`] or the management API's mask
/// ([`NotificationConfig::MASKED_SECRET`]).
fn is_placeholder(text: &str) -> bool {
    text == REDACTED || text == NotificationConfig::MASKED_SECRET
}

/// Whether an import would change a secret, decided without comparing
/// its value: comparing would tell whoever reads the preview whether a
/// value they guessed is the one stored. A secret the file sets is a
/// change unless it is a placeholder; one the file leaves out or empty
/// is a change when one is stored, since the import clears it. That a
/// secret is set is no secret: the settings and notification reads
/// answer a placeholder in its place.
fn secret_changed(stored: &serde_json::Value, incoming: &serde_json::Value) -> bool {
    match secret_set(incoming) {
        Some(text) => !is_placeholder(text),
        None => secret_set(stored).is_some(),
    }
}

/// The secret `value` holds, `None` when it holds none (absent, `null`
/// or empty).
fn secret_set(value: &serde_json::Value) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}

/// The settings diff: every key of the serialised document whose value
/// differs. A secret ([`GlobalSettings::SECRET_FIELDS`]) is never
/// compared ([`secret_changed`]) and its value never rendered.
fn diff_settings(current: &GlobalSettings, incoming: &GlobalSettings) -> SettingsDiff {
    let (current, incoming) = (as_value(current), as_value(incoming));
    let changes = changed_keys(&current, &incoming, &[], &GlobalSettings::SECRET_FIELDS)
        .into_iter()
        .map(|key| {
            let secret = GlobalSettings::SECRET_FIELDS.contains(&key.as_str());
            let render = |document: &serde_json::Value| {
                if secret {
                    REDACTED.to_string()
                } else {
                    rendered(&document[key.as_str()])
                }
            };
            SettingChange {
                old_value: render(&current),
                new_value: render(&incoming),
                key,
            }
        })
        .collect();
    SettingsDiff { changes }
}

/// A value as the preview shows it: a string bare, anything else as
/// JSON.
fn rendered(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn as_value<T: Serialize>(item: &T) -> serde_json::Value {
    serde_json::to_value(item).unwrap_or_default()
}

/// The top-level keys of two serialised documents whose values differ,
/// in the incoming document's order, leaving out [`TIMESTAMP_FIELDS`]
/// and `ignored`. A key among `secrets` is weighed by [`secret_changed`],
/// never by its value.
fn changed_keys(
    current: &serde_json::Value,
    incoming: &serde_json::Value,
    ignored: &[&str],
    secrets: &[&str],
) -> Vec<String> {
    let empty = serde_json::Map::new();
    let current = current.as_object().unwrap_or(&empty);
    let incoming = incoming.as_object().unwrap_or(&empty);
    let null = serde_json::Value::Null;
    let mut keys: Vec<&String> = incoming.keys().collect();
    keys.extend(current.keys().filter(|key| !incoming.contains_key(*key)));
    keys.into_iter()
        .filter(|key| !TIMESTAMP_FIELDS.contains(&key.as_str()))
        .filter(|key| !ignored.contains(&key.as_str()))
        .filter(|key| {
            let (stored, incoming) = (
                current.get(*key).unwrap_or(&null),
                incoming.get(*key).unwrap_or(&null),
            );
            if secrets.contains(&key.as_str()) {
                secret_changed(stored, incoming)
            } else {
                !same(stored, incoming)
            }
        })
        .cloned()
        .collect()
}

/// Whether an import would leave `stored` as `incoming`, an incoming
/// [`REDACTED`] placeholder reading as unchanged at any depth.
fn same(stored: &serde_json::Value, incoming: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (stored, incoming) {
        (_, Value::String(text)) if text == REDACTED => true,
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && b.iter()
                    .all(|(key, value)| a.get(key).is_some_and(|kept| same(kept, value)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y))
        }
        _ => stored == incoming,
    }
}

/// Whether an import would leave `stored` as `incoming`: every
/// serialised field compared but the timestamps and `ignored`.
fn unchanged<T: Serialize>(stored: &T, incoming: &T, ignored: &[&str]) -> bool {
    changed_keys(&as_value(stored), &as_value(incoming), ignored, &[]).is_empty()
}

/// `route` with its names as the store keeps them, so a spelling it
/// would store canonical is no change.
fn with_canonical_names(route: &Route) -> Route {
    let mut route = route.clone();
    route.canonicalise_names();
    route
}

/// [`unchanged`] for a notification channel, its JSON `config` compared
/// as the document it holds, and the secrets in it
/// ([`NotificationChannel::secret_fields`]) weighed by
/// [`secret_changed`], never by their values. A `config` that is not
/// JSON is reported changed: compared as text, it would be compared
/// with the secrets in it.
fn notification_unchanged(stored: &NotificationConfig, incoming: &NotificationConfig) -> bool {
    let config_of = |config: &NotificationConfig| {
        serde_json::from_str::<serde_json::Value>(&config.config)
            .ok()
            .filter(serde_json::Value::is_object)
    };
    let (Some(stored_config), Some(incoming_config)) = (config_of(stored), config_of(incoming))
    else {
        return false;
    };
    let mut stored_document = as_value(stored);
    let mut incoming_document = as_value(incoming);
    stored_document["config"] = stored_config;
    incoming_document["config"] = incoming_config;
    changed_keys(&stored_document, &incoming_document, &["config"], &[]).is_empty()
        && changed_keys(
            &stored_document["config"],
            &incoming_document["config"],
            &[],
            incoming.channel.secret_fields(),
        )
        .is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::export_to_toml;
    use crate::import::parse_toml_for_preview;
    use crate::models::{sample_stream, sample_stream_backend, sample_stream_id as sid};

    #[test]
    fn compute_diff_reports_a_changed_udp_setting() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_stream(&sample_stream("s-dns", "dns", StreamProtocol::Udp, 53))
            .expect("test setup: stream");
        let toml_text = export_to_toml(&store).expect("export");
        let unchanged = parse_toml_for_preview(&toml_text).expect("preview");
        assert!(compute_diff(&store, &unchanged)
            .expect("diff")
            .streams
            .is_empty());
        let mut incoming = parse_toml_for_preview(&toml_text).expect("preview");
        incoming.streams[0]
            .udp
            .as_mut()
            .expect("test setup: udp")
            .response_bytes_ratio = 4;
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(
            diff.streams.modified,
            vec![format!("dns ({})", sid("s-dns"))]
        );
    }

    #[test]
    fn compute_diff_reports_an_added_a_changed_and_a_removed_stream() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_backend(&sample_stream_backend("b-1", "192.0.2.10:25"))
            .expect("test setup: backend");
        for (id, name, port) in [("s-kept", "smtp", 25), ("s-gone", "submission", 587)] {
            store
                .create_stream(&sample_stream(id, name, StreamProtocol::Tcp, port))
                .expect("test setup: stream");
        }
        store
            .set_stream_backends(&sid("s-kept"), &["b-1".to_string()])
            .expect("test setup: link");
        let unchanged = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(
            compute_diff(&store, &unchanged).expect("diff").is_empty(),
            "an export diffs as no change against its own store"
        );

        let mut incoming = unchanged;
        incoming.streams.retain(|s| s.id != sid("s-gone"));
        let kept = incoming
            .streams
            .iter_mut()
            .find(|s| s.id == sid("s-kept"))
            .expect("test setup: the kept stream");
        kept.enabled = false;
        kept.updated_at = chrono::Utc::now();
        incoming
            .streams
            .push(sample_stream("s-new", "imap", StreamProtocol::Tcp, 143));
        incoming.stream_backends.clear();

        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(diff.streams.added, vec![format!("imap ({})", sid("s-new"))]);
        assert_eq!(
            diff.streams.modified,
            vec![format!("smtp ({})", sid("s-kept"))]
        );
        assert_eq!(
            diff.streams.removed,
            vec![format!("submission ({})", sid("s-gone"))]
        );
        assert_eq!(
            diff.stream_backends.removed,
            vec![format!("{} -> b-1", sid("s-kept"))]
        );
        assert!(!diff.is_empty());
    }

    #[test]
    fn compute_diff_reports_the_stream_plane_settings() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());

        incoming.global_settings.worker_drain_timeout_s = 120;
        incoming.global_settings.stream_listen_socket_cap = 64;
        incoming.global_settings.stream_transfer_on_upgrade = false;
        incoming.global_settings.stream_transfer_timeout_ms = 2500;
        let diff = compute_diff(&store, &incoming).expect("diff");
        let changed: Vec<(&str, &str, &str)> = diff
            .global_settings
            .changes
            .iter()
            .map(|c| (c.key.as_str(), c.old_value.as_str(), c.new_value.as_str()))
            .collect();
        let drain_default = GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S.to_string();
        let cap_default = GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP.to_string();
        let transfer_default = GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS.to_string();
        // In the serialised document's order.
        assert_eq!(
            changed,
            vec![
                ("stream_listen_socket_cap", cap_default.as_str(), "64"),
                ("stream_transfer_on_upgrade", "true", "false"),
                (
                    "stream_transfer_timeout_ms",
                    transfer_default.as_str(),
                    "2500"
                ),
                ("worker_drain_timeout_s", drain_default.as_str(), "120"),
            ]
        );
    }

    #[test]
    fn compute_diff_reports_an_engine_setting_and_a_backup_flag() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        for (id, address) in [("b-1", "192.0.2.10:25"), ("b-2", "192.0.2.20:25")] {
            store
                .create_backend(&sample_stream_backend(id, address))
                .expect("test setup: backend");
        }
        store
            .create_stream(&sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25))
            .expect("test setup: stream");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string(), "b-2".to_string()])
            .expect("test setup: links");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());

        incoming.streams[0].max_connections = 64;
        let b2 = incoming
            .stream_backends
            .iter_mut()
            .find(|sb| sb.backend_id == "b-2")
            .expect("test setup: the b-2 link");
        b2.backup = true;
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(
            diff.streams.modified,
            vec![format!("smtp ({})", sid("s-1"))]
        );
        assert_eq!(
            diff.stream_backends.modified,
            vec![format!("{} -> b-2", sid("s-1"))]
        );
        assert!(diff.stream_backends.added.is_empty());
        assert!(diff.stream_backends.removed.is_empty());
    }

    #[test]
    fn compute_diff_reports_a_link_whose_rule_changed() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        for (id, address) in [("b-1", "192.0.2.10:443"), ("b-2", "192.0.2.20:443")] {
            store
                .create_backend(&sample_stream_backend(id, address))
                .expect("test setup: backend");
        }
        store
            .create_stream(&crate::models::sample_tls_stream("s-1", "tls", 443))
            .expect("test setup: stream");
        let rule_link = |backend: &str, rule: &str| StreamBackend {
            rule: Some(rule.to_string()),
            ..StreamBackend::primary(&sid("s-1"), backend)
        };
        store
            .set_stream_links(
                &sid("s-1"),
                &[rule_link("b-1", "web"), rule_link("b-2", "bare")],
            )
            .expect("test setup: links");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());

        let b2 = incoming
            .stream_backends
            .iter_mut()
            .find(|sb| sb.backend_id == "b-2")
            .expect("test setup: the b-2 link");
        b2.rule = Some("web".to_string());
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert!(diff.streams.is_empty());
        assert_eq!(
            diff.stream_backends.modified,
            vec![format!("{} -> b-2", sid("s-1"))]
        );
    }

    #[test]
    fn compute_diff_reports_a_source_control_and_a_link_cap() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_backend(&sample_stream_backend("b-1", "192.0.2.10:5432"))
            .expect("test setup: backend");
        store
            .create_stream(&sample_stream("s-1", "pg", StreamProtocol::Tcp, 5432))
            .expect("test setup: stream");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("test setup: link");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());

        incoming.streams[0].source_allow_cidrs = vec!["192.0.2.0/24".to_string()];
        incoming.stream_backends[0].max_active = Some(50);
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(diff.streams.modified, vec![format!("pg ({})", sid("s-1"))]);
        assert_eq!(
            diff.stream_backends.modified,
            vec![format!("{} -> b-1", sid("s-1"))]
        );
    }

    /// The preview reports a change of algorithm, `p2c` against the
    /// `least_conn` stored beside it included, and a change of
    /// `transparent`.
    #[test]
    fn compute_diff_reports_a_changed_algorithm_and_transparent() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let route: Route = serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "p2c",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a p2c route");
        store.create_route(&route).expect("test setup: route");
        let mut pg = sample_stream("s-1", "pg", StreamProtocol::Tcp, 5432);
        pg.load_balancing = LoadBalancing::P2c;
        store.create_stream(&pg).expect("test setup: stream");
        let exported = export_to_toml(&store).expect("export");
        let unchanged = parse_toml_for_preview(&exported).expect("the export parses");
        assert!(compute_diff(&store, &unchanged).expect("diff").is_empty());

        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.routes[0].load_balancing = LoadBalancing::LeastConn;
        incoming.streams[0].load_balancing = LoadBalancing::LeastConn;
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(
            diff.routes.modified,
            vec!["app.example.com (r1)".to_string()]
        );
        assert_eq!(diff.streams.modified, vec![format!("pg ({})", sid("s-1"))]);

        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.streams[0].transparent = true;
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert!(diff.routes.is_empty());
        assert_eq!(diff.streams.modified, vec![format!("pg ({})", sid("s-1"))]);
    }

    /// Story 12.15: a detect stream read back through the store's
    /// columns is unchanged against its own export, and the preview
    /// reports a changed mode, matcher and silent acknowledgement.
    #[test]
    fn compute_diff_reports_a_changed_detect_stream() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_stream(&crate::models::sample_detect_stream(
                "s-1", "edge", 443, true,
            ))
            .expect("test setup: stream");
        let exported = export_to_toml(&store).expect("export");
        let unchanged = parse_toml_for_preview(&exported).expect("the export parses");
        assert!(compute_diff(&store, &unchanged).expect("diff").is_empty());

        let modified = vec![format!("edge ({})", sid("s-1"))];
        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.streams[0].silent_client_acknowledged = false;
        assert_eq!(
            compute_diff(&store, &incoming)
                .expect("diff")
                .streams
                .modified,
            modified
        );
        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        for rule in &mut incoming.streams[0].match_rules {
            if let StreamMatcher::SilentClient { after_ms } = &mut rule.matcher {
                *after_ms += 1;
            }
        }
        assert_eq!(
            compute_diff(&store, &incoming)
                .expect("diff")
                .streams
                .modified,
            modified
        );
        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.streams[0].tls_mode = StreamTlsMode::None;
        assert_eq!(
            compute_diff(&store, &incoming)
                .expect("diff")
                .streams
                .modified,
            modified
        );
    }

    /// Story 12.14: the preview reports a changed check port and a
    /// changed UDP check, and a UDP-checked backend read back through the
    /// stored pair (`health_check_enabled = 0`, `ext = 1`) is unchanged.
    #[test]
    fn compute_diff_reports_a_changed_check_port_and_udp_check() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut dns = sample_stream_backend("b-1", "192.0.2.53:53");
        dns.health_check_enabled = true;
        dns.set_health_check(crate::models::HealthCheck::UdpTemplate {
            template: crate::models::UdpCheckTemplateName::new("dns")
                .expect("test setup: the DNS template"),
            timeout_ms: crate::models::PROBE_TIMEOUT_MS_DEFAULT,
        });
        store.create_backend(&dns).expect("test setup: backend");
        let exported = export_to_toml(&store).expect("export");
        let unchanged = parse_toml_for_preview(&exported).expect("the export parses");
        assert!(compute_diff(&store, &unchanged).expect("diff").is_empty());

        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.backends[0].health_check_port = Some(5353);
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(diff.backends.modified.len(), 1, "{diff:?}");

        let mut incoming = parse_toml_for_preview(&exported).expect("the export parses");
        incoming.backends[0].set_health_check(crate::models::HealthCheck::UdpSendExpect {
            send: crate::models::Payload::Text("ping".to_string()),
            expect: Vec::new(),
            timeout_ms: crate::models::PROBE_TIMEOUT_MS_DEFAULT,
        });
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(diff.backends.modified.len(), 1, "{diff:?}");
    }

    #[test]
    fn a_stream_differing_only_by_its_timestamps_is_unchanged() {
        let a = sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25);
        let mut b = a.clone();
        b.updated_at = chrono::Utc::now();
        assert!(unchanged(&a, &b, &[]));
        b.port_last = 26;
        assert!(!unchanged(&a, &b, &[]));
    }

    /// `value` changed into another value of the same JSON shape.
    fn mutated(value: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match value {
            Value::Null => Value::String("x".into()),
            Value::Bool(flag) => Value::Bool(!flag),
            Value::Number(n) => serde_json::json!(n.as_f64().unwrap_or(0.0) + 1.0),
            Value::String(text) => Value::String(format!("{text}x")),
            Value::Array(items) => {
                let mut items = items.clone();
                items.push(Value::Null);
                Value::Array(items)
            }
            Value::Object(fields) => {
                let mut fields = fields.clone();
                fields.insert("x".into(), Value::Null);
                Value::Object(fields)
            }
        }
    }

    /// Each serialised key of `document`, mutated in turn, is reported
    /// by [`changed_keys`], unless it is one of the named exclusions.
    fn assert_every_key_is_compared(document: &serde_json::Value, ignored: &[&str]) {
        for key in document.as_object().expect("an object").keys() {
            let mut incoming = document.clone();
            incoming[key.as_str()] = mutated(&document[key.as_str()]);
            let changed = changed_keys(document, &incoming, ignored, &[]);
            let excluded =
                TIMESTAMP_FIELDS.contains(&key.as_str()) || ignored.contains(&key.as_str());
            if excluded {
                assert!(changed.is_empty(), "{key} is excluded: {changed:?}");
            } else {
                assert_eq!(changed, vec![key.clone()], "{key}");
            }
        }
    }

    #[test]
    fn the_settings_diff_sees_every_serialised_field() {
        assert_every_key_is_compared(&as_value(&GlobalSettings::default()), &[]);
    }

    #[test]
    fn the_route_diff_sees_every_serialised_field() {
        let route: Route = serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "round_robin",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a minimal route");
        assert_every_key_is_compared(&as_value(&route), &[]);
    }

    #[test]
    fn the_backend_and_stream_diffs_see_every_field_but_the_named_exclusions() {
        let backend = sample_stream_backend("b-1", "192.0.2.10:25");
        assert_every_key_is_compared(&as_value(&backend), BACKEND_OBSERVED_FIELDS);
        let stream = sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25);
        assert_every_key_is_compared(&as_value(&stream), &[]);
    }

    #[test]
    fn a_changed_secret_setting_is_reported_without_its_value_and_a_placeholder_is_no_change() {
        let stored = GlobalSettings::default();
        let mut incoming = stored.clone();
        incoming.prometheus_scrape_token = Some("new-token".into());
        let diff = diff_settings(&stored, &incoming);
        assert_eq!(diff.changes.len(), 1);
        assert_eq!(diff.changes[0].key, "prometheus_scrape_token");
        assert_eq!(diff.changes[0].new_value, REDACTED);

        let mut stored = incoming.clone();
        stored.prometheus_scrape_token = Some("live-token".into());
        incoming.prometheus_scrape_token = Some(REDACTED.into());
        assert!(diff_settings(&stored, &incoming).changes.is_empty());
    }

    /// The settings document with `field` set to `value`.
    fn with_secret(field: &str, value: &str) -> GlobalSettings {
        let mut document = as_value(&GlobalSettings::default());
        document[field] = serde_json::json!(value);
        serde_json::from_value(document).expect("test setup: a settings document")
    }

    /// No secret setting is ever compared: the stored value sent back
    /// reads as a change exactly as a wrong guess does, a placeholder
    /// reads as no change, and a secret the file leaves out reads as
    /// the clearing it is.
    #[test]
    fn the_preview_never_tells_whether_a_guessed_secret_setting_is_the_stored_one() {
        for field in GlobalSettings::SECRET_FIELDS {
            let stored = with_secret(field, "live-secret");
            let keys = |incoming: &GlobalSettings| -> Vec<String> {
                diff_settings(&stored, incoming)
                    .changes
                    .into_iter()
                    .map(|change| change.key)
                    .collect()
            };
            let right_guess = keys(&with_secret(field, "live-secret"));
            let wrong_guess = keys(&with_secret(field, "wrong-guess"));
            assert_eq!(right_guess, vec![field.to_string()], "{field}");
            assert_eq!(right_guess, wrong_guess, "{field}");
            for placeholder in [REDACTED, NotificationConfig::MASKED_SECRET] {
                assert!(
                    keys(&with_secret(field, placeholder)).is_empty(),
                    "{field}: {placeholder}"
                );
            }
            assert_eq!(
                keys(&GlobalSettings::default()),
                vec![field.to_string()],
                "{field}: cleared"
            );
        }
        assert!(
            diff_settings(&GlobalSettings::default(), &GlobalSettings::default())
                .changes
                .is_empty()
        );
    }

    fn channel(channel: NotificationChannel, config: serde_json::Value) -> NotificationConfig {
        NotificationConfig {
            id: "n-1".into(),
            channel,
            enabled: true,
            config: config.to_string(),
            alert_types: vec!["*".into()],
        }
    }

    /// The same for each secret of each channel, while a field holding
    /// no secret is still compared by value.
    #[test]
    fn the_preview_never_tells_whether_a_guessed_channel_secret_is_the_stored_one() {
        for kind in [
            NotificationChannel::Email,
            NotificationChannel::Webhook,
            NotificationChannel::Slack,
        ] {
            for field in kind.secret_fields() {
                let config = |value: &str| serde_json::json!({ "to": "ops", *field: value });
                let stored = channel(kind.clone(), config("live-secret"));
                let same_as = |value: &str| {
                    notification_unchanged(&stored, &channel(kind.clone(), config(value)))
                };
                assert!(!same_as("live-secret"), "{field}: the right guess");
                assert!(!same_as("wrong-guess"), "{field}: a wrong guess");
                assert!(same_as(REDACTED), "{field}");
                assert!(same_as(NotificationConfig::MASKED_SECRET), "{field}");
                let without = channel(kind.clone(), serde_json::json!({ "to": "ops" }));
                assert!(
                    !notification_unchanged(&stored, &without),
                    "{field}: cleared"
                );
                assert!(notification_unchanged(&without, &without.clone()));

                let mut elsewhere = config(REDACTED);
                elsewhere["to"] = serde_json::json!("other");
                assert!(
                    !notification_unchanged(&stored, &channel(kind.clone(), elsewhere)),
                    "{field}: a field holding no secret is compared"
                );
            }
        }
    }

    #[test]
    fn a_file_listing_no_user_previews_no_user_change() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        store
            .create_user(
                &serde_json::from_value(serde_json::json!({
                    "id": "u-1", "username": "admin", "password_hash": "$argon2id$hash",
                    "role": "super_admin", "must_change_password": false,
                    "created_at": "2026-01-01T00:00:00Z",
                }))
                .expect("test setup: a user"),
            )
            .expect("test setup: user");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming)
            .expect("diff")
            .users
            .is_empty());
        incoming.users.clear();
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());
    }

    #[test]
    fn a_setting_the_old_hand_list_missed_is_previewed() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        incoming.global_settings.trusted_proxies = vec!["192.0.2.0/24".into()];
        let diff = compute_diff(&store, &incoming).expect("diff");
        let keys: Vec<&str> = diff
            .global_settings
            .changes
            .iter()
            .map(|c| c.key.as_str())
            .collect();
        assert_eq!(keys, vec!["trusted_proxies"]);
        assert!(!diff.is_empty());
    }

    #[test]
    fn a_route_field_the_old_hand_list_missed_is_previewed() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let route: Route = serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "round_robin",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a minimal route");
        store.create_route(&route).expect("test setup: route");
        let mut incoming = parse_toml_for_preview(&export_to_toml(&store).expect("export"))
            .expect("the export parses");
        assert!(compute_diff(&store, &incoming).expect("diff").is_empty());
        incoming.routes[0].ip_denylist = vec!["192.0.2.66".into()];
        let diff = compute_diff(&store, &incoming).expect("diff");
        assert_eq!(
            diff.routes.modified,
            vec!["app.example.com (r1)".to_string()]
        );
    }
}
