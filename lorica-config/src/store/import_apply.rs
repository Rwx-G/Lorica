//! The write half of a TOML import: the file replaces what it carries,
//! and only that.
//!
//! Each table the export format carries is upserted by id, and only the
//! rows the file no longer lists are deleted. A row the file keeps is
//! updated in place, never deleted and re-inserted, so the rows that
//! hang off it by an `ON DELETE CASCADE` foreign key (a route's probes,
//! SLA target, capture rules and automation environment, a stream's SLA
//! target) survive. A row the file drops takes its dependants with it.
//!
//! What the export format does not carry is never written here: DNS
//! providers, the `global_settings` keys that are not fields of
//! [`GlobalSettings`] (the WAF disabled-rule list), WAF custom rules and
//! every other table outside [`ImportRows`].

use std::collections::{HashMap, HashSet};

use rusqlite::params;

use super::ConfigStore;
use crate::error::{ConfigError, Result};
use crate::models::{
    Backend, Certificate, GlobalSettings, NotificationConfig, Route, RouteBackend, Stream,
    StreamBackend, User, UserPreference,
};

/// Everything an import writes, in the shape the export carries it.
pub(crate) struct ImportRows<'a> {
    /// The settings document; its keys are written, no other key of the
    /// table is touched.
    pub(crate) settings: &'a GlobalSettings,
    /// The certificates, as the import will store them.
    pub(crate) certificates: &'a [Certificate],
    /// The backends.
    pub(crate) backends: &'a [Backend],
    /// The routes.
    pub(crate) routes: &'a [Route],
    /// The route-to-backend links.
    pub(crate) route_backends: &'a [RouteBackend],
    /// The streams.
    pub(crate) streams: &'a [Stream],
    /// The stream-to-backend links.
    pub(crate) stream_backends: &'a [StreamBackend],
    /// The notification channels.
    pub(crate) notification_configs: &'a [NotificationConfig],
    /// The user preferences.
    pub(crate) user_preferences: &'a [UserPreference],
    /// The users.
    pub(crate) users: &'a [User],
}

impl ConfigStore {
    /// Write `rows` over the store, in its caller's transaction: every
    /// table the export carries is upserted by id, the rows the file
    /// dropped are deleted, and nothing else is touched (see the module
    /// doc).
    ///
    /// The names of every route are made canonical and checked unique
    /// once all of them are written, so a file that swaps two hostnames
    /// is accepted as a cleared store accepted it.
    pub(crate) fn apply_import(&self, rows: &ImportRows<'_>) -> Result<()> {
        self.update_global_settings(rows.settings)?;

        // Each table whose `id` the file names, with the one `UNIQUE`
        // column a row-by-row update could trip on when the file swaps
        // two values. Children before parents: a stream before the
        // backends its links name, a route before its certificate.
        let mut tables: Vec<(&str, Option<&str>, HashSet<&str>)> = vec![
            ("streams", Some("name"), ids(rows.streams, |r| &r.id)),
            ("routes", None, ids(rows.routes, |r| &r.id)),
            (
                "notification_configs",
                None,
                ids(rows.notification_configs, |r| &r.id),
            ),
            (
                "user_preferences",
                Some("preference_key"),
                ids(rows.user_preferences, |r| &r.id),
            ),
            ("certificates", None, ids(rows.certificates, |r| &r.id)),
            ("backends", None, ids(rows.backends, |r| &r.id)),
        ];
        // A file listing no user does not carry the users table: taken
        // as "no user is kept" it would delete every account, the
        // importer's included, and leave a node nobody can sign in to.
        if !rows.users.is_empty() {
            tables.push(("users", Some("username"), ids(rows.users, |r| &r.id)));
        }
        let mut stored: HashMap<&str, HashSet<String>> = HashMap::new();
        for (table, unique, kept) in &tables {
            let present = self.ids_in(table)?;
            for id in present.iter().filter(|id| !kept.contains(id.as_str())) {
                self.conn
                    .execute(&format!("DELETE FROM {table} WHERE id = ?1"), params![id])?;
            }
            // Every row left is one the file keeps and the upserts below
            // rewrite; each steps off its unique value first, so those
            // values can change hands.
            if let Some(column) = unique {
                self.conn.execute(
                    &format!("UPDATE {table} SET {column} = 'lorica-import:' || id"),
                    [],
                )?;
            }
            stored.insert(table, present);
        }
        let held = |table: &str, id: &str| stored.get(table).is_some_and(|ids| ids.contains(id));

        for cert in rows.certificates {
            if held("certificates", &cert.id) {
                self.update_certificate(cert)?;
            } else {
                self.create_certificate(cert)?;
            }
        }
        for backend in rows.backends {
            if held("backends", &backend.id) {
                self.update_backend_unchecked(backend)?;
            } else {
                self.create_backend_unchecked(backend)?;
            }
        }
        let mut routes: Vec<Route> = rows.routes.to_vec();
        for route in &mut routes {
            route.canonicalise_names();
            if held("routes", &route.id) {
                self.update_route_row(route)?;
            } else {
                self.insert_route_row(route)?;
            }
        }
        for route in &routes {
            if let Some(claim) = self.hostname_claimed_elsewhere(
                &route.id,
                &route.hostname,
                &route.hostname_aliases,
            )? {
                return Err(super::routes::claim_refusal(claim));
            }
        }
        self.conn.execute("DELETE FROM route_backends", [])?;
        for link in rows.route_backends {
            self.link_route_backend_unchecked(&link.route_id, &link.backend_id)?;
        }

        for stream in rows.streams {
            if held("streams", &stream.id) {
                self.update_stream_unchecked(stream)?;
            } else {
                self.create_stream_unchecked(stream)?;
            }
        }
        self.conn.execute("DELETE FROM stream_backends", [])?;
        for link in rows.stream_backends {
            self.link_stream_backend_unchecked(link)?;
        }

        for config in rows.notification_configs {
            if held("notification_configs", &config.id) {
                self.update_notification_config(config)?;
            } else {
                self.create_notification_config(config)?;
            }
        }
        for preference in rows.user_preferences {
            if held("user_preferences", &preference.id) {
                self.update_user_preference(preference)?;
            } else {
                self.create_user_preference(preference)?;
            }
        }
        for user in rows.users {
            if held("users", &user.id) {
                self.update_user(user)?;
            } else {
                self.create_user(user)?;
            }
        }
        Ok(())
    }

    /// Every `id` of `table`, read without decoding a row, so a row
    /// this node cannot decrypt is still counted. `table` is a name
    /// this crate spells, never input.
    pub(crate) fn ids_in(&self, table: &str) -> Result<HashSet<String>> {
        let mut statement = self.conn.prepare(&format!("SELECT id FROM {table}"))?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<HashSet<String>, _>>()
            .map_err(ConfigError::from)
    }
}

/// The ids of `rows`, as `id` reads each.
fn ids<'a, T>(rows: &'a [T], id: impl Fn(&'a T) -> &'a String) -> HashSet<&'a str> {
    rows.iter().map(|row| id(row).as_str()).collect()
}
