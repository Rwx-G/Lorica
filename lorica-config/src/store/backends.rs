//! Backend CRUD and route-backend link operations on `ConfigStore`.

use std::collections::HashSet;

use rusqlite::{params, OptionalExtension};

use super::row_helpers::{health_check_enabled_to_columns, row_to_backend};
use super::{serialize_field, serialize_optional_field, ConfigStore};
use crate::error::{ConfigError, Result};
use crate::models::*;

/// The column list every backend read binds, in the order
/// `row_to_backend` expects. Explicit, never `SELECT *`: a 1.10.6
/// binary reading a 1.11.0 database relies on its own copy of this list
/// never naming a column it does not know.
const BACKEND_COLUMNS: &str = "id, address, name, group_name, weight, health_status, \
     health_check_enabled, health_check_interval_s, health_check_path, \
     lifecycle_state, active_connections, tls_upstream, created_at, updated_at, h2_upstream, \
     tls_sni, tls_skip_verify, managed_by, health_check_json, health_check_port, \
     health_check_enabled_ext";

/// How [`ConfigStore::delete_backend_unless_named`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendDelete {
    /// The row is gone, its route and stream links with it.
    Deleted,
    /// The row is kept: the routes, by hostname, whose path rules, header
    /// rules, traffic splits or mirror name it.
    NamedBy(Vec<String>),
}

/// The typed health check a write persists, and the legacy path it
/// projects onto: the reconciled definition (`HealthCheck::reconcile`)
/// of what the caller holds, so the two columns never disagree after a
/// 1.11.0 write.
fn health_check_columns(backend: &Backend) -> Result<(String, Option<String>)> {
    let check = HealthCheck::reconcile(
        Some(backend.health_check.clone()),
        backend.health_check_path.as_deref(),
    );
    let path = check.legacy_path().map(str::to_string);
    Ok((serialize_field("health_check", &check)?, path))
}

impl ConfigStore {
    /// Validate a backend address: `host:port`, or a host without a port
    /// for a port-range stream (`backend_address_port`).
    fn validate_backend_address(address: &str) -> Result<()> {
        backend_address_port(address)
            .map(|_| ())
            .map_err(ConfigError::Validation)
    }

    /// What every backend writer refuses before writing: a malformed
    /// address, and a health check breaking its limits or the
    /// plaintext-exchange rule (`Backend::validate_health_check`,
    /// Story 12.7 D-6). The unchecked writers run it too, so a replica
    /// apply or an import that skipped its own pre-check still cannot
    /// store an invalid check.
    ///
    /// The `http` path rule is not among them: it holds a path a write
    /// sets ([`ConfigStore::create_backend`], [`ConfigStore::update_backend`]
    /// and the import's own check), and a replica apply stores the path
    /// an older control plane kept.
    fn validate_backend_fields(backend: &Backend) -> Result<()> {
        Self::validate_backend_address(&backend.address)?;
        backend
            .validate_health_check()
            .map_err(ConfigError::Validation)
    }

    /// Insert a new backend into the database.
    ///
    /// Refused when the backend breaks the stream attachment rule
    /// (`check_backend_attachments`): a portless backend with active
    /// checks on and no `health_check_port`, for one; when its health
    /// check breaks
    /// `Backend::validate_health_check`; and when its `http` path breaks
    /// the path rule (`Backend::validate_http_check_path`).
    pub fn create_backend(&self, backend: &Backend) -> Result<()> {
        backend
            .validate_http_check_path(None)
            .map_err(ConfigError::Validation)?;
        self.within_savepoint(|| {
            self.create_backend_unchecked(backend)?;
            self.check_attachments_of(&[backend.id.as_str()])
        })
    }

    /// [`ConfigStore::create_backend`] without the attachment rule, for
    /// a writer that checked a whole consistent snapshot first (replica
    /// apply, import).
    pub(crate) fn create_backend_unchecked(&self, backend: &Backend) -> Result<()> {
        Self::validate_backend_fields(backend)?;
        let managed_by_json = serialize_optional_field("managed_by", backend.managed_by.as_ref())?;
        let (health_check_json, health_check_path) = health_check_columns(backend)?;
        let (health_check_enabled, health_check_enabled_ext) =
            health_check_enabled_to_columns(backend);
        self.conn.execute(
            "INSERT INTO backends (id, address, name, group_name, weight, health_status,
             health_check_enabled, health_check_interval_s, health_check_path,
             lifecycle_state, active_connections, tls_upstream, h2_upstream, created_at, updated_at, tls_sni, tls_skip_verify,
             managed_by, health_check_json, health_check_port, health_check_enabled_ext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
             ?20, ?21)",
            params![
                backend.id,
                backend.address,
                backend.name,
                backend.group_name,
                backend.weight,
                backend.health_status.as_str(),
                health_check_enabled,
                backend.health_check_interval_s,
                health_check_path,
                backend.lifecycle_state.as_str(),
                backend.active_connections,
                backend.tls_upstream,
                backend.h2_upstream,
                backend.created_at.to_rfc3339(),
                backend.updated_at.to_rfc3339(),
                backend.tls_sni.as_deref().unwrap_or(""),
                backend.tls_skip_verify,
                managed_by_json,
                health_check_json,
                backend.health_check_port,
                health_check_enabled_ext,
            ],
        )?;
        Ok(())
    }

    /// Fetch a backend by ID, or `None` if not found.
    pub fn get_backend(&self, id: &str) -> Result<Option<Backend>> {
        let sql = format!("SELECT {BACKEND_COLUMNS} FROM backends WHERE id = ?1");
        self.conn
            .query_row(&sql, params![id], |row| Ok(row_to_backend(row)))
            .optional()?
            .transpose()
    }

    /// List all backends, ordered by address.
    pub fn list_backends(&self) -> Result<Vec<Backend>> {
        let sql = format!("SELECT {BACKEND_COLUMNS} FROM backends ORDER BY address");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| Ok(row_to_backend(row)))?;
        let mut backends = Vec::new();
        for r in rows {
            backends.push(r??);
        }
        Ok(backends)
    }

    /// Update an existing backend. Returns `NotFound` if the ID does not
    /// exist, and refuses an update that breaks the stream attachment
    /// rule (`check_backend_attachments`), such as giving a backend of a
    /// UDP stream an enabled check that is not a UDP one; the error
    /// names the stream.
    ///
    /// The `http` path is held to the path rule only when it changes
    /// (`Backend::validate_http_check_path`): a row stored before the
    /// rule keeps taking every other edit, a drain included.
    pub fn update_backend(&self, backend: &Backend) -> Result<()> {
        let kept_path = self.stored_http_path(&backend.id)?;
        backend
            .validate_http_check_path(kept_path.as_deref())
            .map_err(ConfigError::Validation)?;
        self.within_savepoint(|| {
            self.update_backend_unchecked(backend)?;
            self.check_attachments_of(&[backend.id.as_str()])
        })
    }

    /// [`ConfigStore::update_backend`] without the attachment rule, for
    /// a writer that checked a whole consistent snapshot first.
    pub(crate) fn update_backend_unchecked(&self, backend: &Backend) -> Result<()> {
        Self::validate_backend_fields(backend)?;
        let managed_by_json = serialize_optional_field("managed_by", backend.managed_by.as_ref())?;
        let (health_check_json, health_check_path) = health_check_columns(backend)?;
        let (health_check_enabled, health_check_enabled_ext) =
            health_check_enabled_to_columns(backend);
        let changed = self.conn.execute(
            "UPDATE backends SET address=?2, name=?3, group_name=?4, weight=?5,
             health_status=?6, health_check_enabled=?7, health_check_interval_s=?8,
             health_check_path=?9, lifecycle_state=?10, active_connections=?11,
             tls_upstream=?12, h2_upstream=?13, updated_at=?14, tls_sni=?15, tls_skip_verify=?16,
             managed_by=?17, health_check_json=?18, health_check_port=?19,
             health_check_enabled_ext=?20 WHERE id=?1",
            params![
                backend.id,
                backend.address,
                backend.name,
                backend.group_name,
                backend.weight,
                backend.health_status.as_str(),
                health_check_enabled,
                backend.health_check_interval_s,
                health_check_path,
                backend.lifecycle_state.as_str(),
                backend.active_connections,
                backend.tls_upstream,
                backend.h2_upstream,
                backend.updated_at.to_rfc3339(),
                backend.tls_sni.as_deref().unwrap_or(""),
                backend.tls_skip_verify,
                managed_by_json,
                health_check_json,
                backend.health_check_port,
                health_check_enabled_ext,
            ],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("backend {}", backend.id)));
        }
        Ok(())
    }

    /// The `http` path the row `id` stores, `None` for a check of
    /// another kind or no such row. The `health_check_path` column is
    /// that path: every writer projects the reconciled check onto it,
    /// and a read lets it win over a typed check it disagrees with.
    fn stored_http_path(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT health_check_path FROM backends WHERE id = ?1",
                params![id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Store a probed health status, and nothing else, for the backend
    /// `id`. Returns `NotFound` if the ID does not exist.
    ///
    /// The health loop's writer: a whole-row write from the copy it
    /// listed at the start of a cycle would revert an operator edit
    /// committed while the cycle probed. `updated_at` is not touched (a
    /// probe is not an edit), and the stream attachment rule does not
    /// run, since it reads nothing this changes.
    pub fn set_backend_health_status(&self, id: &str, status: &HealthStatus) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE backends SET health_status=?2 WHERE id=?1",
            params![id, status.as_str()],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("backend {id}")));
        }
        Ok(())
    }

    /// Store a lifecycle state and its `updated_at`, and nothing else,
    /// for the backend `id`. Returns `NotFound` if the ID does not exist.
    ///
    /// The health loop's drain writer, for the reason given on
    /// [`ConfigStore::set_backend_health_status`]; the attachment rule
    /// reads no lifecycle state, so it does not run.
    pub fn set_backend_lifecycle_state(
        &self,
        id: &str,
        state: &LifecycleState,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE backends SET lifecycle_state=?2, updated_at=?3 WHERE id=?1",
            params![id, state.as_str(), updated_at.to_rfc3339()],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("backend {id}")));
        }
        Ok(())
    }

    /// Every backend id, read without decoding a row.
    pub fn backend_ids(&self) -> Result<HashSet<String>> {
        self.ids_in("backends")
    }

    /// Hostnames of the routes whose path rules, header rules, traffic
    /// splits or mirror name `backend_id` ([`Route::backend_references`]).
    ///
    /// Those ids live in the route row, outside the foreign keys, so a
    /// delete does not cascade into them: removing the backend would
    /// silently change what the route does (an emptied header rule falls
    /// back to the default pool, a path rule serves an empty one).
    pub fn routes_naming_backend(&self, backend_id: &str) -> Result<Vec<String>> {
        Ok(self
            .list_routes()?
            .into_iter()
            .filter(|route| route.backend_references().contains(&backend_id))
            .map(|route| route.hostname)
            .collect())
    }

    /// Delete backend `id` unless a route names it in a rule, split or
    /// mirror ([`ConfigStore::routes_naming_backend`]), in which case the
    /// row is left as it is. The one delete every writer of a single
    /// backend goes through; [`ConfigStore::delete_backend`] is for a
    /// writer applying a whole consistent snapshot.
    ///
    /// # Errors
    ///
    /// `NotFound` when no backend has the id, or a database error.
    pub fn delete_backend_unless_named(&self, id: &str) -> Result<BackendDelete> {
        let naming_routes = self.routes_naming_backend(id)?;
        if !naming_routes.is_empty() {
            return Ok(BackendDelete::NamedBy(naming_routes));
        }
        self.delete_backend(id)?;
        Ok(BackendDelete::Deleted)
    }

    /// Delete a backend by ID. Returns `NotFound` if the ID does not exist.
    /// Its route and stream links go with it (both foreign keys cascade).
    ///
    /// Unguarded: a route rule, split or mirror naming the backend keeps
    /// the dangling id. For a writer applying a whole snapshot whose
    /// routes are written with it (the replica apply); a writer deleting
    /// one backend uses [`ConfigStore::delete_backend_unless_named`].
    pub fn delete_backend(&self, id: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM backends WHERE id=?1", params![id])?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("backend {id}")));
        }
        Ok(())
    }

    // ---- Route-Backend associations ----

    /// Associate a backend with a route. Idempotent (ignores duplicates).
    ///
    /// Refused when the backend serves a UDP stream or carries no port
    /// (`check_backend_attachments`); the error names the stream.
    pub fn link_route_backend(&self, route_id: &str, backend_id: &str) -> Result<()> {
        self.within_savepoint(|| {
            self.link_route_backend_unchecked(route_id, backend_id)?;
            self.check_attachments_of(&[backend_id])
        })
    }

    /// [`ConfigStore::link_route_backend`] without the attachment rule,
    /// for a writer that checked a whole consistent snapshot first.
    pub(crate) fn link_route_backend_unchecked(
        &self,
        route_id: &str,
        backend_id: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO route_backends (route_id, backend_id) VALUES (?1, ?2)",
            params![route_id, backend_id],
        )?;
        Ok(())
    }

    /// Remove an association between a route and a backend.
    pub fn unlink_route_backend(&self, route_id: &str, backend_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM route_backends WHERE route_id=?1 AND backend_id=?2",
            params![route_id, backend_id],
        )?;
        Ok(())
    }

    /// List backend IDs associated with a given route.
    pub fn list_backends_for_route(&self, route_id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT backend_id FROM route_backends WHERE route_id=?1 ORDER BY backend_id",
        )?;
        let rows = stmt.query_map(params![route_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        Ok(ids)
    }

    /// List route IDs associated with a given backend.
    pub fn list_routes_for_backend(&self, backend_id: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT route_id FROM route_backends WHERE backend_id=?1 ORDER BY route_id")?;
        let rows = stmt.query_map(params![backend_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        Ok(ids)
    }

    /// List all route-backend associations, ordered by route then backend ID.
    pub fn list_route_backends(&self) -> Result<Vec<RouteBackend>> {
        let mut stmt = self.conn.prepare(
            "SELECT route_id, backend_id FROM route_backends ORDER BY route_id, backend_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RouteBackend {
                route_id: row.get(0)?,
                backend_id: row.get(1)?,
            })
        })?;
        let mut links = Vec::new();
        for r in rows {
            links.push(r?);
        }
        Ok(links)
    }

    /// Apply the stream attachment rule (`check_backend_attachments`),
    /// then the range-stream rule of `close_on_backend_down` that only
    /// management writes run (`check_range_close_backends`), to the
    /// stored backends among `backend_ids`, against every stored stream
    /// and link. Only the backends a write touched are checked, so a
    /// write is never refused for a row it did not change.
    ///
    /// # Errors
    ///
    /// `ConfigError::Validation` naming the stream, as the API maps it.
    pub(crate) fn check_attachments_of(&self, backend_ids: &[&str]) -> Result<()> {
        let mut backends = Vec::with_capacity(backend_ids.len());
        for id in backend_ids {
            if let Some(backend) = self.get_backend(id)? {
                backends.push(backend);
            }
        }
        if backends.is_empty() {
            return Ok(());
        }
        let streams = self.list_streams()?;
        let stream_backends = self.list_stream_backends()?;
        let route_backends = self.list_route_backends()?;
        let snapshot = AttachmentSnapshot {
            backends: &backends,
            streams: &streams,
            stream_backends: &stream_backends,
            route_backends: &route_backends,
        };
        check_backend_attachments(&snapshot)
            .and_then(|()| check_range_close_backends(&snapshot))
            .map_err(|conflict| ConfigError::Validation(conflict.to_string()))
    }
}
