//! Probe configuration and result persistence on `ConfigStore`.

use std::collections::HashMap;

use rusqlite::{params, OptionalExtension};

use super::row_helpers::row_to_probe_config;
use super::ConfigStore;
use crate::error::{ConfigError, Result};
use crate::models::*;

impl ConfigStore {
    // ---- Probe Configuration ----

    /// Create a new probe configuration.
    pub fn create_probe_config(&self, probe: &ProbeConfig) -> Result<()> {
        self.conn.execute(
            "INSERT INTO probe_configs (id, route_id, method, path, expected_status,
             interval_s, timeout_ms, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                probe.id,
                probe.route_id,
                probe.method,
                probe.path,
                probe.expected_status,
                probe.interval_s,
                probe.timeout_ms,
                probe.enabled,
                probe.created_at.to_rfc3339(),
                probe.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// List all probe configurations.
    pub fn list_probe_configs(&self) -> Result<Vec<ProbeConfig>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, route_id, method, path, expected_status, interval_s,
             timeout_ms, enabled, created_at, updated_at FROM probe_configs",
        )?;
        let rows = stmt.query_map([], row_to_probe_config)?;
        let mut probes = Vec::new();
        for row in rows {
            probes.push(row??);
        }
        Ok(probes)
    }

    /// List probe configurations for a specific route.
    pub fn list_probes_for_route(&self, route_id: &str) -> Result<Vec<ProbeConfig>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, route_id, method, path, expected_status, interval_s,
             timeout_ms, enabled, created_at, updated_at
             FROM probe_configs WHERE route_id = ?1",
        )?;
        let rows = stmt.query_map(params![route_id], row_to_probe_config)?;
        let mut probes = Vec::new();
        for row in rows {
            probes.push(row??);
        }
        Ok(probes)
    }

    /// Get a single probe configuration by ID.
    pub fn get_probe_config(&self, id: &str) -> Result<Option<ProbeConfig>> {
        let result = self
            .conn
            .query_row(
                "SELECT id, route_id, method, path, expected_status, interval_s,
                 timeout_ms, enabled, created_at, updated_at
                 FROM probe_configs WHERE id = ?1",
                params![id],
                row_to_probe_config,
            )
            .optional()?;
        match result {
            Some(r) => Ok(Some(r?)),
            None => Ok(None),
        }
    }

    /// Update a probe configuration.
    pub fn update_probe_config(&self, probe: &ProbeConfig) -> Result<()> {
        let affected = self.conn.execute(
            "UPDATE probe_configs SET method = ?1, path = ?2, expected_status = ?3,
             interval_s = ?4, timeout_ms = ?5, enabled = ?6, updated_at = ?7
             WHERE id = ?8",
            params![
                probe.method,
                probe.path,
                probe.expected_status,
                probe.interval_s,
                probe.timeout_ms,
                probe.enabled,
                probe.updated_at.to_rfc3339(),
                probe.id,
            ],
        )?;
        if affected == 0 {
            return Err(ConfigError::NotFound(format!("probe config {}", probe.id)));
        }
        Ok(())
    }

    /// Delete a probe configuration.
    pub fn delete_probe_config(&self, id: &str) -> Result<()> {
        let affected = self
            .conn
            .execute("DELETE FROM probe_configs WHERE id = ?1", params![id])?;
        if affected == 0 {
            return Err(ConfigError::NotFound(format!("probe config {id}")));
        }
        Ok(())
    }

    /// List all enabled probes (for the scheduler).
    pub fn list_enabled_probes(&self) -> Result<Vec<ProbeConfig>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, route_id, method, path, expected_status, interval_s,
             timeout_ms, enabled, created_at, updated_at
             FROM probe_configs WHERE enabled = 1",
        )?;
        let rows = stmt.query_map([], row_to_probe_config)?;
        let mut probes = Vec::new();
        for row in rows {
            probes.push(row??);
        }
        Ok(probes)
    }

    // ---- Probe Results ----

    /// Insert a probe execution result.
    pub fn insert_probe_result(
        &self,
        probe_id: &str,
        route_id: &str,
        status_code: u16,
        latency_ms: u64,
        success: bool,
        error: Option<&str>,
    ) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO probe_results (probe_id, route_id, status_code, latency_ms, success, error, executed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![probe_id, route_id, status_code as i64, latency_ms as i64, success, error, now],
        )?;
        Ok(())
    }

    /// Query probe execution history for a specific probe, newest first.
    pub fn list_probe_results(&self, probe_id: &str, limit: usize) -> Result<Vec<ProbeResultRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, probe_id, route_id, status_code, latency_ms, success, error, executed_at
             FROM probe_results WHERE probe_id = ?1
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![probe_id, limit as i64], row_to_probe_result)?;
        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    /// The newest result of each of `probe_ids` that has one, by probe
    /// id: the newest row is the highest id, as in
    /// [`ConfigStore::list_probe_results`]. A probe without a result is
    /// absent from the map.
    ///
    /// One lookup per id rather than a `GROUP BY` over the table: the
    /// `(probe_id)` index carries the rowid, so each lookup is a seek to
    /// the end of one probe's run of rows, and the cost follows the
    /// probes asked for, not the history every probe has accumulated.
    /// Results left behind by deleted probes are never read, since only
    /// the caller's ids are looked up.
    pub fn latest_probe_results(
        &self,
        probe_ids: &[&str],
    ) -> Result<HashMap<String, ProbeResultRow>> {
        let mut stmt = self.conn.prepare(LATEST_PROBE_RESULT_SQL)?;
        let mut latest = HashMap::new();
        for probe_id in probe_ids {
            if let Some(row) = stmt
                .query_row(params![probe_id], row_to_probe_result)
                .optional()?
            {
                latest.insert(row.probe_id.clone(), row);
            }
        }
        Ok(latest)
    }

    /// Purge old probe results, keeping at most `max_per_probe` entries per probe.
    pub fn purge_probe_results(&self, max_per_probe: u64) -> Result<u64> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT probe_id FROM probe_results")?;
        let probe_ids: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .filter_map(|r| r.ok())
            .collect();

        let mut total_deleted = 0u64;
        for pid in &probe_ids {
            let count: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM probe_results WHERE probe_id = ?1",
                params![pid],
                |row| row.get(0),
            )?;
            if count > max_per_probe as i64 {
                let to_delete = count - max_per_probe as i64;
                self.conn.execute(
                    "DELETE FROM probe_results WHERE probe_id = ?1 AND id IN (
                        SELECT id FROM probe_results WHERE probe_id = ?1 ORDER BY id ASC LIMIT ?2
                    )",
                    params![pid, to_delete],
                )?;
                total_deleted += to_delete as u64;
            }
        }
        Ok(total_deleted)
    }
}

/// The newest `probe_results` row of the probe bound to `?1`.
const LATEST_PROBE_RESULT_SQL: &str =
    "SELECT id, probe_id, route_id, status_code, latency_ms, success, error, executed_at
     FROM probe_results WHERE probe_id = ?1
     ORDER BY id DESC LIMIT 1";

/// A `probe_results` row selected as `id, probe_id, route_id,
/// status_code, latency_ms, success, error, executed_at`.
fn row_to_probe_result(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProbeResultRow> {
    Ok(ProbeResultRow {
        id: row.get(0)?,
        probe_id: row.get(1)?,
        route_id: row.get(2)?,
        status_code: row.get::<_, i64>(3)? as u16,
        latency_ms: row.get::<_, i64>(4)? as u64,
        success: row.get(5)?,
        error: row.get(6)?,
        executed_at: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_result_is_read_only_for_the_probes_asked_for() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store");
        for (probe, status) in [("a", 200), ("a", 503), ("b", 200), ("gone", 500)] {
            store
                .insert_probe_result(probe, "route", status, 10, status == 200, None)
                .expect("test setup: result stored");
        }

        let latest = store
            .latest_probe_results(&["a", "b", "never-ran"])
            .expect("latest results");

        assert_eq!(latest["a"].status_code, 503, "the newest run of a");
        assert_eq!(latest["b"].status_code, 200);
        assert!(!latest.contains_key("never-ran"), "no run, no entry");
        assert!(
            !latest.contains_key("gone"),
            "a probe nobody asked for, such as a deleted one, is not read"
        );
    }

    #[test]
    fn the_latest_result_lookup_seeks_the_probe_id_index() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store");
        let plan: Vec<String> = store
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LATEST_PROBE_RESULT_SQL}"))
            .expect("plan prepared")
            .query_map(params!["a"], |row| row.get::<_, String>(3))
            .expect("plan read")
            .collect::<rusqlite::Result<_>>()
            .expect("plan rows");
        let plan = plan.join("\n");
        assert!(
            plan.contains("USING INDEX idx_probe_results_probe_id")
                || plan.contains("USING COVERING INDEX idx_probe_results_probe_id"),
            "a full scan of probe_results: {plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "a sort per lookup: {plan}");
    }
}
