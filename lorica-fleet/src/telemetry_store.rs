// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The control plane's fan-in database (Story 9.6 AC #2).
//!
//! # Why this is a separate file and a separate connection
//!
//! `lorica-api`'s `log_store::LogStore` is one `Mutex<Connection>` shared by
//! every insert, every dashboard query, every retention pass and the
//! audit verify. Fan-in multiplies the write rate by the fleet size:
//! the control plane serves its own traffic AND stores every other
//! node's, so a three-node fleet at 2 000 rps is four write streams
//! through one mutex. Putting that on the control plane's OWN log
//! store would make the fleet's telemetry volume a latency input to
//! the control plane's own dashboard and audit paths.
//!
//! `access-log.db` beside `lorica.db` is the existing precedent for a
//! second file in the data directory; this is a third, on the same
//! terms.
//!
//! # `node_id` comes from the session, never from the payload
//!
//! Every row here carries the `node_id` the mutual-TLS session proved
//! (decision D2). Nothing on the wire carries a node identity, so a
//! compromised follower cannot file rows under another node's name.
//! That is also why the LOCAL tables on each node have no `node_id`
//! column: in a per-node database the value is a constant, and paying
//! per-row storage on the hot path to record a constant is waste.
//!
//! # Retention is a per-node quota (AC #3)
//!
//! A global row cap would make the fleet view shallower than each
//! node's own local log, and would let one noisy edge evict every
//! quiet edge's rows, which is exactly the incident-correlation case
//! this store exists for. Each node gets its own budget, enforced
//! with chunked deletes that release the lock between chunks.
//!
//! The cut is found EXACTLY, by seeking the `rows_per_node`-th newest
//! row for that node through the `(node_id, id)` index, not estimated
//! from `MIN(id)`/`MAX(id)`. The estimate is what `log_store.rs` uses
//! and it is right there, on a single-writer table; on this table
//! `id` is shared by every node, so a node's id span is inflated by
//! every interleaved row from every other node and the estimate
//! overstates by roughly the fleet size. See
//! [`ClusterTelemetryStore::enforce_node_quota`].

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension};

/// Rows kept per node, per kind, by default.
///
/// Per NODE, deliberately, not per fleet: see the module doc. The
/// number matches the single-node default so a fleet view is never
/// shallower than the local log it aggregates.
pub const DEFAULT_ROWS_PER_NODE: u64 = 100_000;

/// Rows deleted per retention chunk.
///
/// The lock is released between chunks. A single unbounded
/// `DELETE ... LIMIT` sized at an hour of overflow is what the
/// access-log path does today, and it is the reason a retention pass
/// can stall the ingest writer.
pub const RETENTION_CHUNK: u64 = 2_000;

/// The most text one fanned-in row keeps, in bytes.
///
/// Rows are kept by number, so without it the size of what one node
/// stores is that node's choice, and one node could fill the database
/// the whole fleet shares.
pub const ROW_TEXT_MAX: usize = 4096;

/// `fields` cut to [`ROW_TEXT_MAX`] in all, by one length no field
/// exceeds: a long path loses its end, a short field nothing.
fn clipped<const N: usize>(fields: [&str; N]) -> [&str; N] {
    let mut lengths = fields.map(str::len);
    lengths.sort_unstable();
    let mut budget = ROW_TEXT_MAX;
    for (index, length) in lengths.into_iter().enumerate() {
        let share = budget / (N - index);
        if length > share {
            return fields.map(|field| &field[..field.floor_char_boundary(share)]);
        }
        budget -= length;
    }
    fields
}

/// Default page size for a fan-in query.
pub const DEFAULT_PAGE: u32 = 100;

/// Largest page a caller may ask for.
pub const MAX_PAGE: u32 = 1_000;

/// One fanned-in access-log row, as stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetAccessRow {
    /// Cursor for pagination: this store's own rowid.
    pub id: i64,
    /// The node the row came from, stamped from the session.
    pub node_id: String,
    /// RFC 3339, as the origin node recorded it.
    pub timestamp: String,
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Request host.
    pub host: String,
    /// Response status, the same width as the wire and local types
    /// so the round trip cannot silently truncate.
    pub status: u32,
    /// End-to-end latency in milliseconds.
    pub latency_ms: u64,
    /// Backend that served it.
    pub backend: String,
    /// Error text, empty when there was none.
    pub error: String,
    /// Client address as the origin node resolved it.
    pub client_ip: String,
    /// Correlation id.
    pub request_id: String,
}

/// One fanned-in WAF event, as stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetWafRow {
    /// Cursor for pagination: this store's own rowid.
    pub id: i64,
    /// The node the event came from, stamped from the session.
    pub node_id: String,
    /// Rule that matched.
    pub rule_id: u32,
    /// Human-readable rule description.
    pub description: String,
    /// Rule category.
    pub category: String,
    /// Rule severity.
    pub severity: u32,
    /// Which part of the request matched.
    pub matched_field: String,
    /// The matching value, already truncated by the origin node.
    pub matched_value: String,
    /// RFC 3339, as the origin node recorded it.
    pub timestamp: String,
    /// Client address.
    pub client_ip: String,
    /// Route hostname the event fired on.
    pub route_hostname: String,
    /// What the WAF did.
    pub action: String,
}

/// One node's view of one banned client, as last reported (AC #10).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetBanRow {
    /// The node reporting it, stamped from the session.
    pub node_id: String,
    /// The banned client address.
    pub client_ip: String,
    /// Seconds left when the snapshot was taken.
    pub remaining_s: u64,
    /// Why that node banned it.
    pub reason: String,
    /// When the control plane recorded this snapshot, RFC 3339.
    pub observed_at: String,
}

/// One fanned-in stream access-log row, as stored (Story 12.9 D-i).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetStreamRow {
    /// Cursor for pagination: this store's own rowid.
    pub id: i64,
    /// The node the row came from, stamped from the session.
    pub node_id: String,
    /// The row as the origin node pushed it.
    pub row: lorica_cluster::TelemetryStreamRow,
}

/// Filters for a node's fanned-in stream rows: the filters of the local
/// stream log read, validated by its caller, plus the node.
///
/// Rows come back newest first and without a total, for the reason
/// [`FleetQuery`] gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FleetStreamQuery {
    /// The node whose rows to read.
    pub node_id: String,
    /// Exact stream id.
    pub stream_id: Option<String>,
    /// Exact end reason word.
    pub end_reason: Option<String>,
    /// Exact refusal reason word.
    pub refusal_reason: Option<String>,
    /// Client address prefix, matched literally.
    pub client_ip: Option<String>,
    /// Inclusive lower bound on `timestamp`, RFC 3339.
    pub from: Option<String>,
    /// Inclusive upper bound on `timestamp`, RFC 3339.
    pub to: Option<String>,
    /// Rows with an id strictly above this one.
    pub after_id: Option<i64>,
    /// Rows with an id strictly below this one.
    pub before_id: Option<i64>,
    /// Rows per page, clamped to [`MAX_PAGE`].
    pub limit: u32,
}

/// The escape character of the stream query's `LIKE`.
const LIKE_ESCAPE_CHAR: char = '\\';

/// `value` with the `LIKE` wildcards and the escape character escaped,
/// so a client address prefix matches literally.
fn like_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '%' | '_' | LIKE_ESCAPE_CHAR) {
            out.push(LIKE_ESCAPE_CHAR);
        }
        out.push(c);
    }
    out
}

impl FleetStreamQuery {
    /// The `WHERE` clause and its binds. Every value is bound; the
    /// column names are this module's own.
    fn build_where(&self) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let mut conditions: Vec<String> = vec!["node_id = ?".to_string()];
        let mut binds: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(self.node_id.clone())];
        for (column, value) in [
            ("stream_id", &self.stream_id),
            ("end_reason", &self.end_reason),
            ("refusal_reason", &self.refusal_reason),
        ] {
            if let Some(value) = value {
                conditions.push(format!("{column} = ?"));
                binds.push(Box::new(value.clone()));
            }
        }
        if let Some(prefix) = &self.client_ip {
            conditions.push(format!("client_ip LIKE ? ESCAPE '{LIKE_ESCAPE_CHAR}'"));
            binds.push(Box::new(format!("{}%", like_literal(prefix))));
        }
        if let Some(from) = &self.from {
            conditions.push("timestamp >= ?".to_string());
            binds.push(Box::new(from.clone()));
        }
        if let Some(to) = &self.to {
            conditions.push("timestamp <= ?".to_string());
            binds.push(Box::new(to.clone()));
        }
        if let Some(after) = self.after_id {
            conditions.push("id > ?".to_string());
            binds.push(Box::new(after));
        }
        if let Some(before) = self.before_id {
            conditions.push("id < ?".to_string());
            binds.push(Box::new(before));
        }
        (format!("WHERE {}", conditions.join(" AND ")), binds)
    }

    /// The page size to actually use.
    fn page(&self) -> u32 {
        match self.limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        }
    }
}

/// Filters for a fan-in query (AC #9).
///
/// Deliberately cursor-paginated rather than offset-paginated, and
/// deliberately without a total: the single-node logs query runs
/// `SELECT COUNT(*)` on every page, which on an aggregated table is a
/// full scan per page under the store lock.
#[derive(Debug, Clone, Default)]
pub struct FleetQuery {
    /// Restrict to one node.
    pub node_id: Option<String>,
    /// Substring match on the host (access) or route hostname (WAF).
    pub route: Option<String>,
    /// Inclusive lower bound on `timestamp`, RFC 3339.
    pub from: Option<String>,
    /// Inclusive upper bound on `timestamp`, RFC 3339.
    pub to: Option<String>,
    /// Exact WAF rule category. WAF queries only: the access table
    /// has no such column, so [`FleetQuery::build_where`] takes the
    /// column name from the caller rather than reading this field
    /// unconditionally.
    pub category: Option<String>,
    /// First digit of the response status: `5` for the 5xx. Access
    /// queries only, for the same reason.
    pub status_class: Option<u8>,
    /// Return rows with an id strictly BELOW this one. Rows come back
    /// newest first, so this walks backwards through the table.
    pub before_id: Option<i64>,
    /// Rows per page, clamped to [`MAX_PAGE`].
    pub limit: u32,
}

impl FleetQuery {
    /// The page size to actually use.
    fn page(&self) -> u32 {
        match self.limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        }
    }
}

/// What one ingest call stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestOutcome {
    /// Access rows written.
    pub access: u64,
    /// WAF events written.
    pub waf: u64,
    /// Stream rows written (Story 12.9).
    pub stream: u64,
}

/// The control plane's fan-in database.
pub struct ClusterTelemetryStore {
    conn: Mutex<Connection>,
}

impl ClusterTelemetryStore {
    /// Open or create `cluster-telemetry.db` in `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the file cannot be opened or
    /// the schema cannot be created.
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let db_path = data_dir.join("cluster-telemetry.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("failed to open the cluster telemetry database: {e}"))?;

        // Same pragmas as the access-log store: WAL so a reader (the
        // dashboard) does not block the writer (ingest), a busy
        // timeout so a slow retention chunk answers rather than
        // failing, and NORMAL sync because losing the last few
        // telemetry rows on a crash costs nothing. The busy timeout goes
        // first so it already covers the lock `journal_mode` may wait on.
        conn.execute_batch(
            "PRAGMA busy_timeout=5000; \
             PRAGMA journal_mode=WAL; \
             PRAGMA synchronous=NORMAL;",
        )
        .map_err(|e| format!("failed to configure the cluster telemetry database: {e}"))?;

        // The composite (node_id, timestamp) index AC #9 names is the
        // one the fleet queries actually use: every one of them either
        // filters by node or orders by time within a node. The plain
        // timestamp index serves the cross-fleet view.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS fleet_access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                host TEXT NOT NULL,
                status INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                backend TEXT NOT NULL,
                error TEXT NOT NULL DEFAULT '',
                client_ip TEXT NOT NULL DEFAULT '',
                is_xff INTEGER NOT NULL DEFAULT 0,
                xff_proxy_ip TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                request_id TEXT NOT NULL DEFAULT ''
            );
            -- (node_id, id) serves BOTH the retention cut and every
            -- node-scoped read, all of which order by id DESC. The
            -- (node_id, timestamp) index alone forced either a sort
            -- or a rowid scan filtering row by row.
            CREATE INDEX IF NOT EXISTS idx_fleet_access_node_id
                ON fleet_access_logs(node_id, id);
            CREATE INDEX IF NOT EXISTS idx_fleet_access_node_ts
                ON fleet_access_logs(node_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_fleet_access_ts
                ON fleet_access_logs(timestamp);
            -- The status filter, for the same reason and in the same
            -- two shapes as the category filter below. Successes stay
            -- out: they are most of the table, so a page of them is
            -- found without an index, and leaving them out keeps these
            -- two a fraction of its size.
            CREATE INDEX IF NOT EXISTS idx_fleet_access_status
                ON fleet_access_logs(node_id, status / 100, id) WHERE status / 100 <> 2;
            CREATE INDEX IF NOT EXISTS idx_fleet_access_status_fleet
                ON fleet_access_logs(status / 100, id) WHERE status / 100 <> 2;

            CREATE TABLE IF NOT EXISTS fleet_waf_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                rule_id INTEGER NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                severity INTEGER NOT NULL,
                matched_field TEXT NOT NULL,
                matched_value TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                route_hostname TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_waf_node_id
                ON fleet_waf_events(node_id, id);
            CREATE INDEX IF NOT EXISTS idx_fleet_waf_node_ts
                ON fleet_waf_events(node_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_fleet_waf_ts
                ON fleet_waf_events(timestamp);
            -- The category filter (backlog #70). Without these the
            -- planner walks id DESC testing every row, so a rare or
            -- absent category scans the node's whole quota (or the
            -- whole table) under the lock every ingest needs. One per
            -- shape: the leading node_id cannot serve the fleet-wide
            -- query. IF NOT EXISTS is also the migration: an existing
            -- file gains them on its next open.
            CREATE INDEX IF NOT EXISTS idx_fleet_waf_category
                ON fleet_waf_events(node_id, category, id);
            CREATE INDEX IF NOT EXISTS idx_fleet_waf_category_fleet
                ON fleet_waf_events(category, id);

            -- Bans are a SNAPSHOT, not a stream (decision D3): a node
            -- holds them in memory and rebuilds from nothing on
            -- restart, so the fleet view keeps the latest snapshot per
            -- (node, address) rather than a history that could never
            -- be complete.
            CREATE TABLE IF NOT EXISTS fleet_bans (
                node_id TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                remaining_s INTEGER NOT NULL,
                reason TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                PRIMARY KEY (node_id, client_ip)
            );

            -- Stream access-log rows (Story 12.9 D-i): the local
            -- `stream_access_logs` columns plus the node the session
            -- proved. (node_id, id) serves the retention cut and the
            -- node page, as on the access table; the stream index
            -- serves the per-stream filter of the stream log view.
            CREATE TABLE IF NOT EXISTS fleet_stream_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                entry TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                listen_port INTEGER NOT NULL DEFAULT 0,
                client_ip TEXT NOT NULL DEFAULT '',
                client_port INTEGER NOT NULL DEFAULT 0,
                proxied_from TEXT NOT NULL DEFAULT '',
                backend_id TEXT NOT NULL DEFAULT '',
                backend_address TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 0,
                bytes_upload INTEGER NOT NULL DEFAULT 0,
                bytes_download INTEGER NOT NULL DEFAULT 0,
                datagrams_upload INTEGER,
                datagrams_download INTEGER,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                connect_ms INTEGER,
                tls_mode TEXT NOT NULL DEFAULT '',
                sni TEXT NOT NULL DEFAULT '',
                alpn TEXT NOT NULL DEFAULT '',
                client_cert TEXT,
                detected_protocol TEXT,
                end_reason TEXT NOT NULL,
                refusal_reason TEXT NOT NULL DEFAULT '',
                suppressed INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_stream_node_id
                ON fleet_stream_logs(node_id, id);
            CREATE INDEX IF NOT EXISTS idx_fleet_stream_node_ts
                ON fleet_stream_logs(node_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_fleet_stream_node_stream
                ON fleet_stream_logs(node_id, stream_id, id);",
        )
        .map_err(|e| format!("failed to initialise the cluster telemetry schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// How much of the database holds data, for the storage watermark
    /// (Story 9.6 AC #8): the rows still in the write-ahead log counted,
    /// the pages that deleted rows left free not. SQLite reuses those
    /// before it grows the file, and never shrinks it, so the file's
    /// size would keep the watermark shut once retention had made room.
    ///
    /// Returns 0 when SQLite does not answer, which fails OPEN on
    /// purpose: that must not shed the fleet's telemetry, and a genuine
    /// storage failure surfaces as a write error on the next ingest.
    pub fn used_bytes(&self) -> u64 {
        self.conn
            .lock()
            .query_row(
                "SELECT (page_count - freelist_count) * page_size
                 FROM pragma_page_count, pragma_freelist_count, pragma_page_size",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_or(0, |bytes| u64::try_from(bytes).unwrap_or(0))
    }

    /// Store one node's batch, stamping every row with `node_id`. A row
    /// keeps [`ROW_TEXT_MAX`] bytes of text at most.
    ///
    /// `node_id` is the caller's, taken from the authenticated
    /// session; nothing in `access`, `waf` or `stream` is trusted to
    /// name a node. Bans are not rows: a snapshot replaces the node's
    /// last one through [`ClusterTelemetryStore::replace_ban_snapshot`].
    ///
    /// The whole batch is one transaction: a partial batch would
    /// leave the follower's cursors ambiguous.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the transaction fails.
    pub fn ingest(
        &self,
        node_id: &str,
        access: &[lorica_cluster::TelemetryAccessRow],
        waf: &[lorica_cluster::TelemetryWafRow],
        stream: &[lorica_cluster::TelemetryStreamRow],
    ) -> Result<IngestOutcome, String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("failed to open a telemetry transaction: {e}"))?;

        {
            // One prepared statement reused across the batch rather
            // than a fresh compile per row. Up to 512 rows run under
            // the store lock, which every other node's ingest and
            // every dashboard read also wait on.
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO fleet_access_logs
                        (node_id, timestamp, method, path, host, status, latency_ms,
                         backend, error, client_ip, is_xff, xff_proxy_ip, source, request_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .map_err(|e| format!("failed to prepare the access insert: {e}"))?;
            for row in access {
                let [timestamp, method, path, host, backend, error, client_ip, xff_proxy_ip, source, request_id] =
                    clipped([
                        &row.timestamp,
                        &row.method,
                        &row.path,
                        &row.host,
                        &row.backend,
                        &row.error,
                        &row.client_ip,
                        &row.xff_proxy_ip,
                        &row.source,
                        &row.request_id,
                    ]);
                stmt.execute(rusqlite::params![
                    node_id,
                    timestamp,
                    method,
                    path,
                    host,
                    i64::from(row.status),
                    i64::try_from(row.latency_ms).unwrap_or(i64::MAX),
                    backend,
                    error,
                    client_ip,
                    i64::from(row.is_xff),
                    xff_proxy_ip,
                    source,
                    request_id,
                ])
                .map_err(|e| format!("failed to store a fanned-in access row: {e}"))?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO fleet_waf_events
                        (node_id, rule_id, description, category, severity, matched_field,
                         matched_value, timestamp, client_ip, route_hostname, action)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(|e| format!("failed to prepare the WAF insert: {e}"))?;
            for row in waf {
                let [description, category, matched_field, matched_value, timestamp, client_ip, route_hostname, action] =
                    clipped([
                        &row.description,
                        &row.category,
                        &row.matched_field,
                        &row.matched_value,
                        &row.timestamp,
                        &row.client_ip,
                        &row.route_hostname,
                        &row.action,
                    ]);
                stmt.execute(rusqlite::params![
                    node_id,
                    i64::from(row.rule_id),
                    description,
                    category,
                    i64::from(row.severity),
                    matched_field,
                    matched_value,
                    timestamp,
                    client_ip,
                    route_hostname,
                    action,
                ])
                .map_err(|e| format!("failed to store a fanned-in WAF event: {e}"))?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(STREAM_INSERT_SQL)
                .map_err(|e| format!("failed to prepare the stream row insert: {e}"))?;
            for row in stream {
                let lorica_cluster::TelemetryStreamRow {
                    timestamp,
                    entry,
                    stream_id,
                    stream_name,
                    protocol,
                    listen_port,
                    client_ip,
                    client_port,
                    proxied_from,
                    backend_id,
                    backend_address,
                    attempts,
                    bytes_upload,
                    bytes_download,
                    datagrams_upload,
                    datagrams_download,
                    duration_ms,
                    connect_ms,
                    tls_mode,
                    sni,
                    alpn,
                    client_cert,
                    detected_protocol,
                    end_reason,
                    refusal_reason,
                    suppressed,
                } = row;
                let [timestamp, entry, stream_id, stream_name, protocol, client_ip, proxied_from, backend_id, backend_address, tls_mode, sni, alpn, end_reason, refusal_reason, client_cert_text, detected_protocol_text] =
                    clipped([
                        timestamp,
                        entry,
                        stream_id,
                        stream_name,
                        protocol,
                        client_ip,
                        proxied_from,
                        backend_id,
                        backend_address,
                        tls_mode,
                        sni,
                        alpn,
                        end_reason,
                        refusal_reason,
                        client_cert.as_deref().unwrap_or_default(),
                        detected_protocol.as_deref().unwrap_or_default(),
                    ]);
                let client_cert = client_cert.as_ref().map(|_| client_cert_text);
                let detected_protocol = detected_protocol.as_ref().map(|_| detected_protocol_text);
                stmt.execute(rusqlite::params![
                    node_id,
                    timestamp,
                    entry,
                    stream_id,
                    stream_name,
                    protocol,
                    i64::from(*listen_port),
                    client_ip,
                    i64::from(*client_port),
                    proxied_from,
                    backend_id,
                    backend_address,
                    i64::from(*attempts),
                    sql_int(*bytes_upload),
                    sql_int(*bytes_download),
                    datagrams_upload.map(sql_int),
                    datagrams_download.map(sql_int),
                    sql_int(*duration_ms),
                    connect_ms.map(sql_int),
                    tls_mode,
                    sni,
                    alpn,
                    client_cert,
                    detected_protocol,
                    end_reason,
                    refusal_reason,
                    sql_int(*suppressed),
                ])
                .map_err(|e| format!("failed to store a fanned-in stream row: {e}"))?;
            }
        }

        tx.commit()
            .map_err(|e| format!("failed to commit a telemetry batch: {e}"))?;

        Ok(IngestOutcome {
            access: access.len() as u64,
            waf: waf.len() as u64,
            stream: stream.len() as u64,
        })
    }

    /// Replace a node's whole ban snapshot with `bans`.
    ///
    /// A snapshot is authoritative for the node that sent it: an
    /// address absent from it is no longer banned there. Without this
    /// a lifted ban would linger in the fleet view until the row was
    /// evicted by something else.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the transaction fails.
    pub fn replace_ban_snapshot(
        &self,
        node_id: &str,
        bans: &[lorica_cluster::TelemetryBan],
    ) -> Result<u64, String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("failed to open a ban transaction: {e}"))?;
        tx.execute(
            "DELETE FROM fleet_bans WHERE node_id = ?1",
            rusqlite::params![node_id],
        )
        .map_err(|e| format!("failed to clear a node's bans: {e}"))?;
        let observed_at = chrono::Utc::now().to_rfc3339();
        for ban in bans {
            tx.execute(
                "INSERT OR REPLACE INTO fleet_bans
                    (node_id, client_ip, remaining_s, reason, observed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    node_id,
                    ban.client_ip,
                    i64::try_from(ban.remaining_s).unwrap_or(i64::MAX),
                    ban.reason,
                    observed_at,
                ],
            )
            .map_err(|e| format!("failed to store a fanned-in ban: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("failed to commit a ban snapshot: {e}"))?;
        Ok(bans.len() as u64)
    }

    /// Every node that has rows in any table of [`TelemetryTable::ALL`].
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn nodes_with_rows(&self) -> Result<Vec<String>, String> {
        let union = TelemetryTable::ALL
            .iter()
            .map(|table| format!("SELECT node_id FROM {}", table.as_str()))
            .collect::<Vec<_>>()
            .join(" UNION ");
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!("{union} ORDER BY node_id"))
            .map_err(|e| format!("failed to list telemetry nodes: {e}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("failed to list telemetry nodes: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("failed to read a telemetry node: {e}"))?);
        }
        Ok(out)
    }

    /// Enforce `rows_per_node` on one node's rows in one table,
    /// deleting in chunks and releasing the lock between them.
    ///
    /// Returns how many rows were removed.
    ///
    /// # Why this is not a `MIN(id)` / `MAX(id)` estimate
    ///
    /// It was, and that was wrong here. `id` is ONE autoincrement
    /// sequence shared by every node writing into this table, so a
    /// node's id span is inflated by every interleaved row from every
    /// other node: with N nodes writing at similar rates the estimate
    /// overstates a node's row count by roughly a factor of N. The
    /// quota then believes a quiet node is far over budget and prunes
    /// it below its allowance, which is exactly the "a noisy edge
    /// evicts a quiet edge's rows" failure per-node retention exists
    /// to prevent. The estimate is sound on the single-writer tables
    /// in `log_store.rs`, where the only gaps come from earlier
    /// deletes; it does not survive being copied to a shared table.
    ///
    /// So this finds the exact cut instead: the id of the
    /// `rows_per_node`-th newest row FOR THIS NODE. Everything of
    /// this node's at or below it is surplus. The walk is bounded by
    /// `rows_per_node` and rides the `(node_id, id)` index, so it
    /// costs neither a full-table scan nor a `COUNT(*)`.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read or delete failure.
    pub fn enforce_node_quota(
        &self,
        table: TelemetryTable,
        node_id: &str,
        rows_per_node: u64,
    ) -> Result<u64, String> {
        let cut: Option<i64> = {
            let conn = self.conn.lock();
            conn.query_row(
                &Self::quota_cut_sql(table),
                rusqlite::params![node_id, i64::try_from(rows_per_node).unwrap_or(i64::MAX)],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                format!(
                    "failed to find the retention cut for {}: {e}",
                    table.as_str()
                )
            })?
        };
        // No row at that offset: the node holds at most its quota.
        let Some(cut) = cut else {
            return Ok(0);
        };

        let mut removed = 0u64;
        loop {
            let chunk = {
                let conn = self.conn.lock();
                conn.execute(
                    &Self::quota_chunk_sql(table),
                    rusqlite::params![
                        node_id,
                        cut,
                        i64::try_from(RETENTION_CHUNK).unwrap_or(i64::MAX)
                    ],
                )
                .map_err(|e| format!("failed to prune {}: {e}", table.as_str()))?
            };
            // The guard is dropped here, between chunks, on purpose:
            // ingest gets the lock back instead of waiting out the
            // whole pass.
            if chunk == 0 {
                return Ok(removed);
            }
            removed += chunk as u64;
        }
    }

    /// The statement that finds [`ClusterTelemetryStore::enforce_node_quota`]'s
    /// cut. Separate, like the two below, so the query-plan tests
    /// inspect the SQL the retention path issues rather than a copy.
    fn quota_cut_sql(table: TelemetryTable) -> String {
        format!(
            "SELECT id FROM {} WHERE node_id = ?1
             ORDER BY id DESC LIMIT 1 OFFSET ?2",
            table.as_str()
        )
    }

    /// One chunk of [`ClusterTelemetryStore::enforce_node_quota`]'s delete.
    fn quota_chunk_sql(table: TelemetryTable) -> String {
        let table = table.as_str();
        format!(
            "DELETE FROM {table} WHERE id IN (
                 SELECT id FROM {table} WHERE node_id = ?1 AND id <= ?2
                 ORDER BY id ASC LIMIT ?3
             )"
        )
    }

    /// One chunk of [`ClusterTelemetryStore::forget_node`]'s delete.
    fn forget_chunk_sql(table: TelemetryTable) -> String {
        let table = table.as_str();
        format!(
            "DELETE FROM {table} WHERE id IN (
                 SELECT id FROM {table} WHERE node_id = ?1 LIMIT ?2
             )"
        )
    }

    /// Drop everything one node ever fanned in: every series and its
    /// ban snapshot. For a node that is no longer in the roster, or
    /// was revoked long enough ago that its last hours are no longer
    /// an incident to review (Epic 9 close, architecture review).
    ///
    /// Without this, a retired node's rows sat at up to twice the
    /// per-node quota for the life of the database, counting toward
    /// the storage watermark whose breach sheds EVERY node: a fleet
    /// that churns hardware slowly walked its own watermark down.
    ///
    /// Chunked like [`ClusterTelemetryStore::enforce_node_quota`], and
    /// for the same reason: ingest gets the lock back between chunks.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a delete failure.
    pub fn forget_node(&self, node_id: &str) -> Result<u64, String> {
        let mut removed = 0u64;
        for table in TelemetryTable::ALL {
            loop {
                let chunk = {
                    let conn = self.conn.lock();
                    conn.execute(
                        &Self::forget_chunk_sql(table),
                        rusqlite::params![
                            node_id,
                            i64::try_from(RETENTION_CHUNK).unwrap_or(i64::MAX)
                        ],
                    )
                    .map_err(|e| {
                        format!(
                            "failed to reclaim {} for a retired node: {e}",
                            table.as_str()
                        )
                    })?
                };
                if chunk == 0 {
                    break;
                }
                removed += chunk as u64;
            }
        }
        let conn = self.conn.lock();
        removed += conn
            .execute(
                "DELETE FROM fleet_bans WHERE node_id = ?1",
                rusqlite::params![node_id],
            )
            .map_err(|e| format!("failed to reclaim the bans of a retired node: {e}"))?
            as u64;
        Ok(removed)
    }

    /// Drop ban rows nobody has refreshed since `cutoff`.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a delete failure.
    pub fn prune_stale_bans(&self, cutoff: &str) -> Result<u64, String> {
        let conn = self.conn.lock();
        let removed = conn
            .execute(
                "DELETE FROM fleet_bans WHERE observed_at < ?1",
                rusqlite::params![cutoff],
            )
            .map_err(|e| format!("failed to prune stale fleet bans: {e}"))?;
        Ok(removed as u64)
    }

    /// Every node's live bans, as last reported (AC #10).
    ///
    /// A snapshot rather than a history: bans are in-memory state on
    /// each node, so this is what the fleet believed a moment ago and
    /// is lossy across a node restart by construction.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn query_bans(&self, node_id: Option<&str>) -> Result<Vec<FleetBanRow>, String> {
        let conn = self.conn.lock();
        // One shape with a bound filter rather than two statements:
        // an absent `node_id` matches every row instead of branching.
        let mut stmt = conn
            .prepare(
                "SELECT node_id, client_ip, remaining_s, reason, observed_at
                 FROM fleet_bans WHERE (?1 IS NULL OR node_id = ?1)
                 ORDER BY node_id, client_ip",
            )
            .map_err(|e| format!("failed to prepare the fleet ban query: {e}"))?;
        let rows = stmt
            .query_map(rusqlite::params![node_id], |row| {
                Ok(FleetBanRow {
                    node_id: row.get(0)?,
                    client_ip: row.get(1)?,
                    remaining_s: row.get::<_, i64>(2)? as u64,
                    reason: row.get(3)?,
                    observed_at: row.get(4)?,
                })
            })
            .map_err(|e| format!("failed to run the fleet ban query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("failed to read a fleet ban row: {e}"))?);
        }
        Ok(out)
    }

    /// One page of fanned-in access rows, newest first (AC #9).
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn query_access(&self, params: &FleetQuery) -> Result<Vec<FleetAccessRow>, String> {
        let (sql, binds) = Self::access_query_sql(params);
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("failed to prepare the fleet log query: {e}"))?;
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        let rows = stmt
            .query_map(refs.as_slice(), |row| {
                Ok(FleetAccessRow {
                    id: row.get(0)?,
                    node_id: row.get(1)?,
                    timestamp: row.get(2)?,
                    method: row.get(3)?,
                    path: row.get(4)?,
                    host: row.get(5)?,
                    status: row.get::<_, i64>(6)? as u32,
                    latency_ms: row.get::<_, i64>(7)? as u64,
                    backend: row.get(8)?,
                    error: row.get(9)?,
                    client_ip: row.get(10)?,
                    request_id: row.get(11)?,
                })
            })
            .map_err(|e| format!("failed to run the fleet log query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("failed to read a fleet log row: {e}"))?);
        }
        Ok(out)
    }

    /// The statement [`ClusterTelemetryStore::query_access`] runs, and
    /// its binds; separate for the reason `waf_query_sql` is.
    fn access_query_sql(params: &FleetQuery) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let (where_clause, binds) = params.build_where("host", params.status_filter());
        let sql = format!(
            "SELECT id, node_id, timestamp, method, path, host, status, latency_ms,
                    backend, error, client_ip, request_id
             FROM fleet_access_logs {where_clause}
             ORDER BY id DESC LIMIT {}",
            params.page()
        );
        (sql, binds)
    }

    /// One page of fanned-in WAF events, newest first (AC #9).
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn query_waf(&self, params: &FleetQuery) -> Result<Vec<FleetWafRow>, String> {
        let (sql, binds) = Self::waf_query_sql(params);
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("failed to prepare the fleet WAF query: {e}"))?;
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        let rows = stmt
            .query_map(refs.as_slice(), |row| {
                Ok(FleetWafRow {
                    id: row.get(0)?,
                    node_id: row.get(1)?,
                    rule_id: row.get::<_, i64>(2)? as u32,
                    description: row.get(3)?,
                    category: row.get(4)?,
                    severity: row.get::<_, i64>(5)? as u32,
                    matched_field: row.get(6)?,
                    matched_value: row.get(7)?,
                    timestamp: row.get(8)?,
                    client_ip: row.get(9)?,
                    route_hostname: row.get(10)?,
                    action: row.get(11)?,
                })
            })
            .map_err(|e| format!("failed to run the fleet WAF query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("failed to read a fleet WAF row: {e}"))?);
        }
        Ok(out)
    }

    /// The statement [`ClusterTelemetryStore::query_waf`] runs, and its
    /// binds. Separate so the query-plan tests inspect the exact SQL
    /// the read path issues rather than a copy that could drift from it.
    fn waf_query_sql(params: &FleetQuery) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let (where_clause, binds) = params.build_where("route_hostname", params.category_filter());
        let sql = format!(
            "SELECT id, node_id, rule_id, description, category, severity, matched_field,
                    matched_value, timestamp, client_ip, route_hostname, action
             FROM fleet_waf_events {where_clause}
             ORDER BY id DESC LIMIT {}",
            params.page()
        );
        (sql, binds)
    }

    /// One page of a node's fanned-in stream rows, newest first
    /// (Story 12.9 D-i).
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn query_stream(&self, params: &FleetStreamQuery) -> Result<Vec<FleetStreamRow>, String> {
        let (sql, binds) = Self::stream_query_sql(params);
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("failed to prepare the fleet stream query: {e}"))?;
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        let rows = stmt
            .query_map(refs.as_slice(), read_stream_row)
            .map_err(|e| format!("failed to run the fleet stream query: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("failed to read a fleet stream row: {e}"))
    }

    /// The statement [`ClusterTelemetryStore::query_stream`] runs, and
    /// its binds, separate so the plan test inspects the SQL the read
    /// path issues.
    fn stream_query_sql(params: &FleetStreamQuery) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let (where_clause, binds) = params.build_where();
        let sql = format!(
            "SELECT {STREAM_SELECT_COLUMNS} FROM fleet_stream_logs {where_clause}
             ORDER BY id DESC LIMIT {}",
            params.page()
        );
        (sql, binds)
    }

    /// How many rows one node holds in one table. Test and diagnostic
    /// use: it is the `COUNT(*)` the retention path deliberately
    /// avoids, so it must not be called on a request path.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn count_for_node(&self, table: TelemetryTable, node_id: &str) -> Result<u64, String> {
        let conn = self.conn.lock();
        let count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {} WHERE node_id = ?1", table.as_str()),
                rusqlite::params![node_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("failed to count telemetry rows: {e}"))?;
        Ok(count as u64)
    }
}

/// The insert of one fanned-in stream row, the node first and then the
/// wire row's fields in their tag order.
const STREAM_INSERT_SQL: &str = "INSERT INTO fleet_stream_logs (node_id, timestamp, entry, \
    stream_id, stream_name, protocol, listen_port, client_ip, client_port, proxied_from, \
    backend_id, backend_address, attempts, bytes_upload, bytes_download, datagrams_upload, \
    datagrams_download, duration_ms, connect_ms, tls_mode, sni, alpn, client_cert, \
    detected_protocol, end_reason, refusal_reason, suppressed) \
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
    ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)";

/// The columns a stream row is read with, in [`read_stream_row`]'s order.
const STREAM_SELECT_COLUMNS: &str = "id, node_id, timestamp, entry, stream_id, stream_name, \
    protocol, listen_port, client_ip, client_port, proxied_from, backend_id, backend_address, \
    attempts, bytes_upload, bytes_download, datagrams_upload, datagrams_download, duration_ms, \
    connect_ms, tls_mode, sni, alpn, client_cert, detected_protocol, end_reason, \
    refusal_reason, suppressed";

/// SQLite holds signed 64-bit integers; a counter past `i64::MAX` is
/// stored as the maximum rather than wrapping negative.
fn sql_int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn read_stream_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FleetStreamRow> {
    let unsigned = |index: usize| -> rusqlite::Result<u64> {
        Ok(u64::try_from(row.get::<_, i64>(index)?).unwrap_or(0))
    };
    let optional = |index: usize| -> rusqlite::Result<Option<u64>> {
        Ok(row
            .get::<_, Option<i64>>(index)?
            .map(|value| u64::try_from(value).unwrap_or(0)))
    };
    let narrow = |index: usize| -> rusqlite::Result<u32> {
        Ok(u32::try_from(row.get::<_, i64>(index)?).unwrap_or(0))
    };
    Ok(FleetStreamRow {
        id: row.get(0)?,
        node_id: row.get(1)?,
        row: lorica_cluster::TelemetryStreamRow {
            timestamp: row.get(2)?,
            entry: row.get(3)?,
            stream_id: row.get(4)?,
            stream_name: row.get(5)?,
            protocol: row.get(6)?,
            listen_port: narrow(7)?,
            client_ip: row.get(8)?,
            client_port: narrow(9)?,
            proxied_from: row.get(10)?,
            backend_id: row.get(11)?,
            backend_address: row.get(12)?,
            attempts: narrow(13)?,
            bytes_upload: unsigned(14)?,
            bytes_download: unsigned(15)?,
            datagrams_upload: optional(16)?,
            datagrams_download: optional(17)?,
            duration_ms: unsigned(18)?,
            connect_ms: optional(19)?,
            tls_mode: row.get(20)?,
            sni: row.get(21)?,
            alpn: row.get(22)?,
            client_cert: row.get(23)?,
            detected_protocol: row.get(24)?,
            end_reason: row.get(25)?,
            refusal_reason: row.get(26)?,
            suppressed: unsigned(27)?,
        },
    })
}

/// Which fan-in table a retention pass or a count addresses.
///
/// An enum rather than a string because both callers interpolate the
/// name into SQL: this makes it impossible for a caller-supplied
/// value to reach that interpolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryTable {
    /// `fleet_access_logs`.
    Access,
    /// `fleet_waf_events`.
    Waf,
    /// `fleet_stream_logs` (Story 12.9).
    Stream,
}

impl TelemetryTable {
    /// Every row table, for the passes that walk each one: the node
    /// list, the per-node quota and the reclaim of a retired node.
    pub const ALL: [TelemetryTable; 3] = [Self::Access, Self::Waf, Self::Stream];

    /// The table name, a compile-time constant of this module.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Access => "fleet_access_logs",
            Self::Waf => "fleet_waf_events",
            Self::Stream => "fleet_stream_logs",
        }
    }
}

/// A filter that only one of the two tables has.
struct OwnFilter {
    /// The condition, with one `?`.
    condition: &'static str,
    value: Box<dyn rusqlite::ToSql>,
    /// Whether an index of the table serves it in `id` order.
    indexed: bool,
}

impl FleetQuery {
    fn category_filter(&self) -> Option<OwnFilter> {
        self.category.clone().map(|category| OwnFilter {
            condition: "category = ?",
            value: Box::new(category),
            indexed: true,
        })
    }

    /// The second half of the indexed condition is what the partial
    /// indexes are declared with: SQLite takes one only for a query that
    /// carries its condition as written.
    fn status_filter(&self) -> Option<OwnFilter> {
        self.status_class.map(|class| OwnFilter {
            condition: if class == 2 {
                "status / 100 = ?"
            } else {
                "status / 100 = ? AND status / 100 <> 2"
            },
            value: Box::new(class),
            indexed: class != 2,
        })
    }

    /// Build the shared `WHERE` clause. `route_column` differs between
    /// the two tables and `own` exists on one of them only; everything
    /// else is identical, and every value is bound rather than
    /// interpolated. The column names come from this module, not from a
    /// request, which is why interpolating them is safe.
    fn build_where(
        &self,
        route_column: &str,
        own: Option<OwnFilter>,
    ) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let mut conditions: Vec<String> = Vec::new();
        let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(node_id) = &self.node_id {
            conditions.push("node_id = ?".to_string());
            binds.push(Box::new(node_id.clone()));
        }
        if let Some(route) = &self.route {
            conditions.push(format!("{route_column} LIKE ?"));
            binds.push(Box::new(format!("%{route}%")));
        }
        // With an indexed filter the time bounds are written `+timestamp`,
        // which keeps them as filters but out of index selection. Without
        // statistics the planner otherwise prefers `(node_id, timestamp)`
        // or `(timestamp)` for a node plus a time bound, then reads every
        // row of the window and sorts it for `id DESC`: on a rare category
        // or status that is the whole-quota walk under the ingest lock the
        // indexes of these filters exist to remove (backlog #70).
        let mut timestamp = "timestamp";
        if let Some(own) = own {
            conditions.push(own.condition.to_string());
            binds.push(own.value);
            if own.indexed {
                timestamp = "+timestamp";
            }
        }
        if let Some(from) = &self.from {
            conditions.push(format!("{timestamp} >= ?"));
            binds.push(Box::new(from.clone()));
        }
        if let Some(to) = &self.to {
            conditions.push(format!("{timestamp} <= ?"));
            binds.push(Box::new(to.clone()));
        }
        if let Some(before) = self.before_id {
            conditions.push("id < ?".to_string());
            binds.push(Box::new(before));
        }
        if conditions.is_empty() {
            (String::new(), binds)
        } else {
            (format!("WHERE {}", conditions.join(" AND ")), binds)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_cluster::{TelemetryAccessRow, TelemetryBan, TelemetryWafRow};

    fn store() -> (ClusterTelemetryStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("test setup: temp dir");
        let store = ClusterTelemetryStore::open(dir.path()).expect("test setup: store opens");
        (store, dir)
    }

    fn access_row(host: &str, ts: &str) -> TelemetryAccessRow {
        TelemetryAccessRow {
            timestamp: ts.to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            host: host.to_string(),
            status: 200,
            latency_ms: 3,
            backend: "app".to_string(),
            error: String::new(),
            client_ip: "192.0.2.10".to_string(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: "req-1".to_string(),
        }
    }

    fn waf_row(hostname: &str, ts: &str) -> TelemetryWafRow {
        TelemetryWafRow {
            rule_id: 942100,
            description: "SQL injection".to_string(),
            category: "sqli".to_string(),
            severity: 5,
            matched_field: "ARGS:id".to_string(),
            matched_value: "1 OR 1=1".to_string(),
            timestamp: ts.to_string(),
            client_ip: "192.0.2.11".to_string(),
            route_hostname: hostname.to_string(),
            action: "block".to_string(),
        }
    }

    #[test]
    fn a_row_keeps_a_bounded_text_and_loses_the_end_of_its_longest_fields() {
        let (store, _dir) = store();
        let mut access = access_row("a.example.com", "2026-09-09T10:00:00Z");
        access.path = "/".to_string() + &"\u{e9}".repeat(1_000_000);
        access.error = "e".repeat(1_000_000);
        let mut waf = waf_row("a.example.com", "2026-09-09T10:00:01Z");
        waf.matched_value = "v".repeat(1_000_000);
        let mut stream = stream_row("s-1", "2026-09-09T10:00:02Z");
        stream.client_cert = Some("c".repeat(1_000_000));
        stream.detected_protocol = None;
        store
            .ingest("node-a", &[access], &[waf], &[stream])
            .expect("ingest");

        let stored = store.query_access(&FleetQuery::default()).expect("query");
        assert_eq!(stored[0].host, "a.example.com");
        assert_eq!(stored[0].request_id, "req-1");
        assert!(stored[0].path.starts_with("/\u{e9}"));
        let conn = store.conn.lock();
        for (table, text) in [
            (
                "fleet_access_logs",
                "timestamp || method || path || host || backend || error || client_ip \
                 || xff_proxy_ip || source || request_id",
            ),
            (
                "fleet_waf_events",
                "description || category || matched_field || matched_value || timestamp \
                 || client_ip || route_hostname || action",
            ),
            (
                "fleet_stream_logs",
                "timestamp || entry || stream_id || stream_name || protocol || client_ip \
                 || proxied_from || backend_id || backend_address || tls_mode || sni || alpn \
                 || end_reason || refusal_reason || client_cert",
            ),
        ] {
            let bytes: i64 = conn
                .query_row(
                    &format!("SELECT length(CAST({text} AS BLOB)) FROM {table}"),
                    [],
                    |row| row.get(0),
                )
                .expect("measure");
            assert!(
                (ROW_TEXT_MAX as i64 - 8..=ROW_TEXT_MAX as i64).contains(&bytes),
                "{table}: {bytes}"
            );
        }
    }

    /// The watermark reads this: counting the file, it stayed shut after
    /// retention had made room, until somebody replaced the database.
    #[test]
    fn deleted_rows_give_their_room_back_to_the_watermark() {
        let (store, _dir) = store();
        let empty = store.used_bytes();
        let mut row = access_row("a.example.com", "2026-09-09T10:00:00Z");
        row.path = "p".repeat(ROW_TEXT_MAX);
        store
            .ingest("node-a", &vec![row; 500], &[], &[])
            .expect("ingest");
        let full = store.used_bytes();
        assert!(full > empty + (500 * ROW_TEXT_MAX) as u64, "{empty} {full}");
        store.forget_node("node-a").expect("forget");
        assert!(
            store.used_bytes() < empty + 100_000,
            "{}",
            store.used_bytes()
        );
    }

    #[test]
    fn every_stored_row_carries_the_node_the_caller_named() {
        let (store, _dir) = store();
        store
            .ingest(
                "node-a",
                &[access_row("a.example.com", "2026-09-09T10:00:00Z")],
                &[waf_row("a.example.com", "2026-09-09T10:00:01Z")],
                &[],
            )
            .expect("ingest");
        store
            .ingest(
                "node-b",
                &[access_row("b.example.com", "2026-09-09T10:00:02Z")],
                &[],
                &[],
            )
            .expect("ingest");

        let all = store.query_access(&FleetQuery::default()).expect("query");
        assert_eq!(all.len(), 2);
        // The identity is the caller's, never the payload's: nothing
        // in `TelemetryAccessRow` names a node at all.
        assert_eq!(all[0].node_id, "node-b");
        assert_eq!(all[1].node_id, "node-a");

        let scoped = store
            .query_access(&FleetQuery {
                node_id: Some("node-a".to_string()),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].host, "a.example.com");
    }

    #[test]
    fn a_noisy_node_cannot_evict_a_quiet_one() {
        // The whole reason retention is per node (AC #3): with a
        // global cap, this test's node-b rows would be gone.
        let (store, _dir) = store();
        for i in 0..300 {
            store
                .ingest(
                    "node-noisy",
                    &[access_row(
                        "noisy.example.com",
                        &format!("2026-09-09T10:{i:02}:00Z"),
                    )],
                    &[],
                    &[],
                )
                .expect("ingest");
        }
        store
            .ingest(
                "node-quiet",
                &[access_row("quiet.example.com", "2026-09-09T11:00:00Z")],
                &[],
                &[],
            )
            .expect("ingest");

        let removed = store
            .enforce_node_quota(TelemetryTable::Access, "node-noisy", 100)
            .expect("prune");
        assert!(removed > 0, "the noisy node is over its own quota");
        assert_eq!(
            store
                .count_for_node(TelemetryTable::Access, "node-quiet")
                .expect("count"),
            1,
            "the quiet node keeps every row it sent"
        );
        assert!(
            store
                .count_for_node(TelemetryTable::Access, "node-noisy")
                .expect("count")
                <= 100,
            "the noisy node is brought back to its quota"
        );
    }

    #[test]
    fn interleaved_nodes_do_not_inflate_each_other_s_quota() {
        // The test that was missing, and the reason the shared-id
        // MIN/MAX estimate survived review: the original fixture
        // wrote all of one node's rows before any of the other's, so
        // ids never interleaved and the estimate happened to be
        // right. Interleave them and the estimate overstates each
        // node's count by roughly the number of nodes, which pruned a
        // node that was inside its quota.
        let (store, _dir) = store();
        for i in 0..120 {
            for node in ["node-a", "node-b", "node-c"] {
                store
                    .ingest(
                        node,
                        &[access_row(
                            "x.example.com",
                            &format!("2026-09-09T10:00:{i:02}Z"),
                        )],
                        &[],
                        &[],
                    )
                    .expect("ingest");
            }
        }
        // Every node holds 120 rows, inside a quota of 200. Nothing
        // may be pruned: with the old estimate each node's id span
        // was ~360, so all three looked 160 rows over budget.
        for node in ["node-a", "node-b", "node-c"] {
            assert_eq!(
                store
                    .enforce_node_quota(TelemetryTable::Access, node, 200)
                    .expect("prune"),
                0,
                "{node} is inside its quota and must keep every row"
            );
            assert_eq!(
                store
                    .count_for_node(TelemetryTable::Access, node)
                    .expect("count"),
                120
            );
        }

        // Now cut one node to 50 and check the cut is exact and does
        // not touch its neighbours.
        store
            .enforce_node_quota(TelemetryTable::Access, "node-b", 50)
            .expect("prune");
        assert_eq!(
            store
                .count_for_node(TelemetryTable::Access, "node-b")
                .expect("count"),
            50,
            "the cut is exact, not an estimate"
        );
        for node in ["node-a", "node-c"] {
            assert_eq!(
                store
                    .count_for_node(TelemetryTable::Access, node)
                    .expect("count"),
                120,
                "{node} was not touched by its neighbour's retention"
            );
        }
    }

    #[test]
    fn a_ban_snapshot_is_readable_back_per_node_and_fleet_wide() {
        let (store, _dir) = store();
        let ban = |ip: &str| TelemetryBan {
            client_ip: ip.to_string(),
            remaining_s: 60,
            reason: "waf_flood".to_string(),
        };
        store
            .replace_ban_snapshot("node-a", &[ban("192.0.2.10")])
            .expect("snapshot");
        store
            .replace_ban_snapshot("node-b", &[ban("192.0.2.11")])
            .expect("snapshot");

        let all = store.query_bans(None).expect("read");
        assert_eq!(all.len(), 2);
        let scoped = store.query_bans(Some("node-a")).expect("read");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].node_id, "node-a");
        assert_eq!(scoped[0].client_ip, "192.0.2.10");
        assert_eq!(scoped[0].reason, "waf_flood");
    }

    #[test]
    fn a_quota_pass_on_an_empty_node_is_a_no_op() {
        let (store, _dir) = store();
        assert_eq!(
            store
                .enforce_node_quota(TelemetryTable::Access, "node-never-seen", 100)
                .expect("prune"),
            0
        );
    }

    #[test]
    fn a_ban_snapshot_replaces_what_the_node_last_reported() {
        let (store, _dir) = store();
        let ban = |ip: &str| TelemetryBan {
            client_ip: ip.to_string(),
            remaining_s: 60,
            reason: "waf_flood".to_string(),
        };
        store
            .replace_ban_snapshot("node-a", &[ban("192.0.2.10"), ban("192.0.2.11")])
            .expect("snapshot");
        // The second snapshot no longer names .11: that ban lapsed,
        // and the fleet view must stop showing it.
        store
            .replace_ban_snapshot("node-a", &[ban("192.0.2.10")])
            .expect("snapshot");

        let conn = store.conn.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM fleet_bans WHERE node_id = 'node-a'",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(count, 1, "a lapsed ban does not linger in the fleet view");
    }

    #[test]
    fn a_page_walks_backwards_by_cursor_without_counting_anything() {
        let (store, _dir) = store();
        for i in 0..10 {
            store
                .ingest(
                    "node-a",
                    &[access_row(
                        "a.example.com",
                        &format!("2026-09-09T10:{i:02}:00Z"),
                    )],
                    &[],
                    &[],
                )
                .expect("ingest");
        }
        let first = store
            .query_access(&FleetQuery {
                limit: 4,
                ..Default::default()
            })
            .expect("query");
        assert_eq!(first.len(), 4);
        let second = store
            .query_access(&FleetQuery {
                limit: 4,
                before_id: Some(first.last().expect("row").id),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(second.len(), 4);
        assert!(
            second[0].id < first[3].id,
            "the cursor walks strictly backwards, so no row is served twice"
        );
    }

    #[test]
    fn the_time_and_route_filters_bind_their_values() {
        let (store, _dir) = store();
        store
            .ingest(
                "node-a",
                &[
                    access_row("shop.example.com", "2026-09-09T09:00:00Z"),
                    access_row("api.example.com", "2026-09-09T11:00:00Z"),
                ],
                &[],
                &[],
            )
            .expect("ingest");

        let windowed = store
            .query_access(&FleetQuery {
                from: Some("2026-09-09T10:00:00Z".to_string()),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(windowed.len(), 1);
        assert_eq!(windowed[0].host, "api.example.com");

        // A quote in the filter must reach the driver as a bound
        // value, not as SQL.
        let hostile = store
            .query_access(&FleetQuery {
                route: Some("' OR 1=1 --".to_string()),
                ..Default::default()
            })
            .expect("a hostile filter is a filter, not an error");
        assert!(hostile.is_empty());
    }

    #[test]
    fn waf_events_filter_on_their_own_route_column() {
        let (store, _dir) = store();
        store
            .ingest(
                "node-a",
                &[],
                &[
                    waf_row("shop.example.com", "2026-09-09T10:00:00Z"),
                    waf_row("api.example.com", "2026-09-09T10:00:01Z"),
                ],
                &[],
            )
            .expect("ingest");
        let scoped = store
            .query_waf(&FleetQuery {
                route: Some("shop".to_string()),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].route_hostname, "shop.example.com");
        assert_eq!(scoped[0].node_id, "node-a");
    }

    #[test]
    fn the_category_filter_reaches_the_waf_table_and_nothing_else() {
        let (store, _dir) = store();
        let mut xss = waf_row("shop.example.com", "2026-09-09T10:00:02Z");
        xss.category = "xss".to_string();
        store
            .ingest(
                "node-a",
                &[access_row("shop.example.com", "2026-09-09T10:00:00Z")],
                &[waf_row("shop.example.com", "2026-09-09T10:00:01Z"), xss],
                &[],
            )
            .expect("ingest");

        let sqli = store
            .query_waf(&FleetQuery {
                category: Some("sqli".to_string()),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(sqli.len(), 1);
        assert_eq!(sqli[0].category, "sqli");

        // The access table has no `category` column, so setting the
        // filter must be ignored there rather than producing SQL that
        // names a column the table does not have.
        let access = store
            .query_access(&FleetQuery {
                category: Some("sqli".to_string()),
                ..Default::default()
            })
            .expect("the access query ignores a WAF-only filter");
        assert_eq!(access.len(), 1);
    }

    #[test]
    fn a_hostile_category_is_bound_not_interpolated() {
        let (store, _dir) = store();
        store
            .ingest(
                "node-a",
                &[],
                &[waf_row("shop.example.com", "2026-09-09T10:00:00Z")],
                &[],
            )
            .expect("ingest");
        let hostile = store
            .query_waf(&FleetQuery {
                category: Some("' OR 1=1 --".to_string()),
                ..Default::default()
            })
            .expect("a hostile filter is a filter, not an error");
        assert!(hostile.is_empty());
    }

    #[test]
    fn nodes_with_rows_reports_both_tables() {
        let (store, _dir) = store();
        store
            .ingest("node-a", &[access_row("a.example.com", "t")], &[], &[])
            .expect("ingest");
        store
            .ingest("node-b", &[], &[waf_row("b.example.com", "t")], &[])
            .expect("ingest");
        assert_eq!(
            store.nodes_with_rows().expect("list"),
            vec!["node-a".to_string(), "node-b".to_string()]
        );
    }

    /// The `EXPLAIN QUERY PLAN` detail lines for the statement
    /// [`ClusterTelemetryStore::query_waf`] runs with `params`.
    fn waf_plan(store: &ClusterTelemetryStore, params: &FleetQuery) -> String {
        let (sql, binds) = ClusterTelemetryStore::waf_query_sql(params);
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        plan_of(store, &sql, refs.as_slice())
    }

    /// The `EXPLAIN QUERY PLAN` detail lines for `sql`, joined.
    fn plan_of(store: &ClusterTelemetryStore, sql: &str, binds: &[&dyn rusqlite::ToSql]) -> String {
        let conn = store.conn.lock();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("the statement plans");
        let details = stmt
            .query_map(binds, |row| row.get::<_, String>(3))
            .expect("the plan runs");
        details
            .map(|d| d.expect("a plan row"))
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// Every statement shape `query_waf` can issue: each filter of
    /// [`FleetQuery`] present and absent, in every combination.
    fn every_waf_shape() -> Vec<FleetQuery> {
        // Exhaustive on purpose: a filter added to `FleetQuery` fails
        // to compile here until it is given a place in the loops below.
        let FleetQuery {
            node_id: _,
            route: _,
            from: _,
            to: _,
            category: _,
            // Not on the WAF table: `every_status_shape` adds it.
            status_class: _,
            before_id: _,
            limit: _,
        } = FleetQuery::default();
        let window = [
            (None, None),
            (Some("2026-09-09T00:00:00Z"), None),
            (None, Some("2026-09-10T00:00:00Z")),
            (Some("2026-09-09T00:00:00Z"), Some("2026-09-10T00:00:00Z")),
        ];
        let mut shapes = Vec::new();
        for node_id in [None, Some("node-1")] {
            for category in [None, Some(RARE_CATEGORY)] {
                for route in [None, Some("shop")] {
                    for (from, to) in window {
                        for before_id in [None, Some(300)] {
                            shapes.push(FleetQuery {
                                node_id: node_id.map(str::to_string),
                                route: route.map(str::to_string),
                                from: from.map(str::to_string),
                                to: to.map(str::to_string),
                                category: category.map(str::to_string),
                                status_class: None,
                                before_id,
                                limit: 0,
                            });
                        }
                    }
                }
            }
        }
        shapes
    }

    /// The access table's statement shapes that filter on `class`.
    fn every_status_shape(class: u8) -> impl Iterator<Item = FleetQuery> {
        every_waf_shape()
            .into_iter()
            .filter(|q| q.category.is_none())
            .map(move |q| FleetQuery {
                status_class: Some(class),
                ..q
            })
    }

    fn access_plan(store: &ClusterTelemetryStore, params: &FleetQuery) -> String {
        let (sql, binds) = ClusterTelemetryStore::access_query_sql(params);
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        plan_of(store, &sql, refs.as_slice())
    }

    /// Rows of three nodes, one in fifty a 502.
    fn seed_access_fleet(store: &ClusterTelemetryStore) {
        for node in ["node-0", "node-1", "node-2"] {
            let rows: Vec<_> = (0..200)
                .map(|i| TelemetryAccessRow {
                    status: if i % 50 == 0 { 502 } else { 200 },
                    ..access_row("shop.example.com", "2026-09-09T10:00:00Z")
                })
                .collect();
            store.ingest(node, &rows, &[], &[]).expect("ingest");
        }
    }

    #[test]
    fn the_status_filter_keeps_one_class_and_leaves_the_waf_table_alone() {
        let (store, _dir) = store();
        let rows = [200, 204, 404, 502].map(|status| TelemetryAccessRow {
            status,
            ..access_row("shop.example.com", "2026-09-09T10:00:00Z")
        });
        let event = waf_row("shop.example.com", "2026-09-09T10:00:01Z");
        store
            .ingest("node-a", &rows, &[event], &[])
            .expect("ingest");
        let of_class = |class: u8| {
            let query = FleetQuery {
                status_class: Some(class),
                ..Default::default()
            };
            assert_eq!(store.query_waf(&query).expect("query").len(), 1);
            let rows = store.query_access(&query).expect("query");
            rows.iter().map(|r| r.status).collect::<Vec<_>>()
        };
        assert_eq!(of_class(2), [204, 200]);
        assert_eq!(of_class(4), [404]);
        assert_eq!(of_class(5), [502]);
        assert!(of_class(3).is_empty());
    }

    #[test]
    fn a_rare_status_rides_an_index_in_every_shape() {
        let (store, _dir) = store();
        seed_access_fleet(&store);
        for query in every_status_shape(5) {
            let plan = access_plan(&store, &query);
            let expected = if query.node_id.is_some() {
                "USING INDEX idx_fleet_access_status ("
            } else {
                "USING INDEX idx_fleet_access_status_fleet ("
            };
            assert!(plan.contains(expected), "{query:?}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{query:?}: {plan}");
        }
    }

    #[test]
    fn the_status_indexes_change_no_other_plan() {
        let (baseline, _baseline_dir) = store();
        let (store, _dir) = store();
        baseline
            .conn
            .lock()
            .execute_batch(
                "DROP INDEX idx_fleet_access_status;
                 DROP INDEX idx_fleet_access_status_fleet;",
            )
            .expect("test setup: drop the status indexes");
        seed_access_fleet(&store);
        seed_access_fleet(&baseline);
        let unfiltered = every_waf_shape()
            .into_iter()
            .filter(|q| q.category.is_none());
        for query in unfiltered.chain(every_status_shape(2)) {
            let plan = access_plan(&store, &query);
            assert_eq!(plan, access_plan(&baseline, &query), "{query:?}");
        }
    }

    const DOMINANT_CATEGORY: &str = "sqli";
    const RARE_CATEGORY: &str = "ssrf";
    const ABSENT_CATEGORY: &str = "never-seen";

    /// 0.1% rare, the rest split 70/20/10 between a dominant category
    /// and two common ones: the shape of a WAF log where one rule
    /// family fires on every scanner and another almost never.
    fn waf_category_for(i: usize) -> &'static str {
        if i % 1000 == 999 {
            RARE_CATEGORY
        } else {
            match i % 10 {
                0..=6 => DOMINANT_CATEGORY,
                7 | 8 => "xss",
                _ => "lfi",
            }
        }
    }

    /// Seed `per_node` WAF rows for each of `nodes` nodes, interleaved
    /// row by row the way concurrent pushes interleave the shared id.
    fn seed_waf_fleet(store: &ClusterTelemetryStore, nodes: usize, per_node: usize) {
        let mut conn = store.conn.lock();
        let tx = conn.transaction().expect("test setup: transaction");
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO fleet_waf_events
                        (node_id, rule_id, description, category, severity, matched_field,
                         matched_value, timestamp, client_ip, route_hostname, action)
                     VALUES (?1, 942100, 'rule', ?2, 5, 'ARGS:id', '1 OR 1=1',
                             '2026-09-09T10:00:00Z', '192.0.2.11', 'shop.example.com', 'block')",
                )
                .expect("test setup: prepare");
            for i in 0..per_node {
                for n in 0..nodes {
                    stmt.execute(rusqlite::params![format!("node-{n}"), waf_category_for(i)])
                        .expect("test setup: seed a WAF row");
                }
            }
        }
        tx.commit().expect("test setup: commit");
    }

    /// Put the file back in its pre-#70 shape, as a database written by
    /// an earlier release would be.
    fn drop_category_indexes(store: &ClusterTelemetryStore) {
        store
            .conn
            .lock()
            .execute_batch(
                "DROP INDEX idx_fleet_waf_category;
                 DROP INDEX idx_fleet_waf_category_fleet;",
            )
            .expect("test setup: drop the category indexes");
    }

    #[test]
    fn the_category_filter_rides_an_index_in_every_shape() {
        // A plan assertion rather than a timing one: on a small table a
        // scan is as fast as a seek, and what regresses silently is the
        // plan. Without these indexes a rare category walked the whole
        // node quota, or the whole table, under the ingest lock. The
        // time window matters most: it makes the timestamp indexes
        // candidates too, and those cannot deliver id DESC unsorted.
        let (store, _dir) = store();
        seed_waf_fleet(&store, 3, 200);
        for query in every_waf_shape()
            .into_iter()
            .filter(|q| q.category.is_some())
        {
            let plan = waf_plan(&store, &query);
            let expected = if query.node_id.is_some() {
                "USING INDEX idx_fleet_waf_category ("
            } else {
                "USING INDEX idx_fleet_waf_category_fleet ("
            };
            assert!(plan.contains(expected), "{query:?}: {plan}");
            assert!(
                !plan.contains("TEMP B-TREE"),
                "the index must also deliver id DESC without a sort: {query:?}: {plan}"
            );
        }
    }

    #[test]
    fn the_category_indexes_change_no_plan_that_does_not_filter_on_category() {
        // `idx_fleet_waf_category` leads with node_id like
        // `idx_fleet_waf_node_id` does, so the planner could take it for
        // a node-scoped read it cannot order. Every shape without a
        // category must plan exactly as it did before the indexes.
        let (baseline, _baseline_dir) = store();
        let (store, _dir) = store();
        drop_category_indexes(&baseline);
        seed_waf_fleet(&store, 3, 200);
        seed_waf_fleet(&baseline, 3, 200);
        for query in every_waf_shape()
            .into_iter()
            .filter(|q| q.category.is_none())
        {
            let plan = waf_plan(&store, &query);
            assert_eq!(plan, waf_plan(&baseline, &query), "{query:?}");
            assert!(
                !plan.contains("idx_fleet_waf_category"),
                "{query:?}: {plan}"
            );
        }
        let page = waf_plan(
            &store,
            &FleetQuery {
                node_id: Some("node-1".to_string()),
                ..Default::default()
            },
        );
        assert!(
            page.contains("USING INDEX idx_fleet_waf_node_id (") && !page.contains("TEMP B-TREE"),
            "a node's page walks (node_id, id) backwards: {page}"
        );
    }

    #[test]
    fn the_retention_statements_stay_on_the_node_id_index() {
        let (store, _dir) = store();
        seed_waf_fleet(&store, 3, 200);
        let node: &dyn rusqlite::ToSql = &"node-1";
        let cut = plan_of(
            &store,
            &ClusterTelemetryStore::quota_cut_sql(TelemetryTable::Waf),
            &[node, &100i64],
        );
        let chunk = plan_of(
            &store,
            &ClusterTelemetryStore::quota_chunk_sql(TelemetryTable::Waf),
            &[node, &300i64, &100i64],
        );
        let forget = plan_of(
            &store,
            &ClusterTelemetryStore::forget_chunk_sql(TelemetryTable::Waf),
            &[node, &100i64],
        );
        for (name, plan) in [("quota cut", &cut), ("quota chunk", &chunk)] {
            assert!(
                plan.contains("idx_fleet_waf_node_id (") && !plan.contains("TEMP B-TREE"),
                "the {name} walks (node_id, id) in order: {plan}"
            );
        }
        assert!(
            !forget.contains("SCAN fleet_waf_events"),
            "reclaiming a node seeks its rows: {forget}"
        );
    }

    #[test]
    fn an_existing_database_gains_the_category_indexes_on_open() {
        let (store, dir) = store();
        drop_category_indexes(&store);
        drop(store);
        let store = ClusterTelemetryStore::open(dir.path()).expect("reopen");
        let query = FleetQuery {
            category: Some(RARE_CATEGORY.to_string()),
            ..Default::default()
        };
        assert!(waf_plan(&store, &query).contains("idx_fleet_waf_category_fleet"));
        // And a second open over a file that has them is a no-op.
        drop(store);
        ClusterTelemetryStore::open(dir.path()).expect("an idempotent reopen");
    }

    /// Backlog #70 measurement: plan and wall time of the category
    /// filter on a fleet at its per-node row cap. Prints, asserts
    /// nothing; the guard is the plan test below.
    #[test]
    #[ignore = "measurement (backlog #70): seeds five nodes at the per-node row cap"]
    fn measure_waf_category_filter_at_the_row_cap() {
        const NODES: usize = 5;
        let per_node = DEFAULT_ROWS_PER_NODE as usize;
        let dir = tempfile::tempdir().expect("test setup: temp dir");
        {
            let store = ClusterTelemetryStore::open(dir.path()).expect("test setup: open");
            drop_category_indexes(&store);
            let started = std::time::Instant::now();
            seed_waf_fleet(&store, NODES, per_node);
            eprintln!(
                "[#70] seeded {} rows in {:?}",
                NODES * per_node,
                started.elapsed()
            );
        }
        {
            // The write-side price of the category indexes.
            let (indexed, _indexed_dir) = store();
            let started = std::time::Instant::now();
            seed_waf_fleet(&indexed, NODES, per_node);
            eprintln!(
                "[#70] seeded {} rows with the category indexes in {:?}",
                NODES * per_node,
                started.elapsed()
            );
        }
        // Reopening is what an upgraded control plane does: any index
        // the schema gained since the file was written is built here.
        let started = std::time::Instant::now();
        let store = ClusterTelemetryStore::open(dir.path()).expect("reopen");
        eprintln!("[#70] reopen (schema migration) {:?}", started.elapsed());

        for (scope, node) in [("fleet-wide", None), ("one node", Some("node-2"))] {
            for category in [DOMINANT_CATEGORY, RARE_CATEGORY, ABSENT_CATEGORY] {
                let query = FleetQuery {
                    node_id: node.map(str::to_string),
                    category: Some(category.to_string()),
                    ..Default::default()
                };
                let plan = waf_plan(&store, &query);
                let mut times = Vec::new();
                let mut rows = 0;
                for _ in 0..5 {
                    let started = std::time::Instant::now();
                    rows = store.query_waf(&query).expect("query").len();
                    times.push(started.elapsed());
                }
                times.sort();
                eprintln!(
                    "[#70] {scope:<10} category={category:<10} rows={rows:<3} median={:?} max={:?} plan: {plan}",
                    times[2], times[4]
                );
            }
        }
    }

    /// A stream row of `stream_id` that ended at `ts`.
    fn stream_row(stream_id: &str, ts: &str) -> lorica_cluster::TelemetryStreamRow {
        lorica_cluster::TelemetryStreamRow {
            timestamp: ts.to_string(),
            entry: "ended".to_string(),
            stream_id: stream_id.to_string(),
            stream_name: "postgres".to_string(),
            protocol: "tcp".to_string(),
            client_ip: "192.0.2.10".to_string(),
            end_reason: "client_close".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn a_stream_row_reads_back_as_it_was_pushed_under_the_session_s_node() {
        let (store, _dir) = store();
        let pushed = lorica_cluster::TelemetryStreamRow {
            protocol: "udp".to_string(),
            listen_port: 5353,
            client_port: 40_000,
            proxied_from: "192.0.2.1:51000".to_string(),
            backend_id: "backend-1".to_string(),
            backend_address: "10.0.0.10:53".to_string(),
            attempts: 2,
            bytes_upload: u64::MAX,
            bytes_download: 2_000,
            datagrams_upload: Some(3),
            datagrams_download: Some(0),
            duration_ms: 1_500,
            connect_ms: None,
            tls_mode: "none".to_string(),
            sni: "db.example.com".to_string(),
            alpn: "h2".to_string(),
            client_cert: Some("verified".to_string()),
            detected_protocol: None,
            end_reason: "refused".to_string(),
            refusal_reason: "source_denied".to_string(),
            suppressed: 7,
            ..stream_row("stream-1", "2026-11-18T10:00:00.000Z")
        };
        let outcome = store
            .ingest("node-a", &[], &[], std::slice::from_ref(&pushed))
            .expect("ingest");
        assert_eq!(outcome.stream, 1);
        let rows = store
            .query_stream(&FleetStreamQuery {
                node_id: "node-a".to_string(),
                ..Default::default()
            })
            .expect("query");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].node_id, "node-a");
        let expected = lorica_cluster::TelemetryStreamRow {
            // SQLite holds signed integers: the counter saturates.
            bytes_upload: i64::MAX as u64,
            ..pushed
        };
        assert_eq!(rows[0].row, expected, "every column round-trips");
    }

    #[test]
    fn a_node_s_stream_page_is_its_own_newest_first_and_filtered() {
        let (store, _dir) = store();
        let mut refused = stream_row("stream-2", "2026-11-18T10:00:03.000Z");
        refused.end_reason = "refused".to_string();
        refused.refusal_reason = "rate_limited".to_string();
        refused.client_ip = "198.51.100.7".to_string();
        store
            .ingest(
                "node-a",
                &[],
                &[],
                &[
                    stream_row("stream-1", "2026-11-18T10:00:01.000Z"),
                    stream_row("stream-1", "2026-11-18T10:00:02.000Z"),
                    refused,
                ],
            )
            .expect("ingest");
        store
            .ingest(
                "node-b",
                &[],
                &[],
                &[stream_row("stream-1", "2026-11-18T10:00:04.000Z")],
            )
            .expect("ingest");
        let page = |query: FleetStreamQuery| {
            store
                .query_stream(&FleetStreamQuery {
                    node_id: "node-a".to_string(),
                    ..query
                })
                .expect("query")
                .into_iter()
                .map(|r| r.row.timestamp)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            page(FleetStreamQuery::default()),
            vec![
                "2026-11-18T10:00:03.000Z",
                "2026-11-18T10:00:02.000Z",
                "2026-11-18T10:00:01.000Z"
            ],
            "newest first, and node-b's row is not node-a's"
        );
        assert_eq!(
            page(FleetStreamQuery {
                stream_id: Some("stream-1".to_string()),
                from: Some("2026-11-18T10:00:02.000Z".to_string()),
                ..Default::default()
            }),
            vec!["2026-11-18T10:00:02.000Z"]
        );
        assert_eq!(
            page(FleetStreamQuery {
                end_reason: Some("refused".to_string()),
                refusal_reason: Some("rate_limited".to_string()),
                client_ip: Some("198.51.".to_string()),
                ..Default::default()
            }),
            vec!["2026-11-18T10:00:03.000Z"]
        );
        // The prefix is literal: `_` is no wildcard and a quote is a value.
        for hostile in ["192_0", "' OR 1=1 --", "%"] {
            assert!(
                page(FleetStreamQuery {
                    client_ip: Some(hostile.to_string()),
                    ..Default::default()
                })
                .is_empty(),
                "{hostile}"
            );
        }
        let first = store
            .query_stream(&FleetStreamQuery {
                node_id: "node-a".to_string(),
                limit: 2,
                ..Default::default()
            })
            .expect("query");
        assert_eq!(first.len(), 2);
        let rest = page(FleetStreamQuery {
            before_id: Some(first[1].id),
            ..Default::default()
        });
        assert_eq!(
            rest,
            vec!["2026-11-18T10:00:01.000Z"],
            "the cursor walks back"
        );
        let newer = page(FleetStreamQuery {
            after_id: Some(first[1].id),
            ..Default::default()
        });
        assert_eq!(newer, vec!["2026-11-18T10:00:03.000Z"]);
    }

    #[test]
    fn stream_rows_follow_the_per_node_quota_and_the_reclaim_of_a_retired_node() {
        let (store, _dir) = store();
        let rows: Vec<_> = (0..30)
            .map(|i| stream_row("stream-1", &format!("2026-11-18T10:00:{i:02}.000Z")))
            .collect();
        store.ingest("node-a", &[], &[], &rows).expect("ingest");
        store
            .ingest("node-b", &[], &[], &rows[..2])
            .expect("ingest");
        assert_eq!(
            store.nodes_with_rows().expect("list"),
            vec!["node-a".to_string(), "node-b".to_string()],
            "a node with stream rows only is a node with rows"
        );
        assert_eq!(
            store
                .enforce_node_quota(TelemetryTable::Stream, "node-a", 10)
                .expect("prune"),
            20
        );
        assert_eq!(
            store
                .count_for_node(TelemetryTable::Stream, "node-a")
                .expect("count"),
            10
        );
        assert_eq!(
            store
                .count_for_node(TelemetryTable::Stream, "node-b")
                .expect("count"),
            2,
            "a neighbour's retention does not touch this node"
        );
        assert_eq!(store.forget_node("node-b").expect("forget"), 2);
        assert_eq!(
            store.nodes_with_rows().expect("list"),
            vec!["node-a".to_string()]
        );
    }

    #[test]
    fn the_stream_page_and_its_retention_ride_the_node_index() {
        let (store, _dir) = store();
        let rows: Vec<_> = (0..200)
            .map(|i| stream_row(&format!("stream-{}", i % 4), "2026-11-18T10:00:00.000Z"))
            .collect();
        for node in ["node-0", "node-1", "node-2"] {
            store.ingest(node, &[], &[], &rows).expect("ingest");
        }
        let (sql, binds) = ClusterTelemetryStore::stream_query_sql(&FleetStreamQuery {
            node_id: "node-1".to_string(),
            ..Default::default()
        });
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b.as_ref()).collect();
        let page = plan_of(&store, &sql, refs.as_slice());
        assert!(
            page.contains("idx_fleet_stream_node_id (") && !page.contains("TEMP B-TREE"),
            "a node's page walks (node_id, id) backwards: {page}"
        );
        let node: &dyn rusqlite::ToSql = &"node-1";
        let cut = plan_of(
            &store,
            &ClusterTelemetryStore::quota_cut_sql(TelemetryTable::Stream),
            &[node, &100i64],
        );
        assert!(
            cut.contains("idx_fleet_stream_node_id (") && !cut.contains("TEMP B-TREE"),
            "the quota cut walks (node_id, id): {cut}"
        );
    }
}
