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

//! `traffic-history.db`: rows of counts by span, start, node and route.
//!
//! Every process that runs the proxy writes to the file, each write
//! adding to what is there, so no process owns a row. The control plane
//! also stores its followers' rows, which replace what it held.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lorica_cluster::TelemetryTrafficRow;
use parking_lot::Mutex;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, TransactionBehavior};

use super::{Counts, COLUMNS, COLUMN_NAMES};

/// The `node_id` of the rows this node recorded itself. No enrolled node
/// can hold it: a node id is a UUID.
pub const LOCAL_NODE: &str = "local";

/// The route id of the row that says a node was recording.
const PRESENCE: &str = "";

/// The most bytes a route id may take: a UUID, with room to spare.
const ROUTE_ID_MAX: usize = 64;

/// How far ahead of this node's clock a follower's row may start. A day:
/// a clock set wrong by hours, or to local time, still gets its figures
/// here, at the times it gave them.
const CLOCK_SKEW_S: i64 = DAY;

/// The largest count kept from a follower. Past any traffic one route
/// can carry in an hour, and small enough that adding rows stays exact.
const FANNED_IN_COUNT_MAX: u64 = 1 << 50;

/// How long a row's span is, and how long rows of it are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    /// The span, in seconds.
    pub(crate) seconds: i64,
    /// The retention, in seconds.
    pub(crate) kept: i64,
}

const DAY: i64 = 24 * 3600;

/// The spans every flush writes, shortest first.
pub(crate) const SPANS: [Span; 3] = [
    Span {
        seconds: 60,
        kept: 3 * DAY,
    },
    Span {
        seconds: 900,
        kept: 60 * DAY,
    },
    Span {
        seconds: 3600,
        kept: 60 * DAY,
    },
];

/// Now, in unix seconds.
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The start of the span of `seconds` that holds `at`.
fn floor_to(at: i64, seconds: i64) -> i64 {
    at - at.rem_euclid(seconds)
}

/// One stored row, as a follower ships it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRow {
    /// Its place in the order of writes; 0 on a row that came from a
    /// follower.
    pub seq: u64,
    /// The span, in seconds.
    pub span: i64,
    /// The start, in unix seconds.
    pub bucket: i64,
    /// The route, empty on the row that says the node was recording.
    pub route_id: String,
    /// The minutes recorded, on that row only.
    pub minutes: i64,
    /// The counts.
    pub counts: Counts,
}

impl StoredRow {
    /// The row as a telemetry push carries it.
    pub fn to_wire(&self) -> TelemetryTrafficRow {
        TelemetryTrafficRow {
            span_s: u32::try_from(self.span).unwrap_or(0),
            bucket: self.bucket,
            route_id: self.route_id.clone(),
            minutes: u32::try_from(self.minutes).unwrap_or(0),
            counts: self.counts.as_slice().to_vec(),
        }
    }

    /// The row a node sent.
    pub fn from_wire(row: TelemetryTrafficRow) -> Self {
        Self {
            seq: 0,
            span: i64::from(row.span_s),
            bucket: row.bucket,
            route_id: row.route_id,
            minutes: i64::from(row.minutes),
            counts: Counts::from_wire(&row.counts),
        }
    }
}

/// Whose rows a read takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeFilter {
    /// Every node's.
    All,
    /// One node's, by id, or [`LOCAL_NODE`].
    One(String),
}

/// The added counts of one node over one stored span.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NodeBucket {
    pub(crate) bucket: i64,
    pub(crate) node_id: String,
    pub(crate) minutes: i64,
    pub(crate) counts: Counts,
}

/// The first and last instants a node recorded, in unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) from: i64,
    pub(crate) until: i64,
}

/// The history database of this node.
#[derive(Debug)]
pub struct TrafficHistoryStore {
    writer: Mutex<Connection>,
    /// A second connection, so a long read holds up no write.
    reader: Mutex<Connection>,
}

impl TrafficHistoryStore {
    /// Open or create `traffic-history.db` in `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the file cannot be opened or
    /// the schema cannot be created.
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join("traffic-history.db");
        let writer = connect(&path)?;
        let columns = COLUMN_NAMES
            .iter()
            .map(|name| format!("{name} INTEGER NOT NULL DEFAULT 0"))
            .collect::<Vec<_>>()
            .join(", ");
        writer
            .execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS traffic (
                    span INTEGER NOT NULL,
                    bucket INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    route_id TEXT NOT NULL,
                    minutes INTEGER NOT NULL DEFAULT 0,
                    seq INTEGER NOT NULL DEFAULT 0,
                    {columns},
                    PRIMARY KEY (span, bucket, node_id, route_id)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS idx_traffic_presence
                    ON traffic(node_id, span, bucket) WHERE route_id = '';
                CREATE INDEX IF NOT EXISTS idx_traffic_unsent
                    ON traffic(seq) WHERE node_id = 'local';
                CREATE TABLE IF NOT EXISTS traffic_seq (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO traffic_seq (id, last) VALUES (1, 0);"
            ))
            .map_err(|e| format!("failed to create the traffic history schema: {e}"))?;
        add_missing_columns(&writer)
            .map_err(|e| format!("failed to extend the traffic history schema: {e}"))?;
        Ok(Self {
            writer: Mutex::new(writer),
            reader: Mutex::new(connect(&path)?),
        })
    }

    /// Add `recorded` (minute start, route, counts) to this node's rows,
    /// in every span, and mark `present` (minute starts) as recorded. A
    /// minute already marked stays marked once: two generations of a hot
    /// upgrade both see it end.
    ///
    /// All of it or none: the caller keeps what a failed write held.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the transaction fails.
    pub fn add_local(
        &self,
        recorded: &[(i64, String, Counts)],
        present: &[i64],
    ) -> Result<(), String> {
        if recorded.is_empty() && present.is_empty() {
            return Ok(());
        }
        let failed = |e: rusqlite::Error| format!("failed to write the traffic history: {e}");
        let mut conn = self.writer.lock();
        // Immediate: the sequence is read and written under one lock, so
        // rows become visible in its order whichever process wrote them.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        let mut rows: BTreeMap<(i64, i64, &str), (i64, Counts)> = BTreeMap::new();
        for (minute, route_id, counts) in recorded {
            for span in SPANS {
                let key = (
                    span.seconds,
                    floor_to(*minute, span.seconds),
                    route_id.as_str(),
                );
                rows.entry(key).or_default().1.add(counts);
            }
        }
        for minute in present {
            if is_marked(&tx, *minute).map_err(failed)? {
                continue;
            }
            for span in SPANS {
                let key = (span.seconds, floor_to(*minute, span.seconds), PRESENCE);
                rows.entry(key).or_default().0 += 1;
            }
        }
        let count = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        // Never below the clock, in microseconds: a file created anew
        // then carries on past the position a follower already sent up to.
        let last: i64 = tx
            .query_row(
                "UPDATE traffic_seq SET last = MAX(last, ?1) + ?2 WHERE id = 1 RETURNING last",
                params![unix_now().saturating_mul(1_000_000), count],
                |row| row.get(0),
            )
            .map_err(failed)?;
        {
            let mut stmt = tx.prepare_cached(&upsert_sql(Merge::Add)).map_err(failed)?;
            for (index, ((span, bucket, route_id), (minutes, counts))) in
                rows.into_iter().enumerate()
            {
                let seq = last - count + 1 + i64::try_from(index).unwrap_or(0);
                Write {
                    span,
                    bucket,
                    node_id: LOCAL_NODE,
                    route_id,
                    minutes,
                    seq,
                    counts,
                }
                .run(&mut stmt)
                .map_err(failed)?;
            }
        }
        tx.commit().map_err(failed)
    }

    /// Store a follower's rows, each in place of the copy held.
    ///
    /// `node_id` is the one the session proved. A row that no span
    /// holds, that starts more than a day ahead, or that is past
    /// retention is left out: held back, it would hold back every row
    /// behind it, so the caller answers for the whole batch.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text when the transaction fails.
    pub fn replace_fanned_in(
        &self,
        node_id: &str,
        rows: &[StoredRow],
        now: i64,
    ) -> Result<u64, String> {
        let failed = |e: rusqlite::Error| format!("failed to store a node's traffic history: {e}");
        let mut conn = self.writer.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        let mut stored = 0;
        {
            let mut stmt = tx
                .prepare_cached(&upsert_sql(Merge::Replace))
                .map_err(failed)?;
            for row in rows.iter().filter(|row| acceptable(row, now)) {
                Write {
                    span: row.span,
                    bucket: row.bucket,
                    node_id,
                    route_id: &row.route_id,
                    minutes: row.minutes.clamp(0, row.span / 60),
                    seq: 0,
                    counts: Counts(row.counts.0.map(|count| count.min(FANNED_IN_COUNT_MAX))),
                }
                .run(&mut stmt)
                .map_err(failed)?;
                stored += 1;
            }
        }
        tx.commit().map_err(failed)?;
        Ok(stored)
    }

    /// The bytes the file holds in use, 0 when they cannot be read.
    pub fn used_bytes(&self) -> u64 {
        // The writer's connection: a chart being read holds the other,
        // and this is asked before each of the followers' writes.
        self.writer
            .lock()
            .query_row(
                "SELECT (page_count - freelist_count) * page_size
                 FROM pragma_page_count, pragma_freelist_count, pragma_page_size",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_or(0, |bytes| u64::try_from(bytes).unwrap_or(0))
    }

    /// This node's rows written after `seq`, in the order of their
    /// writes, at most `limit`.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn local_rows_after(&self, seq: u64, limit: usize) -> Result<Vec<StoredRow>, String> {
        let failed = |e: rusqlite::Error| format!("failed to read the traffic history: {e}");
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT seq, span, bucket, route_id, minutes, {}
                 FROM traffic WHERE node_id = 'local' AND seq > ?1 ORDER BY seq LIMIT ?2",
                COLUMN_NAMES.join(", ")
            ))
            .map_err(failed)?;
        let rows = stmt
            .query_map(
                params![
                    i64::try_from(seq).unwrap_or(i64::MAX),
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| {
                    let mut counts = Counts::default();
                    for (index, slot) in counts.0.iter_mut().enumerate() {
                        *slot = u64::try_from(row.get::<_, i64>(5 + index)?).unwrap_or(0);
                    }
                    Ok(StoredRow {
                        seq: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        span: row.get(1)?,
                        bucket: row.get(2)?,
                        route_id: row.get(3)?,
                        minutes: row.get(4)?,
                        counts,
                    })
                },
            )
            .map_err(failed)?;
        rows.collect::<rusqlite::Result<_>>().map_err(failed)
    }

    /// The position of the latest write of this node.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn newest_seq(&self) -> Result<u64, String> {
        self.reader
            .lock()
            .query_row("SELECT last FROM traffic_seq WHERE id = 1", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|last| u64::try_from(last).unwrap_or(0))
            .map_err(|e| format!("failed to read the traffic history position: {e}"))
    }

    /// Delete the rows past their span's retention. Returns how many.
    ///
    /// An hour of rows at a time, the lock released in between, so a
    /// flush waits for one hour's worth at most.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a failure.
    pub fn prune(&self, now: i64) -> Result<u64, String> {
        let failed = |e: rusqlite::Error| format!("failed to prune the traffic history: {e}");
        let mut removed = 0;
        for span in SPANS {
            let cutoff = floor_to(now - span.kept, span.seconds);
            loop {
                let conn = self.writer.lock();
                let oldest: Option<i64> = conn
                    .query_row(
                        "SELECT MIN(bucket) FROM traffic WHERE span = ?1",
                        params![span.seconds],
                        |row| row.get(0),
                    )
                    .map_err(failed)?;
                let Some(oldest) = oldest.filter(|oldest| *oldest < cutoff) else {
                    break;
                };
                removed += conn
                    .execute(
                        "DELETE FROM traffic WHERE span = ?1 AND bucket < ?2",
                        params![span.seconds, cutoff.min(oldest + 3600)],
                    )
                    .map_err(failed)? as u64;
            }
        }
        Ok(removed)
    }

    /// The counts of each node over each stored span of `span` seconds
    /// in `[from, until)`, in order of start. `route_id` narrows the
    /// counts to one route; what says a node was recording stays.
    pub(crate) fn node_buckets(
        &self,
        span: i64,
        from: i64,
        until: i64,
        route_id: Option<&str>,
    ) -> Result<Vec<NodeBucket>, String> {
        let failed = |e: rusqlite::Error| format!("failed to read the traffic history: {e}");
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT bucket, node_id, MAX(minutes), {}
                 FROM traffic WHERE span = ?1 AND bucket >= ?2 AND bucket < ?3
                 AND (?4 IS NULL OR route_id = ?4 OR route_id = '')
                 GROUP BY bucket, node_id ORDER BY bucket, node_id",
                totals_sql()
            ))
            .map_err(failed)?;
        let rows = stmt
            .query_map(params![span, from, until, route_id], |row| {
                Ok(NodeBucket {
                    bucket: row.get(0)?,
                    node_id: row.get(1)?,
                    minutes: row.get(2)?,
                    counts: added_counts(row, 3)?,
                })
            })
            .map_err(failed)?;
        rows.collect::<rusqlite::Result<_>>().map_err(failed)
    }

    /// The counts of each route over the stored spans of `span` seconds
    /// in `[from, until)`.
    pub(crate) fn route_totals(
        &self,
        span: i64,
        from: i64,
        until: i64,
        node: &NodeFilter,
    ) -> Result<Vec<(String, Counts)>, String> {
        let failed = |e: rusqlite::Error| format!("failed to read the traffic history: {e}");
        let node_id = match node {
            NodeFilter::All => None,
            NodeFilter::One(node_id) => Some(node_id.as_str()),
        };
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT route_id, {}
                 FROM traffic WHERE span = ?1 AND bucket >= ?2 AND bucket < ?3
                 AND (?4 IS NULL OR node_id = ?4) AND route_id <> ''
                 GROUP BY route_id",
                totals_sql()
            ))
            .map_err(failed)?;
        let rows = stmt
            .query_map(params![span, from, until, node_id], |row| {
                Ok((row.get(0)?, added_counts(row, 1)?))
            })
            .map_err(failed)?;
        rows.collect::<rusqlite::Result<_>>().map_err(failed)
    }

    /// The first and last instants `node_id` recorded before `now`,
    /// `None` when it never did. A clock that ran ahead leaves minutes
    /// that have not come yet.
    pub(crate) fn recorded(&self, node_id: &str, now: i64) -> Result<Option<Recorded>, String> {
        let failed = |e: rusqlite::Error| format!("failed to read the traffic history: {e}");
        let conn = self.reader.lock();
        let edges = |order: &str| {
            // The shortest span is the exact one, and the first to go.
            let mut found: Vec<(i64, i64, i64)> = Vec::new();
            for span in SPANS {
                let row = conn
                    .prepare_cached(&format!(
                        "SELECT bucket, minutes FROM traffic
                         WHERE node_id = ?1 AND span = ?2 AND route_id = '' AND bucket < ?3
                         ORDER BY bucket {order} LIMIT 1"
                    ))?
                    .query_row(params![node_id, span.seconds, now], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .optional()?;
                if let Some((bucket, minutes)) = row {
                    found.push((span.seconds, bucket, minutes));
                }
            }
            Ok(found)
        };
        let firsts = edges("ASC").map_err(failed)?;
        let lasts = edges("DESC").map_err(failed)?;
        // A longer span's start may come before the first minute it
        // holds, so a shorter one that falls inside it is the truth.
        let from = firsts
            .into_iter()
            .rev()
            .reduce(|coarse, fine| {
                if fine.1 < coarse.1 + coarse.0 {
                    fine
                } else {
                    coarse
                }
            })
            .map(|(_, bucket, _)| bucket);
        let until = lasts
            .first()
            // A process that exits marks the minute under way.
            .map(|(_, bucket, minutes)| (bucket + minutes * 60).min(floor_to(now, 60)));
        Ok(from
            .zip(until)
            .map(|(from, until)| Recorded { from, until }))
    }

    /// Every node that recorded a minute, in order of id.
    ///
    /// # Errors
    ///
    /// Returns the SQLite error text on a read failure.
    pub fn nodes(&self) -> Result<Vec<String>, String> {
        let failed = |e: rusqlite::Error| format!("failed to list the traffic history nodes: {e}");
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached("SELECT DISTINCT node_id FROM traffic WHERE route_id = ''")
            .map_err(failed)?;
        let rows = stmt.query_map([], |row| row.get(0)).map_err(failed)?;
        let mut nodes: Vec<String> = rows.collect::<rusqlite::Result<_>>().map_err(failed)?;
        nodes.sort_unstable();
        Ok(nodes)
    }
}

/// Whether this node's `minute` is marked as recorded.
fn is_marked(conn: &Connection, minute: i64) -> rusqlite::Result<bool> {
    conn.prepare_cached(
        "SELECT 1 FROM traffic
         WHERE span = ?1 AND bucket = ?2 AND node_id = 'local' AND route_id = ''",
    )?
    .exists(params![SPANS[0].seconds, minute])
}

fn connect(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path)
        .map_err(|e| format!("failed to open the traffic history database: {e}"))?;
    // The terms of `access-log.db`: readers and the other processes'
    // writes do not block each other for long, and a crash may lose the
    // last few seconds.
    conn.busy_timeout(Duration::from_secs(5))
        .and_then(|()| conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"))
        .map_err(|e| format!("failed to configure the traffic history database: {e}"))?;
    Ok(conn)
}

/// Add the count columns a file from an earlier version lacks.
fn add_missing_columns(conn: &Connection) -> rusqlite::Result<()> {
    let present: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('traffic')")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in COLUMN_NAMES {
        if present.iter().any(|column| column == name) {
            continue;
        }
        let added = conn.execute_batch(&format!(
            "ALTER TABLE traffic ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0"
        ));
        if let Err(e) = added {
            // Another process of this node opens the file at the same
            // moment and may have added it first.
            let now_present: bool = conn.query_row(
                "SELECT COUNT(*) > 0 FROM pragma_table_info('traffic') WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )?;
            if !now_present {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// What a write does with the counts already stored.
#[derive(Clone, Copy)]
enum Merge {
    Add,
    Replace,
}

fn upsert_sql(merge: Merge) -> String {
    let names = COLUMN_NAMES.join(", ");
    let values = (1..=COLUMNS + 6)
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let (minutes, counts) = match merge {
        Merge::Add => (
            "minutes + excluded.minutes",
            COLUMN_NAMES
                .iter()
                .map(|name| format!("{name} = {name} + excluded.{name}"))
                .collect::<Vec<_>>(),
        ),
        Merge::Replace => (
            "excluded.minutes",
            COLUMN_NAMES
                .iter()
                .map(|name| format!("{name} = excluded.{name}"))
                .collect(),
        ),
    };
    format!(
        "INSERT INTO traffic (span, bucket, node_id, route_id, minutes, seq, {names})
         VALUES ({values})
         ON CONFLICT (span, bucket, node_id, route_id) DO UPDATE SET
            minutes = {minutes}, seq = excluded.seq, {}",
        counts.join(", ")
    )
}

/// One row on its way to the statement of [`upsert_sql`].
struct Write<'a> {
    span: i64,
    bucket: i64,
    node_id: &'a str,
    route_id: &'a str,
    minutes: i64,
    seq: i64,
    counts: Counts,
}

impl Write<'_> {
    fn run(self, stmt: &mut rusqlite::CachedStatement<'_>) -> rusqlite::Result<usize> {
        use rusqlite::types::Value;
        let key = [
            Value::from(self.span),
            Value::from(self.bucket),
            Value::from(self.node_id.to_string()),
            Value::from(self.route_id.to_string()),
            Value::from(self.minutes),
            Value::from(self.seq),
        ];
        let counts = self
            .counts
            .0
            .into_iter()
            .map(|count| Value::from(i64::try_from(count).unwrap_or(i64::MAX)));
        stmt.execute(params_from_iter(key.into_iter().chain(counts)))
    }
}

/// Whether a follower's row names something this node stores.
fn acceptable(row: &StoredRow, now: i64) -> bool {
    row.route_id.len() <= ROUTE_ID_MAX
        && SPANS.iter().any(|span| {
            span.seconds == row.span
                && row.bucket.rem_euclid(span.seconds) == 0
                && row.bucket >= now - span.kept
                && row.bucket <= now + CLOCK_SKEW_S
        })
}

/// The added value of every count column. `TOTAL` answers a float, exact
/// up to 2^53, where `SUM` fails the whole read past an `i64`.
fn totals_sql() -> String {
    COLUMN_NAMES
        .iter()
        .map(|name| format!("TOTAL({name})"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn added_counts(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<Counts> {
    let mut counts = Counts::default();
    for (index, slot) in counts.0.iter_mut().enumerate() {
        // A float cast saturates, and a negative or NaN reads zero.
        *slot = row.get::<_, f64>(first + index)? as u64;
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::super::Column;
    use super::*;

    const NODE: &str = "00000000-0000-4000-8000-000000000001";

    fn open() -> (tempfile::TempDir, TrafficHistoryStore) {
        let dir = tempfile::tempdir().expect("a directory");
        let store = TrafficHistoryStore::open(dir.path()).expect("the store opens");
        (dir, store)
    }

    fn requests(count: u64) -> Counts {
        let mut counts = Counts::default();
        counts.bump(Column::Requests, count);
        counts
    }

    fn total(rows: &[NodeBucket]) -> u64 {
        rows.iter()
            .map(|row| row.counts.get(Column::Requests))
            .sum()
    }

    /// A quarter-hour boundary that is also an hour's.
    const T0: i64 = 1_800_000_000;

    #[test]
    fn two_writers_add_up_in_every_span() {
        let (dir, worker) = open();
        let other = TrafficHistoryStore::open(dir.path()).expect("a second process");
        worker
            .add_local(&[(T0, "r1".into(), requests(3))], &[])
            .expect("write");
        other
            .add_local(
                &[
                    (T0, "r1".into(), requests(4)),
                    (T0 + 60, "r1".into(), requests(5)),
                ],
                &[T0, T0 + 60],
            )
            .expect("write");
        for span in SPANS {
            let rows = worker
                .node_buckets(span.seconds, T0, T0 + 3600, None)
                .expect("read");
            assert_eq!(total(&rows), 12, "span {}", span.seconds);
            let minutes: i64 = rows.iter().map(|row| row.minutes).sum();
            assert_eq!(minutes, 2, "span {}", span.seconds);
        }
    }

    #[test]
    fn a_minute_marked_twice_counts_once() {
        let (_dir, store) = open();
        store.add_local(&[], &[T0]).expect("write");
        store.add_local(&[], &[T0]).expect("write");
        for span in SPANS {
            let rows = store
                .node_buckets(span.seconds, T0, T0 + 3600, None)
                .expect("read");
            assert_eq!(rows[0].minutes, 1, "span {}", span.seconds);
        }
    }

    #[test]
    fn a_route_filter_keeps_what_says_the_node_was_recording() {
        let (_dir, store) = open();
        store
            .add_local(
                &[
                    (T0, "r1".into(), requests(3)),
                    (T0, "r2".into(), requests(9)),
                ],
                &[T0],
            )
            .expect("write");
        let rows = store
            .node_buckets(60, T0, T0 + 60, Some("r1"))
            .expect("read");
        assert_eq!((total(&rows), rows[0].minutes), (3, 1));
        let quiet = store
            .node_buckets(60, T0, T0 + 60, Some("r3"))
            .expect("read");
        assert_eq!((total(&quiet), quiet[0].minutes), (0, 1));
    }

    #[test]
    fn a_row_that_changed_after_it_was_sent_is_sent_again() {
        let (_dir, store) = open();
        store
            .add_local(&[(T0, "r1".into(), requests(3))], &[])
            .expect("write");
        let first = store.local_rows_after(0, 100).expect("read");
        assert_eq!(first.len(), SPANS.len());
        assert!(first.is_sorted_by(|a, b| a.seq < b.seq));
        let sent = first.last().expect("a row").seq;
        assert_eq!(store.newest_seq().expect("read"), sent);
        assert!(store.local_rows_after(sent, 100).expect("read").is_empty());

        store
            .add_local(&[(T0, "r1".into(), requests(2))], &[])
            .expect("write");
        let again = store.local_rows_after(sent, 100).expect("read");
        assert_eq!(again.len(), SPANS.len());
        assert!(again
            .iter()
            .all(|row| row.counts.get(Column::Requests) == 5));
    }

    #[test]
    fn a_row_crosses_the_wire_whole() {
        let (_dir, store) = open();
        store
            .add_local(&[(T0, "r1".into(), requests(3))], &[T0])
            .expect("write");
        for row in store.local_rows_after(0, 100).expect("read") {
            let expected = StoredRow {
                seq: 0,
                ..row.clone()
            };
            assert_eq!(StoredRow::from_wire(row.to_wire()), expected);
        }
        assert!(store.used_bytes() > 0);
    }

    #[test]
    fn a_batch_cut_short_resumes_where_it_stopped() {
        let (_dir, store) = open();
        let minutes: Vec<_> = (0..20)
            .map(|i| (T0 + i * 60, "r1".to_string(), requests(1)))
            .collect();
        store.add_local(&minutes, &[]).expect("write");
        let mut cursor = 0;
        let mut seen = 0;
        loop {
            let batch = store.local_rows_after(cursor, 7).expect("read");
            let Some(last) = batch.last() else { break };
            cursor = last.seq;
            seen += batch.len();
        }
        assert_eq!(seen, store.local_rows_after(0, 1000).expect("read").len());
    }

    /// A follower whose history file was deleted holds a cursor from
    /// before: what it records next must still be past it.
    #[test]
    fn a_file_created_anew_carries_on_past_an_earlier_position() {
        let (_dir, old) = open();
        for i in 0..50 {
            old.add_local(&[(T0 + i * 60, "r1".into(), requests(1))], &[])
                .expect("write");
        }
        let cursor = old.newest_seq().expect("read");
        std::thread::sleep(Duration::from_millis(1100));
        let (_dir, new) = open();
        new.add_local(&[(T0, "r1".into(), requests(1))], &[])
            .expect("write");
        assert_eq!(
            new.local_rows_after(cursor, 100).expect("read").len(),
            SPANS.len()
        );
    }

    fn sent(span: i64, bucket: i64, route_id: &str, count: u64) -> StoredRow {
        StoredRow {
            seq: 9,
            span,
            bucket,
            route_id: route_id.into(),
            minutes: 0,
            counts: requests(count),
        }
    }

    #[test]
    fn a_followers_row_replaces_the_copy_held() {
        let (_dir, store) = open();
        store
            .add_local(&[(T0, "r1".into(), requests(1))], &[])
            .expect("write");
        for count in [10, 25, 25] {
            store
                .replace_fanned_in(NODE, &[sent(60, T0, "r1", count)], T0 + 60)
                .expect("store");
        }
        let rows = store.node_buckets(60, T0, T0 + 60, None).expect("read");
        let by_node: Vec<(&str, u64)> = rows
            .iter()
            .map(|row| (row.node_id.as_str(), row.counts.get(Column::Requests)))
            .collect();
        assert_eq!(by_node, [(NODE, 25), (LOCAL_NODE, 1)]);
        assert_eq!(
            store.local_rows_after(0, 100).expect("read").len(),
            SPANS.len(),
            "a follower's rows are not this node's to send"
        );
    }

    #[test]
    fn a_followers_row_that_names_nothing_stored_is_left_out() {
        let (_dir, store) = open();
        let now = T0 + 60;
        let refused = [
            sent(61, T0, "r1", 1),
            sent(60, T0 + 1, "r1", 1),
            sent(60, T0 + CLOCK_SKEW_S + 120, "r1", 1),
            sent(60, T0 - 4 * DAY, "r1", 1),
            sent(900, T0 - 61 * DAY, "r1", 1),
            sent(60, T0, &"x".repeat(ROUTE_ID_MAX + 1), 1),
        ];
        assert_eq!(store.replace_fanned_in(NODE, &refused, now), Ok(0));
        // A count no real traffic reaches must not break the reads.
        let absurd: Vec<_> = (0..4)
            .map(|i| sent(60, T0 - i * 60, "r1", u64::MAX))
            .collect();
        assert_eq!(store.replace_fanned_in(NODE, &absurd, now), Ok(4));
        let rows = store
            .node_buckets(60, T0 - 3600, now, None)
            .expect("still readable");
        assert_eq!(total(&rows), 4 * FANNED_IN_COUNT_MAX);
    }

    #[test]
    fn each_span_is_pruned_at_its_own_age() {
        let (_dir, store) = open();
        let now = T0 + 70 * DAY;
        let ages = [70 * DAY, 59 * DAY, 4 * DAY, DAY];
        let recorded: Vec<_> = ages
            .iter()
            .map(|age| (now - age, "r1".to_string(), requests(1)))
            .collect();
        store.add_local(&recorded, &[]).expect("write");
        assert!(store.prune(now).expect("prune") > 0);
        for span in SPANS {
            let kept = ages.iter().filter(|age| **age <= span.kept).count() as u64;
            let rows = store
                .node_buckets(span.seconds, 0, now, None)
                .expect("read");
            assert_eq!(total(&rows), kept, "span {}", span.seconds);
        }
        assert_eq!(store.prune(now), Ok(0));
    }

    #[test]
    fn the_recorded_bounds_are_exact_to_the_minute() {
        let (_dir, store) = open();
        let read = |now: i64| store.recorded(LOCAL_NODE, now).expect("read");
        assert_eq!(read(T0 + 3600), None);
        let first = T0 + 7 * 60;
        store
            .add_local(&[], &[first, first + 60, first + 120])
            .expect("write");
        let bounds = Recorded {
            from: first,
            until: first + 180,
        };
        assert_eq!(read(T0 + 3600), Some(bounds));
        let earlier = Recorded {
            until: first + 60,
            ..bounds
        };
        assert_eq!(read(first + 60), Some(earlier), "the rest has not come");
        assert_eq!(store.nodes().expect("read"), [LOCAL_NODE]);

        // Ten days on the first minutes are gone, and what the longer
        // spans still say is where the history starts.
        let later = T0 + 10 * DAY;
        store.add_local(&[], &[later]).expect("write");
        store.prune(later).expect("prune");
        let bounds = Recorded {
            from: T0,
            until: later + 60,
        };
        assert_eq!(read(later + 60), Some(bounds));
    }

    #[test]
    fn routes_are_added_over_the_chosen_nodes() {
        let (_dir, store) = open();
        store
            .add_local(
                &[
                    (T0, "r1".into(), requests(1)),
                    (T0 + 900, "r1".into(), requests(1)),
                ],
                &[T0],
            )
            .expect("write");
        store
            .replace_fanned_in(NODE, &[sent(900, T0, "r1", 10), sent(900, T0, "r2", 5)], T0)
            .expect("store");
        let read = |node: NodeFilter| {
            let mut totals: Vec<(String, u64)> = store
                .route_totals(900, T0, T0 + 1800, &node)
                .expect("read")
                .into_iter()
                .map(|(route, counts)| (route, counts.get(Column::Requests)))
                .collect();
            totals.sort();
            totals
        };
        assert_eq!(
            read(NodeFilter::All),
            [("r1".to_string(), 12), ("r2".to_string(), 5)]
        );
        assert_eq!(
            read(NodeFilter::One(LOCAL_NODE.into())),
            [("r1".to_string(), 2)]
        );
    }

    #[test]
    fn a_file_without_a_newer_column_gains_it() {
        let (dir, store) = open();
        store
            .add_local(&[(T0, "r1".into(), requests(3))], &[])
            .expect("write");
        let dropped = COLUMN_NAMES[COLUMNS - 1];
        store
            .writer
            .lock()
            .execute_batch(&format!("ALTER TABLE traffic DROP COLUMN {dropped}"))
            .expect("a file from an earlier version");
        drop(store);
        let store = TrafficHistoryStore::open(dir.path()).expect("the store opens");
        let rows = store.node_buckets(60, T0, T0 + 60, None).expect("read");
        assert_eq!(total(&rows), 3);
    }
}
