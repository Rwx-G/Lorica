//! Background log writer: decouples request-path log persistence
//! from SQLite (audit M-8, backlog #24).
//!
//! The proxy hot path used to run one synchronous `INSERT` per
//! request (access log) and one per matched WAF rule, each acquiring
//! the `LogStore` connection mutex. SQLite write throughput tops out
//! at a few thousand commits per second; with N proxy worker threads
//! contending on one mutex, sustained throughput was capped and tail
//! latency degraded.
//!
//! Now the hot path does a non-blocking `try_send` into a bounded
//! queue and moves on; a dedicated writer thread drains the queue and
//! batches rows into one transaction per drain (one WAL fsync per
//! batch instead of one per row). A drain that starts gathers for up
//! to [`GATHER_WINDOW`] before it commits, so a moderate rate still
//! commits batches rather than a few rows at a time; a full batch or a
//! flush barrier commits at once. On overflow the entry is dropped
//! and `lorica_log_write_dropped_total{kind}` is bumped: losing an
//! access-log line under extreme load is preferable to back-pressuring
//! request serving.
//!
//! Stream rows (Story 12.9 D-b) have a queue of their own, of the same
//! capacity, drained by the same thread: one shared queue would let a
//! stream flood shed HTTP rows. Each drain takes up to [`BATCH_MAX`]
//! writes from each queue, so neither queue can starve the other.
//!
//! The consumer is a plain OS thread, not a tokio task, so the writer
//! behaves identically in supervisor, worker, and single-process
//! modes regardless of which runtime (if any) is current at spawn
//! time. It owns a current-thread runtime only to wait on both queues
//! at once and on the gather deadline; every write it makes is a
//! blocking SQLite commit on that thread. The thread exits when every
//! [`LogWriteHandle`] is dropped and both queues are drained.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{oneshot, Notify};
use tokio::time::Instant;

use crate::log_store::{LogStore, WriterGone};
use crate::logs::LogEntry;
use crate::stream_logs::StreamLogEntry;

/// Bounded queue capacity, for each queue. At ~300 bytes per entry the
/// worst-case resident size is ~2.5 MiB per queue; at 10k rps the
/// access queue absorbs a ~0.8 s SQLite stall before dropping.
const QUEUE_CAP: usize = 8192;

/// Maximum rows folded into one transaction per queue per drain cycle.
const BATCH_MAX: usize = 256;

/// How long a drain cycle keeps gathering after its first write before
/// it commits, unless a queue's share reaches [`BATCH_MAX`] or a flush
/// barrier arrives first.
///
/// The writer's cost follows commits, not rows: BEGIN, COMMIT and the
/// WAL checkpoint it triggers cost the same for one row as for a full
/// batch. Committing whatever was queued the moment the writer woke
/// meant a few rows per transaction at moderate rates; a UDP flood of
/// 5,000 new sessions per second spent about a third of its worker CPU
/// on those commits, and a 25 ms gather cut the worker CPU per session
/// by 35 to 40 % with every row kept. At [`BATCH_MAX`] rows per window
/// or more a batch fills before the deadline, so the window never caps
/// throughput. A barrier ends the gather at once, so
/// [`LogWriteHandle::flush`] is not slowed by it.
///
/// While it gathers the writer sleeps: a row does not wake it, since a
/// wake per row costs the producer's thread a futex wake and the writer
/// a context switch, which gave back a sizeable part of the saving. Only
/// a barrier, a queue holding a full batch, the last handle dropped or
/// the deadline wake it.
///
/// What it gives up: a row reaches the database, and so the log views,
/// up to this much later than it used to.
const GATHER_WINDOW: Duration = Duration::from_millis(25);

/// One enqueued write on the access queue.
enum LogWrite {
    /// Access-log row (`access_logs` table).
    Access(LogEntry),
    /// WAF event row (`waf_events` table).
    Waf(lorica_waf::WafEvent),
    /// Flush barrier: when the writer reaches it, every write enqueued
    /// before it has been persisted, and the ack fires. Used by the
    /// clear endpoints so a forensics wipe cannot be trailed by stale
    /// in-flight rows re-appearing right after the DELETE.
    Barrier(oneshot::Sender<()>),
}

/// One enqueued write on the stream queue.
enum StreamWrite {
    /// Stream access-log row (`stream_access_logs` table), boxed: the
    /// row is several times the size of a barrier, and a slot of the
    /// queue is the size of its largest variant.
    Row(Box<StreamLogEntry>),
    /// Flush barrier, as [`LogWrite::Barrier`].
    Barrier(oneshot::Sender<()>),
}

/// Cloneable, non-blocking producer handle for the log writer queues.
#[derive(Clone)]
pub struct LogWriteHandle {
    tx: Sender<LogWrite>,
    stream_tx: Sender<StreamWrite>,
    /// Wakes a gathering writer for what must not wait for the
    /// [`GATHER_WINDOW`]: a barrier, or a queue holding a full batch.
    wake: Arc<Notify>,
    /// Dropped with the last handle, after that handle's senders since
    /// fields drop in declaration order: it tells a gathering writer
    /// that both queues are closed.
    _last_handle: Arc<oneshot::Sender<()>>,
}

impl LogWriteHandle {
    /// Enqueue an access-log entry. Never blocks: on a full queue (or
    /// a dead writer thread) the entry is dropped and
    /// `lorica_log_write_dropped_total{kind="access"}` is bumped.
    pub fn enqueue_access(&self, entry: LogEntry) {
        match self.tx.try_send(LogWrite::Access(entry)) {
            Ok(()) => self.wake_on_full_batch(&self.tx),
            Err(_) => crate::metrics::inc_log_write_dropped("access"),
        }
    }

    /// Enqueue a WAF event. Same non-blocking contract as
    /// [`Self::enqueue_access`], with `kind="waf"`.
    pub fn enqueue_waf(&self, event: lorica_waf::WafEvent) {
        match self.tx.try_send(LogWrite::Waf(event)) {
            Ok(()) => self.wake_on_full_batch(&self.tx),
            Err(_) => crate::metrics::inc_log_write_dropped("waf"),
        }
    }

    /// Enqueue a stream access-log row on the stream queue. Same
    /// non-blocking contract as [`Self::enqueue_access`], with
    /// `kind="stream"`; a full stream queue never takes a slot of the
    /// access queue. Safe to call from the stream runtime's thread.
    pub fn enqueue_stream(&self, entry: StreamLogEntry) {
        match self.stream_tx.try_send(StreamWrite::Row(Box::new(entry))) {
            Ok(()) => self.wake_on_full_batch(&self.stream_tx),
            Err(_) => crate::metrics::inc_log_write_dropped("stream"),
        }
    }

    /// Wake a gathering writer once `queue` holds a full batch.
    fn wake_on_full_batch<T>(&self, queue: &Sender<T>) {
        if queue.max_capacity() - queue.capacity() >= BATCH_MAX {
            self.wake.notify_one();
        }
    }

    /// Wait until every write enqueued on either queue before this call
    /// is persisted.
    ///
    /// Unlike the enqueue methods this one applies backpressure
    /// (`send().await`) instead of dropping on a full queue: it is
    /// called from rate-limited management endpoints (logs / WAF event
    /// clear), never from the request hot path, and the wipe must not
    /// silently skip the barrier. Returns [`WriterGone`] when the writer
    /// thread is gone; callers treat that as "nothing left to flush".
    pub async fn flush(&self) -> Result<(), WriterGone> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let (stream_ack_tx, stream_ack_rx) = oneshot::channel();
        self.tx
            .send(LogWrite::Barrier(ack_tx))
            .await
            .map_err(|_| WriterGone)?;
        self.stream_tx
            .send(StreamWrite::Barrier(stream_ack_tx))
            .await
            .map_err(|_| WriterGone)?;
        self.wake.notify_one();
        ack_rx.await.map_err(|_| WriterGone)?;
        stream_ack_rx.await.map_err(|_| WriterGone)
    }
}

/// The writes one drain cycle took, from both queues.
#[derive(Default)]
struct Round {
    accesses: Vec<LogEntry>,
    wafs: Vec<lorica_waf::WafEvent>,
    streams: Vec<StreamLogEntry>,
    barriers: Vec<oneshot::Sender<()>>,
    /// Writes taken from the access queue, barriers included.
    taken: usize,
    /// Writes taken from the stream queue, barriers included.
    taken_stream: usize,
}

impl Round {
    fn take(&mut self, write: LogWrite) {
        self.taken += 1;
        match write {
            LogWrite::Access(entry) => self.accesses.push(entry),
            LogWrite::Waf(event) => self.wafs.push(event),
            LogWrite::Barrier(ack) => self.barriers.push(ack),
        }
    }

    fn take_stream(&mut self, write: StreamWrite) {
        self.taken_stream += 1;
        match write {
            StreamWrite::Row(entry) => self.streams.push(*entry),
            StreamWrite::Barrier(ack) => self.barriers.push(ack),
        }
    }

    /// Add what each queue holds now, without waiting, up to
    /// [`BATCH_MAX`] writes per queue in all.
    fn fill(&mut self, rx: &mut Receiver<LogWrite>, stream_rx: &mut Receiver<StreamWrite>) {
        while self.taken < BATCH_MAX {
            let Ok(write) = rx.try_recv() else { break };
            self.take(write);
        }
        while self.taken_stream < BATCH_MAX {
            let Ok(write) = stream_rx.try_recv() else {
                break;
            };
            self.take_stream(write);
        }
    }

    /// Whether the round must be persisted now rather than gather more:
    /// a queue's share is full, or a flush is waiting on it.
    fn is_due(&self) -> bool {
        self.taken >= BATCH_MAX || self.taken_stream >= BATCH_MAX || !self.barriers.is_empty()
    }

    /// Persist the round, then ack its barriers: an ack means every
    /// write enqueued before the barrier is on disk.
    fn persist(self, store: &LogStore) {
        if let Err(e) = store.insert_batch(&self.accesses) {
            tracing::warn!(
                error = %e,
                rows = self.accesses.len(),
                "failed to persist access log batch"
            );
        }
        if let Err(e) = store.insert_waf_events_batch(&self.wafs) {
            tracing::warn!(error = %e, rows = self.wafs.len(), "WAF event batch persistence failed");
            crate::metrics::inc_waf_event_persist_failed();
        }
        if let Err(e) = store.insert_stream_batch(&self.streams) {
            tracing::warn!(
                error = %e,
                rows = self.streams.len(),
                "failed to persist stream log batch"
            );
        }
        // Dropped receivers (the caller gave up) are fine.
        for barrier in self.barriers {
            let _ = barrier.send(());
        }
    }
}

/// The writer's side: its two queues, which of them can still deliver,
/// and what wakes it while it gathers.
struct Queues {
    rx: Receiver<LogWrite>,
    stream_rx: Receiver<StreamWrite>,
    access_open: bool,
    stream_open: bool,
    wake: Arc<Notify>,
    /// Resolves once every [`LogWriteHandle`] is dropped.
    last_handle: oneshot::Receiver<()>,
    handles_dropped: bool,
}

/// A connected handle and writer side.
fn channels() -> (LogWriteHandle, Queues) {
    let (tx, rx) = tokio::sync::mpsc::channel::<LogWrite>(QUEUE_CAP);
    let (stream_tx, stream_rx) = tokio::sync::mpsc::channel::<StreamWrite>(QUEUE_CAP);
    let wake = Arc::new(Notify::new());
    let (last_handle_tx, last_handle) = oneshot::channel();
    let handle = LogWriteHandle {
        tx,
        stream_tx,
        wake: Arc::clone(&wake),
        _last_handle: Arc::new(last_handle_tx),
    };
    let queues = Queues {
        rx,
        stream_rx,
        access_open: true,
        stream_open: true,
        wake,
        last_handle,
        handles_dropped: false,
    };
    (handle, queues)
}

impl Queues {
    /// Wait for a write on either queue and start a round with it.
    /// `None` once both queues are closed and drained.
    async fn start_round(&mut self) -> Option<Round> {
        let mut round = Round::default();
        while self.access_open || self.stream_open {
            // Unbiased: when both queues hold writes, either may start
            // the round, and the round takes from both anyway.
            tokio::select! {
                write = self.rx.recv(), if self.access_open => match write {
                    Some(write) => {
                        round.take(write);
                        return Some(round);
                    }
                    None => self.access_open = false,
                },
                write = self.stream_rx.recv(), if self.stream_open => match write {
                    Some(write) => {
                        round.take_stream(write);
                        return Some(round);
                    }
                    None => self.stream_open = false,
                },
            }
        }
        None
    }

    /// Add to a started round until it is due ([`Round::is_due`]), the
    /// [`GATHER_WINDOW`] has passed, or every handle is dropped. Writes
    /// arriving meanwhile are taken when the writer wakes, never one by
    /// one ([`GATHER_WINDOW`] says why).
    async fn gather(&mut self, round: &mut Round) {
        let deadline = Instant::now() + GATHER_WINDOW;
        let mut window_open = true;
        loop {
            // Also once the deadline has passed: rows that arrived
            // meanwhile woke nobody and are only taken here.
            round.fill(&mut self.rx, &mut self.stream_rx);
            if round.is_due() || self.handles_dropped || !window_open {
                return;
            }
            tokio::select! {
                () = self.wake.notified() => {}
                _ = &mut self.last_handle => self.handles_dropped = true,
                () = tokio::time::sleep_until(deadline) => window_open = false,
            }
        }
    }
}

/// The writer thread's loop: wait for a write on either queue, gather a
/// round, persist it. Ends when both queues are closed and drained.
async fn drain(store: Arc<LogStore>, mut queues: Queues) {
    while let Some(mut round) = queues.start_round().await {
        queues.gather(&mut round).await;
        round.persist(&store);
    }
}

/// Spawn the dedicated writer thread and return the producer handle.
///
/// Drain strategy: block until at least one write is queued on either
/// queue, then keep taking writes from both, up to [`BATCH_MAX`] from
/// each, for at most [`GATHER_WINDOW`] after that first write, and
/// commit them in one transaction per table. A queue whose share is
/// full, or a flush barrier, ends the gather at once. Under load batches
/// fill up (one fsync per [`BATCH_MAX`] rows per table); at moderate
/// rates one commit carries what one window brought; when idle a lone
/// row is committed alone once the window has passed.
pub fn spawn_log_writer(store: Arc<LogStore>) -> LogWriteHandle {
    let (handle, queues) = channels();
    let spawned = std::thread::Builder::new()
        .name("lorica-log-writer".into())
        .spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
            {
                Ok(runtime) => runtime.block_on(drain(store, queues)),
                Err(e) => {
                    // Dropping the receivers closes both queues: every
                    // enqueue then counts as a drop.
                    tracing::warn!(error = %e, "failed to build the log writer runtime; log persistence disabled");
                }
            }
        });
    if let Err(e) = spawned {
        // Thread creation only fails on resource exhaustion; the
        // handle stays usable but every enqueue counts as a drop once
        // the queue fills.
        tracing::warn!(error = %e, "failed to spawn log writer thread; log persistence disabled");
    }
    handle
}

#[cfg(test)]
mod tests {
    use lorica_config::models::StreamEndReason;

    use super::*;
    use crate::stream_logs::test_support::tcp_connection;

    fn entry(path: &str) -> LogEntry {
        LogEntry {
            id: 0,
            timestamp: "2026-06-10T00:00:00Z".into(),
            method: "GET".into(),
            path: path.into(),
            host: "example.com".into(),
            status: 200,
            latency_ms: 3,
            backend: "10.0.0.10:8080".into(),
            error: None,
            client_ip: "192.0.2.10".into(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: String::new(),
        }
    }

    fn waf_event() -> lorica_waf::WafEvent {
        lorica_waf::WafEvent {
            rule_id: 942100,
            description: "SQLi probe".into(),
            category: lorica_waf::RuleCategory::SqlInjection,
            severity: 5,
            matched_field: "query".into(),
            matched_value: "1 OR 1=1".into(),
            timestamp: "2026-06-10T00:00:00Z".into(),
            client_ip: "192.0.2.10".into(),
            route_hostname: "example.com".into(),
            action: "blocked".into(),
        }
    }

    fn stream_row() -> StreamLogEntry {
        StreamLogEntry::from_connection(&tcp_connection(StreamEndReason::ClientClose))
    }

    fn stream_drops() -> f64 {
        lorica_metrics::gather()
            .iter()
            .find(|family| family.name() == "lorica_log_write_dropped_total")
            .and_then(|family| {
                family
                    .get_metric()
                    .iter()
                    .find(|metric| {
                        metric
                            .get_label()
                            .iter()
                            .any(|pair| pair.name() == "kind" && pair.value() == "stream")
                    })
                    .map(|metric| metric.get_counter().value())
            })
            .unwrap_or(0.0)
    }

    #[tokio::test]
    async fn writer_persists_access_waf_and_stream_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(LogStore::open(dir.path()).expect("open log store"));
        let handle = spawn_log_writer(Arc::clone(&store));

        for i in 0..10 {
            handle.enqueue_access(entry(&format!("/r/{i}")));
        }
        handle.enqueue_waf(waf_event());
        for _ in 0..5 {
            handle.enqueue_stream(stream_row());
        }

        handle.flush().await.expect("the writer drains");
        assert_eq!(store.count().expect("count"), 10);
        assert_eq!(store.waf_event_stats().expect("stats").total, 1);
        assert_eq!(store.stream_log_count().expect("count"), 5);
    }

    #[tokio::test]
    async fn a_stream_flood_sheds_stream_rows_and_never_an_access_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(LogStore::open(dir.path()).expect("open log store"));
        let handle = spawn_log_writer(Arc::clone(&store));
        let drops_before = stream_drops();
        {
            // The writer blocks on its first commit while this is held,
            // so the queues fill as a stalled disk would fill them.
            let _stall = store.block_audit_writer_for_test();
            handle.enqueue_stream(stream_row());
            // Let the writer take that row and block on the lock: the
            // stream queue is then exactly empty.
            std::thread::sleep(std::time::Duration::from_millis(200));
            for _ in 0..QUEUE_CAP + 10 {
                handle.enqueue_stream(stream_row());
            }
            for i in 0..100 {
                handle.enqueue_access(entry(&format!("/during-flood/{i}")));
            }
        }
        handle.flush().await.expect("the writer drains");
        assert_eq!(store.count().expect("count"), 100, "every access row kept");
        assert_eq!(
            store.stream_log_count().expect("count"),
            u64::try_from(QUEUE_CAP + 1).expect("fits"),
            "the stream queue held its own capacity, plus the row in flight"
        );
        assert!(stream_drops() - drops_before >= 10.0);
    }

    #[test]
    fn one_round_takes_from_both_queues_however_full_either_is() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<LogWrite>(QUEUE_CAP);
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel::<StreamWrite>(QUEUE_CAP);
        for _ in 0..QUEUE_CAP {
            assert!(stream_tx
                .try_send(StreamWrite::Row(Box::new(stream_row())))
                .is_ok());
        }
        for i in 0..3 * BATCH_MAX {
            assert!(tx
                .try_send(LogWrite::Access(entry(&format!("/{i}"))))
                .is_ok());
        }
        let mut round = Round::default();
        round.fill(&mut rx, &mut stream_rx);
        assert_eq!(round.accesses.len(), BATCH_MAX);
        assert_eq!(round.streams.len(), BATCH_MAX);

        // A round started by a stream write still takes access rows.
        let mut round = Round::default();
        round.take_stream(stream_rx.try_recv().expect("a stream write"));
        round.fill(&mut rx, &mut stream_rx);
        assert_eq!(round.streams.len(), BATCH_MAX);
        assert_eq!(round.accesses.len(), BATCH_MAX);
    }

    // Time is paused in the tests below: the clock only moves when every
    // task is waiting on a timer, so an elapsed time under GATHER_WINDOW
    // proves the gather never waited on its deadline.

    #[tokio::test(start_paused = true)]
    async fn rows_arriving_within_the_window_go_into_one_round() {
        let (handle, mut queues) = channels();
        handle.enqueue_access(entry("/first"));
        let start = Instant::now();
        let mut round = queues.start_round().await.expect("a round");
        let step = GATHER_WINDOW / 5;
        let producer = tokio::spawn(async move {
            tokio::time::sleep(step).await;
            handle.enqueue_stream(stream_row());
            tokio::time::sleep(step).await;
            handle.enqueue_access(entry("/second"));
            tokio::time::sleep(GATHER_WINDOW).await;
            handle.enqueue_access(entry("/late"));
            handle
        });

        queues.gather(&mut round).await;
        let waited = start.elapsed();
        assert!(waited >= GATHER_WINDOW && waited < GATHER_WINDOW + step);
        assert_eq!(round.accesses.len(), 2);
        assert_eq!(round.streams.len(), 1);

        let _handle = producer.await.expect("the producer ends");
        match queues.rx.try_recv() {
            Ok(LogWrite::Access(late)) => assert_eq!(late.path, "/late"),
            _ => panic!("the row past the deadline waits for the next round"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_batch_is_taken_without_waiting() {
        let (handle, mut queues) = channels();
        for i in 0..BATCH_MAX {
            handle.enqueue_access(entry(&format!("/{i}")));
        }
        handle.enqueue_stream(stream_row());
        let start = Instant::now();
        let mut round = queues.start_round().await.expect("a round");
        queues.gather(&mut round).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(round.accesses.len(), BATCH_MAX);
        assert_eq!(round.streams.len(), 1);

        // A full stream share ends the gather as well.
        for _ in 0..BATCH_MAX {
            handle.enqueue_stream(stream_row());
        }
        let mut round = queues.start_round().await.expect("a round");
        queues.gather(&mut round).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(round.streams.len(), BATCH_MAX);
        assert!(round.accesses.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_filling_during_the_wait_ends_it_at_once() {
        let (handle, mut queues) = channels();
        handle.enqueue_stream(stream_row());
        let start = Instant::now();
        let mut round = queues.start_round().await.expect("a round");
        let producer = tokio::spawn(async move {
            tokio::time::sleep(GATHER_WINDOW / 5).await;
            for _ in 0..BATCH_MAX {
                handle.enqueue_stream(stream_row());
            }
            handle
        });

        queues.gather(&mut round).await;
        assert!(start.elapsed() < GATHER_WINDOW);
        assert_eq!(round.streams.len(), BATCH_MAX);
        let _handle = producer.await.expect("the producer ends");
    }

    #[tokio::test(start_paused = true)]
    async fn a_barrier_is_acked_without_waiting_for_the_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(LogStore::open(dir.path()).expect("open log store"));
        let (handle, queues) = channels();
        let writer = tokio::spawn(drain(Arc::clone(&store), queues));

        handle.enqueue_access(entry("/before-flush"));
        handle.enqueue_stream(stream_row());
        let start = Instant::now();
        // The writer takes the rows and waits in its gather.
        tokio::time::sleep(GATHER_WINDOW / 5).await;
        handle.flush().await.expect("the writer drains");
        assert!(start.elapsed() < GATHER_WINDOW);
        assert_eq!(store.count().expect("count"), 1);
        assert_eq!(store.stream_log_count().expect("count"), 1);

        drop(handle);
        writer.await.expect("the writer ends");
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_every_handle_mid_wait_persists_everything_and_ends_the_loop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(LogStore::open(dir.path()).expect("open log store"));
        let (handle, queues) = channels();
        let writer = tokio::spawn(drain(Arc::clone(&store), queues));

        for i in 0..3 {
            handle.enqueue_access(entry(&format!("/r/{i}")));
        }
        handle.enqueue_stream(stream_row());
        handle.enqueue_stream(stream_row());
        let start = Instant::now();
        // The writer takes the rows and waits in its gather.
        tokio::time::sleep(GATHER_WINDOW / 5).await;
        drop(handle);
        writer.await.expect("the writer ends");

        assert!(start.elapsed() < GATHER_WINDOW);
        assert_eq!(store.count().expect("count"), 3);
        assert_eq!(store.stream_log_count().expect("count"), 2);
    }
}
