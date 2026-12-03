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

//! The outcome reports a worker sends to the supervisor's breaker
//! registry without waiting for them: [`HeldSuccesses`], shared by the
//! stream engines (Phase 1 audit C9, Story 12.12 Lot O N1) and the HTTP
//! proxy (backlog #99).
//!
//! A report's answer never changes the attempt that made it, so neither
//! plane needs to wait for it. What both need is the registry to read
//! each worker's outcomes as they happened: a run of successes coalesced
//! into one per [`SUCCESS_REPORT_WINDOW`], every failure sent, a success
//! never counted after a failure recorded after it, and a held success
//! never closing a circuit that left Closed while it was held.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use lorica_shmem::BreakerState;
use tokio::sync::watch;

use super::BreakerEngine;

/// How long a worker holds back the non-probe success reports of one
/// circuit after sending one (Story 12.12 Lot O, N1, for streams;
/// backlog #99 for HTTP).
///
/// Every attempt that succeeds reports, and over RPC each report is a
/// supervisor round trip: a 30,000 sessions/s DNS flood sent 30,000 of
/// them a second, which the supervisor serves on the same channels as
/// HTTP, and HTTP p99 on that node rose from 1.7 ms to 290 ms. HTTP sent
/// one per request the same way. The supervisor's registry reads a
/// success as "no consecutive failures, and close an open or half-open
/// circuit", so a run of successes acts as one: holding them back for
/// this long changes nothing for this worker's own sequence of outcomes.
/// What can move, by at most this window, is where the held success
/// lands among OTHER workers' reports. 100 ms keeps a busy circuit to
/// about ten success reports a second per worker.
///
/// Because the registry also closes an open or half-open circuit on any
/// success, a held success is dropped, not sent, once its circuit has
/// left Closed: it belongs to an attempt admitted before the circuit
/// opened, and sent late it would close a circuit other workers'
/// failures had just opened, which the next failures would open again,
/// with a second `stream_backend_down` for a stream. Closing an open or
/// half-open circuit is the probe's job, and a probe's success is never
/// held. Where the circuit's state comes from is
/// [`HeldSuccesses::reading_published`]'s to say.
pub const SUCCESS_REPORT_WINDOW: Duration = Duration::from_millis(100);

/// A circuit as the supervisor's registry keys it: the breaker key (a
/// route id, or a stream's `stream:<id>`) and the backend address.
pub type Circuit = (String, String);

/// The outcome reports one worker sends without waiting, per circuit:
/// non-probe successes held back for [`SUCCESS_REPORT_WINDOW`], and the
/// order between them and the failures.
///
/// A circuit's next success with no window open is sent at once, by a
/// flush task that then reopens the window every
/// [`SUCCESS_REPORT_WINDOW`] for as long as successes keep coming, and
/// closes it after a window in which none came.
///
/// **Order.** Every send of a circuit is registered synchronously, under
/// the map's lock, at the moment its outcome is recorded, and waits for
/// the sends it must follow before it leaves: a success send for every
/// send registered before it, a failure for the last success send
/// registered before it. Failures between two success sends go out side
/// by side, since the registry counts them the same in any order. A
/// failure takes the success pending when it is recorded and sends it
/// first, so a success recorded before a failure reaches the registry
/// before it, and one recorded after it, after it. This holds whether
/// the caller awaits the failure (streams) or spawns it (HTTP).
///
/// A circuit's entry goes once its window is closed and nothing of it is
/// pending or in flight, so a churning table of routes or streams leaves
/// nothing behind.
#[derive(Default)]
pub struct HeldSuccesses {
    circuits: parking_lot::Mutex<HashMap<Circuit, CircuitReports>>,
    /// The circuit states the supervisor publishes, which say whether a
    /// held success is still worth sending. Without them, the answers of
    /// this worker's own admissions say it ([`HeldSuccesses::observe`]).
    published: Option<&'static lorica_shmem::SharedRegion>,
}

#[derive(Default)]
struct CircuitReports {
    /// A success recorded since the last success send was registered.
    pending: bool,
    /// A flush task is running for the circuit.
    window_open: bool,
    /// Whether this worker's last admission of the circuit, while the
    /// entry lived, was answered by a circuit that had left Closed.
    observed_left_closed: bool,
    /// The last success send registered: every send registered after it
    /// waits for it.
    last_success: Option<Sent>,
    /// The failures registered since `last_success`: the next success
    /// send waits for all of them.
    failures: Vec<Sent>,
}

impl CircuitReports {
    fn idle(&self) -> bool {
        !self.pending
            && !self.window_open
            && self.last_success.as_ref().is_none_or(Sent::is_done)
            && self.failures.iter().all(Sent::is_done)
    }
}

/// Signals the end of one registered send, when it drops.
type Sending = watch::Sender<()>;

/// Waits for the end of one registered send. Nothing is ever sent on
/// the channel: the send is over when its [`Sending`] drops, whether it
/// completed or was cancelled.
#[derive(Clone)]
struct Sent(watch::Receiver<()>);

impl Sent {
    fn is_done(&self) -> bool {
        self.0.has_changed().is_err()
    }

    async fn wait(mut self) {
        // Only ever `Err`: the sender is dropped, never written.
        let _ = self.0.changed().await;
    }
}

/// One registered send of a circuit: what it waits for before it leaves,
/// and its [`Sending`], which ends it for the sends after it and lets
/// the circuit's entry go when it drops.
struct Turn {
    reports: Arc<HeldSuccesses>,
    circuit: Circuit,
    after: Vec<Sent>,
    sending: Option<Sending>,
}

impl Turn {
    async fn wait_for_predecessors(&mut self) {
        for sent in std::mem::take(&mut self.after) {
            sent.wait().await;
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        drop(self.sending.take());
        self.reports.forget_if_idle(&self.circuit);
    }
}

impl HeldSuccesses {
    /// Reporting for a worker that reads the circuit states the
    /// supervisor publishes in `region`: a held success whose circuit is
    /// published open or half-open is dropped.
    pub fn reading_published(region: &'static lorica_shmem::SharedRegion) -> Self {
        HeldSuccesses {
            published: Some(region),
            ..HeldSuccesses::default()
        }
    }

    /// Mark a success of `circuit` pending, and start its flush task if
    /// no window is open. Returns at once.
    pub fn record_success(self: &Arc<Self>, engine: &BreakerEngine, circuit: Circuit) {
        let circuit = {
            let mut circuits = self.circuits.lock();
            match circuits.entry(circuit) {
                Entry::Occupied(mut held) => {
                    let reports = held.get_mut();
                    reports.pending = true;
                    if reports.window_open {
                        return;
                    }
                    reports.window_open = true;
                    held.key().clone()
                }
                Entry::Vacant(free) => {
                    let circuit = free.key().clone();
                    free.insert(CircuitReports {
                        pending: true,
                        window_open: true,
                        ..CircuitReports::default()
                    });
                    circuit
                }
            }
        };
        tokio::spawn(Arc::clone(self).flush(engine.clone(), circuit));
    }

    /// Register a failure of `circuit`, after the success pending for it
    /// if there is one, and return the send. The order is fixed when this
    /// returns: the caller may await the future or spawn it.
    pub fn record_failure(
        self: &Arc<Self>,
        engine: &BreakerEngine,
        circuit: Circuit,
        was_probe: bool,
    ) -> impl Future<Output = ()> + Send + 'static {
        let (carried, mut failure) = {
            let mut circuits = self.circuits.lock();
            let held = circuits.entry(circuit.clone()).or_default();
            let carried = std::mem::take(&mut held.pending)
                .then(|| self.register_success(held, circuit.clone()));
            let failure = self.register_failure(held, circuit);
            (carried, failure)
        };
        let reports = Arc::clone(self);
        let engine = engine.clone();
        async move {
            if let Some(mut success) = carried {
                success.wait_for_predecessors().await;
                reports.send_success(&engine, &success.circuit).await;
            }
            failure.wait_for_predecessors().await;
            engine
                .record(&failure.circuit.0, &failure.circuit.1, false, was_probe)
                .await;
        }
    }

    /// Note the answer of this worker's admission of `route_id` and
    /// `backend`: `left_closed` when the circuit was open or half-open.
    /// Read in place of a published state, and only while a success of
    /// the circuit is held or in flight.
    pub fn observe(&self, route_id: &str, backend: &str, left_closed: bool) {
        let mut circuits = self.circuits.lock();
        if circuits.is_empty() {
            return;
        }
        if let Some(held) = circuits.get_mut(&(route_id.to_string(), backend.to_string())) {
            held.observed_left_closed = left_closed;
        }
    }

    fn register_success(self: &Arc<Self>, held: &mut CircuitReports, circuit: Circuit) -> Turn {
        let (sending, sent) = watch::channel(());
        let mut after: Vec<Sent> = std::mem::take(&mut held.failures);
        after.extend(held.last_success.replace(Sent(sent)));
        after.retain(|sent| !sent.is_done());
        Turn {
            reports: Arc::clone(self),
            circuit,
            after,
            sending: Some(sending),
        }
    }

    fn register_failure(self: &Arc<Self>, held: &mut CircuitReports, circuit: Circuit) -> Turn {
        let (sending, sent) = watch::channel(());
        held.failures.retain(|sent| !sent.is_done());
        held.failures.push(Sent(sent));
        let after = held
            .last_success
            .iter()
            .filter(|sent| !sent.is_done())
            .cloned()
            .collect();
        Turn {
            reports: Arc::clone(self),
            circuit,
            after,
            sending: Some(sending),
        }
    }

    /// Send the success pending for `circuit` now, then once per window
    /// while one became pending in it; close the window after a window
    /// that left nothing pending.
    async fn flush(self: Arc<Self>, engine: BreakerEngine, circuit: Circuit) {
        loop {
            let pending = {
                let mut circuits = self.circuits.lock();
                circuits.get_mut(&circuit).and_then(|held| {
                    std::mem::take(&mut held.pending)
                        .then(|| self.register_success(held, circuit.clone()))
                })
            };
            if let Some(mut success) = pending {
                success.wait_for_predecessors().await;
                self.send_success(&engine, &circuit).await;
            }
            tokio::time::sleep(SUCCESS_REPORT_WINDOW).await;
            if self.close_window_if_quiet(&circuit) {
                return;
            }
        }
    }

    /// Close the window of `circuit` if nothing became pending in it, and
    /// let the entry go if nothing of it is in flight either.
    fn close_window_if_quiet(&self, circuit: &Circuit) -> bool {
        let mut circuits = self.circuits.lock();
        let Some(held) = circuits.get_mut(circuit) else {
            return true;
        };
        if held.pending {
            return false;
        }
        held.window_open = false;
        if held.idle() {
            circuits.remove(circuit);
        }
        true
    }

    fn forget_if_idle(&self, circuit: &Circuit) {
        let mut circuits = self.circuits.lock();
        if circuits.get(circuit).is_some_and(CircuitReports::idle) {
            circuits.remove(circuit);
        }
    }

    /// Send a success of `circuit` unless the circuit has left Closed
    /// ([`SUCCESS_REPORT_WINDOW`] says why). The caller's turn has come.
    async fn send_success(&self, engine: &BreakerEngine, circuit: &Circuit) {
        if !self.left_closed(circuit) {
            engine.record(&circuit.0, &circuit.1, true, false).await;
        }
    }

    /// Whether `circuit` is open or half-open: as published, when this
    /// worker reads the published states, or else as this worker's last
    /// admission of it answered. With no region, a circuit the table does
    /// not hold, or no admission observed, nothing says so.
    fn left_closed(&self, circuit: &Circuit) -> bool {
        match self.published {
            Some(region) => matches!(
                region
                    .stream_breakers
                    .lookup(region.breaker_key(&circuit.0, &circuit.1)),
                Some(BreakerState::Open { .. } | BreakerState::HalfOpen)
            ),
            None => self
                .circuits
                .lock()
                .get(circuit)
                .is_some_and(|held| held.observed_left_closed),
        }
    }
}

/// Send a probe's success at once, on a task of its own: it is what
/// closes a half-open circuit, and is never held back.
pub fn send_probe_success(engine: &BreakerEngine, circuit: Circuit) {
    let engine = engine.clone();
    tokio::spawn(async move {
        engine.record(&circuit.0, &circuit.1, true, true).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An RPC breaker engine whose supervisor end answers every request
    /// and records each report as `success`, in arrival order.
    fn answering_rpc_engine() -> (BreakerEngine, Arc<parking_lot::Mutex<Vec<bool>>>) {
        let (worker_end, supervisor_end) =
            tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
        let (endpoint, _worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
        let (supervisor, mut incoming) = lorica_command::RpcEndpoint::new(supervisor_end);
        let reports = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&reports);
        tokio::spawn(async move {
            let _supervisor = supervisor;
            while let Some(request) = incoming.recv().await {
                if let Some(lorica_command::command::Payload::BreakerReport(r)) =
                    &request.command().payload
                {
                    recorded.lock().push(r.success);
                }
                let _ = request.reply_ok().await;
            }
        });
        let engine = BreakerEngine::rpc(endpoint, Duration::from_millis(500));
        (engine, reports)
    }

    fn circuit() -> Circuit {
        ("route-1".to_string(), "192.0.2.10:8080".to_string())
    }

    async fn reports_within(
        reports: &parking_lot::Mutex<Vec<bool>>,
        count: usize,
        within: Duration,
    ) -> Vec<bool> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let seen = reports.lock().clone();
            if seen.len() >= count || tokio::time::Instant::now() >= deadline {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_circuit_whose_window_ends_with_nothing_held_back_is_forgotten() {
        let (engine, reports) = answering_rpc_engine();
        let held = Arc::new(HeldSuccesses::default());

        held.record_success(&engine, circuit());
        held.record_success(&engine, circuit());
        assert_eq!(held.circuits.lock().len(), 1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !held.circuits.lock().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the circuit's entry outlived its windows"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let sent = reports.lock().len();
        assert!((1..=2).contains(&sent), "{sent} success reports");

        // A failure with no window open sends at once and leaves nothing.
        held.record_failure(&engine, circuit(), false).await;
        assert_eq!(reports.lock().len(), sent + 1);
        assert!(held.circuits.lock().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_spawned_failure_keeps_its_place_before_the_success_recorded_after_it() {
        let (engine, reports) = answering_rpc_engine();
        let held = Arc::new(HeldSuccesses::default());
        let failure = held.record_failure(&engine, circuit(), false);
        // Recorded after the failure, sent at once by its window: it must
        // still wait for the failure, whatever task runs first.
        held.record_success(&engine, circuit());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            reports.lock().is_empty(),
            "the success overtook the failure"
        );
        tokio::spawn(failure);
        assert_eq!(
            reports_within(&reports, 2, Duration::from_secs(2)).await,
            [false, true]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_success_recorded_after_a_spawned_failure_is_not_carried_ahead_of_it() {
        let (engine, reports) = answering_rpc_engine();
        let held = Arc::new(HeldSuccesses::default());
        held.record_success(&engine, circuit());
        assert_eq!(
            reports_within(&reports, 1, Duration::from_secs(2)).await,
            [true]
        );
        // Inside the window: held, then carried by the failure.
        held.record_success(&engine, circuit());
        let failure = held.record_failure(&engine, circuit(), false);
        // After the failure: held for the end of the window.
        held.record_success(&engine, circuit());
        tokio::spawn(failure);
        assert_eq!(
            reports_within(&reports, 4, Duration::from_secs(2)).await,
            [true, true, false, true]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failures_of_one_circuit_do_not_wait_for_each_other() {
        // A supervisor that answers nothing: each failure waits out its
        // RPC timeout, and the failures must do so side by side.
        let (worker_end, supervisor_end) =
            tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
        let (endpoint, _worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
        let (_supervisor, mut incoming) = lorica_command::RpcEndpoint::new(supervisor_end);
        let received = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&received);
        tokio::spawn(async move {
            let mut unanswered = Vec::new();
            while let Some(request) = incoming.recv().await {
                counted.fetch_add(1, Ordering::SeqCst);
                unanswered.push(request);
            }
        });
        let engine = BreakerEngine::rpc(endpoint, Duration::from_secs(30));
        let held = Arc::new(HeldSuccesses::default());
        for _ in 0..5 {
            tokio::spawn(held.record_failure(&engine, circuit(), false));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while received.load(Ordering::SeqCst) < 5 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{} of 5 failures sent",
                received.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_observed_open_circuit_drops_the_held_success_and_a_closed_one_keeps_it() {
        let (engine, reports) = answering_rpc_engine();
        let held = Arc::new(HeldSuccesses::default());
        held.record_success(&engine, circuit());
        assert_eq!(
            reports_within(&reports, 1, Duration::from_secs(2)).await,
            [true]
        );
        held.record_success(&engine, circuit());
        held.observe(&circuit().0, &circuit().1, true);
        // The entry goes only after the window that held the success has
        // ended, so its fate is settled once the entry is gone.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !held.circuits.lock().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the circuit's entry outlived its windows"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*reports.lock(), [true], "dropped: the circuit left Closed");

        // Closed again by the time the window ends: sent. The success that
        // opens the window must be sent before the next is recorded, or
        // the two coalesce into one report and nothing is held.
        held.record_success(&engine, circuit());
        assert_eq!(
            reports_within(&reports, 2, Duration::from_secs(2)).await,
            [true, true]
        );
        held.record_success(&engine, circuit());
        held.observe(&circuit().0, &circuit().1, true);
        held.observe(&circuit().0, &circuit().1, false);
        assert_eq!(
            reports_within(&reports, 3, SUCCESS_REPORT_WINDOW * 4).await,
            [true, true, true]
        );
    }
}
