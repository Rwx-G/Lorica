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

//! The slot sockets of UDP streams across a transfer (Story 12.16 AC #5,
//! #9, #10): whose reads are held, where each one is found by the new
//! generation, and where the client datagrams of the sessions the old
//! generation kept go.
//!
//! Both generations hold the same slot sockets: the old worker's
//! descriptor and the new worker's are one kernel socket, with one
//! receive queue. While the transfer of its stream runs, neither reads
//! it: the old worker stopped before its sessions were taken, the new one
//! has not started. Datagrams wait in the queue (or are dropped by the
//! kernel and counted `slot_overflow`), and the new worker reads them
//! once its hold is released.
//!
//! # Who counts `slot_overflow`
//!
//! The kernel's overflow count belongs to the socket, which both
//! generations read during a hot upgrade, and a stream that does not
//! transfer is read by both at once until the old one's quiesce. So one
//! generation counts a slot socket's overflow at a time, and the count is
//! handed over at the park (Story 12.16 AC #9):
//!
//! - the old generation counts until it parks; from then on it counts
//!   nothing on any slot socket, whether or not the transfer commits, and
//!   it sends each slot socket's last count ([`super::SlotDrops`]);
//! - the new generation, started with
//!   [`crate::StreamRuntime::spawn_held`], counts nothing until its
//!   transfer is over, then counts each slot socket from the count the
//!   old generation sent, or from its own first datagram when none came.
//!
//! # Which binding a transferred item lands on
//!
//! Each generation numbers its bindings itself: the new supervisor gives
//! every binding a fresh `bind_gen`, inherited sockets included, so the
//! old generation's `bind_gen` in a frame names nothing here. What both
//! generations share is the socket: a binding is found by its stream and
//! the address of a socket it attached (the slot socket a session
//! answers from, the listener a connection was accepted on, exactly or
//! as a wildcard on its port), and an item adopted, a session kept or a
//! slot count carried takes this generation's `bind_gen` from it. The
//! old generation's keys travel back unchanged, so the old side finds
//! its own sessions by its own `bind_gen`. A slot count is the one
//! exception to the address: it belongs to the kernel socket, so it is
//! carried only onto the same socket, named by its inode; a group bound
//! afresh on the same address starts its count at its first datagram.
//!
//! A drop is counted by the generation that first reads a datagram
//! queued after it, once. Left out: a hot upgrade that never reaches the
//! park (the node's switch off, no channel, no `HELLO` in time) hands no
//! count over, so from the new generation's transfer end until the old
//! one's quiesce both count a stream they both read.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use lorica_config::models::DatagramDropReason;

use super::adopt::Returns;
use super::frame::{ForwardedDatagram, SlotDrops, UdpSessionKey};
use crate::canonical;
use crate::counters::StreamCounters;
use crate::listener::LoopMode;
use crate::udp::SessionKey;

/// Client datagrams queued towards the sessions the old generation kept,
/// at most, for one transfer: past it a datagram is dropped and counted
/// `forward_queue_full`, as is every one the relay could not send
/// ([`KeptSessions::unrelayed`]) or still queued when the set drops. The
/// caller drains the queue onto the transfer channel as fast as the
/// channel takes frames.
pub const FORWARD_QUEUE_DATAGRAMS: usize = 1024;

/// The holds standing in one worker.
#[derive(Debug, Default)]
struct Held {
    /// Holds by stream id, with how many each.
    streams: HashMap<String, usize>,
    /// Holds of every stream that transfers on an upgrade
    /// ([`lorica_config::models::Stream::transfers_on_upgrade`]), as each
    /// receive loop reads its stream's current snapshot.
    transferring: usize,
    /// Holds on counting `slot_overflow`, on every slot socket.
    uncounted: usize,
    /// This generation handed the count over to the next one for good.
    handed_over: bool,
}

impl Held {
    fn holds(&self, stream_id: &str, transfers: impl FnOnce() -> bool) -> bool {
        self.streams.get(stream_id).is_some_and(|n| *n > 0)
            || (self.transferring > 0 && transfers())
    }

    fn counting(&self) -> bool {
        self.uncounted == 0 && !self.handed_over
    }
}

/// What one [`SlotReadHold`] holds.
#[derive(Debug)]
enum Scope {
    Streams(Vec<String>),
    Transferring,
    /// The reads of every stream that transfers, and counting
    /// `slot_overflow` on every slot socket.
    Incoming,
    /// Kept for the rest of the generation, or already released.
    Nothing,
}

/// Which streams' slot reads are held in this worker: a receive loop
/// reads its socket only while its stream has no hold.
#[derive(Debug, Clone)]
pub(crate) struct SlotHolds(Arc<watch::Sender<Held>>);

impl Default for SlotHolds {
    fn default() -> Self {
        SlotHolds(Arc::new(watch::channel(Held::default()).0))
    }
}

impl SlotHolds {
    /// Hold the slot reads of `streams` until the returned hold drops.
    pub(crate) fn hold(&self, streams: Vec<String>) -> SlotReadHold {
        self.0.send_modify(|held| {
            for stream_id in &streams {
                *held.streams.entry(stream_id.clone()).or_default() += 1;
            }
        });
        SlotReadHold {
            holds: self.clone(),
            scope: Scope::Streams(streams),
        }
    }

    /// Hold the slot reads of every stream that transfers on an upgrade,
    /// those the table brings later included, until the returned hold
    /// drops.
    pub(crate) fn hold_transferring(&self) -> SlotReadHold {
        self.0.send_modify(|held| held.transferring += 1);
        SlotReadHold {
            holds: self.clone(),
            scope: Scope::Transferring,
        }
    }

    /// The new generation's hold from its start: the reads of every
    /// stream that transfers, and counting `slot_overflow` on every slot
    /// socket, until the returned hold drops.
    pub(crate) fn hold_incoming(&self) -> SlotReadHold {
        self.0.send_modify(|held| {
            held.transferring += 1;
            held.uncounted += 1;
        });
        SlotReadHold {
            holds: self.clone(),
            scope: Scope::Incoming,
        }
    }

    /// Stop counting `slot_overflow` on every slot socket for the rest of
    /// this generation: the old generation's park hands the count over.
    pub(crate) fn hand_counting_over(&self) {
        self.0.send_modify(|held| held.handed_over = true);
    }

    /// What a receive loop watches.
    pub(crate) fn watch(&self) -> SlotWatch {
        SlotWatch(self.0.subscribe())
    }

    /// Whether `stream_id`'s slot reads are held now, `transfers`
    /// whether the stream transfers on an upgrade.
    #[cfg(test)]
    pub(crate) fn is_held(&self, stream_id: &str, transfers: impl FnOnce() -> bool) -> bool {
        self.0.borrow().holds(stream_id, transfers)
    }

    /// Whether this generation counts `slot_overflow` now.
    #[cfg(test)]
    pub(crate) fn counting(&self) -> bool {
        self.0.borrow().counting()
    }

    fn release(&self, scope: Scope) {
        match scope {
            Scope::Nothing => {}
            Scope::Transferring => self.0.send_modify(|held| {
                held.transferring = held.transferring.saturating_sub(1);
            }),
            Scope::Incoming => self.0.send_modify(|held| {
                held.transferring = held.transferring.saturating_sub(1);
                held.uncounted = held.uncounted.saturating_sub(1);
            }),
            Scope::Streams(streams) => self.0.send_modify(|held| {
                for stream_id in &streams {
                    if let Some(n) = held.streams.get_mut(stream_id) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            held.streams.remove(stream_id);
                        }
                    }
                }
            }),
        }
    }
}

/// A receive loop's view of the holds.
#[derive(Debug)]
pub(crate) struct SlotWatch(watch::Receiver<Held>);

impl SlotWatch {
    /// Whether `stream_id`'s slot reads are held now, `transfers`
    /// whether the stream transfers on an upgrade; marks the holds as
    /// seen, so [`SlotWatch::changed`] waits for the next change.
    pub(crate) fn is_held(&mut self, stream_id: &str, transfers: impl FnOnce() -> bool) -> bool {
        self.0.borrow_and_update().holds(stream_id, transfers)
    }

    /// Whether this generation counts `slot_overflow` now.
    pub(crate) fn counting(&self) -> bool {
        self.0.borrow().counting()
    }

    /// Resolve at the next change of the holds. Cancel-safe.
    pub(crate) async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            // The sender lives as long as the runtime that spawned the
            // loop; a loop outliving it waits for its stop instead.
            std::future::pending::<()>().await;
        }
    }
}

/// This worker's reads of the slot sockets of some UDP streams, stopped
/// (Story 12.16 AC #9): from [`crate::StreamRuntime::spawn_held`] or
/// [`crate::StreamRuntimeHandle::hold_slot_reads`] on the new generation,
/// or inside a [`super::ParkedBatch`] on the old one. A loop between two
/// datagrams stays there; one attached later does not start reading.
/// Dropping the hold, or [`SlotReadHold::release`], resumes them. The
/// hold [`crate::StreamRuntime::spawn_held`] gives also stops counting
/// `slot_overflow` until it is released (see the module's rule).
#[derive(Debug)]
pub struct SlotReadHold {
    holds: SlotHolds,
    scope: Scope,
}

impl SlotReadHold {
    /// Resume the reads: the transfer committed, aborted or timed out.
    pub fn release(self) {
        drop(self);
    }

    /// Keep the reads stopped for the rest of this generation.
    pub(crate) fn keep(mut self) {
        self.scope = Scope::Nothing;
    }
}

impl Drop for SlotReadHold {
    fn drop(&mut self) {
        let scope = std::mem::replace(&mut self.scope, Scope::Nothing);
        self.holds.release(scope);
    }
}

/// One slot socket's overflow count as this generation follows it: the
/// count the last datagram it counted from carried, `None` before the
/// first, or what the previous generation handed over.
#[derive(Debug, Default)]
pub(crate) struct SlotOverflow(Mutex<Option<u32>>);

impl SlotOverflow {
    fn last(&self) -> MutexGuard<'_, Option<u32>> {
        // One value read or replaced whole: a poisoned lock is usable.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A datagram read with `carried`, the socket's overflow count when
    /// it was queued: returns the drops to count. Not `counting`, it
    /// counts nothing and leaves the base where it is (see the module's
    /// rule). The first datagram only sets the base, unless the previous
    /// generation's count was handed over.
    pub(crate) fn observe(&self, carried: u32, counting: bool) -> u32 {
        if !counting {
            return 0;
        }
        let Some(last) = self.last().replace(carried) else {
            return 0;
        };
        // The count is a wrapping `u32`; a datagram queued before the
        // previous one would read as a huge step and never arrives
        // after it on one socket.
        let dropped = carried.wrapping_sub(last);
        if dropped < u32::MAX / 2 {
            dropped
        } else {
            0
        }
    }

    /// Count from `count` on: the previous generation's last.
    fn carry(&self, count: u32) {
        *self.last() = Some(count);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SlotKey {
    stream_id: String,
    bind_gen: u64,
    addr: SocketAddr,
}

/// The socket behind one entry: a UDP slot socket, held weakly, or a
/// TCP listener, alive while its binding's loops have not stopped.
#[derive(Debug)]
enum Attached {
    /// A slot socket and its identity ([`SlotDrops::socket`]).
    Udp(Weak<UdpSocket>, Option<u64>),
    Tcp,
}

/// `socket`'s inode, which a duplicate of its descriptor shares, in this
/// process or the next generation's.
fn socket_identity(socket: &UdpSocket) -> Option<u64> {
    let fd = socket.as_fd().try_clone_to_owned().ok()?;
    std::fs::File::from(fd)
        .metadata()
        .ok()
        .map(|meta| meta.ino())
}

#[derive(Debug)]
struct Slot {
    socket: Attached,
    /// What its binding's loops do.
    mode: watch::Receiver<LoopMode>,
    overflow: Arc<SlotOverflow>,
}

impl Slot {
    /// Its loops' mode, `None` once they stopped or its socket is gone.
    fn live_mode(&self) -> Option<LoopMode> {
        let mode = *self.mode.borrow();
        let held = match &self.socket {
            Attached::Udp(socket, _) => socket.strong_count() > 0,
            Attached::Tcp => true,
        };
        (held && mode != LoopMode::Stopped).then_some(mode)
    }

    fn udp(&self) -> Option<Arc<UdpSocket>> {
        match &self.socket {
            Attached::Udp(socket, _) => socket.upgrade(),
            Attached::Tcp => None,
        }
    }

    fn identity(&self) -> Option<u64> {
        match &self.socket {
            Attached::Udp(_, identity) => *identity,
            Attached::Tcp => None,
        }
    }
}

/// A binding found by a socket address: this generation's `bind_gen`,
/// whether its loops drain, and its UDP slot socket.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    pub(crate) bind_gen: u64,
    pub(crate) draining: bool,
    pub(crate) socket: Option<Arc<UdpSocket>>,
}

/// Every socket this worker attached, by stream, binding and the
/// socket's own address: how an item from the old generation finds this
/// generation's binding (see the module doc), where an adopted session
/// finds the slot socket it answers its client from, where a datagram
/// handed back is served, and each slot socket's overflow count. Holds
/// no socket alive.
#[derive(Debug, Clone, Default)]
pub(crate) struct SlotRegistry(Arc<Mutex<HashMap<SlotKey, Slot>>>);

impl SlotRegistry {
    fn slots(&self) -> MutexGuard<'_, HashMap<SlotKey, Slot>> {
        // Each critical section is one map operation.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record `socket`, attached for `stream_id`'s binding `bind_gen`
    /// whose loops follow `mode`. Returns the overflow count its receive
    /// loop follows.
    pub(crate) fn insert(
        &self,
        stream_id: &str,
        bind_gen: u64,
        socket: &Arc<UdpSocket>,
        mode: watch::Receiver<LoopMode>,
    ) -> Arc<SlotOverflow> {
        let overflow = Arc::new(SlotOverflow::default());
        let Ok(addr) = socket.local_addr() else {
            return overflow;
        };
        self.record(
            stream_id,
            bind_gen,
            addr,
            Slot {
                socket: Attached::Udp(Arc::downgrade(socket), socket_identity(socket)),
                mode,
                overflow: Arc::clone(&overflow),
            },
        );
        overflow
    }

    /// Record the TCP listener bound to `addr`, attached for
    /// `stream_id`'s binding `bind_gen` whose loops follow `mode`: how a
    /// connection accepted on it finds this generation's binding.
    pub(crate) fn insert_listener(
        &self,
        stream_id: &str,
        bind_gen: u64,
        addr: SocketAddr,
        mode: watch::Receiver<LoopMode>,
    ) {
        self.record(
            stream_id,
            bind_gen,
            addr,
            Slot {
                socket: Attached::Tcp,
                mode,
                overflow: Arc::default(),
            },
        );
    }

    fn record(&self, stream_id: &str, bind_gen: u64, addr: SocketAddr, slot: Slot) {
        let mut slots = self.slots();
        slots.retain(|_, slot| slot.live_mode().is_some());
        slots.insert(
            SlotKey {
                stream_id: stream_id.to_string(),
                bind_gen,
                addr,
            },
            slot,
        );
    }

    /// The binding of `stream_id` whose socket `local` reaches, by
    /// address only (see the module doc): a socket bound to `local`
    /// before a wildcard one on its port, a serving binding before a
    /// draining one, the newest first. `udp` asks for a slot socket, else
    /// a listener. `None` when no binding of the stream with such a
    /// socket runs here.
    fn at(&self, stream_id: &str, local: SocketAddr, udp: bool) -> Option<Found> {
        let local = canonical(local);
        let slots = self.slots();
        slots
            .iter()
            .filter(|(key, slot)| {
                key.stream_id == stream_id && matches!(slot.socket, Attached::Udp(..)) == udp
            })
            .filter_map(|(key, slot)| {
                let addr = canonical(key.addr);
                let exact = addr == local;
                let wildcard = addr.ip().is_unspecified() && addr.port() == local.port();
                let mode = slot.live_mode()?;
                (exact || wildcard).then_some((
                    exact,
                    mode == LoopMode::Serving,
                    key.bind_gen,
                    slot,
                ))
            })
            .max_by_key(|(exact, serving, bind_gen, _)| (*exact, *serving, *bind_gen))
            .map(|(_, serving, bind_gen, slot)| Found {
                bind_gen,
                draining: !serving,
                socket: slot.udp(),
            })
    }

    /// The serving binding of `stream_id` an adopted item lands on: the
    /// one with the slot socket bound to `slot` for a session (`udp`), or
    /// the listener a connection to `local` was accepted on. Not one
    /// that drains: its drain has already marked its connections.
    pub(crate) fn serving(&self, stream_id: &str, local: SocketAddr, udp: bool) -> Option<Found> {
        self.at(stream_id, local, udp)
            .filter(|found| !found.draining)
    }

    /// The slot socket of `stream_id` a datagram to `local` reaches, with
    /// its binding: serving or draining, `None` once none runs here.
    pub(crate) fn reaching(&self, stream_id: &str, local: SocketAddr) -> Option<Found> {
        self.at(stream_id, local, true)
            .filter(|found| found.socket.is_some())
    }

    /// The engine's key of a session the old generation kept, in the
    /// binding here whose receive loops read its client's datagrams
    /// ([`SlotRegistry::reaching`], a draining one included), or `None`
    /// when none of its stream reaches its address.
    pub(crate) fn translate(&self, named: &UdpSessionKey) -> Option<SessionKey> {
        let found = self.reaching(&named.stream_id, named.local)?;
        Some(SessionKey {
            bind_gen: found.bind_gen,
            ..session_key(named)
        })
    }

    /// Each slot socket this worker still holds whose overflow count is
    /// known, with that count: what the park hands over.
    pub(crate) fn drops(&self) -> Vec<SlotDrops> {
        self.slots()
            .iter()
            .filter(|(_, slot)| slot.udp().is_some())
            .filter_map(|(key, slot)| {
                Some(SlotDrops {
                    stream_id: key.stream_id.clone(),
                    socket: slot.identity()?,
                    slot: key.addr,
                    count: (*slot.overflow.last())?,
                })
            })
            .collect()
    }

    /// Count `drops.slot` from the count the previous generation handed
    /// over, on the same socket only (see the module doc), under
    /// whichever binding of its stream holds it here. A slot socket this
    /// worker does not hold is skipped: its count starts at its first
    /// datagram, if it ever comes.
    pub(crate) fn carry(&self, drops: &SlotDrops) {
        let slots = self.slots();
        let same = slots.iter().find(|(key, slot)| {
            key.stream_id == drops.stream_id
                && key.addr == drops.slot
                && slot.identity() == Some(drops.socket)
                && slot.live_mode().is_some()
        });
        if let Some((_, slot)) = same {
            slot.overflow.carry(drops.count);
        }
    }
}

/// What became of a datagram offered to the kept-session routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Routed {
    /// No session of its key was kept: the engine serves it.
    NotKept,
    /// Queued towards the old generation.
    Queued,
    /// Its session was kept and the queue is full: dropped, to be
    /// counted `forward_queue_full`.
    Full,
}

/// The old generation's key of a kept session, which it finds the
/// session by, and the queue towards it.
type Route = (UdpSessionKey, mpsc::Sender<ForwardedDatagram>);

#[derive(Debug, Default)]
struct Routes {
    by_key: RwLock<HashMap<SessionKey, Route>>,
    /// The routes' count, read without the lock on every datagram.
    count: AtomicUsize,
}

/// The routes of the sessions the old generation kept, which the receive
/// loops consult before the engine: a datagram whose key has one goes to
/// its queue, never to a new backend session (Story 12.16 AC #10).
#[derive(Debug, Clone, Default)]
pub(crate) struct KeptRegistry(Arc<Routes>);

impl KeptRegistry {
    /// Route a datagram of `key`, received on `stream_id`'s slot socket.
    pub(crate) fn route(&self, key: &SessionKey, payload: &[u8]) -> Routed {
        if self.0.count.load(Ordering::Acquire) == 0 {
            return Routed::NotKept;
        }
        let routes = self.0.by_key.read().unwrap_or_else(PoisonError::into_inner);
        let Some((named, queue)) = routes.get(key) else {
            return Routed::NotKept;
        };
        // Reserved first, so a full queue costs no copy of the payload.
        let Ok(slot) = queue.try_reserve() else {
            return Routed::Full;
        };
        slot.send(ForwardedDatagram {
            key: UdpSessionKey {
                local: key.local,
                client: key.client,
                ..named.clone()
            },
            payload: payload.to_vec(),
        });
        Routed::Queued
    }

    fn add(
        &self,
        keys: &HashMap<UdpSessionKey, SessionKey>,
        queue: &mpsc::Sender<ForwardedDatagram>,
    ) {
        let mut routes = self
            .0
            .by_key
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for (named, key) in keys {
            routes.insert(*key, (named.clone(), queue.clone()));
        }
        self.0.count.store(routes.len(), Ordering::Release);
    }

    pub(crate) fn remove<'a>(&self, keys: impl IntoIterator<Item = &'a SessionKey>) {
        let mut routes = self
            .0
            .by_key
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for key in keys {
            routes.remove(key);
        }
        self.0.count.store(routes.len(), Ordering::Release);
    }
}

/// The session key `named` stands for, in the engine's form.
pub(crate) fn session_key(named: &UdpSessionKey) -> SessionKey {
    SessionKey {
        bind_gen: named.bind_gen,
        local: canonical(named.local),
        client: canonical(named.client),
    }
}

/// New generation, after a commit: the UDP sessions the old generation
/// declared it keeps ([`super::Frame::SessionKept`]): those `READY`
/// refused, and those it did not park, a session still selecting its
/// backend among them (Story 12.16 AC #10). Until each ends, this worker
/// sends none of their clients' datagrams to a backend: the receive
/// loops queue them here, and the caller sends each one to the old
/// generation as a [`super::Frame::Datagram`], where
/// [`crate::StreamRuntimeHandle::inject_datagram`] hands it to its
/// session. Dropping it ends every route: the old generation's drain is
/// over, or its channel is gone. What is still queued then is counted
/// `forward_queue_full`, never relayed.
#[derive(Debug)]
pub struct KeptSessions {
    registry: KeptRegistry,
    keys: HashMap<UdpSessionKey, SessionKey>,
    queue: mpsc::Receiver<ForwardedDatagram>,
    /// Where a datagram the old generation hands back is served.
    returns: Option<Returns>,
    /// Where a datagram that could not be relayed is counted.
    counters: Arc<StreamCounters>,
}

impl KeptSessions {
    /// `kept` pairs each key the old generation declared with the
    /// engine's key of the same session in this generation's binding
    /// ([`SlotRegistry::translate`]), which the receive loops look up.
    pub(crate) fn new(
        registry: KeptRegistry,
        kept: Vec<(UdpSessionKey, SessionKey)>,
        returns: Option<Returns>,
        counters: Arc<StreamCounters>,
    ) -> KeptSessions {
        let (sender, queue) = mpsc::channel(FORWARD_QUEUE_DATAGRAMS);
        let keys: HashMap<UdpSessionKey, SessionKey> = kept.into_iter().collect();
        registry.add(&keys, &sender);
        KeptSessions {
            registry,
            keys,
            queue,
            returns,
            counters,
        }
    }

    /// Sessions still kept.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether none is kept any more: [`KeptSessions::recv`] then ends
    /// once the queue is drained.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The sessions still kept.
    pub fn keys(&self) -> impl Iterator<Item = &UdpSessionKey> {
        self.keys.keys()
    }

    /// The next datagram to send to the old generation, in the order the
    /// receive loops read them; `None` once no session is kept and the
    /// queue is empty. Cancel-safe.
    pub async fn recv(&mut self) -> Option<ForwardedDatagram> {
        self.queue.recv().await
    }

    /// The next queued datagram, if one is there, without waiting: for a
    /// caller that holds the routes without relaying.
    pub fn try_recv(&mut self) -> Option<ForwardedDatagram> {
        self.queue.try_recv().ok()
    }

    /// `datagram`, taken from the queue, could not be relayed: counted
    /// `forward_queue_full` on its stream, like one the full queue
    /// refused.
    pub fn unrelayed(&self, datagram: &ForwardedDatagram) {
        self.counters
            .stream(&datagram.key.stream_id)
            .dropped(DatagramDropReason::ForwardQueueFull);
    }

    /// The old generation said this session has ended and handed back
    /// `returned`, the datagram it could not take
    /// ([`super::Frame::SessionEnded`]): its client is served here from
    /// now on, `returned` first, as if read from its slot socket, after
    /// any datagram handed back before it. The session's route stands
    /// until `returned` is served: a datagram of its client read
    /// meanwhile still goes to the old generation, and comes back after
    /// it. Returns whether the session was still kept: a second datagram
    /// handed back for one session is served all the same.
    pub fn ended(&mut self, returned: ForwardedDatagram) -> bool {
        let session = self.keys.remove(&returned.key);
        let kept = session.is_some();
        match self.returns.as_mut() {
            Some(returns) => {
                returns.give(returned, session.map(|s| (self.registry.clone(), s)));
            }
            None => self.registry.remove(session.as_ref()),
        }
        kept
    }
}

impl Drop for KeptSessions {
    fn drop(&mut self) {
        // Routes first: no receive loop queues anything past this point,
        // so the drain below ends.
        self.registry.remove(self.keys.values());
        while let Ok(datagram) = self.queue.try_recv() {
            self.unrelayed(&datagram);
        }
    }
}

/// What became of a datagram handed to the old generation's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Injection {
    /// The session took it, as if read from its slot socket: forwarded,
    /// or dropped and counted by its own bounds and rates.
    Delivered,
    /// No session of that key takes datagrams here any more: hand the
    /// datagram back in [`super::Frame::SessionEnded`], so the new
    /// generation serves the client itself, that datagram first.
    SessionGone,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(client: &str) -> UdpSessionKey {
        UdpSessionKey {
            stream_id: "dns".into(),
            bind_gen: 3,
            local: "192.0.2.1:53".parse().unwrap(),
            client: client.parse().unwrap(),
        }
    }

    #[test]
    fn holds_count_and_release_per_stream() {
        let holds = SlotHolds::default();
        let mut watch = holds.watch();
        let first = holds.hold(vec!["a".into(), "b".into()]);
        let second = holds.hold(vec!["a".into()]);
        assert!(watch.is_held("a", || false) && watch.is_held("b", || false));
        first.release();
        assert!(watch.is_held("a", || false), "the second hold still stands");
        assert!(!watch.is_held("b", || false));
        second.keep();
        assert!(holds.is_held("a", || false), "a kept hold never releases");
    }

    #[test]
    fn a_hold_of_transferring_streams_reads_each_stream() {
        let holds = SlotHolds::default();
        let all = holds.hold_transferring();
        assert!(holds.is_held("t", || true));
        assert!(!holds.is_held("d", || false));
        assert!(holds.counting(), "reads held, the count still counted");
        all.release();
        assert!(!holds.is_held("t", || true));
    }

    #[test]
    fn the_incoming_hold_stops_counting_until_released_and_a_hand_over_for_good() {
        let holds = SlotHolds::default();
        let incoming = holds.hold_incoming();
        assert!(holds.is_held("t", || true) && !holds.is_held("d", || false));
        assert!(!holds.counting());
        incoming.release();
        assert!(!holds.is_held("t", || true));
        assert!(holds.counting());
        holds.hand_counting_over();
        assert!(!holds.counting());
        holds.hold_incoming().release();
        assert!(!holds.counting(), "a hand-over is never taken back");
    }

    /// The rule of the module doc on one slot socket both generations
    /// read at once (a stream that does not transfer): the old one counts
    /// until its park, the new one from its transfer's end, from the
    /// count the old one handed over. Whatever the interleaving of their
    /// reads, every drop is counted once.
    #[test]
    fn two_generations_reading_one_socket_count_each_drop_once() {
        // The count each datagram carries, in queue order: drops fall
        // between them. The last one is read by the new generation.
        let carried = [0u32, 0, 2, 2, 3, 5, 5, 6, 9, 9];
        let last = carried.len() - 1;
        // The park falls before datagram `park`, the new generation's
        // transfer ends before datagram `end`, and `pattern` says which
        // generation reads each datagram but the last, before and after
        // the park alike (the old one reads until its quiesce).
        for park in 1..=last {
            for end in park..=last {
                for pattern in 0u32..(1 << last) {
                    let old_reads = |i: usize| i < last && pattern & (1 << i) != 0;
                    // An old generation that read nothing before its
                    // park has no count to hand over.
                    let Some(first) = (0..park).find(|i| old_reads(*i)) else {
                        continue;
                    };
                    let (old, new) = (SlotOverflow::default(), SlotOverflow::default());
                    let mut counted = 0;
                    for (i, count) in carried.iter().enumerate() {
                        if i == park {
                            let handed = (*old.last()).expect("the old count");
                            new.carry(handed);
                        }
                        counted += if old_reads(i) {
                            old.observe(*count, i < park)
                        } else {
                            new.observe(*count, i >= end)
                        };
                    }
                    assert_eq!(
                        counted,
                        carried[last] - carried[first],
                        "park before {park}, transfer end before {end}, reads {pattern:09b}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_wrapping_count_counts_forward_and_never_back() {
        let overflow = SlotOverflow::default();
        assert_eq!(overflow.observe(u32::MAX - 1, true), 0);
        assert_eq!(overflow.observe(1, true), 3);
        assert_eq!(overflow.observe(0, true), 0, "a step back counts nothing");
    }

    /// The engine's key of `named` in this generation's binding
    /// `bind_gen`.
    fn here(named: &UdpSessionKey, bind_gen: u64) -> SessionKey {
        SessionKey {
            bind_gen,
            ..session_key(named)
        }
    }

    #[tokio::test]
    async fn a_kept_session_queues_its_datagrams_until_it_ends() {
        let registry = KeptRegistry::default();
        let mapped = named("[::ffff:192.0.2.10]:5353");
        let mut kept = KeptSessions::new(
            registry.clone(),
            vec![(mapped.clone(), here(&mapped, 9))],
            None,
            Arc::new(StreamCounters::new()),
        );
        // The receive loop's canonical key of the same client, in this
        // generation's binding.
        let key = here(&named("192.0.2.10:5353"), 9);
        assert_eq!(
            registry.route(&session_key(&named("192.0.2.10:5353")), b"x"),
            Routed::NotKept,
            "the old generation's binding names nothing here"
        );
        assert_eq!(registry.route(&key, b"q1"), Routed::Queued);
        let other = here(&named("192.0.2.11:5353"), 9);
        assert_eq!(registry.route(&other, b"x"), Routed::NotKept);
        let forwarded = kept.recv().await.unwrap();
        assert_eq!(forwarded.payload, b"q1");
        assert_eq!(forwarded.key.client, key.client);
        assert_eq!(
            forwarded.key.bind_gen, mapped.bind_gen,
            "the old generation finds its session by its own binding"
        );
        assert!(kept.ended(ForwardedDatagram {
            key: mapped.clone(),
            payload: b"late".to_vec(),
        }));
        assert!(kept.is_empty());
        assert_eq!(registry.route(&key, b"q2"), Routed::NotKept);
        assert_eq!(kept.recv().await, None, "no route left, nothing queued");
    }

    /// A kept session's route stands until the datagram handed back for
    /// it is served: a datagram its client sends meanwhile still goes to
    /// the old generation, which hands it back after, so the one handed
    /// back first is served first. The stream runtime here is not driven
    /// until the check, so the hand-back waits as it would behind a
    /// receive loop.
    #[test]
    fn a_kept_session_s_route_stands_until_its_hand_back_is_served() {
        use super::super::adopt::Returning;
        use crate::caps::CapsRegistry;
        use crate::handler::Engines;
        use crate::local::BoundPorts;
        use crate::table::SharedTable;
        use crate::tracker::ConnectionTracker;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let returning = Returning {
            runtime: runtime.handle().clone(),
            engines: Engines::default(),
            table: SharedTable::default(),
            tracker: ConnectionTracker::new(),
            bound_ports: BoundPorts::new(),
            caps: CapsRegistry::new(),
            slots: SlotRegistry::default(),
        };
        let registry = KeptRegistry::default();
        let client = named("192.0.2.10:5353");
        let key = here(&client, 9);
        let mut kept = KeptSessions::new(
            registry.clone(),
            vec![(client.clone(), key)],
            Some(Returns::new(returning)),
            Arc::new(StreamCounters::new()),
        );
        assert!(kept.ended(ForwardedDatagram {
            key: client,
            payload: b"returned".to_vec(),
        }));
        assert!(kept.is_empty());
        assert_eq!(
            registry.route(&key, b"next"),
            Routed::Queued,
            "the hand-back is not served yet"
        );
        runtime.block_on(async {
            for _ in 0..100 {
                if registry.0.count.load(Ordering::Acquire) == 0 {
                    return;
                }
                tokio::task::yield_now().await;
            }
        });
        assert_eq!(registry.route(&key, b"later"), Routed::NotKept);
        let relayed = kept.try_recv().expect("the datagram routed meanwhile");
        assert_eq!(relayed.payload, b"next");
    }

    /// A full queue refuses the next datagram; a dropped set releases
    /// every route and counts what it still queued `forward_queue_full`,
    /// as it counts one the relay could not send.
    #[tokio::test]
    async fn a_full_queue_drops_and_a_dropped_set_releases_every_route_and_counts_its_queue() {
        let registry = KeptRegistry::default();
        let counters = Arc::new(StreamCounters::new());
        let client = named("192.0.2.10:5353");
        let key = here(&client, 9);
        let mut kept = KeptSessions::new(
            registry.clone(),
            vec![(client, key)],
            None,
            Arc::clone(&counters),
        );
        for _ in 0..FORWARD_QUEUE_DATAGRAMS {
            assert_eq!(registry.route(&key, b"q"), Routed::Queued);
        }
        assert_eq!(registry.route(&key, b"q"), Routed::Full);
        let unsent = kept.try_recv().expect("a queued datagram");
        kept.unrelayed(&unsent);
        drop(kept);
        assert_eq!(registry.route(&key, b"q"), Routed::NotKept);
        let dropped =
            counters.snapshot().streams["dns"].dropped[&DatagramDropReason::ForwardQueueFull];
        assert_eq!(
            dropped,
            u64::try_from(FORWARD_QUEUE_DATAGRAMS).unwrap(),
            "the one not relayed and every one still queued"
        );
    }

    /// An item finds this generation's binding by its stream and the
    /// address of the socket both generations share, never by the old
    /// generation's `bind_gen`: an exact address before a wildcard, a
    /// serving binding before a draining one, the newest first, a stopped
    /// one never; a listener and a slot socket apart.
    #[tokio::test]
    async fn a_binding_is_found_by_its_socket_address_not_its_number() {
        let registry = SlotRegistry::default();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let (serving, serving_mode) = watch::channel(LoopMode::Serving);
        registry.insert("dns", 41, &socket, serving_mode);

        let found = registry.serving("dns", addr, true).expect("the slot");
        assert_eq!(found.bind_gen, 41);
        assert!(!found.draining);
        assert!(
            registry.serving("dns", addr, false).is_none(),
            "no listener"
        );
        assert!(registry.serving("other", addr, true).is_none());

        let old = UdpSessionKey {
            stream_id: "dns".into(),
            bind_gen: 3,
            local: addr,
            client: "127.0.0.1:5353".parse().unwrap(),
        };
        assert_eq!(registry.translate(&old), Some(here(&old, 41)));

        // A wildcard listener on the port, then a newer binding of the
        // same address: the exact and newest one wins.
        let (_listener, listener_mode) = watch::channel(LoopMode::Serving);
        let wildcard: SocketAddr = format!("[::]:{}", addr.port()).parse().unwrap();
        registry.insert_listener("dns", 40, wildcard, listener_mode);
        assert_eq!(registry.serving("dns", addr, false).unwrap().bind_gen, 40);
        let (newer, newer_mode) = watch::channel(LoopMode::Serving);
        registry.insert("dns", 42, &socket, newer_mode);
        assert_eq!(registry.serving("dns", addr, true).unwrap().bind_gen, 42);

        // Draining, a binding is reached but adopts nothing; stopped, it
        // is gone.
        newer.send_replace(LoopMode::Draining);
        serving.send_replace(LoopMode::Draining);
        assert!(registry.serving("dns", addr, true).is_none());
        let reached = registry.reaching("dns", addr).expect("still reached");
        assert!(reached.draining);
        assert_eq!(reached.bind_gen, 42);
        assert_eq!(
            registry.translate(&old),
            Some(here(&old, 42)),
            "a draining binding's loops still read a kept client"
        );
        newer.send_replace(LoopMode::Stopped);
        serving.send_replace(LoopMode::Stopped);
        assert!(registry.reaching("dns", addr).is_none());
        assert_eq!(registry.translate(&old), None);
    }

    /// The old generation's count lands on the socket it inherited,
    /// whatever its `bind_gen` here, and never on another socket of the
    /// same address: what the old side's registry hands over names the
    /// socket the new side's finds.
    #[tokio::test]
    async fn a_carried_count_lands_on_the_same_socket_only() {
        let old = SlotRegistry::default();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_old_mode, receiver) = watch::channel(LoopMode::Serving);
        let old_overflow = old.insert("dns", 3, &socket, receiver);
        old_overflow.observe(10, true);
        let [drops] = <[SlotDrops; 1]>::try_from(old.drops()).expect("one slot");

        // The same socket, as the next generation receives it: another
        // descriptor of it, another `bind_gen`.
        let inherited = Arc::new(
            UdpSocket::from_std(std::net::UdpSocket::from(
                socket.as_fd().try_clone_to_owned().unwrap(),
            ))
            .unwrap(),
        );
        let new = SlotRegistry::default();
        let (_new_mode, receiver) = watch::channel(LoopMode::Serving);
        let overflow = new.insert("dns", 41, &inherited, receiver);
        new.carry(&drops);
        assert_eq!(overflow.observe(14, true), 4, "counted from the carried 10");

        // Another socket on that address is another count.
        let fresh = SlotRegistry::default();
        let (_fresh_mode, receiver) = watch::channel(LoopMode::Serving);
        let fresh_overflow = fresh.insert("dns", 41, &inherited, receiver);
        fresh.carry(&SlotDrops {
            socket: drops.socket.wrapping_add(1),
            ..drops
        });
        assert_eq!(
            fresh_overflow.observe(14, true),
            0,
            "its first datagram, no carry"
        );
    }
}
