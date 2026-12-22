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

//! Lorica: the cache is filled at the backend's pace, not at the client's.
//!
//! The transport loops write to the client and read the backend in turn. While a response is
//! being cached, a client that takes it slowly would hold back every other one that waits for the
//! copy or reads it as it is written. So while such a write is pending, the response is read on
//! and cached. Without a response being cached, nothing changes.
//!
//! What is read on is bounded, so past that bound a client that reads nothing at all would hold
//! the others back again. Then the copy is given up, and they fetch the response themselves.

use super::*;
use crate::proxy_cache::cache_body_task;
use lorica_core::protocols::http::write_progress::WriteProgress;
use std::collections::VecDeque;

/// What is read ahead for a client that is not itself served from the copy, in body bytes. Past
/// it, the response goes at that client's pace again.
const READ_AHEAD_MAX: usize = 1024 * 1024;

/// How long a client may read nothing, once [`READ_AHEAD_MAX`] waits for it, before the copy it
/// holds back is given up. The client itself is served on, for as long as its write timeout.
const STALLED_CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The response tasks read from the backend before the client could take them.
#[derive(Default)]
pub(crate) struct ReadAhead {
    /// With each task, whether it went through compression and the cache already.
    tasks: VecDeque<(HttpTask, bool)>,
    body_bytes: usize,
    upstream_closed: bool,
}

fn body_len(task: &HttpTask) -> usize {
    match task {
        HttpTask::Body(Some(data), _) => data.len(),
        _ => 0,
    }
}

/// Returns once the client took nothing for [`STALLED_CLIENT_TIMEOUT`]. A session that cannot tell
/// is given that long for the whole write.
async fn stalled(progress: Option<&WriteProgress>) {
    let mark = || progress.map(WriteProgress::mark);
    loop {
        let before = mark();
        time::sleep(STALLED_CLIENT_TIMEOUT).await;
        if mark() == before {
            return;
        }
    }
}

impl ReadAhead {
    /// The next task of the response, with whether it is compressed and cached already. Nothing
    /// is lost when the future is dropped.
    pub(crate) async fn next(
        &mut self,
        rx: &mut mpsc::Receiver<HttpTask>,
    ) -> Option<(HttpTask, bool)> {
        if let Some((task, cached)) = self.tasks.pop_front() {
            self.body_bytes -= body_len(&task);
            return Some((task, cached));
        }
        rx.recv().await.map(|task| (task, false))
    }

    /// [`Session::write_response_tasks`], reading on meanwhile if the response is being cached.
    pub(crate) async fn write_response(
        &mut self,
        session: &mut Session,
        tasks: Vec<HttpTask>,
        rx: &mut mpsc::Receiver<HttpTask>,
    ) -> Result<bool> {
        let Session {
            downstream_session,
            downstream_modules_ctx,
            cache,
            upstream_compression,
            ..
        } = session;
        let progress = downstream_session.write_progress();
        let write = write_tasks(downstream_session, downstream_modules_ctx, tasks);
        let stalled = stalled(progress.as_deref());
        tokio::pin!(write, stalled);
        loop {
            tokio::select! {
                biased;
                written = &mut write => return written,
                task = rx.recv(), if self.reads_on(cache) => match task {
                    Some(task) => self.take(task, cache, upstream_compression).await,
                    None => self.upstream_closed = true,
                },
                () = &mut stalled, if self.holds_back(cache) => {
                    debug!("response not cached: its first client reads nothing");
                    cache.disable(NoCacheReason::ClientTooSlow);
                }
            }
        }
    }

    /// Whether the copy waits for the client.
    fn holds_back(&self, cache: &HttpCache) -> bool {
        cache.is_writing() && self.body_bytes >= READ_AHEAD_MAX
    }

    fn reads_on(&self, cache: &HttpCache) -> bool {
        cache.is_writing()
            && !self.upstream_closed
            && self.body_bytes < READ_AHEAD_MAX
            // Anything else has to go through the transport loop first.
            && self.tasks.back().is_none_or(|(_, cached)| *cached)
    }

    async fn take(
        &mut self,
        mut task: HttpTask,
        cache: &mut HttpCache,
        compression: &mut ResponseCompressionCtx,
    ) {
        if !matches!(
            task,
            HttpTask::Body(..) | HttpTask::Trailer(_) | HttpTask::Done
        ) {
            self.tasks.push_back((task, false));
            return;
        }
        compression.response_filter(&mut task);
        let client_reads_the_copy = cache.miss_body_reader().is_some();
        if let Err(e) = cache_body_task(cache, &task).await {
            if client_reads_the_copy {
                self.tasks.push_back((HttpTask::Failed(e), false));
                return;
            }
            warn!("Fail to cache response: {e}");
            cache.disable(NoCacheReason::for_write_error(&e));
        }
        if !client_reads_the_copy {
            self.body_bytes += body_len(&task);
            self.tasks.push_back((task, true));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_cache::lock::{CacheLock, LockStatus};
    use lorica_cache::{CacheKey, CacheMeta, CachePhase, MemCache, RespCacheable};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    static CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);

    static LOCK: Lazy<CacheLock> = Lazy::new(|| CacheLock::new(Duration::from_secs(60)));

    /// Caches every response.
    struct CachingProxy;

    #[async_trait]
    impl ProxyHttp for CachingProxy {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loops directly")
        }

        fn response_cache_filter(
            &self,
            _session: &Session,
            response: &ResponseHeader,
            _ctx: &mut Self::CTX,
        ) -> Result<RespCacheable> {
            let now = std::time::SystemTime::now();
            Ok(RespCacheable::Cacheable(CacheMeta::new(
                now + Duration::from_secs(60),
                now,
                0,
                0,
                response.clone(),
            )))
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Upstream {
        H1,
        H2,
    }

    const PIECE: usize = 64 * 1024;

    fn piece(i: usize) -> Bytes {
        Bytes::from(vec![b'a' + (i % 26) as u8; PIECE])
    }

    /// A cache miss for `path`, and its client, which has sent the request and reads nothing.
    async fn stalled_miss(path: &str) -> (Session, DuplexStream) {
        let (mut session, client) = request(path, 1024).await;
        session.cache.enable(&*CACHE, None, None, None, None);
        session.cache.set_cache_key(CacheKey::new("", path, ""));
        session.cache.cache_miss();
        (session, client)
    }

    /// As [`stalled_miss`], with another request that waits for the copy in `cache`.
    async fn awaited_miss(
        path: &str,
        cache: &'static MemCache,
        buffer: usize,
    ) -> (Session, DuplexStream, HttpCache) {
        let (mut session, client) = request(path, buffer).await;
        let mut waiter = HttpCache::new();
        for cache_of in [&mut session.cache, &mut waiter] {
            cache_of.enable(cache, None, None, Some(&*LOCK), None);
            cache_of.set_cache_key(CacheKey::new("", path, ""));
            assert!(cache_of.cache_lookup().await.unwrap().is_none());
        }
        assert!(session.cache.is_cache_lock_writer() && waiter.is_cache_locked());
        session.cache.cache_miss();
        (session, client, waiter)
    }

    /// A request for `path`, and its client, which `buffer` bytes can be sent to at once.
    async fn request(path: &str, buffer: usize) -> (Session, DuplexStream) {
        let (mut client, server) = tokio::io::duplex(buffer);
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as Stream);
        session.read_request().await.unwrap();
        (session, client)
    }

    /// Runs the transport loop of `upstream` on what `rx` brings.
    async fn run_loop(upstream: Upstream, session: &mut Session, rx: mpsc::Receiver<HttpTask>) {
        let proxy = HttpProxy::new(CachingProxy, Arc::new(ServerConf::default()));
        let mut custom_writer = None;
        match upstream {
            Upstream::H1 => {
                let (tx, _request) = mpsc::channel(TASK_BUFFER_SIZE);
                proxy
                    .proxy_handle_downstream(session, tx, rx, &mut (), &mut custom_writer)
                    .await
            }
            Upstream::H2 => {
                let (io, _peer) = tokio::io::duplex(1 << 16);
                let (client, _connection) = h2::client::handshake(io).await.unwrap();
                let request = http::Request::get("https://example.com/").body(()).unwrap();
                let (_, mut request_body) = client
                    .ready()
                    .await
                    .unwrap()
                    .send_request(request, true)
                    .unwrap();
                proxy
                    .bidirection_down_to_up(
                        session,
                        &mut request_body,
                        rx,
                        &mut (),
                        None,
                        &mut custom_writer,
                    )
                    .await
            }
        }
        .unwrap();
    }

    async fn send_response(tx: mpsc::Sender<HttpTask>, pieces: usize, declared: bool) {
        let mut header = ResponseHeader::build(200, None).unwrap();
        if declared {
            header
                .insert_header("content-length", (pieces * PIECE).to_string())
                .unwrap();
        }
        tx.send(HttpTask::Header(Box::new(header), false))
            .await
            .unwrap();
        for i in 0..pieces {
            tx.send(HttpTask::Body(Some(piece(i)), i + 1 == pieces))
                .await
                .unwrap();
        }
    }

    /// The body the client gets, decoded when it is chunked.
    async fn read_body(client: &mut DuplexStream) -> Vec<u8> {
        read_body_begun(Vec::new(), client).await
    }

    /// As [`read_body`], when `raw` was read of the response already.
    async fn read_body_begun(mut raw: Vec<u8>, client: &mut DuplexStream) -> Vec<u8> {
        client.read_to_end(&mut raw).await.unwrap();
        let head = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let mut rest = &raw[head..];
        if !String::from_utf8_lossy(&raw[..head])
            .to_ascii_lowercase()
            .contains("chunked")
        {
            return rest.to_vec();
        }
        let mut body = Vec::new();
        loop {
            let line = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let len =
                usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap(), 16).unwrap();
            if len == 0 {
                return body;
            }
            body.extend_from_slice(&rest[line + 2..line + 2 + len]);
            rest = &rest[line + 2 + len + 2..];
        }
    }

    fn whole(pieces: usize) -> Vec<u8> {
        (0..pieces).flat_map(piece).collect()
    }

    /// Whatever the backend speaks and whether or not it declares the length, the copy is
    /// complete, and served, while the client that asked first has read nothing.
    #[tokio::test]
    async fn a_client_that_reads_nothing_does_not_hold_the_copy_back() {
        use lorica_cache::storage::Storage as _;
        const PIECES: usize = 12;
        for upstream in [Upstream::H1, Upstream::H2] {
            for declared in [true, false] {
                let path = format!("/stalled-{upstream:?}-{declared}");
                let (mut session, mut client) = stalled_miss(&path).await;
                let (tx, rx) = mpsc::channel(TASK_BUFFER_SIZE);
                let proxying = async {
                    run_loop(upstream, &mut session, rx).await;
                    drop(session);
                };
                let others = async {
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        send_response(tx, PIECES, declared),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("{path}: the backend is held back"));
                    let key = CacheKey::new("", path.as_str(), "");
                    let span = lorica_cache::trace::Span::inactive().handle();
                    let mut hit = loop {
                        if let Some((_, hit)) = CACHE.lookup(&key, &span).await.unwrap() {
                            break hit;
                        }
                        tokio::task::yield_now().await;
                    };
                    let mut copy = Vec::new();
                    while let Some(data) = hit.read_body().await.unwrap() {
                        copy.extend_from_slice(&data);
                    }
                    assert!(copy == whole(PIECES), "{path}: the copy");
                    assert!(
                        read_body(&mut client).await == whole(PIECES),
                        "{path}: the slow client"
                    );
                };
                tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::join!(proxying, others)
                })
                .await
                .unwrap_or_else(|_| panic!("{path}: did not finish"));
            }
        }
    }

    /// A response the storage has no room for is not cached, and whoever waits for it is told so
    /// at once rather than made to try in turn. On the header, on a piece of the body, and on one
    /// that is read ahead.
    #[tokio::test]
    async fn those_who_wait_for_a_copy_that_does_not_fit_are_let_go() {
        static SMALL: Lazy<MemCache> = Lazy::new(|| MemCache::with_body_budget(2 * PIECE));
        const PIECES: usize = 6;
        for upstream in [Upstream::H1, Upstream::H2] {
            for (declared, buffer) in [(true, 1024), (false, 2 * PIECES * PIECE), (false, 1024)] {
                let path = format!("/full-{upstream:?}-{declared}-{buffer}");
                let (mut session, mut client, mut waiter) =
                    awaited_miss(&path, &SMALL, buffer).await;
                let refused = SMALL.body_refusals();
                let (tx, rx) = mpsc::channel(TASK_BUFFER_SIZE);
                let sending = tokio::spawn(send_response(tx, PIECES, declared));
                let proxying = async {
                    run_loop(upstream, &mut session, rx).await;
                    let phase = session.cache.phase();
                    drop(session);
                    phase
                };
                let others = async {
                    let status =
                        tokio::time::timeout(Duration::from_secs(2), waiter.cache_lock_wait())
                            .await
                            .unwrap_or_else(|_| panic!("{path}: still waiting"));
                    assert_eq!(status, LockStatus::GiveUp, "{path}");
                    read_body(&mut client).await
                };
                let (phase, body) = tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::join!(proxying, others)
                })
                .await
                .unwrap_or_else(|_| panic!("{path}: did not finish"));
                sending.await.unwrap();
                assert_eq!(phase, CachePhase::Disabled(NoCacheReason::StorageFull));
                assert!(body == whole(PIECES), "{path}: the client");
                assert_eq!(SMALL.body_refusals(), refused + 1, "{path}");
                assert_eq!(SMALL.body_bytes_held(), 0, "{path}");
            }
        }
    }

    /// Past what is read ahead, a client that reads nothing does not hold the others back for as
    /// long as it likes, and one that reads slowly keeps its copy.
    #[tokio::test]
    async fn a_copy_is_given_up_for_a_client_that_reads_nothing_only() {
        const PIECES: usize = 3 * READ_AHEAD_MAX / PIECE;
        async fn check(upstream: Upstream, reads: bool) {
            let path = format!("/given-up-{upstream:?}-{reads}");
            let (mut session, mut client, mut waiter) = awaited_miss(&path, &CACHE, 1024).await;
            let (tx, rx) = mpsc::channel(TASK_BUFFER_SIZE);
            let sending = tokio::spawn(send_response(tx, PIECES, false));
            let proxying = async {
                run_loop(upstream, &mut session, rx).await;
                let phase = session.cache.phase();
                drop(session);
                phase
            };
            let others = async {
                let started = std::time::Instant::now();
                let mut waiting = std::pin::pin!(waiter.cache_lock_wait());
                let mut begun = Vec::new();
                let patience = STALLED_CLIENT_TIMEOUT * 2;
                let given_up = loop {
                    tokio::select! {
                        status = &mut waiting => break Some(status),
                        () = tokio::time::sleep(STALLED_CLIENT_TIMEOUT / 10) => {}
                    }
                    if started.elapsed() > patience {
                        break None;
                    }
                    if reads {
                        begun.push(client.read_u8().await.unwrap());
                    }
                };
                if reads {
                    assert_eq!(given_up, None, "{path}");
                } else {
                    assert_eq!(given_up, Some(LockStatus::GiveUp), "{path}");
                    assert!(started.elapsed() >= STALLED_CLIENT_TIMEOUT, "{path}");
                }
                let body = read_body_begun(begun, &mut client).await;
                assert!(body == whole(PIECES), "{path}: the slow client");
                if reads {
                    assert_eq!(waiting.await, LockStatus::Done, "{path}");
                }
            };
            let (phase, ()) = tokio::time::timeout(STALLED_CLIENT_TIMEOUT * 6, async {
                tokio::join!(proxying, others)
            })
            .await
            .unwrap_or_else(|_| panic!("{path}: did not finish"));
            sending.await.unwrap();
            if !reads {
                let given_up = CachePhase::Disabled(NoCacheReason::ClientTooSlow);
                assert_eq!(phase, given_up, "{path}");
            }
        }
        tokio::join!(
            check(Upstream::H1, true),
            check(Upstream::H1, false),
            check(Upstream::H2, true),
            check(Upstream::H2, false),
        );
    }

    /// A client keeps a bounded part of a response in memory, and still gets all of it.
    #[tokio::test]
    async fn what_a_client_keeps_waiting_is_bounded() {
        const PIECES: usize = 3 * READ_AHEAD_MAX / PIECE;
        for upstream in [Upstream::H1, Upstream::H2] {
            let path = format!("/bounded-{upstream:?}");
            let (mut session, mut client) = stalled_miss(&path).await;
            let (tx, rx) = mpsc::channel(TASK_BUFFER_SIZE);
            let sending = tokio::spawn(send_response(tx, PIECES, false));
            let proxying = async {
                run_loop(upstream, &mut session, rx).await;
                drop(session);
            };
            let reading = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!sending.is_finished(), "{path}: all of it was read ahead");
                assert!(
                    read_body(&mut client).await == whole(PIECES),
                    "{path}: the slow client"
                );
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(proxying, reading)
            })
            .await
            .unwrap_or_else(|_| panic!("{path}: did not finish"));
        }
    }
}
