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

use super::*;
use crate::proxy_cache::cache_body_task;
use std::collections::VecDeque;

/// What is read ahead for a client that is not itself served from the copy, in body bytes. Past
/// it, the response goes at that client's pace again.
const READ_AHEAD_MAX: usize = 1024 * 1024;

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
        let write = write_tasks(downstream_session, downstream_modules_ctx, tasks);
        tokio::pin!(write);
        loop {
            tokio::select! {
                biased;
                written = &mut write => return written,
                task = rx.recv(), if self.reads_on(cache) => match task {
                    Some(task) => self.take(task, cache, upstream_compression).await,
                    None => self.upstream_closed = true,
                },
            }
        }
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
            cache.disable(NoCacheReason::StorageError);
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
    use lorica_cache::{CacheKey, CacheMeta, MemCache, RespCacheable};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    static CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);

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
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as Stream);
        session.read_request().await.unwrap();
        session.cache.enable(&*CACHE, None, None, None, None);
        session.cache.set_cache_key(CacheKey::new("", path, ""));
        session.cache.cache_miss();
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
        let mut raw = Vec::new();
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
