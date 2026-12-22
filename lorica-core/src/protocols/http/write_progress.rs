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

//! Lorica: writes to a client, bounded on progress.
//!
//! A client that stops reading holds its connection, and what is buffered for it, for as long as
//! it likes. A bound on a whole write would also cut a slow client that keeps reading, sooner the
//! larger the write. So the bound here is on the time without progress, as nginx's
//! `send_timeout` is.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use lorica_timeout::sleep;
use tokio::io::AsyncWrite;

use crate::protocols::SocketDigest;

/// How long a write to a client may go without progress when the server session is given no write
/// timeout of its own. The default of nginx's `send_timeout`.
pub const DEFAULT_DOWNSTREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// How far the writes of a server session have come. Shared with whoever needs to tell a slow
/// client from one that reads nothing.
#[derive(Debug, Default)]
pub struct WriteProgress {
    taken: AtomicU64,
    socket: Option<Arc<SocketDigest>>,
}

impl WriteProgress {
    /// `socket` is the connection, when the session is alone on it.
    pub(crate) fn new(socket: Option<Arc<SocketDigest>>) -> Self {
        Self {
            taken: AtomicU64::new(0),
            socket,
        }
    }

    pub(crate) fn advance(&self, bytes: usize) {
        self.taken.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Two marks differ if the client took something in between.
    ///
    /// Only meaningful while the session is alive.
    pub fn mark(&self) -> (u64, u64) {
        // A socket whose send buffer is full takes nothing until a good part of it is free again,
        // which a slow client may need longer for than the timeout. What it acknowledges shows
        // that it reads.
        let acknowledged = self
            .socket
            .as_ref()
            .and_then(|socket| socket.tcp_info())
            .map_or(0, |info| info.tcpi_bytes_acked);
        (self.taken.load(Ordering::Relaxed), acknowledged)
    }
}

type Timer = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// A stream whose writes fail once `limit` passes without progress. Since progress is looked at
/// when `limit` has passed, a stall is noticed after one to two times that.
pub(crate) struct BoundedWrite<'a, S> {
    stream: &'a mut S,
    progress: &'a WriteProgress,
    limit: Option<Duration>,
    /// With the mark at the time it was set.
    timer: Option<(Timer, (u64, u64))>,
    stalled: bool,
}

impl<'a, S> BoundedWrite<'a, S> {
    pub(crate) fn new(
        stream: &'a mut S,
        progress: &'a WriteProgress,
        limit: Option<Duration>,
    ) -> Self {
        Self {
            stream,
            progress,
            limit,
            timer: None,
            stalled: false,
        }
    }

    /// Whether a write failed for lack of progress.
    pub(crate) fn stalled(&self) -> bool {
        self.stalled
    }

    fn bound<T>(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(limit) = self.limit else {
            return written;
        };
        if written.is_ready() {
            self.timer = None;
            return written;
        }
        loop {
            let progress = self.progress;
            let (timer, mark) = self
                .timer
                .get_or_insert_with(|| (Box::pin(sleep(limit)), progress.mark()));
            ready!(timer.as_mut().poll(cx));
            let stalled = progress.mark() == *mark;
            self.timer = None;
            if stalled {
                self.stalled = true;
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedWrite<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut *self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes)) = written {
            self.progress.advance(bytes);
        }
        self.bound(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut *self.stream).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(bytes)) = written {
            self.progress.advance(bytes);
        }
        self.bound(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut *self.stream).poll_flush(cx);
        self.bound(cx, flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shut_down = Pin::new(&mut *self.stream).poll_shutdown(cx);
        self.bound(cx, shut_down)
    }
}
