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

//! The sockets the supervisor reads lines from its workers on: the live
//! access log (`log.sock`) and the WAF events (`waf.sock`).
//!
//! Their directory lets the group of the service account in, so that a
//! consumer reaches the exported certificates. These two are nobody
//! else's: what comes in bans clients and raises alerts.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

/// Longest line read. A line is one event as JSON, and what a client
/// writes in it was bounded by the size of a request head.
const LINE_MAX: usize = 1024 * 1024;

/// Listen on `path`, open to the account of this process alone.
pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Hand each line the workers write on `listener` to `on_line`. `socket`
/// names it in the logs.
pub(crate) async fn serve<F>(listener: UnixListener, socket: &'static str, on_line: F)
where
    F: Fn(&[u8]) + Clone + Send + 'static,
{
    let own_uid = match own_uid() {
        Ok(uid) => uid,
        Err(e) => {
            tracing::error!(socket, error = %e, "own account unreadable; the workers' lines are not read");
            return;
        }
    };
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                warn!(socket, error = %e, "socket accept failed");
                // Out of descriptors, the next one fails at once too.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(peer) if peer.uid() == own_uid => {}
            Ok(peer) => {
                warn!(
                    socket,
                    uid = peer.uid(),
                    "connection from another account refused"
                );
                continue;
            }
            Err(e) => {
                warn!(socket, error = %e, "peer account unreadable; connection refused");
                continue;
            }
        }
        let on_line = on_line.clone();
        tokio::spawn(async move { read_lines(BufReader::new(stream), socket, on_line).await });
    }
}

/// The account this process runs as, as the kernel tells it to a peer.
fn own_uid() -> io::Result<u32> {
    let (end, _other) = UnixStream::pair()?;
    Ok(end.peer_cred()?.uid())
}

/// Hand each line of `reader` to `on_line`, without its newline. A line
/// longer than [`LINE_MAX`] is passed over: the worker does not come back
/// from a closed connection, and the lines after it are good.
async fn read_lines<R>(mut reader: R, socket: &'static str, on_line: impl Fn(&[u8]))
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let (read, ended) = match reader.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(available) => {
                let end = available.iter().position(|byte| *byte == b'\n');
                let part = &available[..end.unwrap_or(available.len())];
                if !too_long && line.len() + part.len() > LINE_MAX {
                    warn!(socket, max = LINE_MAX, "line too long, passed over");
                    too_long = true;
                    line = Vec::new();
                }
                if !too_long {
                    line.extend_from_slice(part);
                }
                (part.len() + usize::from(end.is_some()), end.is_some())
            }
        };
        reader.consume(read);
        if ended {
            if !too_long {
                on_line(&line);
            }
            too_long = false;
            line.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    type Lines = Arc<parking_lot::Mutex<Vec<Vec<u8>>>>;

    fn collector() -> (Lines, impl Fn(&[u8]) + Clone + Send + 'static) {
        let lines = Lines::default();
        let sink = Arc::clone(&lines);
        (lines, move |line: &[u8]| sink.lock().push(line.to_vec()))
    }

    #[tokio::test]
    async fn the_socket_is_the_accounts_alone_and_its_lines_are_read() {
        let dir = tempfile::tempdir().expect("test setup: directory");
        let path = dir.path().join("lines.sock");
        // What a former process left there.
        std::fs::write(&path, b"").expect("test setup: stale file");
        let listener = bind(&path).expect("bound");
        let mode = std::fs::metadata(&path)
            .expect("the socket is there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let (lines, on_line) = collector();
        tokio::spawn(serve(listener, "test", on_line));
        let mut worker = UnixStream::connect(&path).await.expect("connected");
        worker.write_all(b"one\ntwo\n").await.expect("written");
        for _ in 0..200 {
            if lines.lock().len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(*lines.lock(), [b"one".to_vec(), b"two".to_vec()]);
    }

    #[tokio::test]
    async fn a_line_past_the_limit_is_passed_over_and_the_next_one_read() {
        let mut input = vec![b'a'; LINE_MAX];
        input.push(b'\n');
        input.extend(vec![b'b'; LINE_MAX + 1]);
        input.extend(b"\nnext\nunfinished");
        let (lines, on_line) = collector();
        read_lines(BufReader::new(&input[..]), "test", on_line).await;
        let lines = lines.lock();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), LINE_MAX);
        assert_eq!(lines[1], b"next");
    }
}
