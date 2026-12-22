// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Where a request body is scanned: on the proxy's own thread when it is
//! short, on a blocking thread when it is not.
//!
//! A scan does not yield. Its time grows with the body, whose size the
//! client chooses up to the route's scan window, and every other
//! connection of the thread would wait for it.

use std::sync::Arc;

use lorica_error::{Error, ErrorType, Result};
use lorica_waf::{WafEngine, WafMode, WafVerdict};
use once_cell::sync::Lazy;
use tokio::sync::Semaphore;

/// The longest body scanned on the proxy's own thread. Handing one over
/// costs a thread switch or two, which is less than what a longer scan
/// takes.
const INLINE_SCAN_MAX: usize = 64 * 1024;

/// Scans run at once on blocking threads: as many as can make progress.
/// More would take the threads the name lookups and the files need.
static SCANS: Lazy<Arc<Semaphore>> = Lazy::new(|| {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    Arc::new(Semaphore::new(threads))
});

/// What `engine` makes of `body`, and `body` back.
///
/// # Errors
///
/// `InternalError` when the scan panicked. The body has no verdict then,
/// and must not be treated as one that passed.
pub(super) async fn scan(
    engine: &Arc<WafEngine>,
    mode: WafMode,
    body: Vec<u8>,
    host: &str,
    client_ip: &str,
) -> Result<(WafVerdict, Vec<u8>)> {
    if body.len() <= INLINE_SCAN_MAX {
        let verdict = engine.evaluate_body(mode, &body, host, client_ip);
        return Ok((verdict, body));
    }
    let permit = Arc::clone(&SCANS).acquire_owned().await;
    let engine = Arc::clone(engine);
    let (host, client_ip) = (host.to_string(), client_ip.to_string());
    let scanned = tokio::task::spawn_blocking(move || {
        // Held to the end of the scan, which goes on when the request is
        // dropped meanwhile.
        let _permit = permit;
        let verdict = engine.evaluate_body(mode, &body, &host, &client_ip);
        (verdict, body)
    });
    scanned
        .await
        .map_err(|e| Error::because(ErrorType::InternalError, "scanning the request body", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The payload last, so that it is found only if the whole body is read.
    fn body_ending_in_a_payload(length: usize) -> Vec<u8> {
        let payload = b"' UNION SELECT password FROM users--";
        let mut body = vec![b'a'; length - payload.len()];
        body.extend_from_slice(payload);
        body
    }

    #[tokio::test]
    async fn a_body_gets_the_same_verdict_on_either_thread() {
        let engine = Arc::new(WafEngine::new());
        for length in [INLINE_SCAN_MAX, INLINE_SCAN_MAX + 1] {
            let body = body_ending_in_a_payload(length);
            let (verdict, returned) =
                scan(&engine, WafMode::Blocking, body.clone(), "-", "192.0.2.10")
                    .await
                    .expect("a verdict");
            assert!(matches!(verdict, WafVerdict::Blocked(_)), "{length}");
            assert_eq!(returned, body, "{length}");
        }
    }

    /// On a runtime of one thread, a task that is ready runs while a long
    /// body is scanned only if the scan is elsewhere.
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_scan_does_not_hold_the_other_connections_of_the_thread() {
        let engine = Arc::new(WafEngine::new());
        let other = tokio::spawn(async { std::time::Instant::now() });
        let long = body_ending_in_a_payload(INLINE_SCAN_MAX + 1);
        scan(&engine, WafMode::Blocking, long, "-", "192.0.2.10")
            .await
            .expect("a verdict");
        let scanned_at = std::time::Instant::now();
        // It was ready when the scan began, and ran before it ended.
        assert!(other.is_finished());
        assert!(other.await.expect("the other task") < scanned_at);
    }
}
