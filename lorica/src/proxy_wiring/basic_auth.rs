// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! HTTP Basic Auth on a route, and what bounds the password guesses a
//! client may make and the hashing they cost.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use lorica_api::traffic_history::Refusal;
use lorica_error::Result;
use lorica_http::ResponseHeader;
use lorica_proxy::Session;
use lorica_shmem::SourceKey;
use tokio::sync::Semaphore;
use tracing::warn;

use super::{LoricaProxy, RequestCtx};

/// How long a verified credential is accepted without hashing it again.
pub const BASIC_AUTH_CREDENTIAL_TTL: Duration = Duration::from_secs(60);

/// Failed attempts one address may make within
/// [`BASIC_AUTH_FAILURE_WINDOW`]. Past it, its attempts are answered 429
/// without being verified until the oldest failure leaves the window.
pub const BASIC_AUTH_MAX_FAILURES: usize = 10;

/// The sliding window failed attempts are counted over.
pub const BASIC_AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// Addresses whose failures are remembered at once. Past it the failures
/// of another address are not, which leaves its attempts to
/// [`BASIC_AUTH_MAX_VERIFICATIONS`] alone.
pub const BASIC_AUTH_MAX_TRACKED_ADDRESSES: usize = 65_536;

/// Argon2 verifications one process runs at once. Each holds a thread
/// and the hash's memory for its whole duration, so without a bound a
/// flood of attempts takes the threads every other request needs.
pub const BASIC_AUTH_MAX_VERIFICATIONS: usize = 4;

/// How long an attempt waits for one of the
/// [`BASIC_AUTH_MAX_VERIFICATIONS`] before it is answered 429.
pub const BASIC_AUTH_VERIFICATION_WAIT: Duration = Duration::from_secs(1);

static VERIFICATIONS: Semaphore = Semaphore::const_new(BASIC_AUTH_MAX_VERIFICATIONS);

/// Take every verification this process may run, until the permits drop.
#[cfg(test)]
pub(super) async fn hold_every_verification() -> tokio::sync::SemaphorePermit<'static> {
    VERIFICATIONS
        .acquire_many(BASIC_AUTH_MAX_VERIFICATIONS as u32)
        .await
        .expect("never closed")
}

/// The recent failed attempts of each address (IPv6: of each /64), on
/// every route together.
#[derive(Debug, Default)]
pub(crate) struct BasicAuthFailures {
    by_client: parking_lot::Mutex<HashMap<Option<SourceKey>, VecDeque<Instant>>>,
}

impl BasicAuthFailures {
    /// How long until `client` may try again, or `None` when it may now.
    fn retry_after(&self, client: Option<SourceKey>, now: Instant) -> Option<Duration> {
        let by_client = self.by_client.lock();
        let mut recent = by_client
            .get(&client)?
            .iter()
            .filter(|failed_at| within_window(**failed_at, now));
        let oldest = *recent.next()?;
        (1 + recent.count() >= BASIC_AUTH_MAX_FAILURES)
            .then(|| BASIC_AUTH_FAILURE_WINDOW - now.saturating_duration_since(oldest))
    }

    /// Remember a failed attempt of `client`. True when it is the one
    /// that reaches the limit.
    fn record(&self, client: Option<SourceKey>, now: Instant) -> bool {
        let mut by_client = self.by_client.lock();
        if !by_client.contains_key(&client) && by_client.len() >= BASIC_AUTH_MAX_TRACKED_ADDRESSES {
            forget_expired(&mut by_client, now);
            if by_client.len() >= BASIC_AUTH_MAX_TRACKED_ADDRESSES {
                return false;
            }
        }
        let failures = by_client.entry(client).or_default();
        failures.retain(|failed_at| within_window(*failed_at, now));
        let was_below = failures.len() < BASIC_AUTH_MAX_FAILURES;
        if !was_below {
            failures.pop_front();
        }
        failures.push_back(now);
        was_below && failures.len() == BASIC_AUTH_MAX_FAILURES
    }

    /// Forget every address without a failure left in the window.
    pub(crate) fn prune(&self, now: Instant) {
        forget_expired(&mut self.by_client.lock(), now);
    }
}

fn within_window(failed_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(failed_at) < BASIC_AUTH_FAILURE_WINDOW
}

fn forget_expired(by_client: &mut HashMap<Option<SourceKey>, VecDeque<Instant>>, now: Instant) {
    by_client.retain(|_, failures| {
        failures
            .back()
            .is_some_and(|last| within_window(*last, now))
    });
}

/// The credential of an `Authorization: Basic` field, `user:password`.
fn basic_credential(session: &Session) -> Option<String> {
    use base64::Engine;
    let field = session.req_header().headers.get("authorization")?;
    let encoded = field.to_str().ok()?.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    String::from_utf8(decoded).ok()
}

/// Whether two usernames are the same, in a time that tells neither
/// where they differ nor how long the expected one is: their digests are
/// compared, whose bytes nobody can choose.
fn same_username(one: &str, other: &str) -> bool {
    use sha2::{Digest, Sha256};
    Sha256::digest(one.as_bytes()) == Sha256::digest(other.as_bytes())
}

enum Attempt {
    Accepted,
    Refused,
    NotVerified { retry_after: Duration },
}

impl LoricaProxy {
    /// Stage: HTTP Basic Auth (per-route). Triggers when the route
    /// snapshot carries both a username and a password hash and the
    /// request does not prove them. Terminal: 401 with
    /// `WWW-Authenticate`, or 429 with `Retry-After` for an address past
    /// [`BASIC_AUTH_MAX_FAILURES`] and when the process has no
    /// verification to spare.
    pub(super) async fn check_basic_auth(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
    ) -> Result<Option<bool>> {
        let Some(route) = ctx.route_snapshot.clone() else {
            return Ok(None);
        };
        let (Some(username), Some(password_hash)) =
            (&route.basic_auth_username, &route.basic_auth_password_hash)
        else {
            return Ok(None);
        };
        let attempt = match basic_credential(session) {
            Some(credential) => {
                self.verify_credential(ctx, &credential, username, password_hash)
                    .await
            }
            None => Attempt::Refused,
        };
        match attempt {
            Attempt::Accepted => Ok(None),
            Attempt::Refused => {
                let mut header = ResponseHeader::build(401, None)?;
                header.insert_header("WWW-Authenticate", "Basic realm=\"Lorica\"")?;
                header.insert_header("Content-Length", "0")?;
                session
                    .write_response_header(Box::new(header), true)
                    .await?;
                Ok(Some(true))
            }
            Attempt::NotVerified { retry_after } => {
                ctx.block_reason = Some("basic auth attempts limited".to_string());
                ctx.refusal = Some(Refusal::RateLimit);
                // Rounded up: sooner than that is refused again.
                let retry_after = retry_after.as_millis().div_ceil(1000).max(1);
                self.write_error_response(
                    session,
                    429,
                    &ctx.request_id,
                    route.error_page_html.as_deref(),
                    "Too many sign-in attempts",
                    &[("Retry-After", retry_after.to_string())],
                )
                .await
                .map(Some)
            }
        }
    }

    /// Judge `credential` against the route's. The password is hashed
    /// whatever the username, so the time an answer takes does not tell
    /// whether the username exists.
    async fn verify_credential(
        &self,
        ctx: &RequestCtx,
        credential: &str,
        username: &str,
        password_hash: &str,
    ) -> Attempt {
        let (user, password) = credential.split_once(':').unwrap_or((credential, ""));
        let user_matches = same_username(user, username);
        // The credential and the hash themselves, not a digest of them:
        // two credentials that collide would share an acceptance.
        let cache_key = format!("{credential}\0{password_hash}");
        let verified_lately = || {
            user_matches
                && self
                    .basic_auth_cache
                    .get(&cache_key)
                    .is_some_and(|verified_at| verified_at.elapsed() < BASIC_AUTH_CREDENTIAL_TTL)
        };
        // Ahead of the failure limit: a client that proved itself is not
        // refused for what others behind its address try.
        if verified_lately() {
            return Attempt::Accepted;
        }
        // A corrupt hash matches nothing and costs nothing.
        let Ok(hash) = argon2::PasswordHash::new(password_hash) else {
            return Attempt::Refused;
        };

        let client = ctx.client_ip_addr.map(SourceKey::of);
        if let Some(retry_after) = self.basic_auth_failures.retry_after(client, Instant::now()) {
            return Attempt::NotVerified { retry_after };
        }
        let permit = tokio::time::timeout(BASIC_AUTH_VERIFICATION_WAIT, VERIFICATIONS.acquire());
        let Ok(Ok(_permit)) = permit.await else {
            return Attempt::NotVerified {
                retry_after: BASIC_AUTH_VERIFICATION_WAIT,
            };
        };
        // Both may have changed during the wait: a browser sends many
        // requests with one new credential, a guesser many with others.
        if verified_lately() {
            return Attempt::Accepted;
        }
        if let Some(retry_after) = self.basic_auth_failures.retry_after(client, Instant::now()) {
            return Attempt::NotVerified { retry_after };
        }

        let password_matches = tokio::task::block_in_place(|| {
            use argon2::PasswordVerifier;
            argon2::Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        });
        if user_matches && password_matches {
            self.basic_auth_cache.insert(cache_key, Instant::now());
            return Attempt::Accepted;
        }
        if self.basic_auth_failures.record(client, Instant::now()) {
            warn!(
                ip = %ctx.client_ip.as_deref().unwrap_or("-"),
                "Basic auth attempts limited: too many failures from this address"
            );
        }
        Attempt::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(ip: &str) -> Option<SourceKey> {
        Some(SourceKey::of(ip.parse().expect("literal")))
    }

    #[test]
    fn an_address_is_limited_until_its_oldest_failure_leaves_the_window() {
        let failures = BasicAuthFailures::default();
        let start = Instant::now();
        let guesser = client("192.0.2.10");
        let step = Duration::from_secs(1);
        for n in 1..=BASIC_AUTH_MAX_FAILURES {
            let at = start + step * n as u32;
            assert_eq!(failures.retry_after(guesser, at), None, "attempt {n}");
            assert_eq!(
                failures.record(guesser, at),
                n == BASIC_AUTH_MAX_FAILURES,
                "attempt {n}"
            );
        }
        let last = start + step * BASIC_AUTH_MAX_FAILURES as u32;
        let first_leaves = start + step + BASIC_AUTH_FAILURE_WINDOW;
        assert_eq!(
            failures.retry_after(guesser, last),
            Some(first_leaves - last)
        );
        assert_eq!(failures.retry_after(client("192.0.2.11"), last), None);
        assert_eq!(failures.retry_after(guesser, first_leaves), None);
        assert!(
            failures.record(guesser, first_leaves),
            "one more reaches it"
        );
        assert_eq!(
            failures.retry_after(guesser, first_leaves),
            Some(step),
            "the second failure is now the oldest"
        );
    }

    #[test]
    fn the_addresses_of_one_ipv6_network_fail_as_one() {
        let failures = BasicAuthFailures::default();
        let now = Instant::now();
        for host in 1..=BASIC_AUTH_MAX_FAILURES {
            failures.record(client(&format!("2001:db8:1:2::{host:x}")), now);
        }
        assert!(failures
            .retry_after(client("2001:db8:1:2:ffff::1"), now)
            .is_some());
        assert_eq!(failures.retry_after(client("2001:db8:1:3::1"), now), None);
    }

    #[test]
    fn the_failures_remembered_are_bounded_and_forgotten_after_the_window() {
        let failures = BasicAuthFailures::default();
        let now = Instant::now();
        for address in 0..BASIC_AUTH_MAX_TRACKED_ADDRESSES as u32 {
            failures.record(Some(SourceKey::V4(address)), now);
        }
        let newcomer = client("192.0.2.10");
        for _ in 0..BASIC_AUTH_MAX_FAILURES {
            failures.record(newcomer, now);
        }
        assert_eq!(
            failures.by_client.lock().len(),
            BASIC_AUTH_MAX_TRACKED_ADDRESSES
        );
        assert_eq!(failures.retry_after(newcomer, now), None);

        // Room is made for it once the others expire, timer or not.
        let later = now + BASIC_AUTH_FAILURE_WINDOW;
        failures.record(newcomer, later);
        assert_eq!(failures.by_client.lock().len(), 1);
        failures.prune(later + BASIC_AUTH_FAILURE_WINDOW);
        assert!(failures.by_client.lock().is_empty());
    }

    #[test]
    fn usernames_are_compared_whole() {
        assert!(same_username("alice", "alice"));
        for other in ["", "alic", "alicee", "Alice", "bob"] {
            assert!(!same_username(other, "alice"), "{other}");
        }
    }
}
