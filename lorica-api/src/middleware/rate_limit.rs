//! In-memory fixed-window rate limiter with N named buckets.
//!
//! **Login.** [`RateLimiter::check_login`] holds an address to
//! [`LOGIN_MAX`] attempts per window on one username, under a looser
//! ceiling over every username it tries. The listener binds loopback, so
//! behind a tunnel, or a proxy `trusted_proxies` does not list, every
//! operator shares one address: keyed on the address alone (up to
//! 1.12.0), five wrong passwords from anyone kept everyone out for a
//! minute. Behind a listed proxy the address is the client's own
//! ([`crate::audit::ClientConnectInfo`]), and an IPv6 one counts as its
//! /64, as everywhere else in Lorica ([`counted_address`]).
//!
//! **Named buckets (v1.5.0 audit A.3).** The state-mutating
//! endpoints on the management plane (`PUT /settings`,
//! `POST /certificates`, `POST /config/import`, `POST /acme/
//! provision*`, `PUT /auth/password`, route CRUD, ACL CRUD)
//! now each get a dedicated bucket so a compromised session
//! cookie cannot be used to flood ACME quotas, overwrite the
//! whole config, or password-spray. Buckets are keyed by
//! `(bucket_name, key)` where `key` is the account behind the session,
//! or the client IP of a request that has none ([`caller_key`]).
//!
//! Each `check_bucket` call passes its own `limit` + `window`,
//! so one limiter instance can carry heterogeneous policies:
//! 3/60 s for ACME, 30/60 s for route CRUD, 10/60 s for
//! settings, etc.
//!
//! On denial `check_bucket` returns the number of seconds until
//! the window rolls over, which the middleware layer surfaces as
//! a `Retry-After` header alongside the 429 response (RFC 6585).

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use axum::extract::{Extension, Request};
use axum::middleware::Next;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Mutex;

use crate::error::ApiError;

/// Bucket of the login attempts of one address on one username.
const LOGIN_BUCKET: &str = "login";
/// Attempts one address may make on one username per window.
pub const LOGIN_MAX: u32 = 5;
/// Bucket of every login attempt of one address.
const LOGIN_ADDRESS_BUCKET: &str = "login_address";
/// Attempts one address may make per window whatever the usernames: each
/// one costs an Argon2 verification, and a spray of names is still a
/// guess.
pub const LOGIN_ADDRESS_MAX: u32 = 60;
const LOGIN_WINDOW_SECONDS: u64 = 60;
/// Characters of a submitted username a login key keeps, so what an
/// unauthenticated caller sends does not size the map.
const LOGIN_KEY_USERNAME_CHARS: usize = 64;

/// The address a client is counted under: its own for IPv4, its /64 for
/// IPv6, since one host holds a whole /64 and would walk out of a budget
/// keyed on the full address. Text that is no address stays as it is.
fn counted_address(client_ip: &str) -> Cow<'_, str> {
    match client_ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => {
            let network = Ipv6Addr::from(u128::from(ip) & !u128::from(u64::MAX));
            Cow::Owned(network.to_string())
        }
        _ => Cow::Borrowed(client_ip),
    }
}

/// The key a rate-limit bucket counts a caller under: the account behind
/// `session`, or else `client_ip`. One account cannot spend another's
/// budget from the address they share, nor widen its own by changing
/// address.
pub(crate) fn caller_key(
    session: Option<&crate::middleware::auth::Session>,
    client_ip: &str,
) -> String {
    match session {
        Some(session) => format!("user:{}", session.user_id),
        None => counted_address(client_ip).into_owned(),
    }
}

/// When the `HashMap` holding `(bucket, key)` entries grows past
/// this threshold, `check_bucket` sweeps every entry whose window
/// is older than [`EVICT_AFTER_SECONDS`]. The threshold is chosen
/// so the sweep runs rarely enough to stay O(1) amortised in
/// steady-state (management API is typically localhost-only so
/// the map stays small), but still bounded enough to defeat a
/// runaway "one entry per ever-rotating client IP" growth if
/// Lorica is ever exposed behind an aggressive forwarder.
const SWEEP_THRESHOLD: usize = 1024;

/// Entries whose `window_start` is older than this get swept. 300 s
/// is a safe upper bound above every window we currently use
/// (max: 60 s for named buckets, 60 s for login), so an evicted
/// entry cannot carry any useful rate-limit state by the time we
/// drop it : the next request from the same key simply starts a
/// fresh counter at zero.
const EVICT_AFTER_SECONDS: i64 = 300;

#[derive(Debug, Clone)]
struct RateBucket {
    attempts: u32,
    window_start: DateTime<Utc>,
}

/// In-memory rate limiter with per-named-bucket fixed windows.
/// Cheap lock (single `tokio::Mutex<HashMap>`) ; the API management
/// plane is localhost-only so contention is not a concern at our
/// scale.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    buckets: Arc<Mutex<HashMap<String, RateBucket>>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    /// Construct an empty limiter.
    pub fn new() -> Self {
        Self {
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Count one login attempt of `client_ip` on `username`, against the
    /// ceiling of the address ([`LOGIN_ADDRESS_MAX`]) first, then the
    /// limit of the pair ([`LOGIN_MAX`]).
    ///
    /// The username is counted lowercased and cut, and whether an account
    /// bears it is not looked at, so the answer tells nothing about it.
    ///
    /// Residual, accepted: who shares the address and knows a username
    /// can hold that account's login for as long as they keep trying.
    ///
    /// # Errors
    ///
    /// The seconds until the exhausted window rolls over.
    pub async fn check_login(&self, client_ip: &str, username: &str) -> Result<(), u64> {
        let address = counted_address(client_ip);
        self.check_bucket(
            LOGIN_ADDRESS_BUCKET,
            &address,
            LOGIN_ADDRESS_MAX,
            LOGIN_WINDOW_SECONDS,
        )
        .await?;
        let username: String = username
            .chars()
            .flat_map(char::to_lowercase)
            .take(LOGIN_KEY_USERNAME_CHARS)
            .collect();
        self.check_bucket(
            LOGIN_BUCKET,
            &format!("{address}|{username}"),
            LOGIN_MAX,
            LOGIN_WINDOW_SECONDS,
        )
        .await
    }

    /// Fixed-window check on a named bucket. Returns `Ok(())` when
    /// the request is allowed, `Err(retry_after_seconds)` when the
    /// window is exhausted. `retry_after_seconds` is a conservative
    /// upper bound (time until the current window rolls over).
    ///
    /// `bucket` should be a short static string identifying the
    /// endpoint class (`login`, `settings`, `acme_provision`, ...)
    /// so a flood on one endpoint does not exhaust another.
    /// `key` is what the budget belongs to: an account, an address, or a
    /// compound of the two.
    pub async fn check_bucket(
        &self,
        bucket: &str,
        key: &str,
        limit: u32,
        window_seconds: u64,
    ) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().await;
        let now = Utc::now();
        let composite = format!("{bucket}:{key}");

        // Bound the map size : if we are past the sweep threshold,
        // drop every entry whose window has been inactive for long
        // enough that an evicted entry cannot carry any useful
        // state. Cost is O(map_size) but only when the map grows
        // past SWEEP_THRESHOLD, so the amortised cost stays O(1)
        // for the common path. Runs BEFORE the current key is
        // touched so an incoming request never gets swept by its
        // own call.
        if buckets.len() > SWEEP_THRESHOLD {
            let cutoff = now - Duration::seconds(EVICT_AFTER_SECONDS);
            buckets.retain(|_, v| v.window_start > cutoff);
        }

        let entry = buckets.entry(composite).or_insert(RateBucket {
            attempts: 0,
            window_start: now,
        });

        let window = Duration::seconds(window_seconds as i64);
        let elapsed = now - entry.window_start;
        if elapsed > window {
            entry.attempts = 0;
            entry.window_start = now;
        }

        entry.attempts += 1;
        if entry.attempts <= limit {
            Ok(())
        } else {
            // Conservative Retry-After: seconds remaining in the
            // current window, rounded up. Minimum 1 s so clients
            // that retry immediately still back off a frame.
            let remaining = window - (now - entry.window_start);
            let secs = remaining.num_seconds().max(1) as u64;
            Err(secs)
        }
    }
}

/// Configuration for a rate-limit middleware instance. Each
/// state-mutating endpoint that wants its own bucket calls
/// `rate_limit_layer(config)` at the router-build site and
/// attaches the returned layer to the route. Cheap: the config
/// is `Copy` (all three fields are primitive types).
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Short static label identifying the bucket class (e.g.
    /// `"acme_provision"`). Per-key flood on one bucket does not
    /// consume another bucket's budget.
    pub bucket: &'static str,
    /// Max requests per window per caller.
    pub limit: u32,
    /// Window size in seconds.
    pub window_seconds: u64,
}

/// Middleware handler that enforces a per-endpoint rate limit.
/// Designed to be wired via `axum::middleware::from_fn_with_state`
/// with a [`RateLimitConfig`] as state, behind
/// [`RateLimiter`] installed as an `Extension`.
///
/// Keys buckets by the account behind the session `require_auth`
/// installed, or by the client IP
/// ([`ClientConnectInfo`](crate::audit::ClientConnectInfo)) on a
/// route that has none. Falls back to `"127.0.0.1"` when the connection
/// info is absent (unit-test / Tower `oneshot` path) so tests that
/// don't attach `ConnectInfo` still see deterministic bucketing.
pub async fn rate_limit_middleware(
    Extension(limiter): Extension<RateLimiter>,
    connect_info: crate::audit::ClientConnectInfo,
    axum::extract::State(config): axum::extract::State<RateLimitConfig>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let client_ip = connect_info
        .0
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let key = caller_key(request.extensions().get(), &client_ip);
    match limiter
        .check_bucket(config.bucket, &key, config.limit, config.window_seconds)
        .await
    {
        Ok(()) => Ok(next.run(request).await),
        Err(retry_after) => Err(ApiError::RateLimited(retry_after)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_login_is_held_per_address_and_username() {
        let limiter = RateLimiter::new();
        for _ in 0..LOGIN_MAX {
            assert!(limiter.check_login("192.0.2.1", "alice").await.is_ok());
        }
        let retry_after = limiter
            .check_login("192.0.2.1", "ALICE")
            .await
            .expect_err("the same name in another case is the same budget");
        assert!((1..=LOGIN_WINDOW_SECONDS).contains(&retry_after));
        assert!(limiter.check_login("192.0.2.1", "bob").await.is_ok());
        assert!(limiter.check_login("192.0.2.2", "alice").await.is_ok());
    }

    #[tokio::test]
    async fn an_ipv6_client_is_held_per_network_at_login() {
        let limiter = RateLimiter::new();
        for host in 1..=LOGIN_MAX {
            let client = format!("2001:db8:1:2::{host}");
            assert!(limiter.check_login(&client, "alice").await.is_ok());
        }
        let another_host = limiter.check_login("2001:db8:1:2:ffff::9", "alice").await;
        assert!(another_host.is_err(), "same /64, same budget");
        let another_network = limiter.check_login("2001:db8:1:3::1", "alice").await;
        assert!(another_network.is_ok());
    }

    #[tokio::test]
    async fn an_address_has_a_ceiling_over_every_username_it_tries() {
        let limiter = RateLimiter::new();
        for i in 0..LOGIN_ADDRESS_MAX {
            assert!(limiter
                .check_login("192.0.2.1", &format!("user{i}"))
                .await
                .is_ok());
        }
        assert!(limiter.check_login("192.0.2.1", "fresh").await.is_err());
        assert!(limiter.check_login("192.0.2.2", "fresh").await.is_ok());
    }

    #[tokio::test]
    async fn a_long_username_is_cut_in_the_key() {
        let limiter = RateLimiter::new();
        let _ = limiter.check_login("192.0.2.1", &"x".repeat(100_000)).await;
        let buckets = limiter.buckets.lock().await;
        assert!(buckets
            .keys()
            .all(|key| key.len() < LOGIN_KEY_USERNAME_CHARS * 2));
    }

    #[tokio::test]
    async fn login_window_resets_after_expiry() {
        let limiter = RateLimiter::new();
        for _ in 0..=LOGIN_MAX {
            let _ = limiter.check_login("192.0.2.1", "alice").await;
        }
        assert!(limiter.check_login("192.0.2.1", "alice").await.is_err());

        {
            let mut buckets = limiter.buckets.lock().await;
            let bucket = buckets
                .get_mut("login:192.0.2.1|alice")
                .expect("test setup: bucket inserted just above");
            bucket.window_start = Utc::now() - Duration::seconds(LOGIN_WINDOW_SECONDS as i64 + 1);
        }

        assert!(limiter.check_login("192.0.2.1", "alice").await.is_ok());
    }

    #[tokio::test]
    async fn named_bucket_allows_up_to_limit() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            assert!(limiter.check_bucket("acme", "1.2.3.4", 3, 60).await.is_ok());
        }
    }

    #[tokio::test]
    async fn named_bucket_denies_with_retry_after() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            let _ = limiter.check_bucket("acme", "1.2.3.4", 3, 60).await;
        }
        let result = limiter.check_bucket("acme", "1.2.3.4", 3, 60).await;
        assert!(result.is_err());
        let retry = result.expect_err("test just asserted Err");
        assert!(
            (1..=60).contains(&retry),
            "retry_after {retry} out of [1, 60]"
        );
    }

    #[tokio::test]
    async fn named_buckets_are_isolated_from_login() {
        // Exhausting the login bucket must NOT affect the settings bucket.
        let limiter = RateLimiter::new();
        for _ in 0..LOGIN_MAX {
            let _ = limiter.check_login("192.0.2.1", "alice").await;
        }
        assert!(limiter.check_login("192.0.2.1", "alice").await.is_err());
        assert!(limiter
            .check_bucket("settings", "192.0.2.1", 10, 60)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn named_buckets_are_isolated_from_each_other() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            let _ = limiter.check_bucket("acme", "192.0.2.1", 3, 60).await;
        }
        assert!(limiter
            .check_bucket("acme", "192.0.2.1", 3, 60)
            .await
            .is_err());
        // Different bucket, same IP - fresh budget.
        assert!(limiter
            .check_bucket("config_import", "192.0.2.1", 3, 60)
            .await
            .is_ok());
    }

    #[test]
    fn default_impl() {
        let limiter = RateLimiter::default();
        assert!(limiter.buckets.try_lock().is_ok());
    }

    #[tokio::test]
    async fn expired_entries_are_swept_when_map_grows_past_threshold() {
        let limiter = RateLimiter::new();
        // Seed the map just past SWEEP_THRESHOLD with stale
        // entries whose window_start is well beyond EVICT_AFTER.
        {
            let mut buckets = limiter.buckets.lock().await;
            let stale = Utc::now() - Duration::seconds(EVICT_AFTER_SECONDS + 10);
            for i in 0..(SWEEP_THRESHOLD + 1) {
                buckets.insert(
                    format!("login:192.0.2.{i}"),
                    RateBucket {
                        attempts: 1,
                        window_start: stale,
                    },
                );
            }
            assert!(buckets.len() > SWEEP_THRESHOLD);
        }
        // Trigger the sweep via a regular call ; the fresh entry
        // survives, all the stale ones are evicted.
        assert!(limiter
            .check_bucket("login", "203.0.113.42", 5, 60)
            .await
            .is_ok());
        let buckets = limiter.buckets.lock().await;
        // After sweep + insert of the new key, exactly one entry
        // remains (the caller just created above).
        assert_eq!(
            buckets.len(),
            1,
            "expired entries should have been swept, got: {}",
            buckets.len()
        );
        assert!(buckets.contains_key("login:203.0.113.42"));
    }

    #[tokio::test]
    async fn sweep_keeps_live_entries() {
        let limiter = RateLimiter::new();
        // Seed the map just past SWEEP_THRESHOLD with a mix of
        // stale and fresh entries. Fresh ones must survive.
        {
            let mut buckets = limiter.buckets.lock().await;
            let stale = Utc::now() - Duration::seconds(EVICT_AFTER_SECONDS + 10);
            let fresh = Utc::now() - Duration::seconds(5);
            for i in 0..SWEEP_THRESHOLD {
                buckets.insert(
                    format!("login:stale-{i}"),
                    RateBucket {
                        attempts: 1,
                        window_start: stale,
                    },
                );
            }
            for i in 0..5 {
                buckets.insert(
                    format!("login:fresh-{i}"),
                    RateBucket {
                        attempts: 1,
                        window_start: fresh,
                    },
                );
            }
            assert!(buckets.len() > SWEEP_THRESHOLD);
        }
        // Trigger the sweep.
        let _ = limiter.check_bucket("login", "203.0.113.99", 5, 60).await;
        let buckets = limiter.buckets.lock().await;
        // 5 fresh entries + the new caller = 6 survivors.
        assert_eq!(
            buckets.len(),
            6,
            "expected 6 survivors (5 fresh + 1 new), got: {}",
            buckets.len()
        );
        for i in 0..5 {
            assert!(buckets.contains_key(&format!("login:fresh-{i}")));
        }
    }
}
