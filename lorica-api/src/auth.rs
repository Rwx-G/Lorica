//! Login, logout, password change, and admin user bootstrap.
//!
//! Passwords are hashed with Argon2id using OWASP-recommended parameters.
//! Sessions are tracked by [`SessionStore`] and exposed via an HTTP-only
//! cookie named [`crate::middleware::auth::SESSION_COOKIE_NAME`].

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::response::{AppendHeaders, IntoResponse};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::JsonBody;
use crate::middleware::auth::{
    clear_pre_1_11_1_session_cookie, clear_session_cookie, session_cookie, session_cookie_value,
    Replaces, Session, SessionStore,
};
use crate::middleware::rate_limit::RateLimiter;
use crate::server::AppState;

/// Build the Argon2 hasher with explicit production parameters.
/// Algorithm: Argon2id v0x13, 19 MiB memory, 2 iterations, 1 parallelism.
/// These match OWASP recommendations for password storage.
fn argon2_hasher() -> argon2::Argon2<'static> {
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(19456, 2, 1, None).expect("valid Argon2 params"),
    )
}

/// JSON body for `POST /api/v1/auth/login`.
///
/// `username` is optional as a backwards-compat shim (Story 8.3
/// AC #3): the pre-RBAC body was `{password}` only, and an omitted
/// username routes to the migrated `admin` account.
#[derive(Deserialize)]
pub struct LoginRequest {
    /// Username; defaults to `"admin"` when omitted (legacy body).
    pub username: Option<String>,
    /// Plaintext password (hashed Argon2id in the store).
    pub password: String,
}

/// Successful login payload returned in the `data` envelope.
#[derive(Serialize)]
pub struct LoginResponse {
    /// Username of the authenticated account.
    pub username: String,
    /// RBAC role of the authenticated account (snake_case).
    pub role: lorica_config::models::Role,
    /// `true` when the user must rotate their password on next login
    /// (post admin reset).
    pub must_change_password: bool,
    /// RFC 3339 expiry timestamp of the issued session cookie.
    pub session_expires_at: String,
}

/// Payload of `GET /api/v1/auth/me`: the identity behind the
/// current session cookie. The dashboard boot probe uses it to
/// restore the role after a page refresh, and to send an account that
/// owes a password change to the change screen.
#[derive(Serialize)]
pub struct MeResponse {
    /// Username of the session owner.
    pub username: String,
    /// RBAC role of the session owner (snake_case).
    pub role: lorica_config::models::Role,
    /// RFC 3339 expiry timestamp of the current session.
    pub session_expires_at: String,
    /// `true` while the account must change its password: every other
    /// call of this session answers 403 `password_change_required`.
    pub must_change_password: bool,
    /// The policy a new password must meet, so a client checks it
    /// before sending. Served here rather than read from
    /// `GET /api/v1/settings` because a session that owes a password
    /// change may read nothing else.
    pub password_policy: PasswordPolicy,
}

/// The password policy as `PUT /api/v1/auth/password` enforces it
/// ([`crate::password_policy::validate_password`]).
#[derive(Serialize)]
pub struct PasswordPolicy {
    /// Fewest characters (Unicode scalar values) a password may have.
    pub min_length: u32,
    /// Most bytes of UTF-8 a password may have, whatever the settings.
    pub max_length_bytes: u32,
    /// Whether an uppercase letter, a lowercase letter, an ASCII digit
    /// and a character that is neither letter nor digit are required.
    pub require_complexity: bool,
}

impl PasswordPolicy {
    fn of(settings: &lorica_config::models::GlobalSettings) -> Self {
        PasswordPolicy {
            min_length: settings.password_min_length,
            max_length_bytes: lorica_config::models::GlobalSettings::PASSWORD_MAX_LENGTH,
            require_complexity: settings.password_require_complexity,
        }
    }
}

/// JSON body for `PUT /api/v1/auth/password`.
#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    /// Old password (verified against the stored Argon2id hash).
    pub current_password: String,
    /// New password ; re-hashed and persisted.
    pub new_password: String,
}

/// Acknowledgement returned after a successful password change.
#[derive(Serialize)]
pub struct PasswordChangedResponse {
    /// Human-readable message.
    pub message: String,
}

/// POST /api/v1/auth/login - verify credentials and issue a session cookie.
///
/// Rate limited per source IP and username, under a ceiling per source
/// IP ([`RateLimiter::check_login`]). On success returns a `Set-Cookie`
/// header with the new session cookie and updates `last_login`.
pub async fn login(
    connect_info: crate::audit::ClientConnectInfo,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    Extension(rate_limiter): Extension<RateLimiter>,
    headers: http::HeaderMap,
    JsonBody(body): JsonBody<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let peer = connect_info.0.map(|ci| ci.0.ip());
    let client_ip = crate::audit::effective_client_ip(&state, peer, &headers).await;
    let client_ip = if client_ip.is_empty() {
        "127.0.0.1".to_string()
    } else {
        client_ip
    };
    // Legacy `{password}` body shim: route to the migrated single-admin
    // account (Story 8.3 AC #3).
    let username = body.username.unwrap_or_else(|| "admin".to_string());
    let password = body.password;
    rate_limiter
        .check_login(&client_ip, &username)
        .await
        .map_err(ApiError::RateLimited)?;

    // The credential check, the last_login update and the session row are
    // one closure on the blocking pool: the session is written under the
    // store guard that read the account, so no demotion or disable lands
    // between the two. An account that owes a password change gets a
    // session good for that change and nothing else (enforced by the
    // authorize layer).
    let authenticate = move |store: &lorica_config::ConfigStore| {
        let user = match store
            .get_user_by_username(&username)
            .map_err(|e| ApiError::Internal(e.to_string()))?
        {
            Some(u) => u,
            None => {
                // Equalize cost with the valid-user path so response
                // latency does not reveal whether the username exists
                // (username enumeration timing oracle). The dummy verify
                // runs the same Argon2id work and always fails.
                let _ = verify_password(&password, DUMMY_PASSWORD_HASH.as_str());
                return Err(ApiError::Unauthorized("invalid credentials".into()));
            }
        };

        verify_password(&password, &user.password_hash)?;

        // A disabled account fails AFTER the hash verification with
        // the same generic message as a wrong password: timing and
        // wording leak neither "user exists" nor "user disabled".
        if user.disabled_at.is_some() {
            return Err(ApiError::Unauthorized("invalid credentials".into()));
        }

        Ok(lorica_config::models::User {
            last_login_at: Some(Utc::now()),
            ..user
        })
    };
    let (session_id, session, user) = session_store
        .open_for(&state.store, Replaces::Nothing, authenticate)
        .await?;

    let response = LoginResponse {
        username: user.username.clone(),
        role: user.role,
        must_change_password: user.must_change_password,
        session_expires_at: session.expires_at.to_rfc3339(),
    };

    // Pre-session context: the Session extension does not exist yet,
    // so the audit context is built from the verified user directly.
    // Failed logins are deliberately NOT audited (rate-limiter
    // territory; auditing them would let an attacker grow the chain).
    let audit_ctx = crate::audit::AuditContext {
        username: user.username.clone(),
        role: user.role.as_str().to_string(),
        ip: client_ip.clone(),
        user_agent: headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
    };
    crate::audit::record(
        &state,
        &audit_ctx,
        "auth.login",
        ("user", &user.id),
        None,
        None,
    )
    .await;

    Ok((
        StatusCode::OK,
        AppendHeaders([
            (http::header::SET_COOKIE, session_cookie(&session_id)),
            (
                http::header::SET_COOKIE,
                clear_pre_1_11_1_session_cookie().to_string(),
            ),
        ]),
        json_data(response),
    ))
}

/// POST /api/v1/auth/logout - invalidate the current session and clear the cookie.
pub async fn logout(
    connect_info: crate::audit::ClientConnectInfo,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    headers: http::HeaderMap,
) -> impl IntoResponse {
    // Public route: no Session extension. The audit identity comes
    // from the session row looked up via the cookie BEFORE removal;
    // no valid session means nothing to audit.
    let mut audit_identity: Option<(crate::audit::AuditContext, String)> = None;
    if let Some(session_id) = session_cookie_value(&headers) {
        if let Some(session) = session_store.get(&session_id).await {
            audit_identity = Some((
                crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers),
                session.user_id.clone(),
            ));
        }
        session_store.remove(&session_id).await;
    }

    if let Some((audit_ctx, user_id)) = audit_identity {
        crate::audit::record(
            &state,
            &audit_ctx,
            "auth.logout",
            ("user", &user_id),
            None,
            None,
        )
        .await;
    }

    (
        StatusCode::OK,
        AppendHeaders([
            (http::header::SET_COOKIE, clear_session_cookie()),
            (
                http::header::SET_COOKIE,
                clear_pre_1_11_1_session_cookie().to_string(),
            ),
        ]),
        json_data(serde_json::json!({"message": "logged out"})),
    )
}

/// GET /api/v1/auth/me - identity behind the current session.
///
/// Protected route: `require_auth` has already validated the cookie
/// and injected the [`Session`] extension. The dashboard calls this
/// on boot to restore `{username, role}` after a page refresh
/// (Story 8.3 AC #4/#7), and reads `must_change_password` there so a
/// refresh lands on the change screen rather than past it.
pub async fn me(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<impl IntoResponse, ApiError> {
    let settings = db_blocking(&state.store, |store| {
        store
            .get_global_settings()
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    Ok(json_data(MeResponse {
        username: session.username.clone(),
        role: session.role,
        session_expires_at: session.expires_at.to_rfc3339(),
        must_change_password: session.must_change_password,
        password_policy: PasswordPolicy::of(&settings),
    }))
}

/// PUT /api/v1/auth/password - rotate the current user's password.
///
/// Verifies the current password, enforces the configured password
/// policy (`password_min_length` + `password_require_complexity`,
/// Story 8.3 AC #8) on the new one, then invalidates **every**
/// session belonging to this user (including the currently active
/// one) and mints a fresh session. The response carries a
/// `Set-Cookie` header with the new session id so the legitimate
/// user stays logged in while any attacker holding the previous
/// cookie gets a 401 on the next call (v1.5.0 audit LOW-13).
///
/// The account is read again: one disabled since the session was opened
/// answers 401, and the new session carries the role the account has
/// now. The new hash, the end of the old sessions and the new session
/// commit together or not at all.
pub async fn change_password(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<ChangePasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // The Argon2 verify + re-hash and the policy check, which needs
    // `GlobalSettings`, run inside the closure on the blocking pool.
    //
    // A wrong current password is a 400, not a 401: the session is
    // valid, the request is not, and a client that reads 401 as "the
    // session ended" (the dashboard does) would sign the user out for
    // a typo.
    let user_id = session.user_id.clone();
    let rotate = move |store: &lorica_config::ConfigStore| {
        let user = store
            .get_user(&user_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        // A disable ends the account's sessions after it commits: a
        // change that arrives between the two must not open a new one.
        if user.disabled_at.is_some() {
            return Err(ApiError::Unauthorized("invalid or expired session".into()));
        }

        verify_password(&body.current_password, &user.password_hash)
            .map_err(|_| ApiError::BadRequest("current password is incorrect".into()))?;
        // The current password has just been verified against the
        // stored hash, so equal text is the stored password. Accepting
        // it would let a user "rotate" a password an administrator set
        // (and therefore knows) by typing it again.
        if body.new_password == body.current_password {
            return Err(ApiError::BadRequest(
                "new password must differ from the current password".into(),
            ));
        }

        let settings = store
            .get_global_settings()
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        crate::password_policy::validate_password(&body.new_password, &settings)?;

        let new_hash = hash_password(&body.new_password)?;
        Ok(lorica_config::models::User {
            password_hash: new_hash,
            must_change_password: false,
            ..user
        })
    };
    let (new_session_id, _, _) = session_store
        .open_for(&state.store, Replaces::EverySessionOfTheUser, rotate)
        .await?;

    // Passwords never reach the audit payloads, not even as a hash:
    // before/after stay explicitly None.
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "auth.password_change",
        ("user", &session.user_id),
        None,
        None,
    )
    .await;

    Ok((
        [(http::header::SET_COOKIE, session_cookie(&new_session_id))],
        json_data(PasswordChangedResponse {
            message: "Password updated".into(),
        }),
    ))
}

/// Verify a plaintext password against a stored Argon2id hash.
///
/// Returns 401 `invalid credentials` on mismatch; an unparseable
/// stored hash is a 500 (corrupted row, not a user error). Shared
/// by login, change-password, and the users CRUD.
pub fn verify_password(password: &str, stored_hash: &str) -> Result<(), ApiError> {
    use argon2::PasswordVerifier;
    let parsed_hash = argon2::PasswordHash::new(stored_hash)
        .map_err(|e| ApiError::Internal(format!("invalid stored password hash: {e}")))?;
    argon2_hasher()
        .verify_password(password.as_bytes(), &parsed_hash)
        .map_err(|_| ApiError::Unauthorized("invalid credentials".into()))
}

/// Hash a password using argon2.
pub fn hash_password(password: &str) -> Result<String, ApiError> {
    use argon2::PasswordHasher;

    // argon2 0.6 generates the salt itself, from the OS RNG, at the
    // recommended length. The dance this used to do with a re-exported
    // `SaltString` and `rand_core` existed only to keep two rand_core
    // majors apart, and there is no longer a salt argument to pass.
    let hash: argon2::PasswordHash = argon2_hasher()
        .hash_password(password.as_bytes())
        .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))?;
    Ok(hash.to_string())
}

/// [`hash_password`] on the blocking pool, for a caller on an async
/// worker.
///
/// One Argon2id hash is tens of milliseconds of CPU and 19 MiB of
/// memory by design, and on a worker thread it stalls every other task
/// scheduled there for that long. A caller already inside a store
/// closure is on the blocking pool and calls [`hash_password`].
///
/// # Errors
///
/// Whatever [`hash_password`] answers, or `Internal` when the blocking
/// task could not be joined.
pub async fn hash_password_off_worker(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(format!("password hashing task join failed: {e}")))?
}

/// Fixed Argon2id hash used only to equalize the cost of a
/// user-not-found login with the real verify path, closing the username
/// enumeration timing oracle. A dummy verify against this hash always
/// fails but performs the same Argon2id work as a real verify. Computed
/// once with the production hashing parameters.
static DUMMY_PASSWORD_HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    hash_password("timing-oracle-equalizer")
        .expect("hashing a fixed constant password is infallible")
});

/// Generate a random password for first-run admin setup.
///
/// Uses `SysRng` (getrandom) rather than the thread-local RNG so the
/// first-run password is unpredictable even if any thread-local
/// seeding path ever degrades. Matches the other crypto-sensitive
/// RNG in this file (`hash_password`'s `SaltString::generate(OsRng)`).
/// Audit L-5.
pub fn generate_random_password() -> String {
    use rand::RngExt;
    use rand::SeedableRng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*";
    // ChaCha20 seeded from SysRng : fast, deterministic-per-seed
    // sequence but seeded from OS entropy. `rand::rngs::SysRng` is a
    // fallible `TryRng` ; `random_range` requires an infallible `Rng`,
    // so we seed a CSPRNG from it.
    let mut rng = rand_chacha::ChaCha20Rng::try_from_rng(&mut rand::rngs::SysRng)
        .expect("OS RNG must produce entropy for the first-run password");
    (0..24)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Ensure an admin user exists. On first run, create one with a random password.
/// Returns the generated password if a new user was created.
pub fn ensure_admin_user(store: &lorica_config::ConfigStore) -> Result<Option<String>, ApiError> {
    let users = store
        .list_users()
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    if !users.is_empty() {
        return Ok(None);
    }

    let password = generate_random_password();
    let password_hash = hash_password(&password)?;

    let admin = lorica_config::models::User {
        id: uuid::Uuid::new_v4().to_string(),
        username: "admin".to_string(),
        password_hash,
        role: lorica_config::models::Role::SuperAdmin,
        must_change_password: true,
        created_at: Utc::now(),
        last_login_at: None,
        disabled_at: None,
        created_by: None,
    };

    store
        .create_user(&admin)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Some(password))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn a_hash_off_the_worker_leaves_the_worker_free_and_verifies() {
        // One worker thread: a hash computed on it would stop the ticker
        // for the whole hash, and the count would still be zero.
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticker = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    ticks.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            })
        };
        let hash = hash_password_off_worker("correct horse".to_string())
            .await
            .expect("the hash is computed");
        ticker.abort();
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "the worker ran other tasks while the hash was computed"
        );
        verify_password("correct horse", &hash).expect("the hash verifies its password");
        verify_password("wrong horse", &hash).expect_err("and no other");
    }

    /// M-1: the new password must differ from the current one. The
    /// refusal is a 400 that leaves the stored hash untouched, and the
    /// same request with a different new password then succeeds.
    #[tokio::test]
    async fn a_new_password_equal_to_the_current_one_is_refused() {
        let (state, sessions, limiter) = crate::tests::test_state().await;
        let _admin = crate::tests::setup_admin_and_login(&state, &sessions, &limiter).await;
        let cookie = crate::tests::create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "rotator",
            lorica_config::models::Role::Operator,
        )
        .await;
        let current = "Rbac-test-pass-42!";
        let stored_hash = |state: AppState| async move {
            state
                .store
                .lock()
                .await
                .get_user_by_username("rotator")
                .expect("read")
                .expect("user")
                .password_hash
        };
        let before = stored_hash(state.clone()).await;
        verify_password(current, &before).expect("test setup: the login password");

        let resp = crate::tests::send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/auth/password",
            &cookie,
            Some(serde_json::json!({ "current_password": current, "new_password": current })),
        )
        .await;
        assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
        let body = crate::tests::body_json(resp).await;
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("must differ")),
            "{body}"
        );
        assert_eq!(stored_hash(state.clone()).await, before);

        let resp = crate::tests::send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/auth/password",
            &cookie,
            Some(serde_json::json!({
                "current_password": current,
                "new_password": "Rotated-pass-43!"
            })),
        )
        .await;
        assert_eq!(resp.status(), http::StatusCode::OK);
    }
}
