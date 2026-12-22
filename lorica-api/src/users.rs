//! User account CRUD handlers (Story 8.3 AC #5).
//!
//! Every route under `/api/v1/users` is SuperAdmin-only (enforced by
//! the [`crate::middleware::authorize`] policy). Handler-level guards
//! cover what the role floor cannot: self-deletion and the
//! last-super-admin invariant. Any role change, disable, or password
//! reset invalidates every session of the target user immediately.

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::Utc;
use lorica_config::models::{Role, User};
use serde::{Deserialize, Serialize};

use crate::auth::hash_password;
use crate::db::db_blocking;
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams};
use crate::middleware::auth::{Session, SessionStore};
use crate::server::AppState;

/// JSON shape of a user account. `password_hash` never leaves the
/// server.
#[derive(Serialize)]
pub struct UserResponse {
    /// Stable UUID.
    pub id: String,
    /// Unique username.
    pub username: String,
    /// RBAC role (snake_case).
    pub role: Role,
    /// `true` when the next login forces a password change.
    pub must_change_password: bool,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 timestamp of the most recent login, or `null`.
    pub last_login_at: Option<String>,
    /// `true` when the account is disabled (login rejected).
    pub disabled: bool,
    /// `users.id` of the creating account, or `null` for the
    /// bootstrap admin and migrated rows.
    pub created_by: Option<String>,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            username: user.username,
            role: user.role,
            must_change_password: user.must_change_password,
            created_at: user.created_at.to_rfc3339(),
            last_login_at: user.last_login_at.map(|t| t.to_rfc3339()),
            disabled: user.disabled_at.is_some(),
            created_by: user.created_by,
        }
    }
}

/// JSON body for `POST /api/v1/users`.
#[derive(Deserialize)]
pub struct CreateUserRequest {
    /// Username, held to [`validate_username`].
    pub username: String,
    /// Initial password (validated against the password policy).
    pub password: String,
    /// Role of the new account.
    pub role: Role,
    /// Whether the account must change its password at its first
    /// sign-in. Defaults to `true`: the administrator chose the
    /// password and knows it, the same reason a reset forces a change.
    /// Automation that sets a final password sends `false`.
    #[serde(default = "first_sign_in_changes_password")]
    pub must_change_password: bool,
}

fn first_sign_in_changes_password() -> bool {
    true
}

/// JSON body for `PUT /api/v1/users/{id}`. Every field is optional;
/// only provided fields are applied.
#[derive(Deserialize)]
pub struct UpdateUserRequest {
    /// New password (validated against the password policy). Sets
    /// `must_change_password` so the user rotates it on next login.
    pub password: Option<String>,
    /// New role.
    pub role: Option<Role>,
    /// Disable (`true`) or re-enable (`false`) the account.
    pub disabled: Option<bool>,
}

/// Shortest username an account may be created with.
pub const USERNAME_MIN_LEN: usize = 3;

/// Longest username an account may be created with. Every character
/// [`USERNAME_PATTERN`] accepts is ASCII, so it is a count of bytes as
/// much as of characters.
pub const USERNAME_MAX_LEN: usize = 32;

/// The regular expression a whole username matches: a lowercase ASCII
/// letter or digit, then lowercase letters, digits, `.`, `_` and `-`.
/// The dashboard's username field takes the same text as its `pattern`,
/// which a browser compiles with the `v` flag (`-` escaped in a class),
/// so it is written in what both dialects read alike.
pub const USERNAME_PATTERN: &str = "[a-z0-9][a-z0-9._\\-]*";

/// Refuse a username a new account may not take: shorter than
/// [`USERNAME_MIN_LEN`], longer than [`USERNAME_MAX_LEN`], or not
/// matching [`USERNAME_PATTERN`] as a whole.
///
/// # Errors
///
/// `BadRequest` naming the rule broken.
///
/// # Examples
///
/// ```
/// use lorica_api::users::validate_username;
/// assert!(validate_username("ops.team-1").is_ok());
/// assert!(validate_username("Admin").is_err());
/// ```
pub fn validate_username(username: &str) -> Result<(), ApiError> {
    static WHOLE_USERNAME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(&format!("^(?:{USERNAME_PATTERN})$")).expect("USERNAME_PATTERN compiles")
    });
    let len = username.chars().count();
    if !(USERNAME_MIN_LEN..=USERNAME_MAX_LEN).contains(&len) {
        return Err(ApiError::BadRequest(format!(
            "username must be {USERNAME_MIN_LEN}-{USERNAME_MAX_LEN} characters"
        )));
    }
    if !WHOLE_USERNAME.is_match(username) {
        return Err(ApiError::BadRequest(
            "username must be lowercase alphanumeric plus '._-', starting alphanumeric".into(),
        ));
    }
    Ok(())
}

/// GET /api/v1/users - list all accounts.
pub async fn list_users(
    Extension(state): Extension<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let users = db_blocking(&state.store, |store| {
        store
            .list_users()
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    let users: Vec<UserResponse> = users.into_iter().map(UserResponse::from).collect();
    Ok(json_data(users))
}

/// GET /api/v1/users/{id} - fetch one account.
pub async fn get_user(
    Extension(state): Extension<AppState>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let user = db_blocking(&state.store, move |store| {
        store
            .get_user(&id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))
    })
    .await?;
    Ok(json_data(UserResponse::from(user)))
}

/// POST /api/v1/users - create an account.
pub async fn create_user(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<CreateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_username(&body.username)?;

    let creator_id = session.user_id.clone();
    let created = db_blocking(&state.store, move |store| {
        let settings = store
            .get_global_settings()
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        crate::password_policy::validate_password(&body.password, &settings)?;

        if store
            .get_user_by_username(&body.username)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .is_some()
        {
            return Err(ApiError::Conflict("username already exists".into()));
        }

        let user = User {
            id: uuid::Uuid::new_v4().to_string(),
            username: body.username.clone(),
            password_hash: hash_password(&body.password)?,
            role: body.role,
            must_change_password: body.must_change_password,
            created_at: Utc::now(),
            last_login_at: None,
            disabled_at: None,
            created_by: Some(creator_id),
        };
        store
            .create_user(&user)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok::<_, ApiError>(user)
    })
    .await?;

    let response = UserResponse::from(created);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // `after` uses the hash-free response view, never the stored model
    // (the model carries `password_hash`).
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "user.create",
        ("user", &response.id),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(StatusCode::CREATED, response))
}

/// PUT /api/v1/users/{id} - update password / role / disabled flag.
pub async fn update_user(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    JsonBody(body): JsonBody<UpdateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // Session invalidation happens AFTER the store guard drops
    // (SessionStore re-acquires the ConfigStore mutex; holding both
    // would deadlock - same ordering as change_password).
    let target_id = id.clone();
    let (before_user, updated, sessions_stale) = db_blocking(&state.store, move |store| {
        let mut user = store
            .get_user(&target_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        let before_user = user.clone();

        let was_active_super_admin = user.role == Role::SuperAdmin && user.disabled_at.is_none();
        let demotes = body.role.is_some_and(|r| r != Role::SuperAdmin);
        let disables = body.disabled == Some(true);
        if was_active_super_admin && (demotes || disables) {
            let actives = store
                .count_active_super_admins()
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            if actives <= 1 {
                return Err(ApiError::BadRequest(
                    "cannot demote or disable the last enabled super admin".into(),
                ));
            }
        }

        let mut sessions_stale = false;
        if let Some(password) = &body.password {
            let settings = store
                .get_global_settings()
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            crate::password_policy::validate_password(password, &settings)?;
            user.password_hash = hash_password(password)?;
            // Admin-reset password: the target must pick their own
            // on next login.
            user.must_change_password = true;
            sessions_stale = true;
        }
        if let Some(role) = body.role {
            if role != user.role {
                sessions_stale = true;
            }
            user.role = role;
        }
        if let Some(disabled) = body.disabled {
            match (disabled, user.disabled_at) {
                (true, None) => {
                    user.disabled_at = Some(Utc::now());
                    sessions_stale = true;
                }
                (false, Some(_)) => user.disabled_at = None,
                _ => {}
            }
        }

        store
            .update_user(&user)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok::<_, ApiError>((before_user, user, sessions_stale))
    })
    .await?;

    // Immediate effect: a demoted / disabled / password-reset account
    // is logged out everywhere (Story 8.3 Dev Notes decision). The
    // update has committed whatever the revocation answers, so its audit
    // row is written before a failed revocation is reported.
    let revoked = if sessions_stale {
        session_store.remove_all_for_user(&updated.id).await
    } else {
        Ok(())
    };

    let response = UserResponse::from(updated);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // Both payloads use the hash-free response view, never the stored
    // model (the model carries `password_hash`).
    let before = serde_json::to_value(UserResponse::from(before_user)).ok();
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "user.update",
        ("user", &response.id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;
    revoked?;

    Ok(json_data(response))
}

/// DELETE /api/v1/users/{id} - delete an account.
pub async fn delete_user(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    if id == session.user_id {
        return Err(ApiError::BadRequest(
            "cannot delete your own account".into(),
        ));
    }

    let target_id = id.clone();
    let deleted = db_blocking(&state.store, move |store| {
        let user = store
            .get_user(&target_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;

        if user.role == Role::SuperAdmin && user.disabled_at.is_none() {
            let actives = store
                .count_active_super_admins()
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            if actives <= 1 {
                return Err(ApiError::BadRequest(
                    "cannot delete the last enabled super admin".into(),
                ));
            }
        }

        store
            .delete_user(&target_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok::<_, ApiError>(user)
    })
    .await?;

    // The delete has committed: its audit row is written before a failed
    // revocation is reported.
    let revoked = session_store.remove_all_for_user(&id).await;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // `before` uses the hash-free response view, never the stored model
    // (the model carries `password_hash`).
    let before = serde_json::to_value(UserResponse::from(deleted)).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "user.delete",
        ("user", &id),
        before.as_ref(),
        None,
    )
    .await;
    revoked?;

    Ok(json_data(serde_json::json!({ "message": "user deleted" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("ops.team-1").is_ok());
        assert!(validate_username(&"a".repeat(USERNAME_MIN_LEN)).is_ok());
        assert!(validate_username(&"a".repeat(USERNAME_MIN_LEN - 1)).is_err());
        assert!(validate_username(&"a".repeat(USERNAME_MAX_LEN)).is_ok());
        assert!(validate_username(&"a".repeat(USERNAME_MAX_LEN + 1)).is_err());
        assert!(validate_username("Admin").is_err());
        assert!(validate_username(".dot-first").is_err());
        assert!(validate_username("has space").is_err());
    }

    /// M-2: an account an administrator creates owes a password change
    /// at its first sign-in unless the request says otherwise, and its
    /// first session is then held to the change.
    #[tokio::test]
    async fn a_created_account_changes_its_password_at_first_sign_in() {
        let (state, sessions, limiter) = crate::tests::test_state().await;
        let admin = crate::tests::setup_admin_and_login(&state, &sessions, &limiter).await;
        let password = "Created-pass-42!";
        let create = |username: &'static str, must_change: Option<bool>| {
            let mut body = serde_json::json!({
                "username": username,
                "password": password,
                "role": "operator",
            });
            if let Some(flag) = must_change {
                body["must_change_password"] = serde_json::json!(flag);
            }
            crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/users",
                &admin,
                Some(body),
            )
        };

        for (username, must_change, expected) in [
            ("default01", None, true),
            ("forced01", Some(true), true),
            ("final01", Some(false), false),
        ] {
            let resp = create(username, must_change).await;
            assert_eq!(resp.status(), StatusCode::CREATED, "{username}");
            let body = crate::tests::body_json(resp).await;
            assert_eq!(body["data"]["must_change_password"], expected, "{username}");
        }

        let login = |username: &'static str| {
            let body = serde_json::json!({ "username": username, "password": password });
            crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/auth/login",
                "",
                Some(body),
            )
        };
        let session_of = |resp: axum::response::Response| {
            let prefix = format!("{}=", crate::middleware::auth::SESSION_COOKIE_NAME);
            resp.headers()
                .get_all(http::header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .filter_map(|v| v.split(';').next())
                .find(|pair| pair.starts_with(&prefix) && pair.len() > prefix.len())
                .expect("a session cookie")
                .to_string()
        };
        for (username, expected) in [
            ("default01", StatusCode::FORBIDDEN),
            ("final01", StatusCode::OK),
        ] {
            let resp = login(username).await;
            assert_eq!(resp.status(), StatusCode::OK, "{username} signs in");
            let cookie = session_of(resp);
            let resp = crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/routes",
                &cookie,
                None,
            )
            .await;
            assert_eq!(resp.status(), expected, "{username}");
        }
    }
}
