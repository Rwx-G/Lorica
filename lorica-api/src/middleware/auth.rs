//! Cookie-based session middleware: parsing, persistence, GC, and the
//! `require_auth` axum guard.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use lorica_config::models::{Role, User};
use lorica_config::ConfigStore;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::ApiError;

/// The session cookie's name. The `__Host-` prefix makes a browser
/// refuse the cookie unless it is `Secure`, has `Path=/` and no
/// `Domain`, so no other host of the site (a sibling subdomain, a page
/// served over plain HTTP) can set or overwrite it. The management
/// listener speaks TLS only (`crate::server::start_server`), so the
/// `Secure` cookie the prefix requires always reaches the browser.
pub const SESSION_COOKIE_NAME: &str = "__Host-lorica_session";
const SESSION_TIMEOUT_MINUTES: i64 = 30;
/// The longest a session lives after its login, however active it is.
/// Without it a session in use, the break-glass SuperAdmin's included,
/// never ended: every request it made slid the idle expiry forward.
/// A constant like the idle timeout beside it, sized so a working day
/// fits in one session and the next day starts with a fresh login.
pub const SESSION_ABSOLUTE_LIFETIME_HOURS: i64 = 12;
/// How often the process removes expired sessions ([`SessionStore::spawn_gc`]).
/// A row no lookup reaches again, an abandoned session or one stored
/// under its raw id by 1.11.0 or earlier, leaves the table only this way.
pub const SESSION_GC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Authenticated session injected into request extensions by [`require_auth`].
#[derive(Debug, Clone)]
pub struct Session {
    /// `users.id` of the account that owns the session.
    pub user_id: String,
    /// Username (denormalised for audit-logging convenience).
    pub username: String,
    /// RBAC role at login time. Denormalised: a role change or
    /// account disable invalidates every session of the user
    /// (Story 8.3), so this can never be stale beyond that window.
    pub role: Role,
    /// Creation timestamp (first login).
    pub created_at: DateTime<Utc>,
    /// Idle expiry; requests past this point are rejected 401. A
    /// renewal never moves it past [`Session::absolute_expires_at`].
    pub expires_at: DateTime<Utc>,
    /// Whether the account must change its password before anything
    /// else (first run, or an admin reset). Read from the account, not
    /// stored with the session: a session restored after a restart
    /// carries the account's flag as it is now. While it is set the
    /// authorize layer admits only the password change and `me`
    /// ([`super::authorize::password_change_admits`]).
    pub must_change_password: bool,
}

impl Session {
    /// When the session ends whatever its activity: its login plus
    /// [`SESSION_ABSOLUTE_LIFETIME_HOURS`]. Derived from `created_at`,
    /// which is stored, so a restart or a database fallback cannot
    /// lose it.
    pub fn absolute_expires_at(&self) -> DateTime<Utc> {
        self.created_at + Duration::hours(SESSION_ABSOLUTE_LIFETIME_HOURS)
    }

    /// Whether the session still admits a request at `now`: before
    /// both its idle expiry and its absolute one. Checked as well as
    /// capped at renewal, so a row whose idle expiry reaches past the
    /// cap (a copy edited by hand, a cap shortened by an upgrade) is
    /// refused all the same.
    fn is_live(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at && now < self.absolute_expires_at()
    }
}

/// The key a session is stored under, in SQLite and in the cache: the
/// SHA-256 of the cookie value, in lowercase hex. The cookie keeps the
/// raw value and every lookup hashes what it presents, so a read of the
/// database (a backup, a copied file) yields no cookie anyone can replay.
///
/// No salt and no secret key: the cookie value is a random UUIDv4, 122
/// bits nobody can enumerate, so the hash cannot be inverted by
/// guessing. Nor does the lookup need a constant-time comparison: the
/// map and the SQLite primary key compare hashes, and a caller who times
/// how far a presented hash matches a stored one learns nothing about
/// any cookie, since choosing a hash's bytes means inverting SHA-256.
fn storage_key(session_id: &str) -> String {
    use std::fmt::Write;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, session_id.as_bytes());
    digest
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// What a session opened by [`SessionStore::open_for`] does to the
/// sessions its user already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaces {
    /// Nothing: a login beside the others.
    Nothing,
    /// Ends every one of them: a password change.
    EverySessionOfTheUser,
}

/// Session store backed by SQLite with an in-memory cache for fast lookups.
///
/// Both are keyed by [`storage_key`], never by the cookie value: the
/// public methods take the cookie value and hash it on the way in.
///
/// # Consistency model
///
/// **Source of truth:** SQLite (`sessions` table). The in-memory
/// `HashMap` is a cache rebuilt on startup from `load_all_sessions`.
///
/// **Writes:** `set()` mutates the cache synchronously (under the
/// mutex) and spawns a blocking task to persist to SQLite. The HTTP
/// response is returned as soon as the cache is updated; SQLite catches
/// up asynchronously. A crash between the two writes can forget a
/// session that the client has already received a cookie for - the
/// next request will be unauthenticated and the user re-logs in. An
/// accepted trade-off for login latency vs durability on a crash.
/// A session opened for a user ([`SessionStore::open_for`], a login and a
/// password change) is the exception: its row commits with the account it
/// was read from, before the cache or the client hears of it.
///
/// **Deletes:** `remove()` and `remove_all_for_user()` delete from
/// SQLite first, await it, then drop the cache entries and count a
/// revocation. A lookup that missed the cache and read a row before the
/// delete sees the count move and looks again, so a revoked session
/// cannot be put back into the cache by a read that raced its
/// revocation. A failed SQLite delete in `remove()` (a sign-out) leaves
/// the row until its expiry, after which the GC
/// ([`SessionStore::spawn_gc`]) removes it; `remove_all_for_user()`
/// returns the failure instead, since a revocation that did not happen
/// must not be reported as done.
///
/// **Worker mode:** The supervisor owns the only `SessionStore`. Workers
/// never read/write sessions; authentication happens in the supervisor
/// and upstream requests carry no session state. See Epic 2 notes.
#[derive(Clone)]
pub struct SessionStore {
    pub(crate) sessions: Arc<Mutex<HashMap<String, Session>>>,
    /// How many revocations have run, read and moved only under the
    /// `sessions` lock. A database fallback admits what it read only if
    /// the count has not moved since its cache miss.
    revocations: Arc<AtomicU64>,
    db: Arc<Mutex<ConfigStore>>,
    /// Tracker for the fire-and-forget SQLite writes (`delete_session`,
    /// `update_session_expiry`, `cleanup_expired_sessions`). Defaults
    /// to a standalone tracker so tests and callers that don't care
    /// about drain still work; the supervisor wires its shared tracker
    /// via `with_task_tracker` so shutdown can wait on pending writes.
    task_tracker: tokio_util::task::TaskTracker,
}

impl SessionStore {
    /// Create a new session store backed by the given ConfigStore.
    /// Loads existing non-expired sessions from the database into memory.
    pub async fn new(db: Arc<Mutex<ConfigStore>>) -> Self {
        let mut cache = HashMap::new();

        // Load persisted sessions from SQLite
        {
            let store = db.lock().await;
            // A read failure here fails closed: every restored session
            // is treated as owing a password change, which the next
            // login or the change itself clears.
            let must_change: Option<std::collections::HashSet<String>> =
                store.list_users().ok().map(|users| {
                    users
                        .into_iter()
                        .filter(|u| u.must_change_password)
                        .map(|u| u.id)
                        .collect()
                });
            match store.load_all_sessions() {
                Ok(rows) => {
                    let now = Utc::now();
                    for (key, user_id, username, role, created_at, expires_at) in rows {
                        let must_change_password = must_change
                            .as_ref()
                            .is_none_or(|ids| ids.contains(&user_id));
                        let session = Session {
                            user_id,
                            username,
                            role,
                            created_at,
                            expires_at,
                            must_change_password,
                        };
                        if session.is_live(now) {
                            cache.insert(key, session);
                        }
                    }
                    if !cache.is_empty() {
                        tracing::info!(count = cache.len(), "restored sessions from database");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to load sessions from database, starting fresh");
                }
            }
        }

        Self {
            sessions: Arc::new(Mutex::new(cache)),
            revocations: Arc::new(AtomicU64::new(0)),
            db,
            task_tracker: tokio_util::task::TaskTracker::new(),
        }
    }

    /// Swap in the supervisor's shared task tracker so background
    /// session-store writes are drained on shutdown instead of being
    /// dropped mid-write.
    pub fn with_task_tracker(mut self, tracker: tokio_util::task::TaskTracker) -> Self {
        self.task_tracker = tracker;
        self
    }

    /// Store the user `authenticate` answers and open a session for it:
    /// its cookie value, the session and that user.
    ///
    /// `authenticate` runs on `store`, the database this session store
    /// was built on, and reads the account; the account and the session
    /// row are then written in one savepoint, under the guard it was
    /// read under. So the session carries the role the account has when
    /// it is written, and neither write is kept without the other. The
    /// password hashing `authenticate` does stays out of the savepoint,
    /// whose snapshot another process's write would otherwise outdate.
    ///
    /// The cache takes the session only if no revocation ran meanwhile.
    /// One that did may have deleted the row just written (the account
    /// was demoted or disabled right after); the next lookup asks the
    /// database, which knows.
    ///
    /// # Errors
    ///
    /// What `authenticate` refuses, or the database error of a write.
    pub async fn open_for<F>(
        &self,
        store: &Arc<Mutex<ConfigStore>>,
        replaces: Replaces,
        authenticate: F,
    ) -> Result<(String, Session, User), ApiError>
    where
        F: FnOnce(&ConfigStore) -> Result<User, ApiError> + Send + 'static,
    {
        let session_id = Uuid::new_v4().to_string();
        let key = storage_key(&session_id);
        let revocations_before = {
            let _sessions = self.sessions.lock().await;
            self.revocations.load(Ordering::Relaxed)
        };
        let stored_key = key.clone();
        let (session, user) = crate::db::db_blocking(store, move |store| {
            let user = authenticate(store)?;
            let now = Utc::now();
            let session = Session {
                user_id: user.id.clone(),
                username: user.username.clone(),
                role: user.role,
                created_at: now,
                expires_at: now + Duration::minutes(SESSION_TIMEOUT_MINUTES),
                must_change_password: user.must_change_password,
            };
            store.in_savepoint(|store| {
                store.update_user(&user)?;
                if replaces == Replaces::EverySessionOfTheUser {
                    store.delete_all_sessions_for_user(&user.id)?;
                }
                store.save_session(
                    &stored_key,
                    &session.user_id,
                    &session.username,
                    session.role,
                    &session.created_at,
                    &session.expires_at,
                )
            })?;
            Ok::<_, ApiError>((session, user))
        })
        .await?;
        self.admit(key, session.clone(), replaces, revocations_before)
            .await;
        Ok((session_id, session, user))
    }

    /// Bring the cache up to a session [`SessionStore::open_for`] just
    /// committed under `key`.
    async fn admit(
        &self,
        key: String,
        session: Session,
        replaces: Replaces,
        revocations_before: u64,
    ) {
        let mut sessions = self.sessions.lock().await;
        let revoked_meanwhile = self.revocations.load(Ordering::Relaxed) != revocations_before;
        if replaces == Replaces::EverySessionOfTheUser {
            self.revocations.fetch_add(1, Ordering::Relaxed);
            sessions.retain(|_key, kept| kept.user_id != session.user_id);
        }
        if !revoked_meanwhile {
            sessions.insert(key, session);
        }
    }

    /// Create a new session and return the session ID.
    pub async fn create(&self, user_id: String, username: String, role: Role) -> String {
        self.create_session(user_id, username, role, false).await
    }

    /// Create a session for an account that must change its password
    /// first: the authorize layer admits nothing else on it.
    pub async fn create_requiring_password_change(
        &self,
        user_id: String,
        username: String,
        role: Role,
    ) -> String {
        self.create_session(user_id, username, role, true).await
    }

    async fn create_session(
        &self,
        user_id: String,
        username: String,
        role: Role,
        must_change_password: bool,
    ) -> String {
        let session_id = Uuid::new_v4().to_string();
        let key = storage_key(&session_id);
        let now = Utc::now();
        let session = Session {
            user_id: user_id.clone(),
            username: username.clone(),
            role,
            created_at: now,
            expires_at: now + Duration::minutes(SESSION_TIMEOUT_MINUTES),
            must_change_password,
        };

        // Persist to SQLite (blocking pool: a contended WAL must not
        // stall the reactor, audit H-3 / backlog #31)
        {
            let key = key.clone();
            let uid = user_id.clone();
            let uname = username.clone();
            let created_at = session.created_at;
            let expires_at = session.expires_at;
            let persisted = crate::db::db_blocking(&self.db, move |store| {
                store.save_session(&key, &uid, &uname, role, &created_at, &expires_at)
            })
            .await;
            if let Err(e) = persisted {
                tracing::warn!(error = %e, "failed to persist session to database");
            }
        }

        // Insert into memory cache
        self.sessions.lock().await.insert(key, session);
        session_id
    }

    /// The session behind the cookie value `session_id`, or `None` if
    /// it expired or does not exist.
    pub async fn get(&self, session_id: &str) -> Option<Session> {
        self.get_by_key(&storage_key(session_id)).await
    }

    /// The session stored under `key`, from the cache or else from the
    /// database, which then fills the cache.
    async fn get_by_key(&self, key: &str) -> Option<Session> {
        loop {
            let revocations_at_miss = {
                let mut sessions = self.sessions.lock().await;
                if let Some(session) = sessions.get(key) {
                    if session.is_live(Utc::now()) {
                        return Some(session.clone());
                    }
                    // Expired - remove from cache and DB
                    sessions.remove(key);
                    let db = self.db.clone();
                    let key = key.to_string();
                    self.task_tracker.spawn(async move {
                        let _ =
                            crate::db::db_blocking(&db, move |store| store.delete_session(&key))
                                .await;
                    });
                    return None;
                }
                self.revocations.load(Ordering::Relaxed)
            };

            let session = self.load_from_database(key).await;

            let mut sessions = self.sessions.lock().await;
            if session.is_some() && self.revocations.load(Ordering::Relaxed) != revocations_at_miss
            {
                // A revocation ran while the row was read, so the row
                // may be one it has since deleted. Look again: the
                // database now answers after that delete.
                continue;
            }
            if let Some(ref s) = session {
                sessions.insert(key.to_string(), s.clone());
            }
            return session;
        }
    }

    /// The live session stored under `key` in the database (blocking
    /// pool; a DB error or join failure reads as "no session").
    async fn load_from_database(&self, key: &str) -> Option<Session> {
        let stored_key = key.to_string();
        crate::db::db_blocking(&self.db, move |store| {
            Ok::<_, ApiError>(match store.get_session(&stored_key) {
                Ok(Some((user_id, username, role, created_at, expires_at))) => {
                    // Fails closed like the startup load.
                    let must_change_password = store
                        .get_user(&user_id)
                        .ok()
                        .flatten()
                        .is_none_or(|u| u.must_change_password);
                    let session = Session {
                        user_id,
                        username,
                        role,
                        created_at,
                        expires_at,
                        must_change_password,
                    };
                    if session.is_live(Utc::now()) {
                        Some(session)
                    } else {
                        let _ = store.delete_session(&stored_key);
                        None
                    }
                }
                _ => None,
            })
        })
        .await
        .ok()
        .flatten()
    }

    /// Remove the session behind the cookie value `session_id`.
    pub async fn remove(&self, session_id: &str) {
        let key = storage_key(session_id);
        let stored_key = key.clone();
        let _ =
            crate::db::db_blocking(&self.db, move |store| store.delete_session(&stored_key)).await;
        let mut sessions = self.sessions.lock().await;
        self.revocations.fetch_add(1, Ordering::Relaxed);
        sessions.remove(&key);
    }

    /// Renew the expiry of the session behind the cookie value
    /// `session_id` (sliding window), never past its absolute expiry.
    pub async fn renew(&self, session_id: &str) {
        self.renew_by_key(storage_key(session_id)).await;
    }

    /// [`SessionStore::renew`] for the session stored under `key`.
    async fn renew_by_key(&self, key: String) {
        let idle_expiry = Utc::now() + Duration::minutes(SESSION_TIMEOUT_MINUTES);
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&key) {
            let new_expiry = idle_expiry.min(session.absolute_expires_at());
            session.expires_at = new_expiry;

            let db = self.db.clone();
            self.task_tracker.spawn(async move {
                let _ = crate::db::db_blocking(&db, move |store| {
                    store.update_session_expiry(&key, &new_expiry)
                })
                .await;
            });
        }
    }

    /// The expiry of the session behind the cookie value `session_id`.
    pub async fn expires_at(&self, session_id: &str) -> Option<DateTime<Utc>> {
        self.sessions
            .lock()
            .await
            .get(&storage_key(session_id))
            .map(|s| s.expires_at)
    }

    /// Remove every session belonging to a user, including the
    /// currently-active one: a password change (so a stolen cookie
    /// cannot survive a rotation, v1.5.0 audit finding LOW-13), a role
    /// change, a disable, a delete. A password change does the same
    /// inside [`SessionStore::open_for`], with the session it opens.
    ///
    /// The database delete is awaited before the cache is touched (see
    /// the consistency model above), so once this returns `Ok` no
    /// lookup, one already in flight included, can bring a removed
    /// session back with the role it had.
    ///
    /// # Errors
    ///
    /// The database delete failed. The cache entries are dropped all
    /// the same, but the rows remain, and a lookup that misses the cache
    /// reads one back with the role it had: the caller must fail the
    /// operation that required the revocation rather than report it
    /// done.
    pub async fn remove_all_for_user(&self, user_id: &str) -> Result<(), ApiError> {
        let uid = user_id.to_string();
        let deleted = crate::db::db_blocking(&self.db, move |store| {
            store.delete_all_sessions_for_user(&uid)
        })
        .await;
        let mut sessions = self.sessions.lock().await;
        self.revocations.fetch_add(1, Ordering::Relaxed);
        sessions.retain(|_key, session| session.user_id != user_id);
        deleted
    }

    /// Remove all expired sessions from memory and database, and return
    /// how many the cache held.
    ///
    /// The table is swept on every call, not only when the cache dropped
    /// something: a row the cache never held (expired before the
    /// restart that would have restored it, or stored under its raw id
    /// before the ids were hashed) is otherwise never removed.
    pub async fn purge_expired(&self) -> usize {
        let now = Utc::now();
        let mut sessions = self.sessions.lock().await;
        let before = sessions.len();
        sessions.retain(|_, s| s.is_live(now));
        let purged = before - sessions.len();

        let db = self.db.clone();
        self.task_tracker.spawn(async move {
            let _ = crate::db::db_blocking(&db, |store| store.cleanup_expired_sessions()).await;
        });

        purged
    }

    /// Spawn a background task on `tracker` that purges expired sessions
    /// at a fixed interval, until the process's shutdown begins
    /// ([`crate::shutdown`]). The tracker is named here, as for the
    /// other periodic tasks, so the drain that waits on it does not
    /// depend on [`SessionStore::with_task_tracker`] having run first.
    pub fn spawn_gc(
        &self,
        tracker: &tokio_util::task::TaskTracker,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let store = self.clone();
        tracker.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            while crate::shutdown::tick(&mut ticker).await {
                let purged = store.purge_expired().await;
                if purged > 0 {
                    tracing::debug!(purged, "session GC: removed expired sessions");
                }
            }
        })
    }
}

/// The value of the session cookie ([`SESSION_COOKIE_NAME`]) among
/// `headers`, if the request carries one.
///
/// Every `Cookie` field is read, since an HTTP/2 client may send each
/// cookie in a field of its own, and each pair is read from its bytes:
/// a cookie holding bytes outside visible ASCII, which another host of
/// the site can set on the parent domain, is skipped on its own rather
/// than hiding the whole line.
pub fn session_cookie_value(headers: &http::HeaderMap) -> Option<String> {
    let name = SESSION_COOKIE_NAME.as_bytes();
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .flat_map(|field| field.as_bytes().split(|&byte| byte == b';'))
        .find_map(|pair| {
            let value = pair.trim_ascii().strip_prefix(name)?.strip_prefix(b"=")?;
            std::str::from_utf8(value).ok().map(str::to_string)
        })
}

/// Build a Set-Cookie header value for the session.
pub fn session_cookie(session_id: &str) -> String {
    format!("{SESSION_COOKIE_NAME}={session_id}; HttpOnly; Secure; SameSite=Strict; Path=/")
}

/// Build a Set-Cookie header to clear the session.
pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
}

/// A Set-Cookie header that expires `lorica_session`, the cookie 1.11.0
/// and earlier set on `Path=/api`. A browser that still holds it sends it
/// on every API call beside [`SESSION_COOKIE_NAME`] until it is expired,
/// which login and logout do. A cookie is expired only by one with the
/// same name, path and (absent) domain.
pub fn clear_pre_1_11_1_session_cookie() -> &'static str {
    "lorica_session=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0"
}

/// The header a client sets on a request no user action caused: a
/// poll, a refresh on a timer. The session is checked as usual and not
/// renewed, so an idle dashboard tab lets its session expire on time.
pub const BACKGROUND_REQUEST_HEADER: &str = "x-lorica-background";

/// Whether `req` carries [`BACKGROUND_REQUEST_HEADER`] set to `1`.
fn is_background_request(req: &Request) -> bool {
    req.headers()
        .get(BACKGROUND_REQUEST_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1")
}

/// Axum middleware that requires a valid session.
pub async fn require_auth(req: Request, next: Next) -> Result<Response, ApiError> {
    let session_store = req
        .extensions()
        .get::<SessionStore>()
        .cloned()
        .ok_or_else(|| ApiError::Internal("session store not configured".into()))?;

    let session_id = session_cookie_value(req.headers())
        .ok_or_else(|| ApiError::Unauthorized("missing session cookie".into()))?;

    // Hashed once for the lookup and the renewal both.
    let key = storage_key(&session_id);
    let session = session_store
        .get_by_key(&key)
        .await
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired session".into()))?;

    // Sliding window: a request the user made renews the session. One
    // the dashboard made on its own (a poll) does not, or a tab left
    // open would keep its session alive forever (backlog #96).
    if !is_background_request(&req) {
        session_store.renew_by_key(key).await;
    }

    let mut req = req;
    req.extensions_mut().insert(session);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_store() -> SessionStore {
        let db = ConfigStore::open_in_memory().expect("test setup");
        SessionStore::new(Arc::new(Mutex::new(db))).await
    }

    #[tokio::test]
    async fn test_session_store_create_and_get() {
        let store = test_store().await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let session = store.get(&sid).await.expect("test setup");
        assert_eq!(session.user_id, "user-1");
        assert_eq!(session.username, "admin");
    }

    #[tokio::test]
    async fn test_session_store_get_nonexistent() {
        let store = test_store().await;
        assert!(store.get("nonexistent").await.is_none());
    }

    #[tokio::test]
    async fn test_session_store_remove() {
        let store = test_store().await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        store.remove(&sid).await;
        // Allow spawned DB task to complete
        tokio::task::yield_now().await;
        assert!(store.get(&sid).await.is_none());
    }

    /// A lookup that read a session from the database just before its
    /// account's sessions were revoked must not put it back into the
    /// cache afterwards, with the role it had. Driven step by step on
    /// the single-threaded test runtime: the test holds the database
    /// lock so the lookup queues on it first and the revocation second.
    #[tokio::test]
    async fn a_session_read_while_it_is_revoked_does_not_come_back() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let store = SessionStore::new(db.clone()).await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        // Out of the cache, so the lookup goes to the database.
        store.sessions.lock().await.remove(&storage_key(&sid));

        let held = db.lock().await;
        let lookup = tokio::spawn({
            let store = store.clone();
            let sid = sid.clone();
            async move { store.get(&sid).await }
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let revocation = tokio::spawn({
            let store = store.clone();
            async move { store.remove_all_for_user("user-1").await.expect("revokes") }
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        drop(held);
        lookup.await.expect("lookup");
        revocation.await.expect("revocation");

        assert!(
            store.sessions.lock().await.is_empty(),
            "the revoked session is back in the cache"
        );
        assert!(store.get(&sid).await.is_none());
    }

    /// A revocation that ran between the write of a new session's row and
    /// its entry in the cache has deleted that row: the cache must not
    /// keep the session alive on its own.
    #[tokio::test]
    async fn a_session_revoked_while_it_is_opened_is_not_cached() {
        for replaces in [Replaces::Nothing, Replaces::EverySessionOfTheUser] {
            let store = test_store().await;
            let revocations_before = store.revocations.load(Ordering::Relaxed);
            let sid = store
                .create("user-1".into(), "admin".into(), Role::SuperAdmin)
                .await;
            let session = store.get(&sid).await.expect("just opened");
            store.remove_all_for_user("user-1").await.expect("revokes");

            store
                .admit(storage_key(&sid), session, replaces, revocations_before)
                .await;
            assert!(store.get(&sid).await.is_none(), "{replaces:?}");
        }
    }

    #[tokio::test]
    async fn a_revocation_the_database_refused_is_reported_not_claimed() {
        let dir = tempfile::tempdir().expect("test setup: dir");
        let path = dir.path().join("lorica.db");
        let db = Arc::new(Mutex::new(
            ConfigStore::open(&path, None).expect("test setup: store"),
        ));
        let store = SessionStore::new(db).await;
        store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        rusqlite::Connection::open(&path)
            .and_then(|conn| conn.execute_batch("DROP TABLE sessions"))
            .expect("test setup: the delete has nowhere to land");

        assert!(store.remove_all_for_user("user-1").await.is_err());
        assert!(
            store.sessions.lock().await.is_empty(),
            "the cache is dropped all the same"
        );
    }

    #[tokio::test]
    async fn test_session_store_expires_at() {
        let store = test_store().await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let expires = store.expires_at(&sid).await;
        assert!(expires.is_some());
        assert!(expires.expect("test setup") > Utc::now());
    }

    #[tokio::test]
    async fn test_session_store_expires_at_nonexistent() {
        let store = test_store().await;
        assert!(store.expires_at("nope").await.is_none());
    }

    #[tokio::test]
    async fn test_session_store_expired_session_returns_none() {
        let store = test_store().await;
        let sid = Uuid::new_v4().to_string();
        let expired = Session {
            user_id: "user-1".into(),
            username: "admin".into(),
            role: Role::SuperAdmin,
            created_at: Utc::now() - Duration::minutes(60),
            expires_at: Utc::now() - Duration::minutes(1),
            must_change_password: false,
        };
        store
            .sessions
            .lock()
            .await
            .insert(storage_key(&sid), expired);
        assert!(store.get(&sid).await.is_none());
        // Verify the expired session was removed from the map
        assert!(store
            .sessions
            .lock()
            .await
            .get(&storage_key(&sid))
            .is_none());
    }

    #[tokio::test]
    async fn test_purge_expired_removes_stale_sessions() {
        let store = test_store().await;

        // Insert a valid session
        let valid_sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;

        // Insert an expired session
        let expired_sid = Uuid::new_v4().to_string();
        let expired = Session {
            user_id: "user-2".into(),
            username: "old".into(),
            role: Role::SuperAdmin,
            created_at: Utc::now() - Duration::minutes(60),
            expires_at: Utc::now() - Duration::minutes(1),
            must_change_password: false,
        };
        store
            .sessions
            .lock()
            .await
            .insert(storage_key(&expired_sid), expired);

        let purged = store.purge_expired().await;
        assert_eq!(purged, 1);

        // Valid session still exists
        assert!(store.get(&valid_sid).await.is_some());
        // Expired session gone
        assert!(store
            .sessions
            .lock()
            .await
            .get(&storage_key(&expired_sid))
            .is_none());
    }

    #[tokio::test]
    async fn test_purge_expired_returns_zero_when_none_expired() {
        let store = test_store().await;
        store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        assert_eq!(store.purge_expired().await, 0);
    }

    #[tokio::test]
    async fn test_session_persisted_to_db() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let store = SessionStore::new(db.clone()).await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;

        // Verify session exists in database, under its hash
        let db_lock = db.lock().await;
        let row = db_lock.get_session(&storage_key(&sid)).expect("test setup");
        assert!(row.is_some());
        let (user_id, _username, _role, _created, _expires) = row.expect("test setup");
        assert_eq!(user_id, "user-1");
    }

    #[test]
    fn the_storage_key_is_the_sha256_of_the_cookie_value_in_hex() {
        // FIPS 180-2 test vector for "abc".
        assert_eq!(
            storage_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn the_database_holds_the_hash_of_the_cookie_never_the_cookie() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let store = SessionStore::new(db.clone()).await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;

        let rows = db.lock().await.load_all_sessions().expect("rows");
        let stored: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
        assert_eq!(stored, vec![storage_key(&sid).as_str()]);
        assert!(
            rows.iter().all(|row| !row.0.contains(&sid)),
            "the cookie value is in the database"
        );
        assert!(db.lock().await.get_session(&sid).expect("lookup").is_none());
        assert!(
            !store.sessions.lock().await.contains_key(&sid),
            "the cache is keyed by the cookie value"
        );
    }

    #[tokio::test]
    async fn a_stolen_database_row_cannot_be_replayed_as_a_cookie() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let sid = SessionStore::new(db.clone())
            .await
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let stolen: String = db.lock().await.load_all_sessions().expect("rows")[0]
            .0
            .clone();

        // A restart, so the lookup goes through what the database holds.
        let store = SessionStore::new(db.clone()).await;
        let router = axum::Router::new()
            .route("/api/v1/routes", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_auth));
        let call = |cookie_value: &str| {
            let mut req = Request::builder()
                .uri("/api/v1/routes")
                .header(
                    http::header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={cookie_value}"),
                )
                .body(axum::body::Body::empty())
                .expect("request");
            req.extensions_mut().insert(store.clone());
            req
        };

        use tower::ServiceExt;
        let replayed = router.clone().oneshot(call(&stolen)).await.expect("answer");
        assert_eq!(replayed.status(), http::StatusCode::UNAUTHORIZED);
        let genuine = router.oneshot(call(&sid)).await.expect("answer");
        assert_eq!(genuine.status(), http::StatusCode::OK);
    }

    /// `store`'s session behind `sid`, made to have logged in `age` ago
    /// and to have its idle expiry still 20 minutes ahead.
    async fn backdate(store: &SessionStore, sid: &str, age: Duration) {
        let now = Utc::now();
        let mut sessions = store.sessions.lock().await;
        let session = sessions.get_mut(&storage_key(sid)).expect("live");
        session.created_at = now - age;
        session.expires_at = now + Duration::minutes(20);
    }

    #[tokio::test]
    async fn an_active_session_past_its_absolute_lifetime_is_refused() {
        let store = test_store().await;
        let lifetime = Duration::hours(SESSION_ABSOLUTE_LIFETIME_HOURS);
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;

        backdate(&store, &sid, lifetime - Duration::minutes(1)).await;
        assert!(store.get(&sid).await.is_some(), "still inside the cap");

        backdate(&store, &sid, lifetime + Duration::minutes(1)).await;
        let router = axum::Router::new()
            .route("/api/v1/routes", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_auth));
        let mut req = Request::builder()
            .uri("/api/v1/routes")
            .header(http::header::COOKIE, format!("{SESSION_COOKIE_NAME}={sid}"))
            .body(axum::body::Body::empty())
            .expect("request");
        req.extensions_mut().insert(store.clone());
        use tower::ServiceExt;
        let resp = router.oneshot(req).await.expect("answer");
        assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_stored_session_past_its_absolute_lifetime_is_refused_after_a_restart() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let now = Utc::now();
        let logged_in =
            now - Duration::hours(SESSION_ABSOLUTE_LIFETIME_HOURS) - Duration::minutes(1);
        let idle_expiry = now + Duration::minutes(20);
        let save = |cookie: &str| {
            let db = db.clone();
            let key = storage_key(cookie);
            async move {
                db.lock()
                    .await
                    .save_session(
                        &key,
                        "user-1",
                        "admin",
                        Role::SuperAdmin,
                        &logged_in,
                        &idle_expiry,
                    )
                    .expect("test setup");
            }
        };

        // Restored at startup.
        save("restored").await;
        let store = SessionStore::new(db.clone()).await;
        assert!(
            store.sessions.lock().await.is_empty(),
            "restored past its cap"
        );
        assert!(store.get("restored").await.is_none());

        // Read through the database fallback, the cache never holding it.
        save("fallback").await;
        assert!(store.get("fallback").await.is_none());
        assert!(store.sessions.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_renewal_never_moves_the_expiry_past_the_absolute_lifetime() {
        let store = test_store().await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let lifetime = Duration::hours(SESSION_ABSOLUTE_LIFETIME_HOURS);
        backdate(&store, &sid, lifetime - Duration::minutes(5)).await;
        store.renew(&sid).await;
        let session = store.get(&sid).await.expect("still inside the cap");
        assert_eq!(session.expires_at, session.absolute_expires_at());

        // A fresh session renews the full idle window, well inside it.
        let fresh = store
            .create("user-2".into(), "other".into(), Role::Viewer)
            .await;
        store.renew(&fresh).await;
        let session = store.get(&fresh).await.expect("live");
        assert!(session.expires_at < session.absolute_expires_at());
    }

    #[tokio::test]
    async fn a_session_stored_before_the_hashing_opens_nothing_and_goes_with_its_expiry() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let now = Utc::now();
        // Rows a 1.11.0 node left behind: keyed by the raw id its cookie
        // carried, one still inside its idle window, one already past it.
        let live_raw = Uuid::new_v4().to_string();
        let expired_raw = Uuid::new_v4().to_string();
        {
            let store = db.lock().await;
            store
                .save_session(
                    &live_raw,
                    "user-1",
                    "admin",
                    Role::SuperAdmin,
                    &now,
                    &(now + Duration::minutes(30)),
                )
                .expect("test setup");
            store
                .save_session(
                    &expired_raw,
                    "user-1",
                    "admin",
                    Role::SuperAdmin,
                    &(now - Duration::hours(1)),
                    &(now - Duration::minutes(1)),
                )
                .expect("test setup");
        }

        // The upgraded node restores them without complaint...
        let tracker = tokio_util::task::TaskTracker::new();
        let store = SessionStore::new(db.clone())
            .await
            .with_task_tracker(tracker.clone());

        // ...and the cookie that used to open the live one opens nothing.
        let router = axum::Router::new()
            .route("/api/v1/routes", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_auth));
        let mut req = Request::builder()
            .uri("/api/v1/routes")
            .header(
                http::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={live_raw}"),
            )
            .body(axum::body::Body::empty())
            .expect("request");
        req.extensions_mut().insert(store.clone());
        use tower::ServiceExt;
        let resp = router.oneshot(req).await.expect("answer");
        assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);

        // Once its idle expiry is behind it, the GC removes it, and the
        // one that had already expired, from the table.
        let past = now - Duration::seconds(1);
        db.lock()
            .await
            .update_session_expiry(&live_raw, &past)
            .expect("test setup");
        store
            .sessions
            .lock()
            .await
            .get_mut(&live_raw)
            .expect("restored under its raw id")
            .expires_at = past;
        store.purge_expired().await;
        tracker.close();
        tracker.wait().await;
        let db = db.lock().await;
        assert!(db.get_session(&live_raw).expect("lookup").is_none());
        assert!(db.get_session(&expired_raw).expect("lookup").is_none());
        assert!(db.load_all_sessions().expect("rows").is_empty());
    }

    #[tokio::test]
    async fn test_session_restored_on_startup() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));

        // Create a session with the first store instance
        let store1 = SessionStore::new(db.clone()).await;
        let sid = store1
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        drop(store1);

        // Create a new store instance (simulates restart)
        let store2 = SessionStore::new(db.clone()).await;
        let session = store2.get(&sid).await;
        assert!(session.is_some());
        assert_eq!(session.expect("test setup").user_id, "user-1");
    }

    #[tokio::test]
    async fn a_restored_session_carries_the_accounts_password_change_flag() {
        let db = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup"),
        ));
        let owes_change = lorica_config::models::User {
            id: "user-1".into(),
            username: "admin".into(),
            password_hash: String::new(),
            role: Role::SuperAdmin,
            must_change_password: true,
            created_at: Utc::now(),
            last_login_at: None,
            disabled_at: None,
            created_by: None,
        };
        db.lock()
            .await
            .create_user(&owes_change)
            .expect("test setup");
        let store1 = SessionStore::new(db.clone()).await;
        let owing = store1
            .create_requiring_password_change("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let free = store1
            .create("user-2".into(), "other".into(), Role::Viewer)
            .await;
        assert!(store1.get(&owing).await.expect("live").must_change_password);
        drop(store1);

        // A restart: the flag comes back from the account, not from a
        // session column, so it cannot be lost or forged by one.
        let store2 = SessionStore::new(db.clone()).await;
        assert!(
            store2
                .get(&owing)
                .await
                .expect("restored")
                .must_change_password
        );
        assert!(
            !store2
                .get(&free)
                .await
                .expect("restored")
                .must_change_password
        );
    }

    #[tokio::test]
    async fn a_background_request_is_checked_and_does_not_renew_the_session() {
        let store = test_store().await;
        let sid = store
            .create("user-1".into(), "admin".into(), Role::SuperAdmin)
            .await;
        let near = Utc::now() + Duration::minutes(1);
        store
            .sessions
            .lock()
            .await
            .get_mut(&storage_key(&sid))
            .expect("live")
            .expires_at = near;
        let call = |background: bool| {
            let mut builder = Request::builder()
                .uri("/api/v1/cluster/status")
                .header(http::header::COOKIE, format!("{SESSION_COOKIE_NAME}={sid}"));
            if background {
                builder = builder.header(BACKGROUND_REQUEST_HEADER, "1");
            }
            let mut req = builder.body(axum::body::Body::empty()).expect("request");
            req.extensions_mut().insert(store.clone());
            req
        };
        let router = axum::Router::new()
            .route(
                "/api/v1/cluster/status",
                axum::routing::get(|| async { "ok" }),
            )
            .layer(axum::middleware::from_fn(require_auth));

        use tower::ServiceExt;
        let resp = router.clone().oneshot(call(true)).await.expect("answer");
        assert_eq!(
            resp.status(),
            http::StatusCode::OK,
            "the session is still checked"
        );
        assert_eq!(
            store.expires_at(&sid).await,
            Some(near),
            "a poll renews nothing"
        );

        let resp = router.oneshot(call(false)).await.expect("answer");
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert!(
            store.expires_at(&sid).await.expect("live") > near,
            "a user's request still renews"
        );
    }

    /// The `name=value` pair of a Set-Cookie value, and its attributes
    /// as `(lowercased name, value)`.
    fn parse_set_cookie(set_cookie: &str) -> (&str, Vec<(String, String)>) {
        let mut parts = set_cookie.split(';').map(str::trim);
        let pair = parts.next().expect("a name=value pair");
        let attributes = parts
            .map(|attribute| {
                let (name, value) = attribute.split_once('=').unwrap_or((attribute, ""));
                (name.to_ascii_lowercase(), value.to_string())
            })
            .collect();
        (pair, attributes)
    }

    /// What a browser demands of a `__Host-` cookie before it stores
    /// it (RFC 6265bis, "Cookie Name Prefixes"), and what the session
    /// needs on top.
    fn assert_host_prefixed_session_cookie(set_cookie: &str, value: &str) {
        let (pair, attributes) = parse_set_cookie(set_cookie);
        assert!(SESSION_COOKIE_NAME.starts_with("__Host-"));
        assert_eq!(pair, format!("{SESSION_COOKIE_NAME}={value}"));
        let has = |name: &str| attributes.iter().any(|(n, _)| n == name);
        let value_of = |name: &str| {
            attributes
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert!(has("secure"), "{set_cookie}");
        assert_eq!(value_of("path"), Some("/"), "{set_cookie}");
        assert!(!has("domain"), "{set_cookie}");
        assert!(has("httponly"), "{set_cookie}");
        assert_eq!(value_of("samesite"), Some("Strict"), "{set_cookie}");
    }

    #[test]
    fn the_session_cookie_meets_the_host_prefix_rules() {
        let cookie = session_cookie("abc-123");
        assert_host_prefixed_session_cookie(&cookie, "abc-123");
        assert!(!parse_set_cookie(&cookie)
            .1
            .iter()
            .any(|(name, _)| name == "max-age" || name == "expires"));
    }

    #[test]
    fn the_clearing_cookie_meets_the_same_rules_or_a_browser_ignores_it() {
        let cookie = clear_session_cookie();
        assert_host_prefixed_session_cookie(&cookie, "");
        let (_, attributes) = parse_set_cookie(&cookie);
        assert!(attributes.contains(&("max-age".to_string(), "0".to_string())));
    }

    fn cookie_headers(cookie: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            http::HeaderValue::from_str(cookie).expect("header"),
        );
        headers
    }

    #[test]
    fn the_session_cookie_value_is_read_by_its_exact_name() {
        let headers = cookie_headers(&format!(
            "other=val; {SESSION_COOKIE_NAME}=test-sid-123; x=y"
        ));
        assert_eq!(
            session_cookie_value(&headers).as_deref(),
            Some("test-sid-123")
        );

        assert!(session_cookie_value(&http::HeaderMap::new()).is_none());
        assert!(session_cookie_value(&cookie_headers("other_cookie=val")).is_none());
        // The name before the prefix, and a name that only starts with
        // the right one, are other cookies.
        assert!(session_cookie_value(&cookie_headers("lorica_session=old")).is_none());
        assert!(
            session_cookie_value(&cookie_headers(&format!("{SESSION_COOKIE_NAME}x=val"))).is_none()
        );
    }

    #[test]
    fn the_session_cookie_is_found_in_any_cookie_field_whatever_its_neighbours() {
        let session = format!("{SESSION_COOKIE_NAME}=test-sid-123");
        // An HTTP/2 client may send each cookie in a field of its own.
        let mut split = http::HeaderMap::new();
        for field in ["other=val", "lorica_session=old", session.as_str()] {
            split.append(
                http::header::COOKIE,
                http::HeaderValue::from_str(field).expect("header"),
            );
        }
        assert_eq!(
            session_cookie_value(&split).as_deref(),
            Some("test-sid-123")
        );

        // A cookie holding bytes outside visible ASCII, set by a sibling
        // host on the parent domain, does not hide the session's.
        let mut tossed = http::HeaderMap::new();
        let mut line = b"junk=caf\xc3\xa9; ".to_vec();
        line.extend_from_slice(session.as_bytes());
        tossed.insert(
            http::header::COOKIE,
            http::HeaderValue::from_bytes(&line).expect("header"),
        );
        assert_eq!(
            session_cookie_value(&tossed).as_deref(),
            Some("test-sid-123")
        );
    }

    // ------------------------------------------------------------------
    // Task tracker wiring test
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_session_store_tracker_drains_pending_writes() {
        // Regression test for QUA-5. Fire-and-forget SQLite writes
        // issued from the session store must be drained by the
        // supervisor's shared `TaskTracker` on shutdown, not dropped
        // mid-step. `get()` on an expired cache entry spawns a
        // `delete_session` write; after `tracker.close(); wait()`
        // the write must have executed.
        let tracker = tokio_util::task::TaskTracker::new();
        let store = test_store().await.with_task_tracker(tracker.clone());

        // Seed an already-expired session directly in memory (bypass
        // `create()` which sets a future expiry) so the next `get()`
        // triggers the spawn path we want to exercise.
        let sid = "expired-session".to_string();
        {
            let mut cache = store.sessions.lock().await;
            cache.insert(
                storage_key(&sid),
                Session {
                    user_id: "u1".into(),
                    username: "u1".into(),
                    role: Role::SuperAdmin,
                    created_at: Utc::now() - Duration::hours(2),
                    expires_at: Utc::now() - Duration::hours(1),
                    must_change_password: false,
                },
            );
        }
        assert!(
            store.get(&sid).await.is_none(),
            "expired lookup returns None"
        );

        // Now drain: shutdown semantics. `close()` prevents further
        // spawns, `wait()` resolves once every tracked future is done.
        tracker.close();
        let drained = tokio::time::timeout(std::time::Duration::from_secs(2), tracker.wait()).await;
        assert!(
            drained.is_ok(),
            "tracker.wait() must resolve; a leaked tokio::spawn would hang it"
        );
    }
}
