//! Endpoints to export the running configuration as TOML and import a new
//! one (with optional dry-run diff preview).

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::Json;
use lorica_config::import::ImportData;
use lorica_config::ConfigStore;
use serde::{Deserialize, Serialize};

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::JsonBody;
use crate::middleware::auth::{Session, SessionStore};
use crate::server::AppState;

/// JSON body wrapping a TOML configuration document.
#[derive(Deserialize)]
pub struct ImportRequest {
    /// Full TOML document produced by `/config/export`.
    pub toml_content: String,
}

/// POST /api/v1/config/export - serialize the current configuration as a TOML download.
///
/// Below SuperAdmin the file carries no account: listing them is a
/// SuperAdmin's (`/api/v1/users`), and an import of a file without them
/// leaves the accounts as they are.
pub async fn export_config(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<
    (
        StatusCode,
        [(http::header::HeaderName, &'static str); 2],
        String,
    ),
    ApiError,
> {
    let with_users = session.role == lorica_config::models::Role::SuperAdmin;
    let toml_content = db_blocking(&state.store, move |store| {
        if with_users {
            lorica_config::export::export_to_toml(store)
        } else {
            lorica_config::export::export_to_toml_without_users(store)
        }
        .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // The export body carries private keys and credentials: not even a
    // hash lands in the audit row.
    crate::audit::record(
        &state,
        &audit_ctx,
        "config.export",
        ("config", ""),
        None,
        None,
    )
    .await;

    Ok((
        StatusCode::OK,
        [
            (http::header::CONTENT_TYPE, "application/toml"),
            (
                http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"lorica-config.toml\"",
            ),
        ],
        toml_content,
    ))
}

/// Maximum TOML import size: 1 MB.
const MAX_IMPORT_SIZE: usize = 1_048_576;

/// The checks of a stream write, on every stream of an import file
/// against the nodes that would bind it and the file's other streams,
/// since an import replaces the stored ones: the port check (Story 12.1
/// D-9), the local backend rule over the file's own backends and links
/// (Story 12.3 D-m, rule B), the TLS checks against the file's own
/// certificates (Story 12.4 D-k), then the fd budget check (Story 12.2
/// D-e) under the file's own `stream_listen_socket_cap`, which the
/// import writes. A stream the file carries unchanged from a stored row
/// of the same id is judged as an update of that row, so re-importing
/// an export never refuses what the node already holds. Refuses with the
/// first conflict or refusal, as a stream write does, and answers the
/// TLS and budget warnings, each budget warning once.
///
/// One function for the import and its preview, so a preview that
/// comes back clean is an import that will not be refused for a port,
/// a local backend or a budget.
fn check_imported_streams(
    store: &ConfigStore,
    role: &crate::streams::LocalRole,
    budget: &crate::streams::BudgetInputs,
    import: &ImportData,
) -> Result<Vec<String>, ApiError> {
    let streams = &import.streams;
    for stream in streams {
        if let Some(conflict) =
            crate::streams::first_port_conflict(store, role, budget.reserved, stream, streams)?
        {
            return Err(crate::streams::port_conflict_error(stream, &conflict));
        }
    }
    for stream in streams {
        let backends: Vec<lorica_config::models::Backend> = import
            .stream_backends
            .iter()
            .filter(|link| link.stream_id == stream.id)
            .filter_map(|link| import.backends.iter().find(|b| b.id == link.backend_id))
            .cloned()
            .collect();
        if let Some(conflict) = crate::streams::first_local_backend_conflict(
            store,
            role,
            budget.reserved,
            stream,
            &backends,
            streams,
        )? {
            return Err(crate::streams::local_backend_error(stream, &conflict));
        }
    }
    let cap = import.global_settings.stream_listen_socket_cap;
    let mut warnings: Vec<String> = Vec::new();
    // The TLS checks of a stream write (Story 12.4), against the file's
    // certificates, which replace the stored ones.
    for stream in streams {
        let mut candidate = stream.clone();
        warnings.extend(crate::streams::tls_checks::check_bundles(&mut candidate)?);
        warnings.extend(crate::streams::tls_checks::check_certificates(
            &candidate,
            &import.certificates,
        )?);
    }
    for stream in streams {
        let stored = store.get_stream(&stream.id)?;
        for warning in crate::streams::budget_warnings(
            store,
            role,
            budget,
            cap,
            stream,
            stored.as_ref(),
            streams,
        )? {
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
    }
    Ok(warnings)
}

/// Refuse an import holding a row the write handlers would refuse with
/// a rule that needs a parser `lorica-config` does not carry (whose
/// own rules `parse_toml` has already applied): a route's headers,
/// forward-auth address or mTLS bundle, a custom security preset
/// header, the syslog sink's endpoint or TLS material, a notification
/// channel the dispatcher could not use, a certificate whose bundle the
/// worker's loader refuses, or an ACME contact `PUT /certificates/{id}`
/// refuses. The import writes rows past those handlers, and such a row
/// would be saved, then skipped or failed at runtime. One function for
/// the import and its preview, so a preview that comes back clean is an
/// import that will not be refused for any of them.
fn check_imported_rows(import: &ImportData) -> Result<(), ApiError> {
    for route in &import.routes {
        crate::routes::crud::validate_route_with_api_parsers(
            route,
            &format!("route {} ({}) ", route.hostname, route.id),
        )?;
    }
    crate::settings::validate_security_presets(
        &import.global_settings.custom_security_presets,
        &[],
    )?;
    crate::settings::validate_syslog_sink(&import.global_settings).map_err(|e| match e {
        ApiError::BadRequest(reason) => ApiError::BadRequest(format!("global_settings: {reason}")),
        other => other,
    })?;
    for channel in &import.notification_configs {
        crate::settings::validate_notification_config(
            &channel.channel,
            &channel.config,
            &channel.alert_types,
            None,
        )
        .map_err(|e| match e {
            ApiError::BadRequest(reason) => {
                ApiError::BadRequest(format!("notification {}: {reason}", channel.id))
            }
            other => other,
        })?;
    }
    for cert in &import.certificates {
        check_imported_certificate(cert).map_err(|e| match e {
            ApiError::BadRequest(msg) => {
                ApiError::BadRequest(format!("certificate {:?}: {msg}", cert.domain))
            }
            other => other,
        })?;
    }
    Ok(())
}

/// One certificate of an import, held to what the certificate handlers
/// hold a write to.
///
/// Its cert and key, by the worker's loader, so a single bad row in a
/// bulk import cannot land in the database and poison later
/// `cert_resolver.reload(...)` batches at runtime, and a cert and key
/// from two different keypairs are refused at the boundary rather than
/// surfacing as a TLS `DecryptError` alert at handshake time. A key the
/// export redacted is left to the redaction check: the import refuses
/// it before this runs, and the preview, which does not judge redaction
/// so that an export can be previewed, judges the rest of the file.
///
/// Its ACME contact, as `PUT /certificates/{id}` takes it
/// ([`crate::acme::acme_contact`]): every renewal orders with the stored
/// value, so one that is not a single address in the form the handlers
/// store fails each of them. A contact on a certificate ACME does not
/// renew is refused as that handler refuses it.
///
/// Its issuer certificate, when it has one, only if it issued the leaf
/// (signature checked): OCSP stapling asks about the leaf with it, and
/// a file whose `cert_pem` was replaced without it would otherwise keep
/// the previous certificate's issuer.
fn check_imported_certificate(cert: &lorica_config::models::Certificate) -> Result<(), ApiError> {
    if cert.key_pem != lorica_config::export::REDACTED {
        crate::certificates::validate_certificate_bundle(&cert.cert_pem, &cert.key_pem)?;
    }
    if let Some(issuer) = cert.issuer_cert_pem.as_deref() {
        crate::cert_metadata::check_issuer_cert_pem(&cert.cert_pem, issuer)
            .map_err(ApiError::BadRequest)?;
    }
    let Some(raw) = cert.acme_contact_email.as_deref() else {
        return Ok(());
    };
    let contact = crate::acme::acme_contact(Some(raw), "acme_contact_email")?;
    if contact.as_deref() != Some(raw) {
        return Err(ApiError::BadRequest(
            "acme_contact_email must be one email address with no surrounding blanks, or \
             absent"
                .into(),
        ));
    }
    if cert.source() != lorica_config::models::CertificateSource::Acme {
        return Err(ApiError::BadRequest(
            "acme_contact_email applies to ACME certificates only".into(),
        ));
    }
    Ok(())
}

/// One stream an import created, changed or removed, as the audit row
/// a stream handler writes for the same change.
struct ImportedStreamChange {
    /// `stream.create`, `stream.update` or `stream.delete`.
    action: &'static str,
    stream_id: String,
    before: Option<serde_json::Value>,
    after: Option<serde_json::Value>,
}

/// The streams whose view an import moved, by id: present only after
/// (created), only before (removed), or on both sides with a view that
/// differs in anything but its timestamps (changed).
///
/// The timestamps are left out for the reason the import preview's
/// stream diff leaves them out: an export round trip carries them and a
/// hand edit of a file moves them, and neither changes the stream. The
/// view covers the stream's backend links too, so a change of links
/// alone is a changed stream, which is what the stream handlers'
/// `stream.update` row says of the same change.
fn imported_stream_changes(
    before: &BTreeMap<String, crate::streams::StreamResponse>,
    after: &BTreeMap<String, crate::streams::StreamResponse>,
) -> Vec<ImportedStreamChange> {
    let view = |stream: Option<&crate::streams::StreamResponse>| {
        stream.and_then(|stream| serde_json::to_value(stream).ok())
    };
    let ids: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    ids.into_iter()
        .filter_map(|id| {
            let (before, after) = (view(before.get(id)), view(after.get(id)));
            let action = match (&before, &after) {
                (None, Some(_)) => "stream.create",
                (Some(_), None) => "stream.delete",
                (Some(old), Some(new)) if !same_but_timestamps(old, new) => "stream.update",
                _ => return None,
            };
            Some(ImportedStreamChange {
                action,
                stream_id: id.clone(),
                before,
                after,
            })
        })
        .collect()
}

/// Whether two stream views are equal once both timestamps are left out.
fn same_but_timestamps(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let without = |view: &serde_json::Value| {
        let mut view = view.clone();
        if let Some(fields) = view.as_object_mut() {
            fields.remove("created_at");
            fields.remove("updated_at");
        }
        view
    };
    without(a) == without(b)
}

/// The users whose sessions an import must end: every stored user the
/// file drops, or whose role, disabled mark or password hash it
/// changes, or whom it now requires to change their password. A session
/// carries the role and the forced password change it was opened with
/// and no request reads the user row again, so without this a user the
/// import revokes keeps their access until the session expires, and one
/// it requires to change their password goes on without doing so. The
/// users handlers end sessions on the same changes.
fn users_revoked_by_import(
    before: &[lorica_config::models::User],
    after: &[lorica_config::models::User],
) -> Vec<String> {
    before
        .iter()
        .filter(|stored| {
            after
                .iter()
                .find(|user| user.id == stored.id)
                .is_none_or(|user| {
                    user.role != stored.role
                        || user.disabled_at != stored.disabled_at
                        || user.password_hash != stored.password_hash
                        || (user.must_change_password && !stored.must_change_password)
                })
        })
        .map(|stored| stored.id.clone())
        .collect()
}

/// POST /api/v1/config/import - replace what a TOML payload carries (max 1 MB), in one
/// transaction; see [`lorica_config::import::import_to_store`].
///
/// Once the transaction has committed, the sessions of every user the
/// import revoked ([`users_revoked_by_import`]) are ended, the
/// importer's own included when the file changes their account. Every
/// revocation is attempted and the audit rows are written whatever their
/// outcome, since the import has landed; a revocation that failed then
/// answers an error naming the users whose sessions survived, so the
/// operator ends them by hand (a retry of the same file revokes nobody,
/// the store already holding what it carries).
pub async fn import_config(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session_store): Extension<SessionStore>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<ImportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.toml_content.len() > MAX_IMPORT_SIZE {
        return Err(ApiError::BadRequest(format!(
            "TOML content too large: {} bytes (max {} bytes)",
            body.toml_content.len(),
            MAX_IMPORT_SIZE
        )));
    }

    let import_data = lorica_config::import::parse_toml(&body.toml_content)
        .map_err(|e| ApiError::BadRequest(format!("invalid TOML: {e}")))?;
    check_imported_rows(&import_data)?;

    let role = crate::streams::LocalRole::of(&state);
    let budget = crate::streams::BudgetInputs::of(&state);
    // What the import changed on its own initiative, such as an AD CS
    // certificate made manual because its authority is not on this
    // node (Epic 13 D14), and the nodes whose fd budget it could not
    // check. The caller learns it here or not at all.
    let (warnings, stream_changes, revoked) = db_blocking(&state.store, move |store| {
        // Before `import_to_store`, and in the same closure, so no stream
        // write lands between the check and the import, nor between
        // either view and the import.
        let mut warnings = check_imported_streams(store, &role, &budget, &import_data)?;
        let before = crate::streams::stream_views(store)?;
        let users_before = store.list_users()?;
        warnings.extend(
            lorica_config::import::import_to_store(&*store, &import_data).map_err(|e| match e {
                // A row the store's own writers refuse: the file's
                // fault, as a refusal of `parse_toml` is.
                lorica_config::ConfigError::Validation(_) => {
                    ApiError::BadRequest(format!("invalid TOML: {e}"))
                }
                other => ApiError::Internal(other.to_string()),
            })?,
        );
        let after = crate::streams::stream_views(store)?;
        let revoked = users_revoked_by_import(&users_before, &store.list_users()?);
        Ok::<_, ApiError>((warnings, imported_stream_changes(&before, &after), revoked))
    })
    .await?;
    state.notify_config_changed();
    // After the commit, never before: a refused import revokes nobody.
    let mut surviving: Vec<&str> = Vec::new();
    for user_id in &revoked {
        if let Err(e) = session_store.remove_all_for_user(user_id).await {
            tracing::error!(user_id = %user_id, error = %e, "imported user's sessions not ended");
            surviving.push(user_id);
        }
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // The import body carries private keys and credentials: not even a
    // hash lands in the audit row.
    crate::audit::record(
        &state,
        &audit_ctx,
        "config.import",
        ("config", ""),
        None,
        None,
    )
    .await;
    // A stream view carries no secret (`STREAM_WITHHELD_FIELDS` is
    // empty), so each stream the import moved gets the row a stream
    // handler would have written, payloads included (Story 12.10 D-h).
    // Routes keep the single row above (Resolved 5).
    for change in &stream_changes {
        crate::audit::record(
            &state,
            &audit_ctx,
            change.action,
            ("stream", &change.stream_id),
            change.before.as_ref(),
            change.after.as_ref(),
        )
        .await;
    }
    if !surviving.is_empty() {
        // Coded rather than `Internal`, whose message never reaches the
        // caller: the importer has to learn which accounts kept access.
        return Err(ApiError::coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sessions_not_ended",
            format!(
                "the configuration was imported, but the sessions of user(s) {} could not be \
                 ended: they keep the access they had until they expire",
                surviving.join(", ")
            ),
        ));
    }

    Ok(json_data(serde_json::json!({
        "message": "configuration imported successfully",
        "warnings": warnings,
    })))
}

/// POST /api/v1/config/import/preview - parse a TOML payload and return its diff without applying it.
pub async fn import_preview(
    Extension(state): Extension<AppState>,
    JsonBody(body): JsonBody<ImportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.toml_content.len() > MAX_IMPORT_SIZE {
        return Err(ApiError::BadRequest(format!(
            "TOML content too large: {} bytes (max {} bytes)",
            body.toml_content.len(),
            MAX_IMPORT_SIZE
        )));
    }

    let import_data = lorica_config::import::parse_toml_for_preview(&body.toml_content)
        .map_err(|e| ApiError::BadRequest(format!("invalid TOML: {e}")))?;
    check_imported_rows(&import_data)?;

    let role = crate::streams::LocalRole::of(&state);
    let budget = crate::streams::BudgetInputs::of(&state);
    let (diff, warnings) = db_blocking(&state.store, move |store| {
        // The import answers 409 on a port conflict and 422 on a budget
        // it breaks; the preview must say so too, or it reads clean for
        // a file the import refuses.
        let warnings = check_imported_streams(store, &role, &budget, &import_data)?;
        let diff = lorica_config::diff::compute_diff(&*store, &import_data)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok::<_, ApiError>((diff, warnings))
    })
    .await?;

    Ok(json_data(PreviewResponse { diff, warnings }))
}

/// What `POST /api/v1/config/import/preview` answers: the diff, and the
/// nodes whose fd budget the import could not check, which the import
/// would answer too.
#[derive(Serialize)]
struct PreviewResponse {
    #[serde(flatten)]
    diff: lorica_config::diff::ConfigDiff,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use lorica_config::models::{Role, User};

    use crate::middleware::rate_limit::RateLimiter;
    use crate::tests::{parse_data, send, setup_admin_and_login, test_state};

    /// A user of `role` with a password hash of its own.
    fn user(id: &str, role: Role) -> User {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "username": id,
            "password_hash": format!("$argon2id$hash-of-{id}"),
            "role": role,
            "must_change_password": false,
            "created_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a user")
    }

    /// An export with its `[[users]]` tables taken out.
    fn without_users(exported: &str) -> String {
        let mut kept = String::new();
        let mut in_users = false;
        for line in exported.lines() {
            if line.starts_with('[') {
                in_users = line.trim() == "[[users]]";
            }
            if !in_users {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        kept
    }

    /// `user` as a `[[users]]` table. A JSON string literal is a valid
    /// TOML basic string, so each scalar is written as its JSON form.
    fn users_table(user: &User) -> String {
        let mut table = String::from("\n[[users]]\n");
        let fields = serde_json::to_value(user).expect("serialises");
        for (key, value) in fields.as_object().expect("an object") {
            if !value.is_null() {
                table.push_str(&format!("{key} = {value}\n"));
            }
        }
        table
    }

    #[tokio::test]
    async fn an_import_ends_the_sessions_of_the_users_it_revokes_and_only_theirs() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let accounts = ["demoted", "disabled", "removed", "rehashed", "untouched"];
        {
            let store = state.store.lock().await;
            for id in accounts {
                store
                    .create_user(&user(id, Role::Operator))
                    .expect("test setup: user");
            }
        }
        let mut opened = Vec::new();
        for id in accounts {
            let sid = sessions.create(id.into(), id.into(), Role::Operator).await;
            opened.push((id, sid));
        }

        // The file this node would export, with the stored hashes in
        // place of the placeholders and the revocations applied.
        let mut users = state.store.lock().await.list_users().expect("users");
        users.retain(|u| u.id != "removed");
        for u in &mut users {
            match u.id.as_str() {
                "demoted" => u.role = Role::Viewer,
                "disabled" => u.disabled_at = Some(chrono::Utc::now()),
                "rehashed" => u.password_hash = "$argon2id$another-hash".into(),
                _ => {}
            }
        }
        let exported =
            lorica_config::export::export_to_toml(&*state.store.lock().await).expect("export");
        let mut content = without_users(&exported);
        for u in &users {
            content.push_str(&users_table(u));
        }
        let body = serde_json::json!({ "toml_content": content });
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/config/import",
            &admin,
            Some(body),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK);

        for (id, sid) in &opened {
            let alive = sessions.get(sid).await.is_some();
            assert_eq!(alive, *id == "untouched", "{id}");
        }
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/settings",
            &admin,
            None,
        )
        .await;
        assert_eq!(
            answer.status(),
            StatusCode::OK,
            "the importer's account is unchanged, so is their session"
        );
    }

    #[test]
    fn the_importers_own_account_follows_the_same_rule() {
        let admin = user("admin", Role::SuperAdmin);
        let mut demoted = admin.clone();
        demoted.role = Role::Operator;
        assert_eq!(
            super::users_revoked_by_import(std::slice::from_ref(&admin), &[demoted]),
            vec!["admin".to_string()]
        );
        assert!(super::users_revoked_by_import(
            std::slice::from_ref(&admin),
            std::slice::from_ref(&admin)
        )
        .is_empty());
    }

    /// A session carries the forced password change it was opened with:
    /// an import that now requires one ends the user's sessions, so the
    /// next sign-in carries it; one that lifts it changes no session.
    #[test]
    fn an_import_requiring_a_password_change_ends_the_users_sessions() {
        let free = user("u-1", Role::Operator);
        let mut forced = free.clone();
        forced.must_change_password = true;
        assert_eq!(
            super::users_revoked_by_import(
                std::slice::from_ref(&free),
                std::slice::from_ref(&forced)
            ),
            vec!["u-1".to_string()]
        );
        assert!(super::users_revoked_by_import(
            std::slice::from_ref(&forced),
            std::slice::from_ref(&free)
        )
        .is_empty());
    }

    /// The accounts are a SuperAdmin's to list, in an export too; the
    /// file an Operator exports imports without touching them.
    #[tokio::test]
    async fn an_operators_export_carries_no_account() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let operator = crate::tests::create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "operator-l6",
            Role::Operator,
        )
        .await;
        let export = |cookie: String| {
            let (state, sessions, limiter) = (&state, &sessions, &limiter);
            async move {
                let uri = "/api/v1/config/export";
                let answer = send(state, sessions, limiter, "POST", uri, &cookie, None).await;
                assert_eq!(answer.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
                    .await
                    .expect("body");
                String::from_utf8(bytes.to_vec()).expect("TOML text")
            }
        };
        assert!(export(admin).await.contains("operator-l6"));
        let file = export(operator).await;
        assert!(
            !file.contains("operator-l6") && !file.contains("users]]"),
            "{file}"
        );

        let store = state.store.lock().await;
        let before = store.list_users().expect("users");
        let mut data = lorica_config::import::parse_toml(&file).expect("parses");
        data.global_settings.bot_hmac_secret_hex = String::new();
        lorica_config::import::import_to_store(&store, &data).expect("imports");
        let after = store.list_users().expect("users");
        assert_eq!(format!("{after:?}"), format!("{before:?}"));
    }

    /// A revocation the session table refuses does not stop the others,
    /// nor the audit row: the import has landed, and the answer names
    /// the user whose sessions survived.
    #[tokio::test]
    async fn a_failed_revocation_is_reported_after_the_audit_row_and_the_other_revocations() {
        let (mut state, _, limiter) = test_state().await;
        let dir = tempfile::tempdir().expect("test setup: dir");
        state.log_store = Some(std::sync::Arc::new(
            crate::log_store::LogStore::open(dir.path()).expect("test setup: log store"),
        ));
        let sessions_path = dir.path().join("sessions.db");
        let sessions = crate::middleware::auth::SessionStore::new(std::sync::Arc::new(
            tokio::sync::Mutex::new(
                lorica_config::ConfigStore::open(&sessions_path, None)
                    .expect("test setup: session store"),
            ),
        ))
        .await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        state
            .store
            .lock()
            .await
            .create_user(&user("demoted", Role::Operator))
            .expect("test setup: user");
        let mut users = state.store.lock().await.list_users().expect("users");
        for u in &mut users {
            if u.id == "demoted" {
                u.role = Role::Viewer;
            }
        }
        let exported =
            lorica_config::export::export_to_toml(&*state.store.lock().await).expect("export");
        let mut content = without_users(&exported);
        for u in &users {
            content.push_str(&users_table(u));
        }
        rusqlite::Connection::open(&sessions_path)
            .and_then(|conn| conn.execute_batch("DROP TABLE sessions"))
            .expect("test setup: the revocation has nowhere to land");

        let answer = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/config/import",
            &admin,
            Some(serde_json::json!({ "toml_content": content })),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = crate::tests::body_json(answer).await;
        assert!(body.to_string().contains("demoted"), "{body}");
        let stored = state
            .store
            .lock()
            .await
            .get_user("demoted")
            .expect("read")
            .expect("kept");
        assert_eq!(stored.role, Role::Viewer, "the import landed");
        let rows = crate::automation::test_support::audit_rows_under(&state, "config.import").await;
        assert_eq!(rows.len(), 1, "the import is on the trail");
    }

    /// The preview holds each certificate of the file to what the import
    /// does, the bundle and the ACME contact alike, so a clean preview is
    /// not answered by a refused import.
    #[tokio::test]
    async fn the_preview_and_the_import_refuse_the_same_certificates() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let exported = {
            let store = state.store.lock().await;
            lorica_config::export::export_to_toml(&store).expect("export")
        };
        let file = without_tables(&exported, &["users", "certificates"]);
        let not_a_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let certificate = |is_acme: bool, contact: Option<&str>| {
            let mut table = format!(
                "\n[[certificates]]\nid = \"c-1\"\ndomain = \"app.example.com\"\n\
                 san_domains = []\nfingerprint = \"ab\"\ncert_pem = {}\nkey_pem = {}\n\
                 issuer = \"Example CA\"\nnot_before = \"2026-01-01T00:00:00Z\"\n\
                 not_after = \"2027-01-01T00:00:00Z\"\nis_acme = {is_acme}\n\
                 acme_auto_renew = {is_acme}\ncreated_at = \"2026-01-01T00:00:00Z\"\n",
                serde_json::json!(not_a_certificate),
                serde_json::json!(not_a_certificate),
            );
            if let Some(contact) = contact {
                table.push_str(&format!(
                    "acme_contact_email = {}\n",
                    serde_json::json!(contact)
                ));
            }
            serde_json::json!({ "toml_content": format!("{file}{table}") })
        };
        for body in [certificate(true, None), certificate(false, None)] {
            for uri in ["/api/v1/config/import/preview", "/api/v1/config/import"] {
                let answer = send(
                    &state,
                    &sessions,
                    &RateLimiter::new(),
                    "POST",
                    uri,
                    &admin,
                    Some(body.clone()),
                )
                .await;
                assert_eq!(
                    answer.status(),
                    StatusCode::BAD_REQUEST,
                    "{uri}: the bundle"
                );
            }
        }

        let contact = |is_acme: bool, raw: &str| {
            let cert: lorica_config::models::Certificate = serde_json::from_value(serde_json::json!({
                "id": "c-1", "domain": "app.example.com", "san_domains": [],
                "fingerprint": "ab", "cert_pem": "CERT", "key_pem": lorica_config::export::REDACTED,
                "issuer": "Example CA", "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z", "is_acme": is_acme,
                "acme_auto_renew": is_acme, "created_at": "2026-01-01T00:00:00Z",
                "acme_contact_email": raw,
            }))
            .expect("test setup: a certificate");
            super::check_imported_certificate(&cert)
        };
        contact(true, "admin@example.com").expect("one address on an ACME certificate");
        for raw in [
            "a@example.com,b@example.com",
            "admin@example.com?subject=x",
            " admin@example.com",
            "",
        ] {
            assert!(
                matches!(
                    contact(true, raw),
                    Err(crate::error::ApiError::BadRequest(_))
                ),
                "{raw:?}"
            );
        }
        assert!(
            matches!(
                contact(false, "admin@example.com"),
                Err(crate::error::ApiError::BadRequest(m)) if m.contains("ACME certificates only")
            ),
            "a contact on a certificate ACME does not renew"
        );
    }

    /// An imported issuer certificate is taken only when it is one
    /// certificate and it issued the leaf; a look-alike of the same name,
    /// none at all, or the right one with a second certificate on either
    /// side is refused.
    #[test]
    fn an_imported_issuer_must_be_one_certificate_that_issued_the_leaf() {
        use crate::tests::{test_leaf, test_root};
        let (root_pem, root) = test_root("Example Root CA");
        let (lookalike_pem, _) = test_root("Example Root CA");
        let (other_pem, _) = test_root("Test Root");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let imported = |issuer: Option<&str>| {
            let cert: lorica_config::models::Certificate =
                serde_json::from_value(serde_json::json!({
                    "id": "c-1", "domain": "web.example.com", "san_domains": [],
                    "fingerprint": "ab", "cert_pem": test_leaf(&root, &key),
                    "key_pem": lorica_config::export::REDACTED,
                    "issuer": "Example Root CA", "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z", "is_acme": false,
                    "acme_auto_renew": false, "created_at": "2026-01-01T00:00:00Z",
                    "issuer_cert_pem": issuer,
                }))
                .expect("test setup: a certificate");
            super::check_imported_certificate(&cert)
        };
        imported(None).expect("no issuer certificate");
        imported(Some(&root_pem)).expect("the root that signed the leaf");
        let root_then_other = format!("{root_pem}{other_pem}");
        let other_then_root = format!("{other_pem}{root_pem}");
        let root_then_key = format!("{root_pem}{}", key.serialize_pem());
        for refused in [
            lookalike_pem.as_str(),
            "not a certificate",
            &root_then_other,
            &other_then_root,
            &root_then_key,
        ] {
            assert!(
                matches!(
                    imported(Some(refused)),
                    Err(crate::error::ApiError::BadRequest(m)) if m.contains("issuer_cert_pem")
                ),
                "{refused}"
            );
        }
    }

    /// `value` as a TOML inline value: a JSON string literal is a valid
    /// TOML basic string and a valid quoted key, and a `null` is an
    /// absent key.
    fn toml_inline(value: &serde_json::Value) -> String {
        match value {
            serde_json::Value::Object(fields) => {
                let pairs: Vec<String> = fields
                    .iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| format!("{} = {}", serde_json::json!(k), toml_inline(v)))
                    .collect();
                format!("{{ {} }}", pairs.join(", "))
            }
            serde_json::Value::Array(items) => {
                let items: Vec<String> = items.iter().map(toml_inline).collect();
                format!("[{}]", items.join(", "))
            }
            other => other.to_string(),
        }
    }

    /// An export with every table named in `tables` taken out, nested
    /// tables included.
    fn without_tables(exported: &str, tables: &[&str]) -> String {
        let mut kept = String::new();
        let mut dropped = false;
        for line in exported.lines() {
            if line.starts_with('[') {
                let name = line.trim_matches(|c| c == '[' || c == ']');
                let table = name.split('.').next().unwrap_or(name);
                dropped = tables.contains(&table);
            }
            let top_level_key = tables
                .iter()
                .any(|table| line.starts_with(&format!("{table} = ")));
            if !dropped && !top_level_key {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        kept
    }

    /// Each route the write handlers refuse, as a patch on a valid route,
    /// in the shape both the request body and the stored row spell it.
    ///
    /// `backend` is a backend both the node and the file hold, so a
    /// sub-resource naming it is refused for the rule under test, not
    /// for a dangling reference. Bounds come from the constants the
    /// rules read, one past each.
    fn refused_route_patches(backend: &str) -> Vec<serde_json::Value> {
        use lorica_config::validation::route::{
            MIRROR_MAX_BODY_BYTES_MAX, MIRROR_TIMEOUT_MS_MAX, TRAFFIC_SPLIT_NAME_MAX,
        };
        let split = |name: String, weight: u8, backends: &[&str]| serde_json::json!({ "name": name, "weight_percent": weight, "backend_ids": backends });
        let mirror = |sample: u8, timeout_ms: u32, max_body_bytes: u32| {
            serde_json::json!({ "mirror": {
                "backend_ids": [backend], "sample_percent": sample,
                "timeout_ms": timeout_ms, "max_body_bytes": max_body_bytes,
            } })
        };
        let forward_auth = |address: &str, timeout_ms: u32| {
            serde_json::json!({ "forward_auth": {
                "address": address, "timeout_ms": timeout_ms,
                "response_headers": [], "verdict_cache_ttl_ms": 0,
            } })
        };
        let not_a_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        vec![
            serde_json::json!({ "traffic_splits": [split("a".into(), 1, &[])] }),
            serde_json::json!({ "traffic_splits": [split("a".into(), 101, &[backend])] }),
            serde_json::json!({ "traffic_splits": [
                split("a".repeat(TRAFFIC_SPLIT_NAME_MAX + 1), 1, &[backend]),
            ] }),
            serde_json::json!({ "traffic_splits": [
                split("a".into(), 51, &[backend]),
                split("b".into(), 50, &[backend]),
            ] }),
            mirror(101, 1_000, 0),
            mirror(50, MIRROR_TIMEOUT_MS_MAX + 1, 0),
            mirror(50, 0, 0),
            mirror(50, 1_000, MIRROR_MAX_BODY_BYTES_MAX + 1),
            forward_auth("ftp://auth.example.com/check", 1_000),
            forward_auth(
                "https://auth.example.com/check",
                lorica_config::validation::route::FORWARD_AUTH_TIMEOUT_MS_MAX + 1,
            ),
            serde_json::json!({ "mtls": {
                "ca_cert_pem": not_a_certificate, "required": true, "allowed_organizations": [],
            } }),
            serde_json::json!({ "proxy_headers": { "X-Tenant": "a\u{1}b" } }),
            serde_json::json!({ "cache_ttl_s": -1 }),
            serde_json::json!({ "connect_timeout_s": 0 }),
            serde_json::json!({ "waf_body_scan_max_bytes": 1 }),
            serde_json::json!({ "path_rewrite_pattern": "(" }),
            serde_json::json!({ "redirect_to": "example.com" }),
            serde_json::json!({ "security_headers": "no-such-preset" }),
            serde_json::json!({ "ip_denylist": ["not-an-address"] }),
            serde_json::json!({ "cors_allowed_origins": ["ftp://x.example.com"] }),
            serde_json::json!({ "rate_limit": { "capacity": 0, "refill_per_sec": 1, "scope": "per_ip" } }),
            serde_json::json!({ "path_rules": [{ "path": "/a", "match_type": "prefix", "cache_ttl_s": -1 }] }),
            serde_json::json!({ "path_rules": [{ "path": "/a", "match_type": "prefix", "rate_limit_rps": 1_000_001 }] }),
            serde_json::json!({ "header_rules": [{ "header_name": "X-Tenant", "match_type": "regex", "value": "(", "backend_ids": [] }] }),
            serde_json::json!({ "response_rewrite": {
                "rules": [{ "pattern": "(", "replacement": "x", "is_regex": true }],
                "max_body_bytes": 1024, "content_type_prefixes": [],
            } }),
            serde_json::json!({ "forward_auth": {
                "address": "https://auth.example.com/check", "timeout_ms": 1000,
                "response_headers": ["Not A Name"], "verdict_cache_ttl_ms": 0,
            } }),
        ]
    }

    #[tokio::test]
    async fn the_import_refuses_every_route_the_write_handlers_refuse() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let backend = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/backends",
            &admin,
            Some(serde_json::json!({ "address": "192.0.2.10:8080" })),
        )
        .await;
        assert_eq!(
            backend.status(),
            StatusCode::CREATED,
            "test setup: a backend"
        );
        let backend = parse_data(backend).await["id"]
            .as_str()
            .expect("a backend id")
            .to_string();
        let base = serde_json::json!({ "hostname": "parity.example.com" });
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(base.clone()),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::CREATED, "test setup: a route");
        let (exported, stored) = {
            let store = state.store.lock().await;
            let exported = lorica_config::export::export_to_toml(&store).expect("export");
            let route = store.list_routes().expect("routes").remove(0);
            (exported, serde_json::to_value(route).expect("serialises"))
        };
        // The users carry redacted hashes the import refuses; a file
        // without them leaves the accounts alone.
        let file_without_routes = without_tables(&exported, &["users", "routes", "route_backends"]);
        let import = |route: serde_json::Value| {
            let mut content = file_without_routes.clone();
            content.push_str("\n[[routes]]\n");
            for (key, value) in route.as_object().expect("an object") {
                if !value.is_null() {
                    content.push_str(&format!("{key} = {}\n", toml_inline(value)));
                }
            }
            serde_json::json!({ "toml_content": content })
        };

        let answer = send(
            &state,
            &sessions,
            &RateLimiter::new(),
            "POST",
            "/api/v1/config/import",
            &admin,
            Some(import(stored.clone())),
        )
        .await;
        assert_eq!(
            answer.status(),
            StatusCode::OK,
            "the route as stored imports"
        );

        for patch in refused_route_patches(&backend) {
            let mut body = base.clone();
            let mut row = stored.clone();
            for (key, value) in patch.as_object().expect("an object") {
                body[key] = value.clone();
                row[key] = value.clone();
            }
            body["hostname"] = serde_json::json!("other.example.com");
            let created = send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/routes",
                &admin,
                Some(body),
            )
            .await;
            assert!(created.status().is_client_error(), "handler: {patch}");
            // The import's own rate budget is a few calls a minute.
            let imported = send(
                &state,
                &sessions,
                &RateLimiter::new(),
                "POST",
                "/api/v1/config/import",
                &admin,
                Some(import(row)),
            )
            .await;
            assert_eq!(
                imported.status(),
                StatusCode::BAD_REQUEST,
                "import: {patch}"
            );
        }
    }

    #[tokio::test]
    async fn the_import_refuses_a_notification_channel_the_handlers_refuse() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let exported = {
            let store = state.store.lock().await;
            lorica_config::export::export_to_toml(&store).expect("export")
        };
        let file = without_tables(&exported, &["users", "notification_configs"]);
        let import = |config: &str, alert_types: &str| {
            let content = format!(
                "{file}\n[[notification_configs]]\nid = \"n1\"\nchannel = \"webhook\"\n\
                 enabled = true\nconfig = {}\nalert_types = {alert_types}\n",
                serde_json::json!(config)
            );
            serde_json::json!({ "toml_content": content })
        };
        for (uri, status) in [
            ("/api/v1/config/import/preview", StatusCode::OK),
            ("/api/v1/config/import", StatusCode::OK),
        ] {
            let answer = send(
                &state,
                &sessions,
                &RateLimiter::new(),
                "POST",
                uri,
                &admin,
                Some(import(
                    r#"{"url":"https://hooks.example.com/x"}"#,
                    r#"["*"]"#,
                )),
            )
            .await;
            assert_eq!(answer.status(), status, "{uri}: a usable channel");
        }
        for (config, alert_types) in [
            (r#"{"method":"POST"}"#, r#"["*"]"#),
            (
                r#"{"url":"https://hooks.example.com/x"}"#,
                r#"["no_such_alert"]"#,
            ),
        ] {
            for uri in ["/api/v1/config/import/preview", "/api/v1/config/import"] {
                let answer = send(
                    &state,
                    &sessions,
                    &RateLimiter::new(),
                    "POST",
                    uri,
                    &admin,
                    Some(import(config, alert_types)),
                )
                .await;
                assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{uri}: {config}");
            }
        }
    }

    /// `exported` with each `(key, value)` written in its
    /// `[global_settings]` table, and without the `[[users]]` tables.
    fn with_settings(exported: &str, settings: &serde_json::Value) -> String {
        let settings = settings.as_object().expect("an object");
        let mut file = String::new();
        let mut section = String::new();
        for line in without_tables(exported, &["users"]).lines() {
            if line.starts_with('[') {
                section = line.trim_matches(|c| c == '[' || c == ']').to_string();
            }
            let replaced = section == "global_settings"
                && settings
                    .keys()
                    .any(|key| line.starts_with(&format!("{key} = ")));
            if !replaced {
                file.push_str(line);
                file.push('\n');
            }
            if line == "[global_settings]" {
                for (key, value) in settings {
                    file.push_str(&format!("{key} = {}\n", toml_inline(value)));
                }
            }
        }
        file
    }

    #[tokio::test]
    async fn the_import_refuses_every_syslog_sink_the_settings_handler_refuses() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let exported = {
            let store = state.store.lock().await;
            lorica_config::export::export_to_toml(&store).expect("export")
        };
        let not_a_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let too_long = format!(
            "{}:514",
            "a".repeat(crate::settings::SYSLOG_ENDPOINT_MAX_LEN)
        );
        let refused = [
            serde_json::json!({ "syslog_endpoint": "collector.example.com" }),
            serde_json::json!({ "syslog_endpoint": too_long }),
            serde_json::json!({
                "syslog_endpoint": "collector.example.com:6514",
                "syslog_transport": "tcp-tls",
                "syslog_tls_ca_pem": not_a_certificate,
            }),
            serde_json::json!({
                "syslog_endpoint": "collector.example.com:6514",
                "syslog_transport": "tcp-tls",
                "syslog_tls_client_cert_pem": not_a_certificate,
            }),
        ];
        let accepted = serde_json::json!({
            "syslog_endpoint": "collector.example.com:514",
            "syslog_transport": "udp",
        });
        let import = |settings: &serde_json::Value| {
            let (state, sessions, admin) = (&state, &sessions, &admin);
            let content = with_settings(&exported, settings);
            async move {
                let mut statuses = Vec::new();
                for uri in ["/api/v1/config/import/preview", "/api/v1/config/import"] {
                    let answer = send(
                        state,
                        sessions,
                        &RateLimiter::new(),
                        "POST",
                        uri,
                        admin,
                        Some(serde_json::json!({ "toml_content": content })),
                    )
                    .await;
                    statuses.push(answer.status());
                }
                statuses
            }
        };
        assert_eq!(
            import(&accepted).await,
            [StatusCode::OK, StatusCode::OK],
            "a sink the handler accepts imports"
        );
        for settings in refused {
            let written = send(
                &state,
                &sessions,
                &RateLimiter::new(),
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(settings.clone()),
            )
            .await;
            assert_eq!(written.status(), StatusCode::BAD_REQUEST, "PUT {settings}");
            assert_eq!(
                import(&settings).await,
                [StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST],
                "import {settings}"
            );
        }
    }
}
