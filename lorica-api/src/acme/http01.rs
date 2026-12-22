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

//! HTTP-01 challenge provisioning: axum endpoints and the internal flow.

use axum::extract::Extension;
use axum::Json;
use serde::Deserialize;
use tracing::{info, warn};

use lorica_acme::{AcmeConfig, Http01ChallengeSolver};

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::{JsonBody, PathParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

use super::types::{default_true, AcmeProvisionResponse};

/// Solver used when the process has no challenge store
/// (`state.acme_challenge_store` is `None` - test states only; all
/// three real startup modes construct one). It fails `present` so the
/// order aborts with a clear error instead of telling the CA to
/// validate against a node serving no token (the fail-closed contract
/// Story 9.1 AC #9 introduced).
struct NoopHttp01Solver;

#[async_trait::async_trait]
impl Http01ChallengeSolver for NoopHttp01Solver {
    async fn present(
        &self,
        _identifier: &str,
        _token: String,
        _key_authorization: String,
    ) -> Result<(), lorica_acme::AcmeError> {
        Err(lorica_acme::AcmeError::Solver(
            "no HTTP-01 challenge store configured in this process".to_string(),
        ))
    }
    async fn cleanup(&self, _token: &str) {}
}

/// Request body for ACME certificate provisioning.
#[derive(Debug, Deserialize)]
pub struct AcmeProvisionRequest {
    /// Domain to provision certificate for.
    pub domain: String,
    /// Order from the Let's Encrypt staging directory. `true` when the
    /// field is omitted, a deliberate fail-safe: a script that forgets it
    /// gets an untrusted certificate rather than spending the production
    /// rate limit for the domain. The dashboard always sends it.
    #[serde(default = "default_true")]
    pub staging: bool,
    /// Contact address of the ACME account, kept on the certificate so
    /// its renewals order with it. Blank means none.
    pub contact_email: Option<String>,
}

/// POST /api/v1/acme/provision - Initiate ACME certificate provisioning.
///
/// This is a long-running operation. It creates an ACME order, responds to
/// the HTTP-01 challenge, and waits for certificate issuance.
///
/// **Requires**: port 80 reachable from the Internet for HTTP-01 challenge.
pub async fn provision_certificate(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<AcmeProvisionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Support multi-domain: "www.rwx-g.fr, rwx-g.fr" or "www.rwx-g.fr,rwx-g.fr"
    let domains: Vec<String> = body
        .domain
        .split(',')
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    if domains.is_empty() {
        return Err(ApiError::BadRequest("domain is required".into()));
    }
    let primary_domain = domains[0].clone();

    let config = AcmeConfig {
        staging: body.staging,
        contact_email: super::acme_contact(body.contact_email.as_deref(), "contact_email")?,
    };

    info!(
        domains = ?domains,
        staging = config.staging,
        directory = config.directory_url(),
        "starting ACME certificate provisioning"
    );

    let result = provision_with_acme(&state, &config, &domains, None).await;

    match result {
        Ok(cert_id) => {
            info!(domains = ?domains, cert_id = %cert_id, "ACME certificate provisioned");
            let response = AcmeProvisionResponse {
                status: "provisioned".into(),
                domain: primary_domain,
                staging: config.staging,
                message: format!(
                    "Certificate provisioned for {} domain(s) (id: {cert_id})",
                    domains.len()
                ),
            };

            let audit_ctx =
                crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
            let after = serde_json::to_value(&response).ok();
            crate::audit::record(
                &state,
                &audit_ctx,
                "acme.provision_http01",
                ("certificate", &cert_id),
                None,
                after.as_ref(),
            )
            .await;

            Ok(json_data(response))
        }
        Err(e) => {
            warn!(domains = ?domains, error = %e, "ACME provisioning failed");
            Err(e)
        }
    }
}

/// GET /api/v1/acme/challenge/{token} - Serve HTTP-01 challenge response.
///
/// This endpoint is also served on the proxy port (80) for Let's Encrypt
/// validation. The proxy must forward /.well-known/acme-challenge/* here.
pub async fn serve_challenge(
    Extension(state): Extension<AppState>,
    PathParams(token): PathParams<String>,
) -> Result<String, ApiError> {
    let challenge_store = state
        .acme_challenge_store
        .as_ref()
        .ok_or_else(|| ApiError::NotFound("ACME not initialized".into()))?;

    // The token is not echoed back: this endpoint is unauthenticated
    // and the value comes straight from the request path.
    challenge_store
        .get(&token)
        .await
        .ok_or_else(|| ApiError::NotFound("challenge token not found".into()))
}

/// Internal ACME provisioning: drives issuance via `lorica_acme::issue_http01`
/// then persists the result. Supports multi-domain SAN certificates.
///
/// When `existing_cert_id` is `Some`, the freshly issued leaf is
/// persisted in place on that row via `update_certificate` (same id,
/// route bindings untouched); when `None`, a new row is inserted with
/// a fresh UUID. The returned id is the id that now carries the leaf:
/// the existing id on renewal, the fresh UUID on first issuance.
pub(super) async fn provision_with_acme(
    state: &AppState,
    config: &AcmeConfig,
    domains: &[String],
    existing_cert_id: Option<&str>,
) -> Result<String, ApiError> {
    // Drive the pure ACME protocol via `lorica-acme`. Tokens are
    // published through the challenge store, wrapped since Story 9.5 so
    // that on a control plane they also reach every follower that could
    // answer for the hostname being validated (AC #6). On a standalone
    // node or a follower the wrapper is a passthrough, and a process
    // without a store still falls back to the no-op solver, matching
    // the pre-extraction behaviour.
    let issued = match &state.acme_challenge_store {
        Some(store) => {
            let solver = super::FleetHttp01Solver::new(
                store.clone(),
                state.cluster.clone(),
                std::sync::Arc::clone(&state.store),
            );
            lorica_acme::issue_http01(config, domains, &solver).await?
        }
        None => lorica_acme::issue_http01(config, domains, &NoopHttp01Solver).await?,
    };

    // Store certificate in database. On renewal (`existing_cert_id`
    // is `Some`) update the row in place so the id and every route
    // binding survive ; on first issuance insert a fresh row.
    let is_renewal = existing_cert_id.is_some();
    let cert_id =
        existing_cert_id.map_or_else(|| uuid::Uuid::new_v4().to_string(), ToString::to_string);
    let mut cert = super::issued_certificate(
        cert_id.clone(),
        domains,
        issued.cert_pem,
        issued.key_pem,
        "http01",
        None,
        true,
    );
    cert.acme_contact_email = config.contact_email.clone();

    let (cert, export_snapshot) = db_blocking(&state.store, move |store| {
        super::store_issued_certificate(store, &mut cert, is_renewal)?;
        let snapshot = crate::cert_export::snapshot_export_inputs(store);
        Ok::<_, ApiError>((cert, snapshot))
    })
    .await?;
    // v1.5.1 audit M-9 : disk export off-loaded to spawn_blocking
    // and dispatched AFTER the store mutex is released.
    if let Some((settings, acls)) = export_snapshot {
        crate::cert_export::export_after_release(settings, acls, cert).await;
    }
    super::after_certificate_issued(state, &cert_id).await;

    Ok(cert_id)
}
