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

//! Automated DNS-01 challenge provisioning: endpoint and internal flow.

use axum::extract::Extension;
use axum::Json;
use serde::Deserialize;
use tracing::{info, warn};

use lorica_acme::{build_dns_challenger, AcmeConfig, DnsChallengeConfig, DnsChallenger};

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::JsonBody;
use crate::middleware::auth::Session;
use crate::server::AppState;

use super::types::{default_true, AcmeProvisionResponse};

/// Request body for DNS-01 ACME certificate provisioning.
#[derive(Debug, Deserialize)]
pub struct AcmeDnsProvisionRequest {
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
    /// DNS provider configuration (inline credentials - legacy).
    #[serde(default)]
    pub dns: Option<DnsChallengeConfig>,
    /// Reference to a global DNS provider (new approach).
    #[serde(default)]
    pub dns_provider_id: Option<String>,
}

/// POST /api/v1/acme/provision-dns - Initiate ACME certificate provisioning via DNS-01.
///
/// This is a long-running operation. It creates an ACME order, responds to
/// the DNS-01 challenge by creating a TXT record via the configured DNS provider,
/// and waits for certificate issuance.
pub async fn provision_certificate_dns(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<AcmeDnsProvisionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Support multi-domain: "example.com, *.example.com" or "a.com,b.com"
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

    // Resolve DNS config: either from a global provider or inline
    // credentials. Inline credentials are saved as a provider of their
    // own once the certificate is issued: renewal reads a provider, and
    // a certificate whose credentials were kept nowhere could never
    // renew, while its badge said it would.
    let mut inline_provider: Option<lorica_config::models::DnsProvider> = None;
    let (dns_config, dns_provider_id) = if let Some(ref provider_id) = body.dns_provider_id {
        // New approach: look up global DNS provider
        let pid = provider_id.clone();
        let provider = db_blocking(&state.store, move |store| {
            store
                .get_dns_provider(&pid)
                .map_err(|e| ApiError::Internal(format!("failed to fetch DNS provider: {e}")))?
                .ok_or_else(|| ApiError::NotFound(format!("dns_provider {pid}")))
        })
        .await?;
        let config: DnsChallengeConfig = serde_json::from_str(&provider.config)
            .map_err(|e| ApiError::Internal(format!("invalid DNS provider config: {e}")))?;
        (config, Some(provider_id.clone()))
    } else if let Some(ref dns) = body.dns {
        let provider = inline_dns_provider(dns, &primary_domain)?;
        let id = provider.id.clone();
        inline_provider = Some(provider);
        (dns.clone(), Some(id))
    } else {
        return Err(ApiError::BadRequest(
            "either dns_provider_id or dns config is required".into(),
        ));
    };

    if let Err(e) = dns_config.validate() {
        return Err(ApiError::BadRequest(format!("invalid DNS config: {e}")));
    }

    let challenger = build_dns_challenger(&dns_config)
        .await
        .map_err(|e| ApiError::BadRequest(format!("failed to build DNS challenger: {e}")))?;

    let config = AcmeConfig {
        staging: body.staging,
        contact_email: super::acme_contact(body.contact_email.as_deref(), "contact_email")?,
    };

    let acme_method = format!("dns01-{}", dns_config.provider);

    info!(
        domains = ?domains,
        staging = config.staging,
        provider = %dns_config.provider,
        directory = config.directory_url(),
        dns_provider_id = ?dns_provider_id,
        "starting ACME DNS-01 certificate provisioning"
    );

    let saved_provider_id = inline_provider.as_ref().map(|p| p.id.clone());
    let provider = match (inline_provider, dns_provider_id) {
        (Some(new), _) => Some(RenewalProvider::New(new)),
        (None, id) => id.map(RenewalProvider::Existing),
    };
    let result = provision_with_acme_dns(
        &state,
        &config,
        &domains,
        challenger.as_ref(),
        &acme_method,
        provider,
        None,
    )
    .await;

    match result {
        Ok(cert_id) => {
            info!(domains = ?domains, cert_id = %cert_id, "ACME DNS-01 certificate provisioned");
            let response = AcmeProvisionResponse {
                status: "provisioned".into(),
                domain: primary_domain,
                staging: config.staging,
                message: format!(
                    "Certificate provisioned via DNS-01 for {} domain(s) (id: {cert_id})",
                    domains.len()
                ),
            };

            // `after` uses the credential-free response view; the
            // request body may carry inline DNS credentials.
            let audit_ctx =
                crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
            if let Some(provider_id) = &saved_provider_id {
                // The credentials themselves: not even a hash.
                crate::audit::record(
                    &state,
                    &audit_ctx,
                    "dns_provider.create",
                    ("dns_provider", provider_id),
                    None,
                    None,
                )
                .await;
            }
            let after = serde_json::to_value(&response).ok();
            crate::audit::record(
                &state,
                &audit_ctx,
                "acme.provision_dns01",
                ("certificate", &cert_id),
                None,
                after.as_ref(),
            )
            .await;

            Ok(json_data(response))
        }
        Err(e) => {
            warn!(domains = ?domains, error = %e, "ACME DNS-01 provisioning failed");
            Err(e)
        }
    }
}

/// The DNS provider a DNS-01 certificate names for its renewals.
pub(super) enum RenewalProvider {
    /// A provider row that already exists.
    Existing(String),
    /// A row to store with the certificate, built from inline
    /// credentials by [`inline_dns_provider`].
    New(lorica_config::models::DnsProvider),
}

/// The DNS provider row inline credentials are saved as, named after
/// the provider type and the primary domain, with a fragment of its id
/// so a second issuance for the same domain does not collide on the
/// unique name.
pub(super) fn inline_dns_provider(
    dns: &DnsChallengeConfig,
    primary_domain: &str,
) -> Result<lorica_config::models::DnsProvider, ApiError> {
    let id = lorica_config::store::new_id();
    let short: String = id.chars().take(8).collect();
    Ok(lorica_config::models::DnsProvider {
        name: format!("{} {primary_domain} ({short})", dns.provider),
        provider_type: dns.provider.clone(),
        config: serde_json::to_string(dns)
            .map_err(|e| ApiError::Internal(format!("DNS config encoding failed: {e}")))?,
        created_at: chrono::Utc::now(),
        id,
    })
}

/// Internal ACME provisioning logic using DNS-01 challenge.
/// Supports multi-domain and wildcard certificates.
///
/// `acme_method` is stored on the certificate (e.g. "dns01-cloudflare").
/// `provider` is the global DNS provider renewal reads: an existing
/// row, or one built from inline credentials, which is stored with the
/// certificate, in the same write, so a failed order leaves no provider
/// behind.
///
/// When `existing_cert_id` is `Some`, the freshly issued leaf is
/// persisted in place on that row via `update_certificate` (same id,
/// route bindings untouched); when `None`, a new row is inserted with
/// a fresh UUID. The returned id is the id that now carries the leaf.
pub(super) async fn provision_with_acme_dns(
    state: &AppState,
    config: &AcmeConfig,
    domains: &[String],
    challenger: &dyn DnsChallenger,
    acme_method: &str,
    provider: Option<RenewalProvider>,
    existing_cert_id: Option<&str>,
) -> Result<String, ApiError> {
    let (dns_provider_id, new_provider) = match provider {
        Some(RenewalProvider::Existing(id)) => (Some(id), None),
        Some(RenewalProvider::New(row)) => (Some(row.id.clone()), Some(row)),
        None => (None, None),
    };
    // Drive the pure ACME protocol via `lorica-acme`; the challenger creates
    // the `_acme-challenge.<host>` TXT records, waits for propagation, and
    // deletes them once the order resolves.
    let issued = lorica_acme::issue_dns01(config, domains, challenger).await?;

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
        acme_method,
        dns_provider_id,
        true,
    );
    cert.acme_contact_email = config.contact_email.clone();

    let (cert, export_snapshot) = db_blocking(&state.store, move |store| {
        if let Some(provider) = &new_provider {
            store.create_dns_provider(provider)?;
        }
        super::store_issued_certificate(store, &mut cert, is_renewal)?;
        let snapshot = crate::cert_export::snapshot_export_inputs(store);
        Ok::<_, ApiError>((cert, snapshot))
    })
    .await?;
    // v1.5.1 audit M-9 : run the disk export in `spawn_blocking`
    // AFTER releasing the store mutex so concurrent API handlers
    // do not block on the cross-mount EXDEV `copy + fsync + rename`
    // path while waiting for the same lock.
    if let Some((settings, acls)) = export_snapshot {
        crate::cert_export::export_after_release(settings, acls, cert).await;
    }
    super::after_certificate_issued(state, &cert_id).await;

    Ok(cert_id)
}
