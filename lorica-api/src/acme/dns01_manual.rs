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

//! Two-step manual DNS-01 challenge flow (init, check, confirm).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};
use serde::{Deserialize, Serialize};
use tracing::info;

use lorica_acme::AcmeConfig;
use lorica_config::models::Role;

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::middleware::auth::Session;
use crate::server::AppState;

use super::types::{default_true, AcmeProvisionResponse, PendingDnsChallenge};

/// Maximum age for a pending manual DNS challenge before it is considered expired.
pub(super) const PENDING_DNS_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(600); // 10 min

/// Request body for step 1: initiate a manual DNS-01 challenge.
#[derive(Debug, Deserialize)]
pub struct AcmeDnsManualRequest {
    /// Domain to provision a certificate for.
    pub domain: String,
    /// Order from the Let's Encrypt staging directory. `true` when the
    /// field is omitted, a deliberate fail-safe: a script that forgets it
    /// gets an untrusted certificate rather than spending the production
    /// rate limit for the domain. The dashboard always sends it.
    #[serde(default = "default_true")]
    pub staging: bool,
    /// Contact address of the ACME account, kept on the certificate.
    /// Blank means none; on a renewal (`certificate_id`) it means the
    /// one the certificate was issued with.
    pub contact_email: Option<String>,
    /// The manual DNS-01 certificate to renew in place: the confirm
    /// step writes the new leaf onto that row, so its id and every
    /// route and stream naming it survive. Absent, a new certificate
    /// is issued. A manual DNS-01 certificate cannot be renewed by
    /// `POST /certificates/{id}/renew`, and re-running this flow without
    /// it left a second row the routes did not use.
    #[serde(default)]
    pub certificate_id: Option<String>,
}

/// A single TXT record entry for the manual DNS-01 response.
#[derive(Debug, Serialize)]
struct DnsManualTxtRecord {
    /// The domain this TXT record is for.
    domain: String,
    /// The TXT record name (e.g. `_acme-challenge.example.com`).
    name: String,
    /// The TXT record value to set.
    value: String,
}

/// Response for step 1: the TXT record(s) the user must create.
#[derive(Debug, Serialize)]
struct AcmeDnsManualResponse {
    status: String,
    /// Primary domain (first in the list).
    domain: String,
    /// For backwards compatibility with single-domain usage.
    txt_record_name: String,
    /// For backwards compatibility with single-domain usage.
    txt_record_value: String,
    /// All TXT records to create (for multi-domain / wildcard).
    txt_records: Vec<DnsManualTxtRecord>,
    message: String,
}

/// Request body for step 2 (check/confirm): verify or confirm TXT record.
#[derive(Debug, Deserialize)]
pub struct AcmeDnsManualConfirmRequest {
    /// The primary domain whose pending challenge should be checked/confirmed.
    pub domain: String,
    /// Optional DNS server to query (e.g. ns1.provider.com) instead of system DNS.
    pub dns_server: Option<String>,
}

/// POST /api/v1/acme/provision-dns-manual - Step 1 of manual DNS-01 flow.
///
/// Creates an ACME order and extracts the DNS-01 challenge, but does NOT create
/// the TXT record. Instead it returns the record name and value so the user can
/// create it manually. The pending challenge is stored in memory.
pub async fn provision_dns_manual(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<AcmeDnsManualRequest>,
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

    let mut contact_email = super::acme_contact(body.contact_email.as_deref(), "contact_email")?;
    if let Some(cert_id) = body.certificate_id.clone() {
        let renewed = db_blocking(&state.store, move |store| {
            store
                .get_certificate(&cert_id)?
                .ok_or_else(|| ApiError::NotFound(format!("certificate {cert_id}")))
        })
        .await?;
        if renewed.acme_method.as_deref() != Some("dns01-manual") {
            return Err(ApiError::BadRequest(
                "certificate_id must name a manual DNS-01 certificate".into(),
            ));
        }
        // A renewal started without a contact orders with the one the
        // certificate was issued with, as the automated methods do.
        if contact_email.is_none() {
            contact_email = renewed.acme_contact_email;
        }
    }

    let config = AcmeConfig {
        staging: body.staging,
        contact_email,
    };

    info!(
        domains = ?domains,
        staging = config.staging,
        renews = ?body.certificate_id,
        "starting manual DNS-01 challenge (step 1)"
    );

    // Drive the pure ACME core: create the account + order and extract the
    // DNS-01 challenge metadata WITHOUT creating any TXT record. The operator
    // publishes the returned records, then calls confirm.
    let manual_order = lorica_acme::begin_manual_dns01(&config, &domains).await?;

    if manual_order.challenges.is_empty() {
        return Err(ApiError::BadRequest(
            "all authorizations already valid - no challenge needed".into(),
        ));
    }

    let txt_records_out: Vec<DnsManualTxtRecord> = manual_order
        .challenges
        .iter()
        .map(|c| DnsManualTxtRecord {
            domain: c.domain.clone(),
            name: c.record_name.clone(),
            value: c.txt_value.clone(),
        })
        .collect();
    let challenge_urls: Vec<String> = manual_order
        .challenges
        .iter()
        .map(|c| c.challenge_url.clone())
        .collect();
    let txt_records_pending: Vec<(String, String, String)> = manual_order
        .challenges
        .iter()
        .map(|c| (c.record_name.clone(), c.txt_value.clone(), c.domain.clone()))
        .collect();

    // Store the pending challenge (keyed by primary domain)
    let pending = PendingDnsChallenge {
        order_url: manual_order.order_url,
        challenge_urls,
        txt_records: txt_records_pending,
        domains: domains.clone(),
        account_credentials_json: manual_order.account_credentials_json,
        staging: body.staging,
        contact_email: config.contact_email.clone(),
        created_at: Instant::now(),
        certificate_id: body.certificate_id.clone(),
    };

    state
        .pending_dns_challenges
        .insert(primary_domain.clone(), pending);

    // Backwards-compatible fields use the first TXT record
    let first_name = txt_records_out[0].name.clone();
    let first_value = txt_records_out[0].value.clone();

    let message = if txt_records_out.len() == 1 {
        "Create a DNS TXT record with the above name and value, then call confirm.".to_string()
    } else {
        format!(
            "Create {} DNS TXT records as listed in txt_records, then call confirm.",
            txt_records_out.len()
        )
    };

    info!(
        domains = ?domains,
        record_count = txt_records_out.len(),
        "manual DNS-01 challenge created, waiting for user to set TXT record(s)"
    );

    // The pending challenge (order + account credentials) is state
    // this handler just created; the audit payload stays None so the
    // key authorization values never reach the audit hash input.
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "acme.provision_dns01_manual",
        ("certificate", &primary_domain),
        None,
        None,
    )
    .await;

    Ok(json_data(AcmeDnsManualResponse {
        status: "pending_dns".into(),
        domain: primary_domain,
        txt_record_name: first_name,
        txt_record_value: first_value,
        txt_records: txt_records_out,
        message,
    }))
}

/// One manual DNS-01 order waiting for its TXT records, as
/// `GET /api/v1/acme/provision-dns-manual/pending` lists it.
///
/// The record names only: the values, and the order and account the
/// confirm step resumes, stay with the flow that created them.
#[derive(Debug, Serialize)]
pub struct PendingDnsChallengeView {
    /// The primary domain, the key the check and confirm steps take.
    pub domain: String,
    /// Every name of the order, the primary first.
    pub domains: Vec<String>,
    /// The TXT record names to publish, one per name of the order.
    pub record_names: Vec<String>,
    /// Whether the order is against the Let's Encrypt staging directory.
    pub staging: bool,
    /// The manual DNS-01 certificate the order renews in place; `None`
    /// for a new certificate.
    pub certificate_id: Option<String>,
    /// When the first step created the order.
    pub created_at: DateTime<Utc>,
    /// When the confirm step starts refusing it
    /// ([`PENDING_DNS_MAX_AGE`] after `created_at`).
    pub expires_at: DateTime<Utc>,
}

/// `pending` as the list shows it, seen at `now` (wall clock `wall_now`),
/// or `None` once the confirm step would refuse it as expired.
pub(super) fn pending_view(
    domain: &str,
    pending: &PendingDnsChallenge,
    now: Instant,
    wall_now: DateTime<Utc>,
) -> Option<PendingDnsChallengeView> {
    let age = now.saturating_duration_since(pending.created_at);
    if age > PENDING_DNS_MAX_AGE {
        return None;
    }
    let created_at = wall_now - chrono::TimeDelta::from_std(age).ok()?;
    Some(PendingDnsChallengeView {
        domain: domain.to_string(),
        domains: pending.domains.clone(),
        record_names: pending
            .txt_records
            .iter()
            .map(|(name, _, _)| name.clone())
            .collect(),
        staging: pending.staging,
        certificate_id: pending.certificate_id.clone(),
        created_at,
        expires_at: created_at + chrono::TimeDelta::from_std(PENDING_DNS_MAX_AGE).ok()?,
    })
}

/// GET /api/v1/acme/provision-dns-manual/pending - the manual DNS-01
/// orders waiting for their TXT records, soonest to expire first.
///
/// Operator and above, the role of the flow's other steps: below it the
/// answer is 403, so a page that shows the list asks for it only for
/// those roles. An order past [`PENDING_DNS_MAX_AGE`] is left out: its
/// confirm step is refused and it must be started over.
pub async fn list_pending_dns_manual(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if session.role < Role::Operator {
        return Err(ApiError::Forbidden(
            "the pending manual DNS-01 orders belong to the provisioning flow: Operator or above"
                .into(),
        ));
    }
    let (now, wall_now) = (Instant::now(), Utc::now());
    let mut pending: Vec<PendingDnsChallengeView> = state
        .pending_dns_challenges
        .iter()
        .filter_map(|entry| pending_view(entry.key(), entry.value(), now, wall_now))
        .collect();
    pending.sort_by(|a, b| {
        a.expires_at
            .cmp(&b.expires_at)
            .then_with(|| a.domain.cmp(&b.domain))
    });
    Ok(json_data(serde_json::json!({ "pending": pending })))
}

/// POST /api/v1/acme/provision-dns-manual/check - Check TXT record propagation.
///
/// Verifies that the TXT records are resolvable before confirming.
/// Returns which records are found and which are still missing. A
/// lookup that fails, rather than finding no record, is a 502
/// `dns_lookup_failed`: it says nothing about the record, and
/// reading it as "not found yet" sent the operator waiting for a
/// propagation that had already happened.
pub async fn check_dns_manual(
    Extension(state): Extension<AppState>,
    Json(body): Json<AcmeDnsManualConfirmRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let txt_records = state
        .pending_dns_challenges
        .get(&body.domain)
        .map(|pending| pending.txt_records.clone())
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "no pending DNS challenge for domain '{}'",
                body.domain
            ))
        })?;

    let mut results: Vec<serde_json::Value> = Vec::new();
    let mut all_found = true;

    let resolver = propagation_resolver(body.dns_server.as_deref()).await?;
    for (record_name, expected_value, domain) in &txt_records {
        let answer = resolver.txt_lookup(fully_qualified(record_name)).await;
        let found = txt_answer_holds(answer, expected_value)
            .map_err(|e| lookup_failed(format!("the DNS lookup of {record_name} failed: {e}")))?;
        results.push(serde_json::json!({
            "domain": domain,
            "record_name": record_name,
            "expected_value": expected_value,
            "found": found,
        }));
        if !found {
            all_found = false;
        }
    }

    Ok(Json(serde_json::json!({
        "data": {
            "all_found": all_found,
            "records": results,
        }
    })))
}

/// Validate that a DNS server string is an IP address (IPv6 possibly
/// in brackets) or a hostname, in the characters those are written
/// with.
///
/// `pub(super)` so `acme::tests` can unit-test the full alphabet
/// without a DNS round trip.
pub(super) fn is_valid_dns_server(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 {
        return false;
    }
    // Allow only alphanumeric, dots, hyphens, colons (for IPv6), and square brackets
    server
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
}

/// The error code of a propagation check whose DNS lookup failed.
const DNS_LOOKUP_FAILED: &str = "dns_lookup_failed";

/// How long one query of the propagation check waits for an answer,
/// per try: what `dig`, which the check used to run, waited by default.
const TXT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// The resolver a propagation check asks: the node's own, as
/// `/etc/resolv.conf` configures it, or the one server the operator
/// named (typically the zone's authoritative server, which sees a new
/// record before any cache), and that server alone.
///
/// Built per check, so a check repeated a minute later asks again
/// rather than answering from what the last one cached.
///
/// # Errors
///
/// `BadRequest` for a server that is not an address or a hostname,
/// [`DNS_LOOKUP_FAILED`] when the node's DNS configuration cannot be
/// read or the server's name does not resolve.
async fn propagation_resolver(dns_server: Option<&str>) -> Result<TokioResolver, ApiError> {
    let (config, mut opts) = match dns_server {
        None => hickory_resolver::system_conf::read_system_conf().map_err(|e| {
            lookup_failed(format!("the node's DNS configuration cannot be read: {e}"))
        })?,
        Some(server) => {
            let mut config = ResolverConfig::from_parts(None, vec![], vec![]);
            for ip in dns_server_addresses(server).await? {
                config.add_name_server(NameServerConfig::udp_and_tcp(ip));
            }
            (config, ResolverOpts::default())
        }
    };
    opts.timeout = TXT_LOOKUP_TIMEOUT;
    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|e| ApiError::Internal(format!("DNS resolver: {e}")))
}

/// The addresses of the DNS server the operator named: the address
/// itself, or what its name resolves to through the node's resolver.
async fn dns_server_addresses(server: &str) -> Result<Vec<IpAddr>, ApiError> {
    if !is_valid_dns_server(server) {
        return Err(ApiError::BadRequest(format!(
            "invalid DNS server '{server}': give an IP address or a hostname"
        )));
    }
    let unbracketed = server.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let system = TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .map_err(|e| lookup_failed(format!("the node's DNS configuration cannot be read: {e}")))?;
    let addresses: Vec<IpAddr> = system
        .lookup_ip(fully_qualified(server))
        .await
        .map_err(|e| {
            lookup_failed(format!(
                "the DNS server name {server} does not resolve: {e}"
            ))
        })?
        .into_iter()
        .collect();
    Ok(addresses)
}

/// `name` as an absolute name, so the resolver's search domains are
/// never appended to it.
fn fully_qualified(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// The 502 [`DNS_LOOKUP_FAILED`] carrying `message`.
fn lookup_failed(message: String) -> ApiError {
    ApiError::coded(StatusCode::BAD_GATEWAY, DNS_LOOKUP_FAILED, message)
}

/// Whether `answer`, the outcome of a TXT query, holds a record whose
/// value is `expected`.
///
/// No such name and no TXT record at it are both "not yet": that is
/// what a record still propagating looks like. Any other failure, a
/// timeout, a refusal, a server failure, is returned: it says nothing
/// about the record either way.
pub(super) fn txt_answer_holds(
    answer: Result<Lookup, NetError>,
    expected: &str,
) -> Result<bool, NetError> {
    let lookup = match answer {
        Ok(lookup) => lookup,
        Err(e) if e.is_no_records_found() => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(lookup.answers().iter().any(|record| match &record.data {
        // A TXT value longer than 255 bytes is split into several
        // character-strings; the CA reads their concatenation.
        RData::TXT(txt) => txt.txt_data.concat() == expected.as_bytes(),
        _ => false,
    }))
}

/// POST /api/v1/acme/provision-dns-manual/confirm - Step 2 of manual DNS-01 flow.
///
/// The user calls this after creating the TXT record. Lorica tells Let's Encrypt
/// to verify the challenge, waits for validation, downloads the certificate, and
/// stores it in the database.
pub async fn provision_dns_manual_confirm(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<AcmeDnsManualConfirmRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.domain.is_empty() {
        return Err(ApiError::BadRequest("domain is required".into()));
    }

    // Look up the pending challenge (keyed by primary domain) - keep it for retry
    let pending_ref = state
        .pending_dns_challenges
        .get(&body.domain)
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "no pending DNS challenge for domain '{}'",
                body.domain
            ))
        })?;
    let pending = pending_ref.clone();
    drop(pending_ref);

    // Check expiry
    if pending.created_at.elapsed() > PENDING_DNS_MAX_AGE {
        return Err(ApiError::BadRequest(
            "pending DNS challenge has expired (>10 min) - please start over".into(),
        ));
    }

    let domains = &pending.domains;
    let primary_domain = domains[0].clone();

    info!(
        domains = ?domains,
        "confirming manual DNS-01 challenge (step 2)"
    );

    // Drive the pure ACME core: restore the account + order from the pending
    // credentials, signal readiness for the operator-published challenges,
    // and poll to issuance.
    // A renewal's attempt is recorded like the loop's: confirming is
    // how a manual DNS-01 certificate is renewed.
    let issued = match lorica_acme::finalize_manual_dns01(
        &pending.account_credentials_json,
        &pending.order_url,
        &pending.challenge_urls,
        domains,
    )
    .await
    {
        Ok(issued) => issued,
        Err(err) => {
            let err = ApiError::from(err);
            if let Some(renewed) = pending.certificate_id.as_deref() {
                let class = super::renewal_error_class(&err);
                super::record_renewal(
                    &state,
                    renewed,
                    lorica_config::models::RenewalOutcome::Failed,
                    Some(class),
                )
                .await;
            }
            return Err(err);
        }
    };

    // Store certificate in database, on the row it renews when there is
    // one (`update_certificate` keeps `created_at`). Manual mode cannot
    // auto-renew.
    let is_renewal = pending.certificate_id.is_some();
    let cert_id = pending
        .certificate_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut cert = super::issued_certificate(
        cert_id.clone(),
        domains,
        issued.cert_pem,
        issued.key_pem,
        "dns01-manual",
        None,
        false,
    );
    cert.acme_contact_email = pending.contact_email.clone();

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
    super::after_certificate_issued(&state, &cert_id).await;
    if is_renewal {
        super::record_renewal(
            &state,
            &cert_id,
            lorica_config::models::RenewalOutcome::Renewed,
            None,
        )
        .await;
    }

    // Only remove the pending challenge after successful provisioning
    state.pending_dns_challenges.remove(&body.domain);

    info!(
        domains = ?domains,
        cert_id = %cert_id,
        "manual DNS-01 certificate provisioned"
    );

    let response = AcmeProvisionResponse {
        status: "provisioned".into(),
        domain: primary_domain,
        staging: pending.staging,
        message: if is_renewal {
            format!("Certificate renewed in place via manual DNS-01 (id: {cert_id})")
        } else {
            format!(
                "Certificate provisioned via manual DNS-01 for {} domain(s) (id: {cert_id})",
                domains.len()
            )
        },
    };

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "acme.dns01_manual_confirm",
        ("certificate", &cert_id),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data(response))
}
