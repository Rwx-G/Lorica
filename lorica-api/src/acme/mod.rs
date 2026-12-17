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

//! ACME / Let's Encrypt integration for automatic TLS certificate provisioning.
//!
//! Supports three challenge modes:
//! - **HTTP-01**: Requires port 80 reachable from the Internet.
//! - **DNS-01 (automated)**: Creates a `_acme-challenge.{domain}` TXT record via DNS
//!   provider API. Supports Cloudflare, OVH, Aliyun (Alidns) and AWS Route53.
//! - **DNS-01 (manual)**: Returns the TXT record info for the user to create manually,
//!   then confirms the challenge in a second step.
//!
//! The pure ACME/DNS protocol core (the `instant-acme` driver, CSR
//! generation, and the DNS-01 provider challengers) lives in the
//! [`lorica_acme`] crate; this module holds the axum handlers, the
//! management-plane state, and the persistence that call into it.
//!
//! This module is organised into focused submodules:
//! - [`store`]: the SQLite-backed challenge token store shared across workers.
//! - [`types`]: request/response DTOs and pending challenge state.
//! - [`http01`]: HTTP-01 provisioning endpoints and internal flow.
//! - [`renewal`]: background renewal task and manual renewal endpoint.
//! - [`expiry`]: certificate expiry check task (alerts).
//! - [`dns01`]: automated DNS-01 provisioning endpoint and internal flow.
//! - [`dns01_manual`]: two-step manual DNS-01 flow (init, check, confirm).

mod dns01;
mod dns01_manual;
mod expiry;
mod fleet;
mod http01;
mod renewal;
mod store;
mod types;

#[cfg(test)]
mod tests;

// Pure ACME core re-exported from `lorica-acme` so existing
// `crate::acme::*` call sites (dns_providers.rs, renewal, handlers) keep
// their import paths after the extraction.
#[cfg(feature = "route53")]
pub use lorica_acme::Route53DnsChallenger;
pub use lorica_acme::{build_dns_challenger, AcmeConfig, DnsChallengeConfig, DnsChallenger};

pub use dns01::{provision_certificate_dns, AcmeDnsProvisionRequest};
pub use dns01_manual::{
    check_dns_manual, list_pending_dns_manual, provision_dns_manual, provision_dns_manual_confirm,
    AcmeDnsManualConfirmRequest, AcmeDnsManualRequest, PendingDnsChallengeView,
};
pub use expiry::{check_cert_expiry, expiry_tier, spawn_cert_expiry_check_task, ExpiryTier};
pub use fleet::FleetHttp01Solver;
pub use http01::{provision_certificate, serve_challenge, AcmeProvisionRequest};
#[cfg(test)]
pub(crate) use renewal::renewal_tick;
pub(crate) use renewal::{record_renewal, renew_certificate_as, renewal_error_class};
pub use renewal::{
    renew_certificate, spawn_renewal_task, superseded_orphans, InFlightRenewal, RenewalBudget,
    RenewalLedger, ADCS_NOT_ON_AUTOMATION_PLANE, MIN_TOKEN_RENEWAL_INTERVAL_HOURS,
    RENEWAL_CONFIGURATION, RENEWAL_INTERNAL, RENEWAL_RATE_LIMITED,
};
pub use store::{AcmeChallengeStore, CHALLENGE_TTL};
pub use types::{PendingDnsChallenge, PendingDnsChallenges};

/// The certificate row an ACME issuance stores.
///
/// The order's identity (`domains`, the first one primary), its method
/// and its DNS provider come from the caller; everything the
/// certificate itself states, the issuer, the validity window and the
/// fingerprint, is read from the issued leaf. They used to be invented
/// (`not_after` = now + 90 days, a fixed issuer, `acme:<names>` for a
/// fingerprint), and the expiry alerts and the renewal window ran on
/// the invented date.
///
/// `san_domains` stays the names the order asked for: renewal orders
/// them again, so they must be the order's, whatever the leaf lists.
pub(crate) fn issued_certificate(
    id: String,
    domains: &[String],
    cert_pem: String,
    key_pem: String,
    acme_method: &str,
    acme_dns_provider_id: Option<String>,
    acme_auto_renew: bool,
) -> lorica_config::models::Certificate {
    let parsed = crate::cert_metadata::parse_cert_pem(&cert_pem);
    lorica_config::models::Certificate {
        id,
        domain: domains[0].clone(),
        san_domains: domains.to_vec(),
        fingerprint: parsed.fingerprint,
        cert_pem,
        key_pem,
        issuer: parsed.issuer,
        not_before: parsed.not_before,
        not_after: parsed.not_after,
        is_acme: true,
        // On a renewal [`store_issued_certificate`] replaces it with
        // the row's own setting.
        acme_auto_renew,
        // `update_certificate` does not touch `created_at`, so the
        // original insert timestamp is preserved on a renewal.
        created_at: chrono::Utc::now(),
        acme_method: Some(acme_method.to_string()),
        acme_dns_provider_id,
        adcs_authority_id: None,
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem: None,
    }
}

/// The longest ACME contact address, in bytes: the longest path
/// RFC 5321 (section 4.5.3.1.3) lets a mail server accept, less its
/// angle brackets.
pub(crate) const ACME_CONTACT_MAX_LEN: usize = 254;

/// The ACME account contact an operator gave, as it is ordered with and
/// stored: trimmed, and `None` when absent or blank.
///
/// It becomes the account's `mailto:` contact, so a value that would not
/// read back as one address is refused here rather than by the CA in
/// the middle of an order: one longer than [`ACME_CONTACT_MAX_LEN`], a
/// second `@`, a blank part, a domain without a dot, whitespace, or a
/// character that separates or extends a `mailto:` URI (`,` lists
/// recipients, `?` starts header fields).
///
/// # Errors
///
/// `BadRequest` naming `field` when the value is not one address.
pub(crate) fn acme_contact(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<String>, crate::error::ApiError> {
    let Some(contact) = raw.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if contact.len() > ACME_CONTACT_MAX_LEN {
        return Err(crate::error::ApiError::BadRequest(format!(
            "{field} must be at most {ACME_CONTACT_MAX_LEN} bytes"
        )));
    }
    let refused =
        || crate::error::ApiError::BadRequest(format!("{field} must be one email address"));
    if contact
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || ",;?#<>\"".contains(c))
    {
        return Err(refused());
    }
    let (local, domain) = contact.split_once('@').ok_or_else(refused)?;
    let domain_has_a_dot = domain
        .split_once('.')
        .is_some_and(|(head, tail)| !head.is_empty() && !tail.is_empty() && !tail.ends_with('.'));
    if local.is_empty() || domain.contains('@') || !domain_has_a_dot {
        return Err(refused());
    }
    Ok(Some(contact.to_string()))
}

/// Write an automated ACME issuance: a new row on first issuance, the
/// renewed leaf onto row `cert.id` when `renewing`.
///
/// A renewal keeps the row's `acme_auto_renew`: the operator's opt-out
/// is a setting of the certificate, not of the order, and a manual
/// Renew used to store the issuance default over it, so the loop then
/// renewed a certificate the operator had taken out of its hands. It
/// keeps the row's `acme_contact_email` too when the order carried
/// none: a renewal never erases the contact. `created_at` needs
/// nothing here, `update_certificate` never writes it. `cert` is left
/// as stored, for the disk export that follows.
///
/// # Errors
///
/// `NotFound` when the renewed row is gone, or the store's error.
pub(crate) fn store_issued_certificate(
    store: &lorica_config::ConfigStore,
    cert: &mut lorica_config::models::Certificate,
    renewing: bool,
) -> Result<(), crate::error::ApiError> {
    if !renewing {
        store.create_certificate(cert)?;
        return Ok(());
    }
    let current = store
        .get_certificate(&cert.id)?
        .ok_or_else(|| crate::error::ApiError::NotFound(format!("certificate {}", cert.id)))?;
    cert.acme_auto_renew = current.acme_auto_renew;
    if cert.acme_contact_email.is_none() {
        cert.acme_contact_email = current.acme_contact_email;
    }
    store.update_certificate(cert)?;
    Ok(())
}

/// The shared tail of every certificate issuance path (HTTP-01,
/// DNS-01, manual DNS-01, and renewal).
///
/// One call site rather than four copies, for the same reason
/// `run_api_server` exists: the v1.5.2 cert-hotswap bug came from a
/// spawn added to one path and missed in another. Story 9.5 adds the
/// fleet push here, so a new issuance path cannot forget it.
///
/// The push is best effort (Story 9.5 D2): a node that is down or slow
/// is absent from the round and asks for what it lacks after its next
/// configuration apply, so nothing here can fail the issuance that
/// just succeeded. On a node that is not a control plane it does
/// nothing at all.
pub(crate) async fn after_certificate_issued(state: &crate::server::AppState, cert_id: &str) {
    state.rotate_bot_hmac_on_cert_event().await;
    state.notify_config_changed();
    crate::cluster::boundary::distribute_certificate(&state.cluster, &state.store, cert_id).await;
}
