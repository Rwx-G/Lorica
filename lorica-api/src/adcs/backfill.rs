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

//! The issuer certificate of the AD CS certificates whose served bundle
//! stops before it: a root that signs leaves directly is never part of
//! what a server sends, and OCSP stapling cannot ask about a leaf
//! without the certificate that issued it. Issuance stores it with the
//! leaf; this fills the rows written before it did, and the ones whose
//! authority learned or was given its issuing CA only later, and drops a
//! stored issuer that did not issue its certificate's leaf.
//!
//! The authority, and so its issuing CA certificate, stays on the node
//! that holds it (D13), while every node staples: what is filled here is
//! a column of the certificate row, and reaches followers with it.

use lorica_config::models::{AdcsAuthority, Certificate};
use lorica_config::ConfigStore;

use super::leaf::pem_certificate;
use crate::cert_metadata::forget_issuer_unless_it_issued_the_leaf;
use crate::db::db_blocking;
use crate::error::ApiError;
use crate::server::AppState;

/// What [`backfill_certificate_issuers`] wrote.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IssuerBackfill {
    /// Certificates given the authority's issuing CA as their issuer.
    pub filled: usize,
    /// Certificates whose stored issuer had not issued their leaf, and
    /// lost it: rows a release without this rule wrote over (a rollback
    /// that renewed or replaced a leaf, then an upgrade back).
    pub cleared: usize,
}

impl IssuerBackfill {
    /// How many certificate rows were written.
    pub fn written(&self) -> usize {
        self.filled + self.cleared
    }
}

/// Whether a certificate after the leaf in `cert_pem` issued it.
fn bundle_carries_its_issuer(cert_pem: &str) -> bool {
    let Ok(blocks) = pem::parse_many(cert_pem) else {
        return false;
    };
    let mut certificates = blocks
        .iter()
        .filter(|block: &&pem::Pem| block.tag() == "CERTIFICATE");
    let Some(leaf) = certificates.next() else {
        return false;
    };
    certificates.any(|issuer: &pem::Pem| {
        lorica_tls::x509::der_issued_by(leaf.contents(), issuer.contents())
    })
}

/// Give `cert` the issuer certificate `ca_der` when it is `authority`'s,
/// has none, its bundle carries no certificate that issued its leaf, and
/// `ca_der` did, signature checked. A certificate of the same name that
/// did not sign the leaf is never taken for its issuer. Returns whether
/// `cert` changed.
pub(super) fn fill_issuer(
    cert: &mut Certificate,
    authority: &AdcsAuthority,
    ca_der: &[u8],
) -> bool {
    if cert.issuer_cert_pem.is_some()
        || cert.adcs_authority_id.as_deref() != Some(authority.id.as_str())
        || bundle_carries_its_issuer(&cert.cert_pem)
    {
        return false;
    }
    let Some(leaf_der) = lorica_tls::x509::first_certificate_in_pem(&cert.cert_pem) else {
        return false;
    };
    if !lorica_tls::x509::der_issued_by(&leaf_der, ca_der) {
        return false;
    }
    cert.issuer_cert_pem = Some(pem_certificate(ca_der));
    true
}

/// The DER of the first certificate the authority stores as its issuing
/// CA, `None` when it stores none. Only the first is ever used: a root
/// above the issuing CA would match every issuing CA under it.
///
/// # Errors
///
/// [`ApiError::Internal`] when a certificate block of the stored PEM does
/// not decode. It is validated when written or learned, so that means
/// the row was changed behind the API's back.
pub(super) fn issuing_ca_der(authority: &AdcsAuthority) -> Result<Option<Vec<u8>>, ApiError> {
    let Some(text) = authority.issuing_ca_pem.as_deref() else {
        return Ok(None);
    };
    let certificates: Vec<Vec<u8>> = lorica_tls::x509::certificates_in_pem(text.as_bytes())
        .map_err(|err| ApiError::Internal(format!("stored AD CS issuing CA certificate: {err}")))?;
    Ok(certificates.into_iter().next())
}

/// Bring every certificate's issuer certificate in line with its leaf,
/// and log what was written at info when anything was.
///
/// A stored issuer that did not issue its certificate's leaf is dropped,
/// on every certificate. Then each certificate of the stored AD CS
/// authority with no issuer certificate, whose bundle carries none that
/// issued its leaf, takes the authority's first stored issuing CA
/// certificate when that one issued the leaf, signature checked. Without
/// an authority, or one with no issuing CA certificate, nothing is
/// filled.
///
/// Rows are written through [`ConfigStore::update_certificate`], as any
/// certificate write; the caller makes the change reach the followers as
/// it does for one ([`AppState::notify_config_changed`]) when
/// [`IssuerBackfill::written`] is not zero. Run it inside the caller's
/// transaction where it has one.
///
/// # Errors
///
/// The store's error reading or writing a certificate or the authority.
///
/// ```no_run
/// # fn demo(store: &lorica_config::ConfigStore) -> Result<(), lorica_api::error::ApiError> {
/// let written = lorica_api::adcs::backfill_certificate_issuers(store)?;
/// if written.written() > 0 {
///     // Notify the configuration change, so followers receive the rows.
/// }
/// # Ok(())
/// # }
/// ```
pub fn backfill_certificate_issuers(store: &ConfigStore) -> Result<IssuerBackfill, ApiError> {
    let authority: Option<AdcsAuthority> = store.get_adcs_authority()?;
    let issuing_ca: Option<(AdcsAuthority, Vec<u8>)> = match authority {
        Some(authority) => issuing_ca_der(&authority)?.map(|ca_der: Vec<u8>| (authority, ca_der)),
        None => None,
    };
    let mut outcome = IssuerBackfill::default();
    for mut cert in store.list_certificates()? {
        let had_issuer: bool = cert.issuer_cert_pem.is_some();
        forget_issuer_unless_it_issued_the_leaf(&mut cert);
        let cleared: bool = had_issuer && cert.issuer_cert_pem.is_none();
        let filled: bool = issuing_ca
            .as_ref()
            .is_some_and(|(authority, ca_der)| fill_issuer(&mut cert, authority, ca_der));
        if !(cleared || filled) {
            continue;
        }
        store.update_certificate(&cert)?;
        if filled {
            outcome.filled += 1;
        } else {
            outcome.cleared += 1;
        }
    }
    if outcome.written() > 0 {
        tracing::info!(
            filled = outcome.filled,
            cleared = outcome.cleared,
            "certificate issuers brought in line with their leaves: OCSP stapling asks about \
             each leaf with the certificate that issued it"
        );
    }
    Ok(outcome)
}

/// [`backfill_certificate_issuers`] once, when the management API starts
/// on a node that runs AD CS operations, then the configuration change
/// that carries the written rows to the followers. Covers the
/// certificates issued before issuance stored their issuer. A failure is
/// logged, not fatal: the next start, or the next write of the authority,
/// runs it again.
pub async fn backfill_certificate_issuers_at_startup(state: &AppState) {
    match db_blocking(&state.store, |store| {
        store.in_transaction(backfill_certificate_issuers)
    })
    .await
    {
        Ok(outcome) if outcome.written() > 0 => state.notify_config_changed(),
        Ok(_) => {}
        Err(err) => tracing::warn!(
            error = %err,
            "could not bring the certificate issuers in line with their leaves at startup"
        ),
    }
}

#[cfg(test)]
mod tests;
