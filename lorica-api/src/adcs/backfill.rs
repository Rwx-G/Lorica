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
//!
//! Only that column is read and written: the rows are listed without
//! their private keys, each PEM is parsed once, and a row changes through
//! [`ConfigStore::set_certificate_issuer`]. A backfill that fails writes
//! nothing, and never fails the write that ran it ([`or_logged`]): a row
//! it wrote and kept would reach no follower, since the caller announces
//! a change only for what a backfill reports written.

use lorica_config::models::{AdcsAuthority, Certificate};
use lorica_config::ConfigStore;
use lorica_tls::x509::{certificates_in_pem, issuer_among};
use x509_parser::certificate::X509Certificate;

use super::leaf::pem_certificate;
use crate::cert_metadata::stored_issuer_issued;
use crate::db::db_blocking;
use crate::error::ApiError;
use crate::server::AppState;

/// What a backfill wrote.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IssuerBackfill {
    /// Certificates given the authority's issuing CA as their issuer.
    pub filled: usize,
    /// Certificates whose stored issuer had not issued their leaf, and
    /// lost it: rows a release without this rule wrote over (a rollback
    /// that renewed or replaced a leaf, then an upgrade back). A row
    /// whose stored issuer was replaced by the authority's issuing CA
    /// counts here and in `filled`.
    pub cleared: usize,
    /// Certificate rows written, each once whatever it counts in.
    pub written: usize,
}

/// The authority's issuing CA certificate, as a pass fills with it.
struct IssuingCa<'a> {
    /// The authority whose certificates it may fill.
    authority_id: &'a str,
    /// Its DER.
    der: &'a [u8],
}

/// What bringing one certificate's issuer in line changes.
#[derive(Debug, Default)]
struct RowChange {
    /// The stored issuer had not issued the leaf, and is dropped.
    cleared: bool,
    /// The issuer certificate the row is given.
    filled: Option<String>,
}

impl RowChange {
    /// The row's new `issuer_cert_pem`, when it changes.
    fn new_issuer(&self) -> Option<Option<&str>> {
        match (&self.filled, self.cleared) {
            (Some(filled), _) => Some(Some(filled.as_str())),
            (None, true) => Some(None),
            (None, false) => None,
        }
    }
}

impl IssuerBackfill {
    fn count(&mut self, change: &RowChange) {
        self.filled += usize::from(change.filled.is_some());
        self.cleared += usize::from(change.cleared);
        self.written += 1;
    }
}

/// What bringing `cert`'s issuer in line changes, its PEM parsed once.
///
/// With `clear`, a stored issuer that did not issue the leaf, signature
/// checked, is dropped. Then, given `issuing_ca`, a certificate of that
/// authority with no issuer, whose bundle carries no certificate that
/// issued its leaf, takes the issuing CA when it issued the leaf. A
/// certificate of the same name that did not sign the leaf is never taken
/// for its issuer.
fn row_change(cert: &Certificate, clear: bool, issuing_ca: Option<&IssuingCa<'_>>) -> RowChange {
    let bundle: Vec<Vec<u8>> = certificates_in_pem(cert.cert_pem.as_bytes()).unwrap_or_default();
    let leaf: Option<X509Certificate<'_>> = bundle
        .first()
        .and_then(|der: &Vec<u8>| x509_parser::parse_x509_certificate(der).ok())
        .map(|(_, leaf)| leaf);
    let stored_issued_the_leaf: bool = match (&leaf, cert.issuer_cert_pem.as_deref()) {
        (Some(leaf), Some(issuer)) => stored_issuer_issued(leaf, issuer),
        _ => false,
    };
    let cleared: bool = clear && cert.issuer_cert_pem.is_some() && !stored_issued_the_leaf;
    let keeps_an_issuer: bool = cert.issuer_cert_pem.is_some() && !cleared;
    let filled: Option<String> = match (issuing_ca, &leaf) {
        (Some(ca), Some(leaf))
            if !keeps_an_issuer
                && cert.adcs_authority_id.as_deref() == Some(ca.authority_id)
                && issuer_among(leaf, bundle.iter().skip(1).map(Vec::as_slice)).is_none()
                && issuer_among(leaf, [ca.der]).is_some() =>
        {
            Some(pem_certificate(ca.der))
        }
        _ => None,
    };
    RowChange { cleared, filled }
}

/// Write the [`row_change`] of each of `rows` that changes, all of them
/// or, when one write fails, none: inside a savepoint, so a failure in
/// the caller's transaction leaves no row written that the caller,
/// seeing an error, would not announce to the followers.
fn write_changes(
    store: &ConfigStore,
    rows: &[Certificate],
    clear: bool,
    issuing_ca: Option<&IssuingCa<'_>>,
) -> Result<IssuerBackfill, ApiError> {
    let outcome: IssuerBackfill = store.in_savepoint(|store: &ConfigStore| {
        let mut outcome = IssuerBackfill::default();
        for cert in rows {
            let change: RowChange = row_change(cert, clear, issuing_ca);
            let Some(issuer) = change.new_issuer() else {
                continue;
            };
            store.set_certificate_issuer(&cert.id, issuer)?;
            outcome.count(&change);
        }
        Ok::<_, ApiError>(outcome)
    })?;
    if outcome.written > 0 {
        tracing::info!(
            filled = outcome.filled,
            cleared = outcome.cleared,
            "certificate issuers brought in line with their leaves: OCSP stapling asks about \
             each leaf with the certificate that issued it"
        );
    }
    Ok(outcome)
}

/// Give `cert` the issuer certificate `ca_der` when it is `authority`'s,
/// has none, its bundle carries no certificate that issued its leaf, and
/// `ca_der` did, signature checked ([`row_change`]). Returns whether
/// `cert` changed.
pub(super) fn fill_issuer(
    cert: &mut Certificate,
    authority: &AdcsAuthority,
    ca_der: &[u8],
) -> bool {
    let ca = IssuingCa {
        authority_id: &authority.id,
        der: ca_der,
    };
    match row_change(cert, false, Some(&ca)).filled {
        Some(issuer) => {
            cert.issuer_cert_pem = Some(issuer);
            true
        }
        None => false,
    }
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
    let certificates: Vec<Vec<u8>> = certificates_in_pem(text.as_bytes())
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
/// The caller makes the written rows reach the followers as it does for
/// any certificate write ([`AppState::notify_config_changed`]) when
/// [`IssuerBackfill::written`] is not zero. Run it inside the caller's
/// transaction where it has one.
///
/// # Errors
///
/// The store's error reading the authority or the certificates, or
/// writing one, and an unreadable stored issuing CA
/// ([`issuing_ca_der`]).
///
/// ```no_run
/// # fn demo(store: &lorica_config::ConfigStore) -> Result<(), lorica_api::error::ApiError> {
/// let outcome = lorica_api::adcs::backfill_certificate_issuers(store)?;
/// if outcome.written > 0 {
///     // Notify the configuration change, so followers receive the rows.
/// }
/// # Ok(())
/// # }
/// ```
pub fn backfill_certificate_issuers(store: &ConfigStore) -> Result<IssuerBackfill, ApiError> {
    let authority: Option<AdcsAuthority> = store.get_adcs_authority()?;
    let ca_der: Option<Vec<u8>> = match &authority {
        Some(authority) => issuing_ca_der(authority)?,
        None => None,
    };
    let issuing_ca: Option<IssuingCa<'_>> =
        authority
            .as_ref()
            .zip(ca_der.as_deref())
            .map(|(authority, der)| IssuingCa {
                authority_id: &authority.id,
                der,
            });
    write_changes(
        store,
        &store.list_certificates_without_private_keys()?,
        true,
        issuing_ca.as_ref(),
    )
}

/// What an AD CS issuance of `authority` that stored `issued` can change
/// about the issuers, inside the issuance's transaction.
///
/// When the issuance taught the authority its issuing CA
/// (`learned_issuing_ca`), each of the authority's certificates with no
/// issuer whose bundle stops before it may now be filled, and is. Without
/// that, the stored issuing CA is the one every earlier pass already
/// filled with, so only the issued certificate can change: it takes the
/// stored issuing CA when the answer gave none that verifies. Nothing
/// else can have moved, so nothing is cleared.
///
/// # Errors
///
/// As [`backfill_certificate_issuers`].
pub(super) fn fill_issuers_after_issuance(
    store: &ConfigStore,
    authority: &AdcsAuthority,
    issued: &Certificate,
    learned_issuing_ca: bool,
) -> Result<IssuerBackfill, ApiError> {
    let Some(ca_der) = issuing_ca_der(authority)? else {
        return Ok(IssuerBackfill::default());
    };
    let ca = IssuingCa {
        authority_id: &authority.id,
        der: &ca_der,
    };
    if !learned_issuing_ca {
        return write_changes(store, std::slice::from_ref(issued), false, Some(&ca));
    }
    let rows: Vec<Certificate> = store
        .list_certificates_without_private_keys()?
        .into_iter()
        .filter(|cert: &Certificate| cert.adcs_authority_id.as_deref() == Some(&authority.id))
        .collect();
    write_changes(store, &rows, false, Some(&ca))
}

/// The one failure policy of the issuer backfill: logged, never fatal to
/// the write that ran it (an issuance, a save of the authority, a start),
/// which stands whatever the other certificate rows hold. The next start
/// of a node that issues for itself, or the next save of the authority,
/// runs it again. `after` says when it ran, for the log line.
pub(super) fn or_logged(result: Result<IssuerBackfill, ApiError>, after: &str) -> IssuerBackfill {
    result.unwrap_or_else(|err: ApiError| {
        tracing::warn!(
            error = %err,
            "could not bring the certificate issuers in line with their leaves {after}"
        );
        IssuerBackfill::default()
    })
}

/// [`backfill_certificate_issuers`] once, in a transaction of its own,
/// when a node takes up the duties of a node that issues for itself: at
/// the boot of a node that is not a follower, and when a follower leaves
/// the fleet. Then the configuration change that carries the written rows
/// to the followers.
///
/// It fills the certificates issued before issuance stored their issuer,
/// and drops a stored issuer that did not issue its certificate's leaf,
/// which a release without this rule may have left after renewing or
/// replacing the leaf. A failure is logged ([`or_logged`]).
pub async fn backfill_certificate_issuers_at_startup(state: &AppState) {
    let outcome: IssuerBackfill = or_logged(
        db_blocking(&state.store, |store| {
            store.in_transaction(backfill_certificate_issuers)
        })
        .await,
        "at startup",
    );
    if outcome.written > 0 {
        state.notify_config_changed();
    }
}

#[cfg(test)]
mod tests;
