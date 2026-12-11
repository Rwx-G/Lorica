//! The last renewal attempt of each certificate on `ConfigStore`
//! (`certificate_renewals`, migrations 83 and 84).

use std::collections::HashMap;
use std::str::FromStr;

use rusqlite::{params, OptionalExtension};

use super::row_helpers::parse_datetime;
use super::ConfigStore;
use crate::error::{ConfigError, Result};
use crate::models::{CertificateRenewal, RenewalOutcome};

impl ConfigStore {
    /// Record `renewal` as its certificate's last attempt, replacing the
    /// one before, with the fingerprint of the leaf the certificate holds
    /// as it is recorded: the leaf a failure describes. A certificate
    /// deleted meanwhile records nothing: the attempt describes a row
    /// that is gone.
    pub fn record_certificate_renewal(&self, renewal: &CertificateRenewal) -> Result<()> {
        self.conn.execute(
            "INSERT INTO certificate_renewals
                 (certificate_id, attempted_at, outcome, error_class, leaf_fingerprint)
             SELECT ?1, ?2, ?3, ?4, fingerprint FROM certificates WHERE id = ?1
             ON CONFLICT(certificate_id) DO UPDATE SET
                 attempted_at = excluded.attempted_at,
                 outcome = excluded.outcome,
                 error_class = excluded.error_class,
                 leaf_fingerprint = excluded.leaf_fingerprint",
            params![
                renewal.certificate_id,
                renewal.attempted_at.to_rfc3339(),
                renewal.outcome.as_str(),
                renewal.error_class,
            ],
        )?;
        Ok(())
    }

    /// Forget the last renewal attempt of certificate `id`: its PEM was
    /// replaced, so the attempt describes a certificate no longer served.
    pub fn forget_certificate_renewal(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM certificate_renewals WHERE certificate_id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// Forget the last renewal attempt of each certificate of `ids` whose
    /// attempt failed, leaving any other outcome: nothing will retry
    /// them, so the failure would stay on the certificate views for good.
    /// Returns how many records went.
    pub fn forget_failed_certificate_renewals(&self, ids: &[&str]) -> Result<usize> {
        let mut stmt = self.conn.prepare(
            "DELETE FROM certificate_renewals WHERE certificate_id = ?1 AND outcome = ?2",
        )?;
        let mut forgotten = 0;
        for id in ids {
            forgotten += stmt.execute(params![id, RenewalOutcome::Failed.as_str()])?;
        }
        Ok(forgotten)
    }

    /// The last renewal attempt of every certificate that has one, by
    /// certificate id. A failed attempt is returned only while its
    /// certificate still holds the leaf it was made on
    /// (`SHOWN_ATTEMPTS`).
    pub fn list_certificate_renewals(&self) -> Result<HashMap<String, CertificateRenewal>> {
        let mut stmt = self.conn.prepare(SHOWN_ATTEMPTS)?;
        let rows = stmt.query_map(params![RenewalOutcome::Failed.as_str()], read_row)?;
        let mut renewals = HashMap::new();
        for row in rows {
            let renewal = decode(row?)?;
            renewals.insert(renewal.certificate_id.clone(), renewal);
        }
        Ok(renewals)
    }

    /// The last renewal attempt of certificate `id`, when one is
    /// recorded and, for a failure, still describes the leaf the
    /// certificate holds (`SHOWN_ATTEMPTS`).
    pub fn get_certificate_renewal(&self, id: &str) -> Result<Option<CertificateRenewal>> {
        self.conn
            .query_row(
                &format!("{SHOWN_ATTEMPTS} AND r.certificate_id = ?2"),
                params![RenewalOutcome::Failed.as_str(), id],
                read_row,
            )
            .optional()?
            .map(decode)
            .transpose()
    }
}

/// The attempts the reads return: every one but a failure made on a leaf
/// other than the one its certificate holds now. That leaf was replaced
/// since, by a renewal, an upload or an import, or under a release that
/// kept no record, and the failure says nothing of the one in service.
/// `?1` is the stored word of a failure.
const SHOWN_ATTEMPTS: &str = "SELECT r.certificate_id, r.attempted_at, r.outcome, r.error_class
     FROM certificate_renewals r JOIN certificates c ON c.id = r.certificate_id
     WHERE (r.outcome != ?1 OR r.leaf_fingerprint = c.fingerprint)";

/// A row's columns as stored: id, attempted_at, outcome, error_class.
type RenewalRow = (String, String, String, Option<String>);

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RenewalRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn decode(
    (certificate_id, attempted_at, outcome, error_class): RenewalRow,
) -> Result<CertificateRenewal> {
    let outcome = RenewalOutcome::from_str(&outcome).map_err(|_| {
        ConfigError::Corrupt(format!(
            "stored renewal outcome {outcome:?} of certificate {certificate_id} is not one Lorica writes"
        ))
    })?;
    Ok(CertificateRenewal {
        attempted_at: parse_datetime(&attempted_at)?,
        certificate_id,
        outcome,
        error_class,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Certificate;

    fn stored_certificate(store: &ConfigStore, id: &str) {
        let now = chrono::Utc::now();
        let cert: Certificate = serde_json::from_value(serde_json::json!({
            "id": id,
            "domain": format!("{id}.example.com"),
            "san_domains": [],
            "fingerprint": id,
            "cert_pem": "---CERT---",
            "key_pem": "---KEY---",
            "issuer": "test",
            "not_before": now,
            "not_after": now + chrono::Duration::days(30),
            "is_acme": true,
            "acme_auto_renew": true,
            "created_at": now,
        }))
        .expect("a certificate");
        store.create_certificate(&cert).expect("stored");
    }

    fn attempt(id: &str, outcome: RenewalOutcome, error_class: Option<&str>) -> CertificateRenewal {
        CertificateRenewal {
            certificate_id: id.to_string(),
            attempted_at: chrono::Utc::now(),
            outcome,
            error_class: error_class.map(str::to_string),
        }
    }

    #[test]
    fn the_last_attempt_replaces_the_one_before_and_goes_with_its_certificate() {
        let store = ConfigStore::open_in_memory().expect("store");
        stored_certificate(&store, "cert-1");
        stored_certificate(&store, "cert-2");

        let failed = attempt("cert-1", RenewalOutcome::Failed, Some("rate_limited"));
        store.record_certificate_renewal(&failed).expect("recorded");
        let renewed = attempt("cert-1", RenewalOutcome::Renewed, None);
        store
            .record_certificate_renewal(&renewed)
            .expect("recorded");
        let pending = attempt("cert-2", RenewalOutcome::Pending, None);
        store
            .record_certificate_renewal(&pending)
            .expect("recorded");

        let listed = store.list_certificate_renewals().expect("listed");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed["cert-1"].outcome, RenewalOutcome::Renewed);
        assert_eq!(listed["cert-1"].error_class, None);
        assert_eq!(
            store.get_certificate_renewal("cert-2").expect("read"),
            Some(CertificateRenewal {
                attempted_at: listed["cert-2"].attempted_at,
                ..pending
            })
        );

        store.delete_certificate("cert-1").expect("deleted");
        assert_eq!(store.get_certificate_renewal("cert-1").expect("read"), None);
        store
            .record_certificate_renewal(&failed)
            .expect("an attempt on a deleted certificate is no error");
        assert_eq!(store.get_certificate_renewal("cert-1").expect("read"), None);
    }

    #[test]
    fn a_forgotten_attempt_reads_as_none_and_only_failures_go_in_bulk() {
        let store = ConfigStore::open_in_memory().expect("store");
        for id in ["cert-1", "cert-2", "cert-3"] {
            stored_certificate(&store, id);
        }
        store
            .record_certificate_renewal(&attempt("cert-1", RenewalOutcome::Renewed, None))
            .expect("recorded");
        store
            .forget_certificate_renewal("cert-1")
            .expect("forgotten");
        assert_eq!(store.get_certificate_renewal("cert-1").expect("read"), None);

        store
            .record_certificate_renewal(&attempt("cert-2", RenewalOutcome::Failed, Some("order")))
            .expect("recorded");
        store
            .record_certificate_renewal(&attempt("cert-3", RenewalOutcome::Pending, None))
            .expect("recorded");
        let forgotten = store
            .forget_failed_certificate_renewals(&["cert-2", "cert-3"])
            .expect("forgotten");
        assert_eq!(forgotten, 1);
        assert_eq!(store.get_certificate_renewal("cert-2").expect("read"), None);
        assert_eq!(
            store
                .get_certificate_renewal("cert-3")
                .expect("read")
                .map(|r| r.outcome),
            Some(RenewalOutcome::Pending)
        );
    }

    /// A failure stops reading back once the certificate holds another
    /// leaf, whatever wrote it and whatever its `notBefore`; any other
    /// outcome stays, since it says nothing wrong of the new leaf.
    #[test]
    fn a_failure_on_a_leaf_since_replaced_is_not_returned() {
        let store = ConfigStore::open_in_memory().expect("store");
        stored_certificate(&store, "cert-1");
        stored_certificate(&store, "cert-2");
        store
            .record_certificate_renewal(&attempt("cert-1", RenewalOutcome::Failed, Some("order")))
            .expect("recorded");
        store
            .record_certificate_renewal(&attempt("cert-2", RenewalOutcome::Renewed, None))
            .expect("recorded");
        for id in ["cert-1", "cert-2"] {
            let mut cert = store.get_certificate(id).expect("read").expect("stored");
            cert.fingerprint = format!("{id}-next-leaf");
            cert.not_before = chrono::Utc::now() - chrono::Duration::days(1);
            store.update_certificate(&cert).expect("updated");
        }

        assert_eq!(store.get_certificate_renewal("cert-1").expect("read"), None);
        let listed = store.list_certificate_renewals().expect("listed");
        assert!(!listed.contains_key("cert-1"), "{listed:?}");
        assert_eq!(listed["cert-2"].outcome, RenewalOutcome::Renewed);

        store
            .record_certificate_renewal(&attempt("cert-1", RenewalOutcome::Failed, Some("order")))
            .expect("recorded");
        assert_eq!(
            store
                .get_certificate_renewal("cert-1")
                .expect("read")
                .map(|r| r.outcome),
            Some(RenewalOutcome::Failed),
            "a failure on the leaf in service"
        );
    }

    #[test]
    fn every_outcome_reads_back_as_written() {
        use strum::IntoEnumIterator as _;
        let store = ConfigStore::open_in_memory().expect("store");
        stored_certificate(&store, "cert-1");
        for outcome in RenewalOutcome::iter() {
            store
                .record_certificate_renewal(&attempt("cert-1", outcome, None))
                .expect("recorded");
            assert_eq!(
                store
                    .get_certificate_renewal("cert-1")
                    .expect("read")
                    .map(|r| r.outcome),
                Some(outcome)
            );
        }
    }
}
