//! Certificate CRUD methods on `ConfigStore`.
//!
//! Certificate private keys (`key_pem`) are encrypted at rest using the
//! encryption helpers in `super` when an encryption key is configured.

use chrono::Utc;
use rusqlite::{params, OptionalExtension};

use super::row_helpers::parse_datetime;
use super::ConfigStore;
use crate::error::{ConfigError, Result};
use crate::models::*;

impl ConfigStore {
    /// Insert a new certificate. The `key_pem` field is encrypted at rest if an encryption key is configured.
    pub fn create_certificate(&self, cert: &Certificate) -> Result<()> {
        let san_json = serde_json::to_string(&cert.san_domains)
            .map_err(|e| ConfigError::Validation(e.to_string()))?;
        let encrypted_key = self.encrypt_key_pem(&cert.key_pem)?;
        self.conn.execute(
            "INSERT INTO certificates (id, domain, san_domains, fingerprint, cert_pem, key_pem,
             issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
             acme_method, acme_dns_provider_id, adcs_authority_id, adcs_template,
             adcs_template_oid, adcs_request_id, acme_contact_email, issuer_cert_pem)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
             ?17, ?18, ?19, ?20)",
            params![
                cert.id,
                cert.domain,
                san_json,
                cert.fingerprint,
                cert.cert_pem,
                encrypted_key,
                cert.issuer,
                cert.not_before.to_rfc3339(),
                cert.not_after.to_rfc3339(),
                cert.is_acme,
                cert.acme_auto_renew,
                cert.created_at.to_rfc3339(),
                cert.acme_method,
                cert.acme_dns_provider_id,
                cert.adcs_authority_id,
                cert.adcs_template,
                cert.adcs_template_oid,
                cert.adcs_request_id,
                cert.acme_contact_email,
                cert.issuer_cert_pem,
            ],
        )?;
        Ok(())
    }

    /// Fetch a certificate by ID, or `None` if not found. Decrypts `key_pem` transparently.
    pub fn get_certificate(&self, id: &str) -> Result<Option<Certificate>> {
        self.conn
            .query_row(
                "SELECT id, domain, san_domains, fingerprint, cert_pem, key_pem,
                 issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
                 acme_method, acme_dns_provider_id, adcs_authority_id, adcs_template,
                 adcs_template_oid, adcs_request_id, acme_contact_email, issuer_cert_pem
                 FROM certificates WHERE id = ?1",
                params![id],
                |row| Ok(self.row_to_certificate(row)),
            )
            .optional()?
            .transpose()
    }

    /// List all certificates, ordered by domain. Decrypts `key_pem` transparently.
    pub fn list_certificates(&self) -> Result<Vec<Certificate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, domain, san_domains, fingerprint, cert_pem, key_pem,
             issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
             acme_method, acme_dns_provider_id, adcs_authority_id, adcs_template,
             adcs_template_oid, adcs_request_id, acme_contact_email, issuer_cert_pem
             FROM certificates ORDER BY domain",
        )?;
        let rows = stmt.query_map([], |row| Ok(self.row_to_certificate(row)))?;
        let mut certs = Vec::new();
        for r in rows {
            certs.push(r??);
        }
        Ok(certs)
    }

    /// Every certificate, ordered by domain, with `key_pem` left EMPTY
    /// on every row: the private key is neither read nor decrypted.
    ///
    /// For the listing views, which never carry a key and used to
    /// decrypt every one under the config lock only to drop it. A row
    /// from here must not reach anything that serves TLS, exports a
    /// bundle or writes the row back, since each of those would act on
    /// an empty key; [`ConfigStore::list_certificates`] is theirs.
    pub fn list_certificates_without_private_keys(&self) -> Result<Vec<Certificate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, domain, san_domains, fingerprint, cert_pem,
             issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
             acme_method, acme_dns_provider_id, adcs_authority_id, adcs_template,
             adcs_template_oid, adcs_request_id, acme_contact_email, issuer_cert_pem
             FROM certificates ORDER BY domain",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((|| -> Result<Certificate> {
                let san_json: String = row.get(2)?;
                let san_domains: Vec<String> = serde_json::from_str(&san_json)
                    .map_err(|e| ConfigError::Corrupt(format!("invalid san_domains JSON: {e}")))?;
                Ok(Certificate {
                    id: row.get(0)?,
                    domain: row.get(1)?,
                    san_domains,
                    fingerprint: row.get(3)?,
                    cert_pem: row.get(4)?,
                    key_pem: String::new(),
                    issuer: row.get(5)?,
                    not_before: parse_datetime(&row.get::<_, String>(6)?)?,
                    not_after: parse_datetime(&row.get::<_, String>(7)?)?,
                    is_acme: row.get(8)?,
                    acme_auto_renew: row.get(9)?,
                    created_at: parse_datetime(&row.get::<_, String>(10)?)?,
                    acme_method: row.get(11)?,
                    acme_dns_provider_id: row.get(12)?,
                    adcs_authority_id: row.get(13)?,
                    adcs_template: row.get(14)?,
                    adcs_template_oid: row.get(15)?,
                    adcs_request_id: row.get(16)?,
                    acme_contact_email: row.get(17)?,
                    issuer_cert_pem: row.get(18)?,
                })
            })())
        })?;
        let mut certs = Vec::new();
        for r in rows {
            certs.push(r??);
        }
        Ok(certs)
    }

    /// Update an existing certificate. Re-encrypts `key_pem` at rest.
    pub fn update_certificate(&self, cert: &Certificate) -> Result<()> {
        let san_json = serde_json::to_string(&cert.san_domains)
            .map_err(|e| ConfigError::Validation(e.to_string()))?;
        let encrypted_key = self.encrypt_key_pem(&cert.key_pem)?;
        let changed = self.conn.execute(
            "UPDATE certificates SET domain=?2, san_domains=?3, fingerprint=?4,
             cert_pem=?5, key_pem=?6, issuer=?7, not_before=?8, not_after=?9,
             is_acme=?10, acme_auto_renew=?11, acme_method=?12,
             acme_dns_provider_id=?13, adcs_authority_id=?14, adcs_template=?15,
             adcs_template_oid=?16, adcs_request_id=?17, acme_contact_email=?18,
             issuer_cert_pem=?19
             WHERE id=?1",
            params![
                cert.id,
                cert.domain,
                san_json,
                cert.fingerprint,
                cert.cert_pem,
                encrypted_key,
                cert.issuer,
                cert.not_before.to_rfc3339(),
                cert.not_after.to_rfc3339(),
                cert.is_acme,
                cert.acme_auto_renew,
                cert.acme_method,
                cert.acme_dns_provider_id,
                cert.adcs_authority_id,
                cert.adcs_template,
                cert.adcs_template_oid,
                cert.adcs_request_id,
                cert.acme_contact_email,
                cert.issuer_cert_pem,
            ],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("certificate {}", cert.id)));
        }
        Ok(())
    }

    /// Set or clear the issuer certificate of certificate `id`
    /// (`issuer_cert_pem`), and nothing else: no other column is read or
    /// rewritten, and the private key is neither decrypted nor
    /// re-encrypted.
    ///
    /// The row reaches the followers as any certificate write does: the
    /// column is part of the canonical blob, so the caller notifies the
    /// configuration change and the next round carries it.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NotFound`] when no certificate has that id, and the
    /// database's error.
    pub fn set_certificate_issuer(&self, id: &str, issuer_cert_pem: Option<&str>) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE certificates SET issuer_cert_pem = ?2 WHERE id = ?1",
            params![id, issuer_cert_pem],
        )?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("certificate {id}")));
        }
        Ok(())
    }

    /// Reassign all routes referencing `old_cert_id` to `new_cert_id`.
    /// Returns the number of routes updated.
    ///
    /// The `updated_at` timestamp is produced from Rust as an RFC3339
    /// string rather than delegating to SQLite's `datetime('now')`:
    /// SQLite would write the SQL-plain format `2026-04-17 19:13:17`
    /// which is NOT RFC3339 (no `T` separator, no timezone), and the
    /// next config reload would fail to deserialise the row, crash-
    /// looping every worker. Seen in the wild during an ACME renewal
    /// on 2026-04-17 - see `docs/backlog.md` entry #7.
    pub fn reassign_certificate(&self, old_cert_id: &str, new_cert_id: &str) -> Result<usize> {
        let now_rfc3339 = Utc::now().to_rfc3339();
        let updated = self.conn.execute(
            "UPDATE routes SET certificate_id = ?1, updated_at = ?2 WHERE certificate_id = ?3",
            params![new_cert_id, now_rfc3339, old_cert_id],
        )?;
        Ok(updated)
    }

    /// The ids of the certificates something on this node uses: the one
    /// each route serves, and every certificate a stream names
    /// ([`Stream::certificate_references`]: the ones it terminates with
    /// and the client certificate it presents to its backends).
    ///
    /// The set the renewal loop renews and the startup purge keeps. It
    /// reads the same stream references as the certificate delete
    /// guard, so a certificate the API refuses to delete is never
    /// treated as unused.
    pub fn certificate_ids_in_use(&self) -> Result<std::collections::HashSet<String>> {
        let mut in_use: std::collections::HashSet<String> = self
            .list_routes()?
            .into_iter()
            .filter_map(|route| route.certificate_id)
            .collect();
        for stream in self.list_streams()? {
            in_use.extend(
                stream
                    .certificate_references()
                    .into_iter()
                    .map(str::to_string),
            );
        }
        Ok(in_use)
    }

    /// Delete a certificate by ID. Returns `NotFound` if the ID does not exist.
    pub fn delete_certificate(&self, id: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM certificates WHERE id=?1", params![id])?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("certificate {id}")));
        }
        Ok(())
    }

    /// Convert a certificate row into a `Certificate`, decrypting `key_pem`.
    /// This depends on `self` for access to the encryption helpers, so it
    /// stays as a method rather than a free function in `row_helpers`.
    pub(super) fn row_to_certificate(&self, row: &rusqlite::Row<'_>) -> Result<Certificate> {
        let san_json: String = row.get(2)?;
        let san_domains: Vec<String> = serde_json::from_str(&san_json)
            .map_err(|e| ConfigError::Corrupt(format!("invalid san_domains JSON: {e}")))?;
        let key_pem_raw: Vec<u8> = row.get(5)?;
        let key_pem = self.decrypt_key_pem(&key_pem_raw)?;
        let acme_method: Option<String> = row.get(12)?;
        let acme_dns_provider_id: Option<String> = row.get(13)?;
        Ok(Certificate {
            id: row.get(0)?,
            domain: row.get(1)?,
            san_domains,
            fingerprint: row.get(3)?,
            cert_pem: row.get(4)?,
            key_pem,
            issuer: row.get(6)?,
            not_before: parse_datetime(&row.get::<_, String>(7)?)?,
            not_after: parse_datetime(&row.get::<_, String>(8)?)?,
            is_acme: row.get(9)?,
            acme_auto_renew: row.get(10)?,
            created_at: parse_datetime(&row.get::<_, String>(11)?)?,
            acme_method,
            acme_dns_provider_id,
            adcs_authority_id: row.get(14)?,
            adcs_template: row.get(15)?,
            adcs_template_oid: row.get(16)?,
            adcs_request_id: row.get(17)?,
            acme_contact_email: row.get(18)?,
            issuer_cert_pem: row.get(19)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::models::{
        sample_stream, StreamMatchRule, StreamMatcher, StreamProtocol, StreamTlsMode,
        StreamTlsTerminate, StreamUpstreamTls,
    };
    use crate::ConfigStore;

    /// A certificate only a stream names is in use, whether the stream
    /// serves it or presents it to its backends. The renewal loop read
    /// routes alone and never renewed it (B2).
    #[test]
    fn a_certificate_only_a_stream_names_is_in_use() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut stream = sample_stream("pg", "pg", StreamProtocol::Tcp, 5433);
        stream.tls_mode = StreamTlsMode::Terminate;
        stream.match_rules = vec![StreamMatchRule {
            name: "db".to_string(),
            matcher: StreamMatcher::Tls {
                server_names: vec!["db.example.com".to_string()],
                alpn: Vec::new(),
            },
        }];
        stream.tls_terminate = Some(StreamTlsTerminate {
            certificate_ids: vec!["served".to_string()],
            client_auth: None,
        });
        stream.upstream_tls = Some(StreamUpstreamTls {
            client_certificate_id: Some("presented".to_string()),
            ..StreamUpstreamTls::default()
        });
        store
            .create_stream(&stream)
            .expect("test setup: stream stored");

        let in_use = store.certificate_ids_in_use().expect("in-use set");
        assert!(in_use.contains("served"));
        assert!(in_use.contains("presented"));
        assert_eq!(in_use.len(), 2);
    }

    /// A closure that panics inside a savepoint leaves its writes undone
    /// and the connection outside any transaction, ready for the next.
    #[test]
    fn a_panic_inside_a_savepoint_leaves_nothing_open() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let now = chrono::Utc::now();
        store
            .create_certificate(&crate::models::Certificate {
                id: "c-1".to_string(),
                domain: "web.example.com".to_string(),
                san_domains: vec!["web.example.com".to_string()],
                fingerprint: "fp".to_string(),
                cert_pem: "leaf".to_string(),
                key_pem: "key".to_string(),
                issuer: "Test Root".to_string(),
                not_before: now,
                not_after: now,
                is_acme: false,
                acme_auto_renew: false,
                created_at: now,
                acme_method: None,
                acme_dns_provider_id: None,
                adcs_authority_id: None,
                adcs_template: None,
                adcs_template_oid: None,
                adcs_request_id: None,
                acme_contact_email: None,
                issuer_cert_pem: None,
            })
            .expect("test setup: certificate");

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: crate::Result<()> = store.in_savepoint(|store: &ConfigStore| {
                store.set_certificate_issuer("c-1", Some("written then undone"))?;
                panic!("a closure that panics");
            });
        }));
        assert!(unwound.is_err(), "test setup: the closure panicked");
        assert!(store.conn.is_autocommit(), "no transaction left open");
        let stored = store.get_certificate("c-1").expect("reads").expect("row");
        assert_eq!(stored.issuer_cert_pem, None, "the write was undone");
        store
            .in_transaction(|store: &ConfigStore| store.set_certificate_issuer("c-1", Some("kept")))
            .expect("a transaction opens after it");
        let stored = store.get_certificate("c-1").expect("reads").expect("row");
        assert_eq!(stored.issuer_cert_pem.as_deref(), Some("kept"));
    }

    /// The issuer writer changes what a whole-row update making the same
    /// change does, so the canonical blob the followers receive, and the
    /// generation a notified change moves, come out the same; and it
    /// leaves the key as it was.
    #[test]
    fn the_issuer_writer_changes_what_a_row_update_changes() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let now = chrono::Utc::now();
        let cert = crate::models::Certificate {
            id: "c-1".to_string(),
            domain: "web.example.com".to_string(),
            san_domains: vec!["web.example.com".to_string()],
            fingerprint: "fp".to_string(),
            cert_pem: "leaf".to_string(),
            key_pem: "key".to_string(),
            issuer: "Test Root".to_string(),
            not_before: now,
            not_after: now,
            is_acme: false,
            acme_auto_renew: false,
            created_at: now,
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: Some("adcs-1".to_string()),
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        };
        store
            .create_certificate(&cert)
            .expect("test setup: certificate");
        let blob = |store: &ConfigStore| {
            crate::canonical::encode_canonical(
                &crate::canonical::canonical_config(store).expect("canonical config"),
            )
            .expect("encode")
        };
        let issuer = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";
        let before = blob(&store);
        store
            .update_certificate(&crate::models::Certificate {
                issuer_cert_pem: Some(issuer.to_string()),
                ..cert.clone()
            })
            .expect("whole-row update");
        let updated = blob(&store);
        assert_ne!(updated, before, "the column is replicated");
        store.update_certificate(&cert).expect("test setup: back");
        assert_eq!(blob(&store), before);

        store
            .set_certificate_issuer("c-1", Some(issuer))
            .expect("issuer set");
        assert_eq!(blob(&store), updated);
        let stored = store.get_certificate("c-1").expect("reads").expect("row");
        assert_eq!(stored.issuer_cert_pem.as_deref(), Some(issuer));
        assert_eq!(stored.key_pem, cert.key_pem);
        store
            .set_certificate_issuer("c-1", None)
            .expect("issuer cleared");
        assert_eq!(blob(&store), before);
        assert!(matches!(
            store.set_certificate_issuer("absent", None),
            Err(crate::ConfigError::NotFound(_))
        ));
    }
}
