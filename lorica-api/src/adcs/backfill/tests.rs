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

//! Tests for the issuer certificate backfill: which rows it fills and
//! which it leaves, run directly and from each of its three callers
//! (an issuance that learns the issuing CA, a write of the authority,
//! the start of a node that holds it), and that none of those callers
//! fails when it fails.

use std::sync::Arc;

use axum::http::StatusCode;
use chrono::Utc;
use lorica_config::models::Certificate;

use super::{
    backfill_certificate_issuers, backfill_certificate_issuers_at_startup, IssuerBackfill,
};
use crate::adcs::issue::tests::{issuing, web01, Answer, StubAuthority};
use crate::adcs::leaf::pem_certificate;
use crate::adcs::tests::{body, fixture, fixture_on, Fixture, AUTHORITY, PASSWORD};
use crate::tests::{body_json, test_leaf, test_root};

/// The authority's root, which signs leaves directly, and another root
/// carrying its exact name.
struct Pki {
    root_pem: String,
    root: rcgen::Issuer<'static, rcgen::KeyPair>,
    lookalike_pem: String,
    lookalike: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn pki() -> Pki {
    let (root_pem, root) = test_root("Example Root CA");
    let (lookalike_pem, lookalike) = test_root("Example Root CA");
    Pki {
        root_pem,
        root,
        lookalike_pem,
        lookalike,
    }
}

/// The root as the backfill stores it: one normalised PEM block.
fn stored_form(pem: &str) -> String {
    pem_certificate(
        &lorica_tls::x509::first_certificate_in_pem(pem).expect("test setup: a certificate"),
    )
}

fn row(
    id: &str,
    authority_id: Option<&str>,
    cert_pem: String,
    issuer_cert_pem: Option<String>,
) -> Certificate {
    let now = Utc::now();
    Certificate {
        id: id.to_string(),
        domain: "web.example.com".to_string(),
        san_domains: vec!["web.example.com".to_string()],
        fingerprint: format!("fp-{id}"),
        cert_pem,
        key_pem: String::new(),
        issuer: "Example Root CA".to_string(),
        not_before: now,
        not_after: now,
        is_acme: false,
        acme_auto_renew: false,
        created_at: now,
        acme_method: None,
        acme_dns_provider_id: None,
        adcs_authority_id: authority_id.map(str::to_string),
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem,
    }
}

/// An authority written by a SuperAdmin, with `issuing_ca_pem` when
/// given; returns the fixture and the authority's id.
async fn authority(issuing_ca_pem: Option<&str>) -> (Fixture, String) {
    let f = fixture(StubAuthority::new(Answer::DirectFromRoot), None).await;
    let mut request = body(Some(PASSWORD));
    if let Some(pem) = issuing_ca_pem {
        request["issuing_ca_pem"] = serde_json::json!(pem);
    }
    let resp = f.send("PUT", AUTHORITY, &f.admin, Some(request)).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let id = f
        .state
        .store
        .lock()
        .await
        .get_adcs_authority()
        .expect("read")
        .expect("authority")
        .id;
    (f, id)
}

/// One row of each kind the backfill must tell apart. Returns the root
/// PEM an already-filled row carries, in its original bytes.
async fn seed(f: &Fixture, authority_id: &str, pki: &Pki) -> String {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    let leaf = || test_leaf(&pki.root, &key);
    let store = f.state.store.lock().await;
    let rows = [
        row("target", Some(authority_id), leaf(), None),
        row("other-authority", Some("adcs-other"), leaf(), None),
        row("manual", None, leaf(), None),
        row(
            "lookalike",
            Some(authority_id),
            test_leaf(&pki.lookalike, &key),
            None,
        ),
        row(
            "carries-its-issuer",
            Some(authority_id),
            format!("{}{}", leaf(), pki.root_pem),
            None,
        ),
        row(
            "already-filled",
            Some(authority_id),
            leaf(),
            Some(pki.root_pem.clone()),
        ),
        row(
            "stale",
            None,
            test_leaf(&pki.lookalike, &key),
            Some(pki.root_pem.clone()),
        ),
    ];
    for cert in &rows {
        store.create_certificate(cert).expect("test setup: row");
    }
    pki.root_pem.clone()
}

async fn issuer_of(f: &Fixture, id: &str) -> Option<String> {
    f.state
        .store
        .lock()
        .await
        .get_certificate(id)
        .expect("read")
        .expect("row")
        .issuer_cert_pem
}

/// The rows [`seed`] wrote, as the backfill must leave them: only the
/// authority's leaf-only certificate its CA signed is filled, and only
/// the issuer that did not sign its leaf is dropped.
async fn assert_backfilled(f: &Fixture, pki: &Pki, already_filled: &str) {
    assert_eq!(
        issuer_of(f, "target").await,
        Some(stored_form(&pki.root_pem))
    );
    for untouched in [
        "other-authority",
        "manual",
        "lookalike",
        "carries-its-issuer",
    ] {
        assert_eq!(issuer_of(f, untouched).await, None, "{untouched}");
    }
    assert_eq!(
        issuer_of(f, "already-filled").await.as_deref(),
        Some(already_filled),
        "a filled row keeps its bytes"
    );
    assert_eq!(
        issuer_of(f, "stale").await,
        None,
        "it never issued the leaf"
    );
}

#[tokio::test]
async fn the_backfill_fills_exactly_the_certificates_the_issuing_ca_signed() {
    let pki = pki();
    let (f, authority_id) = authority(Some(&pki.root_pem)).await;
    let already_filled = seed(&f, &authority_id, &pki).await;

    let outcome = {
        let store = f.state.store.lock().await;
        backfill_certificate_issuers(&store).expect("backfill")
    };
    assert_eq!(
        outcome,
        IssuerBackfill {
            filled: 1,
            cleared: 1,
            written: 2,
        }
    );
    assert_backfilled(&f, &pki, &already_filled).await;

    let again = {
        let store = f.state.store.lock().await;
        backfill_certificate_issuers(&store).expect("backfill")
    };
    assert_eq!(
        again,
        IssuerBackfill::default(),
        "a second run writes nothing"
    );
}

/// Without an issuing CA certificate nothing is filled, and a stored
/// issuer that never issued its leaf is still dropped.
#[tokio::test]
async fn without_an_issuing_ca_nothing_is_filled() {
    let pki = pki();
    let (f, authority_id) = authority(None).await;
    seed(&f, &authority_id, &pki).await;
    let outcome = {
        let store = f.state.store.lock().await;
        backfill_certificate_issuers(&store).expect("backfill")
    };
    assert_eq!(
        outcome,
        IssuerBackfill {
            filled: 0,
            cleared: 1,
            written: 1,
        }
    );
    assert_eq!(issuer_of(&f, "target").await, None);
}

/// A row whose stored issuer did not sign its leaf, while the
/// authority's issuing CA did, loses the one and takes the other: it
/// counts as cleared and as filled, and as one row written.
#[tokio::test]
async fn a_row_cleared_and_refilled_counts_as_both_and_is_written_once() {
    let pki = pki();
    let (f, authority_id) = authority(Some(&pki.root_pem)).await;
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    f.state
        .store
        .lock()
        .await
        .create_certificate(&row(
            "refilled",
            Some(&authority_id),
            test_leaf(&pki.root, &key),
            Some(pki.lookalike_pem.clone()),
        ))
        .expect("test setup: row");

    let outcome = {
        let store = f.state.store.lock().await;
        backfill_certificate_issuers(&store).expect("backfill")
    };
    assert_eq!(
        outcome,
        IssuerBackfill {
            filled: 1,
            cleared: 1,
            written: 1,
        }
    );
    assert_eq!(
        issuer_of(&f, "refilled").await,
        Some(stored_form(&pki.root_pem))
    );
}

/// A fixture on a database file, with the authority saved without an
/// issuing CA certificate, and a raw connection to that file for a test
/// that breaks a row the store would never write.
async fn on_a_file(stub: Arc<StubAuthority>) -> (Fixture, rusqlite::Connection, tempfile::TempDir) {
    let dir: tempfile::TempDir = tempfile::tempdir().expect("test setup: tempdir");
    let db_path = dir.path().join("lorica.db");
    let key = lorica_config::EncryptionKey::generate().expect("test setup: key");
    let store =
        lorica_config::ConfigStore::open(&db_path, Some(key)).expect("test setup: file store");
    let f = fixture_on(store, stub, None).await;
    let resp = f
        .send("PUT", AUTHORITY, &f.admin, Some(body(Some(PASSWORD))))
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let raw = rusqlite::Connection::open(&db_path).expect("test setup: raw open");
    (f, raw, dir)
}

/// Store an unrelated manual certificate, then make its row unreadable
/// as the store reads certificates: its SAN list is no longer JSON.
async fn an_unreadable_row(f: &Fixture, raw: &rusqlite::Connection, pki: &Pki) {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    f.state
        .store
        .lock()
        .await
        .create_certificate(&row("unreadable", None, test_leaf(&pki.root, &key), None))
        .expect("test setup: row");
    raw.execute(
        "UPDATE certificates SET san_domains = 'not JSON' WHERE id = 'unreadable'",
        [],
    )
    .expect("test setup: row broken");
    assert!(
        f.state
            .store
            .lock()
            .await
            .list_certificates_without_private_keys()
            .is_err(),
        "test setup: the backfill's read fails"
    );
}

/// A backfill whose write of one row fails, after it wrote another,
/// leaves neither written: the authority is saved, announced with no
/// certificate change, and no row holds an issuer no follower was told
/// about. The same backfill without the failure fills both.
#[tokio::test]
async fn a_backfill_that_fails_midway_leaves_no_row_written() {
    let pki = pki();
    let (f, raw, _dir) = on_a_file(StubAuthority::new(Answer::DirectFromRoot)).await;
    let authority_id: String = f
        .state
        .store
        .lock()
        .await
        .get_adcs_authority()
        .expect("read")
        .expect("authority")
        .id;
    // Listed by domain, so `first` is written before `second` fails.
    for (id, domain) in [("first", "a.example.com"), ("second", "b.example.com")] {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        f.state
            .store
            .lock()
            .await
            .create_certificate(&Certificate {
                domain: domain.to_string(),
                ..row(id, Some(&authority_id), test_leaf(&pki.root, &key), None)
            })
            .expect("test setup: row");
    }
    raw.execute_batch(
        "CREATE TRIGGER refuse_second BEFORE UPDATE OF issuer_cert_pem ON certificates \
         WHEN NEW.id = 'second' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    )
    .expect("test setup: the second write fails");

    let mut request = body(None);
    request["issuing_ca_pem"] = serde_json::json!(pki.root_pem);
    let resp = f.send("PUT", AUTHORITY, &f.admin, Some(request)).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    assert_eq!(issuer_of(&f, "first").await, None, "rolled back");
    assert_eq!(issuer_of(&f, "second").await, None);

    raw.execute_batch("DROP TRIGGER refuse_second;")
        .expect("test setup: the failure removed");
    let outcome = {
        let store = f.state.store.lock().await;
        backfill_certificate_issuers(&store).expect("backfill")
    };
    assert_eq!(outcome.written, 2);
    for id in ["first", "second"] {
        assert_eq!(
            issuer_of(&f, id).await,
            Some(stored_form(&pki.root_pem)),
            "{id}"
        );
    }
}

/// A certificate row the backfill cannot read does not stop a SuperAdmin
/// saving the authority, its issuing CA certificate included.
#[tokio::test]
async fn an_unreadable_certificate_row_does_not_block_saving_the_authority() {
    let pki = pki();
    let (f, raw, _dir) = on_a_file(StubAuthority::new(Answer::DirectFromRoot)).await;
    an_unreadable_row(&f, &raw, &pki).await;

    let mut request = body(None);
    request["issuing_ca_pem"] = serde_json::json!(pki.root_pem);
    let resp = f.send("PUT", AUTHORITY, &f.admin, Some(request)).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    let stored = f
        .state
        .store
        .lock()
        .await
        .get_adcs_authority()
        .expect("read")
        .expect("authority")
        .issuing_ca_pem;
    assert_eq!(
        stored.as_deref().map(str::trim_end),
        Some(pki.root_pem.trim_end()),
        "saved as given, but for the trailing newline"
    );
}

/// An issuance that learns the issuing CA, whose backfill of the earlier
/// certificates fails on a row it cannot read, still answers the
/// certificate and stores it with its issuer.
#[tokio::test]
async fn an_issuance_whose_backfill_fails_still_stores_its_certificate() {
    let pki = pki();
    let stub: Arc<StubAuthority> = StubAuthority::new(Answer::DirectFromRoot);
    let (f, raw, _dir) = on_a_file(Arc::clone(&stub)).await;
    an_unreadable_row(&f, &raw, &pki).await;

    let response = f.issue(web01()).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let id = body_json(response).await["data"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    assert_eq!(issuer_of(&f, &id).await, Some(stub.root_pem()));
    let learned = f
        .state
        .store
        .lock()
        .await
        .get_adcs_authority()
        .expect("read")
        .expect("authority")
        .issuing_ca_pem;
    assert_eq!(
        learned,
        Some(stub.root_pem()),
        "the issuance learned its CA"
    );
}

/// A SuperAdmin giving the authority its issuing CA certificate fills
/// the certificates it signed.
#[tokio::test]
async fn writing_the_issuing_ca_fills_the_certificates_it_signed() {
    let pki = pki();
    let (f, authority_id) = authority(None).await;
    let already_filled = seed(&f, &authority_id, &pki).await;
    let mut request = body(None);
    request["issuing_ca_pem"] = serde_json::json!(pki.root_pem);
    let resp = f.send("PUT", AUTHORITY, &f.admin, Some(request)).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    assert_backfilled(&f, &pki, &already_filled).await;
}

/// The start of a node holding the authority fills the certificates
/// issued before issuance stored their issuer.
#[tokio::test]
async fn the_startup_pass_fills_the_certificates_issued_before() {
    let pki = pki();
    let (f, authority_id) = authority(Some(&pki.root_pem)).await;
    let already_filled = seed(&f, &authority_id, &pki).await;
    backfill_certificate_issuers_at_startup(&f.state).await;
    assert_backfilled(&f, &pki, &already_filled).await;
}

/// An issuance that learns the issuing CA fills the earlier certificate
/// it signed, stored before issuance kept the issuer.
#[tokio::test]
async fn learning_the_issuing_ca_fills_the_earlier_certificates() {
    let stub: Arc<StubAuthority> = StubAuthority::new(Answer::DirectFromRoot);
    let f = issuing(&stub, None).await;
    let first = body_json(f.issue(web01()).await).await["data"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    // As 1.11.2 left them: the leaf alone, no issuer beside it, and an
    // authority that never learned its CA.
    {
        let store = f.state.store.lock().await;
        let mut cert = store.get_certificate(&first).expect("read").expect("row");
        cert.issuer_cert_pem = None;
        store
            .update_certificate(&cert)
            .expect("test setup: no issuer");
        let mut authority = store
            .get_adcs_authority()
            .expect("read")
            .expect("authority");
        authority.issuing_ca_pem = None;
        store
            .upsert_adcs_authority(&authority)
            .expect("test setup: no issuing CA");
    }

    let second = body_json(f.issue(web01()).await).await["data"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    assert_ne!(first, second);
    assert_eq!(issuer_of(&f, &first).await, Some(stub.root_pem()));
    assert_eq!(issuer_of(&f, &second).await, Some(stub.root_pem()));
}
