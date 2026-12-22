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

//! Lorica: what the backend connector verifies and resumes, against a
//! TLS backend on a real socket. An integration test because the
//! connector's unit tests compile a verifier that accepts anything
//! whenever a peer turns a check off (`rustls_no_verify`), and a peer
//! with a check off is what most of these tests are about. The per-peer
//! CA cases are unit tests in the connector: nothing outside
//! `lorica-core` can build a per-peer CA list under rustls.

#[path = "utils/tls_backend.rs"]
mod tls_backend;

use lorica_core::connectors::{ConnectorOptions, TransportConnector};
use lorica_core::upstreams::peer::HttpPeer;
use rustls::HandshakeKind;
use tls_backend::{read_the_byte, Authority, Backend, Files, Outcome, BACKEND_NAME};

fn connector(ca_file: Option<String>, crl_file: Option<String>) -> TransportConnector {
    let mut options = ConnectorOptions::new(0);
    options.ca_file = ca_file;
    options.crl_file = crl_file;
    TransportConnector::new(Some(options))
}

fn peer(backend: &Backend, sni: &str) -> HttpPeer {
    HttpPeer::new(backend.addr, true, sni.to_string()).expect("test setup: a peer")
}

/// Connects `peer` through `connector`, reads the backend's byte, and
/// returns how the backend saw the connection. A refusal on either side
/// is an `Err`.
async fn exchange(
    backend: &mut Backend,
    connector: &TransportConnector,
    peer: &HttpPeer,
) -> Outcome {
    let client = match connector.new_stream(peer).await {
        Ok(mut stream) => read_the_byte(&mut stream).await,
        Err(e) => Err(e.to_string()),
    };
    let seen = backend.outcome().await;
    client.and(seen)
}

/// The CRL applies with the hostname check off, as it does with it on.
/// Upstream builds that path's verifier from the roots alone, so a
/// revoked backend certificate was accepted there.
#[tokio::test]
async fn a_revoked_backend_is_refused_without_the_hostname_check() {
    let ca = Authority::new("Test CA");
    let files = Files::new("revoked-skip-hostname");
    let connector = connector(
        Some(files.write("ca.pem", &ca.pem)),
        Some(files.write("crl.pem", &ca.crl(&[7]))),
    );

    let mut revoked = Backend::start(&ca.leaf(7), None).await;
    let mut checked = peer(&revoked, BACKEND_NAME);
    assert!(
        exchange(&mut revoked, &connector, &checked).await.is_err(),
        "the default path refuses a revoked certificate"
    );
    checked.options.verify_hostname = false;
    let outcome = exchange(&mut revoked, &connector, &checked).await;
    assert!(
        outcome.is_err(),
        "a revoked certificate is refused with the hostname check off: {outcome:?}"
    );

    let mut valid = Backend::start(&ca.leaf(8), None).await;
    let mut wrong_name = peer(&valid, "other.example");
    wrong_name.options.verify_hostname = false;
    assert_eq!(
        exchange(&mut valid, &connector, &wrong_name).await,
        Ok(HandshakeKind::Full),
        "a certificate the CRL does not list passes, whatever its name"
    );
}

/// A CRL reload reaches the configurations derived for a peer and the
/// sessions they stored: after it, a certificate the new CRL revokes is
/// refused, though a session for it was cached.
#[tokio::test]
async fn a_crl_reload_reaches_derived_configurations() {
    let ca = Authority::new("Test CA");
    let files = Files::new("reload-derived");
    let crl_file = files.write("crl.pem", &ca.crl(&[]));
    let connector = connector(Some(files.write("ca.pem", &ca.pem)), Some(crl_file.clone()));
    let mut backend = Backend::start(&ca.leaf(7), None).await;
    let mut no_hostname_check = peer(&backend, BACKEND_NAME);
    no_hostname_check.options.verify_hostname = false;

    assert_eq!(
        exchange(&mut backend, &connector, &no_hostname_check).await,
        Ok(HandshakeKind::Full)
    );
    assert_eq!(
        exchange(&mut backend, &connector, &no_hostname_check).await,
        Ok(HandshakeKind::Resumed),
        "the session is cached before the reload"
    );

    std::fs::write(&crl_file, ca.crl(&[7])).expect("test setup: the new CRL");
    connector.reload_crl().expect("the CRL reloads");
    let outcome = exchange(&mut backend, &connector, &no_hostname_check).await;
    assert!(
        outcome.is_err(),
        "the reloaded CRL refuses the certificate: {outcome:?}"
    );
}

/// A CRL reload keeps the connector's own client certificate. Lorica's
/// rebuild used to drop it, so a backend asking for one refused every
/// connection after the first reload.
#[tokio::test]
async fn a_crl_reload_keeps_the_client_certificate() {
    let ca = Authority::new("Test CA");
    let client = ca.leaf(9);
    let files = Files::new("reload-client-cert");
    let mut options = ConnectorOptions::new(0);
    options.ca_file = Some(files.write("ca.pem", &ca.pem));
    options.crl_file = Some(files.write("crl.pem", &ca.crl(&[])));
    options.cert_key_file = Some((
        files.write("client.pem", &client.cert_pem),
        files.write("client.key", &client.key_pem),
    ));
    let connector = TransportConnector::new(Some(options));
    let mut backend = Backend::start(&ca.leaf(7), Some(&ca)).await;
    let checked = peer(&backend, BACKEND_NAME);

    assert_eq!(
        exchange(&mut backend, &connector, &checked).await,
        Ok(HandshakeKind::Full),
        "the backend accepts the connector's client certificate"
    );
    connector.reload_crl().expect("the CRL reloads");
    let outcome = exchange(&mut backend, &connector, &checked).await;
    assert!(
        outcome.is_ok(),
        "the client certificate survives the reload: {outcome:?}"
    );
}

/// A session a backend was given with verification off says nothing of
/// its certificate: a peer that verifies does not resume it.
#[tokio::test]
async fn a_verifying_peer_does_not_resume_an_unverified_session() {
    let ca = Authority::new("Test CA");
    let other = Authority::new("Another CA");
    let files = Files::new("unverified-session");
    let connector = connector(Some(files.write("ca.pem", &other.pem)), None);
    let mut backend = Backend::start(&ca.leaf(7), None).await;
    let verified = peer(&backend, BACKEND_NAME);
    let mut unverified = peer(&backend, BACKEND_NAME);
    unverified.options.verify_cert = false;
    unverified.options.verify_hostname = false;

    for handshake in [HandshakeKind::Full, HandshakeKind::Resumed] {
        assert_eq!(
            exchange(&mut backend, &connector, &unverified).await,
            Ok(handshake)
        );
    }
    let outcome = exchange(&mut backend, &connector, &verified).await;
    assert!(outcome.is_err(), "an unknown authority: {outcome:?}");
}

/// A backend with certificate verification off (`tls_skip_verify`)
/// resumes its sessions. Upstream built that path's verifier per
/// connection, and rustls resumes a session only under the verifier
/// that stored it.
#[tokio::test]
async fn an_unverified_backend_resumes() {
    let ca = Authority::new("Test CA");
    let connector = connector(None, None);
    let mut backend = Backend::start(&ca.leaf(7), None).await;
    let mut unverified = peer(&backend, BACKEND_NAME);
    unverified.options.verify_cert = false;
    unverified.options.verify_hostname = false;

    assert_eq!(
        exchange(&mut backend, &connector, &unverified).await,
        Ok(HandshakeKind::Full)
    );
    assert_eq!(
        exchange(&mut backend, &connector, &unverified).await,
        Ok(HandshakeKind::Resumed)
    );
}
