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

//! Lorica: a TLS backend on a real socket for the backend connector's
//! tests, with the CA, certificates and CRLs it needs. Included by path
//! from `tests/tls_connector_verification.rs` and from the connector's
//! unit tests, which each use part of it.
//!
//! The backend reports how each handshake went, so a test can tell a
//! resumed session from a full one, and a refusal on either side.
#![allow(dead_code)] // each includer uses a different part

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use lorica_tls::http_client::crypto_provider;
use lorica_tls::{
    CertificateDer, PrivateKeyDer, RootCertStore, ServerConfig, TlsAcceptor, WebPkiClientVerifier,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use rustls::HandshakeKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// The name every backend certificate is issued for.
pub const BACKEND_NAME: &str = "backend.example";

/// How the backend saw one connection: the kind of handshake, or why it
/// failed.
pub type Outcome = Result<HandshakeKind, String>;

/// A certificate authority, with what a test needs of it.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pub der: CertificateDer<'static>,
    pub pem: String,
}

impl Authority {
    pub fn new(name: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test setup: a CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("test setup: CA");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params
            .self_signed(&key)
            .expect("test setup: a CA certificate");
        Authority {
            der: cert.der().clone(),
            pem: cert.pem(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A leaf for [`BACKEND_NAME`] with the given serial number.
    pub fn leaf(&self, serial: u64) -> Leaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test setup: a key");
        let mut params =
            CertificateParams::new(vec![BACKEND_NAME.to_string()]).expect("test setup: leaf");
        params.serial_number = Some(SerialNumber::from(serial));
        let cert = params
            .signed_by(&key, &self.issuer)
            .expect("test setup: a leaf certificate");
        Leaf {
            der: cert.der().clone(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            key_der: key.serialize_der(),
        }
    }

    /// A CRL from this authority revoking `serials`.
    pub fn crl(&self, serials: &[u64]) -> String {
        let params = CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2025, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|serial| RevokedCertParams {
                    serial_number: SerialNumber::from(*serial),
                    revocation_time: rcgen::date_time_ymd(2025, 6, 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        params
            .signed_by(&self.issuer)
            .expect("test setup: a CRL")
            .pem()
            .expect("test setup: CRL PEM")
    }
}

pub struct Leaf {
    pub der: CertificateDer<'static>,
    pub cert_pem: String,
    pub key_pem: String,
    key_der: Vec<u8>,
}

impl Leaf {
    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::try_from(self.key_der.clone()).expect("test setup: the key parses")
    }
}

/// A directory of its own for one test's PEM files, removed on drop.
pub struct Files(PathBuf);

impl Files {
    pub fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "lorica-tls-connector-{}-{test}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("test setup: a temporary directory");
        Files(dir)
    }

    /// Writes `contents` to `name` and returns its path.
    pub fn write(&self, name: &str, contents: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, contents).expect("test setup: a PEM file");
        path.to_str().expect("test setup: a UTF-8 path").to_string()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Backend {
    pub addr: SocketAddr,
    outcomes: mpsc::UnboundedReceiver<Outcome>,
}

impl Backend {
    /// A TLS backend presenting `leaf`, asking for a client certificate
    /// issued by `client_ca` when there is one. After each handshake it
    /// writes one byte; a client that reads it has read the session
    /// tickets sent before it.
    pub async fn start(leaf: &Leaf, client_ca: Option<&Authority>) -> Backend {
        let builder = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("test setup: protocol versions");
        let builder = match client_ca {
            Some(ca) => {
                let mut roots = RootCertStore::empty();
                roots.add(ca.der.clone()).expect("test setup: client CA");
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
                        .build()
                        .expect("test setup: client verifier");
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let config = builder
            .with_single_cert(vec![leaf.der.clone()], leaf.key())
            .expect("test setup: server certificate");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: a listener");
        let addr = listener.local_addr().expect("test setup: its address");
        let (sender, outcomes) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let sender = sender.clone();
                tokio::spawn(async move {
                    let mut tls = match acceptor.accept(tcp).await {
                        Ok(tls) => tls,
                        Err(e) => {
                            let _ = sender.send(Err(e.to_string()));
                            return;
                        }
                    };
                    let kind = tls.get_ref().1.handshake_kind();
                    let written = match tls.write_all(b"x").await {
                        Ok(()) => tls.flush().await,
                        Err(e) => Err(e),
                    };
                    let _ = sender.send(match (kind, written) {
                        (Some(kind), Ok(())) => Ok(kind),
                        (None, _) => Err("no handshake kind".to_string()),
                        (_, Err(e)) => Err(e.to_string()),
                    });
                    let mut rest = [0u8; 1];
                    let _ = tls.read(&mut rest).await;
                });
            }
        });
        Backend { addr, outcomes }
    }

    /// How the backend saw the next connection.
    pub async fn outcome(&mut self) -> Outcome {
        tokio::time::timeout(Duration::from_secs(10), self.outcomes.recv())
            .await
            .expect("the backend reported")
            .expect("the backend runs")
    }
}

/// Reads the backend's one byte from a stream the connector opened.
pub async fn read_the_byte<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<(), String> {
    let mut byte = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut byte))
        .await
        .map_err(|_| "no byte from the backend".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(())
}
