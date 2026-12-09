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

//! The key exchange the HTTPS listener settles on, through a real
//! handshake.
//!
//! The listener is built as `startup/single.rs` and `startup/worker.rs`
//! build it, `TlsSettings::with_resolver` over the shared `CertResolver`,
//! on the process-wide crypto provider `main` installs. The CHANGELOG
//! says that provider negotiates the post-quantum hybrid X25519MLKEM768
//! with a client that offers it, and falls back to a classical group with
//! one that does not; these are that sentence's executable cases.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::Duration;

use lorica_core::listeners::tls::{Acceptor, TlsSettings};
use lorica_core::protocols::l4::stream::Stream;
use lorica_tls::cert_resolver::{CertData, CertResolver};
use lorica_tls::RootCertStore;
use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, NamedGroup};
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "localhost";

/// What `main` installs before anything else runs.
fn init_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// An HTTPS listener on the loopback serving a self-signed certificate
/// for [`HOST`], and that certificate as the only root a client needs.
async fn listener() -> (SocketAddr, RootCertStore) {
    init_crypto();
    let key: KeyPair =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    let cert: rcgen::Certificate = CertificateParams::new(vec![HOST.to_string()])
        .expect("test setup: params")
        .self_signed(&key)
        .expect("test setup: certificate");
    let resolver: Arc<CertResolver> = Arc::new(CertResolver::new());
    resolver
        .reload(vec![CertData {
            domain: HOST.to_string(),
            san_domains: vec![HOST.to_string()],
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            not_after_epoch: 9_999_999_999,
            ocsp_response: None,
        }])
        .expect("test setup: reload");
    let mut roots: RootCertStore = RootCertStore::empty();
    roots.add(cert.der().clone()).expect("test setup: root");

    let mut settings: TlsSettings = TlsSettings::with_resolver(resolver);
    settings.enable_h2();
    let acceptor: Arc<Acceptor> = Arc::new(settings.build());
    let tcp: TcpListener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("test setup: bind");
    let addr: SocketAddr = tcp.local_addr().expect("test setup: address");
    tokio::spawn(async move {
        while let Ok((socket, _)) = tcp.accept().await {
            let acceptor: Arc<Acceptor> = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let stream: Stream = socket.into();
                let _ = acceptor.tls_handshake(stream).await;
            });
        }
    });
    (addr, roots)
}

/// The group a client offering `groups`, in that order, settles on with
/// the listener at `addr`.
async fn negotiated_group(
    addr: SocketAddr,
    roots: RootCertStore,
    groups: &[NamedGroup],
) -> Option<NamedGroup> {
    let mut provider: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .copied()
        .filter(|group| groups.contains(&group.name()))
        .collect();
    provider
        .kx_groups
        .sort_by_key(|group| groups.iter().position(|name| *name == group.name()));
    assert_eq!(
        provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<NamedGroup>>(),
        groups,
        "test setup: the client offers exactly these groups"
    );
    let client: ClientConfig = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("test setup: versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp: TcpStream = TcpStream::connect(addr).await.expect("connect");
    let tls = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from(HOST).expect("test setup: name"), tcp),
    )
    .await
    .expect("handshake timeout")
    .expect("handshake");
    tls.get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| group.name())
}

#[tokio::test]
async fn a_client_offering_the_post_quantum_hybrid_gets_it() {
    let (addr, roots) = listener().await;
    assert_eq!(
        negotiated_group(
            addr,
            roots,
            &[NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        )
        .await,
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn a_client_without_the_hybrid_gets_a_classical_group() {
    let (addr, roots) = listener().await;
    assert_eq!(
        negotiated_group(addr, roots, &[NamedGroup::X25519, NamedGroup::secp256r1]).await,
        Some(NamedGroup::X25519)
    );
}
