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

//! The TLS configuration every outbound `reqwest` client of the
//! workspace is built on.
//!
//! Every `reqwest` client starts from [`client_builder`] (or
//! [`blocking_client_builder`]), which hands reqwest a finished rustls
//! [`ClientConfig`] from here instead of letting it assemble one. Left to
//! itself, reqwest 0.13 verifies through `rustls-platform-verifier` on the
//! process-wide default crypto provider, and panics in `Client::build`
//! when no default is installed. A preconfigured client does neither: the
//! provider is `aws-lc-rs`, named here rather than read from the process, the
//! roots are the ones listed below, and the protocol versions are rustls'
//! safe defaults. The workspace `clippy.toml` refuses reqwest's own
//! constructors and `rustls::ClientConfig::builder` everywhere but here.
//!
//! [`public_roots`] is the trust every client had under reqwest 0.12 with
//! the features the shipped binaries unified onto it: the webpki bundle
//! and the platform store (which honours `SSL_CERT_FILE` and
//! `SSL_CERT_DIR`). The variants a call site needs are separate
//! functions, so that relaxing verification is a word at the call site
//! and never a flag that defaults to off.
//!
//! ALPN offers `http/1.1` alone, as reqwest 0.12 did with its `http2`
//! feature off: no product client speaks HTTP/2. reqwest never rewrites
//! the ALPN of a preconfigured configuration, so this holds even when a
//! test build unifies `http2` onto reqwest; [`offering_http2`] is for the
//! client that wants it.
//!
//! ```
//! let tls: lorica_tls::ClientConfig = lorica_tls::http_client::public()?;
//! assert_eq!(tls.alpn_protocols, vec![b"http/1.1".to_vec()]);
//! # Ok::<(), Box<lorica_error::Error>>(())
//! ```

use std::sync::Arc;

use lorica_error::{Error, ErrorType, OrErr, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WantsClientCert;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

const HTTP_1_1: &[u8] = b"http/1.1";
const H2: &[u8] = b"h2";

/// The crypto provider of every outbound HTTP client: `aws-lc-rs`, the
/// one stack the workspace links (audit M-6).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

static USER_AGENT: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Name the product on the outbound requests of this process: the
/// `User-Agent` every client built by [`client_builder`] or
/// [`blocking_client_builder`] from now on sends, unless a request sets
/// its own (a proxied request forwarding its client's). Set once, by the
/// binary, before it builds any client; a later call changes nothing.
///
/// reqwest sends no `User-Agent` of its own, so a proxy or a firewall in
/// front of the node could not tell this traffic apart (issue #74). The
/// value is the binary's because this crate is a fork pinned at its own
/// version and cannot know the product's.
pub fn set_user_agent(value: &'static str) {
    let _ = USER_AGENT.set(value);
}

/// The value [`set_user_agent`] installed, `None` before it ran: for an
/// outbound client that cannot start from [`client_builder`] (the ACME
/// library takes a hyper client) and must name the product itself.
pub fn user_agent() -> Option<&'static str> {
    USER_AGENT.get().copied()
}

/// A `reqwest` client builder that verifies with `tls` and names the
/// product ([`set_user_agent`]): where every asynchronous client of the
/// workspace starts.
///
/// reqwest never rewrites a preconfigured configuration, so what the
/// builder is given here (roots, provider, ALPN) is what the client
/// speaks, whatever reqwest features the build unified.
pub fn client_builder(tls: ClientConfig) -> reqwest::ClientBuilder {
    #[allow(
        clippy::disallowed_methods,
        reason = "the one constructor the workspace ban leaves open: it carries the TLS policy"
    )]
    let builder: reqwest::ClientBuilder = reqwest::Client::builder();
    let builder = builder.tls_backend_preconfigured(tls);
    match user_agent() {
        Some(value) => builder.user_agent(value),
        None => builder,
    }
}

/// [`client_builder`] for a blocking client, behind this crate's
/// `blocking` feature.
#[cfg(feature = "blocking")]
pub fn blocking_client_builder(tls: ClientConfig) -> reqwest::blocking::ClientBuilder {
    #[allow(
        clippy::disallowed_methods,
        reason = "the one constructor the workspace ban leaves open: it carries the TLS policy"
    )]
    let builder: reqwest::blocking::ClientBuilder = reqwest::blocking::Client::builder();
    let builder = builder.tls_backend_preconfigured(tls);
    match user_agent() {
        Some(value) => builder.user_agent(value),
        None => builder,
    }
}

/// The webpki bundle and the platform store.
///
/// Reads the platform store from disk on every call, as reqwest did on
/// every `Client::build`; a long-lived client is built once and kept. The
/// platform store is read by the loader backend TLS uses
/// ([`crate::load_platform_certs_incl_env_into_store`]), so both fail
/// on the same input and log a partial load the same way. A platform
/// store that is empty with nothing wrong leaves the webpki bundle alone.
///
/// # Errors
///
/// [`ErrorType::InvalidCert`] when the platform store yielded no
/// certificate and a read or a certificate failed: a store an operator
/// pointed `SSL_CERT_FILE` at and that does not load is reported rather
/// than quietly replaced by the webpki bundle alone.
pub fn public_roots() -> Result<RootCertStore> {
    public_roots_from(rustls_native_certs::load_native_certs())
}

fn public_roots_from(native: rustls_native_certs::CertificateResult) -> Result<RootCertStore> {
    let mut roots: RootCertStore = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    crate::add_native_certs_into_store(&mut roots, native)?;
    Ok(roots)
}

/// Every certificate of the PEM bundle `pem`, as a root store of its own.
///
/// Sections other than certificates (a key, a CRL, text around the
/// blocks) are skipped. A certificate block that does not decode, or that
/// the root store refuses, fails the whole bundle, and so does a bundle
/// with no certificate in it: a trust anchor dropped silently would trust
/// less than the operator wrote, and a store with none would refuse every
/// server without saying why. The error never quotes the bundle, which an
/// operator who named the wrong file would otherwise see a line of.
///
/// # Errors
///
/// [`ErrorType::InvalidCert`] in each of those cases.
pub fn pem_roots(pem: &[u8]) -> Result<RootCertStore> {
    let mut roots: RootCertStore = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        let Ok(certificate) = certificate else {
            return Error::e_explain(
                ErrorType::InvalidCert,
                "a certificate of the PEM bundle does not decode",
            );
        };
        roots.add(certificate).or_err(
            ErrorType::InvalidCert,
            "the root store refuses a certificate of the PEM bundle",
        )?;
    }
    if roots.is_empty() {
        return Error::e_explain(
            ErrorType::InvalidCert,
            "the PEM bundle holds no certificate",
        );
    }
    Ok(roots)
}

/// Add every certificate of the PEM bundle `pem` to `roots`, on the
/// terms of [`pem_roots`]. `roots` is left as it was when the bundle is
/// refused.
///
/// # Errors
///
/// Those of [`pem_roots`].
pub fn add_pem_roots(roots: &mut RootCertStore, pem: &[u8]) -> Result<()> {
    roots.extend(pem_roots(pem)?.roots);
    Ok(())
}

/// Verify against [`public_roots`]: what every client trusts unless its
/// call site says otherwise.
///
/// # Errors
///
/// Those of [`public_roots`].
pub fn public() -> Result<ClientConfig> {
    Ok(verified(public_roots()?))
}

/// Verify the server's certificate and name against `roots` and nothing
/// else. A site that adds to the public trust builds `roots` from
/// [`public_roots`]; one that replaces it starts from an empty store.
pub fn verified(roots: RootCertStore) -> ClientConfig {
    finish(builder().with_root_certificates(roots))
}

/// Verify with `verifier`, for a site whose check is not a chain to a
/// set of roots (a pinned leaf, a pinned endpoint certificate).
pub fn with_verifier(verifier: Arc<dyn ServerCertVerifier>) -> ClientConfig {
    finish(
        builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier),
    )
}

/// Accept any certificate for any name, without checking the handshake
/// signature either, as reqwest's `danger_accept_invalid_certs(true)`
/// did. For probes of operator backends and for tests, never for a
/// client that carries a credential.
pub fn unverified() -> ClientConfig {
    with_verifier(accept_any_server())
}

/// The verifier behind [`unverified`]: any certificate for any name, the
/// handshake signature unchecked, over the policy's own signature
/// schemes. For a TLS client that is not an HTTP client and starts from
/// [`config_builder`] (a stream's upstream TLS with verification off),
/// under the same rule as [`unverified`]: never for a client that
/// carries a credential.
pub fn accept_any_server() -> Arc<dyn ServerCertVerifier> {
    Arc::new(AcceptAnything {
        schemes: crypto_provider()
            .signature_verification_algorithms
            .supported_schemes(),
    })
}

/// `config`, offering `h2` before `http/1.1`, for a client built with
/// reqwest's `http2` feature that must be able to negotiate HTTP/2.
/// reqwest leaves the ALPN of a preconfigured configuration alone, so
/// without this such a client speaks HTTP/1.1 to every TLS server.
pub fn offering_http2(mut config: ClientConfig) -> ClientConfig {
    config.alpn_protocols = vec![H2.to_vec(), HTTP_1_1.to_vec()];
    config
}

/// The provider and protocol versions of the policy, before any trust
/// is chosen: for a TLS client that is not an HTTP client and so needs
/// neither this module's ALPN nor its lack of a client certificate (the
/// syslog sink's mutual TLS). An HTTP client takes one of the finished
/// configurations above instead.
pub fn config_builder() -> ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    builder()
}

fn builder() -> ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        // The aws-lc-rs provider ships suites and key exchange groups for
        // both TLS 1.2 and 1.3, so the only error this can return is
        // unreachable; `the_provider_is_aws_lc_rs` builds it on every run.
        .expect("the aws-lc-rs provider supports rustls' default protocol versions")
}

fn finish(builder: ConfigBuilder<ClientConfig, WantsClientCert>) -> ClientConfig {
    let mut config: ClientConfig = builder.with_no_client_auth();
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    config
}

#[derive(Debug)]
struct AcceptAnything {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    const SERVER_NAME: &str = "origin.internal.example.org";

    struct Server {
        certificate: CertificateDer<'static>,
        pem: String,
        config: Arc<ServerConfig>,
    }

    /// A self-signed server for `SERVER_NAME`, on the same provider so
    /// no test of this module depends on a process default. `subject`
    /// tells two servers apart, so one is never taken for the issuer of
    /// the other.
    fn server_named(subject: &str) -> Server {
        let key: KeyPair =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let mut params: CertificateParams =
            CertificateParams::new(vec![SERVER_NAME.into()]).expect("test setup: params");
        params.distinguished_name.push(DnType::CommonName, subject);
        let signed: rcgen::Certificate = params.self_signed(&key).expect("test setup: certificate");
        let certificate: CertificateDer<'static> = signed.der().clone();
        let mut config: ServerConfig = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("test setup: versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                PrivateKeyDer::try_from(key.serialize_der()).expect("test setup: key der"),
            )
            .expect("test setup: server config");
        // Both, as the proxy's own listeners offer them, so the client's
        // offer is what decides.
        config.alpn_protocols = vec![H2.to_vec(), HTTP_1_1.to_vec()];
        Server {
            certificate,
            pem: signed.pem(),
            config: Arc::new(config),
        }
    }

    fn server() -> Server {
        server_named("origin")
    }

    /// Run a whole handshake in memory and return how the client ended
    /// it: the protocol ALPN settled on, or the client's refusal.
    fn handshake(
        client: ClientConfig,
        server: &Server,
        name: &str,
    ) -> std::result::Result<Option<Vec<u8>>, rustls::Error> {
        let mut client = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from(name.to_owned()).expect("test setup: name"),
        )?;
        let mut server = ServerConnection::new(Arc::clone(&server.config))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut wire: Vec<u8> = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).expect("in memory");
            }
            let mut flight: &[u8] = &wire;
            while !flight.is_empty() {
                server.read_tls(&mut flight).expect("in memory");
            }
            if let Err(err) = server.process_new_packets() {
                // The server's alert carries the client's refusal back.
                let mut alert: Vec<u8> = Vec::new();
                let _ = server.write_tls(&mut alert);
                let _ = client.read_tls(&mut alert.as_slice());
                client.process_new_packets()?;
                return Err(err);
            }
            let mut wire: Vec<u8> = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).expect("in memory");
            }
            let mut flight: &[u8] = &wire;
            while !flight.is_empty() {
                client.read_tls(&mut flight).expect("in memory");
            }
            client.process_new_packets()?;
        }
        Ok(client.alpn_protocol().map(<[u8]>::to_vec))
    }

    fn only(certificate: &CertificateDer<'static>) -> RootCertStore {
        let mut roots: RootCertStore = RootCertStore::empty();
        roots.add(certificate.clone()).expect("test setup: root");
        roots
    }

    #[test]
    fn the_provider_is_aws_lc_rs() {
        let aws_lc_rs: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
        let suites = |provider: &CryptoProvider| -> Vec<rustls::CipherSuite> {
            provider.cipher_suites.iter().map(|s| s.suite()).collect()
        };
        let groups = |provider: &CryptoProvider| -> Vec<rustls::NamedGroup> {
            provider.kx_groups.iter().map(|g| g.name()).collect()
        };
        let syslog_like: ClientConfig = config_builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        for config in [public().expect("public roots"), unverified(), syslog_like] {
            assert_eq!(suites(config.crypto_provider()), suites(&aws_lc_rs));
            assert_eq!(groups(config.crypto_provider()), groups(&aws_lc_rs));
        }
        assert_eq!(suites(&crypto_provider()), suites(&aws_lc_rs));
    }

    /// rustls' `prefer-post-quantum` feature, which `Cargo.toml` turns
    /// on, is what puts the hybrid group first: without it the group is
    /// offered last and a rustls peer settles on X25519.
    #[test]
    fn an_outbound_client_negotiates_the_post_quantum_hybrid_group() {
        assert_eq!(
            crypto_provider().kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "the hybrid group leads the provider's defaults"
        );
        let server: Server = server();
        let mut client = ClientConnection::new(
            Arc::new(
                config_builder()
                    .with_root_certificates(only(&server.certificate))
                    .with_no_client_auth(),
            ),
            ServerName::try_from(SERVER_NAME).expect("test setup: name"),
        )
        .expect("test setup: client");
        let mut server = ServerConnection::new(Arc::clone(&server.config)).expect("test setup");
        while client.is_handshaking() || server.is_handshaking() {
            let mut wire: Vec<u8> = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).expect("in memory");
            }
            let mut flight: &[u8] = &wire;
            while !flight.is_empty() {
                server.read_tls(&mut flight).expect("in memory");
            }
            server
                .process_new_packets()
                .expect("server side of the handshake");
            let mut wire: Vec<u8> = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).expect("in memory");
            }
            let mut flight: &[u8] = &wire;
            while !flight.is_empty() {
                client.read_tls(&mut flight).expect("in memory");
            }
            client
                .process_new_packets()
                .expect("client side of the handshake");
        }
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    fn native(
        certs: Vec<CertificateDer<'static>>,
        failures: usize,
    ) -> rustls_native_certs::CertificateResult {
        let mut result = rustls_native_certs::CertificateResult::default();
        result.certs = certs;
        result.errors = (0..failures)
            .map(|_| rustls_native_certs::Error {
                context: "failed to read certificate",
                kind: rustls_native_certs::ErrorKind::Io {
                    inner: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                    path: "/path/to/file".into(),
                },
            })
            .collect();
        result
    }

    #[test]
    fn the_public_roots_follow_the_platform_store_rule() {
        let webpki: usize = webpki_roots::TLS_SERVER_ROOTS.len();
        let origin: Server = server();

        let empty: RootCertStore = public_roots_from(native(vec![], 0)).expect("empty store");
        assert_eq!(empty.len(), webpki, "an empty platform store adds nothing");

        let partial: RootCertStore = public_roots_from(native(vec![origin.certificate.clone()], 2))
            .expect("a partial load is usable");
        assert_eq!(partial.len(), webpki + 1);

        let unreadable = public_roots_from(native(vec![], 1))
            .expect_err("a platform store that yields nothing and failed is reported");
        assert_eq!(unreadable.etype, ErrorType::InvalidCert);

        let rejected = public_roots_from(native(
            vec![CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00])],
            0,
        ))
        .expect_err("a platform store whose certificates are all refused is reported");
        assert_eq!(rejected.etype, ErrorType::InvalidCert);
    }

    /// A well-formed PEM block whose content is no certificate the root
    /// store accepts (`SEQUENCE { INTEGER 0 }`).
    const REFUSED_PEM: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";

    #[test]
    fn a_pem_bundle_is_every_certificate_it_holds_or_refused() {
        let first: Server = server_named("first");
        let second: Server = server_named("second");
        let bundle: String = format!(
            "an operator's note\n{}-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n{}",
            first.pem, second.pem
        );
        assert_eq!(pem_roots(bundle.as_bytes()).expect("two roots").len(), 2);

        for (refused, why) in [
            ("".to_owned(), "an empty bundle"),
            (
                "not a certificate\n".to_owned(),
                "a bundle with no PEM block",
            ),
            (
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n".to_owned(),
                "a block that does not decode",
            ),
            (
                REFUSED_PEM.to_owned(),
                "a certificate the root store refuses",
            ),
        ] {
            let error = pem_roots(refused.as_bytes()).expect_err(why);
            assert_eq!(error.etype, ErrorType::InvalidCert, "{why}");
            assert!(!error.to_string().contains("!!!"), "{why}: {error}");
        }

        let mut roots: RootCertStore = only(&first.certificate);
        add_pem_roots(&mut roots, b"no certificate").expect_err("refused");
        assert_eq!(roots.len(), 1, "a refused bundle leaves the store alone");
        add_pem_roots(&mut roots, second.pem.as_bytes()).expect("added");
        assert_eq!(roots.len(), 2);
    }

    #[test]
    fn every_variant_offers_http_1_1_alone() {
        let origin: Server = server();
        for config in [
            public().expect("public roots"),
            verified(only(&origin.certificate)),
            unverified(),
            with_verifier(Arc::new(AcceptAnything { schemes: vec![] })),
        ] {
            assert_eq!(config.alpn_protocols, vec![HTTP_1_1.to_vec()]);
            assert!(config.enable_sni);
        }
        assert_eq!(
            handshake(unverified(), &origin, SERVER_NAME).expect("handshake"),
            Some(HTTP_1_1.to_vec()),
            "a server offering h2 still gets http/1.1"
        );
    }

    #[test]
    fn offering_http2_negotiates_h2_and_keeps_the_verification() {
        let origin: Server = server();
        let config: ClientConfig = offering_http2(verified(only(&origin.certificate)));
        assert_eq!(config.alpn_protocols, vec![H2.to_vec(), HTTP_1_1.to_vec()]);
        assert_eq!(
            handshake(config, &origin, SERVER_NAME).expect("handshake"),
            Some(H2.to_vec())
        );
        let refused = handshake(
            offering_http2(public().expect("public roots")),
            &origin,
            SERVER_NAME,
        )
        .expect_err("offering h2 relaxes nothing");
        assert!(
            matches!(refused, rustls::Error::InvalidCertificate(_)),
            "{refused:?}"
        );
    }

    #[test]
    fn the_public_trust_refuses_a_self_signed_server() {
        let origin: Server = server();
        let refused = handshake(public().expect("public roots"), &origin, SERVER_NAME)
            .expect_err("a self-signed certificate is not publicly trusted");
        assert!(
            matches!(
                refused,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_named_root_is_trusted_for_its_name_only() {
        let origin: Server = server();
        handshake(verified(only(&origin.certificate)), &origin, SERVER_NAME)
            .expect("the named root signed this certificate");
        let refused = handshake(
            verified(only(&origin.certificate)),
            &origin,
            "elsewhere.example.net",
        )
        .expect_err("the certificate does not name this host");
        assert!(
            matches!(refused, rustls::Error::InvalidCertificate(_)),
            "{refused:?}"
        );
    }

    #[test]
    fn a_named_root_replaces_the_others() {
        let origin: Server = server();
        let other: Server = server_named("another origin");
        let refused = handshake(verified(only(&other.certificate)), &origin, SERVER_NAME)
            .expect_err("another root does not vouch for this server");
        assert!(
            matches!(
                refused,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn only_unverified_accepts_anything() {
        let origin: Server = server();
        handshake(unverified(), &origin, "elsewhere.example.net")
            .expect("verification is off, the name and issuer are not checked");
    }

    /// The verifier a non-HTTP client takes from [`config_builder`]
    /// completes a handshake against a self-signed server for any name,
    /// with no ALPN of this module's imposed: the server's own offer then
    /// settles nothing.
    #[test]
    fn accept_any_server_behind_config_builder_completes_a_handshake() {
        let origin: Server = server();
        let client = || -> ClientConfig {
            config_builder()
                .dangerous()
                .with_custom_certificate_verifier(accept_any_server())
                .with_no_client_auth()
        };
        assert!(client().alpn_protocols.is_empty());
        for name in [SERVER_NAME, "elsewhere.example.net"] {
            assert_eq!(
                handshake(client(), &origin, name).expect("verification is off"),
                None,
                "{name}: no ALPN offered, none negotiated"
            );
        }
    }
}
