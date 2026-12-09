// Copyright 2026 Cloudflare, Inc.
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

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use log::debug;
use lorica_error::{
    Error,
    ErrorType::{ConnectTimedout, InvalidCert},
    OrErr, Result,
};
use lorica_tls::http_client::{config_builder, crypto_provider};
use lorica_tls::{
    load_ca_file_into_store, load_certs_and_key_files, load_crls_from_file,
    load_platform_certs_incl_env_into_store, CertificateDer, CertificateError,
    CertificateRevocationListDer, ClientConfig as RusTlsClientConfig, DigitallySignedStruct,
    KeyLogFile, PrivateKeyDer, RootCertStore, RusTlsError, ServerName, SignatureScheme,
    TlsConnector as RusTlsConnector, UnixTime, WebPkiServerVerifier,
};

// Uses custom certificate verification from rustls's 'danger' module.
use lorica_tls::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier as RusTlsServerCertVerifier,
};

use crate::protocols::tls::{client::handshake, TlsStream};
use crate::{connectors::ConnectorOptions, listeners::ALPN, protocols::IO, upstreams::peer::Peer};

use super::replace_leftmost_underscore;

#[derive(Clone)]
pub struct Connector {
    pub ctx: Arc<TlsConnector>,
}

impl Connector {
    /// Create a new connector based on the optional configurations. If no
    /// configurations are provided, no customized certificates or keys will be
    /// used
    pub fn new(config_opt: Option<ConnectorOptions>) -> Self {
        TlsConnector::build_connector(config_opt).unwrap()
    }
}

/// Interval between CRL file change checks (seconds).
const CRL_CHECK_INTERVAL_SECS: u64 = 60;

/// Lorica: the most configurations one [`Verification`] derives for
/// peers. The settings a configuration depends on take few distinct
/// values in practice; only a caller that varies them per connection
/// reaches the bound, and the cache then starts over rather than grow.
const MAX_DERIVED_CONFIGS: usize = 64;

pub struct TlsConnector {
    /// Lorica: the current CRL generation (FORK.md, the backend
    /// connector's CRL entry).
    verification: ArcSwap<Verification>,
    ca_certs: Arc<RootCertStore>,
    /// Lorica: the connector's own client certificate and key, which the
    /// configuration a CRL reload rebuilds must keep.
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    crl_file: Option<String>,
    debug_ssl_keylog: bool,
    /// Last known mtime of the CRL file, used for hot-reload detection.
    crl_mtime: std::sync::Mutex<Option<std::time::SystemTime>>,
    /// Last time we checked the CRL file for changes.
    last_crl_check: std::sync::Mutex<std::time::Instant>,
}

/// Lorica: one CRL generation. The CRLs, the connector's configuration
/// built on them, and the configurations derived from it for peers, which
/// share its session store. A reload swaps the whole, so no connection
/// pairs the new CRLs with a configuration, or a session, of the old ones:
/// rustls does not verify the certificate again on resumption.
struct Verification {
    crls: Vec<CertificateRevocationListDer<'static>>,
    config: Arc<RusTlsClientConfig>,
    derived: Mutex<HashMap<DerivedConfigKey, Arc<RusTlsClientConfig>>>,
}

impl Verification {
    fn new(
        ca_certs: &Arc<RootCertStore>,
        crls: Vec<CertificateRevocationListDer<'static>>,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        debug_ssl_keylog: bool,
    ) -> Result<Self> {
        let mut config = verifying_config(ca_certs, &crls, client_auth)?;
        if debug_ssl_keylog {
            config.key_log = Arc::new(KeyLogFile::new());
        }
        Ok(Verification {
            crls,
            config: Arc::new(config),
            derived: Mutex::default(),
        })
    }
}

/// Lorica: everything a configuration derived for a peer depends on.
/// Upstream derives one per connection, so every connection to a peer
/// with its own settings (`tls_skip_verify` in Lorica) did a full
/// handshake: rustls resumes a session only under the verifier and client
/// certificate that stored it.
#[derive(PartialEq, Eq, Hash)]
struct DerivedConfigKey {
    peer_cas: Option<Vec<CertificateDer<'static>>>,
    client_cert: Option<(Vec<CertificateDer<'static>>, Vec<u8>)>,
    alpn: Option<Vec<Vec<u8>>>,
    has_sni: bool,
    verify_cert: bool,
    verify_hostname: bool,
}

impl DerivedConfigKey {
    /// The key of the configuration a connection to `peer` derives, or
    /// `None` when it uses the connector's own.
    fn of<P: Peer>(peer: &P, alpn_override: Option<&ALPN>) -> Result<Option<Self>> {
        let peer_cas = match peer.get_ca() {
            Some(ca_list) if ca_list.is_empty() => {
                return Error::e_explain(InvalidCert, "per-peer CA list is empty")
            }
            Some(ca_list) => Some(ca_list.iter().map(CertificateDer::from).collect()),
            None => None,
        };
        let client_cert = peer.get_client_cert_key().map(|key_arc| {
            let chain = std::iter::once(key_arc.leaf())
                .chain(key_arc.intermediates())
                .map(CertificateDer::from)
                .collect();
            (chain, key_arc.key().clone())
        });
        let alpn = alpn_override
            .or(peer.get_alpn())
            .map(ALPN::to_wire_protocols);
        // The test-only `rustls_no_verify` patch derives a configuration
        // for any peer with a check off, as upstream's does.
        let checks_off_in_test = cfg!(test) && (!peer.verify_cert() || !peer.verify_hostname());
        if peer_cas.is_none() && client_cert.is_none() && alpn.is_none() && !checks_off_in_test {
            return Ok(None);
        }
        Ok(Some(DerivedConfigKey {
            peer_cas,
            client_cert,
            alpn,
            has_sni: !peer.sni().is_empty(),
            verify_cert: peer.verify_cert(),
            verify_hostname: peer.verify_hostname(),
        }))
    }

    /// Whether the configuration checks the certificate against the SNI.
    fn checks_hostname(&self) -> bool {
        self.has_sni && self.verify_cert && self.verify_hostname
    }
}

/// Lorica: a configuration that verifies the server against `roots` and
/// `crls`. Every verifying configuration of the connector starts here, so
/// none leaves the CRL out; upstream builds the per-peer ones from the
/// roots alone.
fn verifying_config(
    roots: &Arc<RootCertStore>,
    crls: &[CertificateRevocationListDer<'static>],
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<RusTlsClientConfig> {
    // Without a CRL, the roots as upstream passes them: rustls' verifier
    // builder refuses an empty root store, and a platform store with no
    // certificate in it has always built a connector.
    let builder = if crls.is_empty() {
        config_builder().with_root_certificates(Arc::clone(roots))
    } else {
        config_builder().with_webpki_verifier(server_verifier(roots, crls)?)
    };
    match client_auth {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).or_err(
            InvalidCert,
            "Failed to configure the client certificate and key",
        ),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Lorica: the WebPKI verifier of `roots` and `crls`, for
/// [`verifying_config`] and as the delegate of a
/// [`CustomServerCertVerifier`].
fn server_verifier(
    roots: &Arc<RootCertStore>,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<WebPkiServerVerifier>> {
    WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), crypto_provider())
        .with_crls(crls.iter().cloned())
        .build()
        .or_err(InvalidCert, "Failed to build WebPkiServerVerifier")
}

impl TlsConnector {
    pub(crate) fn build_connector(options: Option<ConnectorOptions>) -> Result<Connector>
    where
        Self: Sized,
    {
        // NOTE: Rustls only supports TLS 1.2 & 1.3

        // TODO: currently using Rustls defaults
        // - support SSLKEYLOGFILE
        // - set supported ciphers/algorithms/curves
        // - add options for CRL/OCSP validation

        let (ca_certs, certs_key) = {
            let mut ca_certs = RootCertStore::empty();
            let mut certs_key = None;

            if let Some(conf) = options.as_ref() {
                if let Some(ca_file_path) = conf.ca_file.as_ref() {
                    load_ca_file_into_store(ca_file_path, &mut ca_certs)?;
                } else {
                    load_platform_certs_incl_env_into_store(&mut ca_certs)?;
                }
                if let Some((cert, key)) = conf.cert_key_file.as_ref() {
                    certs_key = load_certs_and_key_files(cert, key)?;
                }
            } else {
                load_platform_certs_incl_env_into_store(&mut ca_certs)?;
            }

            (ca_certs, certs_key)
        };

        // Build TLS client config, optionally with CRL-based revocation checking
        let crl_file = options.as_ref().and_then(|o| o.crl_file.clone());
        let crls = match crl_file.as_ref() {
            Some(crl_path) => {
                let crls = load_crls_from_file(crl_path)?;
                debug!("loaded {} CRL(s) from {}", crls.len(), crl_path);
                crls
            }
            None => Vec::new(),
        };
        // Enable SSLKEYLOGFILE support for debugging TLS traffic
        let debug_ssl_keylog = options.as_ref().is_some_and(|o| o.debug_ssl_keylog);
        let ca_certs = Arc::new(ca_certs);
        let client_auth = certs_key
            .as_ref()
            .map(|(certs, key)| (certs.clone(), key.clone_key()));
        // A client certificate the configuration refuses fails the build,
        // where upstream panics.
        let verification = Verification::new(&ca_certs, crls, certs_key, debug_ssl_keylog)?;

        let crl_mtime = crl_file
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok()));

        Ok(Connector {
            ctx: Arc::new(TlsConnector {
                verification: ArcSwap::new(Arc::new(verification)),
                ca_certs,
                client_auth,
                crl_file,
                debug_ssl_keylog,
                crl_mtime: std::sync::Mutex::new(crl_mtime),
                last_crl_check: std::sync::Mutex::new(std::time::Instant::now()),
            }),
        })
    }
}

impl TlsConnector {
    /// Reload the CRL from disk and rebuild the TLS client config.
    /// New connections will use the updated CRL; existing connections are unaffected.
    ///
    /// Lorica: the rebuilt configuration keeps the connector's client
    /// certificate, and the configurations derived for peers and the
    /// sessions they stored are dropped with the old CRLs.
    pub fn reload_crl(&self) -> Result<()> {
        let Some(ref crl_path) = self.crl_file else {
            return Ok(()); // No CRL configured, nothing to reload
        };

        let crls = load_crls_from_file(crl_path)?;
        debug!("reloaded {} CRL(s) from {}", crls.len(), crl_path);

        let client_auth = self
            .client_auth
            .as_ref()
            .map(|(certs, key)| (certs.clone(), key.clone_key()));
        let verification =
            Verification::new(&self.ca_certs, crls, client_auth, self.debug_ssl_keylog)?;
        self.verification.store(Arc::new(verification));

        // Update stored mtime
        if let Ok(meta) = std::fs::metadata(crl_path) {
            if let Ok(mtime) = meta.modified() {
                *self.crl_mtime.lock().unwrap() = Some(mtime);
            }
        }

        debug!("CRL hot-reloaded successfully");
        Ok(())
    }

    /// Check if the CRL file has been modified and reload if needed.
    /// Returns true if a reload was performed.
    pub fn check_and_reload_crl(&self) -> Result<bool> {
        let Some(ref crl_path) = self.crl_file else {
            return Ok(false);
        };

        let current_mtime = match std::fs::metadata(crl_path) {
            Ok(meta) => meta.modified().ok(),
            Err(_) => return Ok(false), // File gone, nothing to do
        };

        let stored_mtime = *self.crl_mtime.lock().unwrap();
        if current_mtime != stored_mtime {
            self.reload_crl()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Rate-limited CRL check: only stat() the file every CRL_CHECK_INTERVAL_SECS.
    /// Safe to call on every connection with negligible overhead.
    pub fn maybe_reload_crl(&self) {
        if self.crl_file.is_none() {
            return;
        }
        let mut last_check = self.last_crl_check.lock().unwrap();
        if last_check.elapsed().as_secs() < CRL_CHECK_INTERVAL_SECS {
            return;
        }
        *last_check = std::time::Instant::now();
        drop(last_check); // Release lock before doing I/O

        if let Err(e) = self.check_and_reload_crl() {
            log::warn!("CRL reload failed: {e}");
        }
    }

    /// Lorica: the configuration for a connection, the connector's own or
    /// the one derived for `key`. A derived configuration is built once per
    /// key in a CRL generation and shared, so connections with the same
    /// settings resume each other's sessions.
    fn client_config(&self, key: Option<DerivedConfigKey>) -> Result<Arc<RusTlsClientConfig>> {
        let verification = self.verification.load_full();
        let Some(key) = key else {
            return Ok(Arc::clone(&verification.config));
        };
        if let Some(config) = verification.derived.lock().unwrap().get(&key) {
            return Ok(Arc::clone(config));
        }
        // Built outside the lock; two connections racing on one key keep
        // whichever configuration lands first.
        let config = Arc::new(self.derive_config(&verification, &key)?);
        let mut derived = verification.derived.lock().unwrap();
        if derived.len() >= MAX_DERIVED_CONFIGS && !derived.contains_key(&key) {
            derived.clear();
        }
        Ok(Arc::clone(derived.entry(key).or_insert(config)))
    }

    /// Upstream's per-connection derivation, run once per key: the
    /// peer's CA list and client certificate, its ALPN, and a custom
    /// verifier when a check is off. Every verifier carries the CRLs.
    fn derive_config(
        &self,
        verification: &Verification,
        key: &DerivedConfigKey,
    ) -> Result<RusTlsClientConfig> {
        let base = &verification.config;
        let peer_ca_store = match key.peer_cas.as_ref() {
            Some(cas) => {
                let mut ca_store = RootCertStore::empty();
                for ca_cert in cas {
                    ca_store.add(ca_cert.clone()).or_err(
                        InvalidCert,
                        "Failed to add per-peer CA certificate to root store",
                    )?;
                }
                Some(Arc::new(ca_store))
            }
            None => None,
        };
        // Determine effective CA store for this connection
        let effective_ca_store = peer_ca_store.as_ref().unwrap_or(&self.ca_certs);

        let mut config = match (key.client_cert.as_ref(), peer_ca_store.as_ref()) {
            (Some((certs, key_der)), _) => {
                debug!("setting client cert and key");
                let private_key: PrivateKeyDer = key_der.clone().try_into().or_err(
                    InvalidCert,
                    "Failed to convert private key to PrivateKeyDer",
                )?;
                verifying_config(
                    effective_ca_store,
                    &verification.crls,
                    Some((certs.clone(), private_key)),
                )?
            }
            (None, Some(_)) => verifying_config(effective_ca_store, &verification.crls, None)?,
            (None, None) => RusTlsClientConfig::clone(base),
        };
        // Preserve keylog setting from original config
        config.key_log = Arc::clone(&base.key_log);
        // One session store per CRL generation, bounded by rustls; a
        // session resumes only under the verifier and client certificate
        // that stored it, so the configurations can share it.
        config.resumption = base.resumption.clone();

        if let Some(alpn_protocols) = key.alpn.as_ref() {
            config.alpn_protocols = alpn_protocols.clone();
        }

        let verification_mode = if !key.has_sni {
            config.enable_sni = false;
            // No SNI: skip hostname check but still validate certificate chain
            // (CA signature, expiration, revocation). A MITM with a self-signed
            // cert is rejected; only certs from trusted CAs are accepted.
            debug!("empty SNI: hostname verification disabled, chain validation active");
            Some(VerificationMode::SkipHostname)
        } else if !key.verify_cert {
            Some(VerificationMode::SkipAll)
        } else if !key.verify_hostname {
            Some(VerificationMode::SkipHostname)
        } else {
            None
        };
        if let Some(mode) = verification_mode {
            let delegate = server_verifier(effective_ca_store, &verification.crls)?;
            let custom_verifier = Arc::new(CustomServerCertVerifier::new(delegate, mode));
            config.dangerous().set_certificate_verifier(custom_verifier);
        }

        // Patch config for dangerous verifier if needed, but only in test builds.
        #[cfg(test)]
        if !key.verify_cert || !key.verify_hostname {
            use crate::connectors::http::rustls_no_verify::apply_no_verify;
            apply_no_verify(&mut config);
        }

        Ok(config)
    }
}

pub async fn connect<T, P>(
    stream: T,
    peer: &P,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
) -> Result<TlsStream<T>>
where
    T: IO,
    P: Peer + Send + Sync,
{
    // Check if CRL file changed on disk (rate-limited to every 60s)
    tls_ctx.maybe_reload_crl();

    // Lorica: the configuration comes from the connector's cache rather
    // than being derived here per connection (FORK.md).
    let derived_key = DerivedConfigKey::of(peer, alpn_override.as_ref())?;

    let mut domain = peer.sni().to_string();
    if derived_key
        .as_ref()
        .is_some_and(DerivedConfigKey::checks_hostname)
    {
        // if sni had underscores in leftmost label replace and add
        if let Some(sni_s) = replace_leftmost_underscore(peer.sni()) {
            domain = sni_s;
        }
    }

    // TODO: curve setup from peer
    // - second key share from peer, currently only used in boringssl with PQ features

    let tls_conn = RusTlsConnector::from(tls_ctx.client_config(derived_key)?);

    let connect_future = handshake(&tls_conn, &domain, stream);

    match peer.connection_timeout() {
        Some(t) => match lorica_timeout::timeout(t, connect_future).await {
            Ok(res) => res,
            Err(_) => Error::e_explain(
                ConnectTimedout,
                format!("connecting to server {}, timeout {:?}", peer, t),
            ),
        },
        None => connect_future.await,
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum VerificationMode {
    SkipHostname,
    SkipAll,
    Full,
    // Note: "Full" Included for completeness, making this verifier self-contained
    // and explicit about all possible verification modes, not just exceptions.
}

#[derive(Debug)]
pub struct CustomServerCertVerifier {
    delegate: Arc<WebPkiServerVerifier>,
    verification_mode: VerificationMode,
}

impl CustomServerCertVerifier {
    pub fn new(delegate: Arc<WebPkiServerVerifier>, verification_mode: VerificationMode) -> Self {
        Self {
            delegate,
            verification_mode,
        }
    }
}

// CustomServerCertVerifier delegates TLS signature verification and allows 3 VerificationMode:
// Full: delegates all verification to the original WebPkiServerVerifier
// SkipHostname: same as "Full" but ignores "NotValidForName" certificate errors
// SkipAll: all certificate verification checks are skipped.
impl RusTlsServerCertVerifier for CustomServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RusTlsError> {
        match self.verification_mode {
            VerificationMode::Full => self.delegate.verify_server_cert(
                _end_entity,
                _intermediates,
                _server_name,
                _ocsp,
                _now,
            ),
            VerificationMode::SkipHostname => {
                match self.delegate.verify_server_cert(
                    _end_entity,
                    _intermediates,
                    _server_name,
                    _ocsp,
                    _now,
                ) {
                    Ok(scv) => Ok(scv),
                    Err(RusTlsError::InvalidCertificate(cert_error)) => {
                        if let CertificateError::NotValidForNameContext { .. } = cert_error {
                            Ok(ServerCertVerified::assertion())
                        } else {
                            Err(RusTlsError::InvalidCertificate(cert_error))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            VerificationMode::SkipAll => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RusTlsError> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RusTlsError> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }
}

// Lorica: the per-peer CA cases of tests/tls_connector_verification.rs,
// here because nothing outside the crate can build a per-peer CA list.
// Both checks stay on, so the test-only `rustls_no_verify` patch above
// does not apply.
#[cfg(test)]
#[path = "../../../../tests/utils/tls_backend.rs"]
mod tls_backend;

#[cfg(test)]
mod tests {
    use super::tls_backend::{read_the_byte, Authority, Backend, Files, Outcome, BACKEND_NAME};
    use crate::connectors::{ConnectorOptions, TransportConnector};
    use crate::protocols::tls::{CustomALPN, ALPN};
    use crate::upstreams::peer::HttpPeer;
    use crate::utils::tls::WrappedX509;
    use rustls::HandshakeKind;
    use std::sync::Arc;

    fn connector(ca_file: Option<String>, crl_file: Option<String>) -> TransportConnector {
        let mut options = ConnectorOptions::new(0);
        options.ca_file = ca_file;
        options.crl_file = crl_file;
        TransportConnector::new(Some(options))
    }

    fn peer_trusting(backend: &Backend, cas: &[&Authority]) -> HttpPeer {
        let mut peer = HttpPeer::new(backend.addr, true, BACKEND_NAME.to_string())
            .expect("test setup: a peer");
        let list: Vec<WrappedX509> = cas
            .iter()
            .map(|ca| WrappedX509::parsed(ca.der.to_vec()))
            .collect();
        peer.options.ca = Some(Arc::from(list));
        peer
    }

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

    /// The CRL applies to a peer that brings its own CA list. Upstream
    /// builds that path's configuration from the roots alone.
    #[tokio::test]
    async fn a_revoked_backend_is_refused_with_a_per_peer_ca() {
        let ca = Authority::new("Test CA");
        let unrelated = Authority::new("Unrelated CA");
        let files = Files::new("revoked-per-peer-ca");
        let connector = connector(
            Some(files.write("ca.pem", &unrelated.pem)),
            Some(files.write("crl.pem", &ca.crl(&[7]))),
        );

        let mut revoked = Backend::start(&ca.leaf(7), None).await;
        let peer = peer_trusting(&revoked, &[&ca]);
        let outcome = exchange(&mut revoked, &connector, &peer).await;
        assert!(
            outcome.is_err(),
            "a revoked certificate is refused under a per-peer CA: {outcome:?}"
        );

        let mut valid = Backend::start(&ca.leaf(8), None).await;
        let peer = peer_trusting(&valid, &[&ca]);
        assert_eq!(
            exchange(&mut valid, &connector, &peer).await,
            Ok(HandshakeKind::Full),
            "a certificate the CRL does not list passes under its per-peer CA"
        );
    }

    /// Peers with the same CA list share one configuration and resume; a
    /// different list gets a configuration of its own, so a session
    /// stored under one list is never resumed under another.
    #[tokio::test]
    async fn a_per_peer_ca_list_resumes_only_under_itself() {
        let ca = Authority::new("Test CA");
        let unrelated = Authority::new("Unrelated CA");
        let connector = connector(None, None);
        let mut backend = Backend::start(&ca.leaf(7), None).await;
        let trusting = peer_trusting(&backend, &[&ca]);
        let trusting_too = peer_trusting(&backend, &[&ca]);
        let wider = peer_trusting(&backend, &[&ca, &unrelated]);
        let distrusting = peer_trusting(&backend, &[&unrelated]);

        assert_eq!(
            exchange(&mut backend, &connector, &trusting).await,
            Ok(HandshakeKind::Full)
        );
        assert_eq!(
            exchange(&mut backend, &connector, &trusting_too).await,
            Ok(HandshakeKind::Resumed),
            "a second peer with the same CA list shares the configuration"
        );
        assert_eq!(
            exchange(&mut backend, &connector, &wider).await,
            Ok(HandshakeKind::Full),
            "another CA list does not resume the first one's session"
        );
        let outcome = exchange(&mut backend, &connector, &distrusting).await;
        assert!(
            outcome.is_err(),
            "a CA list that does not trust the backend is refused, session cached or not: {outcome:?}"
        );
    }

    /// The cache itself: one configuration per distinct settings, a new
    /// one for another CA list, and a new generation after a CRL reload.
    #[tokio::test]
    async fn derived_configurations_are_shared_per_settings_and_crl_generation() {
        let ca = Authority::new("Test CA");
        let unrelated = Authority::new("Unrelated CA");
        let files = Files::new("derived-sharing");
        let connector = connector(
            Some(files.write("ca.pem", &ca.pem)),
            Some(files.write("crl.pem", &ca.crl(&[]))),
        );
        let tls_ctx = &connector.tls_ctx.ctx;
        let backend = Backend::start(&ca.leaf(7), None).await;
        let config_of = |peer: &HttpPeer| {
            let key = super::DerivedConfigKey::of(peer, None).expect("a key");
            tls_ctx.client_config(key).expect("a configuration")
        };
        let trusting = peer_trusting(&backend, &[&ca]);

        let first = config_of(&trusting);
        assert!(Arc::ptr_eq(&first, &config_of(&trusting)));
        assert!(Arc::ptr_eq(
            &first,
            &config_of(&peer_trusting(&backend, &[&ca]))
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &config_of(&peer_trusting(&backend, &[&unrelated]))
        ));

        tls_ctx.reload_crl().expect("the CRL reloads");
        assert!(!Arc::ptr_eq(&first, &config_of(&trusting)));
    }

    /// A caller that varies a setting on every connection does not grow
    /// the cache past its bound.
    #[tokio::test]
    async fn the_derived_configurations_stay_bounded() {
        let connector = connector(None, None);
        let tls_ctx = &connector.tls_ctx.ctx;
        let peer = HttpPeer::new("127.0.0.1:443", true, BACKEND_NAME.to_string())
            .expect("test setup: a peer");
        for protocol in 0..=2 * super::MAX_DERIVED_CONFIGS {
            let alpn = ALPN::Custom(CustomALPN::new(format!("p{protocol}").into_bytes()));
            let key = super::DerivedConfigKey::of(&peer, Some(&alpn)).expect("a key");
            tls_ctx.client_config(key).expect("a configuration");
            let cached = tls_ctx.verification.load().derived.lock().unwrap().len();
            assert!(
                cached <= super::MAX_DERIVED_CONFIGS,
                "{cached} configurations cached"
            );
        }
    }
}
