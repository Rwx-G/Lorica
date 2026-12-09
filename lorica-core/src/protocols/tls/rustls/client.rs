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

//! Rustls TLS client specific implementation

use crate::protocols::tls::rustls::TlsStream;
use crate::protocols::IO;
use lorica_error::ErrorType::{InvalidCert, TLSHandshakeFailure};
use lorica_error::{Error, OrErr, Result};
use lorica_tls::{RusTlsError, TlsConnector};

// Perform the TLS handshake for the given connection with the given configuration
pub async fn handshake<S: IO>(
    connector: &TlsConnector,
    domain: &str,
    io: S,
) -> Result<TlsStream<S>> {
    let mut stream = TlsStream::from_connector(connector, domain, io)
        .await
        .or_err(TLSHandshakeFailure, "tls stream error")?;

    let handshake_result = stream.connect().await;
    match handshake_result {
        Ok(()) => Ok(stream),
        Err(e) => {
            let context = format!("TLS connect() failed: {e}, SNI: {domain}");
            // As with the other TLS backends, a rejected server certificate has its own type.
            let etype = if cert_rejected(&e) {
                InvalidCert
            } else {
                TLSHandshakeFailure
            };
            Error::e_explain(etype, context)
        }
    }
}

/// Whether the handshake failed because the server certificate was rejected.
fn cert_rejected(e: &Error) -> bool {
    let rustls_error = e
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .and_then(|io| io.get_ref())
        .and_then(|inner| inner.downcast_ref::<RusTlsError>());
    matches!(rustls_error, Some(RusTlsError::InvalidCertificate(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_error::ErrorType;
    use lorica_tls::http_client::{crypto_provider, verified};
    use lorica_tls::{load_certs_and_key_files, RootCertStore, ServerConfig, TlsAcceptor};
    use std::sync::Arc;

    /// Lorica: upstream tests this through connection admission, which the
    /// fork does not carry, so the handshake is driven directly here.
    async fn handshake_error_type(server_presents_cert: bool) -> ErrorType {
        // The client trusts no root, so whatever certificate the server shows is refused.
        let connector = TlsConnector::from(Arc::new(verified(RootCertStore::empty())));
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);

        let server = async move {
            if !server_presents_cert {
                drop(server_io);
                return;
            }
            let dir = env!("CARGO_MANIFEST_DIR");
            let (certs, key) = load_certs_and_key_files(
                &format!("{dir}/tests/keys/server.crt"),
                &format!("{dir}/tests/keys/key.pem"),
            )
            .unwrap()
            .unwrap();
            let config = ServerConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            // The client aborts the handshake, so the server side fails too.
            let _ = TlsAcceptor::from(Arc::new(config)).accept(server_io).await;
        };

        let (result, ()) = tokio::join!(handshake(&connector, "openrusty.org", client_io), server);
        match result {
            Ok(_) => panic!("the handshake must fail"),
            Err(e) => e.etype().clone(),
        }
    }

    #[tokio::test]
    async fn rejected_server_certificate_is_invalid_cert() {
        assert_eq!(handshake_error_type(true).await, InvalidCert);
    }

    #[tokio::test]
    async fn other_handshake_failure_stays_tls_handshake_failure() {
        assert_eq!(handshake_error_type(false).await, TLSHandshakeFailure);
    }
}
