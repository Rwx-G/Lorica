// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! OCSP stapling support.
//!
//! Fetches OCSP responses from the CA's OCSP responder and caches them
//! alongside the certificate so rustls can include them in TLS handshakes.
//! This avoids clients having to contact the CA themselves, reducing latency
//! and improving privacy.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use log::{debug, warn};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::oid::Oid;

/// Per-fetch timeout applied to every OCSP responder request.
const OCSP_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// A CA certificate is a few KiB; a caIssuers answer past this is not
/// one, and is not read to the end.
const MAX_ISSUER_DOWNLOAD_BYTES: usize = 64 * 1024;

/// Issuer certificates downloaded from a caIssuers URL, by URL, kept
/// only once they verified a leaf's signature. A certificate whose chain
/// stops before its issuer (an AD CS root signing leaves directly, whose
/// chain is served without the root) would otherwise download it again
/// on every refresh. An entry is checked again against each leaf it
/// serves, and replaced when it no longer signs one.
static DOWNLOADED_ISSUERS: LazyLock<Mutex<HashMap<String, Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The SHA-256 of every certificate bundle whose last fetch failed, so
/// [`try_fetch_ocsp`] warns on the first failure and logs the repeats at
/// debug level: a failure that does not resolve itself would otherwise
/// flood the journal at every refresh and every reload.
static FAILING_FETCHES: LazyLock<Mutex<HashSet<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Shared HTTP client for OCSP fetches.
///
/// Hoisted to a process-wide `LazyLock` (Story 8.5 AC #1) so the
/// background refresh loop and the reload path reuse one connection
/// pool instead of building a fresh `reqwest::Client` on every staple
/// fetch - mirrors the `HEALTH_HTTP_CLIENT` precedent in
/// `lorica/src/health.rs`. Redirect following stays disabled: the
/// responder URL comes from the certificate AIA extension, which an
/// attacker-issued chain controls, so a 3xx must not steer the fetch
/// into an internal service (`http://169.254.169.254/`). Audit L-7.
///
/// A platform trust store that does not load is logged once, when the
/// first fetch builds the client, and every fetch then fails with that
/// reason (stapling is skipped, as for any other fetch failure) instead
/// of panicking in the refresh loop.
static OCSP_CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    let client: Result<reqwest::Client, String> = crate::http_client::public()
        .map_err(|e| format!("OCSP client trust roots: {e}"))
        .and_then(|tls| {
            crate::http_client::client_builder(tls)
                .timeout(OCSP_FETCH_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("OCSP client: {e}"))
        });
    if let Err(reason) = &client {
        warn!("OCSP stapling unavailable: {reason}");
    }
    client
});

/// Extract the OCSP responder URL from a PEM-encoded certificate chain.
///
/// Parses the end-entity certificate's Authority Information Access (AIA)
/// extension and returns the first OCSP responder URI found.
pub fn extract_ocsp_responder_url(cert_pem: &str) -> Option<String> {
    use x509_parser::pem::parse_x509_pem;

    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;

    access_locations(
        &cert,
        &x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP,
    )
    .into_iter()
    .next()
    .map(str::to_owned)
}

/// The URIs that `cert`'s Authority Information Access extension gives
/// for `method`, in the order the certificate lists them.
fn access_locations<'a>(cert: &'a X509Certificate<'_>, method: &Oid<'_>) -> Vec<&'a str> {
    let mut uris: Vec<&'a str> = Vec::new();
    for ext in cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) =
            ext.parsed_extension()
        {
            for desc in aia.accessdescs.iter() {
                if desc.access_method == *method {
                    if let x509_parser::extensions::GeneralName::URI(uri) = desc.access_location {
                        uris.push(uri);
                    }
                }
            }
        }
    }
    uris
}

/// Fetch an OCSP response from the given responder URL for the first
/// certificate of `cert_pem`.
///
/// The issuer, whose name and key the request identifies the
/// certificate by, is the first certificate after the leaf in
/// `cert_pem` that signed it, or failing that the certificate at the
/// leaf's AIA caIssuers URL, which must have signed it too: the URL comes
/// from the certificate, not from a trusted source. A chain is rightly served without its
/// root, so a leaf a root signs directly finds no issuer in its bundle.
///
/// Builds a minimal OCSP request containing the certificate serial number,
/// issuer name hash and issuer key hash, then POSTs it to the responder.
/// Returns the raw OCSP response bytes on success.
pub async fn fetch_ocsp_response(cert_pem: &str, responder_url: &str) -> Result<Vec<u8>, String> {
    let blocks: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse certificate PEM: {e}"))?;
    let (leaf_der, rest) = blocks
        .split_first()
        .ok_or_else(|| "no certificate in the PEM bundle".to_string())?;

    let issuer_der: Vec<u8> = match issuer_in_bundle(leaf_der, rest) {
        Some(der) => der.to_vec(),
        None => issuer_from_ca_issuers(leaf_der).await?,
    };

    let (_, ee_cert) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| format!("parse EE cert: {e}"))?;
    let (_, issuer_cert) = x509_parser::parse_x509_certificate(&issuer_der)
        .map_err(|e| format!("parse issuer cert: {e}"))?;

    // Build OCSP request (minimal: SHA-1 hash of issuer name + key + serial)
    use aws_lc_rs::digest;

    let issuer_name_hash =
        digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, ee_cert.issuer().as_raw());
    let issuer_key_hash = digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        issuer_cert.public_key().subject_public_key.as_ref(),
    );
    let serial = ee_cert.raw_serial();

    // ASN.1 DER encode the OCSP request manually (RFC 6960)
    let cert_id = build_cert_id(issuer_name_hash.as_ref(), issuer_key_hash.as_ref(), serial);
    let ocsp_request = build_ocsp_request(&cert_id);

    // POST to OCSP responder using the shared `OCSP_CLIENT` (timeout +
    // redirect policy baked into the static builder - see the client
    // doc comment for the AIA-controlled-URL / audit L-7 rationale).
    let resp = OCSP_CLIENT
        .as_ref()
        .map_err(Clone::clone)?
        .post(responder_url)
        .header("Content-Type", "application/ocsp-request")
        .body(ocsp_request)
        .send()
        .await
        .map_err(|e| format!("OCSP request failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("OCSP responder returned {}", resp.status()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("read OCSP response: {e}"))?;

    validate_ocsp_response_bytes(&bytes)?;
    Ok(bytes.to_vec())
}

/// Whether `issuer_der` is the certificate that issued `leaf_der`: its
/// subject is the leaf's issuer, byte for byte, and the leaf's signature
/// verifies under its key. The name alone is copied at will; only the
/// signature tells the issuer from a certificate made to look like it.
fn signed_leaf(leaf_der: &[u8], issuer_der: &[u8]) -> bool {
    let Ok((_, leaf)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    let Ok((_, issuer)) = x509_parser::parse_x509_certificate(issuer_der) else {
        return false;
    };
    issuer.subject().as_raw() == leaf.issuer().as_raw()
        && leaf.verify_signature(Some(issuer.public_key())).is_ok()
}

/// The first certificate of `rest` that issued `leaf_der`, whatever its
/// position in the bundle.
fn issuer_in_bundle<'a>(leaf_der: &[u8], rest: &'a [CertificateDer<'_>]) -> Option<&'a [u8]> {
    rest.iter()
        .map(|der: &CertificateDer<'_>| der.as_ref())
        .find(|der: &&[u8]| signed_leaf(leaf_der, der))
}

/// The issuer of `leaf_der` from the `http` and `https` caIssuers URLs of
/// its AIA extension (RFC 5280 4.2.2.1), in the certificate's order: the
/// cached copy when it still signs the leaf, else a download through the
/// OCSP client, which follows no redirect. A download that does not sign
/// the leaf is refused, and only one that does is cached.
async fn issuer_from_ca_issuers(leaf_der: &[u8]) -> Result<Vec<u8>, String> {
    let urls: Vec<String> = {
        let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der)
            .map_err(|e| format!("parse EE cert: {e}"))?;
        access_locations(
            &leaf,
            &x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS,
        )
        .into_iter()
        .filter(|uri: &&str| uri.starts_with("http://") || uri.starts_with("https://"))
        .map(str::to_owned)
        .collect()
    };
    if urls.is_empty() {
        return Err(
            "no issuer certificate in chain and no http caIssuers URL in the \
                    certificate - cannot build OCSP request"
                .to_string(),
        );
    }
    let mut failures: Vec<String> = Vec::new();
    for url in &urls {
        let cached: Option<Vec<u8>> = DOWNLOADED_ISSUERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url)
            .cloned();
        if let Some(der) = cached.filter(|der: &Vec<u8>| signed_leaf(leaf_der, der)) {
            return Ok(der);
        }
        match download_issuer(url).await {
            Ok(der) if signed_leaf(leaf_der, &der) => {
                debug!("OCSP: issuer certificate downloaded from caIssuers {url}");
                DOWNLOADED_ISSUERS
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(url.clone(), der.clone());
                return Ok(der);
            }
            Ok(_) => failures.push(format!("{url}: not the certificate's issuer")),
            Err(e) => failures.push(format!("{url}: {e}")),
        }
    }
    Err(format!(
        "no issuer certificate in chain, and none from caIssuers ({}) - cannot build OCSP \
         request",
        failures.join("; ")
    ))
}

/// The certificate at `url`, DER, from a DER or a PEM answer.
async fn download_issuer(url: &str) -> Result<Vec<u8>, String> {
    let mut resp = OCSP_CLIENT
        .as_ref()
        .map_err(Clone::clone)?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("returned {}", resp.status()));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read the answer: {e}"))?
    {
        if body.len() + chunk.len() > MAX_ISSUER_DOWNLOAD_BYTES {
            return Err(format!(
                "answer larger than {MAX_ISSUER_DOWNLOAD_BYTES} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    certificate_der(&body)
}

/// A caIssuers answer as DER: a PEM answer is decoded, anything else is
/// taken as DER and left to the signature check to accept or refuse.
fn certificate_der(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.trim_ascii_start().starts_with(b"-----BEGIN") {
        CertificateDer::from_pem_slice(body)
            .map(|der: CertificateDer<'static>| der.to_vec())
            .map_err(|e| format!("parse PEM answer: {e}"))
    } else {
        Ok(body.to_vec())
    }
}

/// Validate the structural well-formedness of an OCSP response
/// payload (RFC 6960 section 4.2.1). Pure function that takes
/// raw bytes and returns either `Ok(())` or a human-readable
/// error string ; extracted from `fetch_ocsp_response` so the
/// hand-rolled DER parsing has a fuzz harness target outside
/// the network path (v1.5.1 audit L-4).
///
/// Checks performed :
///
/// - Overall length >= 5 bytes (the smallest valid OCSP
///   response shape : SEQUENCE-tag + 1-byte len + ENUMERATED-tag
///   + 1-byte len + value).
/// - First byte is `0x30` (DER SEQUENCE tag).
/// - SEQUENCE length encoding parses cleanly (short form with
///   `bytes[1] < 0x80`, or long form `0x81` / `0x82`). Other
///   long-form bytes are accepted as the legacy `4`-offset
///   path - the function does NOT panic on malformed length
///   bytes ; it surfaces an error.
/// - The responseStatus ENUMERATED field (tag `0x0A`, length 1,
///   value 0 = successful) is present at the computed offset
///   and the value is 0.
///
/// Known limitation : the function does not cross-check that
/// the SEQUENCE-declared content length matches `bytes.len() -
/// status_offset` ; a length byte declaring more content than
/// the buffer carries surfaces as an error from the
/// downstream rustls OCSP-stapling parse rather than from this
/// pre-flight check. The worst case is `try_fetch_ocsp`
/// returning `None` and the proxy serving the request without
/// a stapled OCSP response (best-effort behaviour, no security
/// regression). The fuzz harness in `fuzz/fuzz_targets/fuzz_ocsp_response.rs`
/// pins the no-panic invariant on arbitrary input.
pub fn validate_ocsp_response_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 5 {
        return Err("OCSP response too short".to_string());
    }
    if bytes[0] != 0x30 {
        return Err("invalid OCSP response (not a DER SEQUENCE)".to_string());
    }
    let status_offset = if bytes[1] < 0x80 {
        2 // short form: 1-byte length
    } else if bytes[1] == 0x81 {
        3 // long form: 2 header bytes + 1 length byte
    } else {
        4 // long form: 2 header bytes + 2 length bytes
    };
    if bytes.len() <= status_offset + 2 {
        return Err("OCSP response too short for status field".to_string());
    }
    if bytes[status_offset] != 0x0A || bytes[status_offset + 2] != 0x00 {
        let status = bytes.get(status_offset + 2).copied().unwrap_or(0xFF);
        return Err(format!(
            "OCSP response status is {} (expected 0 = successful)",
            status
        ));
    }
    Ok(())
}

/// Fetch OCSP response for a certificate, returning None on any error.
/// Does not fail - OCSP stapling is best-effort. A failure is a warning
/// the first time for a given certificate bundle and a debug line on
/// every repeat, until a fetch for it succeeds.
pub async fn try_fetch_ocsp(cert_pem: &str) -> Option<Vec<u8>> {
    let url = extract_ocsp_responder_url(cert_pem)?;
    match fetch_ocsp_response(cert_pem, &url).await {
        Ok(resp) => {
            note_fetch_succeeded(cert_pem);
            log::info!("OCSP response fetched ({} bytes) from {url}", resp.len());
            Some(resp)
        }
        Err(e) => {
            if note_fetch_failed(cert_pem) {
                warn!("OCSP fetch failed for {url}: {e} (repeats are logged at debug level)");
            } else {
                debug!("OCSP fetch failed again for {url}: {e}");
            }
            None
        }
    }
}

fn bundle_key(cert_pem: &str) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_pem.as_bytes())
        .as_ref()
        .to_vec()
}

/// Records a failed fetch for `cert_pem`; true when its previous fetch
/// did not fail too.
fn note_fetch_failed(cert_pem: &str) -> bool {
    FAILING_FETCHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(bundle_key(cert_pem))
}

fn note_fetch_succeeded(cert_pem: &str) {
    FAILING_FETCHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&bundle_key(cert_pem));
}

// --- ASN.1 DER encoding helpers (minimal OCSP request) ---

/// Encode a TLV (tag-length-value) in DER.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    debug_assert!(
        len <= 0xFFFF,
        "DER TLV content exceeds 2-byte length encoding"
    );
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Build a CertID (RFC 6960 section 4.1.1):
/// CertID ::= SEQUENCE {
///   hashAlgorithm  AlgorithmIdentifier (SHA-1),
///   issuerNameHash OCTET STRING,
///   issuerKeyHash  OCTET STRING,
///   serialNumber   CertificateSerialNumber (INTEGER)
/// }
fn build_cert_id(issuer_name_hash: &[u8], issuer_key_hash: &[u8], serial: &[u8]) -> Vec<u8> {
    // SHA-1 AlgorithmIdentifier: SEQUENCE { OID 1.3.14.3.2.26, NULL }
    let sha1_oid = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
    let null = [0x05, 0x00];
    let mut algo_id = sha1_oid.to_vec();
    algo_id.extend_from_slice(&null);
    let algo_seq = der_tlv(0x30, &algo_id);

    let name_hash = der_tlv(0x04, issuer_name_hash);
    let key_hash = der_tlv(0x04, issuer_key_hash);
    let serial_int = der_tlv(0x02, serial);

    let mut cert_id_content = Vec::new();
    cert_id_content.extend_from_slice(&algo_seq);
    cert_id_content.extend_from_slice(&name_hash);
    cert_id_content.extend_from_slice(&key_hash);
    cert_id_content.extend_from_slice(&serial_int);

    der_tlv(0x30, &cert_id_content)
}

/// Build a minimal OCSPRequest (RFC 6960 section 4.1.1):
/// OCSPRequest ::= SEQUENCE {
///   tbsRequest TBSRequest ::= SEQUENCE {
///     requestList SEQUENCE OF Request ::= SEQUENCE {
///       reqCert CertID
///     }
///   }
/// }
fn build_ocsp_request(cert_id: &[u8]) -> Vec<u8> {
    let request = der_tlv(0x30, cert_id); // Request
    let request_list = der_tlv(0x30, &request); // SEQUENCE OF Request
    let tbs_request = der_tlv(0x30, &request_list); // TBSRequest
    der_tlv(0x30, &tbs_request) // OCSPRequest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ocsp_url_no_aia() {
        // Self-signed cert without AIA extension
        let self_signed = "-----BEGIN CERTIFICATE-----
MIIBkTCB+wIUXKoZlpMNDRaJD+tbp3S4dLhWIhQwDQYJKoZIhvcNAQELBQAwFDES
MBAGA1UEAwwJbG9jYWxob3N0MB4XDTI0MDEwMTAwMDAwMFoXDTI1MDEwMTAwMDAw
MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJB
AL7ebONT52KKwGBR4gNc6gMC2RqGzNU0I63RqKwtiRCFcG/sBTMlo/3aEH3/smn8
kJVNZVTO+LSyQgSZfBBOYAkCAwEAAaMhMB8wHQYDVR0OBBYEFNuT1B6D5CmPOhYb
DJx2E3oFHiWJMA0GCSqGSIb3DQEBCwUAA0EAJqIj5+MYtXm5M2JaANzFNoHh1evB
LJagjH4BgO+sTf0qoGih6SSTt0rBLHmSrtYxHOFGNwPDR1WxKaHmg0c3w==
-----END CERTIFICATE-----";
        assert!(extract_ocsp_responder_url(self_signed).is_none());
    }

    #[test]
    fn test_der_tlv_short_length() {
        let data = vec![0x01, 0x02, 0x03];
        let encoded = der_tlv(0x04, &data);
        assert_eq!(encoded, vec![0x04, 0x03, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_build_cert_id_structure() {
        let name_hash = vec![0u8; 20]; // SHA-1 produces 20 bytes
        let key_hash = vec![1u8; 20];
        let serial = vec![0x01, 0x00, 0x01];

        let cert_id = build_cert_id(&name_hash, &key_hash, &serial);
        // Must be a SEQUENCE (tag 0x30)
        assert_eq!(cert_id[0], 0x30);
    }

    #[test]
    fn test_build_ocsp_request_structure() {
        let cert_id = vec![0x30, 0x03, 0x01, 0x02, 0x03]; // dummy CertID
        let request = build_ocsp_request(&cert_id);
        // Nested SEQUENCEs: OCSPRequest > TBSRequest > RequestList > Request
        assert_eq!(request[0], 0x30); // OCSPRequest SEQUENCE
    }

    // v1.5.1 audit L-4 : the OCSP response validator is extracted
    // into a pure fn so the fuzz harness in `fuzz/fuzz_targets/`
    // can exercise it outside the network path. These unit tests
    // pin the specific shapes the audit flagged ; the fuzz harness
    // covers "no panic on arbitrary input" more broadly.

    #[test]
    fn validate_ocsp_response_rejects_empty_input() {
        assert!(validate_ocsp_response_bytes(&[]).is_err());
    }

    #[test]
    fn validate_ocsp_response_rejects_short_input() {
        assert!(validate_ocsp_response_bytes(&[0x30, 0x03, 0x0A]).is_err());
    }

    #[test]
    fn validate_ocsp_response_rejects_non_sequence_tag() {
        // Tag 0x31 = SET (not SEQUENCE) ; must fail the "DER SEQUENCE" check.
        assert!(validate_ocsp_response_bytes(&[0x31, 0x03, 0x0A, 0x01, 0x00]).is_err());
    }

    #[test]
    fn validate_ocsp_response_accepts_successful_short_form() {
        // 0x30 SEQUENCE, 0x03 length=3 content, 0x0A ENUMERATED,
        // 0x01 length=1, 0x00 value=successful.
        let ok_payload = [0x30, 0x03, 0x0A, 0x01, 0x00];
        assert!(validate_ocsp_response_bytes(&ok_payload).is_ok());
    }

    #[test]
    fn validate_ocsp_response_rejects_non_zero_status() {
        // status byte = 1 (malformedRequest) - not success.
        let bad_status = [0x30, 0x03, 0x0A, 0x01, 0x01];
        assert!(validate_ocsp_response_bytes(&bad_status).is_err());
    }

    #[test]
    fn validate_ocsp_response_does_not_panic_on_long_form_overshoot() {
        // Audit L-4 shape : long-form 0x82 declares a 5-byte
        // content length on a 7-byte buffer - the bound check
        // at `bytes.len() <= status_offset + 2` passes (the
        // overshoot is structural, not a length underflow).
        // The function must return `Ok` or `Err` but MUST NOT
        // panic.
        let overshoot = [0x30, 0x82, 0x00, 0x05, 0x0A, 0x01, 0x00];
        // Explicitly not asserting Ok or Err - just "no panic".
        let _ = validate_ocsp_response_bytes(&overshoot);
    }

    #[test]
    fn validate_ocsp_response_does_not_panic_on_truncated_long_form() {
        // Long-form 0x82 announces 2 length bytes but the buffer
        // only has 5 bytes (enough to barely pass the length check).
        let truncated = [0x30, 0x82, 0x00, 0x05, 0x0A];
        let _ = validate_ocsp_response_bytes(&truncated);
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
        DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// The smallest successful OCSPResponse `validate_ocsp_response_bytes`
    /// accepts.
    const SUCCESSFUL_OCSP_RESPONSE: [u8; 5] = [0x30, 0x03, 0x0A, 0x01, 0x00];

    fn key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test setup: key")
    }

    fn named(common_name: &str) -> CertificateParams {
        let mut params: CertificateParams = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params
    }

    fn ca_params(common_name: &str) -> CertificateParams {
        let mut params: CertificateParams = named(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    fn root_ca(common_name: &str) -> CertifiedIssuer<'static, KeyPair> {
        CertifiedIssuer::self_signed(ca_params(common_name), key()).expect("test setup: root")
    }

    /// An AuthorityInfoAccessSyntax extension (RFC 5280 4.2.2.1) giving
    /// an OCSP responder and a caIssuers URI.
    fn aia(ocsp: &str, ca_issuers: &str) -> CustomExtension {
        let description = |method: u8, uri: &str| -> Vec<u8> {
            // id-ad = 1.3.6.1.5.5.7.48; ocsp is .1, caIssuers .2.
            let oid: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, method];
            der_tlv(0x30, &[&oid[..], &der_tlv(0x86, uri.as_bytes())].concat())
        };
        CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            der_tlv(
                0x30,
                &[description(0x01, ocsp), description(0x02, ca_issuers)].concat(),
            ),
        )
    }

    fn leaf_signed_by(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        extensions: Vec<CustomExtension>,
    ) -> rcgen::Certificate {
        let mut params: CertificateParams = named("web01.example.com");
        params.custom_extensions = extensions;
        params.signed_by(&key(), issuer).expect("test setup: leaf")
    }

    fn found(leaf: &rcgen::Certificate, rest: &[&CertificateDer<'static>]) -> Option<Vec<u8>> {
        let rest: Vec<CertificateDer<'static>> = rest.iter().map(|der| (*der).clone()).collect();
        issuer_in_bundle(leaf.der(), &rest).map(<[u8]>::to_vec)
    }

    #[test]
    fn the_issuer_is_found_wherever_it_sits_in_the_bundle() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let issuing: CertifiedIssuer<'static, KeyPair> =
            CertifiedIssuer::signed_by(ca_params("Test Issuing"), key(), &root)
                .expect("test setup: issuing");
        let leaf: rcgen::Certificate = leaf_signed_by(&issuing, Vec::new());
        for rest in [
            vec![issuing.der(), root.der()],
            vec![root.der(), issuing.der()],
            vec![issuing.der()],
        ] {
            assert_eq!(found(&leaf, &rest), Some(issuing.der().to_vec()));
        }
        assert_eq!(found(&leaf, &[root.der()]), None);
    }

    // An AD CS root that signs server certificates directly: the chain
    // stored for the leaf is empty, the root being left out of it.
    #[test]
    fn a_root_signing_the_leaf_directly_is_its_issuer() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        assert_eq!(found(&leaf, &[root.der()]), Some(root.der().to_vec()));
        assert_eq!(found(&leaf, &[]), None);
    }

    #[test]
    fn a_lookalike_issuer_is_refused_by_signature() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        assert_eq!(
            found(&leaf, &[lookalike.der(), root.der()]),
            Some(root.der().to_vec())
        );
        assert_eq!(found(&leaf, &[lookalike.der()]), None);
    }

    #[test]
    fn a_ca_issuers_answer_is_read_as_der_or_pem() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        assert_eq!(
            certificate_der(root.der()).expect("DER"),
            root.der().to_vec()
        );
        let pem: String = format!("\r\n{}", root.pem());
        assert_eq!(
            certificate_der(pem.as_bytes()).expect("PEM"),
            root.der().to_vec()
        );
        assert!(certificate_der(b"-----BEGIN CERTIFICATE-----\nnot base64").is_err());
    }

    #[test]
    fn a_failure_warns_once_until_a_fetch_succeeds() {
        let bundle: &str = "a_failure_warns_once_until_a_fetch_succeeds";
        assert!(note_fetch_failed(bundle));
        assert!(!note_fetch_failed(bundle));
        assert!(!note_fetch_failed(bundle));
        note_fetch_succeeded(bundle);
        assert!(note_fetch_failed(bundle));
        assert!(note_fetch_failed("another bundle, its own first failure"));
    }

    /// A local HTTP server: `GET /issuer.crt` answers `issuer_der` and
    /// counts the downloads, `POST /ocsp` keeps the request body and
    /// answers [`SUCCESSFUL_OCSP_RESPONSE`].
    struct Responder {
        base: String,
        downloads: Arc<AtomicUsize>,
        ocsp_requests: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    async fn responder(issuer_der: Vec<u8>) -> Responder {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let base: String = format!("http://{}", listener.local_addr().expect("address"));
        let downloads: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
        let ocsp_requests: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let (counted, kept) = (downloads.clone(), ocsp_requests.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request: Vec<u8> = Vec::new();
                let mut buffer: [u8; 4096] = [0; 4096];
                let (head_end, body_len) = loop {
                    let read: usize = stream.read(&mut buffer).await.expect("read");
                    assert!(read > 0, "the client closed before its request ended");
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: String =
                            String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let body_len: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .map_or(0, |value| value.trim().parse().expect("length"));
                        break (end + 4, body_len);
                    }
                };
                while request.len() < head_end + body_len {
                    let read: usize = stream.read(&mut buffer).await.expect("read");
                    request.extend_from_slice(&buffer[..read]);
                }
                let (content_type, body): (&str, Vec<u8>) =
                    if request.starts_with(b"GET /issuer.crt ") {
                        counted.fetch_add(1, Ordering::SeqCst);
                        ("application/pkix-cert", issuer_der.clone())
                    } else if request.starts_with(b"POST /ocsp ") {
                        kept.lock()
                            .expect("requests")
                            .push(request[head_end..].to_vec());
                        (
                            "application/ocsp-response",
                            SUCCESSFUL_OCSP_RESPONSE.to_vec(),
                        )
                    } else {
                        panic!("unexpected request: {}", String::from_utf8_lossy(&request));
                    };
                let head: String = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(&[head.as_bytes(), &body].concat())
                    .await
                    .expect("write");
            }
        });
        Responder {
            base,
            downloads,
            ocsp_requests,
        }
    }

    // The case of an AD CS root signing leaves directly: the stored PEM
    // is the leaf alone, and the issuer comes from the caIssuers URL,
    // once, then from the cache.
    #[tokio::test]
    async fn a_leaf_without_its_issuer_staples_through_its_ca_issuers_url() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &format!("{}/issuer.crt", server.base))],
        );
        let cert_pem: String = leaf.pem();
        assert_eq!(
            extract_ocsp_responder_url(&cert_pem).as_deref(),
            Some(ocsp_url.as_str())
        );

        for _ in 0..2 {
            let staple: Vec<u8> = fetch_ocsp_response(&cert_pem, &ocsp_url)
                .await
                .expect("the issuer resolves through caIssuers");
            assert_eq!(staple, SUCCESSFUL_OCSP_RESPONSE.to_vec());
        }
        assert_eq!(
            server.downloads.load(Ordering::SeqCst),
            1,
            "the second fetch reuses the downloaded issuer"
        );

        let (_, parsed_root) =
            x509_parser::parse_x509_certificate(root.der()).expect("root parses");
        let root_key_hash = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            parsed_root.public_key().subject_public_key.as_ref(),
        );
        let requests: Vec<Vec<u8>> = server.ocsp_requests.lock().expect("requests").clone();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert!(
                request
                    .windows(root_key_hash.as_ref().len())
                    .any(|window| window == root_key_hash.as_ref()),
                "the CertID names the root's key"
            );
        }
    }

    #[tokio::test]
    async fn a_ca_issuers_certificate_that_did_not_sign_the_leaf_is_refused() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(lookalike.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &format!("{}/issuer.crt", server.base))],
        );
        for _ in 0..2 {
            let error: String = fetch_ocsp_response(&leaf.pem(), &ocsp_url)
                .await
                .expect_err("a certificate that did not sign the leaf is no issuer");
            assert!(error.contains("not the certificate's issuer"), "{error}");
        }
        assert_eq!(
            server.downloads.load(Ordering::SeqCst),
            2,
            "a refused download is not cached"
        );
        assert!(server.ocsp_requests.lock().expect("requests").is_empty());
    }

    #[tokio::test]
    async fn a_leaf_without_issuer_or_ca_issuers_url_names_both_missing() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let error: String = fetch_ocsp_response(&leaf.pem(), "http://192.0.2.10/ocsp")
            .await
            .expect_err("nothing to build the request from");
        assert!(error.contains("no http caIssuers URL"), "{error}");
    }
}
