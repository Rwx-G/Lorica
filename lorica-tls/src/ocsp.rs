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

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use log::{debug, warn};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::oid::Oid;

/// Per-fetch timeout applied to every OCSP responder request.
const OCSP_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// A CA certificate is a few KiB and an OCSP response a few more; an
/// answer past this is neither, and is not read to the end.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// How many caIssuers URLs of one certificate are tried. A CA lists one
/// or two; the list comes from the certificate, and each URL may cost a
/// full [`OCSP_FETCH_TIMEOUT`], so a certificate listing thousands must
/// not hold the refresh loop for hours.
const MAX_CA_ISSUERS_URLS: usize = 2;

/// A caIssuers URL longer than this is not tried, nor kept as a cache
/// key.
const MAX_CA_ISSUERS_URL_LEN: usize = 2048;

/// The most caIssuers URLs [`ISSUER_CACHE`] remembers; past it the
/// oldest entry goes. The URLs come from certificates, so without a
/// bound an operator rotating them could grow the map for the life of
/// the process.
const ISSUER_CACHE_CAPACITY: usize = 256;

/// How long a downloaded issuer is reused before it is downloaded again.
const ISSUER_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a caIssuers URL that failed, or that served no issuer of the
/// certificate, is left alone: a reload nudges the refresh loop, and an
/// unreachable URL must not be tried at every one.
const ISSUER_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// How long a failure that keeps repeating unchanged stays at debug level
/// before it is warned about again.
const FAILURE_REWARN_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// A failing bundle not tried for this long, deleted or renewed, is
/// forgotten.
const FAILURE_FORGET_AFTER: Duration = Duration::from_secs(48 * 60 * 60);

/// What a caIssuers URL gave last time.
struct CachedIssuer {
    /// The certificate it served that issued a leaf, if any.
    der: Option<Vec<u8>>,
    /// Why it gave none, when it gave none.
    failure: Option<String>,
    at: Instant,
}

/// Issuer certificates downloaded from caIssuers URLs, and the URLs that
/// failed, by URL. A certificate whose chain stops before its issuer
/// would otherwise download it at every refresh. A cached issuer is used
/// for a leaf only when it issued that leaf.
static ISSUER_CACHE: LazyLock<Mutex<HashMap<String, CachedIssuer>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The last failure logged for a certificate bundle.
struct FailureNote {
    error: String,
    warned_at: Instant,
}

/// Bundles whose last fetch failed, by the SHA-256 of the bundle, so
/// [`try_fetch_ocsp`] warns when a failure is new, changes, or has
/// repeated for a day, and logs the repeats in between at debug level: a
/// failure that does not resolve itself would otherwise flood the journal
/// at every refresh and reload.
static FAILING_FETCHES: LazyLock<Mutex<HashMap<Vec<u8>, FailureNote>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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

/// The certificates of a PEM bundle, DER, in order; blocks other than
/// certificates are skipped.
fn bundle_certificates(cert_pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| format!("parse certificate PEM: {e}"))
}

/// Extract the OCSP responder URL from a PEM-encoded certificate chain.
///
/// Parses the end-entity certificate's Authority Information Access (AIA)
/// extension and returns the first OCSP responder URI found.
pub fn extract_ocsp_responder_url(cert_pem: &str) -> Option<String> {
    let blocks: Vec<CertificateDer<'static>> = bundle_certificates(cert_pem).ok()?;
    responder_url(blocks.first()?)
}

fn responder_url(leaf_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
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
/// `cert_pem` that issued it ([`crate::x509::issued_by`]), or failing
/// that a certificate from the leaf's AIA caIssuers URLs that issued it
/// too: the URLs come from the certificate, not from a trusted source.
/// A chain is rightly served without its root, so a leaf a root signs
/// directly finds no issuer in its bundle.
///
/// Builds a minimal OCSP request containing the certificate serial number,
/// issuer name hash and issuer key hash, then POSTs it to the responder.
/// Returns the raw OCSP response bytes on success.
pub async fn fetch_ocsp_response(cert_pem: &str, responder_url: &str) -> Result<Vec<u8>, String> {
    let blocks: Vec<CertificateDer<'static>> = bundle_certificates(cert_pem)?;
    fetch_for_bundle(&blocks, responder_url).await
}

async fn fetch_for_bundle(
    blocks: &[CertificateDer<'static>],
    responder_url: &str,
) -> Result<Vec<u8>, String> {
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

    let bytes: Vec<u8> = read_capped(resp).await?;
    validate_ocsp_response_bytes(&bytes)?;
    Ok(bytes)
}

/// The body of `resp`, refused past [`MAX_ANSWER_BYTES`].
async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read the answer: {e}"))?
    {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(format!("answer larger than {MAX_ANSWER_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Whether `issuer_der` is the certificate that issued `leaf_der`, by
/// [`crate::x509::issued_by`].
fn signed_leaf(leaf_der: &[u8], issuer_der: &[u8]) -> bool {
    crate::x509::der_issued_by(leaf_der, issuer_der)
}

/// The first certificate of `rest` that issued `leaf_der`, whatever its
/// position in the bundle.
fn issuer_in_bundle<'a>(leaf_der: &[u8], rest: &'a [CertificateDer<'_>]) -> Option<&'a [u8]> {
    rest.iter()
        .map(|der: &CertificateDer<'_>| der.as_ref())
        .find(|der: &&[u8]| signed_leaf(leaf_der, der))
}

/// The `http` and `https` caIssuers URLs of `leaf_der`'s AIA extension
/// (RFC 5280 4.2.2.1) Lorica tries, in the certificate's order: the first
/// [`MAX_CA_ISSUERS_URLS`] no longer than [`MAX_CA_ISSUERS_URL_LEN`].
fn ca_issuers_urls(leaf_der: &[u8]) -> Result<Vec<String>, String> {
    let (_, leaf) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| format!("parse EE cert: {e}"))?;
    Ok(access_locations(
        &leaf,
        &x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS,
    )
    .into_iter()
    .filter(|uri: &&str| {
        (uri.starts_with("http://") || uri.starts_with("https://"))
            && uri.len() <= MAX_CA_ISSUERS_URL_LEN
    })
    .take(MAX_CA_ISSUERS_URLS)
    .map(str::to_owned)
    .collect())
}

/// What [`ISSUER_CACHE`] says of a URL for one leaf.
#[derive(Debug, PartialEq, Eq)]
enum CacheLookup {
    /// It served this leaf's issuer, recently enough to reuse.
    Issuer(Vec<u8>),
    /// It failed, or served no issuer of this leaf, too recently to try
    /// again; why.
    HeldOff(String),
    /// Nothing usable: download.
    Miss,
}

fn cache_lookup(url: &str, leaf_der: &[u8], now: Instant) -> CacheLookup {
    lookup_in(
        &ISSUER_CACHE.lock().unwrap_or_else(PoisonError::into_inner),
        url,
        leaf_der,
        now,
    )
}

fn lookup_in(
    cache: &HashMap<String, CachedIssuer>,
    url: &str,
    leaf_der: &[u8],
    now: Instant,
) -> CacheLookup {
    let Some(entry) = cache.get(url) else {
        return CacheLookup::Miss;
    };
    let age: Duration = now.saturating_duration_since(entry.at);
    match &entry.der {
        Some(der) if age < ISSUER_CACHE_TTL && signed_leaf(leaf_der, der) => {
            CacheLookup::Issuer(der.clone())
        }
        // An issuer of another leaf, or one past its time: a CA that
        // renewed its key under the same URL is downloaded at once.
        Some(_) => CacheLookup::Miss,
        None if age < ISSUER_RETRY_AFTER => CacheLookup::HeldOff(
            entry
                .failure
                .clone()
                .unwrap_or_else(|| NOT_THE_ISSUER.to_string()),
        ),
        None => CacheLookup::Miss,
    }
}

const NOT_THE_ISSUER: &str = "no certificate it served issued this one";

fn cache_store(url: &str, entry: CachedIssuer) {
    store_in(
        &mut ISSUER_CACHE.lock().unwrap_or_else(PoisonError::into_inner),
        url,
        entry,
    );
}

/// Records what `url` gave, dropping what is past [`ISSUER_CACHE_TTL`]
/// and, at [`ISSUER_CACHE_CAPACITY`], the oldest entry. A failure does
/// not replace an issuer still fresh: two certificates under different
/// CAs listing one URL would otherwise take turns erasing each other's.
fn store_in(cache: &mut HashMap<String, CachedIssuer>, url: &str, entry: CachedIssuer) {
    let now: Instant = entry.at;
    cache.retain(|_, kept: &mut CachedIssuer| {
        now.saturating_duration_since(kept.at) < ISSUER_CACHE_TTL
    });
    if entry.der.is_none() {
        if let Some(CachedIssuer { der: Some(_), .. }) = cache.get(url) {
            return;
        }
    }
    if !cache.contains_key(url) && cache.len() >= ISSUER_CACHE_CAPACITY {
        let oldest: Option<String> = cache
            .iter()
            .min_by_key(|(_, kept)| kept.at)
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            cache.remove(&oldest);
        }
    }
    cache.insert(url.to_owned(), entry);
}

/// The issuer of `leaf_der` from its caIssuers URLs ([`ca_issuers_urls`]):
/// a cached issuer of this leaf when any URL has one, else a download of
/// each URL not held off, through the OCSP client, which follows no
/// redirect. Only a certificate that issued the leaf is used and cached.
async fn issuer_from_ca_issuers(leaf_der: &[u8]) -> Result<Vec<u8>, String> {
    let urls: Vec<String> = ca_issuers_urls(leaf_der)?;
    if urls.is_empty() {
        return Err(
            "no issuer certificate in chain and no http caIssuers URL in the certificate - \
             cannot build OCSP request"
                .to_string(),
        );
    }
    let mut failures: Vec<String> = Vec::new();
    let mut to_download: Vec<&String> = Vec::new();
    for url in &urls {
        match cache_lookup(url, leaf_der, Instant::now()) {
            CacheLookup::Issuer(der) => return Ok(der),
            CacheLookup::HeldOff(reason) => {
                failures.push(format!("{url:?}: {reason}, not tried again yet"))
            }
            CacheLookup::Miss => to_download.push(url),
        }
    }
    for url in to_download {
        let outcome: Result<Vec<u8>, String> =
            download_certificates(url)
                .await
                .and_then(|certificates: Vec<Vec<u8>>| {
                    certificates
                        .into_iter()
                        .find(|der: &Vec<u8>| signed_leaf(leaf_der, der))
                        .ok_or_else(|| NOT_THE_ISSUER.to_string())
                });
        let now: Instant = Instant::now();
        match outcome {
            Ok(der) => {
                debug!("OCSP: issuer certificate downloaded from caIssuers {url:?}");
                cache_store(
                    url,
                    CachedIssuer {
                        der: Some(der.clone()),
                        failure: None,
                        at: now,
                    },
                );
                return Ok(der);
            }
            Err(e) => {
                failures.push(format!("{url:?}: {e}"));
                cache_store(
                    url,
                    CachedIssuer {
                        der: None,
                        failure: Some(e),
                        at: now,
                    },
                );
            }
        }
    }
    Err(format!(
        "no issuer certificate in chain, and none from caIssuers ({}) - cannot build OCSP \
         request",
        failures.join("; ")
    ))
}

/// The certificates at `url`, DER.
async fn download_certificates(url: &str) -> Result<Vec<Vec<u8>>, String> {
    let resp = OCSP_CLIENT
        .as_ref()
        .map_err(Clone::clone)?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("returned {}", resp.status()));
    }
    certificates_in_answer(&read_capped(resp).await?)
}

/// The certificates of a caIssuers answer, DER: every certificate of a
/// PEM answer, or the answer itself when it parses as one DER
/// certificate. A certs-only CMS answer (`.p7c`), the other form RFC 5280
/// allows, is not read.
fn certificates_in_answer(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if body.trim_ascii_start().starts_with(b"-----BEGIN") {
        let certificates: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(body)
            .map(|der| der.map(|der: CertificateDer<'static>| der.to_vec()))
            .collect::<Result<Vec<Vec<u8>>, _>>()
            .map_err(|e| format!("parse PEM answer: {e}"))?;
        if certificates.is_empty() {
            return Err("a PEM answer without a certificate".to_string());
        }
        return Ok(certificates);
    }
    match x509_parser::parse_x509_certificate(body) {
        Ok(_) => Ok(vec![body.to_vec()]),
        Err(_) => {
            Err("not a DER or PEM certificate (a PKCS#7 .p7c answer is not read)".to_string())
        }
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
/// when it is new for the bundle, differs from the bundle's last one, or
/// has repeated unchanged for [`FAILURE_REWARN_AFTER`], and a debug line
/// otherwise.
pub async fn try_fetch_ocsp(cert_pem: &str) -> Option<Vec<u8>> {
    let blocks: Vec<CertificateDer<'static>> = match bundle_certificates(cert_pem) {
        Ok(blocks) => blocks,
        Err(e) => {
            debug!("OCSP: no staple, {e}");
            return None;
        }
    };
    let Some(url) = blocks.first().and_then(|leaf| responder_url(leaf)) else {
        debug!("OCSP: no staple, the certificate names no OCSP responder");
        return None;
    };
    match fetch_for_bundle(&blocks, &url).await {
        Ok(resp) => {
            forget_failure(cert_pem);
            log::info!("OCSP response fetched ({} bytes) from {url:?}", resp.len());
            Some(resp)
        }
        Err(e) => {
            if failure_is_news(cert_pem, &e, Instant::now()) {
                warn!(
                    "OCSP fetch failed for {url:?}: {e} (logged at debug level while it repeats \
                     unchanged)"
                );
            } else {
                debug!("OCSP fetch failed again for {url:?}: {e}");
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

/// Records that the fetch for `cert_pem` failed with `error`; true when
/// that deserves a warning: the bundle's last fetch did not fail, failed
/// otherwise, or was warned about [`FAILURE_REWARN_AFTER`] ago. Bundles
/// not seen for [`FAILURE_FORGET_AFTER`] are dropped.
fn failure_is_news(cert_pem: &str, error: &str, now: Instant) -> bool {
    let mut failing = FAILING_FETCHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    failing.retain(|_, note: &mut FailureNote| {
        now.saturating_duration_since(note.warned_at) < FAILURE_FORGET_AFTER
    });
    let key: Vec<u8> = bundle_key(cert_pem);
    let news: bool = match failing.get(&key) {
        None => true,
        Some(note) => {
            note.error != error
                || now.saturating_duration_since(note.warned_at) >= FAILURE_REWARN_AFTER
        }
    };
    if news {
        failing.insert(
            key,
            FailureNote {
                error: error.to_owned(),
                warned_at: now,
            },
        );
    }
    news
}

fn forget_failure(cert_pem: &str) {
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
    /// an OCSP responder and caIssuers URIs.
    fn aia(ocsp: &str, ca_issuers: &[&str]) -> CustomExtension {
        let description = |method: u8, uri: &str| -> Vec<u8> {
            // id-ad = 1.3.6.1.5.5.7.48; ocsp is .1, caIssuers .2.
            let oid: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, method];
            der_tlv(0x30, &[&oid[..], &der_tlv(0x86, uri.as_bytes())].concat())
        };
        let mut descriptions: Vec<u8> = description(0x01, ocsp);
        for uri in ca_issuers {
            descriptions.extend(description(0x02, uri));
        }
        CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            der_tlv(0x30, &descriptions),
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
    fn a_ca_issuers_answer_is_read_as_der_or_every_pem_certificate() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let other: CertifiedIssuer<'static, KeyPair> = root_ca("Other Root");
        assert_eq!(
            certificates_in_answer(root.der()).expect("DER"),
            vec![root.der().to_vec()]
        );
        let pem: String = format!("\r\n{}{}", other.pem(), root.pem());
        assert_eq!(
            certificates_in_answer(pem.as_bytes()).expect("PEM"),
            vec![other.der().to_vec(), root.der().to_vec()]
        );
        assert!(certificates_in_answer(b"-----BEGIN CERTIFICATE-----\nnot base64").is_err());
        let not_a_certificate: String =
            certificates_in_answer(b"\x30\x03\x02\x01\x00").expect_err("not a certificate");
        assert!(not_a_certificate.contains("not a DER or PEM certificate"));
    }

    #[test]
    fn only_the_first_short_http_ca_issuers_urls_are_tried() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let long: String = format!("http://192.0.2.10/{}", "a".repeat(MAX_CA_ISSUERS_URL_LEN));
        let tried: Vec<String> = (0..MAX_CA_ISSUERS_URLS + 2)
            .map(|index| {
                let scheme: &str = if index % 2 == 0 { "http" } else { "https" };
                format!("{scheme}://192.0.2.10/{index}.crt")
            })
            .collect();
        let mut listed: Vec<&str> = vec!["ldap:///CN=Test%20Root,CN=AIA", &long];
        listed.extend(tried.iter().map(String::as_str));
        let leaf: rcgen::Certificate =
            leaf_signed_by(&root, vec![aia("http://192.0.2.10/ocsp", &listed)]);
        assert_eq!(
            ca_issuers_urls(leaf.der()).expect("urls"),
            tried[..MAX_CA_ISSUERS_URLS].to_vec()
        );
    }

    fn cached(der: Option<&[u8]>, failure: Option<&str>, at: Instant) -> CachedIssuer {
        CachedIssuer {
            der: der.map(<[u8]>::to_vec),
            failure: failure.map(str::to_owned),
            at,
        }
    }

    #[test]
    fn the_issuer_cache_holds_off_failures_and_serves_only_a_signer() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let other: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let start: Instant = Instant::now();
        let mut cache: HashMap<String, CachedIssuer> = HashMap::new();

        store_in(&mut cache, "u", cached(None, Some("returned 404"), start));
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + Duration::from_secs(60)),
            CacheLookup::HeldOff("returned 404".to_string())
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + ISSUER_RETRY_AFTER),
            CacheLookup::Miss
        );

        store_in(&mut cache, "u", cached(Some(root.der()), None, start));
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start),
            CacheLookup::Issuer(root.der().to_vec())
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + ISSUER_CACHE_TTL),
            CacheLookup::Miss,
            "an issuer is downloaded again after a day"
        );
        store_in(&mut cache, "u", cached(None, Some("timed out"), start));
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start),
            CacheLookup::Issuer(root.der().to_vec()),
            "a failure does not erase a fresh issuer"
        );

        store_in(&mut cache, "v", cached(Some(other.der()), None, start));
        assert_eq!(
            lookup_in(&cache, "v", leaf.der(), start),
            CacheLookup::Miss,
            "an issuer of another leaf is downloaded again at once"
        );
    }

    #[test]
    fn the_issuer_cache_is_bounded_and_forgets_old_entries() {
        let start: Instant = Instant::now();
        let mut cache: HashMap<String, CachedIssuer> = HashMap::new();
        for index in 0..ISSUER_CACHE_CAPACITY {
            let at: Instant = start + Duration::from_secs(index as u64);
            store_in(
                &mut cache,
                &format!("u{index}"),
                cached(None, Some("x"), at),
            );
        }
        assert_eq!(cache.len(), ISSUER_CACHE_CAPACITY);
        let next: Instant = start + Duration::from_secs(ISSUER_CACHE_CAPACITY as u64);
        store_in(&mut cache, "newest", cached(None, Some("x"), next));
        assert_eq!(cache.len(), ISSUER_CACHE_CAPACITY);
        assert!(!cache.contains_key("u0"), "the oldest entry went");
        assert!(cache.contains_key("newest"));

        store_in(
            &mut cache,
            "later",
            cached(None, Some("x"), next + ISSUER_CACHE_TTL),
        );
        assert_eq!(cache.len(), 1, "entries a day old are dropped");
    }

    #[test]
    fn a_failure_is_warned_when_new_changed_or_a_day_old() {
        let bundle: &str = "a_failure_is_warned_when_new_changed_or_a_day_old";
        let start: Instant = Instant::now();
        assert!(failure_is_news(bundle, "timed out", start));
        assert!(!failure_is_news(bundle, "timed out", start));
        assert!(!failure_is_news(
            bundle,
            "timed out",
            start + Duration::from_secs(6 * 60 * 60)
        ));
        assert!(
            failure_is_news(bundle, "returned 503", start),
            "another failure is news"
        );
        assert!(
            failure_is_news(bundle, "returned 503", start + FAILURE_REWARN_AFTER),
            "a day of the same failure is warned again"
        );
        forget_failure(bundle);
        assert!(failure_is_news(
            bundle,
            "returned 503",
            start + FAILURE_REWARN_AFTER
        ));
        assert!(failure_is_news(
            "another bundle, its own first failure",
            "timed out",
            start
        ));
    }

    /// A local HTTP server: `GET /issuer.crt` answers `issuer_der`,
    /// `POST /ocsp` keeps the request body and answers
    /// [`SUCCESSFUL_OCSP_RESPONSE`], anything else a 404. Every request
    /// line is recorded.
    struct Responder {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        ocsp_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Responder {
        fn count(&self, request_line: &str) -> usize {
            self.requests
                .lock()
                .expect("requests")
                .iter()
                .filter(|line| line.as_str() == request_line)
                .count()
        }
    }

    async fn responder(issuer_der: Vec<u8>) -> Responder {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let base: String = format!("http://{}", listener.local_addr().expect("address"));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ocsp_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let (lines, bodies) = (requests.clone(), ocsp_bodies.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request: Vec<u8> = Vec::new();
                let mut buffer: [u8; 4096] = [0; 4096];
                let mut complete: Option<(usize, usize)> = None;
                while complete.is_none() {
                    let read: usize = stream.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: String =
                            String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let body_len: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                        if request.len() >= end + 4 + body_len {
                            complete = Some((end + 4, body_len));
                        }
                    }
                }
                let Some((head_end, body_len)) = complete else {
                    continue;
                };
                let line: String = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .rsplit_once(' ')
                    .map(|(method_and_path, _)| method_and_path.to_owned())
                    .unwrap_or_default();
                lines.lock().expect("requests").push(line.clone());
                let (status, content_type, body): (&str, &str, Vec<u8>) = match line.as_str() {
                    "GET /issuer.crt" => ("200 OK", "application/pkix-cert", issuer_der.clone()),
                    "POST /ocsp" => {
                        bodies
                            .lock()
                            .expect("bodies")
                            .push(request[head_end..head_end + body_len].to_vec());
                        (
                            "200 OK",
                            "application/ocsp-response",
                            SUCCESSFUL_OCSP_RESPONSE.to_vec(),
                        )
                    }
                    _ => ("404 Not Found", "text/plain", Vec::new()),
                };
                let head: String = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat()).await;
            }
        });
        Responder {
            base,
            requests,
            ocsp_bodies,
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
            vec![aia(&ocsp_url, &[&format!("{}/issuer.crt", server.base)])],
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
            server.count("GET /issuer.crt"),
            1,
            "the second fetch reuses the downloaded issuer"
        );

        let (_, parsed_root) =
            x509_parser::parse_x509_certificate(root.der()).expect("root parses");
        let root_key_hash = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            parsed_root.public_key().subject_public_key.as_ref(),
        );
        let bodies: Vec<Vec<u8>> = server.ocsp_bodies.lock().expect("bodies").clone();
        assert_eq!(bodies.len(), 2);
        for body in bodies {
            assert!(
                body.windows(root_key_hash.as_ref().len())
                    .any(|window| window == root_key_hash.as_ref()),
                "the CertID names the root's key"
            );
        }
    }

    // A CA that renewed its key under the same URL: the cached issuer no
    // longer signs the new leaf, and the new one is downloaded at once.
    #[tokio::test]
    async fn a_cached_issuer_that_does_not_sign_the_leaf_is_downloaded_again() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let previous: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ca_issuers: String = format!("{}/issuer.crt", server.base);
        cache_store(
            &ca_issuers,
            cached(Some(previous.der()), None, Instant::now()),
        );
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[&ca_issuers])]);

        fetch_ocsp_response(&leaf.pem(), &ocsp_url)
            .await
            .expect("the renewed issuer is downloaded");
        assert_eq!(server.count("GET /issuer.crt"), 1);
        assert_eq!(
            cache_lookup(&ca_issuers, leaf.der(), Instant::now()),
            CacheLookup::Issuer(root.der().to_vec()),
            "the cache now holds the renewed issuer"
        );
    }

    #[tokio::test]
    async fn a_ca_issuers_certificate_that_did_not_sign_the_leaf_is_refused_and_held_off() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(lookalike.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &[&format!("{}/issuer.crt", server.base)])],
        );
        let first: String = fetch_ocsp_response(&leaf.pem(), &ocsp_url)
            .await
            .expect_err("a certificate that did not sign the leaf is no issuer");
        assert!(first.contains(NOT_THE_ISSUER), "{first}");
        let second: String = fetch_ocsp_response(&leaf.pem(), &ocsp_url)
            .await
            .expect_err("still no issuer");
        assert!(second.contains("not tried again yet"), "{second}");
        assert_eq!(
            server.count("GET /issuer.crt"),
            1,
            "a refused URL is not downloaded again within the hour"
        );
        assert!(server.ocsp_bodies.lock().expect("bodies").is_empty());
    }

    #[tokio::test]
    async fn at_most_two_ca_issuers_urls_are_downloaded() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let missing: Vec<String> = (0..5)
            .map(|index| format!("{}/missing{index}.crt", server.base))
            .collect();
        let missing_refs: Vec<&str> = missing.iter().map(String::as_str).collect();
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &missing_refs)]);
        let error: String = fetch_ocsp_response(&leaf.pem(), &ocsp_url)
            .await
            .expect_err("no URL serves the issuer");
        assert!(error.contains("returned 404"), "{error}");
        let downloads: usize = server
            .requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|line| line.starts_with("GET /missing"))
            .count();
        assert_eq!(downloads, MAX_CA_ISSUERS_URLS);
    }

    #[tokio::test]
    async fn a_leaf_without_issuer_or_ca_issuers_url_names_both_missing() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let error: String = fetch_ocsp_response(&leaf.pem(), "http://192.0.2.10/ocsp")
            .await
            .expect_err("nothing to build the request from");
        assert!(error.contains("no issuer certificate in chain"), "{error}");
        assert!(error.contains("no http caIssuers URL"), "{error}");
    }
}
