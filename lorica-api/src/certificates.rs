//! TLS certificate CRUD plus self-signed generation. ACME-issued certs are
//! created via the [`crate::acme`] module but managed here once stored.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use axum::extract::{Extension, Path, Query};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use lorica_config::models::CertificateSource;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::db::db_blocking;
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::middleware::auth::Session;
use crate::middleware::rate_limit::RateLimiter;
use crate::server::AppState;

/// Compact certificate view returned by list endpoints (no PEM body).
#[derive(Serialize)]
pub struct CertificateResponse {
    /// Cert row id.
    pub id: String,
    /// Primary CN / SAN.
    pub domain: String,
    /// Extra SAN DNS names parsed from the cert.
    pub san_domains: Vec<String>,
    /// The leaf's `iPAddress` SAN entries, derived from the PEM, for
    /// display only: never part of `san_domains`.
    pub san_ips: Vec<String>,
    /// SHA-256 fingerprint (hex).
    pub fingerprint: String,
    /// Issuer DN.
    pub issuer: String,
    /// RFC 3339 not-before timestamp.
    pub not_before: String,
    /// RFC 3339 not-after timestamp.
    pub not_after: String,
    /// Whether the cert was issued by Lorica's ACME flow.
    pub is_acme: bool,
    /// Whether the ACME renewal loop auto-renews this cert.
    pub acme_auto_renew: bool,
    /// RFC 3339 insert timestamp.
    pub created_at: String,
    /// ACME method (`"http01"` / `"dns01-*"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_method: Option<String>,
    /// Global DNS provider ID for DNS-01 renewals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_dns_provider_id: Option<String>,
    /// The contact address of the ACME account the certificate's orders
    /// use, renewals included; absent when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_contact_email: Option<String>,
    /// The leaf's subject as issued, an RFC 4514 string, RDNs last to first
    /// as the RFC writes them; empty when the stored PEM cannot be read.
    pub subject: String,
    /// Where the certificate comes from, derived (Epic 13 D14), so the
    /// dashboard never re-derives it.
    pub source: CertificateSource,
    /// The AD CS fields, `null` for every other source.
    #[serde(flatten)]
    pub adcs: AdcsCertificateFields,
    /// The last renewal attempt this node recorded, on the list read;
    /// absent when none is recorded, and on the answers of writes. A
    /// failure is returned only while the certificate still serves the
    /// leaf it was made on (`ConfigStore::list_certificate_renewals`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_renewal: Option<LastRenewal>,
}

/// A certificate's last renewal attempt, as the certificate views show
/// it ([`lorica_config::models::CertificateRenewal`]).
#[derive(Debug, Serialize)]
pub struct LastRenewal {
    /// RFC 3339 instant the attempt ended.
    pub attempted_at: String,
    /// What it came to.
    pub outcome: lorica_config::models::RenewalOutcome,
    /// For a failure, the closed word of what failed.
    pub error_class: Option<String>,
}

impl From<lorica_config::models::CertificateRenewal> for LastRenewal {
    fn from(renewal: lorica_config::models::CertificateRenewal) -> LastRenewal {
        LastRenewal {
            attempted_at: renewal.attempted_at.to_rfc3339(),
            outcome: renewal.outcome,
            error_class: renewal.error_class,
        }
    }
}

/// The `adcs_*` columns of a certificate as every certificate view
/// returns them: always present, `null` when unset.
#[derive(Serialize)]
pub struct AdcsCertificateFields {
    /// The AD CS authority that issues and renews the certificate.
    pub adcs_authority_id: Option<String>,
    /// The template common name it was requested with.
    pub adcs_template: Option<String>,
    /// The template observed in the issued certificate: the OID of
    /// extension 1.3.6.1.4.1.311.21.7, or the name of 1.3.6.1.4.1.311.20.2.
    pub adcs_template_oid: Option<String>,
    /// The authority's request identifier.
    pub adcs_request_id: Option<String>,
}

impl AdcsCertificateFields {
    fn of(c: &lorica_config::models::Certificate) -> AdcsCertificateFields {
        AdcsCertificateFields {
            adcs_authority_id: c.adcs_authority_id.clone(),
            adcs_template: c.adcs_template.clone(),
            adcs_template_oid: c.adcs_template_oid.clone(),
            adcs_request_id: c.adcs_request_id.clone(),
        }
    }
}

/// JSON body for `POST /api/v1/certificates` - upload a PEM cert and key.
#[derive(Deserialize)]
pub struct CreateCertificateRequest {
    /// Primary hostname the cert binds to.
    pub domain: String,
    /// PEM-encoded leaf + chain.
    pub cert_pem: String,
    /// PEM-encoded private key.
    pub key_pem: String,
}

/// JSON body for `POST /api/v1/certificates/self-signed`.
#[derive(Deserialize)]
pub struct GenerateSelfSignedRequest {
    /// Hostname the self-signed cert binds to.
    pub domain: String,
}

/// JSON body for `PUT /api/v1/certificates/:id`. Only supplied fields are mutated.
#[derive(Deserialize)]
pub struct UpdateCertificateRequest {
    /// New primary hostname.
    pub domain: Option<String>,
    /// New PEM cert + chain.
    pub cert_pem: Option<String>,
    /// New PEM private key.
    pub key_pem: Option<String>,
    /// ACME method override.
    pub acme_method: Option<String>,
    /// New DNS provider reference for DNS-01 renewals.
    pub acme_dns_provider_id: Option<String>,
    /// Toggle auto-renewal for this cert.
    pub acme_auto_renew: Option<bool>,
    /// New ACME account contact for the certificate's renewals; an
    /// empty string removes it. ACME certificates only.
    pub acme_contact_email: Option<String>,
}

/// Detailed certificate view returned by `GET /api/v1/certificates/:id`,
/// including the PEM body and the routes that reference it.
#[derive(Serialize)]
pub struct CertificateDetailResponse {
    /// Cert row id.
    pub id: String,
    /// Primary hostname.
    pub domain: String,
    /// SAN DNS names from the cert.
    pub san_domains: Vec<String>,
    /// The leaf's `iPAddress` SAN entries, derived from the PEM, for
    /// display only: never part of `san_domains`.
    pub san_ips: Vec<String>,
    /// SHA-256 fingerprint (hex).
    pub fingerprint: String,
    /// PEM-encoded leaf + chain.
    pub cert_pem: String,
    /// Issuer DN.
    pub issuer: String,
    /// RFC 3339 not-before timestamp.
    pub not_before: String,
    /// RFC 3339 not-after timestamp.
    pub not_after: String,
    /// Whether the cert is ACME-issued.
    pub is_acme: bool,
    /// Whether the ACME loop auto-renews this cert.
    pub acme_auto_renew: bool,
    /// RFC 3339 insert timestamp.
    pub created_at: String,
    /// IDs of routes currently pointing at this cert.
    pub associated_routes: Vec<String>,
    /// ACME method when `is_acme`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_method: Option<String>,
    /// The DNS provider a DNS-01 renewal reads, as in the list view;
    /// without one an automated DNS-01 certificate cannot renew.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_dns_provider_id: Option<String>,
    /// The contact address of the ACME account the certificate's orders
    /// use, renewals included; absent when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_contact_email: Option<String>,
    /// The leaf's subject as issued, an RFC 4514 string, RDNs last to first
    /// as the RFC writes them; empty when the stored PEM cannot be read.
    pub subject: String,
    /// Where the certificate comes from, derived (Epic 13 D14).
    pub source: CertificateSource,
    /// The AD CS fields, `null` for every other source.
    #[serde(flatten)]
    pub adcs: AdcsCertificateFields,
    /// The last renewal attempt this node recorded; absent when none is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_renewal: Option<LastRenewal>,
}

pub(crate) fn cert_to_response(c: &lorica_config::models::Certificate) -> CertificateResponse {
    let leaf: LeafView = leaf_view(&c.cert_pem);
    CertificateResponse {
        id: c.id.clone(),
        domain: c.domain.clone(),
        san_domains: c.san_domains.clone(),
        san_ips: leaf.san_ips,
        fingerprint: c.fingerprint.clone(),
        issuer: c.issuer.clone(),
        not_before: c.not_before.to_rfc3339(),
        not_after: c.not_after.to_rfc3339(),
        is_acme: c.is_acme,
        acme_auto_renew: c.acme_auto_renew,
        created_at: c.created_at.to_rfc3339(),
        acme_method: c.acme_method.clone(),
        acme_dns_provider_id: c.acme_dns_provider_id.clone(),
        acme_contact_email: c.acme_contact_email.clone(),
        subject: leaf.subject,
        source: c.source(),
        adcs: AdcsCertificateFields::of(c),
        last_renewal: None,
    }
}

/// The most entries [`LEAF_VIEWS`] keeps before it starts again empty: a
/// bound for a process whose views are built only one row at a time,
/// far above any certificate count a listing prunes it to.
const LEAF_VIEW_CACHE_MAX: usize = 65_536;

/// What a certificate view reads from the stored leaf rather than from
/// the row.
#[derive(Clone)]
struct LeafView {
    /// See [`subject_of`].
    subject: String,
    /// The leaf's IP SANs as `lorica_tls::cert_resolver::ip_sans_of_leaf`
    /// reads them for the TLS listener, each in the `std::net::IpAddr`
    /// display form (RFC 5952 for IPv6, so an IPv4-mapped entry shows as
    /// `::ffff:a.b.c.d`); empty when the PEM cannot be read.
    ///
    /// For display only: the dashboard checks a route whose hostname is
    /// an IP against them. They are never written to `san_domains`,
    /// which feeds ACME and AD CS renewal, automation grants and metrics,
    /// all of which take every entry for a DNS name.
    san_ips: Vec<String>,
}

/// The [`LeafView`] of every certificate PEM a view was built from, per
/// SHA-256 of that PEM.
///
/// A leaf view is a function of the PEM bytes alone, so an entry is
/// never stale: a renewed or replaced certificate is another key.
/// Parsing every stored chain on every list request is what this saves;
/// hashing the PEM is an order of magnitude cheaper than decoding and
/// parsing it. In memory rather than a stored column, because a column
/// would change the certificate row every follower replicates, for a
/// value only the management API reads. [`list_certificates`] keeps
/// only the entries of the rows it listed.
static LEAF_VIEWS: LazyLock<Mutex<HashMap<[u8; 32], LeafView>>> = LazyLock::new(Mutex::default);

fn pem_digest(cert_pem: &str) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    out.copy_from_slice(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_pem.as_bytes()).as_ref(),
    );
    out
}

/// The subject of the leaf in `cert_pem` (its first PEM block) as an
/// RFC 4514 string: RDNs last-to-first, joined by `,`, multi-valued
/// RDNs by `+`, the RFC's descriptors for the attributes it names and
/// the dotted OID for any other, special characters escaped, and a
/// value that is not a string in `#` hex form. Empty when the PEM holds
/// no certificate this can read.
///
/// Computed from the stored certificate rather than stored: an AD CS
/// authority may rewrite the subject it was asked for, and the operator
/// is shown what was issued (Epic 13 D5). Computed once per PEM (see
/// [`LEAF_VIEWS`]).
pub(crate) fn subject_of(cert_pem: &str) -> String {
    leaf_view(cert_pem).subject
}

/// The [`LeafView`] of the leaf in `cert_pem`, computed once per PEM
/// (see [`LEAF_VIEWS`]).
fn leaf_view(cert_pem: &str) -> LeafView {
    let key: [u8; 32] = pem_digest(cert_pem);
    if let Some(known) = LEAF_VIEWS.lock().get(&key) {
        return known.clone();
    }
    let view: LeafView = parse_leaf_view(cert_pem);
    let mut views = LEAF_VIEWS.lock();
    if views.len() >= LEAF_VIEW_CACHE_MAX {
        views.clear();
    }
    views.insert(key, view.clone());
    view
}

/// Forget every cached leaf view but those of `live`.
fn retain_leaf_views(live: &HashSet<[u8; 32]>) {
    LEAF_VIEWS.lock().retain(|key, _| live.contains(key));
}

/// [`leaf_view`] without the cache.
fn parse_leaf_view(cert_pem: &str) -> LeafView {
    let unreadable = || LeafView {
        subject: String::new(),
        san_ips: Vec::new(),
    };
    let Some(block) = pem::parse_many(cert_pem)
        .ok()
        .and_then(|blocks: Vec<pem::Pem>| blocks.into_iter().next())
    else {
        return unreadable();
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(block.contents()) else {
        return unreadable();
    };
    LeafView {
        subject: subject_of_leaf(&cert),
        san_ips: lorica_tls::cert_resolver::ip_sans_of_leaf(&cert)
            .iter()
            .map(std::net::IpAddr::to_string)
            .collect(),
    }
}

fn subject_of_leaf(cert: &x509_parser::certificate::X509Certificate<'_>) -> String {
    let rdns: Vec<String> = cert
        .subject()
        .iter()
        .map(|rdn| {
            rdn.iter()
                .map(|attribute| {
                    format!(
                        "{}={}",
                        rfc4514_type(attribute.attr_type()),
                        rfc4514_value(attribute)
                    )
                })
                .collect::<Vec<String>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<String>>().join(",")
}

/// RFC 4514 section 3: the descriptors it lists, the dotted OID for any
/// other attribute type.
fn rfc4514_type(oid: &x509_parser::der_parser::asn1_rs::Oid<'_>) -> String {
    let dotted: String = oid.to_id_string();
    let descriptor: Option<&str> = match dotted.as_str() {
        "2.5.4.3" => Some("CN"),
        "2.5.4.7" => Some("L"),
        "2.5.4.8" => Some("ST"),
        "2.5.4.10" => Some("O"),
        "2.5.4.11" => Some("OU"),
        "2.5.4.6" => Some("C"),
        "2.5.4.9" => Some("STREET"),
        "0.9.2342.19200300.100.1.25" => Some("DC"),
        "0.9.2342.19200300.100.1.1" => Some("UID"),
        _ => None,
    };
    descriptor.map_or(dotted, str::to_string)
}

/// RFC 4514 section 2.4: a string value escaped, anything else as `#`
/// followed by the hex of its DER encoding.
fn rfc4514_value(attribute: &x509_parser::x509::AttributeTypeAndValue<'_>) -> String {
    use x509_parser::der_parser::asn1_rs::Tag;
    let value = attribute.attr_value();
    let text: Option<String> = match value.header.tag() {
        Tag::BmpString if value.data.len() % 2 == 0 => {
            let units: Vec<u16> = value
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair: &[u8; 2]| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => attribute.as_str().ok().map(str::to_string),
    };
    match text {
        Some(text) => escape_rfc4514(&text),
        None => {
            let mut der: Vec<u8> = Vec::with_capacity(value.data.len() + 4);
            // A primitive universal string-like value: one tag byte,
            // then a DER length.
            der.push(u8::try_from(value.header.tag().0).unwrap_or(0x04));
            let len: usize = value.data.len();
            if len < 0x80 {
                der.push(u8::try_from(len).unwrap_or(0));
            } else {
                let bytes: Vec<u8> = len
                    .to_be_bytes()
                    .into_iter()
                    .skip_while(|b: &u8| *b == 0)
                    .collect();
                der.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
                der.extend(bytes);
            }
            der.extend_from_slice(value.data);
            let mut hex: String = String::from("#");
            for byte in der {
                hex.push_str(&format!("{byte:02x}"));
            }
            hex
        }
    }
}

fn escape_rfc4514(value: &str) -> String {
    let last: usize = value.chars().count().saturating_sub(1);
    let mut out: String = String::with_capacity(value.len());
    for (i, c) in value.chars().enumerate() {
        let leading: bool = i == 0 && (c == ' ' || c == '#');
        let trailing: bool = i == last && c == ' ';
        if leading || trailing || matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\') {
            out.push('\\');
            out.push(c);
        } else if c == '\0' {
            out.push_str("\\00");
        } else {
            out.push(c);
        }
    }
    out
}

/// Parsed X.509 metadata from a PEM certificate.
pub(crate) struct ParsedCertInfo {
    pub(crate) issuer: String,
    pub(crate) not_before: chrono::DateTime<chrono::Utc>,
    pub(crate) not_after: chrono::DateTime<chrono::Utc>,
    pub(crate) san_domains: Vec<String>,
    pub(crate) fingerprint: String,
}

/// Reject a bundle the worker would silently fail to serve. Validates
/// three invariants against the exact code path the runtime uses :
/// (1) the cert PEM contains at least one X.509 leaf, (2) the key PEM
/// is loadable as PKCS#8 / PKCS#1 / SEC1, and (3) the leaf's
/// `SubjectPublicKeyInfo` matches the key (rustls'
/// `CertifiedKey::keys_match`). Closes both silent-corruption classes
/// seen in v1.5.2 prod : a bad paste landing a non-key block (CSR,
/// public key…) in `key_pem`, *and* a re-upload landing a cert and a
/// key from two distinct keypairs in the same row. The latter passes
/// per-field PEM parsing but breaks `CertificateVerify` at handshake
/// time and surfaces as a TLS `DecryptError` alert on the client side
/// with no usable diagnostic on the server side.
pub(crate) fn validate_certificate_bundle(cert_pem: &str, key_pem: &str) -> Result<(), ApiError> {
    if cert_pem.trim().is_empty() {
        crate::metrics::inc_certificates_invalid_bundle("upload");
        return Err(ApiError::BadRequest("cert_pem is empty".into()));
    }
    if key_pem.trim().is_empty() {
        crate::metrics::inc_certificates_invalid_bundle("upload");
        return Err(ApiError::BadRequest("key_pem is empty".into()));
    }
    lorica_tls::validate_certificate_bundle(cert_pem, key_pem).map_err(|e| {
        crate::metrics::inc_certificates_invalid_bundle("upload");
        ApiError::BadRequest(format!("invalid certificate bundle : {e}"))
    })
}

/// Parse X.509 metadata from a PEM certificate string.
/// Falls back to defaults if parsing fails (so uploads always succeed).
pub(crate) fn parse_cert_pem(cert_pem: &str) -> ParsedCertInfo {
    try_parse_cert_pem(cert_pem).unwrap_or_else(|| ParsedCertInfo {
        issuer: "unknown".to_string(),
        not_before: chrono::Utc::now(),
        not_after: chrono::Utc::now() + chrono::Duration::days(365),
        san_domains: Vec::new(),
        fingerprint: compute_fingerprint_from_pem(cert_pem),
    })
}

/// Overwrite the metadata a certificate row derives from its PEM (the
/// issuer, the validity window, the SAN names and the fingerprint) with
/// what the leaf of `cert.cert_pem` says, and drop the stored issuer
/// certificate unless it issued that leaf
/// ([`forget_issuer_unless_it_issued_the_leaf`]). A PEM whose leaf does
/// not parse leaves the derived metadata as it was.
///
/// For a path that replaces the PEM of an existing row without the
/// metadata that came with it, such as a follower installing a key the
/// control plane sent: the row must not keep describing the previous
/// certificate.
pub fn refresh_derived_metadata(cert: &mut lorica_config::models::Certificate) {
    if let Some(parsed) = try_parse_cert_pem(&cert.cert_pem) {
        cert.issuer = parsed.issuer;
        cert.not_before = parsed.not_before;
        cert.not_after = parsed.not_after;
        cert.san_domains = parsed.san_domains;
        cert.fingerprint = parsed.fingerprint;
    }
    forget_issuer_unless_it_issued_the_leaf(cert);
}

/// The DER of the first `CERTIFICATE` block of the PEM `text`: the leaf
/// of a bundle.
pub(crate) fn first_certificate_der(text: &str) -> Option<Vec<u8>> {
    pem::parse_many(text)
        .ok()?
        .into_iter()
        .find(|block: &pem::Pem| block.tag() == "CERTIFICATE")
        .map(|block: pem::Pem| block.contents().to_vec())
}

/// Whether the first certificate of `issuer_pem` issued the leaf of the
/// bundle `cert_pem`, signature checked ([`lorica_tls::x509::der_issued_by`]).
pub(crate) fn issued_the_leaf(cert_pem: &str, issuer_pem: &str) -> bool {
    match (
        first_certificate_der(cert_pem),
        first_certificate_der(issuer_pem),
    ) {
        (Some(leaf), Some(issuer)) => lorica_tls::x509::der_issued_by(&leaf, &issuer),
        _ => false,
    }
}

/// Drop `cert.issuer_cert_pem` unless it issued the leaf `cert.cert_pem`
/// now holds.
///
/// For every path that replaces the PEM of an existing row without
/// setting the issuer itself: OCSP stapling builds its request from that
/// certificate, and one that did not sign the leaf asks about a
/// certificate the responder does not know. A leaf renewed under the
/// same root keeps it, so a follower installing a renewed pair before
/// the generation that describes it still staples.
pub(crate) fn forget_issuer_unless_it_issued_the_leaf(
    cert: &mut lorica_config::models::Certificate,
) {
    if cert
        .issuer_cert_pem
        .as_deref()
        .is_some_and(|issuer: &str| !issued_the_leaf(&cert.cert_pem, issuer))
    {
        cert.issuer_cert_pem = None;
    }
}

/// [`parse_cert_pem`] without the defaults: `None` when the first PEM
/// block is not an X.509 certificate.
fn try_parse_cert_pem(cert_pem: &str) -> Option<ParsedCertInfo> {
    let pem_block = match pem::parse(cert_pem) {
        Ok(p) => p,
        // A chain: the leaf is the first block.
        Err(_) => pem::parse_many(cert_pem).ok()?.into_iter().next()?,
    };

    let der = pem_block.contents();
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;

    // Issuer: extract Organization + Common Name
    let issuer = {
        let mut parts = Vec::new();
        for attr in cert.issuer().iter_organization() {
            if let Ok(s) = attr.as_str() {
                parts.push(s.to_string());
            }
        }
        for attr in cert.issuer().iter_common_name() {
            if let Ok(s) = attr.as_str() {
                parts.push(s.to_string());
            }
        }
        if parts.is_empty() {
            "unknown".to_string()
        } else {
            parts.join(" - ")
        }
    };

    // Validity dates
    let not_before = asn1_to_chrono(cert.validity().not_before);
    let not_after = asn1_to_chrono(cert.validity().not_after);

    // SAN domains
    let mut san_domains = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::prelude::GeneralName::DNSName(dns) = name {
                san_domains.push(dns.to_string());
            }
        }
    }

    // Fingerprint from DER bytes (matches browser display)
    let fingerprint = compute_fingerprint_from_der(der);

    Some(ParsedCertInfo {
        issuer,
        not_before,
        not_after,
        san_domains,
        fingerprint,
    })
}

fn asn1_to_chrono(t: x509_parser::prelude::ASN1Time) -> chrono::DateTime<chrono::Utc> {
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_opt(t.timestamp(), 0)
        .single()
        .unwrap_or_else(chrono::Utc::now)
}

fn compute_fingerprint_from_der(der: &[u8]) -> String {
    use std::fmt::Write;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    let mut hex = String::with_capacity(digest.as_ref().len() * 3);
    for (i, byte) in digest.as_ref().iter().enumerate() {
        if i > 0 {
            hex.push(':');
        }
        write!(hex, "{byte:02X}").expect("write to String is infallible");
    }
    hex
}

fn compute_fingerprint_from_pem(cert_pem: &str) -> String {
    use std::fmt::Write;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_pem.as_bytes());
    let mut hex = String::with_capacity(digest.as_ref().len() * 3);
    for (i, byte) in digest.as_ref().iter().enumerate() {
        if i > 0 {
            hex.push(':');
        }
        write!(hex, "{byte:02X}").expect("write to String is infallible");
    }
    hex
}

/// GET /api/v1/certificates - list every stored certificate (without PEM
/// bodies), each with its last renewal attempt when one is recorded.
pub async fn list_certificates(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (certs, mut renewals) = db_blocking(&state.store, move |store| {
        Ok::<_, ApiError>((
            store.list_certificates_without_private_keys()?,
            store.list_certificate_renewals()?,
        ))
    })
    .await?;
    // A certificate not seen yet is parsed for its leaf view: CPU work,
    // kept off the async workers.
    let responses: Vec<CertificateResponse> = tokio::task::spawn_blocking(move || {
        let responses: Vec<CertificateResponse> = certs
            .iter()
            .map(|cert| CertificateResponse {
                last_renewal: renewals.remove(&cert.id).map(LastRenewal::from),
                ..cert_to_response(cert)
            })
            .collect();
        let live: HashSet<[u8; 32]> = certs
            .iter()
            .map(|cert| pem_digest(&cert.cert_pem))
            .collect();
        retain_leaf_views(&live);
        responses
    })
    .await
    .map_err(|err| ApiError::Internal(format!("certificate listing task failed: {err}")))?;
    Ok(json_data(serde_json::json!({ "certificates": responses })))
}

/// A certificate's `domain` as a write sets it, held to the shared rule
/// ([`lorica_config::validation::certificate::validate_certificate_domain`]):
/// it names the certificate's directory in the export zone, whose ACL is
/// matched on it. A stored row is never refused for the domain it keeps,
/// since only a write that sets one calls this.
fn certificate_domain(raw: &str) -> Result<String, ApiError> {
    lorica_config::validation::certificate::validate_certificate_domain(raw)
        .map_err(ApiError::BadRequest)
}

/// POST /api/v1/certificates - upload a PEM cert + key. Metadata is parsed from the cert.
pub async fn create_certificate(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(mut body): Json<CreateCertificateRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    body.domain = certificate_domain(&body.domain)?;
    if body.cert_pem.is_empty() || body.key_pem.is_empty() {
        return Err(ApiError::BadRequest(
            "cert_pem and key_pem are required".into(),
        ));
    }
    validate_certificate_bundle(&body.cert_pem, &body.key_pem)?;

    let parsed = parse_cert_pem(&body.cert_pem);
    let now = Utc::now();

    let cert = lorica_config::models::Certificate {
        id: uuid::Uuid::new_v4().to_string(),
        domain: body.domain,
        san_domains: parsed.san_domains,
        fingerprint: parsed.fingerprint,
        cert_pem: body.cert_pem,
        key_pem: body.key_pem,
        issuer: parsed.issuer,
        not_before: parsed.not_before,
        not_after: parsed.not_after,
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
    };

    let (cert, export_snapshot) = db_blocking(&state.store, move |store| {
        store.create_certificate(&cert)?;
        let export_snapshot = crate::cert_export::snapshot_export_inputs(&*store);
        Ok::<_, ApiError>((cert, export_snapshot))
    })
    .await?;
    // v1.5.1 audit M-9 : disk export off-loaded to spawn_blocking
    // and dispatched AFTER the store mutex is released.
    if let Some((settings, acls)) = export_snapshot {
        crate::cert_export::export_after_release(settings, acls, cert.clone()).await;
    }
    state.rotate_bot_hmac_on_cert_event().await;
    state.notify_config_changed();

    let response = cert_to_response(&cert);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // `after` uses the PEM-free response view, never the stored model
    // (the model carries `key_pem`).
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "certificate.create",
        ("certificate", &cert.id),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(StatusCode::CREATED, response))
}

/// GET /api/v1/certificates/:id - return cert details, PEM body,
/// associated routes, and the last renewal attempt when one is recorded.
pub async fn get_certificate(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (cert, associated_routes, last_renewal) = db_blocking(&state.store, move |store| {
        let cert = store
            .get_certificate(&id)?
            .ok_or_else(|| ApiError::NotFound(format!("certificate {id}")))?;

        // Find routes that reference this certificate
        let routes = store.list_routes()?;
        let associated_routes: Vec<String> = routes
            .iter()
            .filter(|r| r.certificate_id.as_deref() == Some(&id))
            .map(|r| r.id.clone())
            .collect();
        let last_renewal = store.get_certificate_renewal(&id)?;
        Ok::<_, ApiError>((cert, associated_routes, last_renewal))
    })
    .await?;

    let leaf: LeafView = leaf_view(&cert.cert_pem);
    let response = CertificateDetailResponse {
        id: cert.id.clone(),
        domain: cert.domain.clone(),
        san_domains: cert.san_domains.clone(),
        san_ips: leaf.san_ips,
        fingerprint: cert.fingerprint.clone(),
        cert_pem: cert.cert_pem.clone(),
        issuer: cert.issuer.clone(),
        not_before: cert.not_before.to_rfc3339(),
        not_after: cert.not_after.to_rfc3339(),
        is_acme: cert.is_acme,
        acme_auto_renew: cert.acme_auto_renew,
        created_at: cert.created_at.to_rfc3339(),
        associated_routes,
        acme_method: cert.acme_method.clone(),
        acme_dns_provider_id: cert.acme_dns_provider_id.clone(),
        acme_contact_email: cert.acme_contact_email.clone(),
        subject: leaf.subject,
        source: cert.source(),
        adcs: AdcsCertificateFields::of(&cert),
        last_renewal: last_renewal.map(LastRenewal::from),
    };

    Ok(json_data(response))
}

/// The code of a refused PEM or domain change on an AD CS certificate.
pub const ADCS_CERTIFICATE_MANAGED: &str = crate::adcs::CERTIFICATE_MANAGED.code;

/// The code of a refused private-key download (Epic 13 D16).
pub const ADCS_KEY_NOT_EXPORTABLE: &str = crate::adcs::KEY_NOT_EXPORTABLE.code;

/// PUT /api/v1/certificates/:id - replace the PEM body, domain, or ACME settings.
///
/// An AD CS certificate's PEM, key and domain are refused with 409
/// `adcs_certificate_managed`: the row is the authority's (its next
/// renewal requests the stored names and subject under the system
/// actor), and adoption admits only a certificate the issuing CA signed
/// (D9), which a replacement would bypass. Reverting it to manual first
/// makes the replacement an ordinary upload. Its auto-renew setting
/// stays editable.
pub async fn update_certificate(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
    Json(body): Json<UpdateCertificateRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let replaces_material: bool =
        body.domain.is_some() || body.cert_pem.is_some() || body.key_pem.is_some();
    // The served pair changes: the bot cookie secret rotates, the export
    // zone and the followers holding the key receive the new one.
    let replaces_pair: bool = body.cert_pem.is_some() || body.key_pem.is_some();
    let domain: Option<String> = body.domain.as_deref().map(|raw| raw.trim().to_string());
    let acme_contact_email: Option<Option<String>> = body
        .acme_contact_email
        .as_deref()
        .map(|raw| crate::acme::acme_contact(Some(raw), "acme_contact_email"))
        .transpose()?;
    let updated = db_blocking(&state.store, move |store| {
        let mut cert = store
            .get_certificate(&id)?
            .ok_or_else(|| ApiError::NotFound(format!("certificate {id}")))?;
        if replaces_material && cert.source() == CertificateSource::Adcs {
            return Ok(None);
        }
        let before_cert = cert.clone();

        if let Some(domain) = domain {
            if domain != cert.domain {
                cert.domain = certificate_domain(&domain)?;
            }
        }
        // If either PEM is being replaced, re-validate the full bundle
        // (existing field + incoming field) so an UPDATE that touches
        // only `cert_pem` or only `key_pem` cannot end up with a row
        // whose cert and key come from two different keypairs.
        if body.cert_pem.is_some() || body.key_pem.is_some() {
            let candidate_cert = body.cert_pem.as_deref().unwrap_or(&cert.cert_pem);
            let candidate_key = body.key_pem.as_deref().unwrap_or(&cert.key_pem);
            validate_certificate_bundle(candidate_cert, candidate_key)?;
        }
        if let Some(cert_pem) = body.cert_pem {
            let parsed = parse_cert_pem(&cert_pem);
            cert.fingerprint = parsed.fingerprint;
            cert.issuer = parsed.issuer;
            cert.not_before = parsed.not_before;
            cert.not_after = parsed.not_after;
            cert.san_domains = parsed.san_domains;
            cert.cert_pem = cert_pem;
            forget_issuer_unless_it_issued_the_leaf(&mut cert);
        }
        if let Some(key_pem) = body.key_pem {
            cert.key_pem = key_pem;
        }
        let touches_acme = body.acme_method.is_some() || body.acme_dns_provider_id.is_some();
        if (touches_acme || acme_contact_email.is_some())
            && cert.source() != CertificateSource::Acme
        {
            return Err(ApiError::BadRequest(
                "acme_method, acme_dns_provider_id and acme_contact_email apply to ACME \
                 certificates only"
                    .into(),
            ));
        }
        if let Some(contact) = acme_contact_email {
            cert.acme_contact_email = contact;
        }
        if let Some(method) = body.acme_method {
            cert.acme_method = if method.is_empty() {
                None
            } else {
                Some(method)
            };
        }
        if let Some(provider_id) = body.acme_dns_provider_id {
            cert.acme_dns_provider_id = if provider_id.is_empty() {
                None
            } else {
                Some(provider_id)
            };
        }
        if touches_acme {
            check_acme_renewal_settings(store, &cert)?;
        }
        if let Some(auto_renew) = body.acme_auto_renew {
            cert.acme_auto_renew = auto_renew;
        }

        store.update_certificate(&cert)?;
        // The last attempt described the leaf just replaced; a failure
        // on a certificate no longer auto-renewed is retried by nothing.
        if replaces_pair {
            store.forget_certificate_renewal(&cert.id)?;
        } else if before_cert.acme_auto_renew && !cert.acme_auto_renew {
            store.forget_failed_certificate_renewals(&[cert.id.as_str()])?;
        }
        let export_snapshot = if replaces_pair {
            crate::cert_export::snapshot_export_inputs(&*store)
        } else {
            None
        };
        Ok::<_, ApiError>(Some((before_cert, cert, export_snapshot)))
    })
    .await?;
    let Some((before_cert, cert, export_snapshot)) = updated else {
        return Err(crate::adcs::CERTIFICATE_MANAGED.error(
            "this certificate is issued and renewed by the AD CS authority: its PEM, key and \
             domain cannot be replaced. Revert it to manual first, then upload the replacement",
        ));
    };
    if let Some((settings, acls)) = export_snapshot {
        crate::cert_export::export_after_release(settings, acls, cert.clone()).await;
    }
    if replaces_pair {
        // The issuance tail: rotate, reload, and push the key to the
        // followers entitled to it, whose replicated row otherwise
        // keeps the previous pair.
        crate::acme::after_certificate_issued(&state, &cert.id).await;
    } else {
        state.notify_config_changed();
    }

    let response = cert_to_response(&cert);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // Both payloads use the PEM-free response view, never the stored
    // model (the model carries `key_pem`).
    let before = serde_json::to_value(cert_to_response(&before_cert)).ok();
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "certificate.update",
        ("certificate", &cert.id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data(response))
}

/// Refuse an ACME method or DNS provider that renewal could not use:
/// a method other than `http01`, `dns01-manual` and `dns01-<provider>`,
/// a `dns01-<provider>` method with no DNS provider, a provider id that
/// names no row, or one whose type is not the method's provider.
///
/// # Errors
///
/// `BadRequest` naming what is wrong.
fn check_acme_renewal_settings(
    store: &lorica_config::ConfigStore,
    cert: &lorica_config::models::Certificate,
) -> Result<(), ApiError> {
    let method = cert.acme_method.as_deref().unwrap_or("http01");
    let provider =
        match &cert.acme_dns_provider_id {
            Some(id) => Some(store.get_dns_provider(id)?.ok_or_else(|| {
                ApiError::BadRequest(format!("DNS provider {id} does not exist"))
            })?),
            None => None,
        };
    match method {
        "http01" | "dns01-manual" => Ok(()),
        m => {
            let provider_type = m.strip_prefix("dns01-").ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "unknown acme_method {m:?}; expected http01, dns01-manual or dns01-<provider>"
                ))
            })?;
            let provider = provider.ok_or_else(|| {
                ApiError::BadRequest(format!("acme_method {m:?} needs an acme_dns_provider_id"))
            })?;
            if provider.provider_type != provider_type {
                return Err(ApiError::BadRequest(format!(
                    "DNS provider {} is a {} provider, not {provider_type}",
                    provider.id, provider.provider_type
                )));
            }
            Ok(())
        }
    }
}

/// DELETE /api/v1/certificates/:id - delete a certificate, refusing if any route or stream still references it.
pub async fn delete_certificate(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cert_id = id.clone();
    db_blocking(&state.store, move |store| {
        // Check if any routes reference this certificate
        let routes = store.list_routes()?;
        let referencing: Vec<&str> = routes
            .iter()
            .filter(|r| r.certificate_id.as_deref() == Some(id.as_str()))
            .map(|r| r.id.as_str())
            .collect();

        if !referencing.is_empty() {
            return Err(ApiError::Conflict(format!(
                "certificate is referenced by routes: {}",
                referencing.join(", ")
            )));
        }

        // A stream names a certificate it terminates with or presents
        // to its backends (Story 12.4 D-k); no foreign key holds either
        // reference, so this is the guard.
        let streams = store.list_streams()?;
        let referencing: Vec<&str> = streams
            .iter()
            .filter(|s| s.certificate_references().contains(&id.as_str()))
            .map(|s| s.name.as_str())
            .collect();
        if !referencing.is_empty() {
            return Err(ApiError::Conflict(format!(
                "certificate is referenced by streams: {}",
                referencing.join(", ")
            )));
        }

        store.delete_certificate(&id)?;
        Ok::<_, ApiError>(())
    })
    .await?;
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "certificate.delete",
        ("certificate", &cert_id),
        None,
        None,
    )
    .await;

    Ok(json_data(
        serde_json::json!({"message": "certificate deleted"}),
    ))
}

/// POST /api/v1/certificates/self-signed - generate and store a self-signed cert for the given domain.
pub async fn generate_self_signed(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(mut body): Json<GenerateSelfSignedRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    body.domain = certificate_domain(&body.domain)?;

    let mut params = rcgen::CertificateParams::new(vec![body.domain.clone()])
        .map_err(|e| ApiError::Internal(format!("failed to create cert params: {e}")))?;
    params.is_ca = rcgen::IsCa::NoCa;

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ApiError::Internal(format!("failed to generate key pair: {e}")))?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ApiError::Internal(format!("failed to generate self-signed cert: {e}")))?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    let parsed = parse_cert_pem(&cert_pem);
    let now = Utc::now();

    let certificate = lorica_config::models::Certificate {
        id: uuid::Uuid::new_v4().to_string(),
        domain: body.domain,
        san_domains: parsed.san_domains,
        fingerprint: parsed.fingerprint,
        cert_pem: cert_pem.clone(),
        key_pem,
        issuer: parsed.issuer,
        not_before: parsed.not_before,
        not_after: parsed.not_after,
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
    };

    let (certificate, export_snapshot) = db_blocking(&state.store, move |store| {
        store.create_certificate(&certificate)?;
        let export_snapshot = crate::cert_export::snapshot_export_inputs(&*store);
        Ok::<_, ApiError>((certificate, export_snapshot))
    })
    .await?;
    // v1.5.1 audit M-9 : disk export off-loaded to spawn_blocking
    // and dispatched AFTER the store mutex is released.
    if let Some((settings, acls)) = export_snapshot {
        crate::cert_export::export_after_release(settings, acls, certificate.clone()).await;
    }
    state.rotate_bot_hmac_on_cert_event().await;
    state.notify_config_changed();

    let response = cert_to_response(&certificate);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // `after` uses the PEM-free response view, never the stored model
    // (the model carries `key_pem`).
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "certificate.self_signed",
        ("certificate", &certificate.id),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(StatusCode::CREATED, response))
}

/// Query string for `GET /api/v1/certificates/:id/download`.
/// `part` selects which PEM blob ends up in the response body:
/// * `cert` - the leaf certificate only
/// * `key` - the private key only (most sensitive)
/// * `chain` - the certificate followed by any additional chain in
///   the PEM
/// * `bundle` - cert + key concatenated (fullchain-style). Default.
#[derive(Deserialize, Default)]
pub struct DownloadCertificateQuery {
    /// Which part of the bundle to serve : `"cert"` / `"key"` /
    /// `"chain"` / `"bundle"` (default).
    #[serde(default)]
    pub part: Option<String>,
}

/// GET /api/v1/certificates/:id/download - emit the PEM payload as a
/// file download.
///
/// The private key of an AD CS certificate is never served (Epic 13
/// D16): `key` and `bundle`, the default, answer 403
/// `adcs_key_not_exportable` for every role. Its `cert` and `chain`
/// download as any other certificate's. The key is a domain-trusted
/// identity for any name under the authority's suffixes; Lorica holds
/// it to serve the certificate and for nothing else. Auth-gated (this endpoint lives under
/// `protected_routes`), rate-limited per client IP (5 downloads / 60 s,
/// same bucket shape used for login), audited via `tracing::warn!` with
/// the operator username + user_id, client IP, cert id, domain and
/// selected part (v1.5.1 audit L-3 added the operator identity) so a
/// rogue export leaves a complete trail in the access log. The `Content-Disposition`
/// filename is built from the cert domain with a sanitiser that
/// rejects path-traversal / non-ASCII sequences; a malformed domain
/// falls back to the opaque cert id so the download never serves a
/// file named from attacker-controlled bytes.
pub async fn download_certificate(
    connect_info: crate::audit::ClientConnectInfo,
    Extension(state): Extension<AppState>,
    Extension(rate_limiter): Extension<RateLimiter>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
    Query(q): Query<DownloadCertificateQuery>,
) -> Result<Response, ApiError> {
    let client_ip = connect_info
        .0
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    // Rate-limit per client IP in a dedicated `cert_download` bucket
    // (5 attempts / 60 s window) so a runaway script cannot exfiltrate
    // every cert in a tight loop. Legitimate "backup all certs" use
    // cases pace themselves trivially. The bucket is independent of
    // the login bucket so a cert-download flood does not block the
    // operator from logging in.
    if let Err(retry_after) = rate_limiter
        .check_bucket("cert_download", &client_ip, 5, 60)
        .await
    {
        return Err(ApiError::RateLimited(retry_after));
    }

    let cert = db_blocking(&state.store, move |store| {
        store
            .get_certificate(&id)?
            .ok_or_else(|| ApiError::NotFound(format!("certificate {id}")))
    })
    .await?;

    let part = q.part.as_deref().unwrap_or("bundle");
    if cert.source() == CertificateSource::Adcs && matches!(part, "key" | "bundle") {
        tracing::warn!(
            username = %session.username,
            user_id = %session.user_id,
            client_ip = %client_ip,
            cert_id = %cert.id,
            part = %part,
            "certificate download refused: the private key of an AD CS certificate never leaves \
             Lorica",
        );
        return Err(crate::adcs::KEY_NOT_EXPORTABLE.error(
            "the private key of a certificate issued by the AD CS authority never leaves Lorica; \
             download `cert` or `chain` instead",
        ));
    }
    let (body, suffix) = match part {
        "cert" => (leaf_pem(&cert.cert_pem), "cert"),
        "key" => (cert.key_pem.clone(), "key"),
        "chain" => (cert.cert_pem.clone(), "chain"),
        "bundle" => {
            let mut b = cert.cert_pem.clone();
            if !b.ends_with('\n') {
                b.push('\n');
            }
            b.push_str(&cert.key_pem);
            (b, "bundle")
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unknown `part` value {other:?}; expected cert | key | chain | bundle"
            )));
        }
    };

    let safe_domain = sanitize_filename(&cert.domain).unwrap_or_else(|| cert.id.clone());
    let filename = format!("{safe_domain}-{suffix}.pem");

    // v1.5.1 audit L-3 : include the operator's username in the
    // audit line so a SOC analyst can answer "which admin pulled
    // the prod key?" without cross-correlating session-id ->
    // username after-the-fact.
    tracing::warn!(
        username = %session.username,
        user_id = %session.user_id,
        client_ip = %client_ip,
        cert_id = %cert.id,
        domain = %cert.domain,
        part = %suffix,
        "certificate download",
    );

    let disposition = format!("attachment; filename=\"{filename}\"");
    let mut resp = body.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    // `HeaderValue::from_str` is not infallible here (filename contains
    // only ASCII after sanitize_filename), but we still defend against
    // a surprise with a conservative fallback.
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

/// The first PEM block of `cert_pem`, the leaf, newline-terminated; the
/// whole text when it holds no complete block.
fn leaf_pem(cert_pem: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const DASHES: &str = "-----";
    let block = cert_pem.find(BEGIN).and_then(|start| {
        let end = start + cert_pem[start..].find(END)? + END.len();
        let close = end + cert_pem[end..].find(DASHES)? + DASHES.len();
        Some(&cert_pem[start..close])
    });
    match block {
        Some(block) => format!("{block}\n"),
        None => cert_pem.to_string(),
    }
}

/// Sanitize a cert domain into a safe filename component. Returns
/// `None` when the input has no usable characters left (triggers the
/// caller's fallback to the opaque cert id). Rules: keep only ASCII
/// letters, digits, `-`, `_`, `.`. Reject leading dot / empty result /
/// any `..` sequence. Hostnames fit naturally; wildcard domains
/// (`*.example.com`) get their `*` dropped since it is not a
/// filesystem-safe character.
fn sanitize_filename(domain: &str) -> Option<String> {
    let mut out = String::with_capacity(domain.len());
    for c in domain.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        }
    }
    if out.is_empty() || out.starts_with('.') || out.contains("..") {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod download_tests {
    use super::*;

    #[test]
    fn sanitize_filename_keeps_hostnames() {
        assert_eq!(
            sanitize_filename("grafana.mibu.fr").as_deref(),
            Some("grafana.mibu.fr")
        );
        assert_eq!(
            sanitize_filename("my_host-01.example.com").as_deref(),
            Some("my_host-01.example.com")
        );
    }

    #[test]
    fn sanitize_filename_rejects_wildcard() {
        // `*` is unsafe on most filesystems (Windows especially) and
        // most shells interpret it. The sanitiser drops it, but the
        // remaining `.example.com` starts with a dot so the guard
        // rejects it - the caller falls back to the opaque cert id,
        // which is exactly what we want for a wildcard cert.
        assert_eq!(sanitize_filename("*.example.com"), None);
    }

    #[test]
    fn the_subject_is_written_as_rfc_4514() {
        let mut params = rcgen::CertificateParams::new(vec!["web.corp.example.org".to_string()])
            .expect("test setup: params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, "FR");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Example, Corp");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, " #web.corp.example.org");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let cert = params.self_signed(&key).expect("test setup: certificate");
        assert_eq!(
            subject_of(&cert.pem()),
            r"CN=\ #web.corp.example.org,O=Example\, Corp,C=FR"
        );
        assert_eq!(subject_of("not a certificate"), "");
        assert_eq!(
            subject_of(&cert.pem()),
            parse_leaf_view(&cert.pem()).subject,
            "the cached subject is the parsed one"
        );
    }

    /// Issue #53: a certificate for an IP carries it as an `iPAddress`
    /// SAN. The view shows it in `san_ips`, IPv6 compressed, and
    /// `san_domains`, which renewal and automation grants read as DNS
    /// names, stays DNS-only.
    #[test]
    fn ip_sans_are_shown_apart_from_the_dns_names() {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("test setup: params");
        params.subject_alt_names.extend([
            rcgen::SanType::IpAddress("192.0.2.10".parse().expect("test setup: v4")),
            rcgen::SanType::IpAddress(
                "2001:0db8:0000:0000:0000:0000:0000:0001"
                    .parse()
                    .expect("test setup: v6"),
            ),
        ]);
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let pem: String = params
            .self_signed(&key)
            .expect("test setup: certificate")
            .pem();

        assert_eq!(
            leaf_view(&pem).san_ips,
            vec!["192.0.2.10".to_string(), "2001:db8::1".to_string()]
        );
        assert_eq!(
            parse_cert_pem(&pem).san_domains,
            vec!["localhost".to_string()]
        );
        assert_eq!(
            leaf_view(&pem).san_ips,
            parse_leaf_view(&pem).san_ips,
            "the cached addresses are the parsed ones"
        );
        assert!(leaf_view("not a certificate").san_ips.is_empty());
    }

    /// An IPv4-mapped SAN is listed as written, an IPv6 entry, never as
    /// the IPv4 address it maps: the listener does not serve it to that
    /// address either, and a browser that dialed it would refuse it.
    #[test]
    fn an_ipv4_mapped_san_is_listed_as_written() {
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("test setup: params");
        params.subject_alt_names.push(rcgen::SanType::IpAddress(
            "::ffff:192.0.2.10".parse().expect("test setup: mapped"),
        ));
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let pem: String = params
            .self_signed(&key)
            .expect("test setup: certificate")
            .pem();

        assert_eq!(
            parse_leaf_view(&pem).san_ips,
            vec!["::ffff:192.0.2.10".to_string()]
        );
    }

    /// `part=cert` is the leaf alone, as documented; it served the whole
    /// chain, the same body as `part=chain` (B4).
    #[test]
    fn the_cert_part_is_the_leaf_alone() {
        let leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----";
        let chain = format!(
            "{leaf}\n-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(leaf_pem(&chain), format!("{leaf}\n"));
        assert_eq!(leaf_pem(leaf), format!("{leaf}\n"));
        assert_eq!(leaf_pem("not a pem"), "not a pem");
    }

    /// A PEM replaced without its metadata gets the metadata of the new
    /// leaf; one that does not parse leaves the row as it was.
    #[test]
    fn refresh_derived_metadata_follows_the_leaf() {
        let params = rcgen::CertificateParams::new(vec!["fresh.example.com".to_string()])
            .expect("test setup: params");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let pem = params.self_signed(&key).expect("test setup: cert").pem();
        let now = Utc::now();
        let mut row = lorica_config::models::Certificate {
            id: "c1".into(),
            domain: "fresh.example.com".into(),
            san_domains: Vec::new(),
            fingerprint: "stale".into(),
            cert_pem: pem.clone(),
            key_pem: String::new(),
            issuer: "stale".into(),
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
        };
        refresh_derived_metadata(&mut row);
        let parsed = parse_cert_pem(&pem);
        assert_eq!(row.fingerprint, parsed.fingerprint);
        assert_eq!(row.not_after, parsed.not_after);
        assert_eq!(row.san_domains, vec!["fresh.example.com".to_string()]);

        row.cert_pem = "garbage".into();
        let before = row.fingerprint.clone();
        refresh_derived_metadata(&mut row);
        assert_eq!(row.fingerprint, before);
    }

    /// A stored issuer certificate survives a replaced PEM only while it
    /// issued the new leaf: a leaf renewed under the same root keeps it,
    /// one from a look-alike root of the same name, or a PEM with no
    /// leaf, drops it.
    #[test]
    fn a_stored_issuer_is_kept_only_while_it_issued_the_leaf() {
        use crate::tests::{test_leaf, test_root};
        let (root_pem, root) = test_root("Example Root CA");
        let (_, lookalike) = test_root("Example Root CA");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let now = Utc::now();
        let mut row = lorica_config::models::Certificate {
            id: "c1".into(),
            domain: "web.example.com".into(),
            san_domains: Vec::new(),
            fingerprint: String::new(),
            cert_pem: test_leaf(&root, &key),
            key_pem: String::new(),
            issuer: String::new(),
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
            issuer_cert_pem: Some(root_pem.clone()),
        };
        refresh_derived_metadata(&mut row);
        assert_eq!(row.issuer_cert_pem.as_deref(), Some(root_pem.as_str()));

        row.cert_pem = test_leaf(&root, &key);
        refresh_derived_metadata(&mut row);
        assert_eq!(
            row.issuer_cert_pem.as_deref(),
            Some(root_pem.as_str()),
            "renewed under the same root"
        );

        row.cert_pem = test_leaf(&lookalike, &key);
        refresh_derived_metadata(&mut row);
        assert_eq!(row.issuer_cert_pem, None, "a look-alike root signed it");

        row.issuer_cert_pem = Some(root_pem);
        row.cert_pem = "garbage".into();
        refresh_derived_metadata(&mut row);
        assert_eq!(row.issuer_cert_pem, None, "no leaf to have issued");
    }

    #[test]
    fn sanitize_filename_rejects_traversal() {
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("../etc/passwd"), None);
        assert_eq!(sanitize_filename(""), None);
    }

    #[test]
    fn sanitize_filename_rejects_non_ascii() {
        // Non-ASCII characters are silently dropped so a domain like
        // `grafäna.fr` becomes `grafna.fr` rather than smuggling
        // Unicode through the filename. A domain that reduces to the
        // empty string after stripping returns None.
        assert_eq!(
            sanitize_filename("grafäna.fr").as_deref(),
            Some("grafna.fr")
        );
        assert_eq!(sanitize_filename("é").as_deref(), None);
    }
}
