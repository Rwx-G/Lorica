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

//! What a certificate row derives from its PEM (the issuer name, the
//! validity window, the SAN names, the fingerprint), and the rule that
//! keeps its stored issuer certificate true: it issued the row's leaf,
//! signature checked, or the row holds none.
//!
//! Every writer of `cert_pem` that derives the row from the PEM reaches
//! both here: the certificate handlers, AD CS issuance, adoption and the
//! issuer backfill, the configuration import, and a follower installing
//! a key no applied generation announced. None of them depends on an
//! HTTP handler module for it. Two writers take the control plane's row
//! as it is instead, derived fields and issuer certificate included: the
//! replica apply, and, outside a break-glass window, a follower
//! installing a key the applied generation announced, onto the row that
//! generation carried. Inside a window that install takes the chain, the
//! key, what derives from the chain and the issuer certificate from the
//! announced row, and keeps the stored row's other columns.
//!
//! The rule lives in `lorica-api` rather than beside the model in
//! `lorica-config` because telling who issued a leaf takes an X.509
//! parser and a signature check (`lorica_tls::x509`), which
//! `lorica-config` does not depend on.

use lorica_config::models::Certificate;
use lorica_tls::x509::{first_certificate_in_pem, issuer_among};
use x509_parser::certificate::X509Certificate;

/// Parsed X.509 metadata from a PEM certificate.
pub(crate) struct ParsedCertInfo {
    pub(crate) issuer: String,
    pub(crate) not_before: chrono::DateTime<chrono::Utc>,
    pub(crate) not_after: chrono::DateTime<chrono::Utc>,
    pub(crate) san_domains: Vec<String>,
    pub(crate) fingerprint: String,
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
/// For every path that replaces the PEM of an existing row without the
/// metadata that came with it, such as `PUT /certificates/{id}` or a
/// follower installing a key the control plane sent: the row must not
/// keep describing the previous certificate.
///
/// ```no_run
/// # fn demo(row: &mut lorica_config::models::Certificate, new_pem: String) {
/// row.cert_pem = new_pem;
/// lorica_api::cert_metadata::refresh_derived_metadata(row);
/// # }
/// ```
pub fn refresh_derived_metadata(cert: &mut Certificate) {
    if let Some(parsed) = try_parse_cert_pem(&cert.cert_pem) {
        cert.issuer = parsed.issuer;
        cert.not_before = parsed.not_before;
        cert.not_after = parsed.not_after;
        cert.san_domains = parsed.san_domains;
        cert.fingerprint = parsed.fingerprint;
    }
    forget_issuer_unless_it_issued_the_leaf(cert);
}

/// Whether the certificate a row stores as its issuer, `issuer_cert_pem`,
/// issued `leaf`, signature checked: its first certificate block is the
/// one read, as every reader of the column reads it.
pub(crate) fn stored_issuer_issued(leaf: &X509Certificate<'_>, issuer_cert_pem: &str) -> bool {
    first_certificate_in_pem(issuer_cert_pem)
        .is_some_and(|issuer: Vec<u8>| issuer_among(leaf, [issuer.as_slice()]).is_some())
}

/// Whether `issuer_cert_pem` issued the leaf of the bundle `cert_pem`
/// ([`stored_issuer_issued`]); false when either holds no certificate
/// that parses.
pub(crate) fn issued_the_leaf(cert_pem: &str, issuer_cert_pem: &str) -> bool {
    let Some(leaf_der) = first_certificate_in_pem(cert_pem) else {
        return false;
    };
    x509_parser::parse_x509_certificate(&leaf_der)
        .is_ok_and(|(_, leaf)| stored_issuer_issued(&leaf, issuer_cert_pem))
}

/// Refuse an `issuer_cert_pem` given from outside, as an import gives
/// it, unless it is exactly one PEM block, a certificate, that issued the
/// leaf of `cert_pem`.
///
/// The column holds one certificate: its readers use the first
/// certificate block, so a second one, or a key or other block beside
/// it, would be kept and never read.
///
/// # Errors
///
/// What is wrong with the value, naming the field, for the caller to
/// answer as a bad request.
pub(crate) fn check_issuer_cert_pem(cert_pem: &str, issuer_cert_pem: &str) -> Result<(), String> {
    let blocks: Vec<pem::Pem> = pem::parse_many(issuer_cert_pem)
        .map_err(|err| format!("issuer_cert_pem is not PEM: {err}"))?;
    match blocks.as_slice() {
        [block] if block.tag() == "CERTIFICATE" => {}
        _ => {
            return Err(
                "issuer_cert_pem must hold exactly one PEM block, the certificate that issued \
                 the leaf"
                    .to_string(),
            )
        }
    }
    if !issued_the_leaf(cert_pem, issuer_cert_pem) {
        return Err(
            "issuer_cert_pem did not issue the leaf of cert_pem; remove the field, or put back \
             the cert_pem it was exported with"
                .to_string(),
        );
    }
    Ok(())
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
pub(crate) fn forget_issuer_unless_it_issued_the_leaf(cert: &mut Certificate) {
    if cert
        .issuer_cert_pem
        .as_deref()
        .is_some_and(|issuer: &str| !issued_the_leaf(&cert.cert_pem, issuer))
    {
        cert.issuer_cert_pem = None;
    }
}

/// [`parse_cert_pem`] without the defaults: `None` when the PEM holds no
/// certificate block that parses. The leaf is the first certificate
/// block.
fn try_parse_cert_pem(cert_pem: &str) -> Option<ParsedCertInfo> {
    let der: Vec<u8> = first_certificate_in_pem(cert_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;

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

    let not_before = asn1_to_chrono(cert.validity().not_before);
    let not_after = asn1_to_chrono(cert.validity().not_after);

    let mut san_domains = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::prelude::GeneralName::DNSName(dns) = name {
                san_domains.push(dns.to_string());
            }
        }
    }

    // From the DER bytes, as a browser displays it.
    let fingerprint = compute_fingerprint_from_der(&der);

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
    colon_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref())
}

fn compute_fingerprint_from_pem(cert_pem: &str) -> String {
    colon_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_pem.as_bytes()).as_ref())
}

/// `bytes` as upper-case hex pairs joined by `:`.
fn colon_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            hex.push(':');
        }
        write!(hex, "{byte:02X}").expect("write to String is infallible");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{test_leaf, test_root};
    use chrono::Utc;

    fn row(cert_pem: String, issuer_cert_pem: Option<String>) -> Certificate {
        let now = Utc::now();
        Certificate {
            id: "c1".into(),
            domain: "web.example.com".into(),
            san_domains: Vec::new(),
            fingerprint: "stale".into(),
            cert_pem,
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
            issuer_cert_pem,
        }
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
        let mut row = row(pem.clone(), None);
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

    /// The leaf is the first certificate block, whatever block comes
    /// before it.
    #[test]
    fn the_leaf_is_the_first_certificate_block() {
        let (_, root) = test_root("Test Root");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let leaf = test_leaf(&root, &key);
        let led_by_a_key: String = format!("{}{leaf}", key.serialize_pem());
        assert_eq!(
            parse_cert_pem(&led_by_a_key).fingerprint,
            parse_cert_pem(&leaf).fingerprint
        );
        assert_eq!(parse_cert_pem(&leaf).san_domains, ["web.example.com"]);
    }

    /// A stored issuer certificate survives a replaced PEM only while it
    /// issued the new leaf: a leaf renewed under the same root keeps it,
    /// one from a look-alike root of the same name, or a PEM with no
    /// leaf, drops it.
    #[test]
    fn a_stored_issuer_is_kept_only_while_it_issued_the_leaf() {
        let (root_pem, root) = test_root("Test Root");
        let (_, lookalike) = test_root("Test Root");
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let mut row = row(test_leaf(&root, &key), Some(root_pem.clone()));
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
}
