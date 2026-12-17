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

//! Who issued a certificate: the one rule Lorica applies wherever it
//! links a certificate to its issuer, to staple OCSP (`ocsp`), to walk an
//! AD CS chain and to learn an issuing CA (`lorica-adcs`, `lorica-api`).
//! A name and a key identifier are copied at will; only the signature
//! tells the issuer from a certificate made to look like it.

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;

/// The key identifier of `cert`'s authority key identifier extension.
fn authority_key_id<'a>(cert: &'a X509Certificate<'_>) -> Option<&'a [u8]> {
    cert.extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|id| id.0)
            }
            _ => None,
        })
}

/// The value of `cert`'s subject key identifier extension.
pub fn subject_key_id<'a>(cert: &'a X509Certificate<'_>) -> Option<&'a [u8]> {
    cert.extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0),
            _ => None,
        })
}

/// Whether the names and key identifiers say `issuer` issued `subject`:
/// the issuer's subject is the subject's issuer, byte for byte, and when
/// both carry key identifiers, the authority key identifier equals the
/// subject key identifier. No signature is checked: [`issued_by`] is the
/// test of issuance, this one only of what the certificates claim.
pub fn names_link(subject: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    if issuer.subject().as_raw() != subject.issuer().as_raw() {
        return false;
    }
    match (authority_key_id(subject), subject_key_id(issuer)) {
        (Some(aki), Some(ski)) => aki == ski,
        _ => true,
    }
}

/// Whether `cert` names itself as its issuer ([`names_link`] with
/// itself): the end of a path, a root, whose self-signature is not
/// checked here.
pub fn self_issued(cert: &X509Certificate<'_>) -> bool {
    names_link(cert, cert)
}

/// Whether `issuer` issued `subject`: [`names_link`], and `subject`'s
/// signature verifies under `issuer`'s key.
///
/// ```
/// # fn demo(leaf: &x509_parser::certificate::X509Certificate<'_>,
/// #         ca: &x509_parser::certificate::X509Certificate<'_>) {
/// if lorica_tls::x509::issued_by(leaf, ca) {
///     // `ca`'s key signed `leaf`.
/// }
/// # }
/// ```
pub fn issued_by(subject: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    names_link(subject, issuer) && subject.verify_signature(Some(issuer.public_key())).is_ok()
}

/// [`issued_by`] on two DER certificates; false when either does not
/// parse.
pub fn der_issued_by(subject_der: &[u8], issuer_der: &[u8]) -> bool {
    let Ok((_, subject)) = x509_parser::parse_x509_certificate(subject_der) else {
        return false;
    };
    issuer_among(&subject, [issuer_der]).is_some()
}

/// The first of `candidates` (DER certificates) that issued `subject`
/// ([`issued_by`]); a candidate that does not parse is passed over.
///
/// ```
/// # fn demo(leaf: &x509_parser::certificate::X509Certificate<'_>, bundle: &[Vec<u8>]) {
/// let issuer: Option<&[u8]> =
///     lorica_tls::x509::issuer_among(leaf, bundle.iter().map(Vec::as_slice));
/// # }
/// ```
pub fn issuer_among<'a>(
    subject: &X509Certificate<'_>,
    candidates: impl IntoIterator<Item = &'a [u8]>,
) -> Option<&'a [u8]> {
    candidates.into_iter().find(|candidate: &&[u8]| {
        x509_parser::parse_x509_certificate(candidate)
            .is_ok_and(|(_, issuer)| issued_by(subject, &issuer))
    })
}

/// The DER of every `CERTIFICATE` block of the PEM `text`, in order.
/// Blocks of another label (a private key, a CRL) are skipped; a
/// certificate block that does not decode is an error. A bundle's leaf is
/// the first.
///
/// # Errors
///
/// The PEM decoder's, for a certificate block it cannot read.
///
/// ```
/// let none: Vec<Vec<u8>> = lorica_tls::x509::certificates_in_pem(b"no PEM here").unwrap();
/// assert!(none.is_empty());
/// ```
pub fn certificates_in_pem(text: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    CertificateDer::pem_slice_iter(text)
        .map(|der| der.map(|der: CertificateDer<'static>| der.to_vec()))
        .collect::<Result<Vec<Vec<u8>>, _>>()
        .map_err(|e| format!("parse certificate PEM: {e}"))
}

/// The DER of the first `CERTIFICATE` block of the PEM `text` (the leaf
/// of a bundle), when the text has one and it decodes.
pub fn first_certificate_in_pem(text: &str) -> Option<Vec<u8>> {
    CertificateDer::pem_slice_iter(text.as_bytes())
        .next()?
        .ok()
        .map(|der: CertificateDer<'static>| der.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

    struct Ca {
        der: Vec<u8>,
        pem: String,
        issuer: CertifiedIssuer<'static, KeyPair>,
    }

    fn ca(name: &str) -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let issuer = CertifiedIssuer::self_signed(
            params,
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key"),
        )
        .expect("self-signed");
        Ca {
            der: issuer.der().to_vec(),
            pem: issuer.pem(),
            issuer,
        }
    }

    fn leaf_of(ca: &Ca) -> (Vec<u8>, String) {
        let params = CertificateParams::new(vec!["leaf.example.com".to_string()]).expect("params");
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = params.signed_by(&key, &ca.issuer).expect("signed");
        (cert.der().to_vec(), cert.pem())
    }

    #[test]
    fn the_issuer_among_the_candidates_is_the_one_whose_key_signed() {
        let root = ca("Root");
        let lookalike = ca("Root");
        let (leaf_der, _) = leaf_of(&root);
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).expect("leaf");
        let candidates: [&[u8]; 3] = [b"not a certificate", &lookalike.der, &root.der];
        assert_eq!(issuer_among(&leaf, candidates), Some(root.der.as_slice()));
        assert_eq!(issuer_among(&leaf, [lookalike.der.as_slice()]), None);
        assert!(der_issued_by(&leaf_der, &root.der));
        assert!(!der_issued_by(&leaf_der, &lookalike.der));
    }

    #[test]
    fn certificates_in_pem_keeps_the_certificates_in_order_and_skips_other_blocks() {
        let root = ca("Root");
        let (leaf_der, leaf_pem) = leaf_of(&root);
        let key_pem: String = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("key")
            .serialize_pem();
        let bundle: String = format!("{leaf_pem}{key_pem}{}", root.pem);
        assert_eq!(
            certificates_in_pem(bundle.as_bytes()).expect("bundle"),
            vec![leaf_der.clone(), root.der.clone()]
        );
        assert_eq!(first_certificate_in_pem(&bundle), Some(leaf_der));
        assert_eq!(first_certificate_in_pem(&key_pem), None);
    }

    #[test]
    fn a_certificate_block_that_does_not_decode_is_an_error() {
        let broken = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        assert!(certificates_in_pem(broken.as_bytes()).is_err());
        assert_eq!(first_certificate_in_pem(broken), None);
    }
}
