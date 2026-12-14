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
    let Ok((_, issuer)) = x509_parser::parse_x509_certificate(issuer_der) else {
        return false;
    };
    issued_by(&subject, &issuer)
}
