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

//! Whether an OCSP response (RFC 6960) may be stapled for a certificate.
//!
//! A responder is often reached over plain HTTP, so whoever sits on that
//! path chooses the bytes Lorica receives. A staple is only worth serving
//! when a strict client would accept it: one that is signed for the
//! issuer, about this very certificate, and current. A staple that fails
//! any of those makes such a client refuse the handshake, which is worse
//! than serving none, so [`verify_response`] refuses it instead.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::asn1_rs::{
    Any, BitString, Class, Enumerated, FromDer, GeneralizedTime, Oid, Tag,
};
use x509_parser::oid_registry::{
    OID_HASH_SHA1, OID_NIST_HASH_SHA256, OID_NIST_HASH_SHA384, OID_NIST_HASH_SHA512,
    OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA1WITHRSA, OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA,
    OID_PKCS1_SHA512WITHRSA, OID_SHA1_WITH_RSA, OID_SIG_ECDSA_WITH_SHA256,
    OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ED25519,
};
use x509_parser::signature_algorithm::RsaSsaPssParams;
use x509_parser::time::ASN1Time;
use x509_parser::verify::verify_signature;
use x509_parser::x509::AlgorithmIdentifier;

use x509_parser::der_parser::oid;

use crate::der::{constructed_children, is_tag, primitive_content, tlv};
use crate::ocsp::Staple;
use crate::x509::issued_by;

/// id-pkix-ocsp-basic, the only response type RFC 6960 makes mandatory.
const OCSP_BASIC: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .48 .1 .1);

/// id-mgf1 (RFC 8017), the mask generation function of RSASSA-PSS.
const MGF1: Oid<'static> = oid!(1.2.840 .113549 .1 .1 .8);

/// How far ahead of the local clock a thisUpdate may be: the responder's
/// clock and ours are never exactly in step.
const CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

/// The most SingleResponses a response may carry. A response for one
/// certificate carries one; the cap bounds the CertID hashing a hostile
/// responder can make Lorica perform.
const MAX_RESPONSES: usize = 16;

/// The most certificates a response's `certs` may carry. A delegated
/// responder sends its own certificate and at most a short chain; the
/// cap bounds the parsing and the signature checks a hostile responder
/// can make Lorica perform.
const MAX_CERTS: usize = 16;

/// The revocation status a verified response gives the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// The responder vouches that the certificate is not revoked.
    Good,
    /// The responder says the certificate is revoked. Still worth
    /// stapling: a client that would soft-fail on a missing staple
    /// refuses the certificate when it sees this one.
    Revoked,
}

/// What a response that passed [`verify_response`] says about the
/// certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedResponse {
    /// The status of the certificate.
    pub status: CertStatus,
    /// When the responder knew the status to be correct.
    pub this_update: SystemTime,
    /// When newer information will be available, if the responder said.
    pub next_update: Option<SystemTime>,
    /// When the certificate of the delegated responder that signed stops
    /// being valid; `None` when the issuer signed. A strict client checks
    /// the signer at the time it sees the staple, so the staple is worth
    /// nothing past this.
    pub signer_not_after: Option<SystemTime>,
}

/// Verify the DER `OCSPResponse` `response` for `leaf_der`, whose issuer
/// is `issuer_der`, at the time `now`.
///
/// `issuer_der` must already be established as the issuer of `leaf_der`
/// (signature checked); this function trusts it as the authority the
/// response must come from. The response is accepted only when:
///
/// - it is a successful id-pkix-ocsp-basic response;
/// - its signature over `tbsResponseData` verifies under the issuer's
///   key, or under a certificate in `certs` that the issuer issued, that
///   carries the id-kp-OCSPSigning extended key usage and that is valid
///   at `now`, and its responderID names that signer, by subject or by
///   key hash, as a strict client looks it up;
/// - one of its SingleResponses has a CertID, hashed with SHA-1 or
///   SHA-256, naming the leaf's issuer name, the issuer's key and the
///   leaf's serial number; that one is the response used;
/// - that SingleResponse says good or revoked, not unknown;
/// - its thisUpdate is no later than `now` plus a few minutes of clock
///   skew, and its nextUpdate, when present, is after `now`.
///
/// The error says which of these failed, for the log.
///
/// The staple returned is not `response` as received: it is rebuilt
/// from the parts checked above ([`rebuilt_response`]), so what the
/// signature does not cover never reaches a client as received: the
/// envelope, `signatureAlgorithm` and `signature` are written anew in
/// DER from what was verified, and no certificate of `certs` but the
/// delegated responder's is kept.
///
/// ```
/// # fn demo(response: &[u8], leaf_der: &[u8], issuer_der: &[u8]) {
/// use lorica_tls::ocsp_verify::{verify_response, CertStatus};
///
/// match verify_response(response, leaf_der, issuer_der, std::time::SystemTime::now()) {
///     Ok(staple) if staple.verified.status == CertStatus::Good => { /* staple it */ }
///     Ok(_revoked) => { /* staple it too: the client refuses the certificate */ }
///     Err(reason) => { /* do not staple; log `reason` */ }
/// }
/// # }
/// ```
pub fn verify_response(
    response: &[u8],
    leaf_der: &[u8],
    issuer_der: &[u8],
    now: SystemTime,
) -> Result<Staple, String> {
    let (_, leaf): (&[u8], X509Certificate<'_>) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|err| format!("the certificate does not parse: {err}"))?;
    let (_, issuer): (&[u8], X509Certificate<'_>) = x509_parser::parse_x509_certificate(issuer_der)
        .map_err(|err| format!("the issuer certificate does not parse: {err}"))?;

    let basic: BasicResponse<'_> = BasicResponse::parse(basic_response_bytes(response)?)?;
    let delegate: Option<(&[u8], SystemTime)> = check_signer(&basic, &issuer, now)?;

    let single: SingleResponse<'_> = basic
        .responses
        .iter()
        .map(|raw: &&[u8]| SingleResponse::parse(raw))
        .find(|parsed: &Result<SingleResponse<'_>, String>| match parsed {
            Ok(single) => single.is_for(&leaf, &issuer),
            Err(_) => true,
        })
        .ok_or_else(|| "no SingleResponse in the response is for this certificate".to_owned())??;

    let status: CertStatus = single.status()?;
    let this_update: SystemTime = generalized_time(single.this_update)?;
    let next_update: Option<SystemTime> = single.next_update.map(generalized_time).transpose()?;

    let latest_this_update: SystemTime = now
        .checked_add(CLOCK_SKEW)
        .ok_or_else(|| "the current time is out of range".to_owned())?;
    if this_update > latest_this_update {
        return Err("the response's thisUpdate is in the future".to_owned());
    }
    if let Some(next_update) = next_update {
        if now >= next_update {
            return Err("the response is past its nextUpdate".to_owned());
        }
    }
    Ok(Staple {
        der: rebuilt_response(&basic, delegate.map(|(der, _)| der)),
        verified: VerifiedResponse {
            status,
            this_update,
            next_update,
            signer_not_after: delegate.map(|(_, not_after)| not_after),
        },
    })
}

/// The OCSPResponse to staple, rebuilt from what [`verify_response`]
/// checked: a successful status, the id-pkix-ocsp-basic type, the
/// `tbsResponseData` as received (it is what the signature covers), the
/// `signatureAlgorithm` and `signature` re-encoded from what was verified
/// ([`canonical_signature_algorithm`], [`canonical_signature`]), and in
/// `certs` the delegated responder that signed, or nothing when the
/// issuer signed. Nothing unsigned is forwarded as the responder wrote
/// it: a client whose parser balks at something Lorica's accepts is
/// never handed it.
fn rebuilt_response(basic: &BasicResponse<'_>, delegate: Option<&[u8]>) -> Vec<u8> {
    let mut fields: Vec<u8> = [
        basic.tbs_response_data,
        &basic.canonical_signature_algorithm,
        &basic.canonical_signature,
    ]
    .concat();
    if let Some(delegate) = delegate {
        fields.extend(tlv(0xA0, &tlv(0x30, delegate)));
    }
    let response_bytes: Vec<u8> = tlv(
        0x30,
        &[
            tlv(0x06, OCSP_BASIC.as_bytes()),
            tlv(0x04, &tlv(0x30, &fields)),
        ]
        .concat(),
    );
    let successful: Vec<u8> = tlv(0x0A, &[0x00]);
    tlv(0x30, &[successful, tlv(0xA0, &response_bytes)].concat())
}

/// The DER `signatureAlgorithm` to staple for `algorithm`, written from
/// what x509-parser's `verify_signature` reads of it, which is all that
/// was verified: the OID, and for RSASSA-PSS the hash, with which it
/// verifies MGF1 over that hash and a salt as long as the digest. Any
/// other parameter the responder sent is not read by the verifier, so
/// it is not passed on: PKCS #1 v1.5 carries NULL parameters, ECDSA and
/// Ed25519 none, RSASSA-PSS the three parameters it was verified with.
/// An algorithm the verifier does not support is refused here, before
/// any signature check.
fn canonical_signature_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Vec<u8>, String> {
    const NULL: [u8; 2] = [0x05, 0x00];
    let oid: &Oid<'_> = &algorithm.algorithm;
    let identifier = |oid: &Oid<'_>, parameters: &[u8]| -> Vec<u8> {
        tlv(
            0x30,
            &[tlv(0x06, oid.as_bytes()).as_slice(), parameters].concat(),
        )
    };
    let pkcs1: [Oid<'static>; 5] = [
        OID_PKCS1_SHA1WITHRSA,
        OID_SHA1_WITH_RSA,
        OID_PKCS1_SHA256WITHRSA,
        OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA,
    ];
    let without_parameters: [Oid<'static>; 3] = [
        OID_SIG_ECDSA_WITH_SHA256,
        OID_SIG_ECDSA_WITH_SHA384,
        OID_SIG_ED25519,
    ];
    if pkcs1.iter().any(|known: &Oid<'static>| known == oid) {
        return Ok(identifier(oid, &NULL));
    }
    if without_parameters
        .iter()
        .any(|known: &Oid<'static>| known == oid)
    {
        return Ok(identifier(oid, &[]));
    }
    if *oid == OID_PKCS1_RSASSAPSS {
        let parameters: RsaSsaPssParams<'_> = algorithm
            .parameters
            .as_ref()
            .and_then(|parameters: &Any<'_>| RsaSsaPssParams::try_from(parameters).ok())
            .ok_or_else(|| "the RSASSA-PSS parameters are malformed".to_owned())?;
        let hash: &Oid<'_> = parameters.hash_algorithm_oid();
        let salt_length: u8 = if *hash == OID_NIST_HASH_SHA256 {
            32
        } else if *hash == OID_NIST_HASH_SHA384 {
            48
        } else if *hash == OID_NIST_HASH_SHA512 {
            64
        } else {
            return Err(format!(
                "RSASSA-PSS over {} is not an algorithm Lorica verifies",
                hash.to_id_string()
            ));
        };
        let hash_identifier: Vec<u8> = identifier(hash, &NULL);
        let pss_parameters: Vec<u8> = tlv(
            0x30,
            &[
                tlv(0xA0, &hash_identifier),
                tlv(0xA1, &identifier(&MGF1, &hash_identifier)),
                tlv(0xA2, &tlv(0x02, &[salt_length])),
            ]
            .concat(),
        );
        return Ok(identifier(oid, &pss_parameters));
    }
    Err(format!(
        "the signature algorithm {} is not one Lorica verifies",
        oid.to_id_string()
    ))
}

/// The DER `signature` to staple: the BIT STRING of the signature's
/// bytes, which are all the verifier reads. A signature that is not a
/// whole number of octets is no RSA, ECDSA or Ed25519 signature, and is
/// refused.
fn canonical_signature(signature: &BitString<'_>) -> Result<Vec<u8>, String> {
    if signature.unused_bits != 0 {
        return Err("the signature is not a whole number of octets".to_owned());
    }
    Ok(tlv(0x03, &[&[0x00][..], &signature.data].concat()))
}

/// The DER BasicOCSPResponse inside a successful, basic `OCSPResponse`.
fn basic_response_bytes(response: &[u8]) -> Result<&[u8], String> {
    let fields: Vec<&[u8]> = constructed_children(response, Class::Universal, Tag::Sequence)
        .map_err(|reason| format!("the OCSPResponse is malformed: {reason}"))?;
    let Some(status) = fields.first() else {
        return Err("the OCSPResponse is empty".to_owned());
    };
    let (_, status): (&[u8], Enumerated) = Enumerated::from_der(status)
        .map_err(|err| format!("the responseStatus is not an ENUMERATED: {err}"))?;
    if status.0 != 0 {
        return Err(format!(
            "the responseStatus is {}, not successful",
            status.0
        ));
    }
    let [_, response_bytes] = fields.as_slice() else {
        return Err(
            "a successful OCSPResponse does not carry exactly one responseBytes".to_owned(),
        );
    };
    let explicit: Vec<&[u8]> = constructed_children(response_bytes, Class::ContextSpecific, Tag(0))
        .map_err(|reason| format!("the responseBytes are malformed: {reason}"))?;
    let [response_bytes] = explicit.as_slice() else {
        return Err("the responseBytes are malformed".to_owned());
    };
    let fields: Vec<&[u8]> = constructed_children(response_bytes, Class::Universal, Tag::Sequence)
        .map_err(|reason| format!("the responseBytes are malformed: {reason}"))?;
    let [response_type, response] = fields.as_slice() else {
        return Err("the responseBytes do not have two fields".to_owned());
    };
    let (_, response_type): (&[u8], Oid<'_>) = Oid::from_der(response_type)
        .map_err(|err| format!("the responseType is not an OID: {err}"))?;
    if response_type != OCSP_BASIC {
        return Err(format!(
            "the responseType is {}, not id-pkix-ocsp-basic",
            response_type.to_id_string()
        ));
    }
    octet_string(response).map_err(|reason| format!("the response is malformed: {reason}"))
}

/// The parts of a BasicOCSPResponse the verification reads.
struct BasicResponse<'a> {
    /// The raw `tbsResponseData`, header included: what is signed.
    tbs_response_data: &'a [u8],
    signature_algorithm: AlgorithmIdentifier<'a>,
    /// [`canonical_signature_algorithm`] of `signature_algorithm`.
    canonical_signature_algorithm: Vec<u8>,
    signature: BitString<'a>,
    /// [`canonical_signature`] of `signature`.
    canonical_signature: Vec<u8>,
    /// Each certificate of `certs`, raw and parsed.
    certs: Vec<(&'a [u8], X509Certificate<'a>)>,
    responder_id: ResponderId<'a>,
    /// The raw SingleResponses, parsed one at a time while looking for
    /// the leaf's.
    responses: Vec<&'a [u8]>,
}

/// The `responderID` of a response: who says they signed it.
enum ResponderId<'a> {
    /// The signer's subject, as raw DER.
    ByName(&'a [u8]),
    /// The SHA-1 of the signer's public key, the BIT STRING's value.
    ByKey(&'a [u8]),
}

impl<'a> ResponderId<'a> {
    /// Whether the responderID names `signer`. A strict client looks for
    /// the signing certificate by the responderID, and refuses a response
    /// whose responderID names another one whatever the signature says.
    fn names(&self, signer: &X509Certificate<'_>) -> bool {
        match self {
            ResponderId::ByName(name) => *name == signer.subject().as_raw(),
            ResponderId::ByKey(key_hash) => {
                *key_hash
                    == digest::digest(
                        &digest::SHA1_FOR_LEGACY_USE_ONLY,
                        &signer.public_key().subject_public_key.data,
                    )
                    .as_ref()
            }
        }
    }

    fn parse(der: &'a [u8]) -> Result<Self, String> {
        let malformed = |reason: String| format!("the responderID is malformed: {reason}");
        if is_tag(der, Class::ContextSpecific, Tag(1)) {
            let inner: Vec<&[u8]> =
                constructed_children(der, Class::ContextSpecific, Tag(1)).map_err(malformed)?;
            let [name] = inner.as_slice() else {
                return Err(malformed("byName holds more than a Name".to_owned()));
            };
            constructed_children(name, Class::Universal, Tag::Sequence).map_err(malformed)?;
            Ok(ResponderId::ByName(name))
        } else if is_tag(der, Class::ContextSpecific, Tag(2)) {
            let inner: Vec<&[u8]> =
                constructed_children(der, Class::ContextSpecific, Tag(2)).map_err(malformed)?;
            let [key_hash] = inner.as_slice() else {
                return Err(malformed("byKey holds more than a KeyHash".to_owned()));
            };
            Ok(ResponderId::ByKey(
                octet_string(key_hash).map_err(malformed)?,
            ))
        } else {
            Err(malformed("neither byName nor byKey".to_owned()))
        }
    }
}

impl<'a> BasicResponse<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, String> {
        let fields: Vec<&[u8]> = constructed_children(der, Class::Universal, Tag::Sequence)
            .map_err(|reason| format!("the BasicOCSPResponse is malformed: {reason}"))?;
        let (tbs_response_data, signature_algorithm_der, signature_der, certs) = match fields
            .as_slice()
        {
            [tbs, algorithm, signature] => (*tbs, *algorithm, *signature, None),
            [tbs, algorithm, signature, certs] => (*tbs, *algorithm, *signature, Some(*certs)),
            _ => return Err("the BasicOCSPResponse does not have three or four fields".to_owned()),
        };
        let (_, signature_algorithm): (&[u8], AlgorithmIdentifier<'_>) =
            AlgorithmIdentifier::from_der(signature_algorithm_der)
                .map_err(|err| format!("the signatureAlgorithm is malformed: {err}"))?;
        let (_, signature): (&[u8], BitString<'_>) = BitString::from_der(signature_der)
            .map_err(|err| format!("the signature is not a BIT STRING: {err}"))?;
        let canonical_signature_algorithm: Vec<u8> =
            canonical_signature_algorithm(&signature_algorithm)?;
        let canonical_signature: Vec<u8> = canonical_signature(&signature)?;
        let certs: Vec<(&[u8], X509Certificate<'_>)> = match certs {
            Some(certs) => parse_certs(certs)?,
            None => Vec::new(),
        };
        let (responder_id, responses) = responder_and_responses_of(tbs_response_data)?;
        Ok(Self {
            tbs_response_data,
            signature_algorithm,
            canonical_signature_algorithm,
            signature,
            canonical_signature,
            certs,
            responder_id,
            responses,
        })
    }

    /// Whether the signature over `tbsResponseData` verifies under `key`.
    fn signed_by(&self, key: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> bool {
        verify_signature(
            key,
            &self.signature_algorithm,
            &self.signature,
            self.tbs_response_data,
        )
        .is_ok()
    }
}

/// The certificates of the `certs [0] EXPLICIT SEQUENCE OF Certificate`
/// field, each raw and parsed.
fn parse_certs(field: &[u8]) -> Result<Vec<(&[u8], X509Certificate<'_>)>, String> {
    let explicit: Vec<&[u8]> = constructed_children(field, Class::ContextSpecific, Tag(0))
        .map_err(|reason| format!("the certs field is malformed: {reason}"))?;
    let [certs] = explicit.as_slice() else {
        return Err("the certs field is malformed".to_owned());
    };
    let certs: Vec<&[u8]> = constructed_children(certs, Class::Universal, Tag::Sequence)
        .map_err(|reason| format!("the certs field is malformed: {reason}"))?;
    if certs.len() > MAX_CERTS {
        return Err(format!(
            "the response carries {} certificates, more than {MAX_CERTS}",
            certs.len()
        ));
    }
    certs
        .into_iter()
        .map(|der: &[u8]| {
            x509_parser::parse_x509_certificate(der)
                .map(|(_, cert)| (der, cert))
                .map_err(|err| format!("a certificate in the response does not parse: {err}"))
        })
        .collect()
}

/// The responderID and the raw SingleResponses of a `ResponseData`.
fn responder_and_responses_of(
    tbs_response_data: &[u8],
) -> Result<(ResponderId<'_>, Vec<&[u8]>), String> {
    let fields: Vec<&[u8]> =
        constructed_children(tbs_response_data, Class::Universal, Tag::Sequence)
            .map_err(|reason| format!("the tbsResponseData is malformed: {reason}"))?;
    // version [0] is DEFAULT v1 and so absent in DER, but tolerated;
    // responderID and producedAt come before the responses.
    let skip_version: usize = usize::from(
        fields
            .first()
            .is_some_and(|field: &&[u8]| is_tag(field, Class::ContextSpecific, Tag(0))),
    );
    let Some(responder_id) = fields.get(skip_version) else {
        return Err("the tbsResponseData carries no responderID".to_owned());
    };
    let responder_id: ResponderId<'_> = ResponderId::parse(responder_id)?;
    let Some(responses) = fields.get(skip_version + 2) else {
        return Err("the tbsResponseData carries no responses".to_owned());
    };
    let responses: Vec<&[u8]> = constructed_children(responses, Class::Universal, Tag::Sequence)
        .map_err(|reason| format!("the responses are malformed: {reason}"))?;
    if responses.len() > MAX_RESPONSES {
        return Err(format!(
            "the response carries {} SingleResponses, more than {MAX_RESPONSES}",
            responses.len()
        ));
    }
    Ok((responder_id, responses))
}

/// The response must be signed by the issuer itself, or by a responder
/// the issuer delegated to (RFC 6960 4.2.2.2). The delegated responder's
/// certificate, raw, and its notAfter, when one signed; `None` when the
/// issuer did.
fn check_signer<'a>(
    basic: &BasicResponse<'a>,
    issuer: &X509Certificate<'_>,
    now: SystemTime,
) -> Result<Option<(&'a [u8], SystemTime)>, String> {
    let signs = |signer: &X509Certificate<'_>| -> bool {
        basic.responder_id.names(signer) && basic.signed_by(signer.public_key())
    };
    if signs(issuer) {
        return Ok(None);
    }
    let delegate: Option<(&'a [u8], SystemTime)> =
        basic
            .certs
            .iter()
            .find_map(|(der, responder): &(&'a [u8], X509Certificate<'_>)| {
                let not_after: SystemTime = delegated_responder_until(responder, issuer, now)?;
                signs(responder).then_some((*der, not_after))
            });
    if delegate.is_some() {
        Ok(delegate)
    } else {
        Err(
            "the response is signed neither by the issuer nor by a responder it delegated, \
             under the responderID it names"
                .to_owned(),
        )
    }
}

/// Until when `responder` may sign responses for certificates `issuer`
/// issued, its notAfter, when it may at `now`: the issuer signed it, for
/// OCSP signing, and it is current.
fn delegated_responder_until(
    responder: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    now: SystemTime,
) -> Option<SystemTime> {
    let for_ocsp_signing: bool = matches!(
        responder.extended_key_usage(),
        Ok(Some(eku)) if eku.value.ocsp_signing
    );
    let validity = responder.validity();
    let not_before: SystemTime = asn1_time_to_system(validity.not_before)?;
    let not_after: SystemTime = asn1_time_to_system(validity.not_after)?;
    let current: bool = not_before <= now && now <= not_after;
    (for_ocsp_signing && current && issued_by(responder, issuer)).then_some(not_after)
}

/// The fields of a SingleResponse.
struct SingleResponse<'a> {
    hash_algorithm: AlgorithmIdentifier<'a>,
    issuer_name_hash: &'a [u8],
    issuer_key_hash: &'a [u8],
    serial_number: &'a [u8],
    cert_status: &'a [u8],
    this_update: &'a [u8],
    next_update: Option<&'a [u8]>,
}

impl<'a> SingleResponse<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, String> {
        let fields: Vec<&[u8]> = constructed_children(der, Class::Universal, Tag::Sequence)
            .map_err(|reason| format!("a SingleResponse is malformed: {reason}"))?;
        let [cert_id, cert_status, this_update, optional @ ..] = fields.as_slice() else {
            return Err("a SingleResponse has fewer than three fields".to_owned());
        };
        let next_update: Option<&[u8]> = match optional
            .first()
            .filter(|field: &&&[u8]| is_tag(field, Class::ContextSpecific, Tag(0)))
        {
            Some(explicit) => {
                let inner: Vec<&[u8]> =
                    constructed_children(explicit, Class::ContextSpecific, Tag(0))
                        .map_err(|reason| format!("the nextUpdate is malformed: {reason}"))?;
                let [next_update] = inner.as_slice() else {
                    return Err("the nextUpdate is malformed".to_owned());
                };
                Some(*next_update)
            }
            None => None,
        };
        let cert_id: Vec<&[u8]> = constructed_children(cert_id, Class::Universal, Tag::Sequence)
            .map_err(|reason| format!("a CertID is malformed: {reason}"))?;
        let [hash_algorithm, issuer_name_hash, issuer_key_hash, serial_number] = cert_id.as_slice()
        else {
            return Err("a CertID does not have four fields".to_owned());
        };
        let (_, hash_algorithm): (&[u8], AlgorithmIdentifier<'_>) =
            AlgorithmIdentifier::from_der(hash_algorithm)
                .map_err(|err| format!("a CertID hashAlgorithm is malformed: {err}"))?;
        Ok(Self {
            hash_algorithm,
            issuer_name_hash: octet_string(issuer_name_hash)
                .map_err(|reason| format!("a CertID issuerNameHash is malformed: {reason}"))?,
            issuer_key_hash: octet_string(issuer_key_hash)
                .map_err(|reason| format!("a CertID issuerKeyHash is malformed: {reason}"))?,
            serial_number: primitive_content(serial_number, Tag::Integer)
                .map_err(|reason| format!("a CertID serialNumber is malformed: {reason}"))?,
            cert_status,
            this_update,
            next_update,
        })
    }

    /// Whether the CertID names `leaf`, issued by `issuer`. A CertID
    /// hashed with an algorithm other than SHA-1 or SHA-256 names
    /// nothing Lorica can recognise.
    fn is_for(&self, leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
        let algorithm: &'static digest::Algorithm =
            if self.hash_algorithm.algorithm == OID_HASH_SHA1 {
                &digest::SHA1_FOR_LEGACY_USE_ONLY
            } else if self.hash_algorithm.algorithm == OID_NIST_HASH_SHA256 {
                &digest::SHA256
            } else {
                return false;
            };
        let name_hash = digest::digest(algorithm, leaf.issuer().as_raw());
        let key_hash = digest::digest(algorithm, &issuer.public_key().subject_public_key.data);
        self.serial_number == leaf.raw_serial()
            && self.issuer_name_hash == name_hash.as_ref()
            && self.issuer_key_hash == key_hash.as_ref()
    }

    fn status(&self) -> Result<CertStatus, String> {
        let (_, status): (&[u8], Any<'_>) = Any::from_der(self.cert_status)
            .map_err(|err| format!("the certStatus is malformed: {err}"))?;
        if status.header.class() != Class::ContextSpecific {
            return Err("the certStatus is not a context-specific choice".to_owned());
        }
        match status.header.tag() {
            Tag(0) => Ok(CertStatus::Good),
            Tag(1) => Ok(CertStatus::Revoked),
            Tag(2) => Err("the responder does not know the certificate".to_owned()),
            Tag(other) => Err(format!("the certStatus choice [{other}] does not exist")),
        }
    }
}

/// What [`verify_response`] reads of the SingleResponse it uses, run on
/// `der`: the SingleResponse and CertID parse, whether it names
/// `leaf_der` issued by `issuer_der`, the certStatus and both times.
/// For the fuzz target only: that parsing runs after the signature
/// check, which random input never passes, so the verifier alone would
/// leave it unfuzzed.
#[cfg(fuzzing)]
pub fn fuzz_single_response(der: &[u8], leaf_der: &[u8], issuer_der: &[u8]) {
    let (Ok((_, leaf)), Ok((_, issuer))) = (
        x509_parser::parse_x509_certificate(leaf_der),
        x509_parser::parse_x509_certificate(issuer_der),
    ) else {
        return;
    };
    let Ok(single) = SingleResponse::parse(der) else {
        return;
    };
    let _ = single.is_for(&leaf, &issuer);
    let _ = single.status();
    let _ = generalized_time(single.this_update);
    if let Some(next_update) = single.next_update {
        let _ = generalized_time(next_update);
    }
}

/// A DER GeneralizedTime as a `SystemTime`.
fn generalized_time(der: &[u8]) -> Result<SystemTime, String> {
    let (_, time): (&[u8], GeneralizedTime) = GeneralizedTime::from_der(der)
        .map_err(|err| format!("a time is not a GeneralizedTime: {err}"))?;
    let datetime = time
        .utc_datetime()
        .map_err(|err| format!("a GeneralizedTime is not a date: {err}"))?;
    asn1_time_to_system(ASN1Time::from(datetime))
        .ok_or_else(|| "a GeneralizedTime is out of range".to_owned())
}

/// `time` as a `SystemTime`, `None` when the platform cannot hold it.
fn asn1_time_to_system(time: ASN1Time) -> Option<SystemTime> {
    let seconds: i64 = time.timestamp();
    let offset: Duration = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    }
}

fn octet_string(der: &[u8]) -> Result<&[u8], String> {
    primitive_content(der, Tag::OctetString)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
        PKCS_RSA_SHA256,
    };

    /// A fixed clock, well inside rcgen's default validity.
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }
    const HOUR: Duration = Duration::from_secs(3600);

    const GOOD: [u8; 2] = [0x80, 0x00];
    const UNKNOWN: [u8; 2] = [0x82, 0x00];

    /// id-pkix-ocsp-basic.
    const BASIC_OID: [u8; 9] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let len: usize = content.len();
        let length: Vec<u8> = if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, len as u8]
        };
        [&[tag][..], &length, content].concat()
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn generalized_time(time: SystemTime) -> Vec<u8> {
        let seconds: u64 = time
            .duration_since(UNIX_EPOCH)
            .expect("test setup: time")
            .as_secs();
        let datetime = ASN1Time::from_timestamp(i64::try_from(seconds).expect("test setup: time"))
            .expect("test setup: time")
            .to_datetime();
        let text: String = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            datetime.year(),
            u8::from(datetime.month()),
            datetime.day(),
            datetime.hour(),
            datetime.minute(),
            datetime.second()
        );
        tlv(0x18, text.as_bytes())
    }

    #[derive(Clone, Copy)]
    enum Hash {
        Sha1,
        Sha256,
        Sha384,
    }

    impl Hash {
        fn algorithm_identifier(self) -> Vec<u8> {
            let oid: &[u8] = match self {
                Hash::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
                Hash::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                Hash::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            };
            seq(&[&tlv(0x06, oid), &[0x05, 0x00]])
        }

        fn digest(self, data: &[u8]) -> Vec<u8> {
            let algorithm: &'static digest::Algorithm = match self {
                Hash::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
                Hash::Sha256 => &digest::SHA256,
                Hash::Sha384 => &digest::SHA384,
            };
            digest::digest(algorithm, data).as_ref().to_vec()
        }
    }

    /// The fields of one SingleResponse, built right for a leaf and then
    /// spoiled one at a time by the tests.
    #[derive(Clone)]
    struct Single {
        hash: Hash,
        issuer_name_hash: Vec<u8>,
        issuer_key_hash: Vec<u8>,
        serial: Vec<u8>,
        status: Vec<u8>,
        this_update: SystemTime,
        next_update: Option<SystemTime>,
    }

    impl Single {
        fn for_leaf(leaf_der: &[u8], issuer_der: &[u8], hash: Hash) -> Self {
            let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der).expect("test setup");
            let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der).expect("test setup");
            Self {
                hash,
                issuer_name_hash: hash.digest(leaf.issuer().as_raw()),
                issuer_key_hash: hash.digest(&issuer.public_key().subject_public_key.data),
                serial: leaf.raw_serial().to_vec(),
                status: GOOD.to_vec(),
                this_update: now() - HOUR,
                next_update: Some(now() + 24 * HOUR),
            }
        }

        fn revoked(&self) -> Self {
            Self {
                status: tlv(0xA1, &generalized_time(now() - 2 * HOUR)),
                ..self.clone()
            }
        }

        fn der(&self) -> Vec<u8> {
            let cert_id: Vec<u8> = seq(&[
                &self.hash.algorithm_identifier(),
                &tlv(0x04, &self.issuer_name_hash),
                &tlv(0x04, &self.issuer_key_hash),
                &tlv(0x02, &self.serial),
            ]);
            let next_update: Vec<u8> = self
                .next_update
                .map(|time: SystemTime| tlv(0xA0, &generalized_time(time)))
                .unwrap_or_default();
            seq(&[
                &cert_id,
                &self.status,
                &generalized_time(self.this_update),
                &next_update,
            ])
        }
    }

    /// A byKey responderID naming `signer`: the SHA-1 of its public key.
    fn by_key(signer: &KeyPair) -> Vec<u8> {
        tlv(
            0xA2,
            &tlv(0x04, &Hash::Sha1.digest(signer.public_key_raw())),
        )
    }

    fn tbs_response_data(singles: &[Single], responder_id: &[u8]) -> Vec<u8> {
        let responses: Vec<Vec<u8>> = singles.iter().map(Single::der).collect();
        let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
        seq(&[
            responder_id,
            &generalized_time(now() - HOUR),
            &seq(&responses),
        ])
    }

    fn signature_algorithm(key: &KeyPair) -> Vec<u8> {
        let algorithm: &SignatureAlgorithm = key.algorithm();
        if algorithm == &PKCS_RSA_SHA256 {
            // sha256WithRSAEncryption, NULL parameters.
            seq(&[
                &tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                ),
                &[0x05, 0x00],
            ])
        } else if algorithm == &PKCS_ECDSA_P256_SHA256 {
            // ecdsa-with-SHA256, no parameters.
            seq(&[&tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
            )])
        } else {
            panic!("test setup: no AlgorithmIdentifier for {algorithm:?}")
        }
    }

    /// A BasicOCSPResponse carrying `tbs` and `signer`'s signature over
    /// `signed`, which is `tbs` unless a test wants them to differ.
    fn basic_signed_over(tbs: &[u8], signed: &[u8], signer: &KeyPair, certs: &[&[u8]]) -> Vec<u8> {
        let signature: Vec<u8> = signer.sign(signed).expect("test setup: sign");
        let bit_string: Vec<u8> = tlv(0x03, &[&[0x00][..], &signature].concat());
        let certs: Vec<u8> = if certs.is_empty() {
            Vec::new()
        } else {
            tlv(0xA0, &seq(certs))
        };
        seq(&[tbs, &signature_algorithm(signer), &bit_string, &certs])
    }

    fn ocsp_response_of_type(response_type: &[u8], basic: &[u8]) -> Vec<u8> {
        let response_bytes: Vec<u8> = seq(&[&tlv(0x06, response_type), &tlv(0x04, basic)]);
        seq(&[&tlv(0x0A, &[0x00]), &tlv(0xA0, &response_bytes)])
    }

    fn response(singles: &[Single], signer: &KeyPair, certs: &[&[u8]]) -> Vec<u8> {
        response_naming(singles, &by_key(signer), signer, certs)
    }

    /// [`response`] with the responderID `responder_id`, whoever signs.
    fn response_naming(
        singles: &[Single],
        responder_id: &[u8],
        signer: &KeyPair,
        certs: &[&[u8]],
    ) -> Vec<u8> {
        let tbs: Vec<u8> = tbs_response_data(singles, responder_id);
        ocsp_response_of_type(&BASIC_OID, &basic_signed_over(&tbs, &tbs, signer, certs))
    }

    /// The response an issuer's own responder gives for `leaf_der` at
    /// `at`, good or revoked, current from an hour before `at` to a day
    /// after: for the `ocsp` tests, which fetch one over HTTP.
    pub(crate) fn issuer_signed_response_at(
        leaf_der: &[u8],
        issuer_der: &[u8],
        issuer_key: &KeyPair,
        at: SystemTime,
        revoked: bool,
    ) -> Vec<u8> {
        let status: Vec<u8> = if revoked {
            tlv(0xA1, &generalized_time(at - 2 * HOUR))
        } else {
            GOOD.to_vec()
        };
        issuer_signed_response(
            leaf_der,
            issuer_der,
            issuer_key,
            at - HOUR,
            Some(at + 24 * HOUR),
            status,
        )
    }

    /// A good response an issuer's own responder gives for `leaf_der`,
    /// with these thisUpdate and nextUpdate.
    pub(crate) fn issuer_signed_good_response(
        leaf_der: &[u8],
        issuer_der: &[u8],
        issuer_key: &KeyPair,
        this_update: SystemTime,
        next_update: Option<SystemTime>,
    ) -> Vec<u8> {
        issuer_signed_response(
            leaf_der,
            issuer_der,
            issuer_key,
            this_update,
            next_update,
            GOOD.to_vec(),
        )
    }

    fn issuer_signed_response(
        leaf_der: &[u8],
        issuer_der: &[u8],
        issuer_key: &KeyPair,
        this_update: SystemTime,
        next_update: Option<SystemTime>,
        status: Vec<u8>,
    ) -> Vec<u8> {
        let single: Single = Single {
            this_update,
            next_update,
            status,
            ..Single::for_leaf(leaf_der, issuer_der, Hash::Sha1)
        };
        response(&[single], issuer_key, &[])
    }

    fn named(common_name: &str) -> CertificateParams {
        let mut params: CertificateParams = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params
    }

    fn key(algorithm: &'static SignatureAlgorithm) -> KeyPair {
        KeyPair::generate_for(algorithm).expect("test setup: key")
    }

    /// A self-signed CA whose key stays at hand to sign responses.
    struct Ca {
        key: KeyPair,
        params: CertificateParams,
        der: Vec<u8>,
    }

    impl Ca {
        fn new(common_name: &str, algorithm: &'static SignatureAlgorithm) -> Self {
            let key: KeyPair = key(algorithm);
            let mut params: CertificateParams = named(common_name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let der: Vec<u8> = params
                .self_signed(&key)
                .expect("test setup: ca")
                .der()
                .to_vec();
            Self { key, params, der }
        }

        fn issue(&self, params: &CertificateParams, subject_key: &KeyPair) -> Vec<u8> {
            let issuer: Issuer<'_, &KeyPair> = Issuer::from_params(&self.params, &self.key);
            params
                .signed_by(subject_key, &issuer)
                .expect("test setup: issue")
                .der()
                .to_vec()
        }

        fn leaf(&self) -> Vec<u8> {
            self.issue(&named("web01.example.com"), &key(&PKCS_ECDSA_P256_SHA256))
        }

        /// A responder certificate this CA issues, with `eku` and
        /// rcgen's default validity.
        fn responder(&self, eku: Vec<ExtendedKeyUsagePurpose>) -> (KeyPair, Vec<u8>) {
            let mut params: CertificateParams = named("OCSP Responder");
            params.extended_key_usages = eku;
            self.responder_from(&params)
        }

        fn responder_from(&self, params: &CertificateParams) -> (KeyPair, Vec<u8>) {
            let responder_key: KeyPair = key(&PKCS_ECDSA_P256_SHA256);
            let der: Vec<u8> = self.issue(params, &responder_key);
            (responder_key, der)
        }
    }

    /// A CA, a leaf it issued, and the leaf's correct SingleResponse.
    struct Fixture {
        ca: Ca,
        leaf: Vec<u8>,
        single: Single,
    }

    impl Fixture {
        fn new(algorithm: &'static SignatureAlgorithm) -> Self {
            let ca: Ca = Ca::new("Test Issuing CA", algorithm);
            let leaf: Vec<u8> = ca.leaf();
            let single: Single = Single::for_leaf(&leaf, &ca.der, Hash::Sha1);
            Self { ca, leaf, single }
        }

        fn ecdsa() -> Self {
            Self::new(&PKCS_ECDSA_P256_SHA256)
        }

        fn verify(&self, response: &[u8]) -> Result<VerifiedResponse, String> {
            self.staple(response).map(|staple: Staple| staple.verified)
        }

        fn staple(&self, response: &[u8]) -> Result<Staple, String> {
            verify_response(response, &self.leaf, &self.ca.der, now())
        }

        /// `single` alone, signed by the CA itself.
        fn verify_single(&self, single: &Single) -> Result<VerifiedResponse, String> {
            self.verify(&response(std::slice::from_ref(single), &self.ca.key, &[]))
        }

        /// The leaf's correct SingleResponse, signed by `responder_key`
        /// and carrying `certs`.
        fn signed_with(&self, responder_key: &KeyPair, certs: &[&[u8]]) -> Vec<u8> {
            response(std::slice::from_ref(&self.single), responder_key, certs)
        }
    }

    #[track_caller]
    fn refused<T: std::fmt::Debug>(result: Result<T, String>, reason: &str) {
        match result {
            Ok(accepted) => panic!("accepted {accepted:?}, expected a refusal for {reason:?}"),
            Err(err) => assert!(err.contains(reason), "refused for {err:?}, not {reason:?}"),
        }
    }

    const BAD_SIGNER: &str = "signed neither by the issuer nor by a responder it delegated";
    const NO_MATCH: &str = "no SingleResponse in the response is for this certificate";

    #[test]
    fn a_response_signed_by_the_issuer_with_ecdsa_is_accepted() {
        let fixture: Fixture = Fixture::ecdsa();
        assert_eq!(
            fixture.verify_single(&fixture.single),
            Ok(VerifiedResponse {
                status: CertStatus::Good,
                this_update: now() - HOUR,
                next_update: Some(now() + 24 * HOUR),
                signer_not_after: None,
            })
        );
    }

    #[test]
    fn a_response_signed_by_the_issuer_with_rsa_pkcs1_is_accepted() {
        let fixture: Fixture = Fixture::new(&PKCS_RSA_SHA256);
        assert_eq!(
            fixture.verify_single(&fixture.single).map(|v| v.status),
            Ok(CertStatus::Good)
        );
    }

    // RSASSA-PSS, which AD CS uses when its CA key is set to sign with
    // it: x509-parser takes the hash from the parameters, and accepts
    // SHA-256 to SHA-512 only.
    #[test]
    fn a_response_signed_by_the_issuer_with_rsa_pss_is_accepted() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{RsaKeyPair, RSA_PSS_SHA256};

        let fixture: Fixture = Fixture::new(&PKCS_RSA_SHA256);
        let tbs: Vec<u8> = tbs_response_data(
            std::slice::from_ref(&fixture.single),
            &by_key(&fixture.ca.key),
        );
        let key: RsaKeyPair =
            RsaKeyPair::from_pkcs8(&fixture.ca.key.serialize_der()).expect("test setup: key");
        let pss_over = |data: &[u8]| -> Vec<u8> {
            let mut signature: Vec<u8> = vec![0; key.public_modulus_len()];
            key.sign(&RSA_PSS_SHA256, &SystemRandom::new(), data, &mut signature)
                .expect("test setup: sign");
            signature
        };
        // RSASSA-PSS-params: SHA-256, MGF1 with SHA-256, a 32-byte salt.
        let sha256: Vec<u8> = Hash::Sha256.algorithm_identifier();
        let mgf1: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
        let rsassa_pss: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
        let algorithm: Vec<u8> = seq(&[
            &tlv(0x06, &rsassa_pss),
            &seq(&[
                &tlv(0xA0, &sha256),
                &tlv(0xA1, &seq(&[&tlv(0x06, &mgf1), &sha256])),
                &tlv(0xA2, &tlv(0x02, &[32])),
            ]),
        ]);
        let pss_response = |signature: &[u8]| -> Vec<u8> {
            let bit_string: Vec<u8> = tlv(0x03, &[&[0x00][..], signature].concat());
            ocsp_response_of_type(&BASIC_OID, &seq(&[&tbs, &algorithm, &bit_string]))
        };

        assert_eq!(
            fixture
                .verify(&pss_response(&pss_over(&tbs)))
                .map(|v| v.status),
            Ok(CertStatus::Good)
        );
        refused(
            fixture.verify(&pss_response(&pss_over(b"other bytes"))),
            BAD_SIGNER,
        );

        // A trailerField written out, which the verifier does not read,
        // is not stapled: the parameters it was verified with are.
        let with_trailer: Vec<u8> = seq(&[
            &tlv(0x06, &rsassa_pss),
            &seq(&[
                &tlv(0xA0, &sha256),
                &tlv(0xA1, &seq(&[&tlv(0x06, &mgf1), &sha256])),
                &tlv(0xA2, &tlv(0x02, &[32])),
                &tlv(0xA3, &tlv(0x02, &[1])),
            ]),
        ]);
        let received: Vec<u8> =
            with_signature_fields(&pss_response(&pss_over(&tbs)), &with_trailer, None);
        let staple: Staple = fixture.staple(&received).expect("the trailer is not read");
        assert_eq!(basic_fields(&staple.der)[1], algorithm);
        assert_eq!(fixture.staple(&staple.der), Ok(staple));
    }

    #[test]
    fn a_response_naming_the_issuer_by_name_is_accepted() {
        let fixture: Fixture = Fixture::ecdsa();
        let (_, ca) = x509_parser::parse_x509_certificate(&fixture.ca.der).expect("test setup");
        let by_name: Vec<u8> = tlv(0xA1, ca.subject().as_raw());
        assert_eq!(
            fixture
                .verify(&response_naming(
                    std::slice::from_ref(&fixture.single),
                    &by_name,
                    &fixture.ca.key,
                    &[],
                ))
                .map(|v| v.status),
            Ok(CertStatus::Good)
        );
    }

    // A strict client finds the signing certificate by the responderID:
    // a response that names someone other than its signer is one it
    // refuses, however good the signature.
    #[test]
    fn a_response_whose_responder_id_names_another_signer_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let single: &[Single] = std::slice::from_ref(&fixture.single);
        let stranger: KeyPair = key(&PKCS_ECDSA_P256_SHA256);
        refused(
            fixture.verify(&response_naming(
                single,
                &by_key(&stranger),
                &fixture.ca.key,
                &[],
            )),
            BAD_SIGNER,
        );
        let (_, ca) = x509_parser::parse_x509_certificate(&fixture.ca.der).expect("test setup");
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        refused(
            fixture.verify(&response_naming(
                single,
                &tlv(0xA1, ca.subject().as_raw()),
                &responder_key,
                &[&responder],
            )),
            BAD_SIGNER,
        );
        refused(
            fixture.verify(&response_naming(
                single,
                &tlv(0xA3, &tlv(0x04, &[0u8; 20])),
                &fixture.ca.key,
                &[],
            )),
            "the responderID is malformed",
        );
    }

    #[test]
    fn a_response_signed_by_a_delegated_responder_is_accepted() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        assert_eq!(
            fixture
                .verify(&fixture.signed_with(&responder_key, &[&responder]))
                .map(|v| v.status),
            Ok(CertStatus::Good)
        );
    }

    // A delegated responder certificate expiring before the response's
    // nextUpdate: past it, a strict client refuses the staple, so the
    // staple expires with it, and is refreshed halfway to it.
    #[test]
    fn a_staple_a_delegate_signed_expires_with_the_delegate() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut params: CertificateParams = named("OCSP Responder");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        params.not_after = (now() + 2 * HOUR).into();
        let (responder_key, responder) = fixture.ca.responder_from(&params);

        let staple: Staple = fixture
            .staple(&fixture.signed_with(&responder_key, &[&responder]))
            .expect("the delegate is current");
        assert_eq!(staple.verified.next_update, Some(now() + 24 * HOUR));
        assert_eq!(staple.verified.signer_not_after, Some(now() + 2 * HOUR));
        assert_eq!(staple.expires_at(), now() + 2 * HOUR);
        assert_eq!(
            staple.refresh_at(),
            now() + HOUR / 2,
            "halfway from thisUpdate to the delegate's notAfter"
        );

        let by_issuer: Staple = fixture
            .staple(&fixture.signed_with(&fixture.ca.key, &[]))
            .expect("issuer-signed");
        assert_eq!(by_issuer.verified.signer_not_after, None);
        assert_eq!(by_issuer.expires_at(), now() + 24 * HOUR);
    }

    #[test]
    fn a_responder_without_the_ocsp_signing_usage_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::ServerAuth]);
        refused(
            fixture.verify(&fixture.signed_with(&responder_key, &[&responder])),
            BAD_SIGNER,
        );
    }

    #[test]
    fn a_responder_issued_by_a_lookalike_of_the_issuer_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let lookalike: Ca = Ca::new("Test Issuing CA", &PKCS_ECDSA_P256_SHA256);
        let (responder_key, responder) =
            lookalike.responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        refused(
            fixture.verify(&fixture.signed_with(&responder_key, &[&responder])),
            BAD_SIGNER,
        );
    }

    #[test]
    fn a_responder_outside_its_validity_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut params: CertificateParams = named("OCSP Responder");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        let (responder_key, responder) = fixture.ca.responder_from(&params);
        refused(
            fixture.verify(&fixture.signed_with(&responder_key, &[&responder])),
            BAD_SIGNER,
        );
    }

    #[test]
    fn a_signature_by_an_unrelated_key_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let stranger: KeyPair = key(&PKCS_ECDSA_P256_SHA256);
        refused(
            fixture.verify(&fixture.signed_with(&stranger, &[])),
            BAD_SIGNER,
        );
    }

    #[test]
    fn a_signature_over_other_response_data_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let signed: Vec<u8> =
            tbs_response_data(&[fixture.single.revoked()], &by_key(&fixture.ca.key));
        let served: Vec<u8> = tbs_response_data(
            std::slice::from_ref(&fixture.single),
            &by_key(&fixture.ca.key),
        );
        let basic: Vec<u8> = basic_signed_over(&served, &signed, &fixture.ca.key, &[]);
        refused(
            fixture.verify(&ocsp_response_of_type(&BASIC_OID, &basic)),
            BAD_SIGNER,
        );
    }

    #[test]
    fn a_response_for_another_serial_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.serial = vec![0x01];
        refused(fixture.verify_single(&single), NO_MATCH);
    }

    #[test]
    fn a_response_naming_another_issuer_key_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.issuer_key_hash = Hash::Sha1.digest(b"another key");
        refused(fixture.verify_single(&single), NO_MATCH);
    }

    #[test]
    fn a_response_naming_another_issuer_name_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.issuer_name_hash = Hash::Sha1.digest(b"another name");
        refused(fixture.verify_single(&single), NO_MATCH);
    }

    #[test]
    fn a_cert_id_hashed_with_sha256_is_accepted() {
        let fixture: Fixture = Fixture::ecdsa();
        let single: Single = Single::for_leaf(&fixture.leaf, &fixture.ca.der, Hash::Sha256);
        assert_eq!(
            fixture.verify_single(&single).map(|v| v.status),
            Ok(CertStatus::Good)
        );
    }

    #[test]
    fn a_cert_id_hashed_with_another_algorithm_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let single: Single = Single::for_leaf(&fixture.leaf, &fixture.ca.der, Hash::Sha384);
        refused(fixture.verify_single(&single), NO_MATCH);
    }

    #[test]
    fn the_single_response_for_the_leaf_is_the_one_used() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut other: Single = fixture.single.revoked();
        other.serial = vec![0x01];
        let signed: Vec<u8> = response(&[other, fixture.single.clone()], &fixture.ca.key, &[]);
        assert_eq!(
            fixture.verify(&signed).map(|v| v.status),
            Ok(CertStatus::Good)
        );
    }

    #[test]
    fn an_unknown_status_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.status = UNKNOWN.to_vec();
        refused(
            fixture.verify_single(&single),
            "the responder does not know the certificate",
        );
    }

    #[test]
    fn a_revoked_status_is_accepted_as_revoked() {
        let fixture: Fixture = Fixture::ecdsa();
        assert_eq!(
            fixture
                .verify_single(&fixture.single.revoked())
                .map(|v| v.status),
            Ok(CertStatus::Revoked)
        );
    }

    #[test]
    fn a_response_at_or_past_its_next_update_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.this_update = now() - 2 * HOUR;
        single.next_update = Some(now() - HOUR);
        refused(fixture.verify_single(&single), "past its nextUpdate");
        single.next_update = Some(now());
        refused(fixture.verify_single(&single), "past its nextUpdate");
    }

    #[test]
    fn a_this_update_beyond_the_clock_skew_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.this_update = now() + CLOCK_SKEW + Duration::from_secs(1);
        refused(
            fixture.verify_single(&single),
            "thisUpdate is in the future",
        );
    }

    #[test]
    fn a_this_update_within_the_clock_skew_is_accepted() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.this_update = now() + CLOCK_SKEW;
        assert_eq!(
            fixture.verify_single(&single).map(|v| v.this_update),
            Ok(now() + CLOCK_SKEW)
        );
    }

    #[test]
    fn an_absent_next_update_is_accepted_as_none() {
        let fixture: Fixture = Fixture::ecdsa();
        let mut single: Single = fixture.single.clone();
        single.next_update = None;
        assert_eq!(
            fixture.verify_single(&single).map(|v| v.next_update),
            Ok(None)
        );
    }

    #[test]
    fn an_unsuccessful_response_status_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        // tryLater (3), which carries no responseBytes.
        refused(
            fixture.verify(&seq(&[&tlv(0x0A, &[0x03])])),
            "the responseStatus is 3, not successful",
        );
    }

    #[test]
    fn a_response_type_other_than_basic_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let tbs: Vec<u8> = tbs_response_data(
            std::slice::from_ref(&fixture.single),
            &by_key(&fixture.ca.key),
        );
        let basic: Vec<u8> = basic_signed_over(&tbs, &tbs, &fixture.ca.key, &[]);
        let mut other_type: [u8; 9] = BASIC_OID;
        other_type[8] = 0x02;
        refused(
            fixture.verify(&ocsp_response_of_type(&other_type, &basic)),
            "not id-pkix-ocsp-basic",
        );
    }

    #[test]
    fn more_single_responses_than_the_cap_are_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let at_cap: Vec<Single> = vec![fixture.single.clone(); MAX_RESPONSES];
        assert!(fixture
            .verify(&response(&at_cap, &fixture.ca.key, &[]))
            .is_ok());
        let over_cap: Vec<Single> = vec![fixture.single.clone(); MAX_RESPONSES + 1];
        refused(
            fixture.verify(&response(&over_cap, &fixture.ca.key, &[])),
            "SingleResponses, more than",
        );
    }

    #[test]
    fn more_certificates_than_the_cap_are_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        let at_cap: Vec<&[u8]> = vec![responder.as_slice(); MAX_CERTS];
        assert!(fixture
            .verify(&fixture.signed_with(&responder_key, &at_cap))
            .is_ok());
        let over_cap: Vec<&[u8]> = vec![responder.as_slice(); MAX_CERTS + 1];
        refused(
            fixture.verify(&fixture.signed_with(&responder_key, &over_cap)),
            "certificates, more than",
        );
    }

    #[test]
    fn every_truncation_of_a_valid_response_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        let valid: Vec<u8> = fixture.signed_with(&responder_key, &[&responder]);
        assert!(fixture.verify(&valid).is_ok());
        for len in 0..valid.len() {
            assert!(
                fixture.verify(&valid[..len]).is_err(),
                "prefix of {len} bytes"
            );
        }
    }

    #[test]
    fn corrupted_and_garbage_inputs_do_not_panic() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        let valid: Vec<u8> = fixture.signed_with(&responder_key, &[&responder]);
        // Whether a flip is refused depends on where it lands; what none
        // of them may do is panic.
        for index in 0..valid.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                let mut corrupted: Vec<u8> = valid.clone();
                corrupted[index] ^= flip;
                let _ = fixture.verify(&corrupted);
            }
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..512usize {
            let mut garbage: Vec<u8> = vec![0x30];
            for _ in 0..(round % 64) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                garbage.push(state as u8);
            }
            assert!(fixture.verify(&garbage).is_err());
            assert!(fixture.verify(&garbage[1..]).is_err());
        }
    }

    /// The certificates in the `certs` field of the BasicOCSPResponse of
    /// `response`, `None` when it has no such field.
    fn certs_field(response: &[u8]) -> Option<Vec<Vec<u8>>> {
        let basic: &[u8] = basic_response_bytes(response).expect("a basic response");
        let fields: Vec<&[u8]> =
            constructed_children(basic, Class::Universal, Tag::Sequence).expect("a SEQUENCE");
        let certs: &[u8] = fields.get(3)?;
        let [certs] = constructed_children(certs, Class::ContextSpecific, Tag(0))
            .expect("an explicit [0]")[..]
        else {
            panic!("certs holds one SEQUENCE OF Certificate");
        };
        Some(
            constructed_children(certs, Class::Universal, Tag::Sequence)
                .expect("a SEQUENCE OF")
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect(),
        )
    }

    // The signature covers tbsResponseData only: certificates added to
    // `certs`, by the responder or on the path to it, are not stapled.
    #[test]
    fn a_response_the_issuer_signed_is_stapled_without_its_certs() {
        let fixture: Fixture = Fixture::ecdsa();
        let (_, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        let unrelated: Vec<u8> = fixture.ca.leaf();
        let received: Vec<u8> = fixture.signed_with(&fixture.ca.key, &[&responder, &unrelated]);
        assert_eq!(certs_field(&received).map(|certs| certs.len()), Some(2));

        let staple: Staple = fixture.staple(&received).expect("verified");
        assert_eq!(certs_field(&staple.der), None);
        assert_eq!(
            fixture.staple(&staple.der),
            Ok(staple.clone()),
            "the rebuilt response verifies, to itself"
        );
    }

    #[test]
    fn a_response_a_delegate_signed_is_stapled_with_that_delegate_alone() {
        let fixture: Fixture = Fixture::ecdsa();
        let (responder_key, responder) = fixture
            .ca
            .responder(vec![ExtendedKeyUsagePurpose::OcspSigning]);
        let unrelated: Vec<u8> = fixture.ca.leaf();
        let received: Vec<u8> = fixture.signed_with(&responder_key, &[&unrelated, &responder]);

        let staple: Staple = fixture.staple(&received).expect("verified");
        assert_eq!(certs_field(&staple.der), Some(vec![responder.clone()]));
        assert_eq!(
            fixture
                .staple(&staple.der)
                .map(|again: Staple| again.verified),
            Ok(staple.verified)
        );
    }

    /// The fields of the BasicOCSPResponse of `response`.
    fn basic_fields(response: &[u8]) -> Vec<Vec<u8>> {
        let basic: &[u8] = basic_response_bytes(response).expect("a basic response");
        constructed_children(basic, Class::Universal, Tag::Sequence)
            .expect("a SEQUENCE")
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// `response` with its signatureAlgorithm, and its signature when
    /// given, replaced: what an on-path rewrite of the unsigned fields
    /// looks like.
    fn with_signature_fields(
        response: &[u8],
        algorithm: &[u8],
        signature: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut fields: Vec<Vec<u8>> = basic_fields(response);
        fields[1] = algorithm.to_vec();
        if let Some(signature) = signature {
            fields[2] = signature.to_vec();
        }
        let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        ocsp_response_of_type(&BASIC_OID, &seq(&fields))
    }

    // x509-parser reads the OID of a PKCS #1 or ECDSA signatureAlgorithm
    // and not its parameters, so a rewrite of them verifies; what is
    // stapled is the one encoding clients expect, which verifies again.
    #[test]
    fn the_signature_fields_are_stapled_in_their_canonical_encoding() {
        const ECDSA_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let ecdsa: Fixture = Fixture::ecdsa();
        let received: Vec<u8> = with_signature_fields(
            &ecdsa.signed_with(&ecdsa.ca.key, &[]),
            &seq(&[&tlv(0x06, &ECDSA_SHA256), &[0x05, 0x00]]),
            None,
        );
        let staple: Staple = ecdsa.staple(&received).expect("parameters are not read");
        assert_eq!(
            basic_fields(&staple.der)[1],
            seq(&[&tlv(0x06, &ECDSA_SHA256)]),
            "ECDSA carries no parameters"
        );
        assert_eq!(ecdsa.staple(&staple.der), Ok(staple.clone()));

        const SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let rsa: Fixture = Fixture::new(&PKCS_RSA_SHA256);
        let staple: Staple = rsa
            .staple(&with_signature_fields(
                &rsa.signed_with(&rsa.ca.key, &[]),
                &seq(&[&tlv(0x06, &SHA256_WITH_RSA)]),
                None,
            ))
            .expect("parameters are not read");
        assert_eq!(
            basic_fields(&staple.der)[1],
            seq(&[&tlv(0x06, &SHA256_WITH_RSA), &[0x05, 0x00]]),
            "PKCS #1 v1.5 carries NULL parameters"
        );
        assert_eq!(rsa.staple(&staple.der), Ok(staple));
    }

    #[test]
    fn a_signature_that_is_not_whole_octets_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let received: Vec<u8> = fixture.signed_with(&fixture.ca.key, &[]);
        let fields: Vec<Vec<u8>> = basic_fields(&received);
        let mut signature: Vec<u8> = fields[2].clone();
        assert!(signature[1] < 0x80, "test setup: a one-octet length");
        // The first content octet of a BIT STRING counts its unused bits,
        // which DER wants zero in the last octet.
        signature[2] = 1;
        let last: usize = signature.len() - 1;
        signature[last] &= 0xFE;
        refused(
            fixture.verify(&with_signature_fields(
                &received,
                &fields[1],
                Some(&signature),
            )),
            "not a whole number of octets",
        );
    }

    #[test]
    fn a_signature_algorithm_lorica_does_not_verify_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        // ecdsa-with-SHA512, which x509-parser does not verify.
        let unsupported: Vec<u8> = seq(&[&tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
        )]);
        refused(
            fixture.verify(&with_signature_fields(
                &fixture.signed_with(&fixture.ca.key, &[]),
                &unsupported,
                None,
            )),
            "is not one Lorica verifies",
        );
    }

    #[test]
    fn an_unparsable_leaf_or_issuer_is_refused() {
        let fixture: Fixture = Fixture::ecdsa();
        let valid: Vec<u8> = fixture.signed_with(&fixture.ca.key, &[]);
        refused(
            verify_response(&valid, b"not a certificate", &fixture.ca.der, now()),
            "the certificate does not parse",
        );
        refused(
            verify_response(&valid, &fixture.leaf, b"not a certificate", now()),
            "the issuer certificate does not parse",
        );
    }
}
