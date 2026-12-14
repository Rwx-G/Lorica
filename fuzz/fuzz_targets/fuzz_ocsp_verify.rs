// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Fuzz target for the OCSP response verifier
//! (`lorica_tls::ocsp_verify::verify_response`), v1.11.3.
//!
//! The verifier walks a responder's answer, which reaches Lorica over
//! plain HTTP more often than not, with hand-rolled DER navigation.
//! Before the signature check it reads the OCSPResponse, its
//! responseBytes, the BasicOCSPResponse, the responderID, the certs and
//! the outer element of each SingleResponse. The certificate and its
//! issuer are a fixed valid pair, so every input reaches that
//! navigation. Random input never passes the signature check, after
//! which the verifier parses the SingleResponse it uses: its CertID,
//! certStatus and GeneralizedTimes. The same input therefore also goes
//! to `fuzz_single_response`, a fuzzing-only entry point to that
//! parsing.
//!
//! The invariant pinned here is "must not panic": `Ok` and `Err` are
//! both well-formed outcomes. Run with:
//!
//! ```sh
//! cargo +nightly fuzz run fuzz_ocsp_verify
//! ```

#![no_main]

use std::sync::LazyLock;
use std::time::SystemTime;

use libfuzzer_sys::fuzz_target;
use lorica_tls::ocsp_verify::{fuzz_single_response, verify_response};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

/// A self-signed P-256 certificate, `CN=fuzz.example.com`, valid until
/// 2126: the leaf and its own issuer.
const CERTIFICATE_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUTjlvkNfqcPw7z7fTX52K1IlFgrcwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQZnV6ei5leGFtcGxlLmNvbTAgFw0yNjEyMTQyMjM4MDNaGA8y
MTI2MTEyMDIyMzgwM1owGzEZMBcGA1UEAwwQZnV6ei5leGFtcGxlLmNvbTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABL/cOfCGzCWFwEpiIePEnFKqXz+XSqYQ8Z7z
rJpZM06tX+F9H4PDdw9mXsc4CHzchjT50m4zRowQECOrieCoh/ujUzBRMB0GA1Ud
DgQWBBR4c/3SxHMhhYGBEE0oJA1CPHxgBjAfBgNVHSMEGDAWgBR4c/3SxHMhhYGB
EE0oJA1CPHxgBjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDI
wLocJPlHX3huxVS71yjk8c8Nd8lAtHvzTikWxzfIMgIgRPSxZeydIgCEPkkFjXxK
Q7S+fMEszx6CUosSc30aurc=
-----END CERTIFICATE-----
";

static CERTIFICATE_DER: LazyLock<Vec<u8>> = LazyLock::new(|| {
    CertificateDer::from_pem_slice(CERTIFICATE_PEM.as_bytes())
        .expect("the fixture certificate is valid PEM")
        .to_vec()
});

fuzz_target!(|data: &[u8]| {
    let _ = verify_response(
        data,
        &CERTIFICATE_DER,
        &CERTIFICATE_DER,
        SystemTime::now(),
    );
    fuzz_single_response(data, &CERTIFICATE_DER, &CERTIFICATE_DER);
});
