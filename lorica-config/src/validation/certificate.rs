//! The rule a certificate's `domain` is held to, by the certificate
//! upload, replacement and self-signed handlers and by the TOML import.
//!
//! The domain names the certificate in the views and, when the export
//! zone is on, names its directory on disk, whose owner the export ACL
//! picks by the same string. A domain outside the hostname charset used
//! to be stored as written, and the exporter stripped the characters it
//! could not write: `victim.example!` was exported into `victim.example/`
//! under the ACL that matched `victim.example!`. Rows stored before this
//! rule keep their domain; the exporter refuses the ones it cannot name
//! a directory after (`crate::models::Certificate` carries no check).

use crate::route_selection::{
    is_ip_literal, validate_hostname_syntax, HostnameShape, ROUTE_HOSTNAME_SHAPE,
};

/// The shape of a certificate's `domain`: a DNS name, a leading `*.`
/// wildcard, a dotted IPv4 address or a bracketed IPv6 literal, as a
/// route's primary hostname takes them, without the catch-all, which no
/// certificate names. A bare IPv6 address is also accepted, the
/// spelling an IP certificate's own SAN carries (see
/// [`validate_certificate_domain`]).
pub const CERTIFICATE_DOMAIN_SHAPE: HostnameShape<'static> = HostnameShape {
    allow_catch_all: false,
    field_label: "domain",
    ..ROUTE_HOSTNAME_SHAPE
};

/// Validate a certificate's `domain` against [`CERTIFICATE_DOMAIN_SHAPE`],
/// or as an IP address in any spelling [`is_ip_literal`] reads as one.
/// Returns the value trimmed.
///
/// # Errors
///
/// The operator-facing reason, starting with `domain`.
///
/// ```
/// use lorica_config::validation::certificate::validate_certificate_domain;
/// assert!(validate_certificate_domain("grafana.example.com").is_ok());
/// assert!(validate_certificate_domain("*.example.com").is_ok());
/// assert!(validate_certificate_domain("2001:db8::1").is_ok());
/// assert!(validate_certificate_domain("victim.example!").is_err());
/// ```
pub fn validate_certificate_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if is_ip_literal(trimmed) {
        return Ok(trimmed.to_string());
    }
    validate_hostname_syntax(trimmed, CERTIFICATE_DOMAIN_SHAPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_a_certificate_carries_are_accepted() {
        for domain in [
            "example.com",
            "grafana.mibu.fr",
            "*.prod.example.com",
            "192.0.2.10",
            "[2001:db8::1]",
            "2001:db8::1",
            "  padded.example.com ",
        ] {
            assert_eq!(
                validate_certificate_domain(domain).as_deref(),
                Ok(domain.trim()),
                "{domain}"
            );
        }
    }

    #[test]
    fn a_name_outside_the_hostname_charset_is_refused() {
        for domain in [
            "",
            "_",
            "victim.example!",
            "../etc",
            "a/b.example.com",
            "under_score.example.com",
            ".example.com",
            "example.com.",
            "https://example.com",
            "*",
            "*.0.2.10",
        ] {
            let refused = validate_certificate_domain(domain).expect_err(domain);
            assert!(refused.starts_with("domain"), "{domain}: {refused}");
        }
    }
}
