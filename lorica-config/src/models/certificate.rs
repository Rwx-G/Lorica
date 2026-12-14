use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::hostname_pattern::matches_one_label;

/// X.509 certificate + private key used to terminate TLS for one or
/// more routes. `key_pem` is encrypted at rest by the store when an
/// [`EncryptionKey`](crate::EncryptionKey) is configured. `is_acme` /
/// `acme_*` fields drive the ACME renewal loop, `adcs_*` the AD CS one;
/// [`Certificate::source`] says which applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    /// Stable UUID; primary key of the `certificates` table.
    pub id: String,
    /// Primary CN / SAN DNS name the cert binds to.
    pub domain: String,
    /// Additional Subject Alternative Names present in the cert.
    pub san_domains: Vec<String>,
    /// SHA-256 fingerprint of the leaf certificate, hex-encoded.
    pub fingerprint: String,
    /// PEM-encoded leaf + chain.
    pub cert_pem: String,
    /// PEM-encoded private key (AES-GCM encrypted at rest when a key
    /// is configured).
    pub key_pem: String,
    /// Issuer subject DN.
    pub issuer: String,
    /// Not-before validity timestamp from the X.509 body.
    pub not_before: DateTime<Utc>,
    /// Not-after validity timestamp from the X.509 body.
    pub not_after: DateTime<Utc>,
    /// Whether the cert was issued by Lorica's ACME flow.
    pub is_acme: bool,
    /// Whether the renewal loop may renew this cert without operator
    /// confirmation. Despite the name it governs both automated
    /// sources, ACME and AD CS (Epic 13 PRD D14); [`Certificate::source`]
    /// says which one it applies to, and it means nothing for a manual
    /// certificate.
    pub acme_auto_renew: bool,
    /// Insert timestamp.
    pub created_at: DateTime<Utc>,
    /// ACME provisioning method: "http01", "dns01-ovh", "dns01-cloudflare",
    /// "dns01-route53", "dns01-aliyun", "dns01-manual". None for non-ACME
    /// certificates.
    #[serde(default)]
    pub acme_method: Option<String>,
    /// Reference to a global DNS provider (dns_providers.id).
    #[serde(default)]
    pub acme_dns_provider_id: Option<String>,
    /// The AD CS authority this certificate is issued and renewed by
    /// (`adcs_authority.id`); `None` for every other source. Plain
    /// nullable TEXT with no foreign key, like `acme_dns_provider_id`:
    /// followers hold these certificates without the authority row
    /// (PRD D13, D14).
    #[serde(default)]
    pub adcs_authority_id: Option<String>,
    /// The template common name the certificate was requested with;
    /// renewal reuses it.
    #[serde(default)]
    pub adcs_template: Option<String>,
    /// The template OID observed in the issued certificate.
    #[serde(default)]
    pub adcs_template_oid: Option<String>,
    /// The request identifier the authority assigned.
    #[serde(default)]
    pub adcs_request_id: Option<String>,
    /// The contact address of the ACME account an issuance orders with,
    /// as the operator gave it; `None` for no contact and for every
    /// other source. Kept because every order creates a fresh account:
    /// without it a renewal ordered with no contact, and the CA had no
    /// one to write to about the certificate.
    #[serde(default)]
    pub acme_contact_email: Option<String>,
    /// The PEM of the certificate that issued the leaf, when the served
    /// bundle `cert_pem` does not carry it: a root that signs leaves
    /// directly, which a server never sends. Never served; read to
    /// build OCSP requests, on every node that holds the certificate.
    /// `None` when the bundle carries the issuer, or none is known.
    ///
    /// Exactly one certificate, never a chain, and one that signed the
    /// leaf: what issuance, adoption and the issuer backfill store, and
    /// the only shape a configuration import accepts
    /// (`lorica_api::cert_metadata`).
    #[serde(default)]
    pub issuer_cert_pem: Option<String>,
}

/// Where a certificate comes from and what renews it (PRD D14).
///
/// Derived by [`Certificate::source`], never stored: a stored source
/// beside `is_acme` would be two truths that can disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateSource {
    /// Issued and renewed by Lorica's ACME flow.
    Acme,
    /// Issued and renewed through the AD CS authority.
    Adcs,
    /// Uploaded or generated; nothing renews it.
    Manual,
}

impl CertificateSource {
    /// Every source, in declaration order.
    pub const ALL: [CertificateSource; 3] = [Self::Acme, Self::Adcs, Self::Manual];

    /// The serialised spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::Adcs => "adcs",
            Self::Manual => "manual",
        }
    }

    /// The source in words, as the dashboard shows it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Acme => "ACME",
            Self::Adcs => "AD CS",
            Self::Manual => "Manual",
        }
    }
}

/// What a certificate's last renewal attempt came to.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::EnumIter,
    strum::EnumString,
    strum::IntoStaticStr,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RenewalOutcome {
    /// A new leaf was stored on the certificate's row.
    Renewed,
    /// No new leaf; the current certificate stays in service.
    Failed,
    /// The AD CS authority holds the request for a certificate manager;
    /// nothing was stored and the current certificate stays in service.
    Pending,
}

impl RenewalOutcome {
    /// The stored and serialised spelling.
    pub fn as_str(&self) -> &'static str {
        self.into()
    }
}

/// The last renewal attempt of one certificate, as the node that renews
/// it recorded it: the background loop and the manual renew paths, ACME
/// and AD CS. Kept by that node only (`certificate_renewals`), never
/// replicated: the row is written on every attempt, and only the node
/// that issues can act on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRenewal {
    /// The certificate the attempt was for.
    pub certificate_id: String,
    /// When the attempt ended.
    pub attempted_at: DateTime<Utc>,
    /// What it came to.
    pub outcome: RenewalOutcome,
    /// For a failure, the closed word of what failed: the step the
    /// renew endpoint names in `error.step`, or `rate_limited`,
    /// `configuration` or `internal`. `None` otherwise.
    pub error_class: Option<String>,
}

impl Certificate {
    /// The derived source: ACME when `is_acme`, AD CS when
    /// `adcs_authority_id` is set, manual otherwise. `is_acme` wins
    /// because the ACME loop selects on it alone, so a row carrying
    /// both is renewed as ACME whatever this says.
    ///
    /// ```
    /// use lorica_config::models::{Certificate, CertificateSource};
    /// # fn demo(cert: &Certificate) {
    /// if cert.source() == CertificateSource::Adcs {
    ///     assert!(cert.adcs_authority_id.is_some());
    /// }
    /// # }
    /// ```
    pub fn source(&self) -> CertificateSource {
        if self.is_acme {
            CertificateSource::Acme
        } else if self.adcs_authority_id.is_some() {
            CertificateSource::Adcs
        } else {
            CertificateSource::Manual
        }
    }
}

/// How closely a certificate name matched a hostname. Ordered so that
/// `max_by_key` prefers an exact name over a wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CoverageKind {
    Wildcard,
    Exact,
}

/// The best way one certificate covers `hostname`, or `None` when
/// neither its `domain` nor any `san_domains` entry does.
fn coverage(cert: &Certificate, hostname: &str) -> Option<CoverageKind> {
    std::iter::once(cert.domain.as_str())
        .chain(cert.san_domains.iter().map(String::as_str))
        .filter(|name| matches_one_label(name, hostname))
        .map(|name| {
            if name.starts_with("*.") {
                CoverageKind::Wildcard
            } else {
                CoverageKind::Exact
            }
        })
        .max()
}

/// Pick the certificate that covers `hostname` (Story 10.4 AC #4).
///
/// A certificate covers the hostname when its `domain` or one of its
/// `san_domains` matches under [`matches_one_label`]: an exact name,
/// or a wildcard standing for exactly one label, so `*.example.com`
/// covers `a.example.com` and not `a.b.example.com`. Among the
/// candidates an exact name beats a wildcard, then the latest
/// `not_after` wins, then the lowest `id` so two nodes holding the
/// same rows pick the same certificate.
///
/// An expired certificate still resolves. Expiry is the renewal path's
/// business: the certificate row is the binding an environment asks
/// for, and the ACME loop replaces its body in place. Refusing here
/// would strand every environment the moment a certificate lapsed,
/// which is exactly when a renewal is already under way, and a valid
/// certificate for the same name wins anyway through `not_after`.
///
/// ```
/// use lorica_config::models::{resolve_certificate_for_hostname, Certificate};
/// # fn demo(certs: &[Certificate]) {
/// let picked = resolve_certificate_for_hostname(certs, "pr-42.review.example.com");
/// assert!(picked.map_or(true, |c| !c.id.is_empty()));
/// # }
/// ```
pub fn resolve_certificate_for_hostname<'a>(
    certs: &'a [Certificate],
    hostname: &str,
) -> Option<&'a Certificate> {
    certs
        .iter()
        .filter_map(|cert| coverage(cert, hostname).map(|kind| (kind, cert)))
        .max_by(|(kind_a, a), (kind_b, b)| {
            kind_a
                .cmp(kind_b)
                .then(a.not_after.cmp(&b.not_after))
                // Reversed: among equals the LOWEST id wins, and
                // `max_by` keeps the greatest.
                .then_with(|| b.id.cmp(&a.id))
        })
        .map(|(_, cert)| cert)
}

/// The single-label wildcard pattern an operator could provision to
/// cover `hostname`, for the `no_certificate_covers_hostname` message.
///
/// `pr-42.review.example.com` yields `*.review.example.com`. A name
/// with fewer than three labels yields nothing: `*.com` is not a
/// certificate a public CA issues, so suggesting it would send the
/// operator down a path that ends in a refusal. An IP address yields
/// nothing either: a wildcard is a DNS pattern and never covers one,
/// which only an `iPAddress` SAN does.
///
/// ```
/// use lorica_config::models::wildcard_patterns_an_operator_could_provision;
/// assert_eq!(
///     wildcard_patterns_an_operator_could_provision("pr-42.review.example.com"),
///     vec!["*.review.example.com".to_string()]
/// );
/// assert!(wildcard_patterns_an_operator_could_provision("example.com").is_empty());
/// assert!(wildcard_patterns_an_operator_could_provision("192.0.2.10").is_empty());
/// assert!(wildcard_patterns_an_operator_could_provision("010.0.2.10").is_empty());
/// ```
pub fn wildcard_patterns_an_operator_could_provision(hostname: &str) -> Vec<String> {
    let name = crate::route_selection::canonical_hostname(hostname.trim());
    if crate::host_shape::names_an_address(&name) {
        return Vec::new();
    }
    let Some((_, parent)) = name.split_once('.') else {
        return Vec::new();
    };
    if parent.split('.').filter(|label| !label.is_empty()).count() < 2 {
        return Vec::new();
    }
    vec![format!("*.{parent}")]
}

/// A global DNS provider with encrypted credentials.
///
/// Instead of storing DNS credentials on each certificate, providers are
/// configured once and referenced by ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProvider {
    /// Stable UUID; primary key of the `dns_providers` table.
    pub id: String,
    /// User-friendly name (e.g. "OVH rwx-g.fr").
    pub name: String,
    /// Provider type: "ovh", "cloudflare", "route53", "aliyun".
    pub provider_type: String,
    /// Encrypted JSON with provider credentials.
    pub config: String,
    /// Insert timestamp.
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("test setup: valid timestamp")
            .with_timezone(&Utc)
    }

    fn cert(id: &str, domain: &str, sans: &[&str], not_after: &str) -> Certificate {
        Certificate {
            id: id.to_string(),
            domain: domain.to_string(),
            san_domains: sans.iter().map(|s| (*s).to_string()).collect(),
            fingerprint: format!("fp-{id}"),
            cert_pem: String::new(),
            key_pem: String::new(),
            issuer: "test".to_string(),
            not_before: at("2026-01-01T00:00:00Z"),
            not_after: at(not_after),
            is_acme: false,
            acme_auto_renew: false,
            created_at: at("2026-01-01T00:00:00Z"),
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        }
    }

    #[test]
    fn the_source_is_derived_from_is_acme_then_the_authority_reference() {
        let manual = cert("m", "a.example.com", &[], "2027-01-01T00:00:00Z");
        assert_eq!(manual.source(), CertificateSource::Manual);

        let mut adcs = manual.clone();
        adcs.adcs_authority_id = Some("adcs-1".to_string());
        assert_eq!(adcs.source(), CertificateSource::Adcs);

        let mut acme = manual.clone();
        acme.is_acme = true;
        assert_eq!(acme.source(), CertificateSource::Acme);

        // The ACME loop selects on `is_acme` alone, so that is what a
        // row carrying both is.
        let mut both = adcs.clone();
        both.is_acme = true;
        assert_eq!(both.source(), CertificateSource::Acme);

        // The template fields alone do not make a certificate AD CS:
        // reverting to manual clears the authority reference only.
        let mut reverted = adcs;
        reverted.adcs_authority_id = None;
        reverted.adcs_template = Some("LoricaWebServer".to_string());
        assert_eq!(reverted.source(), CertificateSource::Manual);
    }

    /// The position of `source` in [`CertificateSource::ALL`]: the
    /// match is exhaustive, so a new variant does not compile until it
    /// has one, and the test below fails until `ALL` holds it there.
    fn declared_position(source: CertificateSource) -> usize {
        match source {
            CertificateSource::Acme => 0,
            CertificateSource::Adcs => 1,
            CertificateSource::Manual => 2,
        }
    }

    #[test]
    fn the_source_serialises_as_its_spelling_and_all_holds_every_variant() {
        for (index, source) in CertificateSource::ALL.into_iter().enumerate() {
            assert_eq!(declared_position(source), index, "{source:?}");
            assert_eq!(
                serde_json::to_string(&source).expect("test setup: serialise"),
                format!("\"{}\"", source.as_str())
            );
            assert!(!source.label().is_empty());
        }
        assert_eq!(CertificateSource::Adcs.as_str(), "adcs");
    }

    fn picked_id(certs: &[Certificate], hostname: &str) -> Option<String> {
        resolve_certificate_for_hostname(certs, hostname).map(|c| c.id.clone())
    }

    #[test]
    fn an_exact_name_beats_a_wildcard_whatever_the_expiry() {
        let certs = vec![
            cert("wild", "*.review.example.com", &[], "2027-12-31T00:00:00Z"),
            cert(
                "exact",
                "pr-42.review.example.com",
                &[],
                "2026-06-01T00:00:00Z",
            ),
        ];
        assert_eq!(
            picked_id(&certs, "pr-42.review.example.com").as_deref(),
            Some("exact")
        );
    }

    #[test]
    fn the_latest_not_after_wins_among_equals() {
        let certs = vec![
            cert("older", "*.review.example.com", &[], "2026-06-01T00:00:00Z"),
            cert("newer", "*.review.example.com", &[], "2026-09-01T00:00:00Z"),
        ];
        assert_eq!(
            picked_id(&certs, "pr-42.review.example.com").as_deref(),
            Some("newer")
        );
    }

    #[test]
    fn a_san_entry_covers_as_well_as_the_primary_domain() {
        let certs = vec![cert(
            "san",
            "example.com",
            &["*.review.example.com"],
            "2026-06-01T00:00:00Z",
        )];
        assert_eq!(
            picked_id(&certs, "pr-42.review.example.com").as_deref(),
            Some("san")
        );
    }

    #[test]
    fn a_wildcard_does_not_cover_a_deeper_subdomain() {
        let certs = vec![cert("wild", "*.example.com", &[], "2027-01-01T00:00:00Z")];
        assert_eq!(picked_id(&certs, "a.b.example.com"), None);
        assert_eq!(picked_id(&certs, "a.example.com").as_deref(), Some("wild"));
    }

    #[test]
    fn an_expired_certificate_still_resolves() {
        // Expiry is the renewal path's business: the binding is the
        // row, and the ACME loop replaces its body in place. A valid
        // sibling would win through `not_after`; alone, the expired
        // one is still the certificate this hostname is bound to.
        let certs = vec![cert(
            "expired",
            "*.review.example.com",
            &[],
            "2020-01-01T00:00:00Z",
        )];
        assert_eq!(
            picked_id(&certs, "pr-42.review.example.com").as_deref(),
            Some("expired")
        );
    }

    #[test]
    fn a_tie_breaks_on_the_lowest_id_so_every_node_agrees() {
        let certs = vec![
            cert("b", "*.review.example.com", &[], "2026-06-01T00:00:00Z"),
            cert("a", "*.review.example.com", &[], "2026-06-01T00:00:00Z"),
        ];
        assert_eq!(
            picked_id(&certs, "pr-42.review.example.com").as_deref(),
            Some("a")
        );
    }

    #[test]
    fn no_covering_certificate_is_none() {
        let certs = vec![cert(
            "other",
            "*.prod.example.com",
            &[],
            "2027-01-01T00:00:00Z",
        )];
        assert_eq!(picked_id(&certs, "pr-42.review.example.com"), None);
        assert_eq!(picked_id(&[], "pr-42.review.example.com"), None);
    }

    #[test]
    fn the_suggested_wildcard_is_the_single_label_parent() {
        assert_eq!(
            wildcard_patterns_an_operator_could_provision("pr-42.review.example.com"),
            vec!["*.review.example.com".to_string()]
        );
        assert_eq!(
            wildcard_patterns_an_operator_could_provision("PR-42.Review.Example.COM."),
            vec!["*.review.example.com".to_string()]
        );
        // `*.com` is not a certificate anyone issues.
        assert!(wildcard_patterns_an_operator_could_provision("example.com").is_empty());
        assert!(wildcard_patterns_an_operator_could_provision("localhost").is_empty());
    }

    #[test]
    fn an_ip_hostname_gets_no_wildcard_suggestion() {
        for hostname in [
            "192.0.2.10",
            "192.0.2.10.",
            " 10.0.0.10 ",
            "[2001:db8::1]",
            "[::ffff:192.0.2.10]",
            "2001:db8::1",
        ] {
            assert!(
                wildcard_patterns_an_operator_could_provision(hostname).is_empty(),
                "{hostname}"
            );
        }
        assert_eq!(
            wildcard_patterns_an_operator_could_provision("host.10.0.example.org"),
            vec!["*.10.0.example.org".to_string()],
            "digits in a DNS name are not an address"
        );
    }
}
