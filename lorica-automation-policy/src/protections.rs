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

//! What the config tier may not touch, and what it may only
//! strengthen, as data (Story 11.2, maintainer decision of 2026-09-30,
//! "safe direction only").
//!
//! The rules are declared here; the weighing is not. Whether a patched
//! route is weaker than the stored one is a function of the stored row's
//! types, which live in `lorica-config`, so `lorica-api` pairs each rule
//! below with its predicate (`ROUTE_PROTECTIONS` and
//! `BACKEND_PROTECTIONS` in `automation/protections.rs`) and a test there
//! holds the pairing to these lists, in order, one predicate per rule.

/// One access-control or trust control of a stored row that an
/// automation token may move only toward stronger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionRule {
    /// The fields the rule weighs, as the request bodies spell them.
    pub fields: &'static [&'static str],
    /// The safe direction, in the words a refusal and the docs use.
    pub rule: &'static str,
    /// Why the other direction is the dashboard's and not a token's.
    pub why: &'static str,
}

/// The route controls, one constant each so the plane can pair each
/// with its predicate by name rather than by position.
pub mod route {
    use super::ProtectionRule;

    /// The Basic-auth credential in force.
    pub const BASIC_AUTH: ProtectionRule = ProtectionRule {
        fields: &["basic_auth_username"],
        rule: "the Basic-auth credential in force is neither cleared nor changed",
        why: "clearing the username switches the route's Basic auth off, and renaming it \
              changes a credential whose password a token never sees",
    };

    /// The external authentication gate.
    pub const FORWARD_AUTH: ProtectionRule = ProtectionRule {
        fields: &["forward_auth"],
        rule: "kept as the dashboard set it; a token sends none, so no token's route takes \
               requests from a route carrying one",
        why: "it is the route's external authentication gate, and a route without it serves the \
              gated host to anyone",
    };

    /// The client-certificate requirement.
    pub const MTLS: ProtectionRule = ProtectionRule {
        fields: &["mtls"],
        rule: "kept as the dashboard set it; a token sends none, so no token's route takes \
               requests from a route carrying one",
        why: "it is the route's client-certificate requirement, and a route without it serves \
              the gated host to any client",
    };

    /// The source-address allowlist.
    pub const IP_ALLOWLIST: ProtectionRule = ProtectionRule {
        fields: &["ip_allowlist"],
        rule: "added, or narrowed so every entry sits inside one already there; never removed \
               or widened",
        why: "an empty allowlist admits every address",
    };

    /// The source-address denylist.
    pub const IP_DENYLIST: ProtectionRule = ProtectionRule {
        fields: &["ip_denylist"],
        rule: "extended, every entry already there staying covered; never shortened",
        why: "an entry removed admits the addresses it refused",
    };

    /// The country filter.
    pub const GEOIP: ProtectionRule = ProtectionRule {
        fields: &["geoip"],
        rule: "added, or tightened in the same mode (fewer countries allowed, more denied); \
               never removed or switched to the other mode",
        why: "the country filter decides who reaches the route at all",
    };

    /// The bot challenge.
    pub const BOT_PROTECTION: ProtectionRule = ProtectionRule {
        fields: &["bot_protection", "bot_protection_disable"],
        rule: "added where none is set; never changed or removed once set",
        why: "its bypass lists and its mode decide which clients skip the challenge, and no \
              ordering of them is safe to move automatically",
    };

    /// The WAF switch.
    pub const WAF_ENABLED: ProtectionRule = ProtectionRule {
        fields: &["waf_enabled"],
        rule: "switched on, never off",
        why: "the WAF is the route's request filter",
    };

    /// The WAF mode.
    pub const WAF_MODE: ProtectionRule = ProtectionRule {
        fields: &["waf_mode"],
        rule: "moved to blocking, never back to detection",
        why: "detection lets every request the WAF flags through",
    };

    /// The token bucket.
    pub const RATE_LIMIT: ProtectionRule = ProtectionRule {
        fields: &["rate_limit", "rate_limit_rps", "rate_limit_burst"],
        rule: "the bucket the proxy enforces, `rate_limit` when set and the legacy pair \
               otherwise, is added, or tightened with its capacity and refill never raised and \
               its scope unchanged; never removed",
        why: "the token bucket is the route's defence against a flood, and the structured \
              bucket replaces the legacy one outright, so the two are weighed as the one the \
              proxy builds",
    };

    /// The automatic-ban threshold.
    pub const AUTO_BAN_THRESHOLD: ProtectionRule = ProtectionRule {
        fields: &["auto_ban_threshold"],
        rule: "added, or lowered; never raised or cleared",
        why: "the threshold is how many blocks earn an automatic ban, and cleared it bans no one",
    };

    /// Path matching with case folded.
    pub const CASE_INSENSITIVE_PATHS: ProtectionRule = ProtectionRule {
        fields: &["case_insensitive_paths"],
        rule: "switched on, never off",
        why: "on, the prefix and path rules hold every spelling of a path a case-insensitive \
              backend serves as one, and off, a spelling in another case reaches that backend \
              past the route or the rule that guards the path",
    };
}

/// The backend controls, one constant each for the same reason as
/// [`route`]'s.
pub mod backend {
    use super::ProtectionRule;

    /// Upstream certificate verification.
    pub const TLS_SKIP_VERIFY: ProtectionRule = ProtectionRule {
        fields: &["tls_skip_verify"],
        rule: "switched off, never on",
        why: "on, the upstream leg accepts any certificate, so anyone on the path reads and \
              rewrites it",
    };

    /// Upstream TLS.
    pub const TLS_UPSTREAM: ProtectionRule = ProtectionRule {
        fields: &["tls_upstream"],
        rule: "switched on, never off",
        why: "off, the upstream leg is plain text",
    };

    /// The name the upstream certificate is verified against.
    pub const TLS_SNI: ProtectionRule = ProtectionRule {
        fields: &["tls_sni"],
        rule: "left unchanged while the upstream certificate is verified",
        why: "it is the name the upstream certificate is verified against, so changing it with \
              the address inside the grant hands the leg to whoever holds a certificate for the \
              new name",
    };

    /// The bytes a custom health check sends (Story 12.7, D-7; D9 of
    /// the Epic 12 PRD).
    ///
    /// Not one of [`super::BACKEND_PROTECTION_RULES`]: it does not move
    /// toward stronger, it names a value a token may not author. Moving
    /// a backend away from a custom check is allowed, since a health
    /// check is not an access control and switching checks off is
    /// already a token's right. `lorica-api` enforces it in the backend
    /// write guard through `HealthCheck::carries_raw_payload`, and
    /// `lorica-mcp` withholds the payload's keys from the tool schema.
    pub const HEALTH_CHECK_PAYLOAD: ProtectionRule = ProtectionRule {
        fields: &["health_check"],
        rule: "any check whose bytes ship with the release, a named template included, is set \
               freely, and a stored custom send/expect check may be kept exactly as it is, on \
               the address and check port it was written for, or replaced; a custom send/expect \
               check is never created, changed or moved to another address or check port",
        why: "a custom check makes the node send bytes an operator chose to the backend's \
              address on every probe, so it is written in the dashboard, while a template's \
              bytes are the release's",
    };
}

/// Every route control an automation token may only strengthen, in the
/// order a refusal weighs them.
///
/// A field [`WITHHELD_ROUTE_FIELDS`] refuses from every token may carry
/// a rule here too (`forward_auth`, `mtls`): the body refusal keeps it
/// from moving in place, and the rule is what weighs it against a route,
/// or the record of a deleted one, that a token's route would take
/// requests from. Without it, a route gated only by one of them was
/// weighed as carrying nothing.
///
/// A route create is weighed against the route that serves its host
/// today, when one does (a wildcard or the catch-all the new exact name
/// would take the host from), and against nothing otherwise: each of
/// these is at its weakest on the row the management create stores
/// when the body names none of them. What is NOT here,
/// and why, is recorded next to the rule in `docs/mcp.md`: the capacity
/// limits (they price a request, they do not decide whether it is
/// admitted), the browser-facing hardening (`force_https`,
/// `security_headers`, the CORS lists and `response_headers`, which
/// shape how a browser treats an answer the route already admits), the
/// AI-crawler policy (a content policy toward clients that declare
/// themselves, which a hostile client does not), and the routing fields
/// (where a request goes, bounded by the hostname and CIDR grants).
pub const ROUTE_PROTECTION_RULES: &[ProtectionRule] = &[
    route::BASIC_AUTH,
    route::FORWARD_AUTH,
    route::MTLS,
    route::IP_ALLOWLIST,
    route::IP_DENYLIST,
    route::GEOIP,
    route::BOT_PROTECTION,
    route::WAF_ENABLED,
    route::WAF_MODE,
    route::RATE_LIMIT,
    route::AUTO_BAN_THRESHOLD,
    route::CASE_INSENSITIVE_PATHS,
];

/// Every backend control an automation token may only strengthen.
///
/// A create is weighed against the backend the management create
/// stores when the body names none of these, which is plain HTTP,
/// verified whenever TLS is turned on: so a create may not ask for an
/// unverified upstream either.
pub const BACKEND_PROTECTION_RULES: &[ProtectionRule] = &[
    backend::TLS_SKIP_VERIFY,
    backend::TLS_UPSTREAM,
    backend::TLS_SNI,
];

/// The route fields a token may not send at all, whatever the value, a
/// clearing one included, each with the reason the refusal gives.
///
/// None is the tier's in either direction: each is set in the
/// dashboard, by a human, and the config tier's tools offer none of
/// them. The plane refuses them from any automation token, whether it
/// calls a tool or the path.
pub const WITHHELD_ROUTE_FIELDS: &[(&str, &str)] = &[
    (
        "basic_auth_password",
        "it is the route's Basic-auth credential, which a model would be choosing or relaying \
         in the clear, and clearing it switches the route's Basic auth off",
    ),
    (
        "forward_auth",
        "its address is a URL allowed_backend_cidrs cannot weigh, and the proxy forwards every \
         downstream Cookie and Authorization header to it",
    ),
    (
        "mirror",
        "it ships a copy of every request to a second set of backends",
    ),
    (
        "mtls",
        "it is the route's client-authentication trust anchor, the CA whose client certificates \
         the route accepts",
    ),
    (
        "proxy_headers",
        "a static header map to the upstream is where a credential would go",
    ),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn no_field_is_weighed_twice_or_left_without_words() {
        // A field under two rules would be refused for whichever runs
        // first, so each field has one rule. A withheld field may have
        // one: it is weighed against what a token's route takes requests
        // from, never moved in place.
        let withheld: BTreeSet<&str> = WITHHELD_ROUTE_FIELDS.iter().map(|(f, _)| *f).collect();
        assert_eq!(withheld.len(), WITHHELD_ROUTE_FIELDS.len());
        for rules in [ROUTE_PROTECTION_RULES, BACKEND_PROTECTION_RULES] {
            assert!(!rules.is_empty());
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for rule in rules {
                assert!(!rule.fields.is_empty());
                assert!(!rule.rule.trim().is_empty() && !rule.why.trim().is_empty());
                for field in rule.fields {
                    assert!(seen.insert(field), "{field} is weighed twice");
                }
            }
        }
        for (field, why) in WITHHELD_ROUTE_FIELDS {
            assert!(!why.trim().is_empty(), "{field}");
        }
    }

    #[test]
    fn the_payload_rule_has_words_and_weighs_a_field_no_backend_rule_weighs() {
        let payload = backend::HEALTH_CHECK_PAYLOAD;
        assert!(!payload.fields.is_empty());
        assert!(!payload.rule.trim().is_empty() && !payload.why.trim().is_empty());
        for field in payload.fields {
            assert!(
                BACKEND_PROTECTION_RULES
                    .iter()
                    .all(|rule| !rule.fields.contains(field)),
                "{field} is weighed by a protection rule too"
            );
        }
    }
}
