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

//! The named TCP health-check templates (Story 12.7, D-4), and the UDP
//! ones beside them (Story 12.14).
//!
//! # Why protocol bytes live in a policy crate
//!
//! A custom send/expect check makes Lorica send operator-chosen bytes
//! to an address, so it is written from the management plane only
//! (PRD D9). An automation token and the MCP config tier may instead
//! name a template, and the set of templates is therefore the
//! allowlist of bytes a token can cause Lorica to send: policy, in the
//! sense [`crate::settings::SETTINGS_ALLOWLIST`] is policy for the
//! admin tier. `lorica-mcp`, which cannot reach `lorica-config`, needs
//! the names to render its tool schema, and this crate is what both
//! can read.
//!
//! The catalogue is `&'static` data, so the crate stays `serde`-only.
//! A template is a release decision, not a stored row: a backend stores
//! the template's name, and a template corrected in a later release
//! reaches every backend that names it.

use std::borrow::Cow;
use std::ops::Range;

use serde::{Deserialize, Serialize};

/// Where an expected answer must appear in the bytes a probe reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchAnchor {
    /// The bytes read start with the expected bytes.
    Prefix,
    /// The expected bytes occur anywhere in the bytes read.
    Contains,
}

/// One answer a template accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateExpectation {
    /// Where the bytes must appear.
    pub anchor: MatchAnchor,
    /// The bytes, matched literally.
    pub bytes: &'static [u8],
}

/// The bytes of a template's `send` each probe draws afresh, and every
/// answer must carry back at the same place, as a DNS transaction ID
/// does: an answer to another probe, or a datagram forged by a sender
/// who did not see the query, matches none of the alternatives. The
/// catalogue holds zeros there, a placeholder no probe sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeNonce {
    /// Where the nonce starts, in `send` and in every expected answer.
    pub offset: usize,
    /// How many bytes it takes.
    pub len: usize,
}

impl ProbeNonce {
    /// The bytes the nonce covers.
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.len
    }
}

/// What one probe of a template sends and accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateProbe {
    /// What the probe sends once connected, if anything.
    pub send: Option<Cow<'static, [u8]>>,
    /// The answers that make the probe healthy, any one of them.
    pub expect: Vec<(MatchAnchor, Cow<'static, [u8]>)>,
}

/// A named send/expect exchange shipped with the release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckTemplate {
    /// The name a backend's `tcp_template` or `udp_template` check
    /// stores, unique within its catalogue.
    pub name: &'static str,
    /// One line for an operator choosing a template.
    pub summary: &'static str,
    /// What the probe sends once connected, if anything. Always
    /// something for a UDP template: a UDP probe that sends nothing
    /// can never be answered.
    pub send: Option<&'static [u8]>,
    /// The answers that make the probe healthy, any one of them.
    pub expect: &'static [TemplateExpectation],
    /// The port its protocol is served on by convention. The dashboard
    /// suggests a UDP template for a backend of a UDP stream listening
    /// on it; every UDP template carries one, unique in its catalogue
    /// (a test holds both). `None` on the TCP templates, which nothing
    /// suggests.
    pub well_known_port: Option<u16>,
    /// The bytes each probe draws afresh, `None` when it sends the same
    /// bytes every time.
    pub nonce: Option<ProbeNonce>,
}

impl CheckTemplate {
    /// The bytes one probe sends and accepts: the catalogue's, with a
    /// nonce `fill` writes over the template's [`ProbeNonce`] in `send`
    /// and in every expected answer. The catalogue's bytes, borrowed,
    /// for a template without one, and `fill` is not called.
    pub fn probe(&self, fill: impl FnOnce(&mut [u8])) -> TemplateProbe {
        let borrowed = || TemplateProbe {
            send: self.send.map(Cow::Borrowed),
            expect: self
                .expect
                .iter()
                .map(|expectation| (expectation.anchor, Cow::Borrowed(expectation.bytes)))
                .collect(),
        };
        let Some(nonce) = self.nonce else {
            return borrowed();
        };
        let mut drawn = vec![0_u8; nonce.len];
        fill(&mut drawn);
        let with_nonce = |bytes: &'static [u8]| -> Cow<'static, [u8]> {
            let mut bytes = bytes.to_vec();
            if let Some(slot) = bytes.get_mut(nonce.range()) {
                slot.copy_from_slice(&drawn);
            }
            Cow::Owned(bytes)
        };
        TemplateProbe {
            send: self.send.map(with_nonce),
            expect: self
                .expect
                .iter()
                .map(|expectation| (expectation.anchor, with_nonce(expectation.bytes)))
                .collect(),
        }
    }
}

/// Every template a `tcp_template` check may name.
pub const TCP_CHECK_TEMPLATES: &[CheckTemplate] = &[
    CheckTemplate {
        name: "redis_ping",
        summary: "Redis: PING answered by +PONG, or by -NOAUTH from a server that requires \
                  authentication (it is up and speaking its protocol)",
        send: Some(b"PING\r\n"),
        expect: &[
            TemplateExpectation {
                anchor: MatchAnchor::Prefix,
                bytes: b"+PONG",
            },
            TemplateExpectation {
                anchor: MatchAnchor::Prefix,
                bytes: b"-NOAUTH",
            },
        ],
        well_known_port: None,
        nonce: None,
    },
    CheckTemplate {
        name: "smtp_banner",
        summary: "SMTP: the server's greeting starts with 220",
        send: None,
        expect: &[TemplateExpectation {
            anchor: MatchAnchor::Prefix,
            bytes: b"220",
        }],
        well_known_port: None,
        nonce: None,
    },
    CheckTemplate {
        name: "postgresql_ssl_request",
        summary: "PostgreSQL: an SSLRequest answered by S (TLS offered) or N (TLS declined)",
        send: Some(&[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]),
        expect: &[
            TemplateExpectation {
                anchor: MatchAnchor::Prefix,
                bytes: b"S",
            },
            TemplateExpectation {
                anchor: MatchAnchor::Prefix,
                bytes: b"N",
            },
        ],
        well_known_port: None,
        nonce: None,
    },
];

/// The template named `name` of `TCP_CHECK_TEMPLATES`, if the release
/// ships one.
pub fn tcp_check_template(name: &str) -> Option<&'static CheckTemplate> {
    TCP_CHECK_TEMPLATES
        .iter()
        .find(|template| template.name == name)
}

/// The transaction ID of the `dns` template's query, which its answer
/// must carry back: the template's [`ProbeNonce`], drawn by each probe.
const DNS_QUERY_ID: ProbeNonce = ProbeNonce { offset: 0, len: 2 };

/// What the catalogue holds where each probe writes its transaction ID.
const DNS_ID_PLACEHOLDER: [u8; DNS_QUERY_ID.len] = [0; DNS_QUERY_ID.len];

/// The `dns` template's query: a header with [`DNS_QUERY_ID`], no flag
/// set (a standard query, recursion not desired, so a recursive
/// resolver answers from what it holds) and one question, then the root
/// name, type NS, class IN. A query every DNS server can answer
/// without resolving anything.
const DNS_ROOT_NS_QUERY: [u8; 17] = [
    DNS_ID_PLACEHOLDER[0],
    DNS_ID_PLACEHOLDER[1],
    0x00,
    0x00, // flags: QR clear, opcode 0, RD clear
    0x00,
    0x01, // QDCOUNT 1
    0x00,
    0x00, // ANCOUNT
    0x00,
    0x00, // NSCOUNT
    0x00,
    0x00, // ARCOUNT
    0x00, // the root name
    0x00,
    0x02, // QTYPE NS
    0x00,
    0x01, // QCLASS IN
];

/// The answers the `dns` template accepts: the probe's transaction ID,
/// written over the placeholder, then a
/// first flags byte with QR set and opcode 0, whatever AA, TC and RD
/// say (`0x80` to `0x87`). The second flags byte, which holds the
/// RCODE, is not read: the check proves the service answers, not that
/// a name resolves. Prefix alternatives, so the matcher parses no DNS.
const DNS_RESPONSE_PREFIXES: &[TemplateExpectation] = &[
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x80],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x81],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x82],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x83],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x84],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x85],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x86],
    },
    TemplateExpectation {
        anchor: MatchAnchor::Prefix,
        bytes: &[DNS_ID_PLACEHOLDER[0], DNS_ID_PLACEHOLDER[1], 0x87],
    },
];

/// Every template a `udp_template` check may name (Story 12.14). Each
/// one sends a datagram; an answer is the first datagram back that
/// matches one of its alternatives. Offered, never applied by default:
/// a backend has no protocol until it is linked, and a DNS check on a
/// syslog backend would take it out of the pool.
pub const UDP_CHECK_TEMPLATES: &[CheckTemplate] = &[CheckTemplate {
    name: "dns",
    summary: "DNS: a query for the root name servers under a transaction ID each probe draws \
              afresh, answered by any DNS response carrying that ID back, whatever its \
              response code (the server answers, whether or not a name resolves)",
    send: Some(&DNS_ROOT_NS_QUERY),
    expect: DNS_RESPONSE_PREFIXES,
    well_known_port: Some(53),
    nonce: Some(DNS_QUERY_ID),
}];

/// The template named `name` of `UDP_CHECK_TEMPLATES`, if the release
/// ships one.
pub fn udp_check_template(name: &str) -> Option<&'static CheckTemplate> {
    UDP_CHECK_TEMPLATES
        .iter()
        .find(|template| template.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both catalogues, each with its lookup.
    #[allow(clippy::type_complexity)] // a test table, named once
    const CATALOGUES: &[(
        &str,
        &[CheckTemplate],
        fn(&str) -> Option<&'static CheckTemplate>,
    )] = &[
        ("tcp", TCP_CHECK_TEMPLATES, tcp_check_template),
        ("udp", UDP_CHECK_TEMPLATES, udp_check_template),
    ];

    fn every_template() -> impl Iterator<Item = &'static CheckTemplate> {
        TCP_CHECK_TEMPLATES.iter().chain(UDP_CHECK_TEMPLATES)
    }

    #[test]
    fn template_names_are_unique_snake_case_words() {
        for (catalogue, templates, _) in CATALOGUES {
            let mut seen = std::collections::HashSet::new();
            for template in *templates {
                assert!(
                    seen.insert(template.name),
                    "{} is listed twice in the {catalogue} catalogue",
                    template.name
                );
            }
        }
        for template in every_template() {
            let mut chars = template.name.chars();
            assert!(
                chars.next().is_some_and(|c| c.is_ascii_lowercase()),
                "{} starts with a lowercase letter",
                template.name
            );
            assert!(
                chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{} is in the snake_case alphabet",
                template.name
            );
        }
    }

    #[test]
    fn every_template_expects_something_and_sends_bytes_when_it_sends() {
        for template in every_template() {
            assert!(!template.expect.is_empty(), "{}", template.name);
            assert!(
                template.expect.iter().all(|e| !e.bytes.is_empty()),
                "{}: an empty alternative matches anything",
                template.name
            );
            assert_ne!(template.send, Some(&[][..]), "{}", template.name);
            assert!(!template.summary.is_empty(), "{}", template.name);
        }
    }

    #[test]
    fn every_udp_template_sends_a_datagram() {
        for template in UDP_CHECK_TEMPLATES {
            assert!(
                template.send.is_some_and(|send| !send.is_empty()),
                "{}",
                template.name
            );
        }
    }

    /// The dashboard suggests a UDP template by the port a stream listens
    /// on, so each one names a port, and no port names two templates.
    #[test]
    fn every_udp_template_names_its_own_well_known_port_and_no_tcp_one_does() {
        let mut seen = std::collections::HashSet::new();
        for template in UDP_CHECK_TEMPLATES {
            let port = template
                .well_known_port
                .unwrap_or_else(|| panic!("{} names no well-known port", template.name));
            assert_ne!(port, 0, "{}", template.name);
            assert!(seen.insert(port), "port {port} names two UDP templates");
        }
        for template in TCP_CHECK_TEMPLATES {
            assert_eq!(template.well_known_port, None, "{}", template.name);
        }
    }

    #[test]
    fn a_template_is_found_by_its_name_and_only_by_it() {
        for (catalogue, templates, lookup) in CATALOGUES {
            for template in *templates {
                assert_eq!(lookup(template.name), Some(template), "{catalogue}");
            }
            assert_eq!(lookup("no_such_template"), None, "{catalogue}");
        }
        for template in UDP_CHECK_TEMPLATES {
            assert_eq!(
                tcp_check_template(template.name),
                None,
                "a UDP template is not a TCP one"
            );
        }
    }

    /// Whether `answer` is one `probe` accepts.
    fn accepts(probe: &TemplateProbe, answer: &[u8]) -> bool {
        probe.expect.iter().any(|(anchor, bytes)| match anchor {
            MatchAnchor::Prefix => answer.starts_with(bytes),
            MatchAnchor::Contains => answer.windows(bytes.len()).any(|w| w == &bytes[..]),
        })
    }

    /// The DNS query is the 17 bytes RFC 1035 lays out for one question
    /// on the root name, its transaction ID is the template's nonce, and
    /// its answers are read from the same rule rather than listed again:
    /// a first flags byte is accepted exactly when QR is set and the
    /// opcode is 0, under the ID this probe drew and no other.
    #[test]
    fn the_dns_template_queries_the_root_and_accepts_every_standard_response() {
        let dns = udp_check_template("dns").expect("the release ships a DNS template");
        assert_eq!(
            dns.nonce.map(|nonce| nonce.range()),
            Some(0..2),
            "the transaction ID"
        );
        let drawn = [0xa5, 0x3c];
        let probe = dns.probe(|id| id.copy_from_slice(&drawn));
        let query = probe
            .send
            .as_deref()
            .expect("the DNS template sends a query");
        assert_eq!(query.len(), 12 + 1 + 4, "header, root name, type and class");
        assert_eq!(&query[..2], drawn, "the drawn transaction ID");
        assert_eq!(&query[2..4], [0x00, 0x00], "a standard query, RD clear");
        assert_eq!(&query[4..6], [0x00, 0x01], "one question");
        assert_eq!(&query[6..12], [0; 6], "no other record");
        assert_eq!(&query[12..], [0x00, 0x00, 0x02, 0x00, 0x01], "root, NS, IN");

        for flags in 0..=u8::MAX {
            let response = [query[0], query[1], flags, 0x05];
            assert_eq!(
                accepts(&probe, &response),
                flags & 0xf8 == 0x80,
                "flags {flags:#04x}"
            );
            let catalogue_id = [0x00, 0x00, flags, 0x00];
            let other_id = [query[0], query[1] ^ 0xff, flags, 0x00];
            for refused in [catalogue_id, other_id] {
                assert!(
                    !accepts(&probe, &refused),
                    "another transaction's answer is not this probe's: {refused:02x?}"
                );
            }
        }
    }

    /// A template with a nonce keeps it inside its query and inside every
    /// answer, at the head of a prefix, so a probe can write it there
    /// and an answer that does not carry it back matches nothing; its
    /// catalogue bytes hold the placeholder, never a nonce a probe sends.
    #[test]
    fn a_nonce_lies_inside_the_query_and_at_the_same_place_in_every_answer() {
        let with_nonce: Vec<&CheckTemplate> = every_template()
            .filter(|template| template.nonce.is_some())
            .collect();
        assert!(!with_nonce.is_empty(), "the dns template draws its ID");
        for template in with_nonce {
            let nonce = template.nonce.expect("filtered");
            assert_ne!(nonce.len, 0, "{}", template.name);
            let send = template.send.expect("a template with a nonce sends it");
            assert!(
                send.get(nonce.range())
                    .is_some_and(|slot| slot.iter().all(|b| *b == 0)),
                "{}",
                template.name
            );
            for expectation in template.expect {
                assert_eq!(expectation.anchor, MatchAnchor::Prefix, "{}", template.name);
                assert!(
                    expectation
                        .bytes
                        .get(nonce.range())
                        .is_some_and(|slot| slot.iter().all(|b| *b == 0)),
                    "{}",
                    template.name
                );
            }
        }
    }

    /// A probe writes the drawn nonce over the placeholder and leaves
    /// every other byte as the catalogue has it; a template without a
    /// nonce probes with its catalogue bytes, borrowed, and draws nothing.
    #[test]
    fn a_probe_writes_its_nonce_and_nothing_else() {
        for template in every_template() {
            let mut drawn_len = None;
            let probe = template.probe(|nonce| {
                drawn_len = Some(nonce.len());
                nonce.fill(0xee);
            });
            assert_eq!(
                drawn_len,
                template.nonce.map(|nonce| nonce.len),
                "{}",
                template.name
            );
            let written = |catalogue: &[u8], probed: &[u8]| {
                assert_eq!(catalogue.len(), probed.len(), "{}", template.name);
                for (at, (was, is)) in catalogue.iter().zip(probed).enumerate() {
                    let in_nonce = template
                        .nonce
                        .is_some_and(|nonce| nonce.range().contains(&at));
                    assert_eq!(
                        *is,
                        if in_nonce { 0xee } else { *was },
                        "{} byte {at}",
                        template.name
                    );
                }
            };
            assert_eq!(
                template.send.is_some(),
                probe.send.is_some(),
                "{}",
                template.name
            );
            if let (Some(catalogue), Some(probed)) = (template.send, probe.send.as_deref()) {
                written(catalogue, probed);
            }
            assert_eq!(
                template.expect.len(),
                probe.expect.len(),
                "{}",
                template.name
            );
            for (expectation, (anchor, probed)) in template.expect.iter().zip(&probe.expect) {
                assert_eq!(expectation.anchor, *anchor, "{}", template.name);
                written(expectation.bytes, probed);
            }
            if template.nonce.is_none() {
                assert!(
                    probe
                        .expect
                        .iter()
                        .all(|(_, bytes)| matches!(bytes, Cow::Borrowed(_))),
                    "{}",
                    template.name
                );
            }
        }
    }

    #[test]
    fn the_anchor_spells_snake_case_on_the_wire() {
        assert_eq!(
            serde_json::to_value(MatchAnchor::Contains).expect("serialize"),
            serde_json::json!("contains")
        );
        assert_eq!(
            serde_json::from_value::<MatchAnchor>(serde_json::json!("prefix")).expect("parse"),
            MatchAnchor::Prefix
        );
    }
}
