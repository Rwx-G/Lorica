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

//! The guard on the stream words the dashboard types and keys its
//! presentation by: `stream-vocabulary.generated.ts`, rendered here from
//! the Rust enums each word belongs to (`vocabularies`) and compared with
//! the committed file byte for byte. A variant added in Rust turns this
//! red until the file says the same, and the dashboard's maps keyed by
//! every word then refuse to compile until they say what the new one
//! means. Nothing is auto-written.
//!
//! It also carries the UDP rule of `TCP_ENGINE_FIELDS` (`OnUdp`), split
//! into the settings a UDP stream gives a meaning to and the ones it
//! keeps at their default, which the stream form shows or hides by; and
//! the matcher rules of Story 12.15 the stream form offers its kinds by:
//! which kinds each TLS mode takes (`StreamTlsMode::accepts_matcher`) and
//! which kinds a silent-client rule is refused beside
//! (`StreamMatcherKind::clients_may_wait`). And the drain rule of Story
//! 12.16 the stream form shows its transfer toggle by: whether a hot
//! upgrade drains a stream of each shape `Stream::validate` accepts
//! (`Stream::drains_on_upgrade`), as a vector set the form's Vitest
//! suite replays. And the listen-address rule of a UDP stream (D6 of
//! Story 12.17, Story 12.5 D-k) the nginx import preview blocks a stream
//! by: the bound `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`, which listen
//! addresses `is_unexposed_udp_listen_address` counts as exposed, and
//! what `udp_exposure_check` answers for a stream with and without each
//! kind of source limit, as two vector sets `stream-exposure.ts` replays.
//!
//! And what the nginx import (Story 12.17) needs to name streams and to
//! reuse a backend that exists: the name bounds `STREAM_NAME_MAX_LEN` and
//! `Stream::MATCH_RULE_NAME_MAX_LEN`, the characters a name takes
//! (`Stream::validate` probed with each printable ASCII character), and
//! the attachment rule as vector
//! sets `stream-attachments.ts` replays: how a backend address reads
//! (`backend_address_host`, `backend_address_port`), which hosts need
//! `allow_local_backend` (`needs_local_backend_flag`), which check kinds
//! probe over UDP (`HealthCheck::probes_over_udp`), and what
//! `check_backend_attachments` then `check_range_close_backends` answer
//! for snapshots reaching every `AttachmentRule`. And how an address or
//! CIDR entry of a stream reads (`parse_cidr`) and whether
//! `Stream::validate` refuses it in a source list or the PROXY trust
//! list, which the import checks an `allow`, `deny` or
//! `set_real_ip_from` entry against before it carries one over. And the
//! bounds lorica-stream's resolver clamps a record's TTL to
//! (`DNS_MIN_INTERVAL`, `DNS_MAX_INTERVAL`), which the import's resolver
//! diagnostic names.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::time::Duration;

use chrono::Utc;
use lorica_config::connection_filter::parse_cidr;
use lorica_config::host_shape::names_an_address;
use lorica_config::listen_ports::listen_addresses_conflict;
use lorica_config::local_address::{needs_local_backend_flag, INSTANCE_METADATA_ADDRESSES};
use lorica_config::models::{
    backend_address_host, backend_address_port, canonical_server_name, check_backend_attachments,
    check_range_close_backends, is_unexposed_udp_listen_address, udp_exposure_check,
    AttachmentConflict, AttachmentRule, AttachmentSnapshot, Backend, HealthCheck, HealthStatus,
    LifecycleState, ManagedBy, MtlsConfig, OnUdp, RouteBackend, Stream, StreamBackend,
    StreamMatchRule, StreamMatcher, StreamMatcherKind, StreamProtocol, StreamProxyProtocol,
    StreamTlsMode, StreamTlsTerminate, StreamUpstreamTls, UdpSettings, UpstreamServerName,
    CIRCUIT_BREAKER_COOLDOWN_S, CIRCUIT_BREAKER_FAILURE_THRESHOLD, STREAM_NAME_MAX_LEN,
    TCP_ENGINE_FIELDS, UDP_EXPOSED_SOURCE_SESSION_CAP_MAX,
};
use lorica_stream::resolver::{DNS_MAX_INTERVAL, DNS_MIN_INTERVAL};
use lorica_stream::{BindFailureKind, BindStateKind, CeilingBound};
use serde::Serialize;
use serde_json::{json, Value};
use strum::VariantArray as _;

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/stream-vocabulary.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/stream-vocabulary.generated.ts";

/// One rendered constant: its TypeScript name, what it lists, the Rust
/// list it is read from, and the words in that list's order.
struct Vocabulary {
    name: &'static str,
    doc: &'static str,
    source: &'static str,
    words: Vec<String>,
}

/// The word serde writes for the unit variant `value`, which is the one
/// the API answers with.
fn spelled<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .expect("a unit variant serialises")
        .as_str()
        .expect("a unit variant serialises to a word")
        .to_string()
}

/// Every vocabulary the module carries, in the order it renders them.
fn vocabularies() -> Vec<Vocabulary> {
    vec![
        Vocabulary {
            name: "STREAM_PROTOCOLS",
            doc: "A stream's protocol",
            source: "lorica-config's `StreamProtocol::VARIANTS`",
            words: StreamProtocol::VARIANTS.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_BIND_STATE_KINDS",
            doc: "A stream's bind state on one node",
            source: "lorica-stream's `BindStateKind::ALL`",
            words: BindStateKind::ALL.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_BIND_FAILURE_KINDS",
            doc: "Why a stream failed to bind",
            source: "lorica-worker's `stream_sockets::BindFailureKind::ALL`",
            words: BindFailureKind::ALL
                .iter()
                .map(|kind| kind.as_str().to_string())
                .collect(),
        },
        Vocabulary {
            name: "STREAM_CEILING_BOUNDS",
            doc: "The limit that set a node's UDP session ceiling",
            source: "lorica-stream's `CeilingBound::ALL`",
            words: CeilingBound::ALL.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_PROXY_PROTOCOLS",
            doc: "The PROXY protocol header a stream sends its backends",
            source: "lorica-config's `StreamProxyProtocol::VARIANTS`",
            words: StreamProxyProtocol::VARIANTS.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_TLS_MODES",
            doc: "How a TCP stream treats TLS",
            source: "lorica-config's `StreamTlsMode::VARIANTS`",
            words: StreamTlsMode::VARIANTS.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_MATCHER_KINDS",
            doc: "The kind of a stream rule's matcher",
            source: "lorica-config's `StreamMatcherKind::VARIANTS`",
            words: StreamMatcherKind::VARIANTS.iter().map(spelled).collect(),
        },
        Vocabulary {
            name: "STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT",
            doc: "The matcher kinds whose clients may wait for the server before sending, which a \
                  silent_client rule is refused beside",
            source:
                "lorica-config's `StreamMatcherKind::VARIANTS` whose `clients_may_wait()` holds",
            words: StreamMatcherKind::VARIANTS
                .iter()
                .filter(|kind| kind.clients_may_wait())
                .map(spelled)
                .collect(),
        },
        Vocabulary {
            name: "STREAM_FIELDS_APPLYING_ON_UDP",
            doc: "The TCP engine settings a UDP stream gives a meaning to",
            source: "lorica-config's `TCP_ENGINE_FIELDS` marked `OnUdp::Applies`",
            words: TCP_ENGINE_FIELDS
                .iter()
                .filter(|field| field.on_udp == OnUdp::Applies)
                .map(|field| field.name.to_string())
                .collect(),
        },
        Vocabulary {
            name: "STREAM_FIELDS_DEFAULT_ON_UDP",
            doc: "The TCP engine settings a UDP stream keeps at their default",
            source: "lorica-config's `TCP_ENGINE_FIELDS` marked `OnUdp::KeepsDefault`",
            words: TCP_ENGINE_FIELDS
                .iter()
                .filter(|field| matches!(field.on_udp, OnUdp::KeepsDefault(_)))
                .map(|field| field.name.to_string())
                .collect(),
        },
    ]
}

/// Each TLS mode with the matcher kinds a rule of a stream in that mode
/// may carry, both in their `VARIANTS` order: the table
/// `StreamTlsMode::accepts_matcher` answers, a mode taking none included.
fn matcher_kinds_by_tls_mode() -> Vec<(String, Vec<String>)> {
    StreamTlsMode::VARIANTS
        .iter()
        .map(|mode| {
            let kinds = StreamMatcherKind::VARIANTS
                .iter()
                .filter(|kind| mode.accepts_matcher(**kind))
                .map(spelled)
                .collect();
            (spelled(mode), kinds)
        })
        .collect()
}

/// One stream shape the drain rule is asked about, and its answer.
struct DrainVector {
    protocol: String,
    tls_mode: String,
    upstream_tls: bool,
    drains: bool,
}

/// A stream of `protocol` in `mode`, with upstream TLS when `upstream`,
/// carrying what the mode requires and nothing else: a rule every TLS
/// mode accepts, and a certificate when it terminates. On loopback, so
/// a UDP stream needs no source allowlist.
fn shaped(protocol: StreamProtocol, mode: StreamTlsMode, upstream: bool) -> Stream {
    let mut stream = Stream::new(
        "6f1c2a3e-0000-4000-8000-000000000001".to_string(),
        "shape".to_string(),
        protocol,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        7000,
        7000,
        Utc::now(),
    );
    stream.tls_mode = mode;
    if mode != StreamTlsMode::None {
        stream.match_rules = vec![StreamMatchRule {
            name: "web".to_string(),
            matcher: StreamMatcher::Tls {
                server_names: vec!["app.example.com".to_string()],
                alpn: Vec::new(),
            },
        }];
    }
    if mode == StreamTlsMode::Terminate {
        stream.tls_terminate = Some(StreamTlsTerminate {
            certificate_ids: vec!["cert-1".to_string()],
            client_auth: None,
        });
    }
    if upstream {
        stream.upstream_tls = Some(StreamUpstreamTls::default());
    }
    stream
}

/// Every protocol, TLS mode and upstream TLS choice in that order,
/// `VARIANTS` order for the first two, the shapes `Stream::validate`
/// refuses left out, each with what `Stream::drains_on_upgrade` answers.
fn drain_vectors() -> Vec<DrainVector> {
    let mut vectors = Vec::new();
    for protocol in StreamProtocol::VARIANTS {
        for mode in StreamTlsMode::VARIANTS {
            for upstream in [false, true] {
                let stream = shaped(*protocol, *mode, upstream);
                if stream.validate().is_ok() {
                    vectors.push(DrainVector {
                        protocol: spelled(protocol),
                        tls_mode: spelled(mode),
                        upstream_tls: upstream,
                        drains: stream.drains_on_upgrade(),
                    });
                }
            }
        }
    }
    vectors
}

/// The listen addresses the UDP exposure rule is asked about, as an
/// operator or an imported nginx `listen` may spell them: every class of
/// address of each family, both sides of every edge of a range the rule
/// leaves unexposed, IPv4-mapped, IPv4-compatible and NAT64 addresses,
/// and spellings other than the canonical one. What each one is lives in
/// the rule, not here; `the_exposure_vectors_cover_every_address_class`
/// holds the list to the classes, `every_unexposed_range_edge_is_pinned_from_both_sides`
/// to the edges. The first exposed and unexposed address of each family
/// also carry the limit vectors.
const UDP_LISTEN_ADDRESSES: &[&str] = &[
    "0.0.0.0",
    "127.0.0.1",
    "126.255.255.255",
    "127.0.0.0",
    "127.255.255.255",
    "128.0.0.0",
    "9.255.255.255",
    "10.0.0.0",
    "10.255.255.255",
    "11.0.0.0",
    "172.15.255.255",
    "172.16.0.0",
    "172.31.255.255",
    "172.32.0.0",
    "192.167.255.255",
    "192.168.0.0",
    "192.168.255.255",
    "192.169.0.0",
    "169.254.1.1",
    "100.64.0.1",
    "192.0.2.10",
    "203.0.113.5",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::2",
    "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fc00::",
    "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fe00::",
    "FD12:3456::1",
    "fe80::1",
    "2001:db8::1",
    "ff02::1",
    "::ffff:10.0.0.1",
    "0:0:0:0:0:ffff:a00:1",
    "::ffff:127.0.0.1",
    "::ffff:192.168.1.1",
    "::ffff:192.0.2.10",
    "::ffff:0.0.0.0",
    "::10.0.0.1",
    "64:ff9b::a00:1",
];

/// The source allowlist the limit vectors set when they set one. Any
/// non-empty list counts (`Stream::has_source_allowlist`).
const EXPOSURE_ALLOWLIST: &str = "192.0.2.0/24";

/// `text` read as the API reads a listen address.
fn listen_address(text: &str) -> IpAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("`{text}` must be an address the API reads"))
}

/// One listen address and whether the UDP rule counts it as exposed.
struct ListenAddressVector {
    address: &'static str,
    exposed: bool,
}

/// Every address of `UDP_LISTEN_ADDRESSES` in its order, with what
/// `is_unexposed_udp_listen_address` answers for it.
fn listen_address_vectors() -> Vec<ListenAddressVector> {
    UDP_LISTEN_ADDRESSES
        .iter()
        .map(|address| ListenAddressVector {
            address,
            exposed: !is_unexposed_udp_listen_address(listen_address(address)),
        })
        .collect()
}

/// A UDP stream on `address` with the given source limits, every other
/// setting at its default.
fn udp_stream(address: IpAddr, allowlist: &[String], cap: Option<u32>) -> Stream {
    let mut stream = Stream::new(
        "6f1c2a3e-0000-4000-8000-000000000002".to_string(),
        "exposure".to_string(),
        StreamProtocol::Udp,
        address,
        53,
        53,
        Utc::now(),
    );
    stream.source_allow_cidrs = allowlist.to_vec();
    stream
        .udp
        .as_mut()
        .expect("Stream::new gives a UDP stream its settings")
        .source_session_cap = cap;
    stream
}

/// One UDP stream shape the exposure rule is asked about, and whether
/// it refuses it.
struct ExposureVector {
    listen_address: &'static str,
    source_allow_cidrs: Vec<String>,
    source_session_cap: Option<u32>,
    refused: bool,
}

/// The explicit caps the limit vectors try after no cap: both ends of
/// `UdpSettings::SOURCE_SESSION_CAP_RANGE` and both sides of
/// `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`, in increasing order.
fn exposure_caps() -> Vec<u32> {
    let range: RangeInclusive<u32> = UdpSettings::SOURCE_SESSION_CAP_RANGE;
    vec![
        *range.start(),
        UDP_EXPOSED_SOURCE_SESSION_CAP_MAX,
        UDP_EXPOSED_SOURCE_SESSION_CAP_MAX + 1,
        *range.end(),
    ]
}

/// The first unexposed then the first exposed address of
/// `UDP_LISTEN_ADDRESSES`, IPv4 then IPv6, each one present.
fn exposure_addresses() -> Vec<&'static str> {
    let vectors = listen_address_vectors();
    let mut addresses = Vec::new();
    for ipv6 in [false, true] {
        for exposed in [false, true] {
            if let Some(vector) = vectors.iter().find(|vector| {
                vector.exposed == exposed && listen_address(vector.address).is_ipv6() == ipv6
            }) {
                addresses.push(vector.address);
            }
        }
    }
    addresses
}

/// Each address of `exposure_addresses`, without then with a source
/// allowlist, each with no explicit cap then every cap of
/// `exposure_caps`, with what `udp_exposure_check` answers when called as
/// `Stream::validate` calls it.
fn exposure_vectors() -> Vec<ExposureVector> {
    let mut vectors = Vec::new();
    for address in exposure_addresses() {
        for allowlist in [Vec::new(), vec![EXPOSURE_ALLOWLIST.to_string()]] {
            let caps = std::iter::once(None).chain(exposure_caps().into_iter().map(Some));
            for cap in caps {
                let stream = udp_stream(listen_address(address), &allowlist, cap);
                vectors.push(ExposureVector {
                    listen_address: address,
                    source_allow_cidrs: allowlist.clone(),
                    source_session_cap: cap,
                    refused: udp_exposure_check(&stream, stream.has_source_allowlist()).is_err(),
                });
            }
        }
    }
    vectors
}

/// The source of lorica-config's stream model, where `AttachmentRule` is
/// declared: the enum derives nothing that lists its variants, so they
/// are read from its declaration (`attachment_rule_variants`).
const STREAM_MODEL_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-config/src/models/stream.rs"
));

/// `CamelCase` as `snake_case`.
fn snake(camel: &str) -> String {
    let mut out = String::new();
    for (index, c) in camel.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The leading identifier of `text`.
fn identifier(text: &str) -> String {
    text.chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// Every variant of `AttachmentRule` in declaration order, snake case:
/// the lines of its body indented once that open with a capital.
fn attachment_rule_variants() -> Vec<String> {
    let mut lines = STREAM_MODEL_SOURCE
        .lines()
        .skip_while(|line| line.trim_end() != "pub enum AttachmentRule {")
        .skip(1);
    let mut variants = Vec::new();
    for line in lines.by_ref() {
        if line.trim_end() == "}" {
            break;
        }
        if let Some(rest) = line.strip_prefix("    ") {
            if rest.starts_with(|c: char| c.is_ascii_uppercase()) {
                variants.push(snake(&identifier(rest)));
            }
        }
    }
    assert!(
        !variants.is_empty(),
        "no `pub enum AttachmentRule` body found in lorica-config/src/models/stream.rs"
    );
    variants
}

/// The rule a conflict names, as the dashboard keys it: the variant's
/// name in snake case, read from its `Debug` text.
fn rule_kind(rule: &AttachmentRule) -> String {
    snake(&identifier(&format!("{rule:?}")))
}

/// The one value a variant carries (a route id, a stream name, a check
/// kind or a rule name), read from its `Debug` text; `None` for a unit
/// variant.
fn rule_detail(rule: &AttachmentRule) -> Option<String> {
    format!("{rule:?}").split('"').nth(1).map(str::to_string)
}

/// One definition of each health check kind, as the API takes it;
/// `the_check_samples_cover_every_kind` holds the list to the kinds the
/// type accepts.
const HEALTH_CHECK_SAMPLES: &[&str] = &[
    r#"{"kind":"http","path":"/healthz"}"#,
    r#"{"kind":"tcp_connect"}"#,
    r#"{"kind":"tcp_template","template":"redis_ping"}"#,
    r#"{"kind":"tcp_send_expect","expect":[{"match":"prefix","bytes":{"text":"+PONG"}}]}"#,
    r#"{"kind":"udp_template","template":"dns"}"#,
    r#"{"kind":"udp_send_expect","send":{"text":"ping"},"expect":[]}"#,
];

/// The check `json` describes.
fn health_check(json: &str) -> HealthCheck {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("`{json}` must be a check: {e}"))
}

/// The check kinds that probe over UDP, in `HEALTH_CHECK_SAMPLES` order.
fn udp_check_kinds() -> Vec<String> {
    HEALTH_CHECK_SAMPLES
        .iter()
        .map(|json| health_check(json))
        .filter(HealthCheck::probes_over_udp)
        .map(|check| check.kind().to_string())
        .collect()
}

/// The backend hosts the local-address rule is asked about: loopback,
/// unspecified and link-local of each family on both sides of their
/// edges, IPv4-mapped forms, `localhost` names in every spelling the rule
/// reads and names it does not, and remote literals. The instance
/// metadata addresses and their neighbours are added from
/// `INSTANCE_METADATA_ADDRESSES` itself (`local_host_vectors`).
const BACKEND_HOSTS: &[&str] = &[
    "127.0.0.1",
    "127.255.255.255",
    "126.255.255.255",
    "128.0.0.0",
    "0.0.0.0",
    "0.0.0.1",
    "169.254.0.0",
    "169.254.255.255",
    "169.253.255.255",
    "169.255.0.0",
    "10.0.0.1",
    "192.0.2.10",
    "::1",
    "::",
    "::2",
    "fe80::1",
    "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fec0::",
    "2001:db8::1",
    "FE80::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.1.1",
    "::ffff:192.0.2.10",
    "::127.0.0.1",
    "localhost",
    "LOCALHOST",
    "localhost.",
    "db.localhost",
    "db.LOCALHOST.",
    "localhost.example.com",
    "notlocalhost",
    "backend.example.com",
];

/// One host and whether a stream needs `allow_local_backend` to reach it.
struct LocalHostVector {
    host: String,
    local: bool,
}

/// `BACKEND_HOSTS`, then each instance metadata address, its IPv4-mapped
/// form when it is IPv4, and its neighbours, each with what
/// `needs_local_backend_flag` answers.
fn local_host_vectors() -> Vec<LocalHostVector> {
    let mut hosts: Vec<String> = BACKEND_HOSTS.iter().map(ToString::to_string).collect();
    for (address, _) in INSTANCE_METADATA_ADDRESSES {
        hosts.push(address.to_string());
        if let IpAddr::V4(v4) = address {
            hosts.push(v4.to_ipv6_mapped().to_string());
        }
        hosts.extend(neighbours(*address).iter().map(ToString::to_string));
    }
    hosts
        .into_iter()
        .map(|host| LocalHostVector {
            local: needs_local_backend_flag(&host),
            host,
        })
        .collect()
}

/// The backend addresses whose reading is pinned: each shape the API
/// takes, with and without a port, and the unbracketed IPv6 literal that
/// keeps its historical `host:port` reading.
const BACKEND_ADDRESSES: &[&str] = &[
    "192.0.2.10:5432",
    "192.0.2.10",
    "backend.example.com:53",
    "backend.example.com",
    "localhost:8080",
    "[2001:db8::1]:443",
    "[2001:db8::1]",
    "[::1]:80",
    "[::ffff:127.0.0.1]:80",
    "2001:db8::1",
];

/// One backend address, its host part and whether it carries no port.
struct BackendAddressVector {
    address: &'static str,
    host: String,
    portless: bool,
}

/// `BACKEND_ADDRESSES` with what `backend_address_host` and
/// `backend_address_port` answer, an address the store refuses read as
/// carrying a port, as `check_backend_attachments` reads it.
fn backend_address_vectors() -> Vec<BackendAddressVector> {
    BACKEND_ADDRESSES
        .iter()
        .map(|address| BackendAddressVector {
            address,
            host: backend_address_host(address).to_string(),
            portless: matches!(backend_address_port(address), Ok(None)),
        })
        .collect()
}

/// The address and CIDR entries whose reading is pinned: each family
/// with and without a prefix, both ends and the far side of each
/// family's prefix length, the prefix digits `parse_cidr` reads and the
/// ones it does not, the octets with a leading zero `Ipv4Addr` refuses
/// (alone and inside an IPv6 address), the `/0` and IPv4-mapped entries
/// a source list refuses, a `::` standing for no group, and spellings
/// that are no address at all.
const CIDR_ENTRIES: &[&str] = &[
    "192.0.2.10",
    "192.0.2.0/24",
    "192.0.2.10/24",
    "192.0.2.0/32",
    "192.0.2.0/33",
    "192.0.2.0/08",
    "192.0.2.0/008",
    "192.0.2.0/",
    "192.0.2.0/+8",
    "192.0.2.0/24/8",
    "0.0.0.0/0",
    "0.0.0.0/1",
    "010.0.0.1",
    "10.0.0.01",
    "010.0.0.0/8",
    "256.0.0.1",
    "1.2.3",
    "1.2.3.4.5",
    "0x0a.0.0.1",
    " 192.0.2.10 ",
    "",
    "all",
    "unix:",
    "2001:db8::/32",
    "2001:DB8::1",
    "2001:0db8::1",
    "2001:db8::00001",
    "2001:db8::/128",
    "2001:db8::/129",
    "2001:db8::/064",
    "2001:db8::/0064",
    "::/0",
    "::",
    "::1",
    "::1.2.3.4",
    "1.2.3.4::",
    "::ffff:192.0.2.10",
    "::ffff:192.0.2.0/120",
    "::ffff:c000:20a",
    "::ffff:010.0.0.1",
    "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:9",
    "1::2:3:4:5:6:7",
    "1::2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7::",
    "[2001:db8::1]",
    "fe80::1%eth0",
];

/// One entry, the network `parse_cidr` reads from it (`None` when it
/// reads none) and whether `Stream::validate` refuses it as the one
/// entry of a source list and of the PROXY trust list.
struct CidrVector {
    entry: &'static str,
    network: Option<String>,
    refused_as_source: bool,
    refused_as_trusted: bool,
}

/// A TCP stream that validates, which each vector gives one entry.
fn cidr_stream() -> Stream {
    Stream::new(
        "6f1c2a3e-0000-4000-8000-000000000003".to_string(),
        "cidr".to_string(),
        StreamProtocol::Tcp,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        9000,
        9000,
        Utc::now(),
    )
}

/// The characters a name is tried with: every printable ASCII one.
fn name_candidates() -> impl Iterator<Item = char> {
    (0x20u8..=0x7e).map(char::from)
}

/// Whether `Stream::validate` accepts a stream named `name`.
fn stream_name_accepted(name: &str) -> bool {
    let mut stream = cidr_stream();
    stream.name = name.to_string();
    stream.validate().is_ok()
}

/// Whether `Stream::validate` accepts a passthrough stream whose one
/// `tls` rule is named `name`.
fn rule_name_accepted(name: &str) -> bool {
    let mut stream = cidr_stream();
    stream.tls_mode = StreamTlsMode::Passthrough;
    stream.match_rules = vec![tls_rule(name)];
    stream.validate().is_ok()
}

/// The characters of `name_candidates` a stream name accepts after an
/// `a`, in code point order: the alphabet the import builds names in.
fn name_characters() -> Vec<char> {
    name_candidates()
        .filter(|c| stream_name_accepted(&format!("a{c}")))
        .collect()
}

/// `CIDR_ENTRIES` with what `parse_cidr` reads and what `Stream::validate`
/// answers for a stream holding the entry alone in `source_deny_cidrs`
/// (the allowlist is checked by the same function), then alone in
/// `proxy_protocol_trusted_cidrs` with PROXY accept on.
fn cidr_vectors() -> Vec<CidrVector> {
    CIDR_ENTRIES
        .iter()
        .map(|entry| {
            let mut source = cidr_stream();
            source.source_deny_cidrs = vec![entry.to_string()];
            let mut trusted = cidr_stream();
            trusted.proxy_protocol_accept = true;
            trusted.proxy_protocol_trusted_cidrs = vec![entry.to_string()];
            CidrVector {
                entry,
                network: parse_cidr(entry).ok().map(|net| net.to_string()),
                refused_as_source: source.validate().is_err(),
                refused_as_trusted: trusted.validate().is_err(),
            }
        })
        .collect()
}

/// A backend at `address`, operator-managed, with its active check off.
fn backend(id: &str, address: &str) -> Backend {
    Backend {
        id: id.to_string(),
        address: address.to_string(),
        name: String::new(),
        group_name: String::new(),
        weight: 100,
        health_status: HealthStatus::Unknown,
        health_check_enabled: false,
        health_check_interval_s: 10,
        health_check_path: None,
        health_check: HealthCheck::TcpConnect,
        health_check_port: None,
        lifecycle_state: LifecycleState::Normal,
        active_connections: 0,
        tls_upstream: false,
        tls_skip_verify: false,
        tls_sni: None,
        h2_upstream: false,
        managed_by: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// `backend` with the check of `json` enabled, probing `port` when given.
fn checked(mut backend: Backend, json: &str, port: Option<u16>) -> Backend {
    backend.health_check_enabled = true;
    backend.health_check = health_check(json);
    backend.health_check_port = port;
    backend
}

/// `backend` marked as an environment's.
fn managed(mut backend: Backend) -> Backend {
    backend.managed_by = Some(ManagedBy::Automation {
        environment: "staging".to_string(),
    });
    backend
}

/// A plain stream named `name` on `ports`.
fn stream(name: &str, protocol: StreamProtocol, ports: (u16, u16)) -> Stream {
    Stream::new(
        format!("stream-{name}"),
        name.to_string(),
        protocol,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ports.0,
        ports.1,
        Utc::now(),
    )
}

/// A TCP stream in `mode` carrying the rules `rules`.
fn ruled_stream(name: &str, mode: StreamTlsMode, rules: Vec<StreamMatchRule>) -> Stream {
    let mut stream = stream(name, StreamProtocol::Tcp, (443, 443));
    stream.tls_mode = mode;
    stream.match_rules = rules;
    stream
}

/// A `tls` rule named `name`.
fn tls_rule(name: &str) -> StreamMatchRule {
    StreamMatchRule {
        name: name.to_string(),
        matcher: StreamMatcher::Tls {
            server_names: vec!["app.example.com".to_string()],
            alpn: Vec::new(),
        },
    }
}

/// A `silent_client` rule named `name`.
fn silent_rule(name: &str) -> StreamMatchRule {
    StreamMatchRule {
        name: name.to_string(),
        matcher: StreamMatcher::SilentClient {
            after_ms: Stream::DEFAULT_SILENT_CLIENT_AFTER_MS,
        },
    }
}

/// A primary link of `stream` to `backend`, serving `rule`.
fn link(stream: &Stream, backend: &Backend, rule: Option<&str>) -> StreamBackend {
    StreamBackend {
        rule: rule.map(str::to_string),
        ..StreamBackend::primary(&stream.id, &backend.id)
    }
}

/// `link` as a backup.
fn backup(stream: &Stream, backend: &Backend, rule: Option<&str>) -> StreamBackend {
    StreamBackend {
        backup: true,
        ..link(stream, backend, rule)
    }
}

/// A link of route `route_id` to `backend`.
fn route(route_id: &str, backend: &Backend) -> RouteBackend {
    RouteBackend {
        route_id: route_id.to_string(),
        backend_id: backend.id.clone(),
    }
}

/// One snapshot the attachment rule is asked about.
struct Witness {
    case: String,
    backends: Vec<Backend>,
    streams: Vec<Stream>,
    links: Vec<StreamBackend>,
    routes: Vec<RouteBackend>,
}

/// A witness with every list given.
fn witness(
    case: &str,
    backends: Vec<Backend>,
    streams: Vec<Stream>,
    links: Vec<StreamBackend>,
    routes: Vec<RouteBackend>,
) -> Witness {
    Witness {
        case: case.to_string(),
        backends,
        streams,
        links,
        routes,
    }
}

/// One stream linked to one backend as a primary, no route.
fn one_link(case: &str, backend: Backend, stream: Stream) -> Witness {
    let links = vec![link(&stream, &backend, None)];
    witness(case, vec![backend], vec![stream], links, Vec::new())
}

/// The snapshots the attachment vectors carry: one reaching each rule,
/// its accepted neighbour, and the orders the rule reports in.
/// `every_attachment_rule_has_a_vector` holds the list to the enum.
fn attachment_witnesses() -> Vec<Witness> {
    let tcp = || stream("tcp", StreamProtocol::Tcp, (5432, 5432));
    let udp = || stream("udp", StreamProtocol::Udp, (53, 53));
    let range = || stream("range", StreamProtocol::Tcp, (7300, 7315));
    let ported = || backend("b1", "192.0.2.10:5432");
    let portless = || backend("b1", "192.0.2.10");
    let mut out = vec![
        one_link("a remote backend on a TCP stream", ported(), tcp()),
        one_link("a managed backend on a stream", managed(ported()), tcp()),
        witness(
            "a managed backend on a route only",
            vec![managed(ported())],
            Vec::new(),
            Vec::new(),
            vec![route("r1", &ported())],
        ),
    ];

    let (b, u) = (ported(), udp());
    out.push(witness(
        "a UDP stream's backend on a route",
        vec![b.clone()],
        vec![u.clone()],
        vec![link(&u, &b, None)],
        vec![route("r1", &b)],
    ));
    let (b, u, t) = (ported(), udp(), tcp());
    out.push(witness(
        "a UDP stream's backend on a TCP stream",
        vec![b.clone()],
        vec![u.clone(), t.clone()],
        vec![link(&u, &b, None), link(&t, &b, None)],
        Vec::new(),
    ));
    let (b, t, t2) = (
        ported(),
        tcp(),
        stream("tcp2", StreamProtocol::Tcp, (5433, 5433)),
    );
    out.push(witness(
        "a backend on two TCP streams and a route",
        vec![b.clone()],
        vec![t.clone(), t2.clone()],
        vec![link(&t, &b, None), link(&t2, &b, None)],
        vec![route("r1", &b)],
    ));
    for json in HEALTH_CHECK_SAMPLES {
        let kind = health_check(json).kind();
        out.push(one_link(
            &format!("a backend with an enabled {kind} check on a UDP stream"),
            checked(ported(), json, None),
            udp(),
        ));
        out.push(one_link(
            &format!("a backend with an enabled {kind} check on a TCP stream"),
            checked(ported(), json, None),
            tcp(),
        ));
    }
    out.push(one_link(
        "a backend with a disabled TCP check on a UDP stream",
        ported(),
        udp(),
    ));
    let b = checked(
        ported(),
        r#"{"kind":"udp_template","template":"dns"}"#,
        None,
    );
    out.push(witness(
        "a backend with a UDP check on a route",
        vec![b.clone()],
        Vec::new(),
        Vec::new(),
        vec![route("r1", &b)],
    ));

    out.push(one_link(
        "a ported backend on a range stream",
        ported(),
        range(),
    ));
    out.push(one_link(
        "a portless backend on a single-port stream",
        portless(),
        tcp(),
    ));
    out.push(one_link(
        "a portless backend on a range stream",
        portless(),
        range(),
    ));
    let (b, r) = (portless(), range());
    out.push(witness(
        "a portless backend on a range stream and a route",
        vec![b.clone()],
        vec![r.clone()],
        vec![link(&r, &b, None)],
        vec![route("r1", &b)],
    ));
    out.push(one_link(
        "a portless backend with an enabled check and no check port",
        checked(portless(), r#"{"kind":"tcp_connect"}"#, None),
        range(),
    ));
    out.push(one_link(
        "a portless backend with an enabled check on a check port",
        checked(portless(), r#"{"kind":"tcp_connect"}"#, Some(7300)),
        range(),
    ));
    let mut closing = range();
    closing.close_on_backend_down = true;
    out.push(one_link(
        "a range stream closing on backend down, backend without a check",
        portless(),
        closing.clone(),
    ));
    out.push(one_link(
        "a range stream closing on backend down, backend checked",
        checked(portless(), r#"{"kind":"tcp_connect"}"#, Some(7300)),
        closing,
    ));

    for address in ["127.0.0.1:80", "localhost:80", "[::1]:80"] {
        out.push(one_link(
            &format!("the local backend {address}"),
            backend("b1", address),
            tcp(),
        ));
    }
    for (address, _) in INSTANCE_METADATA_ADDRESSES {
        let address = match address {
            IpAddr::V4(v4) => format!("{v4}:80"),
            IpAddr::V6(v6) => format!("[{v6}]:80"),
        };
        out.push(one_link(
            &format!("the instance metadata backend {address}"),
            backend("b1", &address),
            tcp(),
        ));
    }
    let mut allowing = tcp();
    allowing.allow_local_backend = true;
    out.push(one_link(
        "a local backend on a stream allowing it",
        backend("b1", "127.0.0.1:80"),
        allowing,
    ));
    let (b, z, a) = (
        backend("b1", "127.0.0.1:80"),
        stream("zeta", StreamProtocol::Tcp, (81, 81)),
        stream("alpha", StreamProtocol::Tcp, (82, 82)),
    );
    out.push(witness(
        "a local backend on two streams, reported on the first by name",
        vec![b.clone()],
        vec![z.clone(), a.clone()],
        vec![link(&z, &b, None), link(&a, &b, None)],
        Vec::new(),
    ));
    let (b1, b2, t) = (
        backend("b1", "192.0.2.10:80"),
        backend("b2", "127.0.0.1:80"),
        tcp(),
    );
    out.push(witness(
        "two backends, the local one checked second",
        vec![b1.clone(), b2.clone()],
        vec![t.clone()],
        vec![link(&t, &b1, None), link(&t, &b2, None)],
        Vec::new(),
    ));

    let (b, t) = (ported(), tcp());
    out.push(witness(
        "a stream whose only backend is a backup",
        vec![b.clone()],
        vec![t.clone()],
        vec![backup(&t, &b, None)],
        Vec::new(),
    ));
    for (case, sources, address) in [
        (
            "an IPv6 backend from IPv4 sources",
            "192.0.2.1",
            "[2001:db8::1]:80",
        ),
        (
            "an IPv4 backend from IPv6 sources",
            "2001:db8::2",
            "192.0.2.10:80",
        ),
        (
            "an IPv4 backend from IPv4 sources",
            "192.0.2.1",
            "192.0.2.10:80",
        ),
        (
            "an IPv4-mapped backend from IPv4 sources",
            "192.0.2.1",
            "[::ffff:192.0.2.10]:80",
        ),
        (
            "a named backend from IPv6 sources",
            "2001:db8::2",
            "backend.example.com:80",
        ),
    ] {
        let mut sourced = tcp();
        sourced.source_addresses = vec![sources.parse().expect("a source address")];
        out.push(one_link(case, backend("b1", address), sourced));
    }

    let passthrough = || ruled_stream("tls", StreamTlsMode::Passthrough, vec![tls_rule("web")]);
    out.push(one_link(
        "a link naming no rule on a passthrough stream",
        ported(),
        passthrough(),
    ));
    for (case, rule) in [
        ("a link naming a rule of a passthrough stream", "web"),
        ("a link naming a rule the stream lacks", "mail"),
    ] {
        let (b, s) = (ported(), passthrough());
        out.push(witness(
            case,
            vec![b.clone()],
            vec![s.clone()],
            vec![link(&s, &b, Some(rule))],
            Vec::new(),
        ));
    }
    let (b1, b2) = (ported(), backend("b2", "192.0.2.11:5432"));
    let s = ruled_stream(
        "tls",
        StreamTlsMode::Passthrough,
        vec![tls_rule("web"), tls_rule("mail")],
    );
    out.push(witness(
        "a rule served by a backup only, beside a rule with a primary",
        vec![b1.clone(), b2.clone()],
        vec![s.clone()],
        vec![backup(&s, &b1, Some("web")), link(&s, &b2, Some("mail"))],
        Vec::new(),
    ));
    let (b, t) = (ported(), tcp());
    out.push(witness(
        "a link naming a rule on a stream that reads nothing",
        vec![b.clone()],
        vec![t.clone()],
        vec![link(&t, &b, Some("web"))],
        Vec::new(),
    ));
    let detect = || ruled_stream("detect", StreamTlsMode::Detect, vec![silent_rule("quiet")]);
    let (b1, b2, s) = (ported(), backend("b2", "192.0.2.11:5432"), detect());
    out.push(witness(
        "a silent_client rule served by two backends",
        vec![b1.clone(), b2.clone()],
        vec![s.clone()],
        vec![link(&s, &b1, Some("quiet")), link(&s, &b2, Some("quiet"))],
        Vec::new(),
    ));
    let (b, s) = (ported(), detect());
    out.push(witness(
        "a silent_client rule served by one primary",
        vec![b.clone()],
        vec![s.clone()],
        vec![link(&s, &b, Some("quiet"))],
        Vec::new(),
    ));
    out
}

/// What the management writes answer for `witness`: the attachment rule,
/// then the range-stream rule of `close_on_backend_down`.
fn attachment_outcome(witness: &Witness) -> Option<AttachmentConflict> {
    let snapshot = AttachmentSnapshot {
        backends: &witness.backends,
        streams: &witness.streams,
        stream_backends: &witness.links,
        route_backends: &witness.routes,
    };
    check_backend_attachments(&snapshot)
        .and_then(|()| check_range_close_backends(&snapshot))
        .err()
}

/// `witness` as the dashboard reads the same rows from the API, with
/// the conflict the rule reports.
fn attachment_vector(witness: &Witness) -> Value {
    let backends: Vec<Value> = witness
        .backends
        .iter()
        .map(|b| {
            json!({
                "id": b.id,
                "address": b.address,
                "managed": b.managed_by.is_some(),
                "health_check_enabled": b.health_check_enabled,
                "health_check": { "kind": b.health_check.kind() },
                "health_check_port": b.health_check_port,
            })
        })
        .collect();
    let streams: Vec<Value> = witness
        .streams
        .iter()
        .map(|s| {
            let rules: Vec<Value> = s
                .match_rules
                .iter()
                .map(|r| json!({ "name": r.name, "matcher": { "kind": spelled(&r.matcher.kind()) } }))
                .collect();
            let sources: Vec<String> = s.source_addresses.iter().map(ToString::to_string).collect();
            json!({
                "id": s.id,
                "name": s.name,
                "protocol": spelled(&s.protocol),
                "port_first": s.port_first,
                "port_last": s.port_last,
                "tls_mode": spelled(&s.tls_mode),
                "allow_local_backend": s.allow_local_backend,
                "close_on_backend_down": s.close_on_backend_down,
                "source_addresses": sources,
                "match_rules": rules,
            })
        })
        .collect();
    let links: Vec<Value> = witness
        .links
        .iter()
        .map(|l| {
            json!({ "stream_id": l.stream_id, "backend_id": l.backend_id, "backup": l.backup, "rule": l.rule })
        })
        .collect();
    let routes: Vec<Value> = witness
        .routes
        .iter()
        .map(|r| json!({ "route_id": r.route_id, "backend_id": r.backend_id }))
        .collect();
    let conflict = attachment_outcome(witness).map(|c| {
        json!({
            "backend_id": c.backend_id,
            "stream": c.stream,
            "rule": rule_kind(&c.rule),
            "detail": rule_detail(&c.rule),
        })
    });
    json!({
        "case": witness.case,
        "snapshot": {
            "backends": backends,
            "streams": streams,
            "stream_backends": links,
            "route_backends": routes,
        },
        "conflict": conflict,
    })
}

/// A list of words as a TypeScript array literal.
fn word_list(words: &[String]) -> String {
    format!(
        "[{}]",
        words
            .iter()
            .map(|word| format!("'{word}'"))
            .collect::<Vec<String>>()
            .join(", ")
    )
}

/// The whole TypeScript module as it must read. Every word is lowercase
/// ASCII letters, digits and underscores, which a single-quoted
/// TypeScript literal carries as it is; `every_word_is_plain` holds it.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from the Rust enums and field rules of the stream plane by\n\
         // lorica-api/tests/stream_vocabulary_fixture.rs, which prints the whole file as\n\
         // it must read when the committed one differs. Replace the file with that\n\
         // output; never edit it by hand.\n",
    );
    for Vocabulary {
        name,
        doc,
        source,
        words,
    } in vocabularies()
    {
        out.push_str(&format!(
            "\n/** {doc}, in the order of {source}. */\nexport const {name} = {} as const;\n",
            word_list(&words)
        ));
    }
    out.push_str(
        "\n/** The matcher kinds a rule may carry on a stream of each TLS mode, from lorica-config's \
         `StreamTlsMode::accepts_matcher`, both in their `VARIANTS` order. */\n\
         export const STREAM_MATCHER_KINDS_BY_TLS_MODE = {\n",
    );
    for (mode, kinds) in matcher_kinds_by_tls_mode() {
        out.push_str(&format!("  {mode}: {},\n", word_list(&kinds)));
    }
    out.push_str("} as const;\n");
    out.push_str(
        "\n/** Whether a hot upgrade drains a stream of each shape lorica-config's `Stream::validate` \
         accepts, from `Stream::drains_on_upgrade`: every protocol and TLS mode in their `VARIANTS` \
         order, without then with upstream TLS. */\n\
         export const STREAM_UPGRADE_DRAIN_VECTORS = [\n",
    );
    for DrainVector {
        protocol,
        tls_mode,
        upstream_tls,
        drains,
    } in drain_vectors()
    {
        out.push_str(&format!(
            "  {{ protocol: '{protocol}', tls_mode: '{tls_mode}', upstream_tls: {upstream_tls}, \
             drains: {drains} }},\n"
        ));
    }
    out.push_str("] as const;\n");
    out.push_str(&format!(
        "\n/** The highest explicit `udp.source_session_cap` that lets a UDP stream listen on an \
         exposed address without a source allowlist: lorica-config's \
         `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`. */\n\
         export const UDP_EXPOSED_SOURCE_SESSION_CAP_MAX = {UDP_EXPOSED_SOURCE_SESSION_CAP_MAX};\n"
    ));
    out.push_str(
        "\n/** Whether a UDP stream listening on each address is exposed, from lorica-config's \
         `is_unexposed_udp_listen_address`, the classification `udp_exposure_check` applies; each \
         address as the API reads it, not always in its canonical spelling. */\n\
         export const STREAM_UDP_LISTEN_ADDRESS_VECTORS = [\n",
    );
    for ListenAddressVector { address, exposed } in listen_address_vectors() {
        out.push_str(&format!(
            "  {{ address: '{address}', exposed: {exposed} }},\n"
        ));
    }
    out.push_str("] as const;\n");
    out.push_str(
        "\n/** Whether lorica-config's `udp_exposure_check` refuses a UDP stream, called as \
         `Stream::validate` calls it: the first unexposed then exposed address of each family of \
         `STREAM_UDP_LISTEN_ADDRESS_VECTORS`, without then with a source allowlist, each with no \
         explicit `udp.source_session_cap`, then both ends of its range and both sides of \
         `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`. */\n\
         export const STREAM_UDP_EXPOSURE_VECTORS = [\n",
    );
    for ExposureVector {
        listen_address,
        source_allow_cidrs,
        source_session_cap,
        refused,
    } in exposure_vectors()
    {
        let cap = source_session_cap.map_or_else(|| "null".to_string(), |cap| cap.to_string());
        out.push_str(&format!(
            "  {{ listen_address: '{listen_address}', source_allow_cidrs: {}, \
             source_session_cap: {cap}, refused: {refused} }},\n",
            word_list(&source_allow_cidrs)
        ));
    }
    out.push_str("] as const;\n");
    out.push_str(&format!(
        "\n/** The longest stream name, in bytes: lorica-config's `STREAM_NAME_MAX_LEN`. */\n\
         export const STREAM_NAME_MAX_LEN = {STREAM_NAME_MAX_LEN};\n\
         \n/** The longest name of a stream's rule, in bytes: lorica-config's \
         `Stream::MATCH_RULE_NAME_MAX_LEN`. */\n\
         export const STREAM_MATCH_RULE_NAME_MAX_LEN = {};\n",
        Stream::MATCH_RULE_NAME_MAX_LEN
    ));
    out.push_str(&format!(
        "\n/** The characters a stream name and a rule name may hold, from lorica-config's \
         `Stream::validate`: each printable ASCII character it accepts in a name, in code point \
         order. */\n\
         export const STREAM_NAME_CHARACTERS = {};\n",
        json!(name_characters().iter().collect::<String>())
    ));
    out.push_str(&format!(
        "\n/** The health check kinds that probe over UDP, from lorica-config's \
         `HealthCheck::probes_over_udp`. */\n\
         export const STREAM_UDP_HEALTH_CHECK_KINDS = {} as const;\n",
        word_list(&udp_check_kinds())
    ));
    out.push_str(
        "\n/** How a backend address reads, from lorica-config's `backend_address_host` and \
         `backend_address_port` (an address the store refuses read as carrying a port, as \
         `check_backend_attachments` reads it). */\n\
         export const STREAM_BACKEND_ADDRESS_VECTORS: readonly { address: string; host: string; \
         portless: boolean }[] = [\n",
    );
    for BackendAddressVector {
        address,
        host,
        portless,
    } in backend_address_vectors()
    {
        out.push_str(&format!(
            "  {},\n",
            json!({ "address": address, "host": host, "portless": portless })
        ));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/** The cloud instance metadata addresses a stream needs `allow_local_backend` to reach, \
         from lorica-config's `INSTANCE_METADATA_ADDRESSES`. */\n\
         export const STREAM_INSTANCE_METADATA_ADDRESSES = {} as const;\n",
        word_list(
            &INSTANCE_METADATA_ADDRESSES
                .iter()
                .map(|(address, _)| address.to_string())
                .collect::<Vec<String>>()
        )
    ));
    out.push_str(
        "\n/** Whether a stream needs `allow_local_backend` to reach a backend host, from \
         lorica-config's `needs_local_backend_flag`: loopback, unspecified and link-local \
         addresses, `localhost` names and the instance metadata addresses with their \
         neighbours. */\n\
         export const STREAM_LOCAL_BACKEND_HOST_VECTORS: readonly { host: string; local: boolean \
         }[] = [\n",
    );
    for LocalHostVector { host, local } in local_host_vectors() {
        out.push_str(&format!("  {},\n", json!({ "host": host, "local": local })));
    }
    out.push_str("];\n");
    out.push_str(
        "\n/** How an address or CIDR entry of a stream reads, from lorica-config's `parse_cidr` \
         (`network`, the `IpNet` it reads written as Rust writes it, `null` for none), and \
         whether `Stream::validate` refuses it as the one entry of a source list \
         (`source_allow_cidrs`, `source_deny_cidrs`) and of `proxy_protocol_trusted_cidrs` with \
         PROXY accept on. */\n\
         export const STREAM_CIDR_VECTORS: readonly { entry: string; network: string | null; \
         refused_as_source: boolean; refused_as_trusted: boolean }[] = [\n",
    );
    for CidrVector {
        entry,
        network,
        refused_as_source,
        refused_as_trusted,
    } in cidr_vectors()
    {
        out.push_str(&format!(
            "  {},\n",
            json!({
                "entry": entry,
                "network": network,
                "refused_as_source": refused_as_source,
                "refused_as_trusted": refused_as_trusted,
            })
        ));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/** A rule of lorica-config's `AttachmentRule`, the variant's name in snake case. */\n\
         export type StreamAttachmentRule = {};\n",
        attachment_rule_variants()
            .iter()
            .map(|kind| format!("'{kind}'"))
            .collect::<Vec<String>>()
            .join(" | ")
    ));
    out.push_str(
        "\n/** A backend as the attachment rule reads it from the API. */\n\
         export interface StreamAttachmentBackend {\n  \
         readonly id: string;\n  \
         readonly address: string;\n  \
         readonly managed: boolean;\n  \
         readonly health_check_enabled: boolean;\n  \
         readonly health_check: { readonly kind: string };\n  \
         readonly health_check_port: number | null;\n}\n\
         \n/** A stream as the attachment rule reads it from the API. */\n\
         export interface StreamAttachmentStream {\n  \
         readonly id: string;\n  \
         readonly name: string;\n  \
         readonly protocol: (typeof STREAM_PROTOCOLS)[number];\n  \
         readonly port_first: number;\n  \
         readonly port_last: number;\n  \
         readonly tls_mode: (typeof STREAM_TLS_MODES)[number];\n  \
         readonly allow_local_backend: boolean;\n  \
         readonly close_on_backend_down: boolean;\n  \
         readonly source_addresses: readonly string[];\n  \
         readonly match_rules: readonly { readonly name: string; readonly matcher: { readonly \
         kind: (typeof STREAM_MATCHER_KINDS)[number] } }[];\n}\n\
         \n/** One link of a stream to a backend: a primary or a backup, serving a rule or none. */\n\
         export interface StreamAttachmentLink {\n  \
         readonly stream_id: string;\n  \
         readonly backend_id: string;\n  \
         readonly backup: boolean;\n  \
         readonly rule: string | null;\n}\n\
         \n/** One link of a route to a backend. */\n\
         export interface StreamAttachmentRouteLink {\n  \
         readonly route_id: string;\n  \
         readonly backend_id: string;\n}\n\
         \n/** The backends to check and every stream and link that may reach them. */\n\
         export interface StreamAttachmentSnapshot {\n  \
         readonly backends: readonly StreamAttachmentBackend[];\n  \
         readonly streams: readonly StreamAttachmentStream[];\n  \
         readonly stream_backends: readonly StreamAttachmentLink[];\n  \
         readonly route_backends: readonly StreamAttachmentRouteLink[];\n}\n\
         \n/** The first refusal of a snapshot: the backend, the stream named (`null` for none), the \
         rule and the one value it carries. */\n\
         export interface StreamAttachmentConflict {\n  \
         readonly backend_id: string;\n  \
         readonly stream: string | null;\n  \
         readonly rule: StreamAttachmentRule;\n  \
         readonly detail: string | null;\n}\n\
         \n/** What lorica-config's `check_backend_attachments` then `check_range_close_backends` \
         answer, as the management writes run them, for snapshots reaching every \
         `AttachmentRule`, their accepted neighbours and the orders the rule reports in. */\n\
         export const STREAM_ATTACHMENT_VECTORS: readonly { readonly case: string; readonly \
         snapshot: StreamAttachmentSnapshot; readonly conflict: StreamAttachmentConflict | null \
         }[] = [\n",
    );
    for witness in attachment_witnesses() {
        out.push_str(&format!("  {},\n", attachment_vector(&witness)));
    }
    out.push_str("];\n");
    out.push_str(&import_rules_module());
    out
}

// ---------------------------------------------------------------------------
// What the nginx import predicts of the server's refusals (Story 12.17
// review): the ranges it clamps to, the listen-address and listener
// conflict rules, the server-name rule of a TLS rule, the modes that need
// a rule, the upstream TLS combinations refused, the PEM bundle shape and
// the fixed upstream name.
// ---------------------------------------------------------------------------

/// A range as the module writes it.
fn range_json<T: Into<u64> + Copy>(range: &RangeInclusive<T>) -> Value {
    let min: u64 = (*range.start()).into();
    let max: u64 = (*range.end()).into();
    json!({ "min": min, "max": max })
}

/// `interval` in seconds. A fraction would be dropped from the module
/// without a word, so an interval that is not whole turns the render red.
fn whole_seconds(interval: Duration) -> u64 {
    assert_eq!(
        interval.subsec_nanos(),
        0,
        "{interval:?} is not a whole number of seconds"
    );
    interval.as_secs()
}

/// The listen addresses whose conflicts are pinned: both wildcards, two
/// literals of each family, loopback of each, and other spellings of the
/// IPv6 wildcard and of a literal.
const LISTEN_CONFLICT_ADDRESSES: &[&str] = &[
    "0.0.0.0",
    "192.0.2.1",
    "192.0.2.2",
    "127.0.0.1",
    "::",
    "0:0:0:0:0:0:0:0",
    "2001:db8::1",
    "2001:0db8:0::1",
    "2001:db8::2",
    "::1",
];

/// Every ordered pair of `LISTEN_CONFLICT_ADDRESSES` with what
/// `listen_addresses_conflict` answers.
fn listen_conflict_vectors() -> Vec<Value> {
    let mut out = Vec::new();
    for a in LISTEN_CONFLICT_ADDRESSES {
        for b in LISTEN_CONFLICT_ADDRESSES {
            let conflict = listen_addresses_conflict(listen_address(a), listen_address(b));
            out.push(json!({ "a": a, "b": b, "conflict": conflict }));
        }
    }
    out
}

/// Listen addresses of each kind, an IPv4-mapped one among them.
const LISTEN_ADDRESS_SAMPLES: &[&str] = &[
    "0.0.0.0",
    "192.0.2.1",
    "::",
    "2001:db8::1",
    "fe80::1",
    "::ffff:192.0.2.1",
    "::ffff:c000:201",
    "::ffff:0.0.0.0",
    "::192.0.2.1",
    "64:ff9b::192.0.2.1",
];

/// Whether `Stream::validate` refuses a TCP stream listening on each of
/// `LISTEN_ADDRESS_SAMPLES`.
fn listen_refusal_vectors() -> Vec<Value> {
    LISTEN_ADDRESS_SAMPLES
        .iter()
        .map(|address| {
            let mut stream = cidr_stream();
            stream.listen_address = listen_address(address);
            json!({ "listen": address, "refused": stream.validate().is_err() })
        })
        .collect()
}

/// Server names of a TLS rule whose refusal is an empty name or an
/// address, beside names it takes: what the import must not carry from
/// a map key. A name refused for its syntax alone is not here, since the
/// import does not predict that refusal (`server_name_vectors_hold_the_model`).
const SERVER_NAME_SAMPLES: &[&str] = &[
    "example.com",
    "Example.COM",
    "example.com.",
    " example.com ",
    "*.example.com",
    "*.Example.com.",
    "app.example.com",
    "",
    "   ",
    "192.0.2.1",
    "192.0.2.1.",
    "010.0.0.1",
    "1.2.3",
    "0x7f.1",
    "*.192.0.2.1",
];

/// A passthrough stream whose one rule names `name` and nothing else.
fn named_rule_stream(names: Vec<String>) -> Stream {
    let mut stream = shaped(StreamProtocol::Tcp, StreamTlsMode::Passthrough, false);
    stream.match_rules = vec![StreamMatchRule {
        name: "web".to_string(),
        matcher: StreamMatcher::Tls {
            server_names: names,
            alpn: Vec::new(),
        },
    }];
    stream
}

/// Each of `SERVER_NAME_SAMPLES` with `canonical_server_name` and whether
/// `Stream::validate` refuses it as the one name of a rule.
fn server_name_vectors() -> Vec<(String, String, bool)> {
    SERVER_NAME_SAMPLES
        .iter()
        .map(|name| {
            let refused = named_rule_stream(vec![name.to_string()])
                .validate()
                .is_err();
            (name.to_string(), canonical_server_name(name), refused)
        })
        .collect()
}

/// The TLS modes a TCP stream is refused in without a rule, in
/// `VARIANTS` order: `shaped` with its rules taken away, refused naming
/// `match_rules`.
fn modes_requiring_rules() -> Vec<String> {
    StreamTlsMode::VARIANTS
        .iter()
        .filter(|mode| {
            let mut stream = shaped(StreamProtocol::Tcp, **mode, false);
            stream.match_rules.clear();
            stream
                .validate()
                .is_err_and(|refusal| refusal.contains("match_rules"))
        })
        .map(spelled)
        .collect()
}

/// A PEM bundle holding one certificate block, by shape.
const PEM_SAMPLE: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

/// A TCP stream with upstream TLS `upstream`.
fn upstream_tls_stream(upstream: StreamUpstreamTls) -> Stream {
    let mut stream = shaped(StreamProtocol::Tcp, StreamTlsMode::None, false);
    stream.upstream_tls = Some(upstream);
    stream
}

/// Every combination of `skip_verify`, a CA bundle and a client
/// certificate, with whether `Stream::validate` refuses it.
fn upstream_tls_vectors() -> Vec<Value> {
    let mut out = Vec::new();
    for skip_verify in [false, true] {
        for ca in [false, true] {
            for client in [false, true] {
                let stream = upstream_tls_stream(StreamUpstreamTls {
                    skip_verify,
                    ca_cert_pem: ca.then(|| PEM_SAMPLE.to_string()),
                    client_certificate_id: client.then(|| "cert-2".to_string()),
                    ..StreamUpstreamTls::default()
                });
                out.push(json!({
                    "skip_verify": skip_verify,
                    "ca_cert_pem": ca,
                    "client_certificate": client,
                    "refused": stream.validate().is_err(),
                }));
            }
        }
    }
    out
}

/// PEM texts of each shape `Stream::validate` reads a bundle by.
fn pem_samples() -> Vec<String> {
    vec![
        String::new(),
        "  \n ".to_string(),
        "no certificate here".to_string(),
        "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n".to_string(),
        PEM_SAMPLE.to_string(),
        format!("# the CA of the backends\n{PEM_SAMPLE}{PEM_SAMPLE}"),
    ]
}

/// Whether `Stream::validate` refuses `pem` as `upstream_tls.ca_cert_pem`
/// and as `tls_terminate.client_auth.ca_cert_pem`.
fn pem_refusals(pem: &str) -> (bool, bool) {
    let upstream = upstream_tls_stream(StreamUpstreamTls {
        ca_cert_pem: Some(pem.to_string()),
        ..StreamUpstreamTls::default()
    });
    let mut terminate = shaped(StreamProtocol::Tcp, StreamTlsMode::Terminate, false);
    if let Some(tls) = terminate.tls_terminate.as_mut() {
        tls.client_auth = Some(MtlsConfig {
            ca_cert_pem: pem.to_string(),
            required: true,
            allowed_organizations: Vec::new(),
        });
    }
    (upstream.validate().is_err(), terminate.validate().is_err())
}

/// Fixed upstream names of each kind: DNS names, addresses, a wildcard,
/// an upstream block's name nginx would send, and malformed names.
const FIXED_NAME_SAMPLES: &[&str] = &[
    "backend.example.com",
    "Backend.Example.com",
    "db",
    "192.0.2.10",
    "2001:db8::10",
    "*.example.com",
    "nginxref_tls_one",
    "a..example.com",
    "-a.example.com",
    "example.com.",
    "back end",
    "",
];

/// Whether `Stream::validate` refuses each of `FIXED_NAME_SAMPLES` as
/// the fixed upstream name.
fn fixed_name_vectors() -> Vec<Value> {
    FIXED_NAME_SAMPLES
        .iter()
        .map(|name| {
            let stream = upstream_tls_stream(StreamUpstreamTls {
                server_name: UpstreamServerName::Fixed {
                    name: name.to_string(),
                },
                ..StreamUpstreamTls::default()
            });
            json!({ "name": name, "refused": stream.validate().is_err() })
        })
        .collect()
}

/// The part of the module the nginx import predicts refusals by.
fn import_rules_module() -> String {
    let ranges = json!({
        "connect_timeout_ms": range_json(&Stream::CONNECT_TIMEOUT_MS_RANGE),
        "tcp_idle_timeout_s": range_json(&Stream::TCP_IDLE_TIMEOUT_S_RANGE),
        "udp_idle_timeout_s": range_json(&Stream::UDP_IDLE_TIMEOUT_S_RANGE),
        "max_connect_attempts": range_json(&Stream::MAX_CONNECT_ATTEMPTS_RANGE),
        "rate_bps": range_json(&Stream::RATE_BPS_RANGE),
        "backend_max_active": range_json(&Stream::MAX_ACTIVE_RANGE),
        "clienthello_timeout_ms": range_json(&Stream::CLIENTHELLO_TIMEOUT_MS_RANGE),
        "source_max_connections": range_json(&Stream::SOURCE_MAX_CONNECTIONS_RANGE),
        "requests_per_session": range_json(&UdpSettings::REQUESTS_PER_SESSION_RANGE),
        "responses_per_request": range_json(&UdpSettings::RESPONSES_PER_REQUEST_RANGE),
        "source_session_cap": range_json(&UdpSettings::SOURCE_SESSION_CAP_RANGE),
    });
    let mut out = String::new();
    out.push_str(&format!(
        "\n/** The range of each stream field the nginx import clamps a value to, both ends \
         inclusive: lorica-config's `Stream::CONNECT_TIMEOUT_MS_RANGE`, \
         `TCP_IDLE_TIMEOUT_S_RANGE`, `UDP_IDLE_TIMEOUT_S_RANGE`, `MAX_CONNECT_ATTEMPTS_RANGE`, \
         `RATE_BPS_RANGE`, `MAX_ACTIVE_RANGE`, `CLIENTHELLO_TIMEOUT_MS_RANGE`, \
         `SOURCE_MAX_CONNECTIONS_RANGE` and `UdpSettings::REQUESTS_PER_SESSION_RANGE`, \
         `RESPONSES_PER_REQUEST_RANGE`, `SOURCE_SESSION_CAP_RANGE`. */\n\
         export const STREAM_FIELD_RANGES = {ranges} as const;\n"
    ));
    out.push_str(
        "\n/** Whether two streams of one protocol on overlapping ports, one listening on `a` \
         and one on `b`, conflict: lorica-config's `listen_addresses_conflict`, over every \
         ordered pair of a set of addresses. */\n\
         export const STREAM_LISTEN_CONFLICT_VECTORS: readonly { a: string; b: string; \
         conflict: boolean }[] = [\n",
    );
    for vector in listen_conflict_vectors() {
        out.push_str(&format!("  {vector},\n"));
    }
    out.push_str("];\n");
    out.push_str(
        "\n/** Whether `Stream::validate` refuses a stream listening on the address. */\n\
         export const STREAM_LISTEN_ADDRESS_VECTORS: readonly { listen: string; refused: \
         boolean }[] = [\n",
    );
    for vector in listen_refusal_vectors() {
        out.push_str(&format!("  {vector},\n"));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/** The most server names one TLS rule lists, and all the rules of a stream \
         together: lorica-config's `Stream::RULE_SERVER_NAMES_MAX` and `SERVER_NAMES_MAX`. */\n\
         export const STREAM_RULE_SERVER_NAMES_MAX = {};\n\
         export const STREAM_SERVER_NAMES_MAX = {};\n",
        Stream::RULE_SERVER_NAMES_MAX,
        Stream::SERVER_NAMES_MAX
    ));
    out.push_str(
        "\n/** A server name of a TLS rule: lorica-config's `canonical_server_name`, and whether \
         `Stream::validate` refuses it as the one name of a rule. */\n\
         export const STREAM_SERVER_NAME_VECTORS: readonly { name: string; canonical: string; \
         refused: boolean }[] = [\n",
    );
    for (name, canonical, refused) in server_name_vectors() {
        out.push_str(&format!(
            "  {},\n",
            json!({ "name": name, "canonical": canonical, "refused": refused })
        ));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/** The TLS modes `Stream::validate` refuses without a rule. */\n\
         export const STREAM_TLS_MODES_REQUIRING_RULES = {} as const;\n",
        json!(modes_requiring_rules())
    ));
    out.push_str(
        "\n/** Whether `Stream::validate` refuses upstream TLS with `skip_verify`, a CA bundle and \
         a client certificate set or not. */\n\
         export const STREAM_UPSTREAM_TLS_VECTORS: readonly { skip_verify: boolean; ca_cert_pem: \
         boolean; client_certificate: boolean; refused: boolean }[] = [\n",
    );
    for vector in upstream_tls_vectors() {
        out.push_str(&format!("  {vector},\n"));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/** Consecutive failures of one backend after which the circuit breaker opens for \
         its (route or stream, backend) pair: lorica-config's \
         `CIRCUIT_BREAKER_FAILURE_THRESHOLD`, the same for every backend. */\n\
         export const CIRCUIT_BREAKER_FAILURE_THRESHOLD = {CIRCUIT_BREAKER_FAILURE_THRESHOLD};\n\
         \n/** Seconds an open circuit breaker waits before one probe: lorica-config's \
         `CIRCUIT_BREAKER_COOLDOWN_S`. */\n\
         export const CIRCUIT_BREAKER_COOLDOWN_S = {CIRCUIT_BREAKER_COOLDOWN_S};\n"
    ));
    out.push_str(&format!(
        "\n/** The shortest and the longest interval between two resolutions of a stream \
         backend's host name, in seconds, which its record's TTL is clamped to: lorica-stream's \
         `resolver::DNS_MIN_INTERVAL` and `DNS_MAX_INTERVAL`. */\n\
         export const STREAM_DNS_MIN_INTERVAL_S = {};\n\
         export const STREAM_DNS_MAX_INTERVAL_S = {};\n",
        whole_seconds(DNS_MIN_INTERVAL),
        whole_seconds(DNS_MAX_INTERVAL)
    ));
    out.push_str(&format!(
        "\n/** The largest PEM bundle a stream takes, in bytes: lorica-config's \
         `Stream::PEM_BUNDLE_MAX_BYTES`. */\n\
         export const STREAM_PEM_BUNDLE_MAX_BYTES = {};\n",
        Stream::PEM_BUNDLE_MAX_BYTES
    ));
    out.push_str(
        "\n/** Whether `Stream::validate` refuses the text as `upstream_tls.ca_cert_pem` and as \
         `tls_terminate.client_auth.ca_cert_pem`. */\n\
         export const STREAM_PEM_VECTORS: readonly { pem: string; refused_as_upstream_ca: \
         boolean; refused_as_client_ca: boolean }[] = [\n",
    );
    for pem in pem_samples() {
        let (upstream, client) = pem_refusals(&pem);
        out.push_str(&format!(
            "  {},\n",
            json!({ "pem": pem, "refused_as_upstream_ca": upstream, "refused_as_client_ca": client })
        ));
    }
    out.push_str("];\n");
    out.push_str(
        "\n/** Whether `Stream::validate` refuses the name as `upstream_tls.server_name` fixed. */\n\
         export const STREAM_FIXED_SERVER_NAME_VECTORS: readonly { name: string; refused: \
         boolean }[] = [\n",
    );
    for vector in fixed_name_vectors() {
        out.push_str(&format!("  {vector},\n"));
    }
    out.push_str("];\n");
    out
}

/// The vector set can only shrink by a refusal of the upstream TLS
/// choice or of TLS on UDP: the shape `shaped` builds without upstream
/// TLS validates for every TLS mode on TCP and for the plain mode on
/// every protocol, so a builder that stopped satisfying a mode's
/// requirements turns this red instead of dropping the mode's vectors.
#[test]
fn every_mode_without_upstream_tls_is_in_the_drain_vectors() {
    let vectors = drain_vectors();
    let held = |protocol: &StreamProtocol, mode: &StreamTlsMode| {
        vectors.iter().any(|vector| {
            vector.protocol == spelled(protocol)
                && vector.tls_mode == spelled(mode)
                && !vector.upstream_tls
        })
    };
    for mode in StreamTlsMode::VARIANTS {
        assert!(held(&StreamProtocol::Tcp, mode), "tcp/{}", spelled(mode));
    }
    for protocol in StreamProtocol::VARIANTS {
        assert!(
            held(protocol, &StreamTlsMode::None),
            "{}/none",
            spelled(protocol)
        );
    }
}

/// A class of address the listen address vectors must hold one of,
/// named for the failure message.
type AddressClass<A> = (&'static str, fn(&A) -> bool);

/// A class named `name`, its predicate taken as a function pointer so
/// every class of a family has one type.
fn class<A>(name: &'static str, is: fn(&A) -> bool) -> AddressClass<A> {
    (name, is)
}

/// The IPv4 classes, by the standard library's predicates where it has
/// one. An address in none of them is public.
fn ipv4_classes() -> Vec<AddressClass<Ipv4Addr>> {
    vec![
        class("loopback", Ipv4Addr::is_loopback),
        class("RFC 1918", Ipv4Addr::is_private),
        class("unspecified", Ipv4Addr::is_unspecified),
        class("link-local", Ipv4Addr::is_link_local),
        class("multicast", Ipv4Addr::is_multicast),
        class("broadcast", Ipv4Addr::is_broadcast),
        class("shared address space", |address| {
            let [first, second, ..] = address.octets();
            first == 100 && second & 0xc0 == 64
        }),
    ]
}

/// The IPv6 classes, by the standard library's predicates where it has
/// one. An address in none of them is public, NAT64 included.
fn ipv6_classes() -> Vec<AddressClass<Ipv6Addr>> {
    vec![
        class("loopback", Ipv6Addr::is_loopback),
        class("unspecified", Ipv6Addr::is_unspecified),
        class("ULA", Ipv6Addr::is_unique_local),
        class("link-local", Ipv6Addr::is_unicast_link_local),
        class("multicast", Ipv6Addr::is_multicast),
        class("IPv4-mapped", |address| address.to_ipv4_mapped().is_some()),
        class("IPv4-compatible", |address| {
            address.to_ipv4_mapped().is_none()
                && address.to_ipv4().is_some()
                && !address.is_loopback()
                && !address.is_unspecified()
        }),
    ]
}

/// Whether `addresses` holds one of every class and one in none of them.
fn assert_every_class_held<A: std::fmt::Display>(
    family: &str,
    addresses: &[A],
    classes: &[AddressClass<A>],
) {
    for (name, is) in classes {
        assert!(
            addresses.iter().any(is),
            "UDP_LISTEN_ADDRESSES holds no {family} {name} address"
        );
    }
    assert!(
        addresses
            .iter()
            .any(|address| classes.iter().all(|(_, is)| !is(address))),
        "UDP_LISTEN_ADDRESSES holds no public {family} address"
    );
}

#[test]
fn the_exposure_vectors_cover_every_address_class() {
    let addresses: Vec<IpAddr> = UDP_LISTEN_ADDRESSES
        .iter()
        .map(|text| listen_address(text))
        .collect();
    let ipv4: Vec<Ipv4Addr> = addresses
        .iter()
        .filter_map(|address| match address {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    let ipv6: Vec<Ipv6Addr> = addresses
        .iter()
        .filter_map(|address| match address {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => Some(*v6),
        })
        .collect();
    assert_every_class_held("IPv4", &ipv4, &ipv4_classes());
    assert_every_class_held("IPv6", &ipv6, &ipv6_classes());

    // Each family, and the IPv4-mapped addresses the rule reads as
    // IPv4, hold both verdicts.
    let vectors = listen_address_vectors();
    let verdicts = |held: &dyn Fn(IpAddr) -> bool| {
        [false, true].map(|exposed| {
            vectors
                .iter()
                .any(|vector| vector.exposed == exposed && held(listen_address(vector.address)))
        })
    };
    assert_eq!(verdicts(&|address| address.is_ipv4()), [true, true], "IPv4");
    assert_eq!(verdicts(&|address| address.is_ipv6()), [true, true], "IPv6");
    let mapped =
        |address: IpAddr| matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    assert_eq!(verdicts(&mapped), [true, true], "IPv4-mapped");
}

/// The addresses one below and one above `address` in its family.
fn neighbours(address: IpAddr) -> Vec<IpAddr> {
    match address {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            [n.checked_sub(1), n.checked_add(1)]
                .into_iter()
                .flatten()
                .map(|n| IpAddr::V4(Ipv4Addr::from(n)))
                .collect()
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            [n.checked_sub(1), n.checked_add(1)]
                .into_iter()
                .flatten()
                .map(|n| IpAddr::V6(Ipv6Addr::from(n)))
                .collect()
        }
    }
}

/// An address on the edge of a range the rule leaves unexposed comes
/// with its neighbour across the edge, so a classification off by one
/// address at that edge disagrees with a vector.
#[test]
fn every_unexposed_range_edge_is_pinned_from_both_sides() {
    let pinned: Vec<IpAddr> = UDP_LISTEN_ADDRESSES
        .iter()
        .map(|text| listen_address(text))
        .collect();
    for address in &pinned {
        for neighbour in neighbours(*address) {
            if is_unexposed_udp_listen_address(neighbour)
                != is_unexposed_udp_listen_address(*address)
            {
                assert!(
                    pinned.contains(&neighbour),
                    "{address} is on the edge of a range the UDP rule leaves unexposed: \
                     UDP_LISTEN_ADDRESSES must hold {neighbour} too"
                );
            }
        }
    }
}

/// The limit vectors ask about an unexposed and an exposed address of
/// each family, without and with an allowlist, with no cap and caps on
/// both sides of the bound, and the exposed ones get both verdicts: an
/// edit of the generator that drops a case turns this red instead of
/// shrinking the set the dashboard replays.
#[test]
fn the_limit_vectors_cover_both_sides_of_the_bound() {
    let addresses: Vec<IpAddr> = exposure_addresses()
        .iter()
        .map(|text| listen_address(text))
        .collect();
    for ipv6 in [false, true] {
        for unexposed in [false, true] {
            assert!(
                addresses.iter().any(|address| address.is_ipv6() == ipv6
                    && is_unexposed_udp_listen_address(*address) == unexposed),
                "no limit vectors for an {} {} address",
                if unexposed { "unexposed" } else { "exposed" },
                if ipv6 { "IPv6" } else { "IPv4" }
            );
        }
    }
    let vectors = exposure_vectors();
    let caps: Vec<Option<u32>> = vectors
        .iter()
        .map(|vector| vector.source_session_cap)
        .collect();
    for cap in [
        None,
        Some(UDP_EXPOSED_SOURCE_SESSION_CAP_MAX),
        Some(UDP_EXPOSED_SOURCE_SESSION_CAP_MAX + 1),
    ] {
        assert!(caps.contains(&cap), "no limit vector with cap {cap:?}");
    }
    for allowlisted in [false, true] {
        assert!(
            vectors
                .iter()
                .any(|vector| vector.source_allow_cidrs.is_empty() != allowlisted),
            "no limit vector with allowlist {allowlisted}"
        );
    }
    for address in exposure_addresses() {
        if is_unexposed_udp_listen_address(listen_address(address)) {
            continue;
        }
        for refused in [false, true] {
            assert!(
                vectors
                    .iter()
                    .any(|vector| vector.listen_address == address && vector.refused == refused),
                "{address} has no limit vector refused {refused}"
            );
        }
    }
}

/// An address or CIDR the vectors carry is rendered as it is in a
/// single-quoted TypeScript literal, which hex digits, dots, colons and
/// slashes are.
#[test]
fn every_address_renders_as_it_is() {
    let plain = |text: &str| {
        text.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
    };
    for text in UDP_LISTEN_ADDRESSES
        .iter()
        .copied()
        .chain(std::iter::once(EXPOSURE_ALLOWLIST))
    {
        assert!(plain(text), "`{text}`");
    }
}

/// `BindFailureKind` has no serde derive: its word is `as_str`, and the
/// control plane reads a node's report back through `from_name`.
#[test]
fn every_bind_failure_kind_reads_back_from_its_word() {
    for kind in BindFailureKind::ALL {
        assert_eq!(BindFailureKind::from_name(kind.as_str()), Some(kind));
    }
}

fn is_plain(word: &str) -> bool {
    word.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[test]
fn every_word_is_plain() {
    for vocabulary in vocabularies() {
        assert!(!vocabulary.words.is_empty(), "{}", vocabulary.name);
        for word in &vocabulary.words {
            assert!(
                is_plain(word),
                "`{word}` of {} must stay a plain word to be rendered as it is",
                vocabulary.name
            );
        }
    }
    for vector in drain_vectors() {
        assert!(is_plain(&vector.protocol), "`{}`", vector.protocol);
        assert!(is_plain(&vector.tls_mode), "`{}`", vector.tls_mode);
    }
    // A mode word is also an object key, which a plain word is as it is.
    for (mode, kinds) in matcher_kinds_by_tls_mode() {
        assert!(is_plain(&mode), "`{mode}`");
        for kind in kinds {
            assert!(is_plain(&kind), "`{kind}` of {mode}");
        }
    }
}

/// The first line where `committed` and `expected` differ, for a
/// failure message.
fn first_difference(committed: &str, expected: &str) -> String {
    committed
        .lines()
        .zip(expected.lines())
        .enumerate()
        .find(|(_, (committed, wanted))| committed != wanted)
        .map_or_else(
            || {
                format!(
                    "the texts agree line by line but differ in length or line endings \
                     (committed {} bytes, rendered {} bytes; LF line endings only)",
                    committed.len(),
                    expected.len()
                )
            },
            |(index, (committed, wanted))| {
                format!(
                    "line {}:\n  committed: {committed}\n  rendered:  {wanted}",
                    index + 1
                )
            },
        )
}

#[test]
fn the_dashboard_stream_vocabulary_module_is_what_rust_renders() {
    let expected: String = rendered_module();
    if GENERATED_FIXTURE == expected {
        return;
    }
    panic!(
        "\n{FIXTURE_PATH} is not what the Rust stream vocabulary renders.\n\nFirst difference, {}\n\n\
         Replace the whole file with this, byte for byte (everything between the two marker \
         lines, excluded), and never edit it by hand:\n\
         ----- BEGIN {FIXTURE_PATH} -----\n{expected}----- END {FIXTURE_PATH} -----\n",
        first_difference(GENERATED_FIXTURE, &expected)
    );
}

#[test]
fn the_module_names_every_word_of_every_vocabulary() {
    // The rendering iterates the constants, so this holds by
    // construction; it keeps an edit of the renderer from dropping a
    // vocabulary or an entry while still comparing equal to its own
    // output.
    let module = rendered_module();
    for vocabulary in vocabularies() {
        let line = module
            .lines()
            .find(|line| line.starts_with(&format!("export const {} = [", vocabulary.name)))
            .unwrap_or_else(|| panic!("{} is not rendered", vocabulary.name));
        for word in &vocabulary.words {
            assert!(line.contains(&format!("'{word}'")), "{word}");
        }
    }
    for (mode, kinds) in matcher_kinds_by_tls_mode() {
        let line = module
            .lines()
            .find(|line| line.starts_with(&format!("  {mode}: [")))
            .unwrap_or_else(|| panic!("the kinds of {mode} are not rendered"));
        assert_eq!(line, format!("  {mode}: {},", word_list(&kinds)));
    }
    for vector in listen_address_vectors() {
        let line = format!(
            "  {{ address: '{}', exposed: {} }},",
            vector.address, vector.exposed
        );
        assert!(module.lines().any(|rendered| rendered == line), "{line}");
    }
    let rendered = |prefix: &str| {
        module
            .lines()
            .filter(|line| line.starts_with(prefix))
            .count()
    };
    assert_eq!(rendered("  { address: '"), listen_address_vectors().len());
    assert_eq!(rendered("  { listen_address: '"), exposure_vectors().len());
}

/// Every kind `HealthCheck` accepts, read from serde's refusal of an
/// unknown one rather than typed again here.
fn accepted_check_kinds() -> Vec<String> {
    const PROBE: &str = "__lorica_kind_probe__";
    let error = serde_json::from_value::<HealthCheck>(json!({ "kind": PROBE }))
        .expect_err("an unknown kind is refused");
    // "unknown variant `X`, expected `a` or `b`": every odd-indexed
    // split on a backtick is a quoted name, the first is the probe.
    let message = error.to_string();
    let mut kinds: Vec<String> = message
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    assert_eq!(kinds.first().map(String::as_str), Some(PROBE), "{message}");
    kinds.remove(0);
    kinds.sort();
    kinds
}

#[test]
fn the_check_samples_cover_every_kind() {
    let mut sampled: Vec<String> = HEALTH_CHECK_SAMPLES
        .iter()
        .map(|json| health_check(json).kind().to_string())
        .collect();
    sampled.sort();
    assert_eq!(
        sampled,
        accepted_check_kinds(),
        "HEALTH_CHECK_SAMPLES must hold one check of every kind"
    );
    let udp = udp_check_kinds();
    assert!(!udp.is_empty() && udp.len() < sampled.len(), "{udp:?}");
}

/// A variant added to `AttachmentRule` turns this red until a witness
/// reaches it, so the dashboard's replay covers every rule; and a rule
/// accepted somewhere is pinned too.
#[test]
fn every_attachment_rule_has_a_vector() {
    let variants = attachment_rule_variants();
    let reached: Vec<String> = attachment_witnesses()
        .iter()
        .filter_map(attachment_outcome)
        .map(|conflict| rule_kind(&conflict.rule))
        .collect();
    for kind in &reached {
        assert!(
            variants.contains(kind),
            "{kind} is not a variant read from the enum"
        );
    }
    for variant in &variants {
        assert!(
            reached.contains(variant),
            "no attachment witness reaches {variant}"
        );
    }
    assert!(
        attachment_witnesses()
            .iter()
            .any(|w| attachment_outcome(w).is_none()),
        "no attachment witness is accepted"
    );
}

/// Each family and the names hold both verdicts, and every instance
/// metadata address is among the hosts.
#[test]
fn the_local_host_vectors_hold_both_verdicts() {
    let vectors = local_host_vectors();
    let held = |of: &dyn Fn(&str) -> bool, local: bool| {
        vectors
            .iter()
            .any(|vector| vector.local == local && of(&vector.host))
    };
    let v4 = |host: &str| host.parse::<Ipv4Addr>().is_ok();
    let v6 = |host: &str| host.parse::<Ipv6Addr>().is_ok();
    let name = |host: &str| host.parse::<IpAddr>().is_err();
    for local in [false, true] {
        assert!(held(&v4, local), "IPv4 local {local}");
        assert!(held(&v6, local), "IPv6 local {local}");
        assert!(held(&name, local), "name local {local}");
    }
    for (address, label) in INSTANCE_METADATA_ADDRESSES {
        assert!(
            vectors.iter().any(|v| v.host == address.to_string()),
            "{label}"
        );
    }
}

#[test]
fn the_attachment_vectors_are_all_rendered() {
    let module = rendered_module();
    let rendered = |prefix: &str| {
        module
            .lines()
            .filter(|line| line.starts_with(prefix))
            .count()
    };
    assert_eq!(rendered("  {\"address\":"), backend_address_vectors().len());
    assert_eq!(rendered("  {\"host\":"), local_host_vectors().len());
    assert_eq!(rendered("  {\"case\":"), attachment_witnesses().len());
    assert_eq!(rendered("  {\"entry\":"), cidr_vectors().len());
}

/// `STREAM_NAME_CHARACTERS` serves stream and rule names alike: a rule
/// name takes exactly the characters a stream name takes, each refusal
/// is the character's (the probes validate with a plain letter), and
/// the alphabet holds the `-` the import joins words with.
#[test]
fn the_name_alphabet_is_one_for_streams_and_rules() {
    assert!(stream_name_accepted("ab") && rule_name_accepted("ab"));
    for c in name_candidates() {
        let name = format!("a{c}");
        assert_eq!(
            stream_name_accepted(&name),
            rule_name_accepted(&name),
            "{c:?}"
        );
    }
    assert!(name_characters().contains(&'-'));
}

/// A refusal in the CIDR vectors is the entry's: the stream they give it
/// validates bare, and with an entry both lists take.
#[test]
fn the_cidr_vectors_are_refused_for_the_entry_alone() {
    assert_eq!(cidr_stream().validate(), Ok(()));
    let accepted = cidr_vectors()
        .into_iter()
        .find(|v| v.entry == "192.0.2.0/24")
        .expect("192.0.2.0/24 is a pinned entry");
    assert!(!accepted.refused_as_source && !accepted.refused_as_trusted);
}

/// Every reason the source lists refuse an entry, and the trust list's
/// difference from them, has a vector on each side.
#[test]
fn the_cidr_vectors_reach_every_refusal() {
    let vectors = cidr_vectors();
    let held = |is: &dyn Fn(&CidrVector) -> bool| vectors.iter().any(is);
    let every_address = |v: &CidrVector| v.network.as_deref().is_some_and(|n| n.ends_with("/0"));
    assert!(held(&|v| v.network.is_none() && v.refused_as_source));
    assert!(held(&|v| v.network.is_some() && !v.refused_as_source));
    assert!(held(&|v| every_address(v)
        && v.refused_as_source
        && v.refused_as_trusted));
    assert!(held(&|v| v.entry.starts_with("::ffff:")
        && v.network.is_some()
        && v.refused_as_source
        && !v.refused_as_trusted));
    assert!(held(&|v| v.entry.trim() != v.entry && v.network.is_some()));
}

/// The import models a server-name refusal as an empty name or an
/// address (`names_an_address` on the name under a leading `*.`); every
/// rendered name is one that model decides, so the TypeScript replay of
/// `STREAM_SERVER_NAME_VECTORS` covers what the import predicts.
#[test]
fn server_name_vectors_hold_the_model() {
    let vectors = server_name_vectors();
    for (name, canonical, refused) in &vectors {
        let body = canonical.strip_prefix("*.").unwrap_or(canonical);
        let modelled = canonical.is_empty() || names_an_address(body);
        assert_eq!(*refused, modelled, "{name:?} as {canonical:?}");
    }
    assert!(vectors.iter().any(|(_, _, refused)| *refused));
    assert!(vectors.iter().any(|(_, _, refused)| !*refused));
    assert!(vectors.iter().any(|(name, canonical, _)| name != canonical));
}

/// `STREAM_PEM_BUNDLE_MAX_BYTES` is where both CA fields stop taking a
/// bundle: one holding a certificate block at the bound passes, one byte
/// more is refused.
#[test]
fn the_pem_bound_is_the_largest_bundle_taken() {
    let at = |len: usize| {
        let mut pem = PEM_SAMPLE.to_string();
        pem.push_str(&"#".repeat(len - PEM_SAMPLE.len()));
        pem
    };
    assert_eq!(
        pem_refusals(&at(Stream::PEM_BUNDLE_MAX_BYTES)),
        (false, false)
    );
    assert_eq!(
        pem_refusals(&at(Stream::PEM_BUNDLE_MAX_BYTES + 1)),
        (true, true)
    );
}

/// Each new vector set reaches both answers, and the fields the import
/// relies on are where it reads them.
#[test]
fn the_import_rule_vectors_reach_both_answers() {
    let conflicts = listen_conflict_vectors();
    assert!(conflicts.iter().any(|v| v["conflict"] == json!(true)));
    assert!(conflicts.iter().any(|v| v["conflict"] == json!(false)));
    let listens = listen_refusal_vectors();
    assert!(listens.iter().any(|v| v["refused"] == json!(true)));
    assert!(listens.iter().any(|v| v["refused"] == json!(false)));
    let modes = modes_requiring_rules();
    assert!(!modes.is_empty() && !modes.contains(&spelled(&StreamTlsMode::None)));
    let tls = upstream_tls_vectors();
    assert!(tls.iter().any(|v| v["refused"] == json!(true)));
    assert!(tls.iter().any(|v| v["refused"] == json!(false)));
    let fixed = fixed_name_vectors();
    assert!(fixed.iter().any(|v| v["refused"] == json!(true)));
    assert!(fixed.iter().any(|v| v["refused"] == json!(false)));
    assert!(pem_samples()
        .iter()
        .any(|pem| pem_refusals(pem) == (false, false)));
    assert!(pem_samples()
        .iter()
        .any(|pem| pem_refusals(pem) == (true, true)));
}
