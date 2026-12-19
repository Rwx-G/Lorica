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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use chrono::Utc;
use lorica_config::models::{
    is_unexposed_udp_listen_address, udp_exposure_check, OnUdp, Stream, StreamMatchRule,
    StreamMatcher, StreamMatcherKind, StreamProtocol, StreamProxyProtocol, StreamTlsMode,
    StreamTlsTerminate, StreamUpstreamTls, UdpSettings, TCP_ENGINE_FIELDS,
    UDP_EXPOSED_SOURCE_SESSION_CAP_MAX,
};
use lorica_stream::{BindFailureKind, BindStateKind, CeilingBound};
use serde::Serialize;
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
