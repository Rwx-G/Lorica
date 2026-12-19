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
//! suite replays.

use std::net::{IpAddr, Ipv4Addr};

use chrono::Utc;
use lorica_config::models::{
    OnUdp, Stream, StreamMatchRule, StreamMatcher, StreamMatcherKind, StreamProtocol,
    StreamProxyProtocol, StreamTlsMode, StreamTlsTerminate, StreamUpstreamTls, TCP_ENGINE_FIELDS,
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
}
