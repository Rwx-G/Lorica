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

//! Protocol detection on a `detect` stream (Story 12.15): the closed set
//! of signatures a client's first bytes are read against, and the rule
//! they choose.
//!
//! Each [`StreamMatcherKind`] has one [`signature`], which answers
//! [`Signature::Match`], [`Signature::NeedMore`] or [`Signature::NoMatch`]
//! on the bytes read so far. The signatures are disjoint, so the first
//! match wins whatever the order of the stream's rules:
//!
//! - TLS (`tls`, `no_sni`) opens with a handshake record, `0x16 0x03`,
//!   read by [`crate::tls::client_hello::parse`] exactly as a
//!   passthrough stream reads it; the rule is then the one
//!   [`crate::tls::matcher::select`] picks by server name and ALPN.
//! - RDP opens with a TPKT header, `0x03 0x00`, whose length is at most
//!   [`RDP_MAX_TPKT_LEN`], so its third byte is `0x00` or `0x01`.
//! - PostgreSQL opens with a big-endian int32 length whose two high bytes
//!   are zero ([`POSTGRESQL_MAX_STARTUP_LEN`] is below 2^16).
//! - OpenVPN opens with a 2-byte length from [`OPENVPN_MIN_RESET_LEN`] to
//!   [`OPENVPN_MAX_RESET_LEN`], so never two zero bytes nor two printable
//!   ASCII bytes, then an opcode byte that no other signature has third
//!   (RDP's third byte is its length's high byte, too small to be one).
//! - SSH opens with `S`, HTTP/2 with `PRI *` (no RFC 9110 method is
//!   `PRI`), HTTP/1.x with a method of [`HTTP1_METHODS`].
//!
//! A `silent_client` rule matches no byte: it fires on time, when the
//! client has sent nothing for its `after_ms`, which is the engine's to
//! watch ([`silent_client_rule`]).
//!
//! No I/O and no clock here: the deadline, the socket and the byte bound
//! (the ClientHello buffer, [`crate::tls::client_hello::CLIENTHELLO_BUFFER`])
//! are the engine's.

use lorica_config::models::{StreamMatchRule, StreamMatcher, StreamMatcherKind};

use crate::tls::client_hello::{parse, ClientHelloError, Parsed};
use crate::tls::matcher;

/// The request methods an `http1` matcher recognises: the methods RFC
/// 9110 section 9 defines, and `PATCH` (RFC 5789). A request line opens
/// with one of them followed by a space (RFC 9112 section 3).
pub const HTTP1_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];

/// The HTTP/2 client connection preface (RFC 9113 section 3.4).
pub const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// What an SSH client sends first: its identification string opens with
/// `SSH-` (RFC 4253 section 4.2).
pub const SSH_PREFIX: &[u8] = b"SSH-";

/// The request code of a PostgreSQL SSLRequest (PostgreSQL protocol,
/// "Message Formats").
pub const POSTGRESQL_SSL_REQUEST: u32 = 80_877_103;

/// The request code of a PostgreSQL GSSENCRequest.
pub const POSTGRESQL_GSSENC_REQUEST: u32 = 80_877_104;

/// The request code of a PostgreSQL CancelRequest.
pub const POSTGRESQL_CANCEL_REQUEST: u32 = 80_877_102;

/// The length of a PostgreSQL SSLRequest or GSSENCRequest: its length
/// and its code.
pub const POSTGRESQL_REQUEST_LEN: u32 = 8;

/// The shortest PostgreSQL CancelRequest: length, code, process id and
/// the 4-byte secret key of protocol 3.0.
pub const POSTGRESQL_CANCEL_MIN_LEN: u32 = 16;

/// The longest PostgreSQL CancelRequest: protocol 3.2 (PostgreSQL 18)
/// carries a secret key of up to 256 bytes (PostgreSQL protocol,
/// "Message Formats", BackendKeyData and CancelRequest) after the 12
/// bytes of length, code and process id.
pub const POSTGRESQL_CANCEL_MAX_LEN: u32 = 12 + 256;

/// The major protocol version of a StartupMessage the `postgresql`
/// matcher recognises, the high 16 bits of its version code.
pub const POSTGRESQL_PROTOCOL_MAJOR: u32 = 3;

/// The longest StartupMessage accepted, the server's own limit
/// (`MAX_STARTUP_PACKET_LENGTH` in PostgreSQL's `libpq/pqcomm.h`).
pub const POSTGRESQL_MAX_STARTUP_LEN: u32 = 10_000;

/// The TPKT version byte (ITU-T T.123 section 8).
pub const TPKT_VERSION: u8 = 3;

/// The 4-byte TPKT header (ITU-T T.123 section 8): version, reserved,
/// and the big-endian length of the whole packet.
const TPKT_HEADER_LEN: u16 = 4;

/// The shortest X.224 Connection Request TPDU length indicator: the
/// fixed part past the indicator byte itself, code, DST-REF, SRC-REF
/// and class (ITU-T X.224 section 13.3.1).
const X224_CR_MIN_LI: u8 = 6;

/// The largest X.224 length indicator, which is one byte and keeps 255
/// for an extension no RDP client sends (ITU-T X.224 section 13.2.1).
const X224_MAX_LI: u8 = 254;

/// The shortest TPKT packet carrying an X.224 Connection Request: the
/// TPKT header, the length indicator byte and the CR's fixed part.
pub const RDP_MIN_TPKT_LEN: u16 = TPKT_HEADER_LEN + 1 + X224_CR_MIN_LI as u16;

/// The longest TPKT packet carrying an X.224 Connection Request: RDP
/// sends the whole request (cookie or routing token, negotiation request,
/// correlation info) inside the TPDU's header (MS-RDPBCGR 2.2.1.1), whose
/// length indicator is one byte.
pub const RDP_MAX_TPKT_LEN: u16 = TPKT_HEADER_LEN + 1 + X224_MAX_LI as u16;

/// The X.224 Connection Request TPDU code with a credit of 0, as RDP
/// sends it (ITU-T X.224 section 13.3.1, MS-RDPBCGR 2.2.1.1).
pub const X224_CONNECTION_REQUEST: u8 = 0xE0;

/// OpenVPN's `P_CONTROL_HARD_RESET_CLIENT_V2` opcode (`ssl_pkt.h`).
pub const OPENVPN_HARD_RESET_CLIENT_V2: u8 = 7;

/// OpenVPN's `P_CONTROL_HARD_RESET_CLIENT_V3` opcode, the
/// `tls-crypt-v2` client's first packet.
pub const OPENVPN_HARD_RESET_CLIENT_V3: u8 = 10;

/// The opcode sits in the high 5 bits of OpenVPN's first packet byte,
/// the key id in the low 3.
const OPENVPN_OPCODE_SHIFT: u8 = 3;

/// The shortest hard reset an OpenVPN client sends over TCP, past its
/// 2-byte length: the opcode byte, the 8-byte session id, an empty ack
/// array's length byte and the 4-byte packet id.
pub const OPENVPN_MIN_RESET_LEN: u16 = 14;

/// The longest hard reset accepted. A client's reset carries no TLS
/// record: past the fields of [`OPENVPN_MIN_RESET_LEN`] it holds at most
/// a `tls-auth` or `tls-crypt` wrap (an HMAC of up to 64 bytes, a packet
/// id and a timestamp), early-negotiation TLVs and, for
/// `P_CONTROL_HARD_RESET_CLIENT_V3`, the wrapped client key of
/// `tls-crypt-v2`, at most `TLS_CRYPT_V2_MAX_WKC_LEN` (1024 bytes,
/// OpenVPN's `tls_crypt.h`). Twice that bounds them all, and stays below
/// the smallest length two printable ASCII bytes spell, so no text line
/// reads as a reset.
pub const OPENVPN_MAX_RESET_LEN: u16 = 2048;

/// The smallest big-endian `u16` two printable ASCII bytes (from `0x20`)
/// spell.
const PRINTABLE_PAIR_MIN: u16 = 0x2020;

// The PostgreSQL signature reads a length whose two high bytes are zero.
const _: () = assert!(POSTGRESQL_MAX_STARTUP_LEN < 1 << 16);
// No text opens an OpenVPN reset.
const _: () = assert!(OPENVPN_MAX_RESET_LEN < PRINTABLE_PAIR_MIN);
// RDP's third byte, its length's high byte, is never an OpenVPN opcode
// byte (the lowest is V2's, key id 0), and OpenVPN's first byte, its
// length's high byte, never RDP's TPKT version: the two are disjoint.
const _: () =
    assert!(RDP_MAX_TPKT_LEN >> 8 < (OPENVPN_HARD_RESET_CLIENT_V2 << OPENVPN_OPCODE_SHIFT) as u16);
const _: () = assert!(OPENVPN_HARD_RESET_CLIENT_V2 < OPENVPN_HARD_RESET_CLIENT_V3);

/// A signature's answer on the bytes read so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    /// The bytes carry the protocol's opening.
    Match,
    /// The bytes are a prefix of the protocol's opening.
    NeedMore,
    /// The bytes cannot be the protocol's opening.
    NoMatch,
}

/// The answer of `kind`'s signature on `bytes`, the client's first bytes
/// read so far. Both TLS kinds answer for a TLS ClientHello: which of
/// them routes it is the TLS matcher's choice ([`detect`]). A
/// `silent_client` matches no byte.
pub fn signature(kind: StreamMatcherKind, bytes: &[u8]) -> Signature {
    match kind {
        StreamMatcherKind::Tls | StreamMatcherKind::NoSni => tls(bytes),
        StreamMatcherKind::Http1 => http1(bytes),
        StreamMatcherKind::Http2 => prefix(HTTP2_PREFACE, bytes),
        StreamMatcherKind::Ssh => prefix(SSH_PREFIX, bytes),
        StreamMatcherKind::Postgresql => postgresql(bytes),
        StreamMatcherKind::Rdp => rdp(bytes),
        StreamMatcherKind::Openvpn => openvpn(bytes),
        StreamMatcherKind::SilentClient => {
            if bytes.is_empty() {
                Signature::NeedMore
            } else {
                Signature::NoMatch
            }
        }
    }
}

/// What the bytes read so far decide on a detect stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection<'r> {
    /// Some rule may still match: read on.
    NeedMore,
    /// No rule of the stream can match: the connection is refused
    /// `no_match`.
    NoMatch,
    /// A complete ClientHello, with the TLS rule it matches; `None` when
    /// no `tls` or `no_sni` rule does, which refuses it `no_match`.
    Tls {
        /// What the ClientHello carries.
        parsed: Parsed,
        /// The rule [`crate::tls::matcher::select`] picked.
        rule: Option<&'r StreamMatchRule>,
    },
    /// A protocol signature matched: its rule.
    Protocol(&'r StreamMatchRule),
}

/// What `bytes`, the client's first bytes, decide among `rules`, the
/// detect stream's rules. Only the kinds the stream has rules for are
/// read; no byte yet is always [`Detection::NeedMore`], whatever the
/// rules, since a silent client is decided by time.
pub fn detect<'r>(rules: &'r [StreamMatchRule], bytes: &[u8]) -> Detection<'r> {
    if bytes.is_empty() {
        return Detection::NeedMore;
    }
    let mut need_more = false;
    if rules.iter().any(|rule| rule.matcher.kind().reads_tls()) {
        match parse(bytes) {
            Ok(parsed) => {
                let rule = matcher::select(rules, parsed.server_name.as_deref(), &parsed.alpn);
                return Detection::Tls { parsed, rule };
            }
            Err(ClientHelloError::NeedMore) => need_more = true,
            Err(ClientHelloError::Invalid(_)) => {}
        }
    }
    for rule in rules.iter().filter(|rule| !rule.matcher.kind().reads_tls()) {
        match signature(rule.matcher.kind(), bytes) {
            Signature::Match => return Detection::Protocol(rule),
            Signature::NeedMore => need_more = true,
            Signature::NoMatch => {}
        }
    }
    if need_more {
        Detection::NeedMore
    } else {
        Detection::NoMatch
    }
}

/// [`detect`] within a byte bound: bytes that fill `bound` still
/// undecided are [`Detection::NoMatch`], so no client holds the read open
/// by sending a prefix that never resolves.
pub fn decide<'r>(rules: &'r [StreamMatchRule], bytes: &[u8], bound: usize) -> Detection<'r> {
    match detect(rules, bytes) {
        Detection::NeedMore if bytes.len() >= bound => Detection::NoMatch,
        decided => decided,
    }
}

/// The stream's `silent_client` rule and its `after_ms`, if it has one.
pub fn silent_client_rule(rules: &[StreamMatchRule]) -> Option<(&StreamMatchRule, u32)> {
    rules.iter().find_map(|rule| match rule.matcher {
        StreamMatcher::SilentClient { after_ms } => Some((rule, after_ms)),
        _ => None,
    })
}

fn tls(bytes: &[u8]) -> Signature {
    match parse(bytes) {
        Ok(_) => Signature::Match,
        Err(ClientHelloError::NeedMore) => Signature::NeedMore,
        Err(ClientHelloError::Invalid(_)) => Signature::NoMatch,
    }
}

/// `bytes` against a fixed opening.
fn prefix(opening: &[u8], bytes: &[u8]) -> Signature {
    if bytes.starts_with(opening) {
        Signature::Match
    } else if opening.starts_with(bytes) {
        Signature::NeedMore
    } else {
        Signature::NoMatch
    }
}

fn http1(bytes: &[u8]) -> Signature {
    let mut need_more = false;
    for method in HTTP1_METHODS.iter().map(|method| method.as_bytes()) {
        let (head, rest) = bytes.split_at(bytes.len().min(method.len()));
        if !method.starts_with(head) {
            continue;
        }
        match rest.first() {
            Some(b' ') => return Signature::Match,
            Some(_) => {}
            None => need_more = true,
        }
    }
    if need_more {
        Signature::NeedMore
    } else {
        Signature::NoMatch
    }
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn postgresql(bytes: &[u8]) -> Signature {
    // The length is at most POSTGRESQL_MAX_STARTUP_LEN, so its two high
    // bytes are zero: refuse as soon as either is read.
    if bytes.iter().take(2).any(|&b| b != 0) {
        return Signature::NoMatch;
    }
    if bytes.len() < 8 {
        return Signature::NeedMore;
    }
    let length = be32(&bytes[..4]);
    let code = be32(&bytes[4..8]);
    let fits = match code {
        POSTGRESQL_SSL_REQUEST | POSTGRESQL_GSSENC_REQUEST => length == POSTGRESQL_REQUEST_LEN,
        POSTGRESQL_CANCEL_REQUEST => {
            (POSTGRESQL_CANCEL_MIN_LEN..=POSTGRESQL_CANCEL_MAX_LEN).contains(&length)
        }
        version => {
            version >> 16 == POSTGRESQL_PROTOCOL_MAJOR
                && length > POSTGRESQL_REQUEST_LEN
                && length <= POSTGRESQL_MAX_STARTUP_LEN
        }
    };
    if fits {
        Signature::Match
    } else {
        Signature::NoMatch
    }
}

fn rdp(bytes: &[u8]) -> Signature {
    if bytes.first().is_some_and(|&b| b != TPKT_VERSION) || bytes.get(1).is_some_and(|&b| b != 0) {
        return Signature::NoMatch;
    }
    // Refused as soon as the length's high byte says it is too long.
    if bytes
        .get(2)
        .is_some_and(|&high| u16::from(high) > RDP_MAX_TPKT_LEN >> 8)
    {
        return Signature::NoMatch;
    }
    if bytes.len() < 4 {
        return Signature::NeedMore;
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]);
    if !(RDP_MIN_TPKT_LEN..=RDP_MAX_TPKT_LEN).contains(&length) {
        return Signature::NoMatch;
    }
    // Byte 4 is the X.224 length indicator, which must fit the packet,
    // byte 5 the TPDU code.
    match bytes.get(4) {
        None => return Signature::NeedMore,
        Some(&li) if li < X224_CR_MIN_LI || TPKT_HEADER_LEN + 1 + u16::from(li) > length => {
            return Signature::NoMatch
        }
        Some(_) => {}
    }
    match bytes.get(5) {
        None => Signature::NeedMore,
        Some(&X224_CONNECTION_REQUEST) => Signature::Match,
        Some(_) => Signature::NoMatch,
    }
}

fn openvpn(bytes: &[u8]) -> Signature {
    // Refused as soon as the length's high byte says it is too long.
    if bytes
        .first()
        .is_some_and(|&high| u16::from(high) > OPENVPN_MAX_RESET_LEN >> 8)
    {
        return Signature::NoMatch;
    }
    if bytes.len() >= 2
        && !(OPENVPN_MIN_RESET_LEN..=OPENVPN_MAX_RESET_LEN)
            .contains(&u16::from_be_bytes([bytes[0], bytes[1]]))
    {
        return Signature::NoMatch;
    }
    // A client's hard reset opens its session, on key id 0.
    match bytes.get(2) {
        None => Signature::NeedMore,
        Some(&opcode)
            if opcode == OPENVPN_HARD_RESET_CLIENT_V2 << OPENVPN_OPCODE_SHIFT
                || opcode == OPENVPN_HARD_RESET_CLIENT_V3 << OPENVPN_OPCODE_SHIFT =>
        {
            Signature::Match
        }
        Some(_) => Signature::NoMatch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Every matcher kind, from the model's own list.
    fn kinds() -> impl Iterator<Item = StreamMatcherKind> {
        StreamMatcherKind::all().iter().copied()
    }

    /// The first flight of a rustls client naming `server` (an IP literal
    /// sends no SNI) and offering `alpn`.
    fn client_hello(server: &str, alpn: &[&str]) -> Vec<u8> {
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("test setup: versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        let mut client = rustls::ClientConnection::new(
            Arc::new(config),
            rustls::pki_types::ServerName::try_from(server.to_owned()).expect("test setup: name"),
        )
        .expect("test setup: client");
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("in memory");
        }
        wire
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("test vector")
            })
            .collect()
    }

    /// A PostgreSQL StartupMessage for protocol 3.0 (PostgreSQL protocol,
    /// "Message Formats": Int32 length, Int32 196608, then name/value
    /// pairs and a terminating zero).
    fn startup_message() -> Vec<u8> {
        let params = b"user\0postgres\0database\0postgres\0\0";
        let length = u32::try_from(8 + params.len()).unwrap();
        let mut message = length.to_be_bytes().to_vec();
        message.extend_from_slice(&196_608u32.to_be_bytes());
        message.extend_from_slice(params);
        message
    }

    /// Byte vectors each kind must match, from the protocols' documents.
    fn positives(kind: StreamMatcherKind) -> Vec<Vec<u8>> {
        match kind {
            StreamMatcherKind::Tls => vec![
                client_hello("db.example.com", &[]),
                // PostgreSQL 17 direct SSL: a ClientHello with ALPN
                // `postgresql` (PostgreSQL protocol, "SSL Session
                // Encryption").
                client_hello("db.example.com", &["postgresql"]),
            ],
            StreamMatcherKind::NoSni => vec![client_hello("192.0.2.10", &[])],
            StreamMatcherKind::Http1 => HTTP1_METHODS
                .iter()
                .map(|method| format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
                .map(String::into_bytes)
                .collect(),
            // RFC 9113 section 3.4, the preface in hex.
            StreamMatcherKind::Http2 => {
                vec![hex("505249202a20485454502f322e300d0a0d0a534d0d0a0d0a \
                 000000040000000000")]
            }
            // RFC 4253 section 4.2: SSH-protoversion-softwareversion CR LF.
            StreamMatcherKind::Ssh => vec![b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()],
            StreamMatcherKind::Postgresql => vec![
                // SSLRequest: Int32(8) Int32(80877103).
                hex("00000008 04d2162f"),
                // GSSENCRequest: Int32(8) Int32(80877104).
                hex("00000008 04d21630"),
                // CancelRequest: Int32(16) Int32(80877102) pid key, the
                // 4-byte key of protocol 3.0.
                hex("00000010 04d2162e 00001f40 0badc0de"),
                // Protocol 3.2 (PostgreSQL 18): a 256-byte key.
                [hex("0000010c 04d2162e 00001f40"), vec![0x5a; 256]].concat(),
                startup_message(),
            ],
            // TPKT (T.123) of 19 bytes, X.224 CR (LI 14, code 0xE0,
            // DST-REF, SRC-REF, class 0), then an RDP negotiation request
            // (MS-RDPBCGR 2.2.1.1.1) asking for TLS and CredSSP.
            StreamMatcherKind::Rdp => vec![hex("03000013 0ee000000000 00 0100080003000000")],
            StreamMatcherKind::Openvpn => vec![
                // Length 14, P_CONTROL_HARD_RESET_CLIENT_V2 key id 0
                // (0x38), session id, empty ack array, packet id 0.
                hex("000e 38 0102030405060708 00 00000000"),
                // P_CONTROL_HARD_RESET_CLIENT_V3 (0x50), with a payload.
                [hex("0040 50 0102030405060708 00 00000000"), vec![0x5a; 50]].concat(),
                // Length 0x0300 with a session id whose second and third
                // bytes read, as RDP, as an X.224 length indicator and a
                // Connection Request code: the overlap of the two
                // signatures before RDP's length was bounded.
                [
                    hex("0300 38 010ee00405060708 00 00000000"),
                    vec![0x5a; 0x0300 - 14],
                ]
                .concat(),
            ],
            StreamMatcherKind::SilentClient => vec![Vec::new()],
        }
    }

    #[test]
    fn every_kind_matches_its_vectors_and_asks_for_more_on_their_prefixes() {
        for kind in kinds() {
            for vector in positives(kind) {
                if kind == StreamMatcherKind::SilentClient {
                    // Matched by time, never by a byte.
                    assert_eq!(signature(kind, &vector), Signature::NeedMore);
                    continue;
                }
                assert_eq!(
                    signature(kind, &vector),
                    Signature::Match,
                    "{kind:?} {vector:02x?}"
                );
                let decisive = (1..=vector.len())
                    .find(|&end| signature(kind, &vector[..end]) == Signature::Match)
                    .expect("a match");
                for end in 0..decisive {
                    assert_eq!(
                        signature(kind, &vector[..end]),
                        Signature::NeedMore,
                        "{kind:?}: a prefix of {end} bytes"
                    );
                }
            }
        }
    }

    /// The Design Notes' disjointness: no positive vector of one kind
    /// matches another kind's signature. The two TLS kinds share the TLS
    /// signature; the matcher chooses between them.
    #[test]
    fn no_vector_of_one_kind_matches_another_kind() {
        for kind in kinds() {
            for vector in positives(kind) {
                for other in kinds().filter(|&other| other != kind) {
                    if kind.reads_tls() && other.reads_tls() {
                        continue;
                    }
                    assert_ne!(
                        signature(other, &vector),
                        Signature::Match,
                        "a {kind:?} vector matches {other:?}: {vector:02x?}"
                    );
                }
            }
        }
    }

    /// Bytes no kind matches: text lines and server banners (a text line
    /// whose third byte is `8` or `P`, an OpenVPN opcode byte, included),
    /// and each binary signature just past one of its bounds.
    #[test]
    fn bytes_no_protocol_opens_with_match_no_kind() {
        let text: Vec<&[u8]> = vec![
            b"hello\r\n",
            b"220 mail.example.com ESMTP\r\n",
            b"+OK POP3 server ready\r\n",
            b"* OK IMAP4rev1 ready\r\n",
            b"RFB 003.008\n",
            b"EHLO client.example.com\r\n",
            b"UPPER CASE LINE\r\n",
            b"ab8 third byte eight\r\n",
            b"\r\nGET / HTTP/1.1\r\n",
            b"PRI * HTTP/1.1\r\n",
            b"GET\t/ HTTP/1.1\r\n",
            b"get / HTTP/1.1\r\n",
            b"SSH2.0\r\n",
        ];
        let mut refused: Vec<Vec<u8>> = text.into_iter().map(<[u8]>::to_vec).collect();
        refused.extend([
            b"\xde\xad\xbe\xef garbage".to_vec(),
            vec![0xff; 64],
            // A PostgreSQL protocol 2 startup and an oversized one.
            [hex("00000010 00020000"), vec![0; 8]].concat(),
            hex("00002711 00030000"),
            // CancelRequests of 15 and 269 bytes, around its bounds.
            [hex("0000000f 04d2162e 00001f40"), vec![0x5a; 3]].concat(),
            [hex("0000010d 04d2162e 00001f40"), vec![0x5a; 257]].concat(),
            // A TPKT carrying an X.224 Connection Confirm (0xD0).
            hex("03000013 0ed000000000 00"),
            // A Connection Request in a TPKT one byte too long, and with
            // length indicators past the packet or below the fixed part.
            [hex("03000104 ffe000000000 00"), vec![0; 249]].concat(),
            hex("03000013 0fe000000000 00 0100080003000000"),
            hex("03000013 05e000000000 00 0100080003000000"),
            // An OpenVPN server's reset (opcode 8), a client reset on
            // key id 1, and client resets one byte and one high byte too
            // long.
            hex("000e 40 0102030405060708 00 00000000"),
            hex("000e 39 0102030405060708 00 00000000"),
            [
                hex("0801 38 0102030405060708 00 00000000"),
                vec![0; 0x0801 - 14],
            ]
            .concat(),
            hex("0900 38 0102030405060708 00 00000000"),
        ]);
        for bytes in &refused {
            for kind in kinds() {
                assert_eq!(
                    signature(kind, bytes),
                    Signature::NoMatch,
                    "{kind:?}: {bytes:02x?}"
                );
            }
        }
    }

    fn rule(name: &str, matcher: StreamMatcher) -> StreamMatchRule {
        StreamMatchRule {
            name: name.to_string(),
            matcher,
        }
    }

    fn tls_rule(name: &str, server_names: &[&str], alpn: &[&str]) -> StreamMatchRule {
        rule(
            name,
            StreamMatcher::Tls {
                server_names: server_names.iter().map(|n| n.to_string()).collect(),
                alpn: alpn.iter().map(|a| a.to_string()).collect(),
            },
        )
    }

    /// One rule per protocol kind, plus TLS rules for `db.example.com`
    /// with and without ALPN `postgresql`.
    fn every_protocol_rule() -> Vec<StreamMatchRule> {
        let mut rules = vec![
            tls_rule("pg-direct", &["db.example.com"], &["postgresql"]),
            tls_rule("web", &["db.example.com"], &[]),
        ];
        rules.extend(
            kinds()
                .filter(|kind| !kind.reads_tls() && *kind != StreamMatcherKind::SilentClient)
                .map(|kind| rule(kind.as_str(), StreamMatcher::of_kind(kind))),
        );
        rules
    }

    fn routed<'r>(detection: &Detection<'r>) -> Option<&'r str> {
        match detection {
            Detection::Tls { rule, .. } => rule.map(|r| r.name.as_str()),
            Detection::Protocol(rule) => Some(rule.name.as_str()),
            Detection::NeedMore | Detection::NoMatch => None,
        }
    }

    #[test]
    fn each_protocol_reaches_its_own_rule_whatever_the_rule_order() {
        let mut rules = every_protocol_rule();
        for reversed in [false, true] {
            if reversed {
                rules.reverse();
            }
            for kind in kinds().filter(|kind| !kind.reads_tls()) {
                for vector in positives(kind) {
                    let detection = detect(&rules, &vector);
                    if kind == StreamMatcherKind::SilentClient {
                        assert_eq!(detection, Detection::NeedMore);
                        continue;
                    }
                    assert_eq!(routed(&detection), Some(kind.as_str()), "{kind:?}");
                }
            }
        }
    }

    /// TLS by SNI, and PostgreSQL 17 direct SSL by SNI and ALPN
    /// `postgresql`, each in its own case.
    #[test]
    fn a_client_hello_is_routed_by_its_server_name_and_alpn() {
        let rules = every_protocol_rule();
        let by_sni = detect(&rules, &client_hello("db.example.com", &["h2"]));
        assert_eq!(routed(&by_sni), Some("web"));
        let Detection::Tls { parsed, .. } = &by_sni else {
            panic!("a TLS detection: {by_sni:?}");
        };
        assert_eq!(parsed.server_name.as_deref(), Some("db.example.com"));

        let direct = detect(&rules, &client_hello("db.example.com", &["postgresql"]));
        assert_eq!(routed(&direct), Some("pg-direct"));

        let elsewhere = detect(&rules, &client_hello("other.example.com", &[]));
        assert!(
            matches!(elsewhere, Detection::Tls { rule: None, .. }),
            "{elsewhere:?}"
        );
    }

    #[test]
    fn a_postgresql_ssl_request_and_a_startup_message_each_reach_the_postgresql_rule() {
        let rules = every_protocol_rule();
        let ssl_request = hex("00000008 04d2162f");
        assert_eq!(routed(&detect(&rules, &ssl_request)), Some("postgresql"));
        assert_eq!(
            routed(&detect(&rules, &startup_message())),
            Some("postgresql")
        );
    }

    #[test]
    fn a_client_hello_without_a_tls_rule_is_no_match() {
        let rules = vec![rule("ssh", StreamMatcher::Ssh {})];
        assert_eq!(
            detect(&rules, &client_hello("db.example.com", &[])),
            Detection::NoMatch
        );
    }

    #[test]
    fn random_bytes_are_no_match_and_no_byte_yet_is_need_more() {
        let rules = every_protocol_rule();
        assert_eq!(detect(&rules, b"\xde\xad\xbe\xef"), Detection::NoMatch);
        assert_eq!(detect(&rules, b""), Detection::NeedMore);
        let silent_only = vec![rule(
            "banner",
            StreamMatcher::SilentClient { after_ms: 2_000 },
        )];
        assert_eq!(detect(&silent_only, b""), Detection::NeedMore);
        assert_eq!(detect(&silent_only, b"x"), Detection::NoMatch);
    }

    #[test]
    fn a_detect_stream_refuses_only_the_kinds_it_has_rules_for() {
        let rules = vec![rule("ssh", StreamMatcher::Ssh {})];
        assert_eq!(detect(&rules, b"GET / HTTP/1.1\r\n"), Detection::NoMatch);
        assert_eq!(detect(&rules, b"SS"), Detection::NeedMore);
    }

    #[test]
    fn bytes_still_undecided_at_the_bound_are_no_match() {
        let rules = every_protocol_rule();
        assert_eq!(decide(&rules, b"SS", 3), Detection::NeedMore);
        assert_eq!(decide(&rules, b"SS", 2), Detection::NoMatch);
        // The engine's bound, the ClientHello buffer: a hello that would
        // still need more is refused by the TLS reader before it fills.
        let bound = crate::tls::client_hello::CLIENTHELLO_BUFFER;
        let mut truncated = client_hello("db.example.com", &[]);
        truncated.truncate(truncated.len() - 1);
        assert_eq!(decide(&rules, &truncated, bound), Detection::NeedMore);
        assert_eq!(
            decide(&rules, &truncated, truncated.len()),
            Detection::NoMatch
        );
    }

    #[test]
    fn the_silent_client_rule_is_found_with_its_delay() {
        let rules = vec![
            rule("pg", StreamMatcher::Postgresql {}),
            rule("smtp", StreamMatcher::SilentClient { after_ms: 1_500 }),
        ];
        let (found, after_ms) = silent_client_rule(&rules).expect("a silent rule");
        assert_eq!((found.name.as_str(), after_ms), ("smtp", 1_500));
        assert!(silent_client_rule(&rules[..1]).is_none());
    }
}
