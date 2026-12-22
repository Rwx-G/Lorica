// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Which upstream responses a route's `compression_enabled` encodes, and
//! with which of the route's `compression_encodings`.
//!
//! The forked compression context would encode any status and any
//! `application/` type once given a level. That is too wide for a proxy
//! in front of arbitrary backends: a `206` would keep a `Content-Range`
//! that no longer describes its body, and a binary download would lose
//! its `Content-Length` and with it resuming. The policy here is applied
//! before the context is handed the encoding.
//!
//! A body without `Content-Length` may be a stream: a long poll, a log
//! tail, a page the backend writes as it renders. The encoders emit
//! nothing until they have filled a block or the body ends, so such a
//! body is compressed with a flush after every chunk, which hands each
//! one to the client as it comes. Until 1.11.0 it was not compressed at
//! all. Event streams and gRPC stay out whatever their framing: their
//! clients read the wire format, not just the bytes.
//!
//! The context also picks the first coding the client lists, ignoring
//! its quality values, so `gzip;q=0` got gzip. The encoding is chosen
//! here instead, by the route's order among the codings the client
//! accepts ([`negotiate_encoding`]), and handed to the context.
//!
//! On a route with a response-body rewrite, a response the rewrite may
//! rewrite ([`rewrite_may_apply`]) is compressed after the rewrite, by a
//! context of the proxy's own, rather than by the session's, which runs
//! before it and would hand it an encoded body.

use std::collections::HashMap;

use http::HeaderValue;
use lorica_cache::cache_control::CacheControl;
use lorica_config::models::{CompressionEncoding, Route};
use lorica_core::protocols::http::compression::Algorithm;
use lorica_http::{RequestHeader, ResponseHeader};
use lorica_proxy::ResponseCompression;

use super::mirror_rewrite::{is_stream_content_type, should_rewrite_response};

/// Statuses whose body is compressed, as nginx's gzip filter does.
const COMPRESSED_STATUSES: &[u16] = &[200, 403, 404];

/// Media types compressed besides `text/*` and the `+json` / `+xml`
/// structured suffixes: the textual `application/` types, and the
/// image and font formats that are not compressed already.
const COMPRESSED_MEDIA_TYPES: &[&str] = &[
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/xml",
    "application/wasm",
    "application/vnd.ms-fontobject",
    "image/x-icon",
    "image/vnd.microsoft.icon",
    "font/ttf",
    "font/otf",
];

/// Structured syntax suffixes (RFC 6839) that mark a textual type.
const COMPRESSED_SUFFIXES: &[&str] = &["+json", "+xml"];

/// Whether a route with `compression_enabled` compresses `upstream_response`.
///
/// The context still applies its own checks on top: the backend must not
/// have encoded the body, and a declared `Content-Length` must be at
/// least 20 bytes.
pub(crate) fn compresses_response(upstream_response: &ResponseHeader) -> bool {
    if !COMPRESSED_STATUSES.contains(&upstream_response.status.as_u16()) {
        return false;
    }
    if CacheControl::from_resp_headers(upstream_response)
        .is_some_and(|cache_control| cache_control.has_key("no-transform"))
    {
        return false;
    }
    upstream_response
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_compressible_content_type)
}

fn is_compressible_content_type(content_type: &str) -> bool {
    if is_stream_content_type(content_type) {
        return false;
    }
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    media_type
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("text/"))
        || COMPRESSED_MEDIA_TYPES
            .iter()
            .any(|t| media_type.eq_ignore_ascii_case(t))
        || COMPRESSED_SUFFIXES.iter().any(|s| {
            media_type.len() > s.len()
                && media_type
                    .get(media_type.len() - s.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(s))
        })
}

/// How `route` compresses `upstream_response`, a response it compresses,
/// for the client that sent `client_request`: the first of its encodings
/// the client accepts, at that encoding's level, or no encoding at all.
/// With no encoding the level is the route's first encoding's, which only
/// keeps the context on so the response still says
/// `Vary: Accept-Encoding`. A body of undeclared length is flushed after
/// every chunk.
pub(crate) fn route_response_compression(
    route: &Route,
    client_request: &RequestHeader,
    upstream_response: &ResponseHeader,
) -> ResponseCompression {
    let encoding = negotiate_encoding(
        client_request
            .headers
            .get_all(http::header::ACCEPT_ENCODING)
            .iter(),
        &route.compression_encodings,
    );
    let level_of = encoding
        .or_else(|| route.compression_encodings.first().copied())
        .unwrap_or(CompressionEncoding::Gzip);
    ResponseCompression {
        encoding: encoding.map(algorithm),
        level: route.compression_level(level_of),
        flush_each_chunk: !upstream_response
            .headers
            .contains_key(http::header::CONTENT_LENGTH),
    }
}

/// Whether the response-body rewrite of `route` may rewrite
/// `upstream_response`, so compression must wait for it.
///
/// The rewrite is decided in `response_filter` on the header as it
/// leaves: after the route's header overrides, and only while the cache
/// is not in play. Here is the header as the backend sent it, so the
/// answer leans to yes: whenever the route's own headers or its security
/// preset (`preset_headers`) set or remove `Content-Type` or
/// `Content-Encoding`, the two headers the rewrite reads. The caller has
/// already set aside a response the cache stores. A wrong yes costs the
/// compression of that one response; a wrong no would compress a body the
/// rewrite then refuses, and the rewrite would not happen.
pub(crate) fn rewrite_may_apply(
    route: &Route,
    preset_headers: Option<&HashMap<String, String>>,
    client_request: &RequestHeader,
    upstream_response: &ResponseHeader,
) -> bool {
    let Some(rewrite) = route.response_rewrite.as_ref() else {
        return false;
    };
    if client_request.method.as_str().eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let read_by_the_rewrite = |name: &str| {
        name.eq_ignore_ascii_case(http::header::CONTENT_TYPE.as_str())
            || name.eq_ignore_ascii_case(http::header::CONTENT_ENCODING.as_str())
    };
    let overridden = route
        .response_headers
        .keys()
        .any(|n| read_by_the_rewrite(n))
        || route
            .response_headers_remove
            .iter()
            .any(|n| read_by_the_rewrite(n))
        || preset_headers.is_some_and(|h| h.keys().any(|n| read_by_the_rewrite(n)));
    if overridden {
        return true;
    }
    let header = |name: http::header::HeaderName| {
        upstream_response
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    should_rewrite_response(
        rewrite,
        header(http::header::CONTENT_TYPE),
        header(http::header::CONTENT_ENCODING),
    )
}

/// The context's algorithm for `encoding`.
fn algorithm(encoding: CompressionEncoding) -> Algorithm {
    match encoding {
        CompressionEncoding::Gzip => Algorithm::Gzip,
        CompressionEncoding::Brotli => Algorithm::Brotli,
        CompressionEncoding::Zstd => Algorithm::Zstd,
    }
}

/// The first of `preferred` the client accepts, by the `Accept-Encoding`
/// field lines `accept_encoding` (RFC 9110 section 12.5.3).
///
/// A coding is accepted when the client gives it a quality above zero,
/// by name or, for a coding it does not name, through `*`. Among the
/// accepted ones the server's order decides, not the client's order or
/// its quality values: a browser sends `gzip, deflate, br, zstd` and
/// means all of them equally. `x-gzip` is gzip (RFC 9110 section
/// 8.4.1.3). A coding named twice keeps its first quality. A member
/// whose quality does not parse is dropped, as if not sent. No field at
/// all, or an empty one, accepts nothing here: RFC 9110 lets a server
/// encode for a client that sends no `Accept-Encoding`, and no server
/// does.
pub(crate) fn negotiate_encoding<'a>(
    accept_encoding: impl Iterator<Item = &'a HeaderValue>,
    preferred: &[CompressionEncoding],
) -> Option<CompressionEncoding> {
    let accepted = AcceptedCodings::parse(accept_encoding);
    preferred
        .iter()
        .copied()
        .find(|encoding| accepted.accepts(accepted.named[index_of(*encoding)]))
}

/// The qualities, in thousandths, a client's `Accept-Encoding` gives.
#[derive(Default)]
struct AcceptedCodings {
    named: [Option<u16>; CompressionEncoding::ALL.len()],
    /// Which Lorica does not encode, and some backends do.
    deflate: Option<u16>,
    any: Option<u16>,
}

impl AcceptedCodings {
    fn parse<'a>(accept_encoding: impl Iterator<Item = &'a HeaderValue>) -> Self {
        let mut accepted = Self::default();
        for value in accept_encoding {
            let Ok(value) = value.to_str() else {
                continue;
            };
            for member in value.split(',') {
                let mut parts = member.split(';');
                let coding = parts.next().unwrap_or("").trim();
                if coding.is_empty() {
                    continue;
                }
                let Some(quality) = quality_of(parts) else {
                    continue;
                };
                let slot = if coding == "*" {
                    &mut accepted.any
                } else if coding.eq_ignore_ascii_case("x-gzip") {
                    &mut accepted.named[index_of(CompressionEncoding::Gzip)]
                } else if coding.eq_ignore_ascii_case("deflate") {
                    &mut accepted.deflate
                } else if let Some(encoding) = CompressionEncoding::ALL
                    .into_iter()
                    .find(|e| coding.eq_ignore_ascii_case(e.token()))
                {
                    &mut accepted.named[index_of(encoding)]
                } else {
                    continue;
                };
                if slot.is_none() {
                    *slot = Some(quality);
                }
            }
        }
        accepted
    }

    /// Whether a coding given `named`, by name, is accepted.
    fn accepts(&self, named: Option<u16>) -> bool {
        named.or(self.any).is_some_and(|quality| quality > 0)
    }
}

/// The `Accept-Encoding` the cache reads in `request`, and the backend is
/// sent when it fills the cache: the codings the client accepts, without
/// what it wrote around them. `None` when it sent no such header.
///
/// A client may write the same choice in as many ways as it likes. Told
/// apart by their text, one URL would take as many entries as a client has
/// spellings. The backend is sent the same words, so it cannot answer to a
/// difference the cache does not see.
pub(crate) fn cached_accept_encoding(request: &http::HeaderMap) -> Option<String> {
    let mut lines = request
        .get_all(http::header::ACCEPT_ENCODING)
        .iter()
        .peekable();
    lines.peek()?;
    let accepted = AcceptedCodings::parse(lines);
    let mut codings: Vec<&str> = CompressionEncoding::ALL
        .into_iter()
        .filter(|encoding| accepted.accepts(accepted.named[index_of(*encoding)]))
        .map(|encoding| encoding.token())
        .collect();
    if accepted.accepts(accepted.deflate) {
        codings.push("deflate");
    }
    if codings.is_empty() {
        codings.push("identity");
    }
    Some(codings.join(", "))
}

/// The slot of `encoding` in a per-encoding array.
fn index_of(encoding: CompressionEncoding) -> usize {
    encoding as usize
}

/// The quality, in thousandths, the parameters after a coding give it:
/// 1000 when they carry no `q`, `None` when the `q` is not a qvalue
/// (`"0" [ "." 0*3DIGIT ]` or `"1" [ "." 0*3("0") ]`).
fn quality_of<'a>(parameters: impl Iterator<Item = &'a str>) -> Option<u16> {
    for parameter in parameters {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("q") {
            continue;
        }
        let value = value.trim();
        let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
        if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let thousandths: u16 = fraction
            .bytes()
            .zip([100, 10, 1])
            .map(|(digit, weight)| u16::from(digit - b'0') * weight)
            .sum();
        return match whole {
            "0" => Some(thousandths),
            "1" if thousandths == 0 => Some(1000),
            _ => None,
        };
    }
    Some(1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_config::models::default_compression_encodings;
    use CompressionEncoding::{Brotli, Gzip, Zstd};

    /// A response of declared length, the only shape that is compressed.
    fn response(status: u16, content_type: Option<&str>) -> ResponseHeader {
        let mut resp = ResponseHeader::build(status, None).unwrap();
        resp.insert_header(http::header::CONTENT_LENGTH, "4096")
            .unwrap();
        if let Some(ct) = content_type {
            resp.insert_header(http::header::CONTENT_TYPE, ct).unwrap();
        }
        resp
    }

    /// What a route preferring `preferred` answers a client sending
    /// `accept_encoding` as one field line.
    fn negotiated(
        accept_encoding: &str,
        preferred: &[CompressionEncoding],
    ) -> Option<&'static str> {
        let value = HeaderValue::from_str(accept_encoding).unwrap();
        negotiate_encoding(std::iter::once(&value), preferred).map(CompressionEncoding::token)
    }

    #[test]
    fn a_body_without_declared_length_is_compressed_too() {
        let mut chunked = response(200, Some("application/json"));
        chunked.remove_header(&http::header::CONTENT_LENGTH);
        assert!(compresses_response(&chunked));
    }

    #[test]
    fn a_response_the_backend_forbids_transforming_is_not_compressed() {
        for (cache_control, compressed) in [
            ("no-transform", false),
            ("public, No-Transform", false),
            ("public, max-age=60", true),
        ] {
            let mut resp = response(200, Some("text/html"));
            resp.insert_header(http::header::CACHE_CONTROL, cache_control)
                .unwrap();
            assert_eq!(compresses_response(&resp), compressed, "{cache_control}");
        }
    }

    #[test]
    fn every_listed_media_type_is_compressed_whatever_its_case_and_parameters() {
        for media_type in COMPRESSED_MEDIA_TYPES {
            for content_type in [
                media_type.to_string(),
                media_type.to_ascii_uppercase(),
                format!("{media_type}; charset=utf-8"),
            ] {
                assert!(
                    compresses_response(&response(200, Some(&content_type))),
                    "{content_type}"
                );
            }
        }
    }

    #[test]
    fn text_and_structured_suffix_types_are_compressed() {
        for content_type in [
            "text/html",
            "TEXT/CSS",
            "text/plain; charset=utf-8",
            "image/svg+xml",
            "application/ld+json",
            "application/rss+xml",
            "application/problem+json",
        ] {
            assert!(
                compresses_response(&response(200, Some(content_type))),
                "{content_type}"
            );
        }
    }

    #[test]
    fn stream_binary_and_already_compressed_types_are_not() {
        for content_type in [
            "text/event-stream",
            "text/event-stream; charset=utf-8",
            "application/grpc",
            "application/grpc-web+proto",
            "multipart/x-mixed-replace; boundary=frame",
            "application/octet-stream",
            "binary/octet-stream",
            "application/pdf",
            "application/zip",
            "application/x-7z-compressed",
            "image/png",
            "font/woff2",
            "video/mp4",
            "+json",
        ] {
            assert!(
                !compresses_response(&response(200, Some(content_type))),
                "{content_type}"
            );
        }
    }

    #[test]
    fn a_response_without_content_type_is_not_compressed() {
        assert!(!compresses_response(&response(200, None)));
    }

    #[test]
    fn only_the_listed_statuses_are_compressed() {
        for status in [
            100u16, 101, 200, 201, 204, 206, 301, 304, 403, 404, 416, 500, 503,
        ] {
            assert_eq!(
                compresses_response(&response(status, Some("text/html"))),
                COMPRESSED_STATUSES.contains(&status),
                "{status}"
            );
        }
    }

    #[test]
    fn the_route_order_decides_among_the_codings_a_browser_accepts() {
        let browser = "gzip, deflate, br, zstd";
        assert_eq!(
            negotiated(browser, &default_compression_encodings()),
            Some("gzip")
        );
        assert_eq!(negotiated(browser, &[Zstd, Brotli, Gzip]), Some("zstd"));
        assert_eq!(negotiated(browser, &[Brotli, Gzip]), Some("br"));
        assert_eq!(negotiated("br, gzip", &[Gzip, Brotli]), Some("gzip"));
    }

    #[test]
    fn a_quality_above_zero_accepts_whatever_its_value() {
        assert_eq!(
            negotiated("gzip;q=1, br;q=0.001", &[Brotli, Gzip]),
            Some("br")
        );
        assert_eq!(negotiated("zstd; Q = 0.5", &[Zstd]), Some("zstd"));
    }

    #[test]
    fn a_zero_quality_refuses_the_coding() {
        for zero in ["0", "0.", "0.0", "0.00", "0.000"] {
            assert_eq!(
                negotiated(&format!("gzip;q={zero}, br"), &[Gzip, Brotli]),
                Some("br"),
                "q={zero}"
            );
        }
        assert_eq!(negotiated("gzip;q=0", &[Gzip]), None);
    }

    #[test]
    fn a_star_accepts_every_coding_the_client_does_not_name() {
        assert_eq!(negotiated("*", &[Zstd, Gzip]), Some("zstd"));
        assert_eq!(negotiated("zstd;q=0, *", &[Zstd, Gzip]), Some("gzip"));
        assert_eq!(negotiated("gzip, *;q=0", &[Zstd, Gzip]), Some("gzip"));
        assert_eq!(negotiated("*;q=0", &[Gzip]), None);
    }

    #[test]
    fn x_gzip_is_gzip_and_tokens_match_in_any_case() {
        assert_eq!(negotiated("x-gzip", &[Brotli, Gzip]), Some("gzip"));
        assert_eq!(negotiated("BR, GZip", &[Brotli]), Some("br"));
    }

    #[test]
    fn a_member_whose_quality_does_not_parse_is_dropped() {
        for broken in ["2", "1.5", "0.0001", "-1", "abc", "", "0.5x"] {
            assert_eq!(
                negotiated(&format!("br;q={broken}, gzip"), &[Brotli, Gzip]),
                Some("gzip"),
                "q={broken}"
            );
        }
        assert_eq!(negotiated("br;q=1.000", &[Brotli]), Some("br"));
    }

    #[test]
    fn a_coding_named_twice_keeps_its_first_quality() {
        assert_eq!(negotiated("gzip;q=0, gzip", &[Gzip]), None);
        assert_eq!(negotiated("gzip, gzip;q=0", &[Gzip]), Some("gzip"));
    }

    #[test]
    fn only_the_route_s_codings_are_offered_and_unknown_ones_are_ignored() {
        assert_eq!(negotiated("deflate, compress, identity", &[Gzip]), None);
        assert_eq!(negotiated("br", &[Gzip, Zstd]), None);
        assert_eq!(negotiated("", &[Gzip]), None);
        assert_eq!(negotiate_encoding(std::iter::empty(), &[Gzip]), None);
    }

    #[test]
    fn field_lines_are_read_together() {
        let lines = [
            HeaderValue::from_static("deflate"),
            HeaderValue::from_static("zstd"),
        ];
        assert_eq!(negotiate_encoding(lines.iter(), &[Gzip, Zstd]), Some(Zstd));
    }

    fn route_preferring(encodings: Vec<CompressionEncoding>) -> Route {
        let mut route =
            crate::proxy_wiring::tests::make_route("r-compress", "compress.example.com", "/", true);
        route.compression_enabled = true;
        route.compression_encodings = encodings;
        route.compression_gzip_level = 2;
        route.compression_brotli_level = 5;
        route.compression_zstd_level = 11;
        route
    }

    fn client(accept_encoding: &str) -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header(http::header::ACCEPT_ENCODING, accept_encoding)
            .unwrap();
        req
    }

    #[test]
    fn the_chosen_encoding_takes_its_own_level() {
        let route = route_preferring(vec![Zstd, Brotli, Gzip]);
        let declared = response(200, Some("text/html"));
        for (accept_encoding, encoding, level) in [
            ("gzip, br, zstd", Algorithm::Zstd, 11),
            ("gzip, br", Algorithm::Brotli, 5),
            ("gzip", Algorithm::Gzip, 2),
        ] {
            assert_eq!(
                route_response_compression(&route, &client(accept_encoding), &declared),
                ResponseCompression {
                    encoding: Some(encoding),
                    level,
                    flush_each_chunk: false,
                },
                "{accept_encoding}"
            );
        }
    }

    #[test]
    fn a_client_accepting_none_gets_no_encoding_and_a_level_that_keeps_vary() {
        let route = route_preferring(vec![Brotli]);
        let answer =
            route_response_compression(&route, &client("gzip"), &response(200, Some("text/html")));
        assert_eq!(answer.encoding, None);
        assert_eq!(answer.level, 5, "the first encoding's level, never 0");
    }

    #[test]
    fn only_a_body_of_undeclared_length_is_flushed_after_every_chunk() {
        let route = route_preferring(vec![Gzip]);
        let declared = response(200, Some("application/json"));
        let mut open_ended = declared.clone();
        open_ended.remove_header(&http::header::CONTENT_LENGTH);
        let flushes = |upstream: &ResponseHeader| {
            route_response_compression(&route, &client("gzip"), upstream).flush_each_chunk
        };
        assert!(!flushes(&declared));
        assert!(flushes(&open_ended));
    }

    /// A route with a body rewrite on `text/`, the rewrite's default.
    fn rewriting_route() -> Route {
        let mut route = route_preferring(vec![Gzip]);
        route.response_rewrite = Some(lorica_config::models::ResponseRewriteConfig {
            rules: Vec::new(),
            max_body_bytes: 1_048_576,
            content_type_prefixes: Vec::new(),
        });
        route
    }

    fn get() -> RequestHeader {
        RequestHeader::build("GET", b"/", None).unwrap()
    }

    #[test]
    fn compression_waits_for_a_rewrite_only_where_the_rewrite_may_fire() {
        let route = rewriting_route();
        let html = response(200, Some("text/html"));
        let json = response(200, Some("application/json"));
        let mut encoded = response(200, Some("text/html"));
        encoded
            .insert_header(http::header::CONTENT_ENCODING, "br")
            .unwrap();
        assert!(rewrite_may_apply(&route, None, &get(), &html));
        assert!(!rewrite_may_apply(&route, None, &get(), &json));
        assert!(!rewrite_may_apply(&route, None, &get(), &encoded));
        let head = RequestHeader::build("HEAD", b"/", None).unwrap();
        assert!(!rewrite_may_apply(&route, None, &head, &html));
        let without_rewrite = route_preferring(vec![Gzip]);
        assert!(!rewrite_may_apply(&without_rewrite, None, &get(), &html));
    }

    #[test]
    fn an_override_of_a_header_the_rewrite_reads_makes_compression_wait() {
        let json = response(200, Some("application/json"));
        for header in ["Content-Type", "content-encoding"] {
            let mut route = rewriting_route();
            route
                .response_headers
                .insert(header.to_string(), "text/html".to_string());
            assert!(rewrite_may_apply(&route, None, &get(), &json), "{header}");

            let mut route = rewriting_route();
            route.response_headers_remove.push(header.to_string());
            assert!(rewrite_may_apply(&route, None, &get(), &json), "{header}");

            let preset = HashMap::from([(header.to_string(), "text/html".to_string())]);
            assert!(
                rewrite_may_apply(&rewriting_route(), Some(&preset), &get(), &json),
                "{header}"
            );
        }
        let unrelated = HashMap::from([("X-Frame-Options".to_string(), "DENY".to_string())]);
        assert!(!rewrite_may_apply(
            &rewriting_route(),
            Some(&unrelated),
            &get(),
            &json
        ));
    }
}
