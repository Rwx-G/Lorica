// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! A request body as the text its backend will read, for the rules to
//! scan: Unicode encodings told apart as JSON and XML parsers do it, and
//! the escapes of both formats resolved.

use std::borrow::Cow;

/// The encodings whose ASCII characters the rules can read, spelled
/// without separators: UTF-8 and the legacy ones that keep ASCII as it
/// is, and UTF-16 and UTF-32, which [`body_text`] converts.
const READABLE_CHARSETS: &[&str] = &[
    "",
    "utf8",
    "utf16",
    "utf16le",
    "utf16be",
    "utf32",
    "utf32le",
    "utf32be",
    "ascii",
    "usascii",
    "latin1",
    "macintosh",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "big5hkscs",
    "shiftjis",
    "sjis",
    "windows31j",
    "cp932",
    "eucjp",
    "euckr",
    "euctw",
    "koi8r",
    "koi8u",
    "tis620",
    "windows874",
    "cp65001",
];

/// The families of [`READABLE_CHARSETS`] told apart by a number.
const READABLE_CHARSET_FAMILIES: &[&str] = &["iso8859", "windows125", "cp125"];

/// Whether the rules can read a body declared in charset `name`. Any
/// name not known to is refused: a backend may resolve it to one that
/// spells ASCII otherwise (UTF-7, EBCDIC, `unicode_escape`).
pub(crate) fn charset_is_readable(name: &str) -> bool {
    let name: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    READABLE_CHARSETS.contains(&name.as_str())
        || READABLE_CHARSET_FAMILIES.iter().any(|family| {
            name.strip_prefix(family)
                .is_some_and(|number| number.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// `body` as text, or `None` when it starts as an XML document in an
/// encoding the rules cannot read.
///
/// UTF-16 and UTF-32 are recognised by a byte order mark or by where the
/// NULs of an ASCII first character fall. A byte that is not valid in
/// the encoding is read as U+FFFD, the rest of the body as usual.
pub(crate) fn body_text(body: &[u8]) -> Option<Cow<'_, str>> {
    /// `<?xm` in EBCDIC.
    const EBCDIC_XML: &[u8] = &[0x4C, 0x6F, 0xA7, 0x94];
    if body.starts_with(EBCDIC_XML) {
        return None;
    }
    let text = match body {
        [0, 0, 0xFE, 0xFF, ..] | [0, 0, 0, 1..=0xFF, ..] => utf32(body, u32::from_be_bytes),
        [0xFF, 0xFE, 0, 0, ..] | [1..=0xFF, 0, 0, 0, ..] => utf32(body, u32::from_le_bytes),
        [0xFE, 0xFF, ..] | [0, 1..=0xFF, ..] => utf16(body, u16::from_be_bytes),
        [0xFF, 0xFE, ..] | [1..=0xFF, 0, ..] => utf16(body, u16::from_le_bytes),
        _ => String::from_utf8_lossy(body),
    };
    if xml_encoding(&text).is_some_and(|name| !charset_is_readable(name)) {
        return None;
    }
    Some(text)
}

fn utf16(body: &[u8], unit: fn([u8; 2]) -> u16) -> Cow<'_, str> {
    let units = body.as_chunks().0.iter().map(|pair| unit(*pair));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn utf32(body: &[u8], unit: fn([u8; 4]) -> u32) -> Cow<'_, str> {
    body.as_chunks()
        .0
        .iter()
        .map(|four| unit(*four))
        .map(|code| char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// The encoding an XML declaration opening `text` names.
fn xml_encoding(text: &str) -> Option<&str> {
    let declaration = document(text).strip_prefix("<?xml")?;
    let (declaration, _) = declaration.split_once("?>")?;
    let (_, value) = declaration.split_once("encoding")?;
    let value = value.trim_start().strip_prefix('=')?.trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    value[1..].split(quote).next()
}

/// `text` from its first character that is neither a byte order mark nor
/// white space.
fn document(text: &str) -> &str {
    text.trim_start_matches(|c: char| c == '\u{FEFF}' || c.is_whitespace())
}

/// `text` with the escapes of its format resolved, when it opens as a
/// JSON or an XML document and holds any. Text in another format is not
/// unescaped by its backend, nor here.
pub(crate) fn unescaped(text: &str) -> Option<String> {
    match document(text).chars().next()? {
        '{' | '[' | '"' if text.contains('\\') => Some(json_unescaped(text)),
        '<' if text.contains('&') => Some(xml_unescaped(text)),
        _ => None,
    }
}

/// `text` with every JSON string escape replaced by its character. A
/// backslash that starts none is kept.
fn json_unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let simple = match rest.as_bytes().get(1) {
            Some(b'"') => Some('"'),
            Some(b'\\') => Some('\\'),
            Some(b'/') => Some('/'),
            Some(b'b') => Some('\u{8}'),
            Some(b'f') => Some('\u{c}'),
            Some(b'n') => Some('\n'),
            Some(b'r') => Some('\r'),
            Some(b't') => Some('\t'),
            _ => None,
        };
        let (character, length) = match (simple, code_unit(rest)) {
            (Some(character), _) => (character, 2),
            (None, Some(high)) => match rest.get(6..).and_then(code_unit) {
                Some(low) if (0xD800..0xDC00).contains(&high) => {
                    match char::decode_utf16([high, low]).next() {
                        Some(Ok(character)) => (character, 12),
                        _ => (char::REPLACEMENT_CHARACTER, 6),
                    }
                }
                _ => (
                    char::from_u32(u32::from(high)).unwrap_or(char::REPLACEMENT_CHARACTER),
                    6,
                ),
            },
            (None, None) => ('\\', 1),
        };
        out.push(character);
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

/// The code unit of the `\uXXXX` that `text` starts with.
fn code_unit(text: &str) -> Option<u16> {
    let digits = text.strip_prefix("\\u")?.get(..4)?;
    // `from_str_radix` takes a sign.
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

/// `text` with every numeric character reference and the five
/// predefined entities replaced. A `&` that starts none is kept.
fn xml_unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        // Read no further than a name can go, never to the next `;`: a
        // body of ampersands would be read to its end for each of them.
        let length = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'#')
            .count();
        let (name, after) = rest.split_at(length);
        match after
            .strip_prefix(';')
            .and_then(|after| Some((reference(name)?, after)))
        {
            Some((character, after)) => {
                out.push(character);
                rest = after;
            }
            None => out.push('&'),
        }
    }
    out.push_str(rest);
    out
}

/// The character an XML reference names, given without `&` and `;`.
fn reference(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => number.parse(),
            };
            char::from_u32(code.ok()?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_resolve_and_anything_else_stays() {
        for (escaped, plain) in [
            (r#"{"q":"\u0027 \u006fr \u00271"}"#, r#"{"q":"' or '1"}"#),
            (r#"["\u003cscript\u003E"]"#, r#"["<script>"]"#),
            (r#""a\tb\nc\/d\\e\"f""#, "\"a\tb\nc/d\\e\"f\""),
            (r#"["\ud83d\ude00"]"#, "[\"\u{1F600}\"]"),
            (r#"["\ud83d x"]"#, "[\"\u{FFFD} x\"]"),
            (r#"["\ud83d\u0041"]"#, "[\"\u{FFFD}A\"]"),
            (r#"["\u00g1 \u+123 \q \"#, r#"["\u00g1 \u+123 \q \"#),
        ] {
            assert_eq!(unescaped(escaped).as_deref(), Some(plain), "{escaped}");
        }
    }

    #[test]
    fn xml_references_resolve_and_anything_else_stays() {
        for (escaped, plain) in [
            (
                "<a>&#60;b&#x3E;&lt;&gt;&amp;&quot;&apos;</a>",
                "<a><b><>&\"'</a>",
            ),
            (
                "<a>&none; & &#; &#x110000; x</a>",
                "<a>&none; & &#; &#x110000; x</a>",
            ),
            ("\u{FEFF}\n<a>&#39;</a>", "\u{FEFF}\n<a>'</a>"),
        ] {
            assert_eq!(unescaped(escaped).as_deref(), Some(plain), "{escaped}");
        }
    }

    #[test]
    fn unescaping_takes_time_in_proportion_to_the_text() {
        let started = std::time::Instant::now();
        for filler in ["&", "&a", "&#", "\\", "\\u"] {
            for opening in ["<", "{"] {
                let text = format!("{opening}{}", filler.repeat(1_048_576));
                let _ = unescaped(&text);
            }
        }
        // Read to its end at each `&`, the first text alone takes minutes.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn text_that_is_neither_json_nor_xml_is_not_unescaped() {
        for text in [r"q=\u0027", "q=&lt;b&gt;", "", "{\"a\":1}", "<a>b</a>"] {
            assert_eq!(unescaped(text), None, "{text}");
        }
    }

    #[test]
    fn a_unicode_encoding_is_recognised_with_or_without_a_mark() {
        let document = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>\u{e9}\u{1F600}</a>";
        for mark in ["", "\u{FEFF}"] {
            let text = format!("{mark}{document}");
            let bodies: [Vec<u8>; 4] = [
                text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                text.chars()
                    .flat_map(|c| u32::from(c).to_le_bytes())
                    .collect(),
                text.chars()
                    .flat_map(|c| u32::from(c).to_be_bytes())
                    .collect(),
            ];
            for body in &bodies {
                assert_eq!(body_text(body).as_deref(), Some(text.as_str()), "{body:?}");
            }
        }
    }

    #[test]
    fn only_a_charset_known_to_keep_ascii_is_readable() {
        for name in [
            "",
            "UTF-8",
            "utf8",
            "ISO-8859-15",
            "Windows-1252",
            "Shift_JIS",
            "utf-16",
        ] {
            assert!(charset_is_readable(name), "{name}");
        }
        for name in [
            "utf-7",
            "ibm037",
            "cp037",
            "unicode_escape",
            "ISO-2022-JP",
            "nope",
        ] {
            assert!(!charset_is_readable(name), "{name}");
        }
    }

    #[test]
    fn an_xml_document_in_an_unreadable_encoding_is_no_text() {
        assert_eq!(
            body_text(b"<?xml version='1.0' encoding = 'UTF-7'?><a/>"),
            None
        );
        assert_eq!(body_text(&[0x4C, 0x6F, 0xA7, 0x94, 0x93]), None);
        assert!(body_text(b"<?xml version='1.0' encoding='utf-8'?><a/>").is_some());
        assert!(body_text(b"<?xml version='1.0'?><a encoding='UTF-7'/>").is_some());
    }
}
