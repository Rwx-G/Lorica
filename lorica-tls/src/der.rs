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

//! The DER navigation Lorica does by hand, over `x509_parser`'s
//! re-exported `asn1-rs` parsers: an OCSP response (`ocsp_verify`), the
//! CMC answer of an AD CS enrollment (`lorica-adcs`). Both reach Lorica
//! from the network, so both read through these few functions, which
//! split a structure into its elements without recursing and refuse
//! trailing bytes, and a hardening of one reaches the other.

use x509_parser::der_parser::asn1_rs::{Any, Class, FromDer, Tag};

/// Whether `der` starts with an element of `class` and `tag`.
///
/// ```
/// use lorica_tls::der::is_tag;
/// use x509_parser::der_parser::asn1_rs::{Class, Tag};
///
/// assert!(is_tag(&[0x30, 0x00], Class::Universal, Tag::Sequence));
/// assert!(!is_tag(&[0x04, 0x00], Class::Universal, Tag::Sequence));
/// ```
pub fn is_tag(der: &[u8], class: Class, tag: Tag) -> bool {
    Any::from_der(der)
        .map(|(_, any)| any.header.class() == class && any.header.tag() == tag)
        .unwrap_or(false)
}

/// The raw TLVs inside the constructed element `der`, which must be
/// exactly one element of `class` and `tag`.
///
/// # Errors
///
/// What is wrong with `der`: it does not parse, it is followed by more
/// bytes, it is another element, or one of its children does not parse.
///
/// ```
/// use lorica_tls::der::constructed_children;
/// use x509_parser::der_parser::asn1_rs::{Class, Tag};
///
/// // SEQUENCE { INTEGER 1, NULL }
/// let children = constructed_children(
///     &[0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00],
///     Class::Universal,
///     Tag::Sequence,
/// )
/// .unwrap();
/// assert_eq!(children, vec![&[0x02, 0x01, 0x01][..], &[0x05, 0x00][..]]);
/// ```
pub fn constructed_children(der: &[u8], class: Class, tag: Tag) -> Result<Vec<&[u8]>, String> {
    let (rest, outer): (&[u8], Any<'_>) = Any::from_der(der).map_err(|err| err.to_string())?;
    if !rest.is_empty() {
        return Err("trailing bytes after the element".to_owned());
    }
    if outer.header.class() != class || outer.header.tag() != tag || !outer.header.is_constructed()
    {
        return Err(format!(
            "expected a constructed {class:?} {tag:?}, found {:?} {:?}",
            outer.header.class(),
            outer.header.tag()
        ));
    }
    let mut children: Vec<&[u8]> = Vec::new();
    let mut remaining: &[u8] = outer.data;
    while !remaining.is_empty() {
        let (after, _): (&[u8], Any<'_>) =
            Any::from_der(remaining).map_err(|err| err.to_string())?;
        children.push(&remaining[..remaining.len() - after.len()]);
        remaining = after;
    }
    Ok(children)
}

/// The content of `der`, which must be exactly one primitive universal
/// element of `tag`.
///
/// # Errors
///
/// What is wrong with `der`, as for [`constructed_children`].
///
/// ```
/// use lorica_tls::der::primitive_content;
/// use x509_parser::der_parser::asn1_rs::Tag;
///
/// assert_eq!(primitive_content(&[0x04, 0x02, 0xAB, 0xCD], Tag::OctetString), Ok(&[0xAB, 0xCD][..]));
/// assert!(primitive_content(&[0x02, 0x01, 0x01], Tag::OctetString).is_err());
/// ```
pub fn primitive_content(der: &[u8], tag: Tag) -> Result<&[u8], String> {
    let (rest, element): (&[u8], Any<'_>) = Any::from_der(der).map_err(|err| err.to_string())?;
    if !rest.is_empty() {
        return Err("trailing bytes after the element".to_owned());
    }
    if element.header.class() != Class::Universal
        || element.header.tag() != tag
        || element.header.is_constructed()
    {
        return Err(format!(
            "expected a {tag:?}, found {:?} {:?}",
            element.header.class(),
            element.header.tag()
        ));
    }
    Ok(element.data)
}

/// One DER element: the single-byte identifier `tag`, the length of
/// `content` in its shortest definite form (X.690 10.1), then `content`.
///
/// ```
/// use lorica_tls::der::tlv;
///
/// assert_eq!(tlv(0x04, &[0x01, 0x02]), vec![0x04, 0x02, 0x01, 0x02]);
/// assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
/// ```
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len: usize = content.len();
    let mut out: Vec<u8> = Vec::with_capacity(len + 10);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let len_bytes: [u8; 8] = (len as u64).to_be_bytes();
        let first_significant: usize = len_bytes
            .iter()
            .position(|byte: &u8| *byte != 0)
            .unwrap_or(len_bytes.len() - 1);
        let significant: &[u8] = &len_bytes[first_significant..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_written_in_its_shortest_form_and_reads_back() {
        for len in [0usize, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x1_0000] {
            let content: Vec<u8> = vec![0xAB; len];
            let encoded: Vec<u8> = tlv(0x04, &content);
            assert_eq!(
                primitive_content(&encoded, Tag::OctetString),
                Ok(content.as_slice()),
                "{len} bytes"
            );
            let header: usize = encoded.len() - len;
            let shortest: usize = match len {
                0..=0x7F => 2,
                0x80..=0xFF => 3,
                0x100..=0xFFFF => 4,
                _ => 5,
            };
            assert_eq!(header, shortest, "{len} bytes");
        }
    }

    #[test]
    fn trailing_bytes_and_another_element_are_refused() {
        let sequence: Vec<u8> = tlv(0x30, &tlv(0x05, &[]));
        assert!(constructed_children(&sequence, Class::Universal, Tag::Sequence).is_ok());
        let trailing: Vec<u8> = [sequence.as_slice(), &[0x00]].concat();
        assert!(constructed_children(&trailing, Class::Universal, Tag::Sequence).is_err());
        assert!(constructed_children(&sequence, Class::Universal, Tag::Set).is_err());
        assert!(primitive_content(&sequence, Tag::Sequence).is_err());
        assert!(!is_tag(&[], Class::Universal, Tag::Sequence));
    }
}
