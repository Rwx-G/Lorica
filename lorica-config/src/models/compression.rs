//! The content codings a route's response compression chooses from, and
//! the level each one is set at.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

/// A content coding (RFC 9110 section 8.4.1) a route may compress a
/// response with. Serialised as its `Content-Encoding` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
    /// `gzip`, the coding every client accepts.
    #[serde(rename = "gzip")]
    Gzip,
    /// `br`, Brotli (RFC 7932).
    #[serde(rename = "br")]
    Brotli,
    /// `zstd`, Zstandard (RFC 8878, RFC 9659 for HTTP).
    #[serde(rename = "zstd")]
    Zstd,
}

/// The level every encoding of a route is set at until the operator
/// picks another: what Lorica compressed at before the level was a
/// setting.
pub const DEFAULT_COMPRESSION_LEVEL: u32 = 6;

impl CompressionEncoding {
    /// Every encoding, in the order a route prefers them by default.
    pub const ALL: [CompressionEncoding; 3] = [Self::Gzip, Self::Brotli, Self::Zstd];

    /// The token a client lists in `Accept-Encoding` and the response
    /// carries in `Content-Encoding`.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    /// The levels a route may set for this encoding. Each coding has a
    /// scale of its own, so one number would mean a different trade-off
    /// for each: the range is the library's, minus `0`, which the
    /// compression context reads as "off".
    ///
    /// gzip is zlib's 1 to 9. Brotli's quality is 0 to 11, so 1 to 11.
    /// zstd stops at 19, short of the library's 22: past 19 the encoder
    /// uses a window wider than the 8 MiB an HTTP client is required to
    /// accept (RFC 9659 section 3), and browsers refuse such a body.
    pub const fn levels(self) -> RangeInclusive<u32> {
        match self {
            Self::Gzip => 1..=9,
            Self::Brotli => 1..=11,
            Self::Zstd => 1..=19,
        }
    }

    /// The `Route` field that holds this encoding's level, as the API
    /// and the export name it.
    pub const fn level_field(self) -> &'static str {
        match self {
            Self::Gzip => "compression_gzip_level",
            Self::Brotli => "compression_brotli_level",
            Self::Zstd => "compression_zstd_level",
        }
    }
}

/// The encodings of a route that sets none: all of them, gzip first.
pub fn default_compression_encodings() -> Vec<CompressionEncoding> {
    CompressionEncoding::ALL.to_vec()
}

/// The level of an encoding a route does not set.
pub fn default_compression_level() -> u32 {
    DEFAULT_COMPRESSION_LEVEL
}

/// The ONE rule for a route's compression settings: at least one
/// encoding, none listed twice, and each level within
/// [`CompressionEncoding::levels`]. Every level is checked, an encoding
/// left out of the list included, since it is stored and comes back
/// into use the day the encoding is listed again.
///
/// Applied by the management API and by a configuration import, the
/// two writers an operator reaches.
///
/// # Errors
///
/// Returns a message naming the field and the rule it breaks, suitable
/// for a `400 Bad Request` body.
pub fn validate_compression_settings(
    encodings: &[CompressionEncoding],
    level_of: impl Fn(CompressionEncoding) -> u32,
) -> Result<(), String> {
    if encodings.is_empty() {
        return Err(
            "compression_encodings must list at least one encoding; switch \
             compression_enabled off to compress nothing"
                .to_string(),
        );
    }
    for (index, encoding) in encodings.iter().enumerate() {
        if encodings[..index].contains(encoding) {
            return Err(format!(
                "compression_encodings lists `{}` twice",
                encoding.token()
            ));
        }
    }
    for encoding in CompressionEncoding::ALL {
        let level = level_of(encoding);
        let levels = encoding.levels();
        if !levels.contains(&level) {
            return Err(format!(
                "{} must be in {}..={}, got {level}",
                encoding.level_field(),
                levels.start(),
                levels.end()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(level: u32) -> impl Fn(CompressionEncoding) -> u32 {
        move |_| level
    }

    #[test]
    fn the_defaults_pass_the_rule() {
        validate_compression_settings(
            &default_compression_encodings(),
            at(DEFAULT_COMPRESSION_LEVEL),
        )
        .expect("the defaults are valid");
    }

    #[test]
    fn each_encoding_serialises_as_its_token() {
        for encoding in CompressionEncoding::ALL {
            assert_eq!(
                serde_json::to_value(encoding).expect("serialises"),
                serde_json::json!(encoding.token())
            );
            assert_eq!(
                serde_json::from_value::<CompressionEncoding>(serde_json::json!(encoding.token()))
                    .expect("deserialises"),
                encoding
            );
        }
        assert!(
            serde_json::from_value::<CompressionEncoding>(serde_json::json!("deflate")).is_err()
        );
    }

    #[test]
    fn an_empty_or_repeated_list_is_refused() {
        let empty = validate_compression_settings(&[], at(DEFAULT_COMPRESSION_LEVEL))
            .expect_err("no encoding");
        assert!(empty.contains("at least one"), "{empty}");
        let twice = validate_compression_settings(
            &[CompressionEncoding::Brotli, CompressionEncoding::Brotli],
            at(DEFAULT_COMPRESSION_LEVEL),
        )
        .expect_err("listed twice");
        assert!(twice.contains("`br` twice"), "{twice}");
    }

    #[test]
    fn each_level_is_held_to_its_own_range_whether_listed_or_not() {
        for encoding in CompressionEncoding::ALL {
            let levels = encoding.levels();
            for (level, valid) in [
                (*levels.start(), true),
                (*levels.end(), true),
                (levels.start() - 1, false),
                (levels.end() + 1, false),
            ] {
                let level_of = |e: CompressionEncoding| {
                    if e == encoding {
                        level
                    } else {
                        DEFAULT_COMPRESSION_LEVEL
                    }
                };
                let outcome = validate_compression_settings(&[CompressionEncoding::Gzip], level_of);
                assert_eq!(
                    outcome.is_ok(),
                    valid,
                    "{encoding:?} at {level}: {outcome:?}"
                );
                if let Err(message) = outcome {
                    assert!(message.contains(encoding.level_field()), "{message}");
                }
            }
        }
    }

    #[test]
    fn the_default_level_is_in_every_range() {
        for encoding in CompressionEncoding::ALL {
            assert!(encoding.levels().contains(&DEFAULT_COMPRESSION_LEVEL));
        }
    }
}
