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

//! The guard on the places a route's compression settings are read
//! outside Rust (backlog #98): the dashboard's
//! `compression.generated.ts`, which the route form and the nginx import
//! validate against, the marked section of `docs/tuning.md`, and the
//! level bounds `openapi.yaml` states on the route schemas.
//!
//! The module and the section are rendered here from
//! `CompressionEncoding` and `DEFAULT_COMPRESSION_LEVEL` and compared
//! with the committed text byte for byte; the OpenAPI bounds are read
//! back and compared with each encoding's range. An encoding added or a
//! range moved in Rust turns this red until the files say the same.
//! Nothing is auto-written.

use lorica_config::models::{
    default_compression_encodings, CompressionEncoding, DEFAULT_COMPRESSION_LEVEL,
};

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/compression.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/compression.generated.ts";

/// The operator documentation carrying the rendered section.
const OPERATOR_DOC: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/tuning.md"));

/// Where the documentation lives, for the failure message.
const OPERATOR_DOC_PATH: &str = "docs/tuning.md";

/// The line opening the rendered section of the documentation.
const SECTION_BEGIN: &str = "<!-- BEGIN compression-encodings: rendered by \
                             lorica-api/tests/compression_fixture.rs, never edit by hand -->";

/// The line closing it.
const SECTION_END: &str = "<!-- END compression-encodings -->";

/// The management API's OpenAPI document.
const OPENAPI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));

/// The route schemas carrying the level fields.
const ROUTE_SCHEMAS: [&str; 3] = ["Route", "CreateRouteRequest", "UpdateRouteRequest"];

/// What an operator reads for each encoding in the documentation.
fn encoding_name(encoding: CompressionEncoding) -> &'static str {
    match encoding {
        CompressionEncoding::Gzip => "gzip",
        CompressionEncoding::Brotli => "Brotli",
        CompressionEncoding::Zstd => "Zstandard",
    }
}

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from lorica-config's `CompressionEncoding` by\n\
         // lorica-api/tests/compression_fixture.rs, which prints the whole file as it must\n\
         // read when the committed one differs. Replace the file with that output; never\n\
         // edit it by hand.\n\n",
    );
    let quoted = |items: Vec<&str>| {
        items
            .iter()
            .map(|item| format!("'{item}'"))
            .collect::<Vec<String>>()
            .join(" | ")
    };
    out.push_str(
        "/** A content coding a route may compress with, as its `Content-Encoding` token. */\n",
    );
    out.push_str(&format!(
        "export type CompressionEncoding = {};\n\n",
        quoted(CompressionEncoding::ALL.iter().map(|e| e.token()).collect())
    ));
    out.push_str("/** The route field holding one encoding's level. */\n");
    out.push_str(&format!(
        "export type CompressionLevelField = {};\n\n",
        quoted(
            CompressionEncoding::ALL
                .iter()
                .map(|e| e.level_field())
                .collect()
        )
    ));
    out.push_str(
        "/** One encoding: its token, the field holding its level, and the levels it accepts. */\n\
         export interface CompressionEncodingSpec {\n  readonly token: CompressionEncoding;\n  \
         readonly levelField: CompressionLevelField;\n  readonly minLevel: number;\n  \
         readonly maxLevel: number;\n}\n\n",
    );
    out.push_str("/** Every encoding, in the order a route prefers them by default. */\n");
    out.push_str("export const COMPRESSION_ENCODINGS: readonly CompressionEncodingSpec[] = [\n");
    for encoding in default_compression_encodings() {
        let levels = encoding.levels();
        out.push_str(&format!(
            "  {{ token: '{}', levelField: '{}', minLevel: {}, maxLevel: {} }},\n",
            encoding.token(),
            encoding.level_field(),
            levels.start(),
            levels.end()
        ));
    }
    out.push_str("];\n\n");
    out.push_str("/** The level of every encoding of a route that sets none. */\n");
    out.push_str(&format!(
        "export const DEFAULT_COMPRESSION_LEVEL = {DEFAULT_COMPRESSION_LEVEL};\n"
    ));
    out
}

/// The documentation's rendered section, between its marker lines,
/// both excluded.
fn rendered_section() -> String {
    let mut out = String::new();
    out.push_str(
        "\n| Encoding | Token | Level field | Levels | Default |\n|---|---|---|---|---|\n",
    );
    for encoding in default_compression_encodings() {
        let levels = encoding.levels();
        out.push_str(&format!(
            "| {} | `{}` | `{}` | {} to {} | {DEFAULT_COMPRESSION_LEVEL} |\n",
            encoding_name(encoding),
            encoding.token(),
            encoding.level_field(),
            levels.start(),
            levels.end()
        ));
    }
    out.push('\n');
    out
}

/// The committed section of the documentation, between the markers,
/// with LF line endings.
fn committed_section() -> String {
    let start = OPERATOR_DOC
        .find(SECTION_BEGIN)
        .unwrap_or_else(|| panic!("{OPERATOR_DOC_PATH} has no line `{SECTION_BEGIN}`"))
        + SECTION_BEGIN.len();
    let end = OPERATOR_DOC[start..]
        .find(SECTION_END)
        .unwrap_or_else(|| panic!("{OPERATOR_DOC_PATH} has no line `{SECTION_END}`"))
        + start;
    // A Markdown file is checked out with CRLF on a Windows clone; the
    // section is compared by content, its line endings aside.
    OPERATOR_DOC[start..end].replace("\r\n", "\n")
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

/// The lines of `components.schemas.<schema>`, the name line excluded,
/// up to the next schema. Read as text, as the other OpenAPI guards of
/// this crate read the document.
fn schema_block(schema: &str) -> Vec<&'static str> {
    let opening = format!("    {schema}:");
    let mut lines = OPENAPI
        .lines()
        .skip_while(|line| line.trim_end() != opening);
    assert!(
        lines.next().is_some(),
        "openapi.yaml has no schema `{schema}`"
    );
    lines
        .take_while(|line| line.trim_end().is_empty() || line.starts_with("      "))
        .collect()
}

/// The `minimum` and `maximum` the property `field` of `schema` states.
fn documented_bounds(schema: &str, field: &str) -> (Option<u32>, Option<u32>) {
    let opening = format!("        {field}:");
    let block = schema_block(schema);
    let property = block
        .iter()
        .skip_while(|line| line.trim_end() != opening)
        .skip(1)
        .take_while(|line| line.starts_with("          "));
    let mut bounds = (None, None);
    for line in property {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("minimum:") {
            bounds.0 = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("maximum:") {
            bounds.1 = value.trim().parse().ok();
        }
    }
    bounds
}

#[test]
fn the_dashboard_compression_module_is_what_rust_renders() {
    let expected: String = rendered_module();
    if GENERATED_FIXTURE == expected {
        return;
    }
    panic!(
        "\n{FIXTURE_PATH} is not what the Rust model renders.\n\nFirst difference, {}\n\n\
         Replace the whole file with this, byte for byte (everything between the two marker \
         lines, excluded), and never edit it by hand:\n\
         ----- BEGIN {FIXTURE_PATH} -----\n{expected}----- END {FIXTURE_PATH} -----\n",
        first_difference(GENERATED_FIXTURE, &expected)
    );
}

#[test]
fn the_documented_compression_section_is_what_rust_renders() {
    let expected: String = rendered_section();
    let committed = committed_section();
    if committed == expected {
        return;
    }
    panic!(
        "\nThe compression section of {OPERATOR_DOC_PATH} is not what the Rust model \
         renders.\n\nFirst difference, {}\n\nReplace everything between `{SECTION_BEGIN}` and \
         `{SECTION_END}` with this, byte for byte (the two marker lines below excluded):\n\
         ----- BEGIN section -----{expected}----- END section -----\n",
        first_difference(&committed, &expected)
    );
}

#[test]
fn the_openapi_route_schemas_state_each_level_range_and_the_encoding_tokens() {
    for schema in ROUTE_SCHEMAS {
        for encoding in CompressionEncoding::ALL {
            let levels = encoding.levels();
            assert_eq!(
                documented_bounds(schema, encoding.level_field()),
                (Some(*levels.start()), Some(*levels.end())),
                "{schema}.{} in openapi.yaml",
                encoding.level_field()
            );
        }
        assert!(
            schema_block(schema)
                .iter()
                .any(|line| line.trim_end() == "        compression_encodings:"),
            "{schema} documents compression_encodings"
        );
    }
    let tokens: Vec<&str> = CompressionEncoding::ALL.iter().map(|e| e.token()).collect();
    let enum_line = format!("enum: [{}]", tokens.join(", "));
    assert!(
        schema_block("CompressionEncoding")
            .iter()
            .any(|line| line.trim() == enum_line),
        "openapi.yaml's CompressionEncoding reads `{enum_line}`"
    );
}

#[test]
fn every_rendering_names_every_encoding() {
    // The renderings iterate the model, so this holds by construction;
    // it keeps an edit of a renderer from dropping an entry while still
    // comparing equal to its own output.
    let module = rendered_module();
    let section = rendered_section();
    for encoding in CompressionEncoding::ALL {
        assert!(module.contains(&format!("token: '{}'", encoding.token())));
        assert!(section.contains(&format!("`{}`", encoding.level_field())));
    }
}
