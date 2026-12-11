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

//! The guard on the route bounds the dashboard checks before a save:
//! `route-bounds.generated.ts`, which the route form and its tabs read,
//! rendered here from `lorica_config::validation::route` (the field
//! table and the bounds of the nested configurations) and from
//! `lorica_waf::SEVERITY_SCALE` and `DEFAULT_CUSTOM_RULE_SEVERITY`, and
//! compared with the committed file
//! byte for byte. A bound moved in Rust turns this red until the file
//! says the same. Nothing is auto-written.

use lorica_config::validation::route::{
    RouteFieldBound, BOT_COOKIE_TTL_MAX, BOT_POW_DIFFICULTY_MAX, BOT_POW_DIFFICULTY_MIN,
    MIRROR_MAX_BODY_BYTES_MAX, MIRROR_TIMEOUT_MS_MAX, RATE_LIMIT_MAX,
    RESPONSE_REWRITE_MAX_BODY_CEILING, RESPONSE_REWRITE_PATTERN_MAX_LEN,
    RESPONSE_REWRITE_REPLACEMENT_MAX_LEN, ROUTE_FIELD_BOUNDS,
};

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/route-bounds.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/route-bounds.generated.ts";

/// The management API document, whose route schemas state some of the
/// same bounds.
const OPENAPI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));

/// The schemas of `openapi.yaml` that carry a route's fields.
const ROUTE_SCHEMAS: [&str; 3] = ["Route", "CreateRouteRequest", "UpdateRouteRequest"];

/// A constant of `lorica_config::validation::route` under its own name,
/// so the name the module exports cannot drift from the one it reads.
macro_rules! named {
    ($constant:ident) => {
        (stringify!($constant), $constant as i64)
    };
}

/// The bounds of a route's nested configurations, exported one by one.
fn nested_bounds() -> [(&'static str, i64); 9] {
    [
        named!(RATE_LIMIT_MAX),
        named!(BOT_COOKIE_TTL_MAX),
        named!(BOT_POW_DIFFICULTY_MIN),
        named!(BOT_POW_DIFFICULTY_MAX),
        named!(MIRROR_TIMEOUT_MS_MAX),
        named!(MIRROR_MAX_BODY_BYTES_MAX),
        named!(RESPONSE_REWRITE_MAX_BODY_CEILING),
        named!(RESPONSE_REWRITE_PATTERN_MAX_LEN),
        named!(RESPONSE_REWRITE_REPLACEMENT_MAX_LEN),
    ]
}

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from lorica-config's `validation::route` bounds and lorica-waf's\n\
         // `SEVERITY_SCALE` by lorica-api/tests/route_bounds_fixture.rs, which prints the\n\
         // whole file as it must read when the committed one differs. Replace the file with\n\
         // that output; never edit it by hand.\n\n",
    );
    out.push_str(
        "/** The range a route field accepts, both ends inclusive. */\n\
         export interface RouteFieldBound {\n  readonly min: number;\n  readonly max: number;\n}\n\n",
    );
    out.push_str("/** A route field the API holds to a range. */\n");
    out.push_str(&format!(
        "export type RouteBoundedField =\n{};\n\n",
        ROUTE_FIELD_BOUNDS
            .iter()
            .map(|bound| format!("  | '{}'", bound.field))
            .collect::<Vec<String>>()
            .join("\n")
    ));
    out.push_str(
        "/**\n * Every bounded numeric field of a route, by its name on the route\n \
         * (`ROUTE_FIELD_BOUNDS`). A few also take a 0 below the range that clears\n \
         * them; the form says which.\n */\n",
    );
    out.push_str(
        "export const ROUTE_FIELD_BOUNDS: Readonly<Record<RouteBoundedField, RouteFieldBound>> = {\n",
    );
    for RouteFieldBound { field, min, max } in ROUTE_FIELD_BOUNDS {
        out.push_str(&format!("  {field}: {{ min: {min}, max: {max} }},\n"));
    }
    out.push_str("};\n\n");
    for (name, value) in nested_bounds() {
        out.push_str(&format!(
            "/** `{name}` of lorica-config's `validation::route`. */\nexport const {name} = {value};\n\n"
        ));
    }
    out.push_str(
        "/** The WAF severity scale every rule is scored on (`lorica_waf::SEVERITY_SCALE`). */\n",
    );
    out.push_str(&format!(
        "export const WAF_SEVERITY_MIN = {};\nexport const WAF_SEVERITY_MAX = {};\n\n",
        lorica_waf::SEVERITY_SCALE.start(),
        lorica_waf::SEVERITY_SCALE.end()
    ));
    out.push_str(&format!(
        "/** The severity a custom rule takes when created without one \
         (`lorica_waf::DEFAULT_CUSTOM_RULE_SEVERITY`). */\n\
         export const WAF_CUSTOM_RULE_DEFAULT_SEVERITY = {};\n",
        lorica_waf::DEFAULT_CUSTOM_RULE_SEVERITY
    ));
    out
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
fn the_dashboard_route_bounds_module_is_what_rust_renders() {
    let expected: String = rendered_module();
    if GENERATED_FIXTURE == expected {
        return;
    }
    panic!(
        "\n{FIXTURE_PATH} is not what the Rust bounds render.\n\nFirst difference, {}\n\n\
         Replace the whole file with this, byte for byte (everything between the two marker \
         lines, excluded), and never edit it by hand:\n\
         ----- BEGIN {FIXTURE_PATH} -----\n{expected}----- END {FIXTURE_PATH} -----\n",
        first_difference(GENERATED_FIXTURE, &expected)
    );
}

/// The lines describing `field` in the schema `schema` of `openapi.yaml`,
/// empty when the schema does not document it.
fn property_lines(schema: &str, field: &str) -> Vec<&'static str> {
    let opening = format!("    {schema}:");
    let mut schema_lines = OPENAPI
        .lines()
        .skip_while(|line| line.trim_end() != opening);
    assert!(
        schema_lines.next().is_some(),
        "openapi.yaml has no schema `{schema}`"
    );
    let property = format!("        {field}:");
    schema_lines
        .take_while(|line| line.trim_end().is_empty() || line.starts_with("      "))
        .skip_while(|line| line.trim_end() != property)
        .skip(1)
        .take_while(|line| line.starts_with("          "))
        .collect()
}

/// The integer after `key:` among `lines`, when one is stated.
fn stated(lines: &[&str], key: &str) -> Option<i64> {
    lines.iter().find_map(|line| {
        line.trim()
            .strip_prefix(&format!("{key}:"))
            .map(|value| value.trim().parse::<i64>().expect("an integer bound"))
    })
}

/// A bound `openapi.yaml` states on a route field is the one the API
/// enforces. The document is prose for clients, not rendered from the
/// table, so a bound moved in Rust would otherwise leave a stale copy
/// there. A field may state none.
#[test]
fn the_openapi_route_schemas_state_the_enforced_bounds() {
    for schema in ROUTE_SCHEMAS {
        for bound in ROUTE_FIELD_BOUNDS {
            let lines = property_lines(schema, bound.field);
            if let Some(minimum) = stated(&lines, "minimum") {
                assert_eq!(minimum, bound.min, "{schema}.{} minimum", bound.field);
            }
            if let Some(maximum) = stated(&lines, "maximum") {
                assert_eq!(maximum, bound.max, "{schema}.{} maximum", bound.field);
            }
        }
    }
}

#[test]
fn the_module_names_every_bounded_route_field() {
    // The rendering iterates the table, so this holds by construction;
    // it keeps an edit of the renderer from dropping an entry while
    // still comparing equal to its own output.
    let module = rendered_module();
    for bound in ROUTE_FIELD_BOUNDS {
        assert!(module.contains(&format!("  {}: {{ min: ", bound.field)));
    }
}
