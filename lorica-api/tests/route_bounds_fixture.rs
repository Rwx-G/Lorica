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

//! The guard on the route bounds the dashboard checks before a save and
//! the route defaults it starts a form from:
//! `route-bounds.generated.ts`, which the route form and its tabs read,
//! rendered here from `lorica_config::validation::route` (the field
//! table and the table of the nested configurations' bounds), from the
//! route model's defaults (`lorica_config::models::ROUTE_NUMERIC_DEFAULTS`,
//! `ROUTE_FLAG_DEFAULTS`, `ROUTE_TEXT_DEFAULTS` and the `Default` of the
//! route's enums), from `LoadBalancing::VARIANTS`, the one algorithm
//! list of routes and streams, and from
//! `lorica_waf::SEVERITY_SCALE` and `DEFAULT_CUSTOM_RULE_SEVERITY`, and
//! compared with the committed file
//! byte for byte. A bound, a default or a variant moved in Rust turns
//! this red until the file says the same. Nothing is auto-written.
//!
//! It also holds the defaults `openapi.yaml` states on the route schemas
//! to the same constants, and each `load_balancing` enum it states to
//! the variant list.

use std::collections::BTreeSet;

use lorica_config::models::{
    default_compression_encodings, HeaderMatchType, LoadBalancing, NamedDefault, PathMatchType,
    RateLimitScope, ResponseRewriteRule, WafMode, DEFAULT_COMPRESSION_LEVEL, ROUTE_FLAG_DEFAULTS,
    ROUTE_NUMERIC_DEFAULTS, ROUTE_TEXT_DEFAULTS,
};
use lorica_config::validation::route::{
    NamedBound, RouteFieldBound, NESTED_ROUTE_BOUNDS, ROUTE_FIELD_BOUNDS,
};
use lorica_config::validation::settings::ABSOLUTE_PATH_MAX_LEN;
use serde_json::Value;
use strum::VariantArray as _;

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

/// The source of `lorica_config::validation::route`, read to find the
/// constants it declares: a bound added there and left out of both
/// tables is a bound the dashboard never learns.
const ROUTE_RULES_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-config/src/validation/route.rs"
));

/// The source of the route model, read to find the `*_DEFAULT`
/// constants it declares: a default added there and left out of
/// `ROUTE_NUMERIC_DEFAULTS` is a default the dashboard never learns.
const ROUTE_MODEL_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-config/src/models/route.rs"
));

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from lorica-config's `validation::route` bounds, route model\n\
         // defaults and `LoadBalancing` variants and lorica-waf's `SEVERITY_SCALE` by\n\
         // lorica-api/tests/route_bounds_fixture.rs, which prints the whole file as it\n\
         // must read when the committed one differs. Replace the file with that output;\n\
         // never edit it by hand.\n\n",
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
    for NamedBound { name, value } in NESTED_ROUTE_BOUNDS {
        out.push_str(&format!(
            "/** `{name}` of lorica-config's `validation::route`. */\nexport const {name} = {value};\n\n"
        ));
    }
    // The path settings share the route form's validators module, so
    // their one length bound rides here.
    let NamedBound { name, value } = NamedBound {
        name: stringify!(ABSOLUTE_PATH_MAX_LEN),
        value: ABSOLUTE_PATH_MAX_LEN as i64,
    };
    out.push_str(&format!(
        "/** `{name}` of lorica-config's `validation::settings`. */\nexport const {name} = {value};\n\n"
    ));
    for NamedDefault { name, value } in ROUTE_NUMERIC_DEFAULTS {
        out.push_str(&format!(
            "/** `{name}` of lorica-config's route model, applied when the field is left unset. */\n\
             export const {name} = {value};\n\n"
        ));
    }
    for NamedDefault { name, value } in ROUTE_FLAG_DEFAULTS {
        out.push_str(&format!(
            "/** `{name}` of lorica-config's route model, applied when the field is left unset. */\n\
             export const {name} = {value};\n\n"
        ));
    }
    // Each text is printable ASCII (the captcha alphabet is held to it
    // by `validate_bot_protection`, the others are names and a media
    // type), for which Rust's string escaping is a valid JavaScript
    // string literal; `text_defaults_are_printable_ascii` holds it.
    for NamedDefault { name, value } in ROUTE_TEXT_DEFAULTS {
        out.push_str(&format!(
            "/** `{name}` of lorica-config's route model, applied when the field is left unset. */\n\
             export const {name} = {value:?};\n\n"
        ));
    }
    for (name, rust_type, value) in enum_defaults() {
        out.push_str(&format!(
            "/** `{rust_type}::default()` of lorica-config's route model, applied when the field is left unset. */\n\
             export const {name} = {value};\n\n"
        ));
    }
    out.push_str(&format!(
        "/** Every balancing algorithm, routes and streams alike, in the order of \
         lorica-config's `LoadBalancing::VARIANTS`. */\n\
         export const LOAD_BALANCING_VALUES = [{}] as const;\n\n",
        load_balancing_words()
            .iter()
            .map(|word| format!("'{word}'"))
            .collect::<Vec<String>>()
            .join(", ")
    ));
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

/// The route enums whose `Default` the form starts from: the exported
/// name, the Rust type, and its default as the API spells it (a JSON
/// string, which is a JavaScript string literal).
fn enum_defaults() -> [(&'static str, &'static str, String); 3] {
    let spelled = |value: Value| value.to_string();
    [
        (
            "LOAD_BALANCING_DEFAULT",
            "LoadBalancing",
            spelled(serde_json::to_value(LoadBalancing::default()).expect("serialises")),
        ),
        (
            "WAF_MODE_DEFAULT",
            "WafMode",
            spelled(serde_json::to_value(WafMode::default()).expect("serialises")),
        ),
        (
            "RATE_LIMIT_SCOPE_DEFAULT",
            "RateLimitScope",
            spelled(serde_json::to_value(RateLimitScope::default()).expect("serialises")),
        ),
    ]
}

/// Every `LoadBalancing` variant as the API spells it, in declaration
/// order.
fn load_balancing_words() -> Vec<&'static str> {
    LoadBalancing::VARIANTS
        .iter()
        .map(LoadBalancing::as_str)
        .collect()
}

/// Each `load_balancing` enum `openapi.yaml` states, on the three route
/// schemas and the stream view the stream requests point at, is the
/// variant list.
#[test]
fn every_openapi_load_balancing_enum_is_the_variant_list() {
    let expected = format!("enum: [{}]", load_balancing_words().join(", "));
    for schema in ROUTE_SCHEMAS.iter().chain(&["StreamResponse"]) {
        let lines = property_lines(schema, "load_balancing");
        let stated: Vec<&str> = lines
            .iter()
            .map(|line| line.trim())
            .filter(|line| line.starts_with("enum:"))
            .collect();
        assert_eq!(
            stated,
            [expected.as_str()],
            "{schema}.load_balancing in openapi.yaml"
        );
    }
}

#[test]
fn text_defaults_are_printable_ascii() {
    for NamedDefault { name, value } in ROUTE_TEXT_DEFAULTS {
        assert!(
            value.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
            "`{name}` must stay printable ASCII to be rendered as it is"
        );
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
    let property = format!("        {field}:");
    schema_lines(schema)
        .into_iter()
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

/// The integer types a bound or a numeric default is declared with.
const INTEGER_TYPES: [&str; 10] = [
    "u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize",
];

/// The names `pub const` declares in `source` with one of `types`.
fn declared_constants<'a>(source: &'a str, types: &[&str]) -> Vec<&'a str> {
    source
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.strip_prefix("pub const ")?.split_once(':')?;
            let declared_type = rest.trim_start().split([' ', '=', ';']).next()?;
            types.contains(&declared_type).then_some(name)
        })
        .collect()
}

/// The names `pub const` declares with an integer type in `source`.
fn declared_integer_constants(source: &str) -> Vec<&str> {
    declared_constants(source, &INTEGER_TYPES)
}

/// A bound added to the route rules reaches the dashboard: each public
/// integer constant of the module is read by the field table or carried
/// by the nested table, which the module above renders.
#[test]
fn every_bound_of_the_route_rules_is_rendered() {
    let field_table = ROUTE_RULES_SOURCE
        .split_once("pub const ROUTE_FIELD_BOUNDS")
        .and_then(|(_, rest)| rest.split_once("\n];"))
        .map(|(table, _)| table)
        .expect("the source declares ROUTE_FIELD_BOUNDS");
    let declared = declared_integer_constants(ROUTE_RULES_SOURCE);
    assert!(
        declared.contains(&"RATE_LIMIT_MAX"),
        "the declaration scan reads the source: {declared:?}"
    );
    for name in declared {
        let read_by_field_table = field_table
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|token| token == name);
        let nested = NESTED_ROUTE_BOUNDS.iter().any(|bound| bound.name == name);
        assert!(
            read_by_field_table || nested,
            "`{name}` is a bound of lorica-config's validation::route that neither \
             ROUTE_FIELD_BOUNDS reads nor NESTED_ROUTE_BOUNDS carries: add it to \
             NESTED_ROUTE_BOUNDS so the dashboard can hold a form to it"
        );
    }
}

/// A default added to the route model reaches the dashboard: each
/// public integer constant of the model named `*_DEFAULT` is carried by
/// `ROUTE_NUMERIC_DEFAULTS`, which the module above renders.
#[test]
fn every_numeric_default_of_the_route_model_is_rendered() {
    let declared: Vec<&str> = declared_integer_constants(ROUTE_MODEL_SOURCE)
        .into_iter()
        .filter(|name| name.ends_with("_DEFAULT"))
        .collect();
    assert!(
        declared.contains(&"CONNECT_TIMEOUT_S_DEFAULT"),
        "the declaration scan reads the source: {declared:?}"
    );
    for name in declared {
        assert!(
            ROUTE_NUMERIC_DEFAULTS
                .iter()
                .any(|default| default.name == name),
            "`{name}` is a default of lorica-config's route model that \
             ROUTE_NUMERIC_DEFAULTS does not carry: add it so the dashboard's form \
             starts from it"
        );
    }
}

/// A flag or text default added to the route model reaches the
/// dashboard: each public `bool` or `&str` constant of the model named
/// `*_DEFAULT` is carried by `ROUTE_FLAG_DEFAULTS` or
/// `ROUTE_TEXT_DEFAULTS`, which the module above renders.
#[test]
fn every_flag_and_text_default_of_the_route_model_is_rendered() {
    for (types, table, table_name, witness) in [
        (
            &["bool"][..],
            ROUTE_FLAG_DEFAULTS
                .iter()
                .map(|d| d.name)
                .collect::<Vec<_>>(),
            "ROUTE_FLAG_DEFAULTS",
            "ACCESS_LOG_ENABLED_DEFAULT",
        ),
        (
            &["&str"][..],
            ROUTE_TEXT_DEFAULTS
                .iter()
                .map(|d| d.name)
                .collect::<Vec<_>>(),
            "ROUTE_TEXT_DEFAULTS",
            "SECURITY_HEADERS_DEFAULT",
        ),
    ] {
        let declared: Vec<&str> = declared_constants(ROUTE_MODEL_SOURCE, types)
            .into_iter()
            .filter(|name| name.ends_with("_DEFAULT"))
            .collect();
        assert!(
            declared.contains(&witness),
            "the declaration scan reads the source: {declared:?}"
        );
        for name in declared {
            assert!(
                table.contains(&name),
                "`{name}` is a default of lorica-config's route model that {table_name} \
                 does not carry: add it so the dashboard's form starts from it"
            );
        }
    }
}

/// Where each route default constant is documented in `openapi.yaml`:
/// the constant, then the schema and the property whose `default:` must
/// state it. A constant of `ROUTE_NUMERIC_DEFAULTS`, `ROUTE_FLAG_DEFAULTS`
/// or `ROUTE_TEXT_DEFAULTS` missing here and from
/// [`DEFAULTS_NOT_ON_THE_WIRE`] fails
/// `every_route_default_constant_is_placed_in_the_schemas`.
const DOCUMENTED_CONSTANTS: &[(&str, &str, &str)] = &[
    ("PATH_PREFIX_DEFAULT", "CreateRouteRequest", "path_prefix"),
    (
        "SECURITY_HEADERS_DEFAULT",
        "CreateRouteRequest",
        "security_headers",
    ),
    (
        "CONNECT_TIMEOUT_S_DEFAULT",
        "CreateRouteRequest",
        "connect_timeout_s",
    ),
    (
        "READ_TIMEOUT_S_DEFAULT",
        "CreateRouteRequest",
        "read_timeout_s",
    ),
    (
        "SEND_TIMEOUT_S_DEFAULT",
        "CreateRouteRequest",
        "send_timeout_s",
    ),
    ("CACHE_TTL_S_DEFAULT", "CreateRouteRequest", "cache_ttl_s"),
    (
        "CACHE_MAX_BYTES_DEFAULT",
        "CreateRouteRequest",
        "cache_max_bytes",
    ),
    (
        "SLOWLORIS_THRESHOLD_MS_DEFAULT",
        "CreateRouteRequest",
        "slowloris_threshold_ms",
    ),
    (
        "AUTO_BAN_DURATION_S_DEFAULT",
        "CreateRouteRequest",
        "auto_ban_duration_s",
    ),
    (
        "STALE_WHILE_REVALIDATE_S_DEFAULT",
        "CreateRouteRequest",
        "stale_while_revalidate_s",
    ),
    (
        "STALE_IF_ERROR_S_DEFAULT",
        "CreateRouteRequest",
        "stale_if_error_s",
    ),
    ("WAF_ENABLED_DEFAULT", "CreateRouteRequest", "waf_enabled"),
    ("FORCE_HTTPS_DEFAULT", "CreateRouteRequest", "force_https"),
    (
        "ACCESS_LOG_ENABLED_DEFAULT",
        "CreateRouteRequest",
        "access_log_enabled",
    ),
    (
        "WEBSOCKET_ENABLED_DEFAULT",
        "CreateRouteRequest",
        "websocket_enabled",
    ),
    (
        "COMPRESSION_ENABLED_DEFAULT",
        "CreateRouteRequest",
        "compression_enabled",
    ),
    (
        "CACHE_ENABLED_DEFAULT",
        "CreateRouteRequest",
        "cache_enabled",
    ),
    (
        "STICKY_SESSION_DEFAULT",
        "CreateRouteRequest",
        "sticky_session",
    ),
    (
        "SERVE_ROBOTS_TXT_DEFAULT",
        "CreateRouteRequest",
        "serve_robots_txt",
    ),
    (
        "CASE_INSENSITIVE_PATHS_DEFAULT",
        "CreateRouteRequest",
        "case_insensitive_paths",
    ),
    (
        "FORWARD_AUTH_TIMEOUT_MS_DEFAULT",
        "ForwardAuthConfig",
        "timeout_ms",
    ),
    (
        "FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT",
        "ForwardAuthConfig",
        "verdict_cache_ttl_ms",
    ),
    (
        "MIRROR_SAMPLE_PERCENT_DEFAULT",
        "MirrorConfig",
        "sample_percent",
    ),
    ("MIRROR_TIMEOUT_MS_DEFAULT", "MirrorConfig", "timeout_ms"),
    (
        "MIRROR_MAX_BODY_BYTES_DEFAULT",
        "MirrorConfig",
        "max_body_bytes",
    ),
    (
        "RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT",
        "ResponseRewriteConfig",
        "max_body_bytes",
    ),
    ("MTLS_REQUIRED_DEFAULT", "MtlsConfig", "required"),
    (
        "BOT_COOKIE_TTL_S_DEFAULT",
        "BotProtectionConfig",
        "cookie_ttl_s",
    ),
    (
        "BOT_POW_DIFFICULTY_DEFAULT",
        "BotProtectionConfig",
        "pow_difficulty",
    ),
    (
        "BOT_CAPTCHA_ALPHABET_DEFAULT",
        "BotProtectionConfig",
        "captcha_alphabet",
    ),
];

/// Route default constants with no `default:` in the schemas, and why:
/// what a client leaves out is not filled in with them on the wire.
const DEFAULTS_NOT_ON_THE_WIRE: &[(&str, &str)] = &[
    (
        "WAF_BODY_SCAN_MAX_BYTES_DEFAULT",
        "an unset waf_body_scan_max_bytes stays null; the proxy applies the value at request time",
    ),
    (
        "RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT",
        "an empty content_type_prefixes stays empty; the proxy matches the prefix at response time",
    ),
];

/// The defaults the schemas state that no constant names, each read
/// from the Rust type the API deserialises or builds the value with.
fn documented_model_defaults() -> Vec<(&'static str, &'static str, Value)> {
    let rule: ResponseRewriteRule =
        serde_json::from_value(serde_json::json!({"pattern": "a", "replacement": "b"}))
            .expect("a minimal rewrite rule");
    let level = Value::from(DEFAULT_COMPRESSION_LEVEL);
    let to_value = |value: Result<Value, serde_json::Error>| value.expect("serialises");
    vec![
        (
            "CreateRouteRequest",
            "load_balancing",
            to_value(serde_json::to_value(LoadBalancing::default())),
        ),
        (
            "CreateRouteRequest",
            "waf_mode",
            to_value(serde_json::to_value(WafMode::default())),
        ),
        (
            "CreateRouteRequest",
            "compression_encodings",
            to_value(serde_json::to_value(default_compression_encodings())),
        ),
        (
            "CreateRouteRequest",
            "compression_gzip_level",
            level.clone(),
        ),
        (
            "CreateRouteRequest",
            "compression_brotli_level",
            level.clone(),
        ),
        ("CreateRouteRequest", "compression_zstd_level", level),
        (
            "HeaderRule",
            "match_type",
            to_value(serde_json::to_value(HeaderMatchType::default())),
        ),
        (
            "PathRule",
            "match_type",
            to_value(serde_json::to_value(PathMatchType::default())),
        ),
        (
            "RateLimitConfig",
            "scope",
            to_value(serde_json::to_value(RateLimitScope::default())),
        ),
        (
            "ResponseRewriteRule",
            "is_regex",
            Value::from(rule.is_regex),
        ),
    ]
}

/// The value of route default constant `name`, from the model's tables.
fn constant_value(name: &str) -> Value {
    ROUTE_NUMERIC_DEFAULTS
        .iter()
        .find(|d| d.name == name)
        .map(|d| Value::from(d.value))
        .or_else(|| {
            ROUTE_FLAG_DEFAULTS
                .iter()
                .find(|d| d.name == name)
                .map(|d| Value::from(d.value))
        })
        .or_else(|| {
            ROUTE_TEXT_DEFAULTS
                .iter()
                .find(|d| d.name == name)
                .map(|d| Value::from(d.value))
        })
        .unwrap_or_else(|| panic!("`{name}` is no route default constant of lorica-config"))
}

/// The schemas of `openapi.yaml` that describe a route: the three route
/// schemas and every schema they reach through a `$ref`.
fn route_family_schemas() -> BTreeSet<String> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<String> = ROUTE_SCHEMAS.iter().map(|s| s.to_string()).collect();
    while let Some(schema) = pending.pop() {
        if !found.insert(schema.clone()) {
            continue;
        }
        for line in schema_lines(&schema) {
            if let Some(target) = line
                .trim()
                .strip_prefix("$ref: ")
                .map(|reference| reference.trim_matches(['"', '\'']))
                .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
            {
                pending.push(target.to_string());
            }
        }
    }
    found
}

/// The lines of the schema `schema` of `openapi.yaml`, its heading
/// excluded.
fn schema_lines(schema: &str) -> Vec<&'static str> {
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

/// Each `default:` the schema `schema` states, by property, read as the
/// JSON value it spells.
fn stated_defaults(schema: &str) -> Vec<(String, Value)> {
    let mut property: Option<String> = None;
    let mut out = Vec::new();
    for line in schema_lines(schema) {
        if let Some(name) = line
            .strip_prefix("        ")
            .filter(|rest| !rest.starts_with(' '))
            .and_then(|rest| rest.trim_end().strip_suffix(':'))
        {
            property = Some(name.to_string());
        } else if let (Some(name), Some(value)) = (
            &property,
            line.strip_prefix("          default:").map(str::trim),
        ) {
            out.push((name.clone(), yaml_scalar(value)));
        }
    }
    out
}

/// The JSON value of a YAML scalar or flow sequence as `openapi.yaml`
/// writes a default: an integer, a boolean, a list of plain words, or a
/// string, plain or quoted.
fn yaml_scalar(text: &str) -> Value {
    if let Ok(integer) = text.parse::<i64>() {
        return Value::from(integer);
    }
    if let Ok(flag) = text.parse::<bool>() {
        return Value::from(flag);
    }
    if let Some(items) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        return Value::Array(
            items
                .split(',')
                .map(|item| yaml_scalar(item.trim()))
                .collect(),
        );
    }
    let unquoted = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .or_else(|| text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')))
        .unwrap_or(text);
    Value::from(unquoted)
}

/// The value Rust applies for `schema.property`, when a constant or a
/// model type names it.
fn rust_default(schema: &str, property: &str) -> Option<Value> {
    DOCUMENTED_CONSTANTS
        .iter()
        .find(|(_, s, p)| *s == schema && *p == property)
        .map(|(name, _, _)| constant_value(name))
        .or_else(|| {
            documented_model_defaults()
                .into_iter()
                .find(|(s, p, _)| *s == schema && *p == property)
                .map(|(_, _, value)| value)
        })
}

/// Every `default:` stated on a route schema is the value the API
/// applies, read from the constant or the type that applies it; a
/// default stated with nothing to hold it to is refused, as is a default
/// written as prose in a description, which nothing can check.
#[test]
fn the_openapi_route_schemas_state_the_applied_defaults() {
    let mut checked = 0;
    for schema in route_family_schemas() {
        for line in schema_lines(&schema) {
            assert!(
                !line.contains(" Default "),
                "{schema}: a default written as prose, state it as `default:` instead: {line}"
            );
        }
        for (property, stated) in stated_defaults(&schema) {
            let applied = rust_default(&schema, &property).unwrap_or_else(|| {
                panic!(
                    "{schema}.{property} states `default: {stated}` that no constant or model \
                     type is mapped to: map it in DOCUMENTED_CONSTANTS or \
                     documented_model_defaults"
                )
            });
            assert_eq!(stated, applied, "{schema}.{property} default");
            checked += 1;
        }
    }
    assert!(checked > 0, "the scan reads the schemas' defaults");
}

/// Each route default constant is either stated where the mapping puts
/// it, or named as one the wire never carries; and each mapping points at
/// a property that states it, so the table cannot go stale.
#[test]
fn every_route_default_constant_is_placed_in_the_schemas() {
    let constants = ROUTE_NUMERIC_DEFAULTS
        .iter()
        .map(|d| d.name)
        .chain(ROUTE_FLAG_DEFAULTS.iter().map(|d| d.name))
        .chain(ROUTE_TEXT_DEFAULTS.iter().map(|d| d.name));
    for name in constants {
        let documented = DOCUMENTED_CONSTANTS.iter().any(|(n, _, _)| *n == name);
        let exempt = DEFAULTS_NOT_ON_THE_WIRE.iter().any(|(n, _)| *n == name);
        assert!(
            documented != exempt,
            "`{name}` must be in exactly one of DOCUMENTED_CONSTANTS and DEFAULTS_NOT_ON_THE_WIRE"
        );
    }
    let model = documented_model_defaults();
    let placements = DOCUMENTED_CONSTANTS
        .iter()
        .map(|(_, schema, property)| (*schema, *property))
        .chain(
            model
                .iter()
                .map(|(schema, property, _)| (*schema, *property)),
        );
    for (schema, property) in placements {
        assert!(
            stated_defaults(schema).iter().any(|(p, _)| p == property),
            "{schema}.{property} is mapped to a default but states none"
        );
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
