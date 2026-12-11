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

//! The guard on the dashboard's copy of the rules the management API
//! holds names to outside the global settings document:
//! `name-bounds.generated.ts`.
//!
//! The module is rendered here from the constants of `lorica_api::users`
//! and `lorica_config::validation::settings::bounds`, and compared with
//! the committed file byte for byte, the way `bench_limits_fixture.rs`
//! holds its own: a bound or a pattern moved in Rust turns this red until
//! the file is replaced with what the failure prints. Nothing is
//! auto-written.
//!
//! A pattern is shared as text, and the dashboard compiles it in another
//! regex dialect, so the module also carries vectors: names with the
//! verdict the API's own validator gives each, which the dashboard's
//! tests replay against the pattern and the bounds as it applies them.

use lorica_api::users::{validate_username, USERNAME_MAX_LEN, USERNAME_MIN_LEN, USERNAME_PATTERN};
use lorica_config::validation::settings::bounds::{
    SECURITY_PRESET_NAME_MAX_LEN, SECURITY_PRESET_NAME_PATTERN,
};
use lorica_config::validation::settings::validate_security_preset_name;

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/name-bounds.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/name-bounds.generated.ts";

/// Every bound, by its Rust name, with what it bounds and its value.
fn bounds() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "USERNAME_MIN_LEN",
            "shortest username of a new account",
            USERNAME_MIN_LEN.to_string(),
        ),
        (
            "USERNAME_MAX_LEN",
            "longest username of a new account",
            USERNAME_MAX_LEN.to_string(),
        ),
        (
            "SECURITY_PRESET_NAME_MAX_LEN",
            "longest name of a custom security header preset",
            SECURITY_PRESET_NAME_MAX_LEN.to_string(),
        ),
    ]
}

/// Every pattern, by its Rust name, with what it shapes and its text.
fn patterns() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "USERNAME_PATTERN",
            "username of a new account",
            USERNAME_PATTERN,
        ),
        (
            "SECURITY_PRESET_NAME_PATTERN",
            "name of a custom security header preset",
            SECURITY_PRESET_NAME_PATTERN,
        ),
    ]
}

/// Names around each rule: the bounds, both ends of each, the first
/// character, and characters the dashboard's dialect could read apart
/// from the API's (a class range, an escaped `-`, an anchor, non-ASCII).
fn candidates(min_len: usize, max_len: usize) -> Vec<String> {
    let mut names: Vec<String> = [
        "admin",
        "ops.team-1",
        "a_b",
        "1abc",
        "abc-",
        "api-strict",
        "A_1",
        "Admin",
        ".dot",
        "-dash",
        "_under",
        "has space",
        " api",
        "tab\t",
        "abc\n",
        "caf\u{e9}",
        "abc!",
        "a/b",
        "a\\b",
        "a,b",
    ]
    .iter()
    .map(|name| (*name).to_string())
    .collect();
    for len in [min_len.saturating_sub(1), min_len, max_len, max_len + 1] {
        names.push("a".repeat(len));
    }
    names
}

/// `(input, accepted)` for each candidate, as `accepts` answers.
fn vectors(names: Vec<String>, accepts: impl Fn(&str) -> bool) -> Vec<(String, bool)> {
    names
        .into_iter()
        .map(|name| {
            let accepted = accepts(&name);
            (name, accepted)
        })
        .collect()
}

/// Every vector set, by its TypeScript name.
fn vector_sets() -> Vec<(&'static str, Vec<(String, bool)>)> {
    vec![
        (
            "USERNAME_VECTORS",
            vectors(candidates(USERNAME_MIN_LEN, USERNAME_MAX_LEN), |name| {
                validate_username(name).is_ok()
            }),
        ),
        (
            "SECURITY_PRESET_NAME_VECTORS",
            vectors(candidates(1, SECURITY_PRESET_NAME_MAX_LEN), |name| {
                validate_security_preset_name(name).is_ok()
            }),
        ),
    ]
}

/// `text` as a TypeScript string literal (a JSON one is).
fn literal(text: &str) -> String {
    serde_json::to_string(text).expect("a string encodes")
}

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from Rust by lorica-api/tests/name_bounds_fixture.rs, which\n\
         // prints the whole file as it must read when the committed one differs. Replace\n\
         // the file with that output; never edit it by hand.\n\n",
    );
    out.push_str(
        "// The length bounds and patterns the management API holds names to outside\n\
         // the settings document, by their Rust names (`lorica_api::users` and\n\
         // `lorica_config::validation::settings::bounds`).\n",
    );
    for (name, bounds, value) in bounds() {
        out.push_str(&format!(
            "/** The {bounds}. */\nexport const {name} = {value};\n"
        ));
    }
    for (name, shapes, pattern) in patterns() {
        out.push_str(&format!(
            "/** The regular expression the whole {shapes} matches, as an input's `pattern` takes it. */\n\
             export const {name} = {};\n",
            literal(pattern)
        ));
    }
    out.push_str(
        "\n/** A name, and whether the API's own validator accepts it. */\n\
         export interface NameVector {\n  readonly input: string;\n  readonly accepted: boolean;\n}\n",
    );
    for (name, vectors) in vector_sets() {
        out.push_str(&format!(
            "\nexport const {name}: readonly NameVector[] = [\n"
        ));
        for (input, accepted) in vectors {
            out.push_str(&format!(
                "  {{ input: {}, accepted: {accepted} }},\n",
                literal(&input)
            ));
        }
        out.push_str("];\n");
    }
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
fn the_dashboard_name_bounds_module_is_what_rust_renders() {
    let expected: String = rendered_module();
    if GENERATED_FIXTURE == expected {
        return;
    }
    panic!(
        "\n{FIXTURE_PATH} is not what the Rust constants render.\n\nFirst difference, {}\n\n\
         Replace the whole file with this, byte for byte (everything between the two marker \
         lines, excluded), and never edit it by hand:\n\
         ----- BEGIN {FIXTURE_PATH} -----\n{expected}----- END {FIXTURE_PATH} -----\n",
        first_difference(GENERATED_FIXTURE, &expected)
    );
}

#[test]
fn the_rendering_names_every_bound() {
    // The rendering iterates the list, so this holds by construction;
    // it keeps an edit of the renderer from dropping an entry while
    // still comparing equal to its own output.
    let module = rendered_module();
    for (name, _, value) in bounds() {
        assert!(module.contains(&format!("export const {name} = {value};")));
    }
    for (name, _, pattern) in patterns() {
        assert!(module.contains(&format!("export const {name} = {};", literal(pattern))));
    }
}

#[test]
fn each_vector_set_holds_both_verdicts() {
    for (name, vectors) in vector_sets() {
        assert!(vectors.iter().any(|(_, accepted)| *accepted), "{name}");
        assert!(vectors.iter().any(|(_, accepted)| !*accepted), "{name}");
    }
}

/// The management API's own description, read as text, as the other
/// OpenAPI guards of this crate read it.
const OPENAPI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));

/// The value after `key:` among the lines of the property `field` that
/// follows `anchor`, the property's own indentation being `indent`.
fn documented_after(anchor: &str, indent: usize, field: &str, key: &str) -> Option<String> {
    let property = format!("{}{field}:", " ".repeat(indent));
    let nested = " ".repeat(indent + 2);
    OPENAPI
        .lines()
        .skip_while(|line| line.trim_end() != anchor)
        .skip_while(|line| line.trim_end() != property)
        .skip(1)
        .take_while(|line| line.starts_with(&nested))
        .find_map(|line| line.trim().strip_prefix(&format!("{key}:")))
        .map(|value| value.trim().to_string())
}

#[test]
fn the_openapi_description_states_each_bound() {
    for (key, value) in [
        ("minLength", USERNAME_MIN_LEN),
        ("maxLength", USERNAME_MAX_LEN),
    ] {
        assert_eq!(
            documented_after("  /api/v1/users:", 16, "username", key),
            Some(value.to_string()),
            "POST /api/v1/users username {key}"
        );
    }
    assert_eq!(
        documented_after("    SecurityHeaderPreset:", 8, "name", "maxLength"),
        Some(SECURITY_PRESET_NAME_MAX_LEN.to_string()),
        "SecurityHeaderPreset.name maxLength"
    );
}

/// An OpenAPI `pattern` is matched unanchored, so the description
/// states each whole-value pattern between `^` and `$`.
#[test]
fn the_openapi_description_states_each_pattern() {
    let anchored = |pattern: &str| Some(literal(&format!("^{pattern}$")));
    assert_eq!(
        documented_after("  /api/v1/users:", 16, "username", "pattern"),
        anchored(USERNAME_PATTERN),
        "POST /api/v1/users username pattern"
    );
    assert_eq!(
        documented_after("    SecurityHeaderPreset:", 8, "name", "pattern"),
        anchored(SECURITY_PRESET_NAME_PATTERN),
        "SecurityHeaderPreset.name pattern"
    );
}
