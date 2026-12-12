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

//! The guard on the dashboard's copy of the bounds the management API
//! holds backends, active probes and load tests to:
//! `bench-limits.generated.ts`.
//!
//! The module is rendered here from the constants of
//! `lorica_config::models` and `lorica_config::validation::backend` and
//! compared with the committed file byte for
//! byte, the way `health_check_template_fixture.rs` holds its own: a
//! bound moved in Rust turns this red until the file is replaced with
//! what the failure prints. Nothing is auto-written.

use lorica_config::models::{
    BACKEND_HEALTH_CHECK_INTERVAL_S_MAX, BACKEND_HEALTH_CHECK_INTERVAL_S_MIN, BACKEND_WEIGHT_MAX,
    BACKEND_WEIGHT_MIN, LOAD_TEST_CONCURRENCY_MAX, LOAD_TEST_CONCURRENCY_MIN,
    LOAD_TEST_DURATION_S_MAX, LOAD_TEST_DURATION_S_MIN, LOAD_TEST_ERROR_THRESHOLD_PCT_MAX,
    LOAD_TEST_ERROR_THRESHOLD_PCT_MIN, LOAD_TEST_METHODS, LOAD_TEST_RPS_MAX, LOAD_TEST_RPS_MIN,
    PROBE_EXPECTED_STATUS_MAX, PROBE_EXPECTED_STATUS_MIN, PROBE_INTERVAL_S_MAX,
    PROBE_INTERVAL_S_MIN, PROBE_METHODS, PROBE_PATH_MAX_BYTES, PROBE_REQUEST_TIMEOUT_MS_MAX,
    PROBE_REQUEST_TIMEOUT_MS_MIN,
};
use lorica_config::validation::backend::HEALTH_CHECK_PATH_MAX_BYTES;

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/bench-limits.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/bench-limits.generated.ts";

/// Every numeric bound, by its Rust name, with what it bounds and its
/// value.
fn bounds() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "BACKEND_WEIGHT_MIN",
            "lowest load-balancing weight of a backend",
            BACKEND_WEIGHT_MIN.to_string(),
        ),
        (
            "BACKEND_WEIGHT_MAX",
            "highest load-balancing weight of a backend",
            BACKEND_WEIGHT_MAX.to_string(),
        ),
        (
            "BACKEND_HEALTH_CHECK_INTERVAL_S_MIN",
            "shortest health check interval of a backend (s)",
            BACKEND_HEALTH_CHECK_INTERVAL_S_MIN.to_string(),
        ),
        (
            "BACKEND_HEALTH_CHECK_INTERVAL_S_MAX",
            "longest health check interval of a backend (s)",
            BACKEND_HEALTH_CHECK_INTERVAL_S_MAX.to_string(),
        ),
        (
            "HEALTH_CHECK_PATH_MAX_BYTES",
            "longest path of a backend's HTTP health check (bytes)",
            HEALTH_CHECK_PATH_MAX_BYTES.to_string(),
        ),
        (
            "PROBE_INTERVAL_S_MIN",
            "shortest interval between two runs of an active probe (s)",
            PROBE_INTERVAL_S_MIN.to_string(),
        ),
        (
            "PROBE_INTERVAL_S_MAX",
            "longest interval between two runs of an active probe (s)",
            PROBE_INTERVAL_S_MAX.to_string(),
        ),
        (
            "PROBE_REQUEST_TIMEOUT_MS_MIN",
            "shortest timeout of one active probe run (ms)",
            PROBE_REQUEST_TIMEOUT_MS_MIN.to_string(),
        ),
        (
            "PROBE_REQUEST_TIMEOUT_MS_MAX",
            "longest timeout of one active probe run (ms)",
            PROBE_REQUEST_TIMEOUT_MS_MAX.to_string(),
        ),
        (
            "PROBE_EXPECTED_STATUS_MIN",
            "lowest status an active probe may expect",
            PROBE_EXPECTED_STATUS_MIN.to_string(),
        ),
        (
            "PROBE_EXPECTED_STATUS_MAX",
            "highest status an active probe may expect",
            PROBE_EXPECTED_STATUS_MAX.to_string(),
        ),
        (
            "PROBE_PATH_MAX_BYTES",
            "longest request path of an active probe (bytes)",
            PROBE_PATH_MAX_BYTES.to_string(),
        ),
        (
            "LOAD_TEST_CONCURRENCY_MIN",
            "fewest concurrent virtual users of a load test",
            LOAD_TEST_CONCURRENCY_MIN.to_string(),
        ),
        (
            "LOAD_TEST_CONCURRENCY_MAX",
            "most concurrent virtual users of a load test",
            LOAD_TEST_CONCURRENCY_MAX.to_string(),
        ),
        (
            "LOAD_TEST_RPS_MIN",
            "lowest target rate of a load test (requests per second)",
            LOAD_TEST_RPS_MIN.to_string(),
        ),
        (
            "LOAD_TEST_RPS_MAX",
            "highest target rate of a load test (requests per second)",
            LOAD_TEST_RPS_MAX.to_string(),
        ),
        (
            "LOAD_TEST_DURATION_S_MIN",
            "shortest load test (s)",
            LOAD_TEST_DURATION_S_MIN.to_string(),
        ),
        (
            "LOAD_TEST_DURATION_S_MAX",
            "longest load test (s)",
            LOAD_TEST_DURATION_S_MAX.to_string(),
        ),
        (
            "LOAD_TEST_ERROR_THRESHOLD_PCT_MIN",
            "lowest auto-abort error rate of a load test (%)",
            LOAD_TEST_ERROR_THRESHOLD_PCT_MIN.to_string(),
        ),
        (
            "LOAD_TEST_ERROR_THRESHOLD_PCT_MAX",
            "highest auto-abort error rate of a load test (%)",
            LOAD_TEST_ERROR_THRESHOLD_PCT_MAX.to_string(),
        ),
    ]
}

/// Every method list, by its Rust name, with what it lists.
fn method_lists() -> Vec<(&'static str, &'static str, &'static [&'static str])> {
    vec![
        (
            "PROBE_METHODS",
            "HTTP methods an active probe may issue",
            &PROBE_METHODS,
        ),
        (
            "LOAD_TEST_METHODS",
            "HTTP methods a load test may send",
            &LOAD_TEST_METHODS,
        ),
    ]
}

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let mut out = String::new();
    out.push_str(
        "// Rendered from Rust by lorica-api/tests/bench_limits_fixture.rs, which\n\
         // prints the whole file as it must read when the committed one differs. Replace\n\
         // the file with that output; never edit it by hand.\n\n",
    );
    out.push_str(
        "// The bounds the management API holds backends, active probes and load tests\n\
         // to, by their Rust names (`lorica_config::models` and\n\
         // `lorica_config::validation::backend`).\n",
    );
    for (name, bounds, value) in bounds() {
        out.push_str(&format!(
            "/** The {bounds}. */\nexport const {name} = {value};\n"
        ));
    }
    for (name, lists, methods) in method_lists() {
        let quoted: Vec<String> = methods.iter().map(|m| format!("'{m}'")).collect();
        out.push_str(&format!(
            "/** The {lists}. */\nexport const {name} = [{}] as const;\n",
            quoted.join(", ")
        ));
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
fn the_dashboard_bench_limits_module_is_what_rust_renders() {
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
fn the_rendering_names_every_bound_and_every_method() {
    // The rendering iterates the lists, so this holds by construction;
    // it keeps an edit of the renderer from dropping an entry while
    // still comparing equal to its own output.
    let module = rendered_module();
    for (name, _, value) in bounds() {
        assert!(module.contains(&format!("export const {name} = {value};")));
    }
    for (name, _, methods) in method_lists() {
        for method in methods {
            assert!(module.contains(&format!("'{method}'")), "{name}: {method}");
        }
    }
}

/// The management API's own description, read as text, as the other
/// OpenAPI guards of this crate read it.
const OPENAPI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));

/// The lines of the property `field` of `components.schemas.<schema>`,
/// its name line excluded.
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
    let lines: Vec<&'static str> = schema_lines
        .take_while(|line| line.trim_end().is_empty() || line.starts_with("      "))
        .skip_while(|line| line.trim_end() != property)
        .skip(1)
        .take_while(|line| line.starts_with("          "))
        .collect();
    assert!(!lines.is_empty(), "`{schema}.{field}` is not documented");
    lines
}

/// The value after `key:` among `lines`, trimmed.
fn documented(lines: &[&str], key: &str) -> Option<String> {
    lines
        .iter()
        .find_map(|line| line.trim().strip_prefix(&format!("{key}:")))
        .map(|value| value.trim().to_string())
}

/// Every documented range, by schema and property, with the constants
/// it must state.
fn documented_ranges() -> Vec<(&'static str, &'static str, f64, f64)> {
    let mut ranges = Vec::new();
    for schema in ["Backend", "CreateBackendRequest", "UpdateBackendRequest"] {
        ranges.push((
            schema,
            "weight",
            f64::from(BACKEND_WEIGHT_MIN),
            f64::from(BACKEND_WEIGHT_MAX),
        ));
        ranges.push((
            schema,
            "health_check_interval_s",
            f64::from(BACKEND_HEALTH_CHECK_INTERVAL_S_MIN),
            f64::from(BACKEND_HEALTH_CHECK_INTERVAL_S_MAX),
        ));
    }
    ranges.extend([
        (
            "ProbeRequest",
            "expected_status",
            f64::from(PROBE_EXPECTED_STATUS_MIN),
            f64::from(PROBE_EXPECTED_STATUS_MAX),
        ),
        (
            "ProbeRequest",
            "interval_s",
            f64::from(PROBE_INTERVAL_S_MIN),
            f64::from(PROBE_INTERVAL_S_MAX),
        ),
        (
            "ProbeRequest",
            "timeout_ms",
            f64::from(PROBE_REQUEST_TIMEOUT_MS_MIN),
            f64::from(PROBE_REQUEST_TIMEOUT_MS_MAX),
        ),
        (
            "LoadTestConfigRequest",
            "concurrency",
            f64::from(LOAD_TEST_CONCURRENCY_MIN),
            f64::from(LOAD_TEST_CONCURRENCY_MAX),
        ),
        (
            "LoadTestConfigRequest",
            "requests_per_second",
            f64::from(LOAD_TEST_RPS_MIN),
            f64::from(LOAD_TEST_RPS_MAX),
        ),
        (
            "LoadTestConfigRequest",
            "duration_s",
            f64::from(LOAD_TEST_DURATION_S_MIN),
            f64::from(LOAD_TEST_DURATION_S_MAX),
        ),
        (
            "LoadTestConfigRequest",
            "error_threshold_pct",
            LOAD_TEST_ERROR_THRESHOLD_PCT_MIN,
            LOAD_TEST_ERROR_THRESHOLD_PCT_MAX,
        ),
    ]);
    ranges
}

#[test]
fn the_openapi_schemas_state_each_bound_and_method_list() {
    for (schema, field, min, max) in documented_ranges() {
        let lines = property_lines(schema, field);
        let bound = |key: &str| {
            documented(&lines, key)
                .and_then(|value| value.parse::<f64>().ok())
                .unwrap_or_else(|| panic!("`{schema}.{field}` states no {key}"))
        };
        assert_eq!(bound("minimum"), min, "{schema}.{field} minimum");
        assert_eq!(bound("maximum"), max, "{schema}.{field} maximum");
    }
    let path_lines = property_lines("ProbeRequest", "path");
    assert_eq!(
        documented(&path_lines, "maxLength"),
        Some(PROBE_PATH_MAX_BYTES.to_string())
    );
    let health_path_lines = property_lines("HttpHealthCheck", "path");
    assert_eq!(
        documented(&health_path_lines, "maxLength"),
        Some(HEALTH_CHECK_PATH_MAX_BYTES.to_string())
    );
    for (schema, methods) in [
        ("ProbeConfig", &PROBE_METHODS[..]),
        ("ProbeRequest", &PROBE_METHODS[..]),
        ("LoadTestConfig", &LOAD_TEST_METHODS[..]),
        ("LoadTestConfigRequest", &LOAD_TEST_METHODS[..]),
    ] {
        let lines = property_lines(schema, "method");
        let expected = format!("[{}]", methods.join(", "));
        assert_eq!(
            documented(&lines, "enum"),
            Some(expected),
            "{schema}.method"
        );
    }
}
