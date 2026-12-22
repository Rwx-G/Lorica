//! Every metric the shipped Grafana dashboards query is a family the
//! exporter emits.
//!
//! The dashboard under `dist/grafana/` queried `lorica_lorica_*` for
//! releases while the exporter served `lorica_*`: the registration
//! helpers add the namespace themselves. Nothing failed; the panels were
//! just empty. This test reads every dashboard there, pulls the metric
//! names out of its PromQL, and refuses one that no family accounts for.
//!
//! The family set is derived, never typed:
//! - every call to a registration helper of `lorica-metrics` (the helper
//!   names are read from that crate's source, and so is the namespace,
//!   through [`lorica_metrics::NAMESPACE`]) anywhere in the workspace,
//!   the name being the call's literal first argument;
//! - every [`StreamFamily`] of the stream collector, which builds its
//!   own families.
//!
//! The scan refuses a registration whose name is not a literal, so it
//! cannot under-collect quietly, and a registry check anchors its
//! spelling: every family the process registry gathers must be one the
//! scan derived.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lorica_api::stream_metrics::{FamilyType, StreamFamily};
use regex::Regex;
use strum::VariantArray;

/// Whether a family is a histogram, whose series carry the `_bucket`,
/// `_sum` and `_count` suffixes.
type Families = BTreeMap<String, bool>;

const HISTOGRAM_SUFFIXES: [&str; 3] = ["_bucket", "_sum", "_count"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("lorica-api sits in the workspace root")
        .to_path_buf()
}

fn workspace_members() -> Vec<PathBuf> {
    let root = workspace_root();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    let members = manifest
        .split_once("members = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| list)
        .expect("the root manifest lists its members");
    members
        .split(',')
        .map(|member| member.trim().trim_matches('"'))
        .filter(|member| !member.is_empty())
        .map(|member| root.join(member))
        .collect()
}

fn files_with_extension(dir: &Path, extension: &str, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_with_extension(&path, extension, into);
        } else if path.extension().is_some_and(|ext| ext == extension) {
            into.push(path);
        }
    }
}

/// The source with its line comments and doc comments dropped.
fn without_comments(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The registration entry points of `lorica-metrics`, as a call names
/// them: its free `register_*` functions, and `Type::register` for a
/// type that has one. The flag says whether the helper builds a
/// histogram.
fn registration_helpers() -> Vec<(String, bool)> {
    let source = std::fs::read_to_string(workspace_root().join("lorica-metrics/src/lib.rs"))
        .expect("lorica-metrics source");
    let free = Regex::new(r"^pub fn (register_\w+)\s*[<(]").expect("pattern");
    let impl_block = Regex::new(r"^impl\s+(\w+)\s*\{").expect("pattern");
    let method = Regex::new(r"^\s+pub fn register\s*\(").expect("pattern");
    let mut helpers: Vec<(String, bool)> = Vec::new();
    let mut current_impl: Option<String> = None;
    for line in source.lines() {
        if let Some(found) = free.captures(line) {
            let name = found[1].to_string();
            let histogram = name.contains("histogram");
            helpers.push((name, histogram));
        } else if let Some(found) = impl_block.captures(line) {
            current_impl = Some(found[1].to_string());
        } else if line.starts_with('}') {
            current_impl = None;
        } else if method.is_match(line) {
            if let Some(owner) = &current_impl {
                helpers.push((format!("{owner}::register"), false));
            }
        }
    }
    helpers
}

/// Every family a registration helper call names in the workspace.
fn registered_families() -> Families {
    let helpers = registration_helpers();
    assert!(
        helpers
            .iter()
            .any(|(name, _)| name == "register_int_counter_vec"),
        "the helper scan of lorica-metrics found nothing it should: {helpers:?}"
    );
    // The helpers' own definitions and their calls to one another pass
    // the name through a variable: only the funnel may.
    let funnel = workspace_root().join("lorica-metrics/src/lib.rs");
    let calls: Vec<(Regex, bool, &str)> = helpers
        .iter()
        .map(|(helper, histogram)| {
            let call = Regex::new(&format!(
                r#"(?:^|[^\w:]|::){}\s*\(\s*(?:"([^"]+)"|([^,)]*))"#,
                regex::escape(helper)
            ))
            .expect("pattern");
            (call, *histogram, helper.as_str())
        })
        .collect();

    let mut families = Families::new();
    let mut unreadable: Vec<String> = Vec::new();
    for member in workspace_members() {
        let mut sources = Vec::new();
        files_with_extension(&member.join("src"), "rs", &mut sources);
        for path in sources {
            let source =
                without_comments(&std::fs::read_to_string(&path).expect("readable source"));
            for (call, histogram, helper) in &calls {
                for found in call.captures_iter(&source) {
                    match (found.get(1), found.get(2)) {
                        (Some(name), _) => {
                            families.insert(
                                format!("{}_{}", lorica_metrics::NAMESPACE, name.as_str()),
                                *histogram,
                            );
                        }
                        (None, Some(argument)) if path != funnel => unreadable.push(format!(
                            "{}: {helper}({})",
                            path.display(),
                            argument.as_str().trim()
                        )),
                        _ => {}
                    }
                }
            }
        }
    }
    assert!(
        unreadable.is_empty(),
        "a metric is registered under a name this scan cannot read; pass the name as a \
         string literal, or teach the scan the new shape:\n{}",
        unreadable.join("\n")
    );
    for family in StreamFamily::VARIANTS {
        families.insert(
            format!("{}_{}", lorica_metrics::NAMESPACE, family.name()),
            matches!(family.family_type(), FamilyType::Histogram),
        );
    }
    families
}

/// The metric names a PromQL expression selects.
fn metric_names(expression: &str) -> BTreeSet<String> {
    let strings = Regex::new(r#""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'"#).expect("pattern");
    let matchers = Regex::new(r"\{[^}]*\}").expect("pattern");
    let ranges = Regex::new(r"\[[^\]]*\]").expect("pattern");
    let groupings = Regex::new(r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)")
        .expect("pattern");
    // Grafana's `label_values(metric, label)` selects the metric; its
    // one-argument form names a label only.
    let label_values_of_metric =
        Regex::new(r"\blabel_values\s*\(\s*([^,]*?)\s*,\s*\w+\s*\)").expect("pattern");
    let label_values_alone = Regex::new(r"\blabel_values\s*\(\s*\w+\s*\)").expect("pattern");
    let identifier = Regex::new(r"([A-Za-z_:][A-Za-z0-9_:]*)(\s*\()?").expect("pattern");
    let keywords = [
        "and",
        "or",
        "unless",
        "bool",
        "offset",
        "group_left",
        "group_right",
        "inf",
        "nan",
    ];

    let text = strings.replace_all(expression, "");
    let text = matchers.replace_all(&text, "");
    let text = label_values_alone.replace_all(&text, "");
    let text = label_values_of_metric.replace_all(&text, "$1");
    let text = ranges.replace_all(&text, "");
    let text = groupings.replace_all(&text, "");

    let mut names = BTreeSet::new();
    for found in identifier.captures_iter(&text) {
        let name = found.get(1).expect("the identifier group");
        let is_call = found.get(2).is_some();
        let preceded_by = text[..name.start()].chars().next_back();
        let part_of_number_or_variable =
            preceded_by.is_some_and(|c| c.is_ascii_digit() || c == '.' || c == '$');
        if is_call || part_of_number_or_variable || keywords.contains(&name.as_str()) {
            continue;
        }
        names.insert(name.as_str().to_string());
    }
    names
}

fn is_emitted(name: &str, families: &Families) -> bool {
    if families.contains_key(name) {
        return true;
    }
    HISTOGRAM_SUFFIXES.iter().any(|suffix| {
        name.strip_suffix(suffix)
            .is_some_and(|base| families.get(base) == Some(&true))
    })
}

/// Every PromQL query of a Grafana dashboard: its panels' `expr`, and
/// its template variables' queries.
fn queries(value: &serde_json::Value, into: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, inner) in map {
                match (key.as_str(), inner) {
                    ("expr", serde_json::Value::String(query)) => into.push(query.clone()),
                    ("templating", templating) => {
                        for variable in templating["list"].as_array().into_iter().flatten() {
                            match &variable["query"] {
                                serde_json::Value::String(query) => into.push(query.clone()),
                                serde_json::Value::Object(query) => {
                                    if let Some(query) = query.get("query").and_then(|q| q.as_str())
                                    {
                                        into.push(query.to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => queries(inner, into),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|item| queries(item, into)),
        _ => {}
    }
}

#[test]
fn the_promql_reader_finds_the_selected_metrics_and_nothing_else() {
    let cases: [(&str, &[&str]); 6] = [
        (
            "sum(rate(lorica_http_requests_total{status_code=~\"4..|5..\"}[5m])) by (status_code)",
            &["lorica_http_requests_total"],
        ),
        (
            "histogram_quantile(0.95, sum(rate(lorica_http_request_duration_seconds_bucket[$__rate_interval])) by (le))",
            &["lorica_http_request_duration_seconds_bucket"],
        ),
        ("lorica_backend_health", &["lorica_backend_health"]),
        (
            "lorica_a_total / ignoring(code) group_left lorica_b_total offset 5m > 1e3",
            &["lorica_a_total", "lorica_b_total"],
        ),
        (
            "label_values(lorica_http_requests_total, route_id)",
            &["lorica_http_requests_total"],
        ),
        ("sum without (instance) (lorica_c) and on (job) lorica_d", &["lorica_c", "lorica_d"]),
    ];
    for (expression, expected) in cases {
        let expected: BTreeSet<String> = expected.iter().map(|s| s.to_string()).collect();
        assert_eq!(metric_names(expression), expected, "{expression}");
    }
}

#[test]
fn the_derived_family_set_spells_what_the_registry_gathers() {
    let families = registered_families();
    lorica_api::metrics::record_request("grafana-dashboard-anchor", 200, 0.001);
    let gathered: Vec<String> = lorica_metrics::gather()
        .iter()
        .map(|family| family.name().to_string())
        .collect();
    assert!(
        !gathered.is_empty(),
        "recording a request registered nothing"
    );
    for name in &gathered {
        assert!(
            families.contains_key(name),
            "the registry gathers `{name}` and the scan did not derive it"
        );
    }
}

#[test]
fn every_metric_a_shipped_dashboard_queries_is_one_the_exporter_emits() {
    let families = registered_families();
    let mut dashboards = Vec::new();
    files_with_extension(
        &workspace_root().join("dist/grafana"),
        "json",
        &mut dashboards,
    );
    assert!(!dashboards.is_empty(), "no dashboard under dist/grafana");

    let mut missing: Vec<String> = Vec::new();
    for path in &dashboards {
        let text = std::fs::read_to_string(path).expect("readable dashboard");
        let dashboard: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut found = Vec::new();
        queries(&dashboard, &mut found);
        assert!(!found.is_empty(), "{}: no query found", path.display());
        for query in &found {
            let names = metric_names(query);
            assert!(
                !names.is_empty(),
                "{}: `{query}` selects nothing",
                path.display()
            );
            for name in names {
                if !is_emitted(&name, &families) {
                    missing.push(format!("{}: `{name}` in `{query}`", path.display()));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "a dashboard queries a metric the exporter does not emit:\n{}",
        missing.join("\n")
    );
}
