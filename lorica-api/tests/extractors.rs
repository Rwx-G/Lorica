//! No handler reads its request through a bare axum extractor.
//!
//! axum's `Json`, `Path`, `Query` and `Multipart` answer a request they
//! cannot read with a plain-text 4xx; the wrappers in
//! `lorica_api::extract` answer the API's JSON error envelope. A handler
//! that goes back to the axum extractor compiles, serves its happy path
//! and passes every test that sends a good request, so nothing but a
//! scan notices. This is that scan.
//!
//! It reads every crate of the workspace that depends on axum, as the
//! root manifest and each member's manifest name them, so a crate that
//! starts serving HTTP is scanned without anyone adding it here.
//!
//! An extraction is any of:
//! - a parameter of an `async fn` whose type is one of the extractors,
//!   the handler shape;
//! - a destructured pattern typed as one, the closure shape;
//! - an `Option` of one, the optional shape.
//!
//! A response is never one of these: it is a return type, a tuple
//! element or a constructor call, and `axum::Json` stays the response
//! type. `std::path::Path` is not generic, so `Path<` is always axum's.

use std::path::{Path, PathBuf};

use regex::Regex;

/// The axum extractors taking a type parameter, possibly path-qualified,
/// never one of the wrappers.
const BARE_GENERIC: &str = r"(?:^|[^\w:])(?:axum::(?:extract::)?)?(?:Json|Path|Query)\s*<";

/// The multipart extractor, which takes none.
const BARE_MULTIPART: &str = r"(?:^|[^\w:])(?:axum::(?:extract::)?)?Multipart\b";

/// A destructured, typed extractor pattern, the closure shape. The
/// optional second `)` closes a tuple destructured inside it.
const BARE_PATTERN: &str = r"(?:^|[^\w:])(?:axum::(?:extract::)?)?(?:Json|Path|Query)\s*\([^)]*\)\)?\s*:\s*(?:axum::(?:extract::)?)?(?:Json|Path|Query)\s*<";

/// An optional bare extractor.
const OPTIONAL_BARE: &str =
    r"Option\s*<\s*(?:axum::(?:extract::)?)?(?:(?:Json|Path|Query)\s*<|Multipart\s*>)";

/// The wrappers a handler takes instead. The scan expects to meet each
/// one, which is what shows it reads the handlers at all.
const WRAPPERS: [&str; 4] = ["JsonBody<", "PathParams<", "QueryParams<", "MultipartBody"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("lorica-api sits in the workspace root")
        .to_path_buf()
}

/// The workspace members whose manifest depends on axum.
fn axum_crates() -> Vec<PathBuf> {
    let root = workspace_root();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    let members = manifest
        .split_once("members = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| list)
        .expect("the root manifest lists its members");
    let axum_dependency = Regex::new(r"(?m)^\s*axum\s*=").expect("pattern");
    members
        .split(',')
        .map(|member| member.trim().trim_matches('"'))
        .filter(|member| !member.is_empty())
        .map(|member| root.join(member))
        .filter(|dir| {
            std::fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| axum_dependency.is_match(&text))
        })
        .collect()
}

fn rust_sources(dir: &Path, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            into.push(path);
        }
    }
}

/// The source with every line comment and doc comment dropped, so prose
/// that names `Json<T>` is not read as code. Line numbers survive.
fn without_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The parameter list of the `async fn` starting at `at`: the text
/// between its first `(` and the matching `)`.
fn parameters_at(source: &str, at: usize) -> Option<(usize, &str)> {
    let open = at + source[at..].find('(')?;
    let mut depth = 0usize;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open + 1, &source[open + 1..open + offset]));
                }
            }
            _ => {}
        }
    }
    None
}

fn line_of(source: &str, at: usize) -> usize {
    source[..at].matches('\n').count() + 1
}

/// Every bare axum extraction in `source`, as `line: text`.
fn bare_extractions(source: &str) -> Vec<String> {
    let source = without_comments(source);
    let bare_types = [
        Regex::new(BARE_GENERIC).expect("pattern"),
        Regex::new(BARE_MULTIPART).expect("pattern"),
    ];
    let pattern = Regex::new(BARE_PATTERN).expect("pattern");
    let optional = Regex::new(OPTIONAL_BARE).expect("pattern");
    let async_fn = Regex::new(r"\basync\s+fn\s+\w+").expect("pattern");

    let mut found: Vec<usize> = Vec::new();
    for function in async_fn.find_iter(&source) {
        if let Some((start, parameters)) = parameters_at(&source, function.end()) {
            for bare_type in &bare_types {
                found.extend(bare_type.find_iter(parameters).map(|m| start + m.start()));
            }
        }
    }
    found.extend(pattern.find_iter(&source).map(|m| m.start()));
    found.extend(optional.find_iter(&source).map(|m| m.start()));

    let mut lines: Vec<usize> = found.iter().map(|at| line_of(&source, *at)).collect();
    lines.sort_unstable();
    lines.dedup();
    let text: Vec<&str> = source.lines().collect();
    lines
        .into_iter()
        .map(|line| format!("{line}: {}", text[line - 1].trim()))
        .collect()
}

#[test]
fn the_scan_finds_each_shape_of_a_bare_extractor() {
    for source in [
        "pub async fn create(\n    Extension(state): Extension<AppState>,\n    Json(body): Json<CreateRequest>,\n) -> Result<Json<Value>, ApiError> {}",
        "async fn create(body: axum::Json<CreateRequest>) {}",
        "post(|Json(body): Json<Value>| async move { body })",
        "async fn adopt(body: Option<Json<AdoptRequest>>) {}",
        "pub async fn get(\n    Path(id): Path<String>,\n) -> Result<Json<Value>, ApiError> {}",
        "pub async fn get(axum::extract::Path(rule_id): axum::extract::Path<u32>) {}",
        "get(|Path((a, b)): Path<(String, String)>| async move { a })",
        "pub async fn list(Query(page): Query<Page>) {}",
        "pub async fn list(page: Option<Query<Page>>) {}",
        "pub async fn upload(mut multipart: Multipart) {}",
        "pub async fn upload(multipart: axum::extract::Multipart) {}",
    ] {
        assert_eq!(bare_extractions(source).len(), 1, "{source}");
    }
}

#[test]
fn the_scan_leaves_responses_and_the_wrappers_alone() {
    for source in [
        "pub async fn list(Extension(state): Extension<AppState>) -> Result<Json<Value>, ApiError> {}",
        "pub async fn create(JsonBody(body): JsonBody<CreateRequest>) -> (StatusCode, Json<Value>) {}",
        "async fn adopt(body: Option<JsonBody<AdoptRequest>>) {}",
        "pub async fn get(PathParams(id): PathParams<String>, QueryParams(q): QueryParams<Page>) {}",
        "pub async fn upload(MultipartBody(mut multipart): MultipartBody) {}",
        "async fn stage(dir: &Path, file: &std::path::Path) -> PathBuf { PathBuf::new() }",
        "let previews = Query::<DryRunQuery>::try_from_uri(uri).is_ok_and(|Query(q)| q.previews());",
        "fn rows(answer: Json<Value>) -> Vec<Value> { vec![] }",
        "Ok(Json(serde_json::json!({})))",
        "/// takes `Json(body): Json<T>` no longer\nfn f() {}",
    ] {
        assert!(bare_extractions(source).is_empty(), "{source}");
    }
}

#[test]
fn no_handler_reads_its_request_through_a_bare_axum_extractor() {
    let crates = axum_crates();
    assert!(
        crates.iter().any(|dir| dir.ends_with("lorica-api")),
        "the scan must reach lorica-api: {crates:?}"
    );

    let mut sources: Vec<PathBuf> = Vec::new();
    for dir in &crates {
        rust_sources(&dir.join("src"), &mut sources);
    }
    let mut offenders: Vec<String> = Vec::new();
    let mut unseen: Vec<&str> = WRAPPERS.to_vec();
    for path in &sources {
        let source = std::fs::read_to_string(path).expect("readable source");
        unseen.retain(|wrapper| !source.contains(wrapper));
        for found in bare_extractions(&source) {
            offenders.push(format!("{}:{found}", path.display()));
        }
    }
    assert!(
        unseen.is_empty(),
        "the scan met no {unseen:?} at all, so it is not reading the handlers"
    );
    assert!(
        offenders.is_empty(),
        "a handler reads its request through a bare axum extractor, which answers a refusal \
         in plain text; take it through `crate::extract` instead:\n{}",
        offenders.join("\n")
    );
}
