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

//! The matcher table of `docs/streams.md` (Story 12.15) lists the kinds
//! of `StreamMatcherKind`, one row each but the two TLS kinds, which share
//! a row. The table is the operator's reference to the closed set; this
//! test reads its first column back and holds it to the enum, so a kind
//! added or removed turns it red until the table says the same.

use std::collections::BTreeSet;

use lorica_config::models::StreamMatcherKind;

/// The stream operator reference.
const STREAMS_REFERENCE: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/streams.md"));

/// The heading the matcher table sits under.
const MATCHERS_HEADING: &str = "### The matchers";

/// The kind words of the first column of the first table under
/// [`MATCHERS_HEADING`], in their order, each cell split on commas and
/// stripped of its backticks.
fn documented_kinds() -> Vec<String> {
    let (_, section) = STREAMS_REFERENCE
        .split_once(MATCHERS_HEADING)
        .unwrap_or_else(|| panic!("docs/streams.md has a `{MATCHERS_HEADING}` section"));
    let table = section
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        // The header row and its separator.
        .skip(2);
    table
        .flat_map(|row| {
            let first = row
                .trim_start_matches('|')
                .split('|')
                .next()
                .unwrap_or_default();
            first
                .split(',')
                .map(|word| word.trim().trim_matches('`').to_string())
                .collect::<Vec<String>>()
        })
        .collect()
}

#[test]
fn the_matcher_table_lists_every_kind_once() {
    let documented = documented_kinds();
    let unique: BTreeSet<&str> = documented.iter().map(String::as_str).collect();
    assert_eq!(
        unique.len(),
        documented.len(),
        "a kind listed twice: {documented:?}"
    );
    let kinds: BTreeSet<&str> = StreamMatcherKind::all()
        .iter()
        .map(StreamMatcherKind::as_str)
        .collect();
    assert_eq!(
        unique, kinds,
        "the first column of the table under `{MATCHERS_HEADING}` in docs/streams.md"
    );
}
