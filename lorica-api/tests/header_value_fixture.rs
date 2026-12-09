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

//! The guard on the Rust-to-TypeScript edge of the header value rule.
//!
//! The API refuses a configured header value exactly when
//! `http::HeaderValue::from_bytes` does, because that is what the proxy
//! inserts it through: a value it refuses would be saved, then skipped
//! by the proxy without a word. The dashboard checks the same rule
//! before saving, in TypeScript, where `from_bytes` cannot be asked. So
//! the two share a vector set: this test renders the bytes `from_bytes`
//! refuses into `header-value-refused.generated.ts` and compares the
//! committed bytes, and the dashboard's validator reads its check from
//! that file, its Vitest suite replaying every byte. A change of rule in
//! `http` turns this test red rather than leaving the form looser or
//! stricter than the API.
//!
//! Nothing writes the file: a generator someone has to remember to
//! rerun is a delayed transcription, not a guard.

/// The generated file, relative to this crate's manifest. Read through
/// `include_str!` so a move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/header-value-refused.generated.ts"
));

/// Where the fixture lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/header-value-refused.generated.ts";

const HEADER: &str = "\
/**
 * The bytes `http::HeaderValue::from_bytes` refuses in a header value,
 * which is what the proxy inserts a configured value through.
 *
 * Rendered by `lorica-api/tests/header_value_fixture.rs` from that
 * function and compared byte for byte on every `cargo test` run.
 * Nothing writes it automatically: when that gate goes red, replace
 * this file with the one it prints. `validators.ts` reads its header
 * value check from this list rather than restating it.
 */
export const HEADER_VALUE_REFUSED_BYTES: readonly number[] = [
";

const BYTES_PER_LINE: usize = 8;

fn render() -> String {
    let refused: Vec<u8> = (0u8..=u8::MAX)
        .filter(|byte| http::HeaderValue::from_bytes(&[*byte]).is_err())
        .collect();
    let mut out = String::from(HEADER);
    for line in refused.chunks(BYTES_PER_LINE) {
        let entries: Vec<String> = line.iter().map(|byte| format!("0x{byte:02X},")).collect();
        out.push_str("  ");
        out.push_str(&entries.join(" "));
        out.push('\n');
    }
    out.push_str("];\n");
    out
}

#[test]
fn the_dashboard_fixture_lists_exactly_the_bytes_from_bytes_refuses() {
    let expected = render();
    // A checkout that turned the file to CRLF still holds the same
    // list; the comparison is about the bytes the rule names.
    let committed = GENERATED_FIXTURE.replace("\r\n", "\n");
    assert!(
        committed == expected,
        "\n{FIXTURE_PATH} is not what `http::HeaderValue::from_bytes` refuses.\n\
         Replace its content with exactly:\n\n{expected}"
    );
}

/// The per-byte rendering above holds only if `from_bytes` judges a
/// value byte by byte: a value is refused exactly when one of its bytes
/// is refused alone. Checked here on every pair of bytes, so the
/// dashboard's per-byte reading of the list stays the rule.
#[test]
fn from_bytes_judges_a_value_byte_by_byte() {
    for first in 0u8..=u8::MAX {
        for second in 0u8..=u8::MAX {
            let alone = http::HeaderValue::from_bytes(&[first]).is_ok()
                && http::HeaderValue::from_bytes(&[second]).is_ok();
            let together = http::HeaderValue::from_bytes(&[first, second]).is_ok();
            assert_eq!(alone, together, "bytes {first:#04x} {second:#04x}");
        }
    }
}
