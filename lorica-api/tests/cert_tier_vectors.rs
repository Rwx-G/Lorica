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

//! The guard on the certificate expiry tiers the dashboard draws:
//! `cert-tier-vectors.generated.ts`, a vector set rendered here from
//! `lorica_api::acme::expiry_tier` (the tiering the expiry reminders and
//! `GET /status` count with) and compared with the committed file byte
//! for byte. The dashboard's `certExpiryTier`, which the per-certificate
//! badge reads, replays every vector in Vitest. A change of the Rust
//! tiering turns this red until the file says the same, and the replay
//! then turns red until the TypeScript agrees. Nothing is auto-written.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use lorica_api::acme::{expiry_tier, ExpiryTier};
use lorica_config::models::GlobalSettings;

/// The generated module, read through `include_str!` so a rename or a
/// move is a compile error naming the path.
const GENERATED_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lorica-dashboard/frontend/src/lib/cert-tier-vectors.generated.ts"
));

/// Where the module lives, for the failure message.
const FIXTURE_PATH: &str = "lorica-dashboard/frontend/src/lib/cert-tier-vectors.generated.ts";

/// The instant every vector is seen at. Any fixed instant does; a fixed
/// one keeps the file stable from one run to the next.
fn seen_at() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-03-01T12:00:00Z")
        .expect("a valid instant")
        .with_timezone(&Utc)
}

/// The `(warning_days, critical_days)` pairs the vectors are drawn on:
/// the settings' defaults, and a wider pair so a tiering that ignored
/// its thresholds could not pass on the defaults alone.
fn threshold_pairs() -> [(i32, i32); 2] {
    let defaults = GlobalSettings::default();
    [
        (defaults.cert_warning_days, defaults.cert_critical_days),
        (
            defaults.cert_warning_days * 2,
            defaults.cert_critical_days * 3,
        ),
    ]
}

/// How long before or after `now` a certificate ends, for one pair of
/// thresholds: either side of the end itself, and either side of the
/// first and the last whole day of each threshold.
fn offsets(warning_days: i32, critical_days: i32) -> Vec<Duration> {
    let ms = Duration::milliseconds(1);
    let mut offsets = vec![-Duration::days(1), -ms, Duration::zero(), ms];
    for threshold in [critical_days, warning_days] {
        let first = Duration::days(i64::from(threshold));
        let past = Duration::days(i64::from(threshold) + 1);
        offsets.extend([first - ms, first, past - ms, past]);
    }
    offsets
}

/// The word the dashboard uses for a tier, `valid` outside them.
fn tier_word(tier: Option<ExpiryTier>) -> &'static str {
    match tier {
        Some(ExpiryTier::Expired) => "expired",
        Some(ExpiryTier::Critical) => "critical",
        Some(ExpiryTier::Warning) => "warning",
        None => "valid",
    }
}

fn instant(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The whole TypeScript module as it must read.
fn rendered_module() -> String {
    let now = seen_at();
    let mut out = String::new();
    out.push_str(
        "// Rendered from lorica-api's `acme::expiry_tier` by\n\
         // lorica-api/tests/cert_tier_vectors.rs, which prints the whole file as it must\n\
         // read when the committed one differs. Replace the file with that output; never\n\
         // edit it by hand.\n\n",
    );
    out.push_str(
        "/** A certificate ending at `not_after`, seen at `now`, and the tier the server gives it. */\n\
         export interface CertTierVector {\n  \
         readonly now: string;\n  \
         readonly not_after: string;\n  \
         readonly warning_days: number;\n  \
         readonly critical_days: number;\n  \
         readonly tier: 'expired' | 'critical' | 'warning' | 'valid';\n}\n\n",
    );
    out.push_str("export const CERT_TIER_VECTORS: readonly CertTierVector[] = [\n");
    for (warning_days, critical_days) in threshold_pairs() {
        for offset in offsets(warning_days, critical_days) {
            let not_after = now + offset;
            out.push_str(&format!(
                "  {{ now: '{}', not_after: '{}', warning_days: {warning_days}, critical_days: {critical_days}, tier: '{}' }},\n",
                instant(now),
                instant(not_after),
                tier_word(expiry_tier(not_after, now, warning_days, critical_days)),
            ));
        }
    }
    out.push_str("];\n");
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
fn the_dashboard_cert_tier_vectors_are_what_rust_renders() {
    let expected: String = rendered_module();
    if GENERATED_FIXTURE == expected {
        return;
    }
    panic!(
        "\n{FIXTURE_PATH} is not what the Rust expiry tiering renders.\n\nFirst difference, {}\n\n\
         Replace the whole file with this, byte for byte (everything between the two marker \
         lines, excluded), and never edit it by hand:\n\
         ----- BEGIN {FIXTURE_PATH} -----\n{expected}----- END {FIXTURE_PATH} -----\n",
        first_difference(GENERATED_FIXTURE, &expected)
    );
}

#[test]
fn the_vectors_reach_every_tier_on_every_pair_of_thresholds() {
    // A vector set that never reached a tier would let the two sides
    // disagree on it unnoticed.
    let now = seen_at();
    for (warning_days, critical_days) in threshold_pairs() {
        let reached: std::collections::BTreeSet<&str> = offsets(warning_days, critical_days)
            .into_iter()
            .map(|offset| tier_word(expiry_tier(now + offset, now, warning_days, critical_days)))
            .collect();
        let every_tier: std::collections::BTreeSet<&str> = [
            Some(ExpiryTier::Expired),
            Some(ExpiryTier::Critical),
            Some(ExpiryTier::Warning),
            None,
        ]
        .into_iter()
        .map(tier_word)
        .collect();
        assert_eq!(reached, every_tier, "({warning_days}, {critical_days})");
    }
}
