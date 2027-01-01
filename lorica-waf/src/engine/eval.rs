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

//! Request and body evaluation - the WAF's hot path.
//!
//! Keeps [`WafEngine::evaluate`] and [`WafEngine::evaluate_body`]
//! together with the private helpers that scan one field.

use std::time::Instant;

use tracing::{info, warn};

use super::{CustomRule, WafEngine, WafEvent, WafMode, WafVerdict};
use crate::body_text::{body_text, unescaped};
use crate::rules::{PATH_FIELD, UNREADABLE_ENCODING_RULE};

/// The part of a client's `text` that an event keeps: a rule may match a
/// whole header or body, and events are stored by number.
fn as_recorded(text: &str) -> String {
    const RECORDED_MAX: usize = 1024;
    text[..text.floor_char_boundary(RECORDED_MAX)].to_string()
}

impl WafEngine {
    /// Evaluate a request against the WAF ruleset.
    ///
    /// Checks the URI path, query string, and the supplied header
    /// values. Each field is URL-decoded (recursively, up to 3 passes)
    /// before being scanned to defeat percent-encoded bypass attempts.
    /// Matching events are appended to the engine's ring buffer and a
    /// `latency_us` field is logged via tracing on every call - it
    /// measures the regex scan only, not request wall-clock.
    pub fn evaluate(
        &self,
        mode: WafMode,
        path: &str,
        query: Option<&str>,
        headers: &[(&str, &str)],
        host: &str,
        client_ip: &str,
    ) -> WafVerdict {
        let start = Instant::now();
        let mut events = Vec::new();
        // v1.5.2 audit L-20 : defer the `chrono::Utc::now().to_rfc3339()`
        // call (~200 ns per request) until at least one event fires.
        // Empty `now` is stamped on every WafEvent during the scan ;
        // the post-scan loop fills the real timestamp only when
        // events end up non-empty.
        let now = "";

        // Per field, one pass finds the built-in rules that match, and
        // only their patterns run. Custom rules run one by one, when any
        // is loaded.
        //
        // Backlog #41-d : the read guard is taken ONCE here and
        // threaded through every `scan_custom_rules` call instead
        // of re-locking inside the helper (previously N+1 lock
        // acquisitions per request). Admin CRUD writes are rare,
        // so holding the read lock across the scan is harmless.
        let custom_rules = self.custom_rules.read();
        let has_custom_rules = !custom_rules.is_empty();

        // Check path (URI percent-decoding ; `+` is a literal in
        // paths per RFC 3986, do not rewrite to space). Decoding
        // is recursive to defeat double / triple-encoded traversal
        // attacks.
        let decoded_path = Self::url_decode_uri(path);
        self.scan_builtin_rules("path", &decoded_path, now, &mut events);
        if has_custom_rules {
            Self::scan_custom_rules("path", &decoded_path, now, &custom_rules, &mut events);
        }

        // Check query string (form-style decoding ; `+` -> space).
        if let Some(q) = query {
            let decoded = Self::url_decode_form(q);
            self.scan_builtin_rules("query", &decoded, now, &mut events);
            if has_custom_rules {
                Self::scan_custom_rules("query", &decoded, now, &custom_rules, &mut events);
            }
        }

        // Check relevant headers (URI percent-decoding ; `+` is a
        // literal in header values - rewriting it to space inflated
        // the false-positive surface on the previous form-style
        // decode, e.g. a header value `attacker+payload` decoded
        // to `attacker payload` and tripped space-anchored rules
        // like ` or 1=`).
        for (name, value) in headers {
            let decoded = Self::url_decode_uri(value);
            self.scan_builtin_rules_as(|| format!("header:{name}"), &decoded, now, &mut events);
            if has_custom_rules {
                let field = format!("header:{name}");
                Self::scan_custom_rules(&field, &decoded, now, &custom_rules, &mut events);
            }
        }
        // Last custom-rule scan is done ; release the read guard
        // before the header-scoped pass and the ring-buffer lock.
        drop(custom_rules);

        // Header-scoped rules (v1.5.1 audit H-3). Dispatched on
        // header NAME and matched against the URL-decoded VALUE.
        // The CRS-derived patterns for these rules used to look for
        // the header name inside the value (`(?i)transfer-encoding\s*:.*chunked.*chunked`)
        // which never matched after Pingora's parser pre-split
        // headers into `(name, value)` tuples - they were inert.
        // They are subject to the per-rule disable list like any other.
        {
            let disabled = self.disabled_rules.read();
            for scoped in self.ruleset.header_scoped() {
                if disabled.contains(&scoped.id) {
                    continue;
                }
                let path_field = std::iter::once((PATH_FIELD, &*decoded_path));
                for (name, value) in path_field.chain(headers.iter().copied()) {
                    if !scoped
                        .target_headers
                        .iter()
                        .any(|target| name.eq_ignore_ascii_case(target))
                    {
                        continue;
                    }
                    let decoded = Self::url_decode_uri(value);
                    if let Some(found) = scoped.violation(&decoded) {
                        events.push(WafEvent {
                            rule_id: scoped.id,
                            description: scoped.description.to_string(),
                            category: scoped.category.clone(),
                            severity: scoped.severity,
                            matched_field: if name == PATH_FIELD {
                                "path".to_string()
                            } else {
                                format!("header:{name}")
                            },
                            matched_value: as_recorded(found),
                            // Stamped post-scan in the !events.is_empty()
                            // branch (audit L-20 - chrono call deferred).
                            timestamp: String::new(),
                            client_ip: String::new(),
                            route_hostname: String::new(),
                            action: String::new(),
                        });
                    }
                }
            }
        }

        let elapsed = start.elapsed();

        if !events.is_empty() {
            // Compute timestamp lazily : only when we know at least
            // one event fired (v1.5.2 audit L-20).
            let timestamp = chrono::Utc::now().to_rfc3339();
            // Stamp each event with the client IP + the timestamp
            for ev in &mut events {
                ev.client_ip = client_ip.to_string();
                ev.timestamp = timestamp.clone();
            }
            // Backlog #41-c : clone outside the critical section
            // (WafEvent clones allocate heap Strings) so the lock only
            // covers the pop/push pointer work.
            self.record_events(events.clone());

            let rule_ids: Vec<u32> = events.iter().map(|e| e.rule_id).collect();
            let categories: Vec<&str> = events.iter().map(|e| e.category.as_str()).collect();

            // `client_ip` leads the fields, as on the proxy's request
            // lines: `host` and `path` carry text the client chose, and a
            // log filter anchored right after the message must never meet
            // a `client_ip=` planted there before the real one.
            match mode {
                WafMode::Detection => {
                    warn!(
                        client_ip = %client_ip,
                        host = host,
                        path = path,
                        rules = ?rule_ids,
                        categories = ?categories,
                        mode = "detection",
                        latency_us = elapsed.as_micros() as u64,
                        "WAF rules matched - request allowed (detection mode)"
                    );
                    WafVerdict::Detected(events)
                }
                WafMode::Blocking => {
                    warn!(
                        client_ip = %client_ip,
                        host = host,
                        path = path,
                        rules = ?rule_ids,
                        categories = ?categories,
                        mode = "blocking",
                        latency_us = elapsed.as_micros() as u64,
                        "WAF rules matched - request blocked"
                    );
                    WafVerdict::Blocked(events)
                }
            }
        } else {
            // No per-request log on the clean path: at info level this
            // fired for every passing request on the hot path with no
            // operator value (latency is already a Prometheus metric).
            WafVerdict::Pass
        }
    }

    /// Evaluate a request body against the WAF ruleset.
    ///
    /// Scans the body content using the same rules as
    /// [`Self::evaluate`], but skips rules whose category does not
    /// apply to bodies (path traversal, protocol violations) to avoid
    /// false positives on CMS articles or JSON payloads. The body is read
    /// in the Unicode encoding it is in, a byte that is not valid in it
    /// as U+FFFD, and scanned a second time with its escapes resolved
    /// when it is a JSON or an XML document that holds some. One whose
    /// encoding cannot be read is an event of its own. Intended to be
    /// called from `request_body_filter` once the full body is buffered;
    /// which bodies reach it at all is decided on the declared type by
    /// [`crate::body_is_inspectable`].
    pub fn evaluate_body(
        &self,
        mode: WafMode,
        body: &[u8],
        host: &str,
        client_ip: &str,
    ) -> WafVerdict {
        let start = Instant::now();
        let mut events = Vec::new();
        // v1.5.2 audit L-20 : defer chrono::Utc::now until events
        // are non-empty (same fast path as `evaluate`).
        let now = "";

        // URL-decode the body to catch encoded payloads. Form-style
        // (`+` -> space) is the safe default for request bodies :
        // `application/x-www-form-urlencoded` is the most common
        // shape on the routes WAF is enabled for, and the rewrite
        // is harmless for JSON / XML / multipart bodies (regex
        // patterns rarely anchor on a literal `+`).
        match body_text(body) {
            Some(text) => {
                self.scan_body(&Self::url_decode_form(&text), now, &mut events);
                if let Some(unescaped) = unescaped(&text) {
                    let mut more = Vec::new();
                    self.scan_body(&Self::url_decode_form(&unescaped), now, &mut more);
                    more.retain(|new| events.iter().all(|old| old.rule_id != new.rule_id));
                    events.append(&mut more);
                }
            }
            None => self.note_unreadable_body(&mut events),
        }

        let elapsed = start.elapsed();

        if events.is_empty() {
            info!(
                host = host,
                latency_us = elapsed.as_micros() as u64,
                "WAF body evaluation passed"
            );
            return WafVerdict::Pass;
        }

        // Stamp each event with the client IP + the (deferred) timestamp
        let timestamp = chrono::Utc::now().to_rfc3339();
        for ev in &mut events {
            ev.client_ip = client_ip.to_string();
            ev.timestamp = timestamp.clone();
        }

        // Backlog #41-c : clone outside the critical section, same as
        // `evaluate`.
        self.record_events(events.clone());

        let rule_ids: Vec<u32> = events.iter().map(|e| e.rule_id).collect();
        let categories: Vec<&str> = events.iter().map(|e| e.category.as_str()).collect();

        // `client_ip` first, for the reason given in `evaluate`.
        match mode {
            WafMode::Detection => {
                warn!(
                    client_ip = %client_ip,
                    host = host,
                    rules = ?rule_ids,
                    categories = ?categories,
                    mode = "detection",
                    latency_us = elapsed.as_micros() as u64,
                    "WAF body rules matched - request allowed (detection mode)"
                );
                WafVerdict::Detected(events)
            }
            WafMode::Blocking => {
                warn!(
                    client_ip = %client_ip,
                    host = host,
                    rules = ?rule_ids,
                    categories = ?categories,
                    mode = "blocking",
                    latency_us = elapsed.as_micros() as u64,
                    "WAF body rules matched - request blocked"
                );
                WafVerdict::Blocked(events)
            }
        }
    }

    /// Scan a single field against the built-in rules only.
    ///
    /// When `field` is "body", rules that don't apply to body
    /// content (e.g. path traversal, protocol violations) are
    /// skipped.
    fn scan_builtin_rules(
        &self,
        field: &str,
        value: &str,
        timestamp: &str,
        events: &mut Vec<WafEvent>,
    ) {
        self.scan_builtin_rules_as(|| field.to_string(), value, timestamp, events);
    }

    /// [`Self::scan_builtin_rules`] for a field whose name is built only
    /// when a rule matches, which on clean traffic is never.
    fn scan_builtin_rules_as(
        &self,
        field: impl Fn() -> String,
        value: &str,
        timestamp: &str,
        events: &mut Vec<WafEvent>,
    ) {
        let matching = self.prefilter.matching(value);
        if !matching.matched_any() {
            return;
        }
        let field = field();
        let is_body = field == "body";
        let disabled = self.disabled_rules.read();
        for rule in matching
            .iter()
            .filter_map(|index| self.ruleset.rules().get(index))
        {
            if disabled.contains(&rule.id) || (is_body && !rule.applies_to_body()) {
                continue;
            }
            if let Some(m) = rule.pattern.find(value) {
                events.push(WafEvent {
                    rule_id: rule.id,
                    description: rule.description.to_string(),
                    category: rule.category.clone(),
                    severity: rule.severity,
                    matched_field: as_recorded(&field),
                    matched_value: as_recorded(m.as_str()),
                    timestamp: timestamp.to_string(),
                    client_ip: String::new(),
                    route_hostname: String::new(),
                    action: String::new(),
                });
            }
        }
    }

    /// Scan one reading of a body against the built-in and the custom
    /// rules.
    fn scan_body(&self, text: &str, timestamp: &str, events: &mut Vec<WafEvent>) {
        self.scan_builtin_rules("body", text, timestamp, events);
        let custom_rules = self.custom_rules.read();
        if !custom_rules.is_empty() {
            Self::scan_custom_rules("body", text, timestamp, &custom_rules, events);
        }
    }

    /// Record that a body is in an encoding the rules cannot read,
    /// unless the rule on it is disabled.
    fn note_unreadable_body(&self, events: &mut Vec<WafEvent>) {
        if self
            .disabled_rules
            .read()
            .contains(&UNREADABLE_ENCODING_RULE)
        {
            return;
        }
        events.extend(
            self.ruleset
                .header_scoped()
                .iter()
                .filter(|rule| rule.id == UNREADABLE_ENCODING_RULE)
                .map(|rule| WafEvent {
                    rule_id: rule.id,
                    description: rule.description.to_string(),
                    category: rule.category.clone(),
                    severity: rule.severity,
                    matched_field: "body".to_string(),
                    matched_value: String::new(),
                    timestamp: String::new(),
                    client_ip: String::new(),
                    route_hostname: String::new(),
                    action: String::new(),
                }),
        );
    }

    /// Scan a single field against the operator-supplied custom
    /// rules.
    ///
    /// Disabled rules are skipped.
    ///
    /// Takes the already-locked rule slice instead of re-acquiring
    /// the `custom_rules` read lock internally (backlog #41-d) :
    /// callers lock once per request and thread the guard through
    /// every per-field call.
    fn scan_custom_rules(
        field: &str,
        value: &str,
        timestamp: &str,
        custom: &[(CustomRule, regex::Regex)],
        events: &mut Vec<WafEvent>,
    ) {
        for (rule, regex) in custom.iter() {
            if !rule.enabled {
                continue;
            }
            if let Some(m) = regex.find(value) {
                let matched_value = as_recorded(m.as_str());
                events.push(WafEvent {
                    rule_id: rule.id,
                    description: rule.description.clone(),
                    category: rule.category.clone(),
                    severity: rule.severity,
                    matched_field: as_recorded(field),
                    matched_value,
                    timestamp: timestamp.to_string(),
                    client_ip: String::new(),
                    route_hostname: String::new(),
                    action: String::new(),
                });
            }
        }
    }
}
