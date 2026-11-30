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

//! Custom (admin-defined) WAF rule CRUD.
//!
//! Split out from the main engine module to keep the surface that
//! mutates user-provided rules isolated from the hot evaluation path.
//! Pattern and compiled-regex size caps live here because they gate
//! the admin-facing API.

use super::{CustomRule, WafEngine};
use crate::rules::RuleCategory;

impl WafEngine {
    /// Maximum raw pattern length accepted for a custom WAF rule.
    /// Caps the admin-only attack surface on `RegexBuilder::build`:
    /// the `regex` crate has linear-time matching but pathological
    /// alternations or nested repetitions can still burn seconds and
    /// megabytes at *compile* time. 4 KiB is enough for any realistic
    /// operator-written pattern and short-circuits adversarial input.
    pub const MAX_CUSTOM_PATTERN_LEN: usize = 4 * 1024;

    /// Upper bound on the compiled NFA / DFA size (in bytes) for a
    /// custom rule. Matches what `RegexBuilder::size_limit` gates.
    pub const MAX_CUSTOM_REGEX_SIZE: usize = 512 * 1024;

    /// Add a custom user-defined WAF rule.
    ///
    /// Returns `Err` with a human-readable message if the pattern
    /// exceeds [`Self::MAX_CUSTOM_PATTERN_LEN`], if the compiled regex
    /// would exceed [`Self::MAX_CUSTOM_REGEX_SIZE`], or if the pattern
    /// is not a valid regex. On success the rule starts enabled.
    pub fn add_custom_rule(
        &self,
        id: u32,
        description: String,
        category: RuleCategory,
        pattern: &str,
        severity: u8,
    ) -> Result<(), String> {
        let regex = Self::compile_custom_pattern(pattern)?;
        let rule = CustomRule {
            id,
            description,
            category,
            pattern: pattern.to_string(),
            severity,
            enabled: true,
        };
        self.custom_rules.write().push((rule, regex));
        Ok(())
    }

    /// Compile a custom rule's pattern under the caps above, so a
    /// caller can refuse a pattern before persisting it.
    ///
    /// # Errors
    ///
    /// The reason, in the words [`Self::add_custom_rule`] gives.
    pub fn compile_custom_pattern(pattern: &str) -> Result<regex::Regex, String> {
        if pattern.len() > Self::MAX_CUSTOM_PATTERN_LEN {
            return Err(format!(
                "pattern exceeds {} bytes",
                Self::MAX_CUSTOM_PATTERN_LEN
            ));
        }
        regex::RegexBuilder::new(pattern)
            .size_limit(Self::MAX_CUSTOM_REGEX_SIZE)
            .build()
            .map_err(|e| format!("invalid regex: {e}"))
    }

    /// Replace every custom rule at once with `rules`, as the store
    /// holds them.
    ///
    /// Every pattern is compiled first and the set is swapped under one
    /// write, so a request evaluated meanwhile sees the old set or the
    /// new one, never an empty one between the two. A rule whose
    /// pattern does not compile is left out and returned with the
    /// reason.
    pub fn replace_custom_rules(&self, rules: Vec<CustomRule>) -> Vec<(u32, String)> {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut refused = Vec::new();
        for rule in rules {
            match Self::compile_custom_pattern(&rule.pattern) {
                Ok(regex) => compiled.push((rule, regex)),
                Err(reason) => refused.push((rule.id, reason)),
            }
        }
        *self.custom_rules.write() = compiled;
        refused
    }

    /// Remove a custom rule by ID. Returns `true` if a rule was removed.
    pub fn remove_custom_rule(&self, id: u32) -> bool {
        let mut rules = self.custom_rules.write();
        let before = rules.len();
        rules.retain(|(r, _)| r.id != id);
        rules.len() < before
    }

    /// Remove all custom rules.
    pub fn clear_custom_rules(&self) {
        self.custom_rules.write().clear();
    }

    /// List all custom rules.
    pub fn list_custom_rules(&self) -> Vec<CustomRule> {
        self.custom_rules
            .read()
            .iter()
            .map(|(r, _)| r.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_over_length_pattern() {
        let engine = WafEngine::new();
        let pattern = "a".repeat(WafEngine::MAX_CUSTOM_PATTERN_LEN + 1);
        let err = engine
            .add_custom_rule(
                1,
                "too long".to_string(),
                RuleCategory::ProtocolViolation,
                &pattern,
                3,
            )
            .expect_err("an over-length pattern must be rejected");
        assert!(err.contains("exceeds"), "got: {err}");
        assert!(engine.list_custom_rules().is_empty());
    }

    #[test]
    fn rejects_invalid_regex() {
        let engine = WafEngine::new();
        let err = engine
            .add_custom_rule(
                1,
                "bad regex".to_string(),
                RuleCategory::Xss,
                r"(unclosed",
                3,
            )
            .expect_err("an invalid regex must be rejected");
        assert!(err.contains("invalid regex"), "got: {err}");
        assert!(engine.list_custom_rules().is_empty());
    }

    #[test]
    fn add_list_remove_clear_round_trip() {
        let engine = WafEngine::new();
        engine
            .add_custom_rule(10, "r10".to_string(), RuleCategory::SqlInjection, r"FOO", 3)
            .expect("valid rule compiles");
        engine
            .add_custom_rule(11, "r11".to_string(), RuleCategory::Xss, r"BAR", 2)
            .expect("valid rule compiles");

        let listed = engine.list_custom_rules();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|r| r.id == 10 && r.enabled));

        // Removing a present rule reports true; an absent id reports false.
        assert!(engine.remove_custom_rule(10));
        assert!(!engine.remove_custom_rule(9999));
        assert_eq!(engine.list_custom_rules().len(), 1);

        engine.clear_custom_rules();
        assert!(engine.list_custom_rules().is_empty());
    }

    #[test]
    fn replace_swaps_the_whole_set_and_reports_what_does_not_compile() {
        let engine = WafEngine::new();
        engine
            .add_custom_rule(1, "old".to_string(), RuleCategory::Xss, r"OLD", 3)
            .expect("valid rule compiles");
        let rule = |id: u32, pattern: &str| CustomRule {
            id,
            description: format!("r{id}"),
            category: RuleCategory::SqlInjection,
            pattern: pattern.to_string(),
            severity: 4,
            enabled: true,
        };

        let refused = engine.replace_custom_rules(vec![rule(2, "NEW"), rule(3, "(unclosed")]);

        let ids: Vec<u32> = engine.list_custom_rules().iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![2]);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].0, 3);
        assert!(refused[0].1.contains("invalid regex"));
    }
}
