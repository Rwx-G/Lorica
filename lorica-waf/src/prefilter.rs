// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Which built-in rules match a value, found in one pass over it.
//!
//! A clean value, nearly every one, costs that pass and no other. The
//! set is compiled from the patterns of the rules themselves, so a rule
//! it does not report cannot match: a list of literals kept by hand
//! beside the rules stood here before, and let through what it lacked.

use regex::{RegexSet, RegexSetBuilder, SetMatches};

use crate::rules::WafRule;

/// Room for the lazy automaton of a whole rule set, in bytes: at the
/// default it is rebuilt over and over on a long value.
const AUTOMATON_CACHE_MAX: usize = 64 * 1024 * 1024;

/// The built-in rules as one automaton.
pub struct Prefilter {
    set: RegexSet,
}

impl Prefilter {
    /// The automaton of `rules`, whose matches are indexes into them.
    ///
    /// Panics when a pattern does not compile, as building the rules
    /// does.
    pub fn new(rules: &[WafRule]) -> Self {
        let set = RegexSetBuilder::new(rules.iter().map(|rule| rule.pattern.as_str()))
            .size_limit(AUTOMATON_CACHE_MAX)
            .dfa_size_limit(AUTOMATON_CACHE_MAX)
            .build()
            .expect("the patterns of compiled rules compile as a set");
        Self { set }
    }

    /// The indexes of the rules that match `value`.
    #[inline]
    pub fn matching(&self, value: &str) -> SetMatches {
        self.set.matches(value)
    }
}
