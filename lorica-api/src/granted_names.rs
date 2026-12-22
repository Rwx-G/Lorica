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

//! The hostnames a credential's grant covers, as a filter over rows
//! that name the host a request was sent to.

use lorica_config::models::matches_one_label;

/// The hostname patterns of one credential, asked whether they cover the
/// host a log row carries.
///
/// The row's host is what the client sent, so it may hold a port and any
/// spelling of the name; the pattern rule is the one the write guard
/// applies ([`matches_one_label`]).
///
/// ```
/// use lorica_api::granted_names::GrantedNames;
/// let names = GrantedNames::new(&["*.review.example.com".to_string()]);
/// assert!(names.covers("pr-1.review.example.com:8443"));
/// assert!(!names.covers("shop.example.com"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedNames(Vec<String>);

impl GrantedNames {
    /// The names `patterns` cover. An empty list covers none.
    pub fn new(patterns: &[String]) -> Self {
        let mut patterns = patterns.to_vec();
        patterns.sort_unstable();
        patterns.dedup();
        Self(patterns)
    }

    /// Whether the host of an authority, its port left aside, is inside
    /// the grant. A name holding a `*` is a route's pattern and not a
    /// host, and covers more than one label: it is outside, as it is for
    /// the write guard.
    pub fn covers(&self, authority: &str) -> bool {
        let host = without_port(authority);
        !host.contains('*')
            && self
                .0
                .iter()
                .any(|pattern| matches_one_label(pattern, host))
    }
}

/// `authority` without its `:port`; an IPv6 literal keeps its brackets.
fn without_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority
            .find(']')
            .map_or(authority, |close| &authority[..=close]);
    }
    authority
        .split_once(':')
        .map_or(authority, |(host, _port)| host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_is_covered_by_its_host_whatever_its_spelling_and_port() {
        let names = GrantedNames::new(&[
            "*.review.example.com".to_string(),
            "[2001:db8::1]".to_string(),
        ]);
        for inside in [
            "a.review.example.com",
            "A.Review.Example.com.",
            "a.review.example.com:8443",
            "[2001:DB8:0::1]:443",
        ] {
            assert!(names.covers(inside), "{inside}");
        }
        for outside in [
            "example.com",
            "review.example.com",
            "a.b.review.example.com",
            "*.review.example.com",
            "a.review.example.com.evil.example",
            "[2001:db8::2]:443",
            "-",
            "",
        ] {
            assert!(!names.covers(outside), "{outside}");
        }
        assert!(!GrantedNames::new(&[]).covers("a.review.example.com"));
    }
}
