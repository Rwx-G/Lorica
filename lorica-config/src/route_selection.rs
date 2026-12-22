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

//! Which route serves a request, from its host and its path.
//!
//! The one statement of the proxy's route selection. The data plane
//! builds its snapshot's index with [`HostIndex::new`] and answers each
//! request through [`select`]; the automation plane builds the same
//! index from the stored rows to learn which route a host is served by
//! today, before it lets a token's route take that host over. Two
//! copies of this precedence would let the plane weigh a route the
//! proxy never picks, so there is one.
//!
//! The precedence, per request: an exact name (a hostname or an alias)
//! first, then the wildcard patterns, the most specific first, then the
//! catch-all [`CATCH_ALL_HOSTNAME`]. At each level the longest
//! `path_prefix` the path starts with wins, and a level where no prefix
//! matches falls through to the next.
//!
//! # One spelling of a name
//!
//! A host name is case-insensitive (RFC 9110 section 4.2.3), and an
//! absolute name carrying its root dot is the same host. Every name is
//! therefore compared, keyed and stored in the form
//! [`canonical_hostname`] gives it: ASCII lowercase, one trailing dot
//! dropped, an IPv6 literal in its RFC 5952 spelling. A name compared in
//! any other form is a second name to that
//! comparison and the same host to every client, which is how a route
//! could take a host from a protected one without any guard seeing a
//! conflict.
//!
//! A configuration written before this rule can hold two routes whose
//! names are spellings of one name. The selection serves such a name
//! from one of them ([`served_spelling`]) and reports the other as a
//! [`NameCollision`]; nothing is deleted or switched off.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::host_shape::{host_shape, names_an_address, HostShape};
use crate::models::Route;

/// The hostname of a route that serves every host no other route
/// claims.
pub const CATCH_ALL_HOSTNAME: &str = "_";

/// Longest DNS name a hostname field takes, in characters (RFC 1035
/// section 2.3.4, without the trailing dot).
pub const DNS_NAME_MAX_LEN: usize = 253;

/// Longest DNS label a hostname field takes, in characters (RFC 1035
/// section 2.3.4).
pub const DNS_LABEL_MAX_LEN: usize = 63;

/// `name` in the one form names are compared, keyed and stored in:
/// ASCII letters lowercased and at most one trailing dot removed, and a
/// bracketed IPv6 literal written as RFC 5952 writes the address
/// (lowercase hex, leading zeros dropped, the longest run of zero groups
/// compressed to `::`), which is how [`std::net::Ipv6Addr`] displays it.
///
/// It applies to exact names and to wildcard patterns alike. No IDNA
/// mapping is applied: a request carries A-labels, and a byte outside
/// ASCII is left as it is. An IPv6 literal is one address under many
/// spellings (`[2001:DB8:0:0::0001]` is `[2001:db8::1]`), so both the
/// stored name and the request's are reduced to one. An IPv4-mapped
/// literal stays an IPv6 literal, a name of its own beside the dotted
/// IPv4 one, as its client wrote it. A bracketed text that is not an
/// address, a zone id (`[fe80::1%25eth0]`) included, is only lowercased:
/// no route can be stored under it ([`validate_hostname_syntax`]).
///
/// Borrowed, without an allocation, when `name` is already canonical,
/// which is every request a browser sends by DNS name. An IPv6 literal
/// costs one small allocation to check.
///
/// Every stored route name, protection record name and stream server
/// name is in this form, rewritten by migrations 68 and 70 when the form
/// changed. A change to
/// what this function answers therefore needs a new migration that
/// rewrites the stored names again, or they stop matching the requests
/// that name them; `store::tests` pins the answers with the migration
/// that last rewrote names, and fails until both move together.
///
/// ```
/// use lorica_config::route_selection::canonical_hostname;
/// assert_eq!(canonical_hostname("App.Example.COM."), "app.example.com");
/// assert_eq!(canonical_hostname("*.Example.com"), "*.example.com");
/// assert_eq!(canonical_hostname("[2001:DB8:0:0::0001]"), "[2001:db8::1]");
/// assert!(matches!(
///     canonical_hostname("app.example.com"),
///     std::borrow::Cow::Borrowed(_)
/// ));
/// ```
pub fn canonical_hostname(name: &str) -> Cow<'_, str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if let Some(address) = name
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse::<std::net::Ipv6Addr>().ok())
    {
        let literal = format!("[{address}]");
        return if literal == name {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(literal)
        };
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// What a hostname field accepts besides an exact DNS name, for
/// [`validate_hostname_syntax`]. Every field that takes a bare hostname
/// names its shape here, so the differences between them are these
/// flags and nothing else (audit M-23 folded the hand-rolled copies).
#[derive(Debug, Clone, Copy)]
pub struct HostnameShape<'a> {
    /// A leading `*.` wildcard (`*.example.com`): a route's hostname or
    /// alias, which the selection serves as a wildcard. Not a redirect
    /// target.
    pub allow_wildcard: bool,
    /// Empty input is `Ok("")`, which the caller reads as "clear the
    /// field". Otherwise it is refused as missing.
    pub allow_empty: bool,
    /// The catch-all [`CATCH_ALL_HOSTNAME`]: a route's primary hostname
    /// only, since the selection reads it there and nowhere else.
    pub allow_catch_all: bool,
    /// A bracketed IPv6 literal (`[2001:db8::1]`), the form a `Host`
    /// header carries one in: a route's primary hostname only. An IPv4
    /// literal needs no flag, it is labels of digits, but only in the
    /// dotted spelling a browser sends ([`crate::host_shape`]).
    pub allow_ipv6_literal: bool,
    /// The field's name, which every refusal starts with so a client can
    /// point at the input.
    pub field_label: &'a str,
}

/// The shape of a route's primary `hostname` as a write sets it: what
/// an alias takes, plus the two forms only a primary takes, the
/// catch-all [`CATCH_ALL_HOSTNAME`] and a bracketed IPv6 literal.
/// Every write path that sets one (the route API on both planes, the
/// TOML import) checks it against this.
pub const ROUTE_HOSTNAME_SHAPE: HostnameShape<'static> = HostnameShape {
    allow_wildcard: true,
    allow_empty: false,
    allow_catch_all: true,
    allow_ipv6_literal: true,
    field_label: "hostname",
};

/// The shape of a route's `redirect_hostname`, the host a canonical-host
/// redirect sends a browser to: a bare DNS name or dotted IPv4 address,
/// never a wildcard, the catch-all or an IPv6 literal; empty clears it.
/// The route API and the TOML import both check it against this.
pub const ROUTE_REDIRECT_HOSTNAME_SHAPE: HostnameShape<'static> = HostnameShape {
    allow_wildcard: false,
    allow_empty: true,
    allow_catch_all: false,
    allow_ipv6_literal: false,
    field_label: "redirect_hostname",
};

/// The shape of a route's alias as the TOML import checks it: a DNS
/// name, an IPv4 address or a wildcard, never the catch-all or an IPv6
/// literal, which only a primary hostname takes.
pub const ROUTE_ALIAS_SHAPE: HostnameShape<'static> = HostnameShape {
    allow_catch_all: false,
    allow_ipv6_literal: false,
    field_label: "hostname alias",
    ..ROUTE_HOSTNAME_SHAPE
};

/// The shape of a server name in a TLS stream's rule (Story 12.4, D-c):
/// a DNS name or a wildcard, never empty, the catch-all or an IPv6
/// literal. A ClientHello never names an address (RFC 6066), so the
/// stream model also refuses any name `crate::host_shape::names_an_address`
/// reads as one, which this shape alone lets through as a dotted IPv4.
pub const STREAM_SERVER_NAME_SHAPE: HostnameShape<'static> = HostnameShape {
    allow_wildcard: true,
    allow_empty: false,
    allow_catch_all: false,
    allow_ipv6_literal: false,
    field_label: "server name",
};

/// The order in which overlapping wildcard patterns are tried, in
/// [`canonical_hostname`] form: the longest pattern first, then by
/// spelling, so the pattern a host matches most narrowly wins and the
/// choice is the same on every node and every reload. Routes
/// ([`HostIndex::new`]) and TLS stream rules (Story 12.4, D-c) both sort
/// by it, so the two cannot drift.
///
/// ```
/// use lorica_config::route_selection::wildcard_precedence;
/// let mut patterns = vec!["*.example.com", "*.b.example.com", "*.a.example.com"];
/// patterns.sort_by(|a, b| wildcard_precedence(a, b));
/// assert_eq!(patterns, ["*.a.example.com", "*.b.example.com", "*.example.com"]);
/// ```
pub fn wildcard_precedence(a: &str, b: &str) -> std::cmp::Ordering {
    b.len().cmp(&a.len()).then_with(|| a.cmp(b))
}

/// RFC 1123-shaped hostname validation for every field that takes a
/// bare hostname: no scheme, path, port, query, fragment, userinfo or
/// whitespace, at most [`DNS_NAME_MAX_LEN`] characters, every label 1 to
/// [`DNS_LABEL_MAX_LEN`] ASCII
/// alphanumerics and inner hyphens, plus what `shape` allows. Returns
/// the input trimmed, or the refusal as a sentence naming the field.
///
/// A name a browser reads as an IPv4 address is accepted only in the
/// dotted spelling it sends (`192.0.2.10`): `010.0.0.1`, `0xc0.0.2.10`
/// or `192.0.10` would be rewritten before any request named them, so
/// a route stored under one could never match
/// ([`crate::host_shape::HostShape::NonCanonicalIpv4`]). A wildcard
/// whose last label is a number is refused too: it would stand for
/// addresses, which a wildcard never covers.
///
/// The check order is "cheap discriminator first": URL-shape refusals
/// fire before the length and label checks, so a pasted URL gets the
/// actionable "drop the http:// prefix" rather than a label error. A
/// caller storing the name canonicalises it first
/// ([`canonical_hostname`]); a root dot left after that is refused.
///
/// ```
/// use lorica_config::route_selection::{validate_hostname_syntax, HostnameShape};
/// let primary = HostnameShape {
///     allow_wildcard: true,
///     allow_empty: false,
///     allow_catch_all: true,
///     allow_ipv6_literal: true,
///     field_label: "hostname",
/// };
/// assert!(validate_hostname_syntax("*.example.com", primary).is_ok());
/// assert!(validate_hostname_syntax("_", primary).is_ok());
/// assert!(validate_hostname_syntax("[2001:db8::1]", primary).is_ok());
/// assert!(validate_hostname_syntax("https://example.com", primary).is_err());
/// ```
pub fn validate_hostname_syntax(raw: &str, shape: HostnameShape<'_>) -> Result<String, String> {
    let label = shape.field_label;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if shape.allow_empty {
            return Ok(String::new());
        }
        return Err(format!("{label} must not be empty"));
    }
    if shape.allow_catch_all && trimmed == CATCH_ALL_HOSTNAME {
        return Ok(trimmed.to_string());
    }
    if shape.allow_ipv6_literal {
        if let Some(inner) = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            return match inner.parse::<std::net::Ipv6Addr>() {
                Ok(_) => Ok(trimmed.to_string()),
                Err(_) => Err(format!(
                    "{label} holds a bracketed literal that is not an IPv6 address"
                )),
            };
        }
    }
    if trimmed.contains("://") {
        return Err(format!(
            "{label} must be a bare hostname (e.g. `example.com`) without a scheme \
             - drop the `http://` / `https://` prefix"
        ));
    }
    if trimmed.contains('/') {
        return Err(format!(
            "{label} must be a bare hostname without a path or trailing slash \
             - drop everything after the hostname"
        ));
    }
    // No port in this field. A redirect that needs a non-standard port
    // goes through `redirect_to` (a full URL) instead.
    if trimmed.contains(|c: char| c.is_whitespace() || matches!(c, '?' | '#' | ':' | '@')) {
        return Err(format!(
            "{label} contains a character that is not valid in a hostname \
             (whitespace, `?`, `#`, `:`, `@`)"
        ));
    }
    if trimmed.len() > DNS_NAME_MAX_LEN {
        return Err(format!(
            "{label} is longer than {DNS_NAME_MAX_LEN} characters (DNS limit)"
        ));
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(format!("{label} must not start or end with a dot"));
    }
    let check_body = if shape.allow_wildcard {
        trimmed.strip_prefix("*.").unwrap_or(trimmed)
    } else {
        trimmed
    };
    for dns_label in check_body.split('.') {
        if dns_label.is_empty() {
            return Err(format!(
                "{label} contains an empty DNS label (consecutive dots)"
            ));
        }
        if dns_label.len() > DNS_LABEL_MAX_LEN {
            return Err(format!(
                "{label} contains a DNS label longer than {DNS_LABEL_MAX_LEN} characters"
            ));
        }
        if dns_label.starts_with('-') || dns_label.ends_with('-') {
            return Err(format!(
                "{label} contains a DNS label that starts or ends with `-`"
            ));
        }
        if !dns_label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "{label} may only contain ASCII letters, digits, `-` and `.`"
            ));
        }
    }
    let is_wildcard = check_body.len() != trimmed.len();
    match host_shape(check_body) {
        HostShape::NotAnAddress => {}
        _ if is_wildcard => {
            return Err(format!(
                "{label} is a wildcard whose last label is a number: it would stand for IP \
                 addresses, which a wildcard never covers; name each address as its own route"
            ));
        }
        HostShape::NonCanonicalIpv4 => {
            return Err(format!(
                "{label} is read by browsers as an IPv4 address spelled another way, or refused \
                 as one, so no request would ever name it as written; write an address as four \
                 decimal numbers from 0 to 255 without leading zeros (e.g. `192.0.2.10`)"
            ));
        }
        HostShape::Ipv4(_) | HostShape::Ipv6(_) => {}
    }
    Ok(trimmed.to_string())
}

/// Whether `name` is an IP address in the spelling a browser sends:
/// dotted IPv4, or IPv6 with or without the brackets a `Host` header
/// carries it in ([`HostShape::Ipv4`] or [`HostShape::Ipv6`]). Such a
/// name is served by an `iPAddress` SAN, never by a DNS name or a
/// wildcard. A caller asking whether a name is a DNS name at all asks
/// [`crate::host_shape::names_an_address`], which also answers for the
/// other spellings of an IPv4 address.
///
/// ```
/// use lorica_config::route_selection::is_ip_literal;
/// assert!(is_ip_literal("192.0.2.10"));
/// assert!(is_ip_literal("[2001:db8::1]"));
/// assert!(is_ip_literal("2001:db8::1"));
/// assert!(!is_ip_literal("192.0.2.10.example.org"));
/// assert!(!is_ip_literal("010.0.0.1"));
/// ```
pub fn is_ip_literal(name: &str) -> bool {
    matches!(host_shape(name), HostShape::Ipv4(_) | HostShape::Ipv6(_))
}

/// Whether two names are the same name to the selection.
///
/// The one comparison of two route names outside the index, which keys
/// its maps by the same [`canonical_hostname`] form: a caller asking
/// whether a route still answers to a name, or holds one another row
/// holds, asks here.
pub fn same_name(a: &str, b: &str) -> bool {
    canonical_hostname(a) == canonical_hostname(b)
}

/// Of the routes answering to one name under different spellings, the
/// spelling the name is served under and the route that spells it so:
/// a route spelling it canonically first, then the smallest route id.
///
/// `claims` pairs each route's spelling of `name` with its id, one pair
/// per route; `name` is canonical. `None` when there is no claim.
///
/// The canonical spelling wins because it is the one every browser
/// sends, so its route is the one serving the name before this rule;
/// the id breaks a tie the same way on every node and every reload.
pub fn served_spelling<'a>(
    name: &str,
    claims: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<(&'a str, &'a str)> {
    claims
        .into_iter()
        .min_by_key(|(spelling, route_id)| (*spelling != name, *route_id))
}

/// The names one route answers to, each canonical name once with the
/// spelling the route claims it under: the canonical spelling when the
/// route has it among its names, else the first it has.
fn claims_of<'a>(names: impl Iterator<Item = &'a String>) -> Vec<(String, &'a str)> {
    let mut claims: Vec<(String, &str)> = Vec::new();
    for name in names {
        let key = canonical_hostname(name);
        match claims.iter_mut().find(|(held, _)| *held == key) {
            Some((held, spelling)) => {
                if name == held {
                    *spelling = name;
                }
            }
            None => claims.push((key.into_owned(), name)),
        }
    }
    claims
}

/// A name two routes answer to under two spellings, of which the
/// selection serves one ([`served_spelling`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameCollision {
    /// The name, canonical.
    pub name: String,
    /// The route the name is served by.
    pub served_route_id: String,
    /// A route that spells the name otherwise and is not served on it.
    pub shadowed_route_id: String,
    /// How the shadowed route spells it.
    pub shadowed_spelling: String,
}

/// Routes keyed by the names they answer to, as the proxy looks them
/// up.
#[derive(Debug, Clone)]
pub struct HostIndex<E> {
    /// Exact names, the catch-all included, each canonical and with its
    /// routes, longest `path_prefix` first.
    pub exact: HashMap<String, Vec<E>>,
    /// Wildcard patterns (`*.example.com`), canonical, the most specific
    /// first, each with its routes, longest `path_prefix` first.
    pub wildcards: Vec<(String, Vec<E>)>,
    /// The names two routes answer to under two spellings, each indexed
    /// under the route [`served_spelling`] picks; sorted by name, then
    /// by the shadowed route's id.
    pub collisions: Vec<NameCollision>,
}

impl<E: Clone> HostIndex<E> {
    /// Index `entries` under every name their route answers to: its
    /// hostname and each alias, in [`canonical_hostname`] form. A
    /// disabled route serves nothing and is left out.
    ///
    /// A name several routes answer to under different spellings is
    /// indexed under the routes [`served_spelling`] picks alone, the
    /// others reported in [`HostIndex::collisions`]: indexed beside it, a
    /// twin with a longer `path_prefix` would take those paths from it.
    ///
    /// Overlapping wildcards (`*.example.com` and `*.b.example.com`) are
    /// ordered longest pattern first, then by spelling, so the pattern
    /// a host matches most narrowly wins and the choice is the same on
    /// every node and every reload.
    pub fn new<F>(entries: impl IntoIterator<Item = E>, route_of: F) -> HostIndex<E>
    where
        F: Fn(&E) -> &Route,
    {
        let mut claimed: HashMap<String, Vec<(String, E)>> = HashMap::new();
        for entry in entries {
            let route = route_of(&entry);
            if !route.enabled {
                continue;
            }
            let claims: Vec<(String, String)> =
                claims_of(std::iter::once(&route.hostname).chain(route.hostname_aliases.iter()))
                    .into_iter()
                    .map(|(name, spelling)| (name, spelling.to_string()))
                    .collect();
            for (name, spelling) in claims {
                claimed
                    .entry(name)
                    .or_default()
                    .push((spelling, entry.clone()));
            }
        }
        let mut collisions = Vec::new();
        let mut by_name: HashMap<String, Vec<E>> = HashMap::with_capacity(claimed.len());
        for (name, claims) in claimed {
            let Some((served, served_route_id)) = served_spelling(
                &name,
                claims
                    .iter()
                    .map(|(spelling, entry)| (spelling.as_str(), route_of(entry).id.as_str())),
            )
            .map(|(spelling, id)| (spelling.to_string(), id.to_string())) else {
                continue;
            };
            let mut serving = Vec::with_capacity(claims.len());
            for (spelling, entry) in claims {
                if spelling == served {
                    serving.push(entry);
                } else {
                    collisions.push(NameCollision {
                        name: name.clone(),
                        served_route_id: served_route_id.clone(),
                        shadowed_route_id: route_of(&entry).id.clone(),
                        shadowed_spelling: spelling,
                    });
                }
            }
            by_name.insert(name, serving);
        }
        collisions.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.shadowed_route_id.cmp(&b.shadowed_route_id))
        });
        let wildcard_names: Vec<String> = by_name
            .keys()
            .filter(|name| name.starts_with("*."))
            .cloned()
            .collect();
        let mut wildcards: Vec<(String, Vec<E>)> = wildcard_names
            .into_iter()
            .filter_map(|name| by_name.remove(&name).map(|entries| (name, entries)))
            .collect();
        wildcards.sort_by(|(a, _), (b, _)| wildcard_precedence(a, b));
        let longest_prefix_first = |entries: &mut Vec<E>| {
            entries.sort_by_key(|entry| std::cmp::Reverse(route_of(entry).path_prefix.len()));
        };
        for entries in by_name.values_mut() {
            longest_prefix_first(entries);
        }
        for (_, entries) in &mut wildcards {
            longest_prefix_first(entries);
        }
        HostIndex {
            exact: by_name,
            wildcards,
            collisions,
        }
    }

    /// The route that serves `host` and `path`; see [`select`].
    pub fn select<F>(&self, host: &str, path: &str, route_of: F) -> Option<&E>
    where
        F: Fn(&E) -> &Route,
    {
        select(&self.exact, &self.wildcards, host, path, route_of)
    }
}

/// The route that serves `host` and `path` from an index built by
/// [`HostIndex::new`], held as its two parts so the proxy's snapshot
/// can keep them as fields of its own. `host` is looked up in
/// [`canonical_hostname`] form, without an allocation when it is a DNS
/// name in it already.
pub fn select<'a, E, F>(
    exact: &'a HashMap<String, Vec<E>>,
    wildcards: &'a [(String, Vec<E>)],
    host: &str,
    path: &str,
    route_of: F,
) -> Option<&'a E>
where
    F: Fn(&E) -> &Route,
{
    select_where(exact, wildcards, host, |entry| {
        route_of(entry).covers_path(path)
    })
}

/// Whether `path` starts with `prefix`, ASCII case folded when
/// `case_insensitive`: the one prefix comparison the selection, a path
/// rule ([`crate::models::PathRule::matches`]), the prefix strip and
/// every question about which paths a route serves
/// ([`Route::covers_path`]) make. Allocates nothing either way.
///
/// The hex digits of a percent-encoded octet compare in any case
/// whatever `case_insensitive` says: `%c3%a9` and `%C3%A9` are the same
/// octets (RFC 3986 section 2.1) to every backend, so a prefix stored
/// with one spelling serves a request sent with the other.
///
/// ```
/// use lorica_config::route_selection::path_starts_with;
/// assert!(path_starts_with("/ADMIN/x", "/admin", true));
/// assert!(!path_starts_with("/ADMIN/x", "/admin", false));
/// assert!(!path_starts_with("/adm", "/admin", true));
/// assert!(path_starts_with("/caf%c3%a9/x", "/caf%C3%A9", false));
/// assert!(!path_starts_with("/CAF%c3%a9/x", "/caf%C3%A9", false));
/// ```
pub fn path_starts_with(path: &str, prefix: &str, case_insensitive: bool) -> bool {
    path.len() >= prefix.len()
        && spelled_alike(path.as_bytes(), prefix.as_bytes(), case_insensitive)
}

/// Whether `path` is `pattern`, compared as [`path_starts_with`]
/// compares a prefix: the test of an exact path rule.
pub(crate) fn path_equals(path: &str, pattern: &str, case_insensitive: bool) -> bool {
    path.len() == pattern.len()
        && spelled_alike(path.as_bytes(), pattern.as_bytes(), case_insensitive)
}

/// Whether `pattern` spells the first `pattern.len()` bytes of `path`,
/// which is at least that long: byte for byte, but for the hex digits of
/// each `%XX` octet of `path`, and every ASCII letter when
/// `case_insensitive`, which compare in any case. Either fold keeps the
/// byte length, so a caller may cut `path` at `pattern.len()`.
fn spelled_alike(path: &[u8], pattern: &[u8], case_insensitive: bool) -> bool {
    let mut hex_digits_left = 0;
    for (at, (&sent, &stored)) in path.iter().zip(pattern).enumerate() {
        let in_escape = hex_digits_left > 0;
        if in_escape {
            hex_digits_left -= 1;
        } else if sent == b'%'
            && path
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        {
            hex_digits_left = 2;
        }
        let folds = case_insensitive || in_escape;
        if sent != stored && !(folds && sent.eq_ignore_ascii_case(&stored)) {
            return false;
        }
    }
    true
}

/// [`select`] with the path test left to `serves`: the first entry it
/// accepts at the first level of the precedence that has one.
///
/// A host that names an address skips the wildcard level: `*.0.2.10`
/// never covers `192.0.2.10`, whatever a configuration stored before
/// the save refused such a pattern holds.
fn select_where<'a, E>(
    exact: &'a HashMap<String, Vec<E>>,
    wildcards: &'a [(String, Vec<E>)],
    host: &str,
    serves: impl Fn(&E) -> bool,
) -> Option<&'a E> {
    let host = canonical_hostname(host);
    let serving = |entries: &'a [E]| entries.iter().find(|entry| serves(*entry));
    if let Some(entry) = exact
        .get(host.as_ref())
        .and_then(|entries| serving(entries))
    {
        return Some(entry);
    }
    if !wildcards.is_empty() && !names_an_address(&host) {
        for (pattern, entries) in wildcards {
            if suffix_covers(pattern, &host) {
                if let Some(entry) = serving(entries) {
                    return Some(entry);
                }
            }
        }
    }
    exact
        .get(CATCH_ALL_HOSTNAME)
        .and_then(|entries| serving(entries))
}

/// `path` as a backend that normalises request paths reads it: `\` read
/// as `/` and each segment's `;` parameters dropped, every
/// percent-encoded octet decoded once, `\` and `;` read again in what
/// the decoding produced, each run of `/` merged into one, and the `.`
/// and `..` segments resolved (RFC 3986 section 5.2.4). Borrowed when
/// that changes nothing, which is every path a browser sends.
///
/// Selection itself runs on the path as the client sent it, which is
/// also the path the backend receives. This reading exists for
/// [`selects_alike_once_normalised`]. It is deliberately broader than
/// RFC 3986 normalisation (which decodes unreserved characters only and
/// keeps `//`), because what matters is what some backend may make of
/// the path: nginx decodes every octet and merges slashes before it
/// matches a location, a servlet container reads `/a;x=1/b` as `/a/b`,
/// and a Windows backend reads `\` as a separator.
///
/// The parameters and separators are read before the decoding, as
/// Tomcat and Spring strip parameters from the undecoded path: read
/// after it only, `/%61dmin;%2F..%2Fpublic` would decode its parameter
/// into a `..` segment that climbs out of `/admin`, a segment the
/// container never sees, which strips `;%2F..%2Fpublic` and serves
/// `/admin`. They are read once more after the decoding, so `%3B` and
/// `%5C` count as the `;` and the `\` a backend that decodes first
/// reads them as.
///
/// Case is left as it is: whether it counts is a property of the route
/// a path is compared against ([`Route::case_insensitive_paths`]), so
/// [`path_starts_with`] folds it in the comparison, on this reading and
/// on the raw one alike.
///
/// ```
/// use lorica_config::route_selection::normalised_path;
/// assert_eq!(normalised_path("/%61dmin/x"), "/admin/x");
/// assert_eq!(normalised_path("//admin"), "/admin");
/// assert_eq!(normalised_path("/public/../admin/"), "/admin/");
/// assert_eq!(normalised_path("/%2e%2e/admin"), "/admin");
/// assert_eq!(normalised_path("/..;/admin"), "/admin");
/// assert_eq!(normalised_path("/x\\..\\admin"), "/admin");
/// assert!(matches!(
///     normalised_path("/admin/x"),
///     std::borrow::Cow::Borrowed(_)
/// ));
/// ```
pub fn normalised_path(path: &str) -> Cow<'_, str> {
    // Every step of the reading needs one of these, and in a path that
    // starts with `/` a `.` segment always follows a `/`: such a path
    // without any of them reads as itself.
    if !path.contains(['%', ';', '\\']) && !path.contains("//") && !path.contains("/.") {
        return Cow::Borrowed(path);
    }
    let normalised = read_in_full(path);
    if normalised == path {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(normalised)
    }
}

/// The second path a per-path policy outside the proxy has to be asked
/// about: [`normalised_path`] of `path`, written as a request path
/// again. `None` when it is `path` itself, the case of the hex digits
/// aside, which is every path a browser sends, encoded spaces and
/// accents included.
///
/// The octets a request path cannot carry as they are, `%` among them,
/// are percent-encoded. A service that decodes what it is given then
/// reads the path a normalising backend serves, not the result of a
/// second decoding.
///
/// ```
/// use lorica_config::route_selection::normalised_request_path;
/// let second = |path| normalised_request_path(path);
/// assert_eq!(second("/public/../admin").as_deref(), Some("/admin"));
/// assert_eq!(second("/a/%2e%2e/b%3fc").as_deref(), Some("/b%3Fc"));
/// assert_eq!(second("/caf%c3%a9/a%20b"), None);
/// ```
pub fn normalised_request_path(path: &str) -> Option<String> {
    let Cow::Owned(normalised) = normalised_path(path) else {
        return None;
    };
    let mut written = String::with_capacity(normalised.len());
    for &octet in normalised.as_bytes() {
        if carried_as_is(octet) {
            written.push(char::from(octet));
        } else {
            push_percent_encoded(&mut written, octet);
        }
    }
    (written != with_upper_case_hex(path)).then_some(written)
}

/// Whether a request path carries `octet` unencoded: every visible ASCII
/// character but the `%` that starts an encoding, the `?` and `#` that
/// end a path, and those RFC 3986 leaves out of its grammar.
fn carried_as_is(octet: u8) -> bool {
    octet.is_ascii_graphic()
        && !matches!(
            octet,
            b'%' | b'?' | b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

fn push_percent_encoded(text: &mut String, octet: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    text.push('%');
    text.push(char::from(HEX[usize::from(octet >> 4)]));
    text.push(char::from(HEX[usize::from(octet & 0x0f)]));
}

/// `path` with the two hex digits of each `%XX` in upper case, the
/// spelling RFC 3986 section 6.2.2.1 compares paths in.
fn with_upper_case_hex(path: &str) -> String {
    let mut digits_left = 0u8;
    path.chars()
        .map(|c| {
            if c == '%' {
                digits_left = 2;
                return c;
            }
            if digits_left == 0 {
                return c;
            }
            digits_left -= 1;
            c.to_ascii_uppercase()
        })
        .collect()
}

/// [`normalised_path`] without its shortcut: every step run on `path`.
fn read_in_full(path: &str) -> String {
    let decoded = percent_decoded_once(&separators_and_parameters_read(path));
    let read = separators_and_parameters_read(&decoded);
    let leading_slash = read.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    let mut ends_in_a_directory = false;
    for segment in read.split('/') {
        ends_in_a_directory = matches!(segment, "" | "." | "..");
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            name => segments.push(name),
        }
    }
    let mut normalised = String::with_capacity(read.len());
    if leading_slash {
        normalised.push('/');
    }
    normalised.push_str(&segments.join("/"));
    if ends_in_a_directory && !segments.is_empty() {
        normalised.push('/');
    }
    normalised
}

/// `text` with each `\` read as `/`, and each `;` dropped with the rest
/// of its segment, up to the next separator: the segment parameters a
/// servlet container strips (`/a;jsessionid=1/b` is `/a/b`). Borrowed
/// when `text` holds neither.
fn separators_and_parameters_read(text: &str) -> Cow<'_, str> {
    if !text.contains([';', '\\']) {
        return Cow::Borrowed(text);
    }
    let mut read = String::with_capacity(text.len());
    let mut in_parameters = false;
    for c in text.chars() {
        match c {
            '/' | '\\' => {
                in_parameters = false;
                read.push('/');
            }
            ';' => in_parameters = true,
            c if !in_parameters => read.push(c),
            _ => {}
        }
    }
    Cow::Owned(read)
}

/// `text` with every `%XX` (two hex digits) replaced by its octet, once,
/// and an octet sequence that is not UTF-8 read lossily. A `%` that does
/// not start such a triplet is kept.
fn percent_decoded_once(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let octet = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match octet {
            Some(octet) => {
                decoded.push(octet);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// A route's `path_prefix` and the `path` of each of its path rules, in
/// order, as [`normalised_path`] reads a request path: what
/// [`selects_alike_once_normalised`] compares the normalised request
/// with. Built once per route when the proxy builds a configuration
/// snapshot, so the check of a request reads no stored path again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalisedPaths {
    prefix: String,
    rule_paths: Vec<String>,
}

impl NormalisedPaths {
    /// `route`'s prefix and rule paths, normalised.
    pub fn of(route: &Route) -> NormalisedPaths {
        NormalisedPaths {
            prefix: normalised_path(&route.path_prefix).into_owned(),
            rule_paths: route
                .path_rules
                .iter()
                .map(|rule| normalised_path(&rule.path).into_owned())
                .collect(),
        }
    }
}

/// Whether `path` and its [`normalised_path`] are served by the same
/// entry and, within its route, by the same path rule, or both by none.
/// The normalised path is matched against each route's prefix and each
/// rule's path read the same way (`normalised_of`, the entry's
/// [`NormalisedPaths`]), so a prefix stored with an encoded octet still
/// matches the decoded request.
///
/// When they differ, a backend that normalises paths would serve, under
/// the route or the rule the raw path selects, a resource the normalised
/// path's route or rule covers: `/%61dmin` reaching a catch-all route
/// that does not require what the `/admin` route requires, or a rule on
/// `/admin` that denies it, then `/admin` at the backend. The proxy
/// refuses such a request rather than guess which reading the backend
/// applies.
pub fn selects_alike_once_normalised<E, F, G>(
    exact: &HashMap<String, Vec<E>>,
    wildcards: &[(String, Vec<E>)],
    host: &str,
    path: &str,
    route_of: F,
    normalised_of: G,
) -> bool
where
    F: Fn(&E) -> &Route,
    G: Fn(&E) -> &NormalisedPaths,
{
    let Cow::Owned(normalised) = normalised_path(path) else {
        return true;
    };
    let as_sent = select(exact, wildcards, host, path, &route_of);
    let as_normalised = select_where(exact, wildcards, host, |entry| {
        path_starts_with(
            &normalised,
            &normalised_of(entry).prefix,
            route_of(entry).case_insensitive_paths,
        )
    });
    match (as_sent, as_normalised) {
        (None, None) => true,
        (Some(sent), Some(normalised_entry)) => {
            std::ptr::eq(sent, normalised_entry)
                && selects_the_same_path_rule(
                    route_of(sent),
                    normalised_of(sent),
                    path,
                    &normalised,
                )
        }
        _ => false,
    }
}

/// Whether `path`, and `normalised` matched against each rule's path
/// read the same way, select the same rule of `route`, or both none.
/// First match wins on both readings, as everywhere rules are
/// evaluated ([`Route::matching_path_rule`]).
fn selects_the_same_path_rule(
    route: &Route,
    normalised_paths: &NormalisedPaths,
    path: &str,
    normalised: &str,
) -> bool {
    let as_sent = route.matching_path_rule(path).map(|(index, _)| index);
    let as_normalised = route
        .path_rules
        .iter()
        .zip(&normalised_paths.rule_paths)
        .position(|(rule, rule_path)| {
            rule.matches_as(rule_path, normalised, route.case_insensitive_paths)
        });
    as_sent == as_normalised
}

/// Whether the wildcard `pattern` (`*.example.com`) covers `host`: any
/// name ending in `.example.com` with at least one character before it,
/// deeper labels included, and never `example.com` itself, nor a host
/// that names an address ([`names_an_address`]). Both are compared in
/// [`canonical_hostname`] form.
///
/// ```
/// use lorica_config::route_selection::wildcard_covers;
/// assert!(wildcard_covers("*.example.com", "a.example.com"));
/// assert!(!wildcard_covers("*.0.2.10", "192.0.2.10"));
/// ```
pub fn wildcard_covers(pattern: &str, host: &str) -> bool {
    let host = canonical_hostname(host);
    !names_an_address(&host) && suffix_covers(&canonical_hostname(pattern), &host)
}

/// [`wildcard_covers`] on two names already canonical, the host already
/// known to be no address.
fn suffix_covers(pattern: &str, host: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix('*') else {
        return false;
    };
    host.len() > suffix.len() && host.ends_with(suffix)
}

/// One route's names, for a caller that holds them outside a [`Route`]
/// (a migration reading raw rows) or rewrites them for a whole set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteNames {
    /// The route's id.
    pub route_id: String,
    /// Its hostname.
    pub hostname: String,
    /// Its aliases, in order.
    pub aliases: Vec<String>,
}

impl RouteNames {
    /// The names `route` answers to.
    pub fn of(route: &Route) -> RouteNames {
        RouteNames {
            route_id: route.id.clone(),
            hostname: route.hostname.clone(),
            aliases: route.hostname_aliases.clone(),
        }
    }
}

/// `names` in [`canonical_hostname`] form, each once, in order.
///
/// ```
/// use lorica_config::route_selection::canonical_names;
/// assert_eq!(
///     canonical_names(["A.example.com.", "a.example.com", "B.example.com"]),
///     vec!["a.example.com".to_string(), "b.example.com".to_string()]
/// );
/// ```
pub fn canonical_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        let name = canonical_hostname(name);
        if !out.iter().any(|held| *held == name) {
            out.push(name.into_owned());
        }
    }
    out
}

/// Rewrite the names of a whole route set to [`canonical_hostname`]
/// form, as the selection serves them, and report what two routes
/// collide on.
///
/// A name one route alone answers to is rewritten, and an alias that is
/// then the same name as the route's hostname or an earlier alias is
/// dropped. A name several routes answer to under different spellings
/// is rewritten on the routes [`served_spelling`] picks, and kept as
/// stored on every other one, which is reported in the returned list:
/// rewritten, it would be a byte-identical second holder of a name the
/// store holds once, and the selection would split the name's paths
/// between the two.
///
/// ```
/// use lorica_config::route_selection::{canonicalise_route_names, RouteNames};
/// let mut routes = [
///     RouteNames {
///         route_id: "a".into(),
///         hostname: "App.Example.com".into(),
///         aliases: vec!["WWW.Example.com.".into()],
///     },
///     RouteNames {
///         route_id: "b".into(),
///         hostname: "app.example.com".into(),
///         aliases: vec![],
///     },
/// ];
/// let collisions = canonicalise_route_names(&mut routes);
/// assert_eq!(routes[0].hostname, "App.Example.com");
/// assert_eq!(routes[0].aliases, vec!["www.example.com".to_string()]);
/// assert_eq!(collisions[0].served_route_id, "b");
/// ```
pub fn canonicalise_route_names(routes: &mut [RouteNames]) -> Vec<NameCollision> {
    let claims: Vec<Vec<(String, String)>> = routes
        .iter()
        .map(|route| {
            claims_of(std::iter::once(&route.hostname).chain(route.aliases.iter()))
                .into_iter()
                .map(|(name, spelling)| (name, spelling.to_string()))
                .collect()
        })
        .collect();
    let mut claimed: HashMap<&str, Vec<(&str, &str)>> = HashMap::new();
    for (route, own) in routes.iter().zip(&claims) {
        for (name, spelling) in own {
            claimed
                .entry(name.as_str())
                .or_default()
                .push((spelling.as_str(), route.route_id.as_str()));
        }
    }
    let mut collisions = Vec::new();
    let mut served: HashMap<String, String> = HashMap::with_capacity(claimed.len());
    for (name, holders) in &claimed {
        let Some((spelling, served_route_id)) = served_spelling(name, holders.iter().copied())
        else {
            continue;
        };
        for (other, route_id) in holders {
            if *other != spelling {
                collisions.push(NameCollision {
                    name: name.to_string(),
                    served_route_id: served_route_id.to_string(),
                    shadowed_route_id: route_id.to_string(),
                    shadowed_spelling: other.to_string(),
                });
            }
        }
        served.insert(name.to_string(), spelling.to_string());
    }
    for (route, own) in routes.iter_mut().zip(&claims) {
        let rewrite = |name: &str| -> String {
            let key = canonical_hostname(name);
            let route_spelling = own.iter().find(|(held, _)| *held == key).map(|(_, s)| s);
            if served.get(key.as_ref()) == route_spelling {
                key.into_owned()
            } else {
                name.to_string()
            }
        };
        let hostname = rewrite(&route.hostname);
        let mut aliases: Vec<String> = Vec::with_capacity(route.aliases.len());
        for alias in &route.aliases {
            let alias = rewrite(alias);
            if alias != hostname && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
        route.hostname = hostname;
        route.aliases = aliases;
    }
    collisions.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.shadowed_route_id.cmp(&b.shadowed_route_id))
    });
    collisions
}

/// Whether `route` answers to `name` for every path `path_prefix`
/// covers: it answers to `name` and its own prefix is `path_prefix` or
/// one above it, compared as [`Route::covers_path`] compares a request.
///
/// No other route can take one of those requests from it: a name is
/// held by one route at most (`ConfigStore::hostname_claimed_elsewhere`),
/// so at that name's level of the selection `route` is the only entry,
/// and a longer prefix it does not cover would be its own.
pub fn serves_all_of(route: &Route, name: &str, path_prefix: &str) -> bool {
    std::iter::once(route.hostname.as_str())
        .chain(route.hostname_aliases.iter().map(String::as_str))
        .any(|own| same_name(own, name))
        && route.covers_path(path_prefix)
}

/// Every index key whose routes [`select`] can reach for `host`: the
/// name itself, each wildcard pattern that covers it (none for an
/// address), and the catch-all, so a caller holding rows outside an
/// index reads only the ones that could serve `host` before it builds
/// one. Every key is in [`canonical_hostname`] form.
pub fn keys_reaching(host: &str) -> Vec<String> {
    let host = canonical_hostname(host);
    let mut keys = vec![host.to_string()];
    if !names_an_address(&host) {
        keys.extend(
            host.match_indices('.')
                .filter(|(at, _)| *at > 0)
                .map(|(at, _)| format!("*{}", &host[at..])),
        );
    }
    keys.push(CATCH_ALL_HOSTNAME.to_string());
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str, hostname: &str, path_prefix: &str) -> Route {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "hostname": hostname,
            "path_prefix": path_prefix,
            "certificate_id": null,
            "load_balancing": "round_robin",
            "waf_enabled": false,
            "waf_mode": "detection",
            "enabled": true,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }))
        .expect("test setup: a route with every defaulted field left out")
    }

    /// Whether `path` selects alike on `host` among `routes`, each held
    /// with its [`NormalisedPaths`] as the proxy's snapshot holds it.
    fn alike_among(routes: &[Route], host: &str, path: &str) -> bool {
        let entries: Vec<(Route, NormalisedPaths)> = routes
            .iter()
            .map(|route| (route.clone(), NormalisedPaths::of(route)))
            .collect();
        let index = HostIndex::new(entries.iter(), |entry| &entry.0);
        selects_alike_once_normalised(
            &index.exact,
            &index.wildcards,
            host,
            path,
            |entry| &entry.0,
            |entry| &entry.1,
        )
    }

    fn served<'a>(index: &'a HostIndex<&Route>, host: &str, path: &str) -> Option<&'a str> {
        index
            .select(host, path, |r| *r)
            .map(|route| route.id.as_str())
    }

    #[test]
    fn a_normalised_path_decodes_merges_and_resolves_dot_segments() {
        for (sent, read) in [
            ("/%61dmin", "/admin"),
            ("/%41dmin", "/Admin"),
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/x/../admin", "/admin"),
            ("/%2e%2e/admin", "/admin"),
            ("/x%2f..%2fadmin", "/admin"),
            ("/admin/./", "/admin/"),
            ("/admin/x/..", "/admin/"),
            ("/../../admin", "/admin"),
            ("/a%2", "/a%2"),
            ("/a%+1", "/a%+1"),
            ("/caf%C3%A9", "/café"),
        ] {
            assert_eq!(normalised_path(sent), read, "{sent}");
        }
        for unchanged in ["/", "/admin", "/admin/", "/.well-known/acme-challenge/x"] {
            assert!(
                matches!(normalised_path(unchanged), Cow::Borrowed(_)),
                "{unchanged}"
            );
        }
    }

    #[test]
    fn the_shortcut_of_normalised_path_answers_what_the_full_reading_does() {
        // Every origin-form path up to six characters over the alphabet
        // each step of the reading turns on, plus the two targets that
        // are not origin-form (`OPTIONS *`, and the empty path of a
        // CONNECT): the shortcut must never skip a path the full reading
        // changes, and either way the answer is the full reading.
        const ALPHABET: [char; 10] = ['/', '.', '%', ';', '\\', 'a', 'A', '2', 'e', 'F'];
        let mut paths: Vec<String> = vec![String::new(), "*".to_string()];
        let mut level: Vec<String> = vec!["/".to_string()];
        for _ in 1..6 {
            paths.extend(level.iter().cloned());
            level = level
                .iter()
                .flat_map(|path| ALPHABET.iter().map(move |c| format!("{path}{c}")))
                .collect();
        }
        paths.extend(level);
        assert!(paths.len() > 100_000, "the generator went blind");
        for path in &paths {
            let full = read_in_full(path);
            match normalised_path(path) {
                Cow::Borrowed(same) => assert_eq!(full, same, "{path:?} was skipped"),
                Cow::Owned(read) => {
                    assert_eq!(read, full, "{path:?}");
                    assert_ne!(read, *path, "{path:?} allocated to read as itself");
                }
            }
        }
    }

    #[test]
    fn a_path_two_services_may_read_apart_has_a_second_request_path() {
        for (sent, second) in [
            ("/public/../admin", "/admin"),
            ("/public/%2e%2e/admin/", "/admin/"),
            ("/%61dmin", "/admin"),
            ("/a%2Fb", "/a/b"),
            ("//admin", "/admin"),
            ("/x;v=1/admin", "/x/admin"),
            // Written again as a request path: a second decoding by the
            // service that receives it must not change it once more.
            ("/x/../a%3Fb%23c%20d%25e", "/a%3Fb%23c%20d%25e"),
            ("/./caf\u{e9}", "/caf%C3%A9"),
            ("/x/../%0a%7f", "/%0A%7F"),
        ] {
            assert_eq!(
                normalised_request_path(sent).as_deref(),
                Some(second),
                "{sent}"
            );
            assert_eq!(normalised_request_path(second), None, "{second}");
        }
        for same in [
            "/",
            "/a/b?c",
            "*",
            "",
            "/a%20b",
            "/caf%c3%a9",
            "/caf%C3%A9",
            "/caf\u{e9}",
            "/%2561dmin",
            "/%3f%23%22%7b%7D",
        ] {
            assert_eq!(normalised_request_path(same), None, "{same}");
        }
    }

    #[test]
    fn a_path_that_selects_another_route_once_normalised_is_told_apart() {
        let routes = [
            route("public", "app.example.com", "/"),
            route("admin", "app.example.com", "/admin"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        let alike = |path: &str| alike_among(&routes, "app.example.com", path);
        for steered in [
            "/%61dmin/x",
            "//admin",
            "/./admin",
            "/x/../admin",
            "/%2e%2e/admin",
        ] {
            assert_eq!(served(&index, "app.example.com", steered), Some("public"));
            assert!(!alike(steered), "{steered}");
        }
        // Normalisation that leaves the route alone is no ambiguity.
        for harmless in [
            "/admin",
            "/admin//x",
            "/admin/./x",
            "/files/My%20Doc",
            "/x/../y",
        ] {
            assert!(alike(harmless), "{harmless}");
        }
        // A path that leaves the protected route once normalised is one
        // too: a backend that does not normalise could serve it as
        // `/admin/...`.
        assert!(!alike("/admin/../public"));
    }

    #[test]
    fn a_normalised_path_reads_segment_parameters_and_backslashes() {
        for (sent, read) in [
            ("/a;x=1/b", "/a/b"),
            ("/admin;jsessionid=0", "/admin"),
            ("/;x/admin", "/admin"),
            ("/..;/admin", "/admin"),
            ("/x/..;x=1/admin", "/admin"),
            ("/a%3Bx=1/b", "/a/b"),
            ("/..%3b/admin", "/admin"),
            ("/x\\..\\admin", "/admin"),
            ("\\admin", "/admin"),
            ("/x%5C..%5Cadmin", "/admin"),
            ("/x%5c..%5cadmin", "/admin"),
            ("/admin\\", "/admin/"),
            // A parameter is dropped before the decoding, so an encoded
            // separator inside it cannot mint the segment it spells, as
            // a container that strips parameters first never sees it.
            ("/%61dmin;%2F..%2Fpublic", "/admin"),
            ("/admin;%2F..%2F..%2Fpublic/x", "/admin/x"),
        ] {
            assert_eq!(normalised_path(sent), read, "{sent}");
        }
    }

    #[test]
    fn a_path_steered_by_parameters_or_backslashes_is_told_apart() {
        let routes = [
            route("public", "app.example.com", "/"),
            route("admin", "app.example.com", "/admin"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        let alike = |path: &str| alike_among(&routes, "app.example.com", path);
        for steered in [
            "/;x=1/admin/x",
            "/..;/admin/x",
            "/..%3B/admin/x",
            "/x\\..\\admin/x",
            "/x%5C..%5Cadmin/x",
            "/%61dmin;%2F..%2Fpublic",
        ] {
            assert_eq!(served(&index, "app.example.com", steered), Some("public"));
            assert!(!alike(steered), "{steered}");
        }
        for harmless in ["/admin;x=1/y", "/public;jsessionid=0", "/files\\x"] {
            assert!(alike(harmless), "{harmless}");
        }
    }

    #[test]
    fn a_path_that_selects_another_path_rule_once_normalised_is_told_apart() {
        use crate::models::{PathMatchType, PathRule};
        let mut public = route("public", "app.example.com", "/");
        public.path_rules = vec![
            PathRule {
                path: "/admin".into(),
                return_status: Some(403),
                ..Default::default()
            },
            PathRule {
                path: "/health".into(),
                match_type: PathMatchType::Exact,
                return_status: Some(200),
                ..Default::default()
            },
            PathRule {
                path: "/caf%C3%A9".into(),
                rate_limit_rps: Some(1),
                ..Default::default()
            },
        ];
        let routes = [public];
        let alike = |path: &str| alike_among(&routes, "app.example.com", path);
        // One route either way, but a rule on one reading and none, or
        // another, on the other.
        for steered in [
            "/%61dmin",
            "//admin/x",
            "/x/../admin",
            "/..;/admin",
            "/x%5C..%5Cadmin",
            "/admin/../x",
            "/%68ealth",
            "/health;x",
            "/caf%c3%a9;x/../%61dmin",
        ] {
            assert!(!alike(steered), "{steered}");
        }
        // The hex digits of an encoded octet compare in any case on the
        // path as sent, as every backend decodes them alike.
        for harmless in [
            "/admin",
            "/admin//x",
            "/admin;x=1",
            "/x//y",
            "/health",
            "/caf%C3%A9/menu",
            "/caf%c3%a9",
            "/caf%C3%a9/menu",
        ] {
            assert!(alike(harmless), "{harmless}");
        }
    }

    #[test]
    fn a_route_that_ignores_case_is_selected_in_any_case_on_both_readings() {
        use crate::models::PathRule;
        let mut public = route("public", "app.example.com", "/");
        public.path_rules = vec![PathRule {
            path: "/internal".into(),
            return_status: Some(403),
            ..Default::default()
        }];
        let admin = route("admin", "app.example.com", "/admin");
        let alike_on = |routes: &[Route], path: &str| alike_among(routes, "app.example.com", path);
        let sensitive = [public.clone(), admin.clone()];
        let index = HostIndex::new(sensitive.iter(), |r| *r);
        assert_eq!(
            served(&index, "app.example.com", "/ADMIN/x"),
            Some("public")
        );
        assert_eq!(
            sensitive[0].matching_path_rule("/INTERNAL").map(|(i, _)| i),
            None
        );

        let insensitive = [public, admin].map(|mut route| {
            route.case_insensitive_paths = true;
            route
        });
        let index = HostIndex::new(insensitive.iter(), |r| *r);
        for path in ["/ADMIN/x", "/Admin", "/aDmIn/x"] {
            assert_eq!(
                served(&index, "app.example.com", path),
                Some("admin"),
                "{path}"
            );
        }
        assert_eq!(served(&index, "app.example.com", "/ADM"), Some("public"));
        assert_eq!(
            insensitive[0]
                .matching_path_rule("/INTERNAL")
                .map(|(i, _)| i),
            Some(0)
        );
        // Folded on the normalised reading too: these agree...
        for path in ["/ADMIN//x", "/Admin;x=1/y", "/INTERNAL//x"] {
            assert!(alike_on(&insensitive, path), "{path}");
        }
        // ...and these still select another route or rule once read.
        for path in ["/%41DMIN/x", "/x/../ADMIN", "/%49NTERNAL"] {
            assert!(!alike_on(&insensitive, path), "{path}");
        }
    }

    #[test]
    fn a_prefix_stored_encoded_matches_the_decoded_request() {
        let routes = [
            route("public", "app.example.com", "/"),
            route("cafe", "app.example.com", "/caf%C3%A9"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        let alike = |path: &str| alike_among(&routes, "app.example.com", path);
        // Its octets spelled in either hex case select it, as sent and
        // once decoded alike.
        for path in ["/caf%C3%A9/menu", "/caf%c3%a9/menu", "/caf%c3%A9"] {
            assert_eq!(
                served(&index, "app.example.com", path),
                Some("cafe"),
                "{path}"
            );
            assert!(alike(path), "{path}");
        }
        // Folding the hex digits folds nothing else: the letters of the
        // prefix stay significant, and a decoded spelling still differs
        // as sent.
        assert_eq!(
            served(&index, "app.example.com", "/CAF%c3%a9"),
            Some("public")
        );
        assert!(!alike("/caf%25C3%25A9/x/../../caf%c3%a9"));
        assert!(!alike("/%63af%c3%a9"));
    }

    #[test]
    fn a_host_no_route_serves_is_alike_both_ways() {
        let routes = [route("admin", "app.example.com", "/admin")];
        let alike = |path: &str| alike_among(&routes, "app.example.com", path);
        assert!(alike("/x/%2e%2e/other"));
        // No route as sent, the protected one once normalised.
        assert!(!alike("/x/../admin"));
    }

    #[test]
    fn an_exact_name_wins_over_a_wildcard_and_a_wildcard_over_the_catch_all() {
        let routes = [
            route("catch", CATCH_ALL_HOSTNAME, "/"),
            route("wild", "*.example.com", "/"),
            route("exact", "app.example.com", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(served(&index, "app.example.com", "/"), Some("exact"));
        assert_eq!(served(&index, "other.example.com", "/"), Some("wild"));
        assert_eq!(served(&index, "a.b.example.com", "/"), Some("wild"));
        assert_eq!(served(&index, "example.com", "/"), Some("catch"));
        assert_eq!(served(&index, "unrelated.org", "/x"), Some("catch"));
    }

    #[test]
    fn a_level_whose_prefixes_miss_the_path_falls_through_to_the_next() {
        let routes = [
            route("catch", CATCH_ALL_HOSTNAME, "/"),
            route("exact-api", "app.example.com", "/api"),
            route("wild-admin", "*.example.com", "/admin"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(
            served(&index, "app.example.com", "/api/v1"),
            Some("exact-api")
        );
        assert_eq!(
            served(&index, "app.example.com", "/admin"),
            Some("wild-admin")
        );
        assert_eq!(served(&index, "app.example.com", "/"), Some("catch"));
    }

    #[test]
    fn the_longest_prefix_wins_within_a_level() {
        let routes = [
            route("root", "*.example.com", "/"),
            route("api", "*.example.com", "/api"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(served(&index, "a.example.com", "/api/x"), Some("api"));
        assert_eq!(served(&index, "a.example.com", "/other"), Some("root"));
    }

    #[test]
    fn the_narrowest_wildcard_wins_whatever_the_insertion_order() {
        let wide = route("wide", "*.example.com", "/");
        let narrow = route("narrow", "*.b.example.com", "/");
        for routes in [[wide.clone(), narrow.clone()], [narrow, wide]] {
            let index = HostIndex::new(routes.iter(), |r| *r);
            assert_eq!(served(&index, "a.b.example.com", "/"), Some("narrow"));
            assert_eq!(served(&index, "a.c.example.com", "/"), Some("wide"));
        }
    }

    #[test]
    fn an_alias_is_a_name_and_a_disabled_route_serves_nothing() {
        let mut aliased = route("aliased", "app.example.com", "/");
        aliased.hostname_aliases = vec!["www.example.com".to_string()];
        let mut off = route("off", "off.example.com", "/");
        off.enabled = false;
        let routes = [aliased, off];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(served(&index, "www.example.com", "/"), Some("aliased"));
        assert_eq!(served(&index, "off.example.com", "/"), None);
    }

    #[test]
    fn a_wildcard_covers_a_subdomain_and_never_its_own_parent() {
        assert!(wildcard_covers("*.example.com", "a.example.com"));
        assert!(wildcard_covers("*.example.com", "a.b.example.com"));
        assert!(!wildcard_covers("*.example.com", "example.com"));
        assert!(!wildcard_covers("*.example.com", ".example.com"));
        assert!(!wildcard_covers("example.com", "a.example.com"));
    }

    /// A wildcard stored before the save refused it still never takes a
    /// request naming an address, in any spelling a client sends.
    #[test]
    fn a_wildcard_never_covers_an_address() {
        for (pattern, host) in [
            ("*.0.2.10", "192.0.2.10"),
            ("*.2.10", "192.0.2.10"),
            ("*.0.2.10", "010.0.2.10"),
            ("*.0.2.10", "0xc0.0.2.10"),
            ("*.0.2.10", "192.0.2.10."),
        ] {
            assert!(!wildcard_covers(pattern, host), "{pattern} {host}");
        }
        let routes = [
            route("wild", "*.0.2.10", "/"),
            route("catch", CATCH_ALL_HOSTNAME, "/"),
            route("dns-wild", "*.example.com", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(served(&index, "192.0.2.10", "/"), Some("catch"));
        assert_eq!(served(&index, "[2001:db8::1]", "/"), Some("catch"));
        assert_eq!(served(&index, "a.example.com", "/"), Some("dns-wild"));
        assert!(alike_among(&routes, "192.0.2.10", "/%61"));
    }

    #[test]
    fn an_address_is_stored_only_as_a_browser_sends_it_and_never_under_a_wildcard() {
        for shape in [ROUTE_HOSTNAME_SHAPE, ROUTE_ALIAS_SHAPE] {
            for accepted in ["192.0.2.10", "0.0.0.0", "app.0x.example", "v10.example"] {
                assert!(
                    validate_hostname_syntax(accepted, shape).is_ok(),
                    "{accepted}"
                );
            }
            for refused in [
                "010.0.0.1",
                "192.0.2.010",
                "0xc0.0.2.10",
                "0XC0.0.2.10",
                "3221225994",
                "192.0.10",
                "1.2.3.256",
                "1.2.3.4.5",
                "example.123",
                "example.0x1f",
                "*.0.2.10",
                "*.10",
                "*.2.0xa",
            ] {
                let refusal = validate_hostname_syntax(refused, shape).expect_err(refused);
                assert!(refusal.starts_with("hostname "), "{refused}: {refusal}");
            }
        }
    }

    #[test]
    fn the_keys_reaching_a_host_are_exactly_those_the_selection_can_pick() {
        // Held to `select` itself: a lone route under each key is picked
        // for the host exactly when the key is among those listed.
        let keys = [
            "a.b.example.com",
            "b.example.com",
            "*.b.example.com",
            "*.example.com",
            "*.com",
            "*.a.b.example.com",
            "*.other.com",
            "example.com",
            CATCH_ALL_HOSTNAME,
        ];
        let keys = [
            keys.as_slice(),
            &["192.0.2.10", "*.0.2.10", "*.2.10", "[2001:db8::1]"],
        ]
        .concat();
        for host in [
            "a.b.example.com",
            "b.example.com",
            "example.com",
            "x.other.com",
            "192.0.2.10",
            "[2001:db8::1]",
        ] {
            let reaching = keys_reaching(host);
            for key in keys.iter().copied() {
                let lone = [route("lone", key, "/")];
                let index = HostIndex::new(lone.iter(), |r| *r);
                assert_eq!(
                    served(&index, host, "/").is_some(),
                    reaching.iter().any(|reached| reached == key),
                    "{host} under {key}: {reaching:?}"
                );
            }
        }
    }

    #[test]
    fn a_name_is_selected_whatever_its_case_and_root_dot() {
        let routes = [
            route("catch", CATCH_ALL_HOSTNAME, "/"),
            route("wild", "*.Example.com", "/"),
            route("exact", "app.example.com", "/"),
            route("stored-mixed", "Shop.Example.COM.", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        for host in ["app.example.com", "App.Example.COM", "app.example.com."] {
            assert_eq!(served(&index, host, "/"), Some("exact"), "{host}");
        }
        for host in ["other.example.com", "Other.EXAMPLE.com."] {
            assert_eq!(served(&index, host, "/"), Some("wild"), "{host}");
        }
        assert_eq!(
            served(&index, "shop.example.com", "/"),
            Some("stored-mixed")
        );
        assert_eq!(served(&index, "Example.COM.", "/"), Some("catch"));
    }

    #[test]
    fn a_twin_spelling_never_takes_a_path_from_the_route_spelled_canonically() {
        let routes = [
            route("canonical", "app.example.com", "/"),
            route("twin", "App.Example.com", "/api"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        for host in ["app.example.com", "APP.example.com", "App.Example.com"] {
            for path in ["/", "/api", "/api/v1"] {
                assert_eq!(
                    served(&index, host, path),
                    Some("canonical"),
                    "{host}{path}"
                );
            }
        }
    }

    #[test]
    fn the_canonical_form_folds_ascii_case_and_one_root_dot_only() {
        for (name, canonical) in [
            ("app.example.com", "app.example.com"),
            ("App.Example.COM", "app.example.com"),
            ("app.example.com.", "app.example.com"),
            ("*.Example.com.", "*.example.com"),
            ("app.example.com..", "app.example.com."),
            ("_", "_"),
            (".", ""),
            ("[2001:DB8::1]", "[2001:db8::1]"),
            ("Bücher.example", "bücher.example"),
        ] {
            assert_eq!(canonical_hostname(name), canonical, "{name}");
        }
        assert!(matches!(
            canonical_hostname("app.example.com"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            canonical_hostname("app.example.com."),
            Cow::Borrowed(_)
        ));
        assert!(same_name("App.Example.com.", "app.example.COM"));
        assert!(!same_name("app.example.com", "app.example.org"));
        assert!(wildcard_covers("*.Example.com", "A.EXAMPLE.com."));
        assert_eq!(keys_reaching("A.Example.com.")[0], "a.example.com");
    }

    #[test]
    fn an_ipv6_literal_is_one_name_under_every_spelling_of_its_address() {
        for (name, canonical) in [
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("[2001:DB8::1]", "[2001:db8::1]"),
            ("[2001:db8:0:0::1]", "[2001:db8::1]"),
            ("[2001:0db8:0000:0000:0000:0000:0000:0001]", "[2001:db8::1]"),
            ("[2001:DB8::0001]", "[2001:db8::1]"),
            ("[2001:db8::1].", "[2001:db8::1]"),
            ("[2001:db8:0:0:1:0:0:1]", "[2001:db8::1:0:0:1]"),
            ("[0:0:0:0:0:0:0:1]", "[::1]"),
            ("[::]", "[::]"),
        ] {
            assert_eq!(canonical_hostname(name), canonical, "{name}");
            assert!(same_name(name, canonical), "{name}");
        }
        assert!(matches!(
            canonical_hostname("[2001:db8::1]"),
            Cow::Borrowed(_)
        ));
        assert!(!same_name("[2001:db8::1]", "[2001:db8::2]"));
    }

    /// An IPv4-mapped literal is reduced among its own spellings, never
    /// folded onto the dotted IPv4 name: a client writing it sends it, and
    /// a route on `192.0.2.10` is another name.
    #[test]
    fn an_ipv4_mapped_literal_stays_an_ipv6_name() {
        let canonical = canonical_hostname("[::ffff:192.0.2.10]").into_owned();
        assert_eq!(canonical_hostname("[::FFFF:C000:20A]"), canonical);
        assert!(canonical.starts_with('[') && canonical.ends_with(']'));
        assert!(!same_name("[::ffff:192.0.2.10]", "192.0.2.10"));
    }

    /// A bracketed text that is not an address is lowercased only, as
    /// before, and a route cannot be stored under it.
    #[test]
    fn a_zone_id_or_a_bracketed_non_address_is_only_lowercased_and_refused() {
        for name in ["[fe80::1%25eth0]", "[fe80::1%eth0]", "[not-an-address]"] {
            assert_eq!(canonical_hostname(name), name, "{name}");
            assert!(
                validate_hostname_syntax(&canonical_hostname(name), ROUTE_HOSTNAME_SHAPE).is_err(),
                "{name}"
            );
        }
        assert_eq!(canonical_hostname("[FE80::1%25ETH0]"), "[fe80::1%25eth0]");
    }

    #[test]
    fn a_request_naming_an_ipv6_route_under_another_spelling_is_served_by_it() {
        let routes = [
            route("v6", "[2001:DB8:0:0::0001]", "/"),
            route("other", "app.example.com", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert!(index.collisions.is_empty());
        for host in ["[2001:db8::1]", "[2001:DB8::1]", "[2001:db8:0::1]"] {
            assert_eq!(served(&index, host, "/x"), Some("v6"), "{host}");
        }
        assert_eq!(served(&index, "[2001:db8::2]", "/x"), None);
    }

    #[test]
    fn two_routes_on_spellings_of_one_ipv6_address_collide_as_dns_spellings_do() {
        let routes = [
            route("a", "[2001:DB8::1]", "/"),
            route("b", "[2001:db8::1]", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        assert_eq!(served(&index, "[2001:db8::1]", "/"), Some("b"));
        assert_eq!(
            index.collisions,
            vec![NameCollision {
                name: "[2001:db8::1]".to_string(),
                served_route_id: "b".to_string(),
                shadowed_route_id: "a".to_string(),
                shadowed_spelling: "[2001:DB8::1]".to_string(),
            }]
        );
    }

    #[test]
    fn a_primary_hostname_takes_every_shape_the_selection_serves_and_nothing_else() {
        for accepted in [
            "app.example.com",
            "localhost",
            "a",
            "*.example.com",
            CATCH_ALL_HOSTNAME,
            "192.0.2.10",
            "[2001:db8::1]",
            "xn--bcher-kva.example",
        ] {
            assert_eq!(
                validate_hostname_syntax(accepted, ROUTE_HOSTNAME_SHAPE).as_deref(),
                Ok(accepted),
                "{accepted}"
            );
        }
        for refused in [
            "",
            "https://app.example.com",
            "app.example.com/path",
            "app.example.com:8443",
            "user@app.example.com",
            "app example.com",
            "app.example.com.",
            ".example.com",
            "a..example.com",
            "-app.example.com",
            "app_1.example.com",
            "*",
            "a.*.example.com",
            "[not-an-address]",
            "2001:db8::1",
            "Bücher.example",
        ] {
            let refusal =
                validate_hostname_syntax(refused, ROUTE_HOSTNAME_SHAPE).expect_err(refused);
            assert!(refusal.starts_with("hostname "), "{refused}: {refusal}");
        }
        // The two forms only a primary takes are explicit flags.
        let alias = HostnameShape {
            allow_catch_all: false,
            allow_ipv6_literal: false,
            ..ROUTE_HOSTNAME_SHAPE
        };
        assert!(validate_hostname_syntax(CATCH_ALL_HOSTNAME, alias).is_err());
        assert!(validate_hostname_syntax("[2001:db8::1]", alias).is_err());
    }

    #[test]
    fn a_twin_spelling_is_reported_and_the_canonical_route_keeps_the_name() {
        let mut canonical = route("canonical", "app.example.com", "/");
        canonical.hostname_aliases = vec!["App.Example.com".to_string()];
        let routes = [
            route("twin-b", "APP.example.com", "/"),
            canonical,
            route("twin-a", "App.Example.com.", "/api"),
            route("both-1", "B.example.com", "/"),
            route("both-0", "b.EXAMPLE.com", "/"),
        ];
        let index = HostIndex::new(routes.iter(), |r| *r);
        let reported: Vec<(&str, &str, &str, &str)> = index
            .collisions
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.served_route_id.as_str(),
                    c.shadowed_route_id.as_str(),
                    c.shadowed_spelling.as_str(),
                )
            })
            .collect();
        assert_eq!(
            reported,
            vec![
                ("app.example.com", "canonical", "twin-a", "App.Example.com."),
                ("app.example.com", "canonical", "twin-b", "APP.example.com"),
                ("b.example.com", "both-0", "both-1", "B.example.com"),
            ]
        );
        assert_eq!(served(&index, "b.example.com", "/"), Some("both-0"));
    }

    #[test]
    fn a_route_set_is_rewritten_canonical_but_for_the_twin_it_would_duplicate() {
        let names = |id: &str, hostname: &str, aliases: &[&str]| RouteNames {
            route_id: id.to_string(),
            hostname: hostname.to_string(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
        };
        let mut routes = [
            names("r-twin", "App.Example.com", &["Free.Example.com."]),
            names("r-canonical", "app.example.com", &[]),
            names(
                "r-mixed",
                "Shop.Example.com.",
                &["shop.example.com", "WWW.Shop.example.com"],
            ),
        ];
        let collisions = canonicalise_route_names(&mut routes);
        assert_eq!(
            routes,
            [
                names("r-twin", "App.Example.com", &["free.example.com"]),
                names("r-canonical", "app.example.com", &[]),
                names("r-mixed", "shop.example.com", &["www.shop.example.com"]),
            ]
        );
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].shadowed_route_id, "r-twin");
        assert_eq!(collisions[0].served_route_id, "r-canonical");

        // Rewritten, the set indexes with no collision left but the twin.
        let mut again = routes.clone();
        assert_eq!(canonicalise_route_names(&mut again), collisions);
        assert_eq!(again, routes);
    }

    #[test]
    fn a_route_serves_all_of_a_name_from_its_own_prefix_down() {
        let mut aliased = route("r", "app.example.com", "/api");
        aliased.hostname_aliases = vec!["www.example.com".to_string()];
        assert!(serves_all_of(&aliased, "www.example.com", "/api"));
        assert!(serves_all_of(&aliased, "app.example.com", "/api/v1"));
        assert!(!serves_all_of(&aliased, "app.example.com", "/"));
        assert!(!serves_all_of(&aliased, "other.example.com", "/api"));
        assert!(!serves_all_of(&aliased, "app.example.com", "/API/v1"));
        aliased.case_insensitive_paths = true;
        assert!(serves_all_of(&aliased, "app.example.com", "/API/v1"));
    }
}
