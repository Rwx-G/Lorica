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

//! One definition of what an operator-supplied address entry is, and
//! the pure CIDR policy built on it.
//!
//! Everything that reads an address list in this workspace answers to
//! [`parse_cidr`]: the TCP pre-filter, the capture-rule and
//! automation-token validators, the management API, the automation
//! listener. Three separate answers to "is this a CIDR" used to exist,
//! and the distance between them is how a list could be refused at one
//! door and silently dropped at the next (backlog #88).
//!
//! # One parser, two dispositions
//!
//! Agreeing on what a BAD entry is does not mean agreeing on what to do
//! about one, and the two stances here are deliberate:
//!
//! - A validator ([`validate_cidr`], [`validate_cidr_list`]) REFUSES
//!   the write. It runs at a boundary where an operator is waiting for
//!   an answer, so a typo comes back as an error instead of becoming a
//!   policy nobody asked for.
//! - The runtime ([`ConnectionFilterPolicy::from_cidrs`]) SKIPS the
//!   entry with a warning and keeps the rest. It runs on a
//!   configuration that is already stored, where failing closed on a
//!   typo would refuse every connection to the node: a silent widening
//!   is a bug, a self-inflicted outage is worse. It is defence in depth
//!   behind the validators, not where the rule is enforced.
//!
//! [`ConnectionFilterPolicy`] is the rule, not the runtime. The
//! `ArcSwap`, the per-IP connection counters and the pingora
//! `ConnectionFilter` implementation stay in the binary that owns the
//! accept loop.

use std::net::IpAddr;

use ipnet::IpNet;
use tracing::warn;

use crate::models::ProxyProtocolMode;

/// Parse one address entry into a network.
///
/// Accepts a CIDR (`10.0.0.0/8`, `2001:db8::/32`) and a bare address,
/// which is promoted to its single-host network: `203.0.113.7` means
/// `203.0.113.7/32`. Surrounding whitespace is ignored. An entry that
/// is empty after trimming is not an address and is refused here; the
/// list-level helpers decide whether a blank is worth refusing a whole
/// write over.
///
/// # Errors
///
/// Returns the operator-facing reason, quoting the entry as supplied.
///
/// ```rust
/// use lorica_config::connection_filter::parse_cidr;
///
/// assert!(parse_cidr(" 10.0.0.0/8 ").is_ok());
/// assert!(parse_cidr("203.0.113.7").is_ok());
/// assert!(parse_cidr("10.0.0.0/33").is_err());
/// ```
pub fn parse_cidr(entry: &str) -> std::result::Result<IpNet, String> {
    let trimmed: &str = entry.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    trimmed
        .parse::<IpAddr>()
        .map(IpNet::from)
        .map_err(|_| format!("`{entry}` is not a valid IP or CIDR"))
}

/// Resolve the client address represented by `X-Forwarded-For`.
///
/// The TCP peer must belong to `trusted`. Each field line is walked from
/// right to left; the first untrusted address is the effective client.
/// Invalid entries stop the walk at the last valid trusted hop, or at the
/// peer when no valid forwarded entry has been reached.
///
/// Returns `(effective_ip, from_forwarded_for)`.
pub fn resolve_forwarded_client_ip(
    peer: IpAddr,
    trusted: &[IpNet],
    field_lines: &[&[u8]],
) -> (IpAddr, bool) {
    let peer = peer.to_canonical();
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(&ip.to_canonical()));
    if !is_trusted(&peer) {
        return (peer, false);
    }

    let mut entries = Vec::new();
    for line in field_lines.iter().rev() {
        entries.extend(
            line.rsplit(|byte| *byte == b',')
                .map(|entry| entry.trim_ascii()),
        );
    }
    let mut client = peer;
    let mut from_forwarded_for = false;
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        let Some(ip) = parse_forwarded_entry(entry) else {
            break;
        };
        client = ip;
        from_forwarded_for = true;
        if !is_trusted(&ip) {
            break;
        }
    }
    (client, from_forwarded_for)
}

/// Resolve `X-Forwarded-For` using persisted trusted-proxy strings.
///
/// Invalid entries are ignored, matching the existing trusted-proxy
/// settings validation and data-plane behavior.
pub fn resolve_forwarded_client_ip_strings(
    peer: IpAddr,
    trusted_proxies: &[String],
    field_lines: &[&[u8]],
) -> (IpAddr, bool) {
    let trusted: Vec<IpNet> = trusted_proxies
        .iter()
        .filter_map(|entry| parse_cidr(entry).ok())
        .collect();
    resolve_forwarded_client_ip(peer, &trusted, field_lines)
}

fn parse_forwarded_entry(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?;
    entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<std::net::SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// Refuse one entry [`parse_cidr`] cannot read, naming the setting it
/// came from.
///
/// # Errors
///
/// Returns the operator-facing reason.
pub fn validate_cidr(entry: &str, field: &str) -> std::result::Result<(), String> {
    // The per-entry reason plus the field, as one sentence: an operator
    // fixes a list, not a parser.
    parse_cidr(entry)
        .map(|_| ())
        .map_err(|_| format!("`{entry}` is not a valid IP or CIDR in {field}"))
}

/// Refuse the first entry of a list [`parse_cidr`] cannot read.
///
/// Entries that are empty after trimming are skipped rather than
/// refused: they come from a textarea that ended on a newline, they
/// carry no policy, and the runtime drops them too. A blank can neither
/// widen nor narrow anything, so refusing a whole settings write over
/// one is friction with no security to show for it.
///
/// # Errors
///
/// Returns the operator-facing reason for the first bad entry.
pub fn validate_cidr_list(entries: &[String], field: &str) -> std::result::Result<(), String> {
    for entry in entries {
        if entry.trim().is_empty() {
            continue;
        }
        validate_cidr(entry, field)?;
    }
    Ok(())
}

/// Refuse a PROXY protocol configuration (Story 12.8) that cannot be
/// what the operator meant.
///
/// - Every entry of the trust list parses, as [`validate_cidr_list`]
///   says.
/// - No entry is a `/0`, of either family: trusting every address to
///   name its own client is the same as having no trust check, and it
///   would let anyone defeat every IP allowlist the node has.
/// - A listener mode other than off needs at least one trusted entry:
///   with none, no peer could ever send a header, and `required` would
///   mean nothing.
///
/// Import and the management API both call it, on the whole settings
/// document they are about to store.
///
/// # Errors
///
/// Returns the operator-facing reason, naming the settings involved.
///
/// ```rust
/// use lorica_config::connection_filter::validate_proxy_protocol;
/// use lorica_config::models::ProxyProtocolMode::{Off, Required};
///
/// let lb = vec!["10.0.0.0/24".to_string()];
/// assert!(validate_proxy_protocol(Off, Off, &[]).is_ok());
/// assert!(validate_proxy_protocol(Off, Required, &lb).is_ok());
/// assert!(validate_proxy_protocol(Off, Required, &[]).is_err());
/// assert!(validate_proxy_protocol(Off, Off, &["::/0".to_string()]).is_err());
/// ```
pub fn validate_proxy_protocol(
    http: ProxyProtocolMode,
    https: ProxyProtocolMode,
    trusted_cidrs: &[String],
) -> std::result::Result<(), String> {
    const FIELD: &str = "proxy_protocol_trusted_cidrs";
    validate_cidr_list(trusted_cidrs, FIELD)?;
    let mut trusted_entries: usize = 0;
    for entry in trusted_cidrs {
        if entry.trim().is_empty() {
            continue;
        }
        trusted_entries += 1;
        if parse_cidr(entry).is_ok_and(|net| net.prefix_len() == 0) {
            return Err(format!(
                "`{entry}` in {FIELD} trusts every address to name its own client; \
                 list the load balancers that send the header"
            ));
        }
    }
    if trusted_entries == 0 {
        for (field, mode) in [
            ("proxy_protocol_http", http),
            ("proxy_protocol_https", https),
        ] {
            if mode != ProxyProtocolMode::Off {
                return Err(format!(
                    "{field} is {} but {FIELD} is empty: no peer could send a PROXY header; \
                     list the load balancers first, or set {field} to off",
                    mode.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// Parsed CIDR policy: a deny list and an allow list, evaluated by
/// [`accepts`](ConnectionFilterPolicy::accepts).
#[derive(Debug, Default, Clone)]
pub struct ConnectionFilterPolicy {
    /// CIDR ranges always rejected. Evaluated first, so a deny entry
    /// always wins.
    pub deny: Vec<IpNet>,
    /// CIDR ranges allowed when non-empty. When empty, the policy is
    /// default-allow: only `deny` can reject. When non-empty, it is
    /// default-deny: an address is accepted only if it matches at least
    /// one entry here and none in `deny`.
    pub allow: Vec<IpNet>,
}

impl ConnectionFilterPolicy {
    /// Parse two address lists, skipping malformed entries with a
    /// warning.
    ///
    /// Skipping is the runtime disposition the module doc describes. A
    /// stored list only reaches this function after a validator
    /// accepted it, so a skip here means the store predates that
    /// validator; the WARN is what points at it.
    pub fn from_cidrs(allow: &[String], deny: &[String]) -> Self {
        Self {
            allow: parse_skipping(allow, "connection_allow_cidrs"),
            deny: parse_skipping(deny, "connection_deny_cidrs"),
        }
    }

    /// Build a policy from already-parsed networks, for the callers
    /// that refused their bad entries instead of skipping them.
    pub fn from_nets(allow: Vec<IpNet>, deny: Vec<IpNet>) -> Self {
        Self { deny, allow }
    }

    /// Whether the given address is accepted under this policy.
    #[inline]
    pub fn accepts(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|net| net.contains(&ip))
    }

    /// `true` when the policy decides nothing (both lists empty), so a
    /// caller can skip evaluating it when the feature is unused.
    #[inline]
    pub fn is_noop(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }
}

fn parse_skipping(entries: &[String], field: &str) -> Vec<IpNet> {
    entries
        .iter()
        .filter_map(|entry| match parse_cidr(entry) {
            Ok(net) => Some(net),
            // A blank is whitespace, not a rule somebody lost.
            Err(_) if entry.trim().is_empty() => None,
            Err(reason) => {
                warn!(field, %reason, "ignoring invalid CIDR entry");
                None
            }
        })
        .collect()
}

/// Strings every door in the crate must read the same way. `true`
/// means "a CIDR or an address", `false` means "an entry a validator
/// refuses and the runtime drops".
///
/// Lives outside the test module so the other validators built on this
/// parser (capture rules, automation tokens, global settings) assert
/// against the SAME corpus instead of each keeping a shorter list of
/// strings it happens to think about.
#[cfg(test)]
pub(crate) const CIDR_CORPUS: &[(&str, bool)] = &[
    ("10.0.0.0/8", true),
    ("10.0.0.0/32", true),
    ("0.0.0.0/0", true),
    ("203.0.113.7", true),
    ("  203.0.113.7  ", true),
    ("2001:db8::/32", true),
    ("::1", true),
    ("::/0", true),
    ("10.0.0.1/8", true),
    ("10.0.0.0/33", false),
    ("2001:db8::/129", false),
    ("10.0.0.256", false),
    ("10.0.0.0/", false),
    ("10.0.0.0/-1", false),
    ("10.0.0.0/8/8", false),
    ("bogus", false),
    ("", false),
    ("   ", false),
    ("10.0.0.0 /8", false),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::CIDR_CORPUS as CORPUS;

    #[test]
    fn forwarded_client_requires_a_trusted_peer() {
        let peer = "198.51.100.9".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string()];
        let line = b"203.0.113.7";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "198.51.100.9".parse::<IpAddr>().unwrap());
        assert!(!via);
    }

    #[test]
    fn forwarded_client_uses_the_rightmost_untrusted_entry() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()];
        let line = b"203.0.113.7, 10.0.0.9";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_supports_ipv6_peer_and_entries() {
        let peer = "2001:db8::1".parse().unwrap();
        let trusted = vec!["2001:db8::/64".to_string()];
        let line = b"2001:db8:1::7";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "2001:db8:1::7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_supports_ipv6_port_entries() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string()];
        let line = b"[2001:db8::7]:4711";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "2001:db8::7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_uses_rightmost_untrusted_entry_in_a_mixed_chain() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()];
        let line = b"203.0.113.2, 10.0.0.5, 203.0.113.1";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "203.0.113.1".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_traverses_trusted_middle_entries_then_stops_left() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string(), "192.168.0.0/16".to_string()];
        let line = b"203.0.113.2, 192.168.1.20, 192.168.1.30";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "203.0.113.2".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_falls_back_to_peer_without_header() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string()];
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[]);
        assert_eq!(ip, peer);
        assert!(!via);
    }

    #[test]
    fn forwarded_client_all_trusted_hops_end_at_leftmost_entry() {
        let peer = "10.0.0.2".parse().unwrap();
        let trusted = vec!["10.0.0.0/8".to_string()];
        let line = b"10.0.0.9, 10.0.0.5";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "10.0.0.9".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_entries_may_have_ports() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string()];
        for (line, expected) in [
            ("203.0.113.7:4711", "203.0.113.7"),
            ("[2001:db8::7]:4711", "2001:db8::7"),
        ] {
            let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_bytes()]);
            assert_eq!(ip, expected.parse::<IpAddr>().unwrap());
            assert!(via);
        }
    }

    #[test]
    fn forwarded_client_ipv4_mapped_entries_are_canonicalized() {
        let peer = "::ffff:127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.0/8".to_string()];
        let line = b"203.0.113.7, ::ffff:127.0.0.2";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_multiple_field_lines_are_read_right_to_left() {
        let peer = "10.0.0.2".parse().unwrap();
        let trusted = vec!["10.0.0.0/8".to_string()];
        let left = b"192.0.2.66";
        let right = b"203.0.113.7";
        let (ip, via) = resolve_forwarded_client_ip_strings(
            peer,
            &trusted,
            &[left.as_slice(), right.as_slice()],
        );
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_non_text_entry_only_spoils_its_own_side() {
        let peer = "10.0.0.2".parse().unwrap();
        let trusted = vec!["10.0.0.0/8".to_string()];
        let line = b"\xff, 203.0.113.7";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_invalid_entry_stops_at_previous_trusted_hop() {
        let peer = "10.0.0.2".parse().unwrap();
        let trusted = vec!["10.0.0.0/8".to_string()];
        let line = b"203.0.113.7, unknown, 10.0.0.5";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert!(via);
    }

    #[test]
    fn forwarded_client_invalid_entry_stops_the_walk() {
        let peer = "127.0.0.1".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string()];
        let line = b"203.0.113.7, unknown";
        let (ip, via) = resolve_forwarded_client_ip_strings(peer, &trusted, &[line.as_slice()]);
        assert_eq!(ip, peer);
        assert!(!via);
    }

    #[test]
    fn parser_corpus() {
        for (entry, valid) in CORPUS {
            assert_eq!(
                parse_cidr(entry).is_ok(),
                *valid,
                "parse_cidr disagrees on {entry:?}"
            );
        }
    }

    #[test]
    fn validate_cidr_names_the_field() {
        let err: String = validate_cidr("10.0.0.0/33", "connection_allow_cidrs")
            .expect_err("a /33 is not a v4 network");
        assert!(err.contains("connection_allow_cidrs"), "{err}");
        assert!(err.contains("10.0.0.0/33"), "{err}");
    }

    #[test]
    fn validate_cidr_list_tolerates_blanks_and_refuses_the_rest() {
        let entries: Vec<String> = vec![String::new(), "  ".to_string(), "10.0.0.0/8".to_string()];
        assert!(validate_cidr_list(&entries, "waf_whitelist_ips").is_ok());

        let bad: Vec<String> = vec!["10.0.0.0/8".to_string(), "10.0.0.0/33".to_string()];
        assert!(validate_cidr_list(&bad, "waf_whitelist_ips").is_err());
    }

    #[test]
    fn empty_policy_is_noop() {
        let p = ConnectionFilterPolicy::from_cidrs(&[], &[]);
        assert!(p.is_noop());
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    }

    #[test]
    fn deny_only_default_allow() {
        let p = ConnectionFilterPolicy::from_cidrs(
            &[],
            &["10.0.0.0/8".to_string(), "203.0.113.7".to_string()],
        );
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))));
    }

    #[test]
    fn allow_nonempty_is_default_deny() {
        let p = ConnectionFilterPolicy::from_cidrs(&["192.168.0.0/16".to_string()], &[]);
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    }

    #[test]
    fn deny_wins_over_allow() {
        let p = ConnectionFilterPolicy::from_cidrs(
            &["10.0.0.0/8".to_string()],
            &["10.0.0.5".to_string()],
        );
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn ipv6_cidrs() {
        let p = ConnectionFilterPolicy::from_cidrs(&[], &["2001:db8::/32".to_string()]);
        let inside: IpAddr = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("literal v6"));
        let outside: IpAddr = IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().expect("literal v6"));
        assert!(!p.accepts(inside));
        assert!(p.accepts(outside));
    }

    #[test]
    fn bare_ip_is_promoted_to_a_single_host_net() {
        let p = ConnectionFilterPolicy::from_cidrs(&["203.0.113.7".to_string()], &[]);
        assert!(p.accepts(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))));
    }

    #[test]
    fn invalid_entries_are_skipped_at_runtime() {
        let p = ConnectionFilterPolicy::from_cidrs(
            &[
                "bogus".to_string(),
                "   ".to_string(),
                "10.0.0.0/8".to_string(),
            ],
            &[],
        );
        assert_eq!(p.allow.len(), 1);
        // The surviving entry still filters: one skipped entry does not
        // turn the list into the empty, default-allow one.
        assert!(!p.accepts(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn runtime_skip_and_validator_refusal_agree_on_what_is_bad() {
        for (entry, valid) in CORPUS {
            let list: Vec<String> = vec![(*entry).to_string()];
            let parsed = ConnectionFilterPolicy::from_cidrs(&list, &[]);
            assert_eq!(
                parsed.allow.len() == 1,
                *valid,
                "the runtime keeps {entry:?} but the parser does not"
            );
            assert_eq!(
                validate_cidr(entry, "field").is_ok(),
                *valid,
                "the validator disagrees on {entry:?}"
            );
        }
    }

    const MODES: [ProxyProtocolMode; 3] = [
        ProxyProtocolMode::Off,
        ProxyProtocolMode::Required,
        ProxyProtocolMode::Optional,
    ];

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| (*e).to_string()).collect()
    }

    #[test]
    fn a_proxy_protocol_trust_list_never_holds_a_slash_zero() {
        // Every corpus entry the parser reads as a /0, of either family,
        // in any spelling the parser accepts.
        let slash_zeros: Vec<&str> = CORPUS
            .iter()
            .filter(|(entry, _)| parse_cidr(entry).is_ok_and(|net| net.prefix_len() == 0))
            .map(|(entry, _)| *entry)
            .chain(["10.0.0.0/0", " ::/0 "])
            .collect();
        assert!(slash_zeros.iter().any(|e| e.contains(':')));
        assert!(slash_zeros.iter().any(|e| e.contains('.')));
        for entry in slash_zeros {
            let lb = list(&["192.0.2.10", entry]);
            for mode in MODES {
                let err = validate_proxy_protocol(mode, mode, &lb).expect_err(entry);
                assert!(err.contains("proxy_protocol_trusted_cidrs"), "{err}");
            }
        }
    }

    #[test]
    fn a_listener_mode_on_needs_a_trusted_peer() {
        for empty in [list(&[]), list(&["", "  "])] {
            for http in MODES {
                for https in MODES {
                    let on = http != ProxyProtocolMode::Off || https != ProxyProtocolMode::Off;
                    let verdict = validate_proxy_protocol(http, https, &empty);
                    assert_eq!(verdict.is_err(), on, "{http:?} {https:?} {empty:?}");
                    if let Err(err) = verdict {
                        assert!(err.contains("proxy_protocol_trusted_cidrs"), "{err}");
                        assert!(err.contains("proxy_protocol_http"), "{err}");
                    }
                }
            }
        }
        for http in MODES {
            for https in MODES {
                assert!(validate_proxy_protocol(http, https, &list(&["10.0.0.0/24"])).is_ok());
            }
        }
    }

    #[test]
    fn a_malformed_proxy_protocol_trust_entry_is_refused() {
        let err = validate_proxy_protocol(
            ProxyProtocolMode::Off,
            ProxyProtocolMode::Off,
            &list(&["10.0.0.0/33"]),
        )
        .expect_err("a /33 is not a v4 network");
        assert!(err.contains("proxy_protocol_trusted_cidrs"), "{err}");
    }
}
