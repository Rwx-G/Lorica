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

//! The connect-time local check (Story 12.3 D-m), protocol-neutral so
//! the UDP engine runs the same one at session creation (Story 12.5
//! Interface edit E2).
//!
//! A destination is local when [`is_local_ip`] says so (loopback,
//! unspecified, link-local, in either family and the IPv4-mapped form)
//! or when it is an address of one of this node's interfaces. A local
//! destination is refused when its port is one of the node's reserved
//! ports or a listen port this process binds for any stream (rule B,
//! flag or not), and otherwise unless the stream sets
//! `allow_local_backend` (rule A). A cloud instance metadata address
//! ([`is_instance_metadata_ip`]) is not this node, so rule B leaves it
//! alone, but rule A refuses it as it refuses a local destination.
//!
//! The one reserved port rule B lets through is the HTTPS listener's, for
//! the HTTPS hairpin of Story 12.15 ([`HttpsHairpin`]): a TCP stream
//! leaving from the node's own loopback to a loopback literal on that
//! port, which always receives PROXY v2, so HTTPS routes see the
//! client's address. The listener must then trust the loopback
//! source the connection arrives from ([`hairpin_source`]), which each
//! node reads from its own PROXY settings: untrusted, the destination is
//! refused, so no PROXY header reaches a listener that would not read it.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};

use lorica_config::listen_ports::{ReservedListener, ReservedPorts};
use lorica_config::local_address::{is_instance_metadata_ip, is_local_ip};

/// The listen ports of every binding attached in this process, TCP and
/// UDP alike. The runtime keeps it current on attach and detach; an
/// engine reads it at connect. Cloning shares it.
#[derive(Debug, Clone, Default)]
pub struct BoundPorts(Arc<RwLock<HashMap<u16, usize>>>);

impl BoundPorts {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a binding of this process listens on `port`.
    pub fn contains(&self, port: u16) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&port)
    }

    /// Count one more socket listening on `port`.
    pub fn add(&self, port: u16) {
        *self
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(port)
            .or_default() += 1;
    }

    /// Count one socket on `port` fewer.
    pub fn remove(&self, port: u16) {
        let mut ports = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = ports.get_mut(&port) {
            *n -= 1;
            if *n == 0 {
                ports.remove(&port);
            }
        }
    }
}

/// Why a local destination is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRefusal {
    /// Rule A: a local or cloud instance metadata destination on a
    /// stream without `allow_local_backend`.
    NeedsFlag,
    /// Rule B: a local destination on a reserved port of the node or a
    /// listen port this process binds, refused whatever the flag. This
    /// is also the forwarding-loop guard.
    NodePort,
    /// The HTTPS hairpin (Story 12.15) to a listener that does not trust
    /// the loopback source: its PROXY header would not be read.
    HairpinUntrusted,
}

impl LocalRefusal {
    /// The snake_case word a log line uses.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NeedsFlag => "local_needs_flag",
            Self::NodePort => "local_node_port",
            Self::HairpinUntrusted => "hairpin_untrusted",
        }
    }
}

/// What a destination is to the node's HTTPS listener (Story 12.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsHairpin {
    /// Not the hairpin: the HTTPS port is reserved like every other.
    None,
    /// The hairpin, to a listener that trusts its loopback source.
    Trusted,
    /// The hairpin, to a listener that does not.
    Untrusted,
}

/// The address a connection to the loopback `destination` arrives from,
/// as the listener there sees it: the loopback address of its family,
/// which the kernel picks as the source of every loopback route. An
/// IPv4-mapped destination is IPv4.
///
/// ```
/// use lorica_stream::local::hairpin_source;
/// use std::net::IpAddr;
/// let ip = |text: &str| text.parse::<IpAddr>().unwrap();
/// assert_eq!(hairpin_source(ip("127.0.0.1")), ip("127.0.0.1"));
/// assert_eq!(hairpin_source(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
/// assert_eq!(hairpin_source(ip("::1")), ip("::1"));
/// ```
pub fn hairpin_source(destination: IpAddr) -> IpAddr {
    match destination.to_canonical() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    }
}

/// What the check knows of the node it runs on.
#[derive(Debug, Clone, Copy)]
pub struct NodeLocality<'a> {
    /// The addresses of this node's interfaces, canonical.
    pub interfaces: &'a HashSet<IpAddr>,
    /// The node's reserved ports, when the process knows them.
    pub reserved: Option<&'a ReservedPorts>,
    /// The listen ports this process binds.
    pub bound: &'a BoundPorts,
}

impl NodeLocality<'_> {
    /// Whether `ip` reaches this node.
    pub fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        is_local_ip(ip) || self.interfaces.contains(&ip)
    }

    /// Check `destination` for a stream whose `allow_local_backend` is
    /// `allow_local`: `Ok` when it may be connected. `hairpin` says what
    /// the destination is to the HTTPS listener; the hairpin still needs
    /// the flag, as any local destination does.
    ///
    /// # Errors
    ///
    /// The rule that refuses it.
    pub fn check(
        &self,
        destination: SocketAddr,
        allow_local: bool,
        hairpin: HttpsHairpin,
    ) -> Result<(), LocalRefusal> {
        if self.is_local(destination.ip()) {
            let port = destination.port();
            let reserved_by = self.reserved.and_then(|r| r.clash(port));
            match (reserved_by, hairpin) {
                (Some(ReservedListener::Https), HttpsHairpin::Trusted) => {}
                (Some(ReservedListener::Https), HttpsHairpin::Untrusted) => {
                    return Err(LocalRefusal::HairpinUntrusted)
                }
                (Some(_), _) => return Err(LocalRefusal::NodePort),
                (None, _) => {}
            }
            if self.bound.contains(port) {
                return Err(LocalRefusal::NodePort);
            }
        } else if !is_instance_metadata_ip(destination.ip()) {
            return Ok(());
        }
        if allow_local {
            Ok(())
        } else {
            Err(LocalRefusal::NeedsFlag)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reserved() -> ReservedPorts {
        ReservedPorts {
            management: 9443,
            http: 8080,
            https: 8443,
            cluster: None,
            enrollment: None,
            automation: Some(9444),
        }
    }

    fn sa(text: &str) -> SocketAddr {
        text.parse().expect("test setup: address")
    }

    #[test]
    fn both_rules_with_and_without_the_flag() {
        let interfaces: HashSet<IpAddr> = ["10.0.0.5".parse().unwrap()].into();
        let bound = BoundPorts::new();
        bound.add(5432);
        let reserved = reserved();
        let node = NodeLocality {
            interfaces: &interfaces,
            reserved: Some(&reserved),
            bound: &bound,
        };
        for local in [
            "127.0.0.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "10.0.0.5",
            "0.0.0.0",
        ] {
            assert_eq!(
                node.check(sa(&format!("{local}:9443")), true, HttpsHairpin::None),
                Err(LocalRefusal::NodePort),
                "{local} on the management port"
            );
            assert_eq!(
                node.check(sa(&format!("{local}:5432")), true, HttpsHairpin::None),
                Err(LocalRefusal::NodePort),
                "{local} on a bound stream port"
            );
            assert_eq!(
                node.check(sa(&format!("{local}:6000")), false, HttpsHairpin::None),
                Err(LocalRefusal::NeedsFlag),
                "{local} without the flag"
            );
            assert_eq!(
                node.check(sa(&format!("{local}:6000")), true, HttpsHairpin::None),
                Ok(())
            );
        }
        assert_eq!(
            node.check(sa("192.0.2.10:9443"), false, HttpsHairpin::None),
            Ok(())
        );
        bound.remove(5432);
        assert_eq!(
            node.check(sa("127.0.0.1:5432"), true, HttpsHairpin::None),
            Ok(())
        );
    }

    #[test]
    fn an_instance_metadata_address_needs_the_flag_and_is_no_node_port() {
        let interfaces: HashSet<IpAddr> = HashSet::new();
        let bound = BoundPorts::new();
        bound.add(80);
        let reserved = reserved();
        let node = NodeLocality {
            interfaces: &interfaces,
            reserved: Some(&reserved),
            bound: &bound,
        };
        for &(ip, service) in lorica_config::local_address::INSTANCE_METADATA_ADDRESSES {
            for port in [80, 9443] {
                let destination = SocketAddr::new(ip, port);
                assert_eq!(
                    node.check(destination, false, HttpsHairpin::None),
                    Err(LocalRefusal::NeedsFlag),
                    "{service} on {port} without the flag"
                );
                assert_eq!(
                    node.check(destination, true, HttpsHairpin::None),
                    Ok(()),
                    "{service} on {port} with the flag: not this node's port"
                );
            }
        }
        assert_eq!(
            node.check(sa("[::ffff:100.100.100.200]:80"), false, HttpsHairpin::None),
            Err(LocalRefusal::NeedsFlag)
        );
        assert_eq!(
            node.check(sa("100.100.100.201:80"), false, HttpsHairpin::None),
            Ok(())
        );
    }

    #[test]
    fn the_hairpin_lifts_the_https_port_only_and_only_when_trusted() {
        let interfaces: HashSet<IpAddr> = HashSet::new();
        let bound = BoundPorts::new();
        let reserved = reserved();
        let node = NodeLocality {
            interfaces: &interfaces,
            reserved: Some(&reserved),
            bound: &bound,
        };
        let https = sa("127.0.0.1:8443");
        assert_eq!(
            node.check(https, true, HttpsHairpin::None),
            Err(LocalRefusal::NodePort)
        );
        assert_eq!(node.check(https, true, HttpsHairpin::Trusted), Ok(()));
        assert_eq!(
            node.check(https, false, HttpsHairpin::Trusted),
            Err(LocalRefusal::NeedsFlag),
            "rule A still holds"
        );
        assert_eq!(
            node.check(https, true, HttpsHairpin::Untrusted),
            Err(LocalRefusal::HairpinUntrusted)
        );
        for other in ["127.0.0.1:9443", "127.0.0.1:8080", "[::1]:9444"] {
            assert_eq!(
                node.check(sa(other), true, HttpsHairpin::Trusted),
                Err(LocalRefusal::NodePort),
                "{other}: no other reserved port"
            );
        }
    }

    #[test]
    fn a_hairpin_arrives_from_the_loopback_of_its_family() {
        for (destination, source) in [
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.2", "127.0.0.1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::1", "::1"),
        ] {
            assert_eq!(
                hairpin_source(destination.parse().unwrap()),
                source.parse::<IpAddr>().unwrap(),
                "{destination}"
            );
        }
    }

    #[test]
    fn bound_ports_count_sockets() {
        let bound = BoundPorts::new();
        bound.add(53);
        bound.add(53);
        bound.remove(53);
        assert!(bound.contains(53));
        bound.remove(53);
        assert!(!bound.contains(53));
        bound.remove(53);
        assert!(!bound.contains(53));
    }
}
