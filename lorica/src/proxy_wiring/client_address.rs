// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! The address a client is counted and banned under: its own for IPv4,
//! its /64 network for IPv6. One host holds a whole /64, so a control
//! keyed on the full address is one its client walks out of.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr};

use lorica_shmem::SourceKey;

/// The address `ip`'s rate-limit bucket, violation counts and automatic
/// bans are held under: an IPv4 address as it is, an IPv4-mapped one as
/// IPv4, an IPv6 one as the address of its /64 network. A network
/// address is an address, so a ban on it travels and lists like any
/// other.
pub fn counted_address(ip: IpAddr) -> IpAddr {
    match SourceKey::of(ip) {
        SourceKey::V4(address) => IpAddr::V4(address.into()),
        SourceKey::V6Prefix(prefix) => IpAddr::V6(Ipv6Addr::from(u128::from(prefix) << 64)),
    }
}

/// [`counted_address`] of an address in text form. Text that is no
/// address is returned as it is.
pub fn counted_address_text(ip: &str) -> Cow<'_, str> {
    match ip.parse::<IpAddr>() {
        Ok(parsed) => {
            let counted = counted_address(parsed);
            if counted == parsed {
                Cow::Borrowed(ip)
            } else {
                Cow::Owned(counted.to_string())
            }
        }
        Err(_) => Cow::Borrowed(ip),
    }
}

/// XORed into the region's hash key for IPv6 networks, so that an IPv4
/// address and a network of the same numeric value count apart.
const IPV6_KEY_DOMAIN: u64 = 0x636c_6965_6e74_7636;

/// The subject `ip` is counted under in the shared region, the same in
/// every process that maps it. `None` for text that is no address.
///
/// The value of a [`SourceKey`] fits 64 bits whole, and IPv6 ones are
/// hashed with the region's secret key: no client can pick an address
/// that counts under another one's subject.
pub fn shared_count_subject(region: &lorica_shmem::SharedRegion, ip: &str) -> Option<u64> {
    let subject = match SourceKey::of(ip.parse().ok()?) {
        SourceKey::V4(address) => u64::from(address),
        SourceKey::V6Prefix(prefix) => lorica_shmem::siphash13_u64(
            [region.hash_key[0] ^ IPV6_KEY_DOMAIN, region.hash_key[1]],
            prefix,
        ),
    };
    Some(subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_client_is_counted_as_its_network_and_an_ipv4_one_as_itself() {
        for (client, counted) in [
            ("192.0.2.10", "192.0.2.10"),
            ("::ffff:192.0.2.10", "192.0.2.10"),
            ("2001:db8:1:2::", "2001:db8:1:2::"),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"),
            ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::"),
            ("2001:db8:1:3::1", "2001:db8:1:3::"),
            ("-", "-"),
        ] {
            assert_eq!(counted_address_text(client), counted, "{client}");
        }
    }

    #[test]
    fn two_clients_share_a_count_only_when_they_share_a_counted_address() {
        let (region, _fd) =
            lorica_shmem::SharedRegion::create_supervisor().expect("test setup: region");
        let subject = |ip: &str| shared_count_subject(region, ip).expect("an address");
        assert_eq!(subject("2001:db8:1:2::1"), subject("2001:db8:1:2:a:b:c:d"));
        assert_eq!(subject("::ffff:192.0.2.10"), subject("192.0.2.10"));

        // Each pair counted as one under the former XOR of the two
        // halves of the address.
        for (one, other) in [
            ("2001:db8:1:2::3", "2001:db8:1:3::2"),
            ("2001:db8::1", "2001:db8:0:1::"),
            // An address whose halves cancel out into the IPv4 value.
            ("192.0.2.10", "::c000:20a"),
        ] {
            assert_ne!(subject(one), subject(other), "{one} and {other}");
        }
        assert_eq!(shared_count_subject(region, "-"), None);
    }
}
