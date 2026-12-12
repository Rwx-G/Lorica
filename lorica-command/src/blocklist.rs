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

//! The IP blocklist a supervisor hands its workers, on the wire.
//!
//! A list of a million addresses does not fit one frame of the legacy
//! channel ([`crate::channel::MAX_MESSAGE_SIZE`]): [`chunks`] cuts it
//! into [`BlocklistChunk`]s, sent in order, and a worker's [`Assembly`]
//! puts them back together.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::BlocklistChunk;

/// The most address bytes one part carries. Half the legacy channel's
/// frame cap, so a part and its command envelope stay well inside it.
pub const CHUNK_ADDRESS_BYTES: usize = (crate::channel::MAX_MESSAGE_SIZE / 2) as usize;

/// Cut `addresses` into the parts of list `list_id`, IPv4 addresses
/// first, each part holding at most [`CHUNK_ADDRESS_BYTES`] of
/// addresses. An empty list is one empty part, so it is installed too.
pub fn chunks(list_id: u64, addresses: &HashSet<IpAddr>) -> Vec<BlocklistChunk> {
    let empty_part = || BlocklistChunk {
        list_id,
        ..BlocklistChunk::default()
    };
    let mut parts: Vec<BlocklistChunk> = Vec::new();
    let mut current = empty_part();
    let v4 = addresses.iter().filter(|ip| ip.is_ipv4());
    let v6 = addresses.iter().filter(|ip| ip.is_ipv6());
    for ip in v4.chain(v6) {
        let width = if ip.is_ipv4() { 4 } else { 16 };
        if current.ipv4.len() + current.ipv6.len() + width > CHUNK_ADDRESS_BYTES {
            parts.push(std::mem::replace(&mut current, empty_part()));
        }
        match ip {
            IpAddr::V4(v4) => current.ipv4.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => current.ipv6.extend_from_slice(&v6.octets()),
        }
    }
    parts.push(current);
    let total = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    for (index, part) in parts.iter_mut().enumerate() {
        part.index = u32::try_from(index).unwrap_or(u32::MAX);
        part.total = total;
    }
    parts
}

/// Why a part was refused: the parts of a list did not arrive whole and
/// in order, or carried a partial address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedChunk(pub &'static str);

impl std::fmt::Display for MalformedChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed blocklist part: {}", self.0)
    }
}

/// A worker's list being put back together from its parts.
#[derive(Debug, Default)]
pub struct Assembly {
    list_id: Option<u64>,
    next_index: u32,
    addresses: HashSet<IpAddr>,
}

impl Assembly {
    /// Take one part. Answers the whole list when `chunk` is its last
    /// part, `None` while parts are still due.
    ///
    /// A first part, or a part of another list than the one in
    /// progress, starts that list over: the supervisor sends a list whole
    /// from its first part, a newer one or the same one again after a
    /// delivery that did not get through, so the missing parts of the
    /// list in progress never come.
    ///
    /// # Errors
    ///
    /// [`MalformedChunk`] for a part out of order or carrying a partial
    /// address; the list in progress is dropped.
    pub fn accept(
        &mut self,
        chunk: BlocklistChunk,
    ) -> Result<Option<HashSet<IpAddr>>, MalformedChunk> {
        if chunk.index == 0 || self.list_id != Some(chunk.list_id) {
            *self = Self {
                list_id: Some(chunk.list_id),
                ..Self::default()
            };
        }
        let refused = |assembly: &mut Self, reason| {
            *assembly = Self::default();
            Err(MalformedChunk(reason))
        };
        if chunk.total == 0 || chunk.index != self.next_index || chunk.index >= chunk.total {
            return refused(self, "part out of order");
        }
        let (ipv4, ipv4_rest) = chunk.ipv4.as_chunks::<4>();
        let (ipv6, ipv6_rest) = chunk.ipv6.as_chunks::<16>();
        if !ipv4_rest.is_empty() || !ipv6_rest.is_empty() {
            return refused(self, "partial address");
        }
        self.addresses.extend(
            ipv4.iter()
                .map(|octets| IpAddr::V4(Ipv4Addr::from(*octets))),
        );
        self.addresses.extend(
            ipv6.iter()
                .map(|octets| IpAddr::V6(Ipv6Addr::from(*octets))),
        );
        self.next_index += 1;
        if self.next_index < chunk.total {
            return Ok(None);
        }
        Ok(Some(std::mem::take(self).addresses))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{command, Command, CommandType};
    use prost::Message;

    /// `count` distinct addresses, IPv4 and IPv6 mixed.
    fn addresses(count: u32) -> HashSet<IpAddr> {
        (0..count)
            .map(|n| {
                if n % 3 == 0 {
                    IpAddr::V6(Ipv6Addr::from(u128::from(n) | (0x2001_0db8_u128 << 96)))
                } else {
                    IpAddr::V4(Ipv4Addr::from(0xC000_0000 | n))
                }
            })
            .collect()
    }

    fn assemble(parts: Vec<BlocklistChunk>) -> Option<HashSet<IpAddr>> {
        let mut assembly = Assembly::default();
        let mut whole = None;
        for part in parts {
            whole = assembly.accept(part).expect("well formed");
        }
        whole
    }

    #[test]
    fn a_list_too_large_for_one_frame_crosses_in_parts_and_comes_back_whole() {
        let list = addresses(200_000);
        let parts = chunks(7, &list);
        assert!(parts.len() > 1, "the test must need more than one part");
        for part in &parts {
            let framed = Command::rpc(
                1,
                CommandType::BlocklistChunk,
                command::Payload::BlocklistChunk(part.clone()),
            );
            assert!(
                framed.encoded_len() as u64 <= crate::channel::MAX_MESSAGE_SIZE,
                "part {} takes {} bytes",
                part.index,
                framed.encoded_len()
            );
        }
        assert_eq!(assemble(parts), Some(list));
    }

    #[test]
    fn an_empty_list_is_one_part_and_installs_empty() {
        let parts = chunks(1, &HashSet::new());
        assert_eq!(parts.len(), 1);
        assert_eq!(assemble(parts), Some(HashSet::new()));
    }

    /// A delivery cut after some parts, then sent again from its first
    /// part, installs the list: the resend is not refused as out of
    /// order.
    #[test]
    fn the_same_list_sent_again_from_its_first_part_installs() {
        let list = addresses(300_000);
        let parts = chunks(4, &list);
        assert!(parts.len() > 2, "the test needs a delivery cut part way");
        let mut assembly = Assembly::default();
        assert_eq!(assembly.accept(parts[0].clone()), Ok(None));
        assert_eq!(assembly.accept(parts[1].clone()), Ok(None));
        let mut whole = None;
        for part in parts {
            whole = assembly.accept(part).expect("the resend is accepted");
        }
        assert_eq!(whole, Some(list));
    }

    #[test]
    fn a_newer_list_starts_over_and_a_part_out_of_order_is_refused() {
        let old = chunks(1, &addresses(200_000));
        let new_list = addresses(10);
        let mut assembly = Assembly::default();
        assert_eq!(assembly.accept(old[0].clone()), Ok(None));
        assert_eq!(
            assembly.accept(chunks(2, &new_list).remove(0)),
            Ok(Some(new_list)),
            "the old list's missing parts are not waited for"
        );

        assert_eq!(
            assembly.accept(old[1].clone()),
            Err(MalformedChunk("part out of order"))
        );
        let mut torn = chunks(3, &addresses(4)).remove(0);
        torn.ipv4.pop();
        assert_eq!(
            assembly.accept(torn),
            Err(MalformedChunk("partial address"))
        );
    }
}
