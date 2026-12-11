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

//! One IP blocklist per node under `--workers`.
//!
//! The supervisor is the only process that fetches the list. Every list
//! it loads is cut into [`BlocklistChunk`]s, published on a watch
//! channel ([`share_with_workers`]), and sent by each worker's command
//! task, in order, on the worker's legacy channel; the worker puts the
//! parts back together ([`lorica_command::blocklist::Assembly`]) and
//! installs the list. A worker that starts later is sent the list in
//! place by its new command task.
//!
//! Before, the supervisor and every worker fetched their own copy on
//! their own schedule: the source answered one request per process per
//! interval, workers could enforce different lists, and the status
//! described the supervisor's copy, which enforces nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use lorica_command::BlocklistChunk;

/// The list a supervisor hands its workers, already cut into parts
/// ([`lorica_command::blocklist::chunks`]).
#[derive(Debug, Clone, PartialEq)]
pub struct SharedBlocklist {
    /// The parts, in the order they are sent.
    pub chunks: Vec<BlocklistChunk>,
}

/// Publish every list `blocklist` loads, and the one in place now, as a
/// [`SharedBlocklist`] on the channel returned. For the supervisor,
/// whose per-worker command tasks send what it carries.
///
/// The parts are cut once per load, under the load's lock, so the
/// channel sees loads in the order they were made.
pub fn share_with_workers(
    blocklist: &lorica_waf::IpBlocklist,
) -> tokio::sync::watch::Receiver<Arc<SharedBlocklist>> {
    let (publish, follow) =
        tokio::sync::watch::channel(Arc::new(SharedBlocklist { chunks: Vec::new() }));
    let list_ids = AtomicU64::new(0);
    blocklist.observe_loads(move |addresses| {
        let list_id = list_ids.fetch_add(1, Ordering::Relaxed);
        publish.send_replace(Arc::new(SharedBlocklist {
            chunks: lorica_command::blocklist::chunks(list_id, addresses),
        }));
    });
    follow
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};

    fn assemble(parts: Vec<lorica_command::BlocklistChunk>) -> Option<HashSet<IpAddr>> {
        let mut assembly = lorica_command::blocklist::Assembly::default();
        let mut whole = None;
        for part in parts {
            whole = assembly.accept(part).expect("well formed");
        }
        whole
    }

    #[test]
    fn every_load_is_published_with_a_new_list_id() {
        let blocklist = lorica_waf::IpBlocklist::new();
        let mut follow = share_with_workers(&blocklist);
        assert_eq!(
            assemble(follow.borrow_and_update().chunks.clone()),
            Some(HashSet::new()),
            "the list in place at once"
        );
        let list: HashSet<IpAddr> = (1..=5u8)
            .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
            .collect();
        blocklist.load_addresses(list.clone());
        assert!(follow.has_changed().expect("open"));
        let shared = follow.borrow_and_update().clone();
        assert_eq!(shared.chunks[0].list_id, 1);
        assert_eq!(assemble(shared.chunks.clone()), Some(list));
    }
}
