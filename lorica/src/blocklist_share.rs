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

//! One IP blocklist per node: handed to the workers, kept across
//! restarts.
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
//!
//! The process that fetches (the supervisor, or the single process)
//! also saves every list it installs in the data directory
//! ([`keep_across_restarts`]) and puts it back at the next start, so a
//! restart or a hot upgrade does not leave the node without a list
//! until the first fetch lands, or for a whole interval when the source
//! is down then.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use lorica_command::BlocklistChunk;
use lorica_config::validation::settings::bounds::IP_BLOCKLIST_EXTRA_SOURCES_MAX;
use lorica_waf::ip_blocklist::{InstalledList, LoadOutcome, SourceAddresses};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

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
    blocklist.observe_loads(move |list| {
        let list_id = list_ids.fetch_add(1, Ordering::Relaxed);
        publish.send_replace(Arc::new(SharedBlocklist {
            chunks: lorica_command::blocklist::chunks(list_id, list.addresses),
        }));
    });
    follow
}

/// The file under the data directory that holds the last list each source
/// brought, one saved list after the other. With one source it is the file
/// 1.12.4 writes and reads; that release leaves one of several aside.
pub const SAVED_BLOCKLIST_FILE: &str = "ip-blocklist.saved";

/// First line of a saved list: the format and its version.
const SAVED_MAGIC: &[u8] = b"lorica-ip-blocklist 1\n";

/// The most bytes the header line of a saved list may take.
const SAVED_HEADER_MAX: usize = 4096;

/// What a saved list says of itself, on the line after [`SAVED_MAGIC`];
/// the addresses follow, packed: `ipv4` times 4 bytes, then `ipv6` times
/// 16, network order.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct SavedHeader {
    /// [`origin_digest`] of what the list was fetched for. A digest
    /// rather than the URL: the URL may carry a token, and the store is
    /// the one place it is kept.
    origin: String,
    loaded_at: DateTime<Utc>,
    excluded: usize,
    ipv4: usize,
    ipv6: usize,
}

/// One source's list read back from the file.
#[derive(Debug, PartialEq)]
struct SavedList {
    origin: String,
    list: SourceAddresses,
}

/// SHA-256, in hex, of `url` and of the networks left out of what it
/// brought.
fn origin_digest(url: &str, protected: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    for network in protected {
        hasher.update(b"\n");
        hasher.update(network.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The file bytes of `list`, `None` for a list this process did not
/// fetch (no origin) or while no source has brought one.
fn encode_saved(list: &InstalledList<'_>) -> Option<Vec<u8>> {
    let protected = list.origin?.protected();
    let mut bytes = Vec::new();
    for source in list.sources {
        if let Some(brought) = &source.list {
            encode_source(&origin_digest(&source.url, protected), brought, &mut bytes)?;
        }
    }
    (!bytes.is_empty()).then_some(bytes)
}

fn encode_source(origin: &str, list: &SourceAddresses, bytes: &mut Vec<u8>) -> Option<()> {
    let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
    for address in list.addresses.iter() {
        match address {
            IpAddr::V4(v4) => ipv4.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => ipv6.extend_from_slice(&v6.octets()),
        }
    }
    let header = SavedHeader {
        origin: origin.to_string(),
        loaded_at: list.loaded_at,
        excluded: list.excluded,
        ipv4: ipv4.len() / 4,
        ipv6: ipv6.len() / 16,
    };
    bytes.extend_from_slice(SAVED_MAGIC);
    bytes.extend_from_slice(&serde_json::to_vec(&header).ok()?);
    bytes.push(b'\n');
    bytes.extend_from_slice(&ipv4);
    bytes.extend_from_slice(&ipv6);
    Some(())
}

/// Read every saved list back, refusing a file that is not whole lists
/// from end to end.
fn decode_saved(mut bytes: &[u8]) -> Result<Vec<SavedList>, &'static str> {
    let mut lists = Vec::new();
    loop {
        let (list, rest) = decode_source(bytes)?;
        lists.push(list);
        if rest.is_empty() {
            return Ok(lists);
        }
        bytes = rest;
    }
}

/// The saved list `bytes` start with, and what follows it.
fn decode_source(bytes: &[u8]) -> Result<(SavedList, &[u8]), &'static str> {
    let rest = bytes
        .strip_prefix(SAVED_MAGIC)
        .ok_or("not a saved blocklist of this format")?;
    let header_end = rest
        .iter()
        .take(SAVED_HEADER_MAX)
        .position(|&byte| byte == b'\n')
        .ok_or("no header line")?;
    let header: SavedHeader =
        serde_json::from_slice(&rest[..header_end]).map_err(|_| "unreadable header")?;
    if header.ipv4.saturating_add(header.ipv6) > lorica_api::waf::BLOCKLIST_MAX_ADDRESSES {
        return Err("more addresses than a node holds");
    }
    let (body, rest) = rest[header_end + 1..]
        .split_at_checked(header.ipv4 * 4 + header.ipv6 * 16)
        .ok_or("the addresses do not match the header")?;
    let (ipv4, ipv6) = body.split_at(header.ipv4 * 4);
    let addresses = ipv4
        .as_chunks::<4>()
        .0
        .iter()
        .map(|octets| IpAddr::V4(Ipv4Addr::from(*octets)))
        .chain(
            ipv6.as_chunks::<16>()
                .0
                .iter()
                .map(|octets| IpAddr::V6(Ipv6Addr::from(*octets))),
        )
        .collect();
    let list = SavedList {
        origin: header.origin,
        list: SourceAddresses {
            addresses: Arc::new(addresses),
            excluded: header.excluded,
            loaded_at: header.loaded_at,
        },
    };
    Ok((list, rest))
}

/// The lists saved at `path`, none when there is no file. A file too
/// large to be one is refused before it is read.
fn read_saved(path: &Path) -> Result<Vec<SavedList>, String> {
    let largest = (1 + IP_BLOCKLIST_EXTRA_SOURCES_MAX)
        * (SAVED_MAGIC.len() + SAVED_HEADER_MAX + lorica_api::waf::BLOCKLIST_MAX_ADDRESSES * 16);
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
        Ok(meta) if meta.len() > largest as u64 => {
            return Err("larger than any saved list".to_string())
        }
        Ok(_) => {}
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    decode_saved(&bytes).map_err(str::to_string)
}

/// Write `bytes` to `path` whole or not at all: a sibling file written,
/// synced and renamed over it, readable by this account alone.
fn write_saved(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let staged = PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
    let written = write_synced(&staged, bytes).and_then(|()| std::fs::rename(&staged, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    written
}

fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Put the lists saved under `data_dir` back in `blocklist`, then save
/// what `blocklist` installs from a fetch there from now on. For the
/// process that fetches the lists, once its WAF state is applied (enable
/// flag and origin) and before its first fetch is spawned.
///
/// A saved list is put back only when the blocklist is on and the list
/// was fetched for what `source` describes now: one of its URLs and the
/// same protected networks, whose addresses it already leaves out. It
/// keeps the time it was loaded, so the status shows its age, and the
/// first fetch of its source that lands replaces it. A file that is
/// missing, for other sources, or unreadable is left aside, the last two
/// logged; the next lists fetched overwrite it.
///
/// Must run inside a tokio runtime: the file is written by a task.
pub fn keep_across_restarts(
    blocklist: &lorica_waf::IpBlocklist,
    source: &lorica_api::waf::BlocklistSource,
    data_dir: &Path,
) {
    let path = data_dir.join(SAVED_BLOCKLIST_FILE);
    restore_saved(blocklist, source, &path);

    let (publish, mut follow) = tokio::sync::watch::channel::<Option<Arc<Vec<u8>>>>(None);
    // The first call is the list in place, which came from the file.
    let in_place = AtomicBool::new(true);
    blocklist.observe_loads(move |list| {
        if in_place.swap(false, Ordering::Relaxed) {
            return;
        }
        if let Some(bytes) = encode_saved(list) {
            publish.send_replace(Some(Arc::new(bytes)));
        }
    });
    tokio::spawn(async move {
        while follow.changed().await.is_ok() {
            let Some(bytes) = follow.borrow_and_update().clone() else {
                continue;
            };
            let path = path.clone();
            let saved =
                tokio::task::spawn_blocking(move || write_saved(&path, &bytes).map(|()| path))
                    .await;
            match saved {
                Ok(Ok(path)) => {
                    tracing::debug!(path = %path.display(), "IP blocklist saved for the next start")
                }
                Ok(Err(e)) => warn!(error = %e, "IP blocklist: could not save the list"),
                Err(e) => warn!(error = %e, "IP blocklist: the save task failed"),
            }
        }
    });
}

/// Put the lists saved at `path` back, those that apply. Returns how many
/// addresses that enforces, `None` when none was put back.
fn restore_saved(
    blocklist: &lorica_waf::IpBlocklist,
    source: &lorica_api::waf::BlocklistSource,
    path: &Path,
) -> Option<usize> {
    if !blocklist.is_enabled() {
        return None;
    }
    let mut saved = match read_saved(path) {
        Ok(saved) if saved.is_empty() => return None,
        Ok(saved) => saved,
        Err(reason) => {
            warn!(path = %path.display(), %reason, "IP blocklist: saved list unreadable, left aside");
            return None;
        }
    };
    let origin = source.origin();
    let applicable: Vec<(String, SourceAddresses)> = origin
        .urls()
        .iter()
        .filter_map(|url| {
            let digest = origin_digest(url, origin.protected());
            let at = saved.iter().position(|list| list.origin == digest)?;
            Some((url.clone(), saved.swap_remove(at).list))
        })
        .collect();
    if applicable.is_empty() {
        info!(
            "IP blocklist: the saved list was fetched from another source or with other \
             trusted networks, left aside until the first fetch"
        );
        return None;
    }
    let sources = applicable.len();
    match blocklist.install_saved(
        &blocklist.begin_load(&origin),
        applicable,
        lorica_api::waf::BLOCKLIST_MAX_ADDRESSES,
    ) {
        LoadOutcome::Loaded(count) => {
            info!(
                count,
                sources,
                loaded_at = ?blocklist.loaded_at(),
                "IP blocklist: the list saved before this start is enforced until the first fetch"
            );
            Some(count)
        }
        LoadOutcome::Superseded => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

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

    /// The source a node with default settings fetches from `url`.
    fn source_at(url: &str) -> lorica_api::waf::BlocklistSource {
        lorica_api::waf::BlocklistSource {
            urls: vec![url.to_string()],
            ..lorica_api::waf::BlocklistSource::from_settings(
                &lorica_config::models::GlobalSettings::default(),
            )
        }
    }

    /// A blocklist turned on and pointed at `source`, as the WAF state
    /// leaves it at start.
    fn started(source: &lorica_api::waf::BlocklistSource) -> lorica_waf::IpBlocklist {
        let blocklist = lorica_waf::IpBlocklist::new();
        blocklist.set_source(&source.origin());
        blocklist.set_enabled(true);
        blocklist
    }

    fn sample() -> HashSet<IpAddr> {
        ["192.0.2.1", "198.51.100.7", "2001:db8::1"]
            .iter()
            .map(|ip| ip.parse().expect("test setup"))
            .collect()
    }

    /// Load `lists`, one per URL of `source`, as a fetch would.
    fn fetch_into(
        blocklist: &lorica_waf::IpBlocklist,
        source: &lorica_api::waf::BlocklistSource,
        lists: Vec<HashSet<IpAddr>>,
    ) {
        blocklist.install(
            &blocklist.begin_load(&source.origin()),
            lists
                .into_iter()
                .map(|addresses| Ok(SourceAddresses::fetched(addresses, 2)))
                .collect(),
            &lorica_waf::ip_blocklist::InstallRules {
                max_addresses: lorica_api::waf::BLOCKLIST_MAX_ADDRESSES,
                past_max: lorica_waf::ip_blocklist::LoadFailure {
                    class: "too_large",
                    message: String::new(),
                },
                never_blocked: &|_| false,
            },
        );
    }

    /// The bytes a node saves after a fetch of `lists` for `source`.
    fn saved_bytes(
        source: &lorica_api::waf::BlocklistSource,
        lists: Vec<HashSet<IpAddr>>,
    ) -> Vec<u8> {
        let fetched = started(source);
        fetch_into(&fetched, source, lists);
        let bytes = Arc::new(parking_lot::Mutex::new(None));
        let kept = Arc::clone(&bytes);
        fetched.observe_loads(move |list| *kept.lock() = encode_saved(list));
        let bytes = bytes.lock().take();
        bytes.expect("a fetched list is saved")
    }

    #[test]
    fn a_saved_list_is_put_back_with_its_age_at_the_next_start() {
        let dir = tempfile::tempdir().expect("test setup");
        let path = dir.path().join(SAVED_BLOCKLIST_FILE);
        let source = source_at("https://feed.example.com/v4.txt");
        write_saved(&path, &saved_bytes(&source, vec![sample()])).expect("write");
        let saved_at = read_saved(&path).expect("readable")[0].list.loaded_at;

        let next_start = started(&source);
        assert_eq!(
            restore_saved(&next_start, &source, &path),
            Some(sample().len())
        );
        assert_eq!(next_start.loaded_at(), Some(saved_at));
        assert_eq!(next_start.excluded_count(), 2);
        assert!(next_start.is_blocked_str("2001:db8::1"));
    }

    /// Issue #88: each source's list is saved on its own, so changing one
    /// source between two starts leaves the others' enforced at once.
    #[test]
    fn the_lists_of_the_sources_still_configured_are_put_back() {
        let dir = tempfile::tempdir().expect("test setup");
        let path = dir.path().join(SAVED_BLOCKLIST_FILE);
        let with_urls = |urls: &[&str]| lorica_api::waf::BlocklistSource {
            urls: urls.iter().map(|url| url.to_string()).collect(),
            ..source_at("")
        };
        let (feed, second, third) = (
            "https://feed.example.com/v4.txt",
            "https://lists.example.com/v4.txt",
            "https://other.example.com/v4.txt",
        );
        let only = |ip: &str| HashSet::from([ip.parse::<IpAddr>().expect("test setup")]);
        let bytes = saved_bytes(
            &with_urls(&[feed, second]),
            vec![only("192.0.2.1"), only("2001:db8::2")],
        );
        write_saved(&path, &bytes).expect("write");

        let now = with_urls(&[third, second]);
        let next_start = started(&now);
        assert_eq!(restore_saved(&next_start, &now, &path), Some(1));
        assert!(next_start.is_blocked_str("2001:db8::2"));
        assert!(!next_start.is_blocked_str("192.0.2.1"));
        assert_eq!(next_start.sources()[0].list, None);
    }

    /// The file of one source, byte for byte what 1.12.4 writes: an
    /// upgrade puts it back and a rollback does too.
    #[test]
    fn the_file_of_one_source_is_the_1_12_4_format() {
        let digest = "0".repeat(64);
        let list = SourceAddresses {
            addresses: Arc::new(HashSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])),
            excluded: 3,
            loaded_at: "2026-12-31T12:00:00Z".parse().expect("test setup"),
        };
        let mut bytes = Vec::new();
        encode_source(&digest, &list, &mut bytes).expect("encodes");
        let mut expected = format!(
            "lorica-ip-blocklist 1\n{{\"origin\":\"{digest}\",\
             \"loaded_at\":\"2026-12-31T12:00:00Z\",\"excluded\":3,\"ipv4\":1,\"ipv6\":0}}\n"
        )
        .into_bytes();
        expected.extend_from_slice(&[192, 0, 2, 1]);
        assert_eq!(bytes, expected);
        assert_eq!(
            origin_digest("https://feed.example.com/v4.txt", &["192.0.2.0/24".into()]),
            "61bbbee256024931c9ba730019635dffb5173795013245f022dbbd353918cf6a"
        );
    }

    #[test]
    fn a_saved_list_is_left_aside_when_the_source_or_the_trusted_networks_moved() {
        let dir = tempfile::tempdir().expect("test setup");
        let path = dir.path().join(SAVED_BLOCKLIST_FILE);
        let source = source_at("https://feed.example.com/v4.txt");
        write_saved(&path, &saved_bytes(&source, vec![sample()])).expect("write");

        let moved = source_at("https://mirror.example.com/v4.txt");
        let next_start = started(&moved);
        assert_eq!(restore_saved(&next_start, &moved, &path), None);
        assert!(next_start.is_empty());

        let trusted: ipnet::IpNet = "198.51.100.0/24".parse().expect("test setup");
        let protected = lorica_api::waf::BlocklistSource {
            protected: vec![trusted],
            ..source.clone()
        };
        let next_start = started(&protected);
        assert_eq!(restore_saved(&next_start, &protected, &path), None);
        assert!(
            next_start.is_empty(),
            "the saved list still holds 198.51.100.7"
        );

        let off = lorica_waf::IpBlocklist::new();
        off.set_source(&source.origin());
        assert_eq!(
            restore_saved(&off, &source, &path),
            None,
            "the blocklist is off"
        );
    }

    #[test]
    fn a_corrupt_or_missing_saved_list_is_left_aside() {
        let dir = tempfile::tempdir().expect("test setup");
        let path = dir.path().join(SAVED_BLOCKLIST_FILE);
        let source = source_at("https://feed.example.com/v4.txt");
        assert_eq!(
            restore_saved(&started(&source), &source, &path),
            None,
            "no file"
        );

        let whole = saved_bytes(&source, vec![sample()]);
        for corrupt in [
            whole[..whole.len() - 1].to_vec(),
            b"something else entirely".to_vec(),
            [SAVED_MAGIC, b"{not json}\n".as_slice()].concat(),
        ] {
            std::fs::write(&path, &corrupt).expect("write");
            assert!(read_saved(&path).is_err());
            let next_start = started(&source);
            assert_eq!(restore_saved(&next_start, &source, &path), None);
            assert!(next_start.is_empty());
        }
    }

    /// Every list fetched from now on reaches the file, the one put back
    /// at start excepted, and a worker's copy (no origin) never does.
    #[tokio::test]
    async fn every_fetched_list_is_saved_for_the_next_start() {
        let dir = tempfile::tempdir().expect("test setup");
        let path = dir.path().join(SAVED_BLOCKLIST_FILE);
        let source = source_at("https://feed.example.com/v4.txt");
        let blocklist = started(&source);
        keep_across_restarts(&blocklist, &source, dir.path());
        assert!(!path.exists(), "nothing loaded, nothing saved");

        fetch_into(&blocklist, &source, vec![sample()]);
        for _ in 0..500 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let saved = read_saved(&path).expect("readable");
        assert_eq!(saved.len(), 1);
        assert_eq!(*saved[0].list.addresses, sample());
        assert_eq!(saved[0].origin, origin_digest(&source.urls[0], &[]));
    }
}
