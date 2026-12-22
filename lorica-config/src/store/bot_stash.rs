//! Cross-worker pending-challenge stash for bot protection.
//!
//! v1.4.0 Epic 3 closed the per-worker stash deferred item by
//! backing the pending-challenge state with SQLite (table
//! `bot_pending_challenges`, schema V36). Every stash / take / prune
//! operation goes through the shared DB so a client that solves on
//! worker A can submit on worker B - the DELETE RETURNING on take
//! gives atomic "first solver wins" semantics across the whole
//! pool, no RPC needed.
//!
//! Wire format (not typed here because the types live in
//! `lorica::bot` which depends on this crate): the `kind` column is
//! a free-form string ("pow" / "captcha"); the `payload` column is
//! an opaque JSON blob the caller ser/deses. PNG bytes for captcha
//! challenges go in a separate BLOB column so they do not inflate
//! the JSON payload. Mode is stored as the numeric value of
//! `lorica_challenge::Mode::as_u8()`.

use rusqlite::params;

use super::ConfigStore;
use crate::error::Result;

/// One row in the pending-challenge stash. Fields are plain-old-data;
/// semantics live in `lorica::bot`, we just move bytes.
#[derive(Debug, Clone)]
pub struct BotStashEntry {
    /// Random hex nonce identifying the challenge.
    pub nonce: String,
    /// Challenge kind (`"pow"` / `"captcha"`).
    pub kind: String,
    /// Opaque JSON payload that the caller ser/deses.
    pub payload: String,
    /// Numeric value of `lorica_challenge::Mode::as_u8()`.
    pub mode: u8,
    /// `Route.id` this challenge belongs to.
    pub route_id: String,
    /// IP prefix discriminator (1 = IPv4, 2 = IPv6).
    pub ip_prefix_disc: u8,
    /// IP prefix bytes (3 for v4, 8 for v6 - see
    /// `lorica_challenge::IpPrefix::as_bytes`).
    pub ip_prefix_bytes: Vec<u8>,
    /// URL the client returns to after solving.
    pub return_url: String,
    /// Desired verdict-cookie TTL in seconds once the challenge is
    /// solved.
    pub cookie_ttl_s: u32,
    /// Unix timestamp past which the challenge is evicted.
    pub expires_at: i64,
    /// Captcha PNG bytes (only set when `kind == "captcha"` ; capped
    /// at 512 KiB).
    pub png_bytes: Option<Vec<u8>>,
}

/// Maximum captcha PNG size (512 KiB). The `captcha` crate's
/// default output is ~15 KiB; anything beyond 512 KiB is either a
/// bug or a crafted payload trying to inflate the DB on disk.
const MAX_PNG_BYTES: usize = 512 * 1024;

/// Outcome of a capacity-checked stash insert (Story 8.9 AC #6).
/// Refusal replaced the previous oldest-first eviction: with
/// eviction, a challenge flooder always won a slot by evicting
/// legitimate pending entries; with refusal the flooder gets
/// `503 Retry-After` and pending legitimate challenges survive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotStashInsertOutcome {
    /// The challenge was stored.
    Inserted,
    /// The global stash cap (`bot_stash_max_entries`) is reached.
    GlobalCapExceeded,
    /// The client's network is at its cap
    /// (`bot_stash_per_prefix_max`).
    PrefixCapExceeded,
}

/// What a client's pending challenges are capped per: the leading bytes
/// of `ip_prefix_bytes` that name its network
/// (`lorica_challenge::IpPrefix::cap_network`), and the caps. A cap of 0
/// is off.
#[derive(Debug, Clone, Copy)]
pub struct BotStashCaps<'a> {
    /// IP prefix discriminator, as in [`BotStashEntry::ip_prefix_disc`].
    pub ip_prefix_disc: u8,
    /// The leading bytes shared by every prefix counted with the client's.
    pub network: &'a [u8],
    /// Pending challenges of everyone (`bot_stash_max_entries`).
    pub max_entries: u32,
    /// Pending challenges of one network (`bot_stash_per_prefix_max`).
    pub per_prefix_max: u32,
}

impl ConfigStore {
    /// The cap a new pending challenge would exceed, or `None` when
    /// there is room for it. Asked before the work of making one;
    /// [`ConfigStore::bot_stash_insert`] asks again.
    pub fn bot_stash_refusal(
        &self,
        caps: &BotStashCaps<'_>,
    ) -> Result<Option<BotStashInsertOutcome>> {
        if caps.max_entries > 0 && self.bot_stash_len()? >= caps.max_entries as usize {
            return Ok(Some(BotStashInsertOutcome::GlobalCapExceeded));
        }
        if caps.per_prefix_max > 0 {
            // A range the prefix index serves. BLOBs compare byte by
            // byte, so it holds exactly the prefixes `network` starts:
            // no prefix is as long as the upper bound.
            let mut past_network = caps.network.to_vec();
            past_network.extend_from_slice(&[0xff; 16]);
            let pending: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM bot_pending_challenges
                 WHERE ip_prefix_disc = ?1 AND ip_prefix_bytes BETWEEN ?2 AND ?3",
                params![caps.ip_prefix_disc as i64, caps.network, past_network],
                |row| row.get(0),
            )?;
            if pending >= i64::from(caps.per_prefix_max) {
                return Ok(Some(BotStashInsertOutcome::PrefixCapExceeded));
            }
        }
        Ok(None)
    }

    /// Insert a pending challenge, enforcing the PNG size cap plus
    /// the global and per-network capacity `caps` (Story 8.9 AC #6).
    /// Over-cap inserts are REFUSED, not evicted.
    pub fn bot_stash_insert(
        &self,
        entry: &BotStashEntry,
        caps: &BotStashCaps<'_>,
    ) -> Result<BotStashInsertOutcome> {
        if let Some(ref png) = entry.png_bytes {
            if png.len() > MAX_PNG_BYTES {
                return Err(crate::error::ConfigError::Validation(format!(
                    "captcha PNG too large ({} bytes, max {})",
                    png.len(),
                    MAX_PNG_BYTES,
                )));
            }
        }
        if let Some(refused) = self.bot_stash_refusal(caps)? {
            return Ok(refused);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO bot_pending_challenges
             (nonce, kind, payload, mode, route_id, ip_prefix_disc,
              ip_prefix_bytes, return_url, cookie_ttl_s,
              expires_at, png_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                entry.nonce,
                entry.kind,
                entry.payload,
                entry.mode as i64,
                entry.route_id,
                entry.ip_prefix_disc as i64,
                entry.ip_prefix_bytes,
                entry.return_url,
                entry.cookie_ttl_s as i64,
                entry.expires_at,
                entry.png_bytes,
            ],
        )?;
        Ok(BotStashInsertOutcome::Inserted)
    }

    /// Atomically remove + return a pending challenge. The
    /// DELETE...RETURNING wraps the SELECT + DELETE in one SQLite
    /// statement so two workers both racing to verify a solution
    /// will NOT both succeed - only one wins, the other gets
    /// `None` and rejects with 403 "challenge expired or unknown".
    /// This is the cross-worker replay defence.
    pub fn bot_stash_take(&self, nonce: &str, now: i64) -> Result<Option<BotStashEntry>> {
        let mut stmt = self.conn.prepare(
            "DELETE FROM bot_pending_challenges
             WHERE nonce = ?1 AND expires_at > ?2
             RETURNING nonce, kind, payload, mode, route_id,
                       ip_prefix_disc, ip_prefix_bytes, return_url,
                       cookie_ttl_s, expires_at, png_bytes",
        )?;
        let mut rows = stmt.query(params![nonce, now])?;
        if let Some(row) = rows.next()? {
            Ok(Some(BotStashEntry {
                nonce: row.get(0)?,
                kind: row.get(1)?,
                payload: row.get(2)?,
                mode: row.get::<_, i64>(3)? as u8,
                route_id: row.get(4)?,
                ip_prefix_disc: row.get::<_, i64>(5)? as u8,
                ip_prefix_bytes: row.get(6)?,
                return_url: row.get(7)?,
                cookie_ttl_s: row.get::<_, i64>(8)? as u32,
                expires_at: row.get(9)?,
                png_bytes: row.get(10)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Read-only lookup of the PNG bytes for a captcha nonce. Does
    /// NOT consume the stashed entry so the user can reload the
    /// image without losing the challenge. Returns `None` when the
    /// nonce is unknown OR the row is not a captcha entry.
    pub fn bot_stash_captcha_image(&self, nonce: &str) -> Result<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT png_bytes FROM bot_pending_challenges
             WHERE nonce = ?1 AND kind = 'captcha'",
        )?;
        let mut rows = stmt.query(params![nonce])?;
        if let Some(row) = rows.next()? {
            let bytes: Option<Vec<u8>> = row.get(0)?;
            Ok(bytes)
        } else {
            Ok(None)
        }
    }

    /// Evict every row with `expires_at <= now`. Called
    /// opportunistically from the challenge-render path so a bot
    /// probing for unknown nonces does not pay the GC cost.
    pub fn bot_stash_prune_expired(&self, now: i64) -> Result<usize> {
        let n = self.conn.execute(
            "DELETE FROM bot_pending_challenges WHERE expires_at <= ?1",
            params![now],
        )?;
        Ok(n)
    }

    /// Current row count. Used for the stash-length metric + tests.
    pub fn bot_stash_len(&self) -> Result<usize> {
        let n: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM bot_pending_challenges", [], |row| {
                    row.get(0)
                })?;
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ConfigStore;

    fn entry(nonce: &str, kind: &str, expires_at: i64) -> BotStashEntry {
        BotStashEntry {
            nonce: nonce.into(),
            kind: kind.into(),
            payload: r#"{"difficulty":14}"#.into(),
            mode: 2,
            route_id: "r1".into(),
            ip_prefix_disc: 1,
            ip_prefix_bytes: vec![192, 0, 2],
            return_url: "/".into(),
            cookie_ttl_s: 3600,
            expires_at,
            png_bytes: if kind == "captcha" {
                Some(vec![1, 2, 3, 4])
            } else {
                None
            },
        }
    }

    /// Insert `entry` under caps on its own network: the first 6 bytes
    /// of an IPv6 prefix, a whole IPv4 one.
    fn insert(
        store: &ConfigStore,
        entry: &BotStashEntry,
        max_entries: u32,
        per_prefix_max: u32,
    ) -> Result<BotStashInsertOutcome> {
        let network = match entry.ip_prefix_disc {
            2 => &entry.ip_prefix_bytes[..6],
            _ => &entry.ip_prefix_bytes[..],
        };
        store.bot_stash_insert(
            entry,
            &BotStashCaps {
                ip_prefix_disc: entry.ip_prefix_disc,
                network,
                max_entries,
                per_prefix_max,
            },
        )
    }

    #[test]
    fn insert_then_take_roundtrip() {
        let store = ConfigStore::open_in_memory().unwrap();
        let e = entry("abc", "pow", 2_000_000_000);
        insert(&store, &e, 10_000, 100).unwrap();
        let taken = store
            .bot_stash_take("abc", 1_900_000_000)
            .unwrap()
            .expect("round-trip");
        assert_eq!(taken.nonce, "abc");
        assert_eq!(taken.kind, "pow");
        assert_eq!(taken.mode, 2);
        // second take returns None - first solver wins.
        assert!(store
            .bot_stash_take("abc", 1_900_000_000)
            .unwrap()
            .is_none());
    }

    #[test]
    fn take_atomic_consumes_single_row() {
        let store = ConfigStore::open_in_memory().unwrap();
        let e = entry("once", "pow", 2_000_000_000);
        insert(&store, &e, 10_000, 100).unwrap();
        assert!(store
            .bot_stash_take("once", 1_900_000_000)
            .unwrap()
            .is_some());
        assert!(store
            .bot_stash_take("once", 1_900_000_000)
            .unwrap()
            .is_none());
        assert_eq!(store.bot_stash_len().unwrap(), 0);
    }

    #[test]
    fn captcha_image_is_read_only() {
        let store = ConfigStore::open_in_memory().unwrap();
        let e = entry("cap1", "captcha", 2_000_000_000);
        insert(&store, &e, 10_000, 100).unwrap();
        assert_eq!(
            store.bot_stash_captcha_image("cap1").unwrap(),
            Some(vec![1, 2, 3, 4])
        );
        // Image fetch must NOT remove the row - user can reload.
        assert_eq!(store.bot_stash_len().unwrap(), 1);
        // Still present + takeable.
        assert!(store
            .bot_stash_take("cap1", 1_900_000_000)
            .unwrap()
            .is_some());
    }

    #[test]
    fn captcha_image_none_for_pow_entries() {
        let store = ConfigStore::open_in_memory().unwrap();
        let e = entry("pow1", "pow", 2_000_000_000);
        insert(&store, &e, 10_000, 100).unwrap();
        assert!(store.bot_stash_captcha_image("pow1").unwrap().is_none());
    }

    #[test]
    fn prune_removes_expired_rows() {
        let store = ConfigStore::open_in_memory().unwrap();
        insert(&store, &entry("keep", "pow", 2_000_000_000), 10_000, 100).unwrap();
        insert(&store, &entry("drop1", "pow", 1_000_000_000), 10_000, 100).unwrap();
        insert(
            &store,
            &entry("drop2", "captcha", 1_500_000_000),
            10_000,
            100,
        )
        .unwrap();
        let pruned = store.bot_stash_prune_expired(1_800_000_000).unwrap();
        assert_eq!(pruned, 2);
        assert_eq!(store.bot_stash_len().unwrap(), 1);
        assert!(store
            .bot_stash_take("keep", 1_900_000_000)
            .unwrap()
            .is_some());
    }

    #[test]
    fn global_cap_refuses_instead_of_evicting() {
        let store = ConfigStore::open_in_memory().unwrap();
        assert_eq!(
            insert(&store, &entry("a", "pow", 2_000_000_000), 2, 0).unwrap(),
            BotStashInsertOutcome::Inserted
        );
        assert_eq!(
            insert(&store, &entry("b", "pow", 2_000_000_001), 2, 0).unwrap(),
            BotStashInsertOutcome::Inserted
        );
        assert_eq!(
            insert(&store, &entry("c", "pow", 2_000_000_002), 2, 0).unwrap(),
            BotStashInsertOutcome::GlobalCapExceeded
        );
        // The earlier entries survived (no eviction).
        assert_eq!(store.bot_stash_len().unwrap(), 2);
        assert!(store.bot_stash_take("a", 1_900_000_000).unwrap().is_some());
    }

    #[test]
    fn per_prefix_cap_refuses_only_the_saturated_prefix() {
        let store = ConfigStore::open_in_memory().unwrap();
        assert_eq!(
            insert(&store, &entry("p1", "pow", 2_000_000_000), 0, 1).unwrap(),
            BotStashInsertOutcome::Inserted
        );
        // Same /24 prefix (the `entry` helper uses 192.0.2.x): refused.
        assert_eq!(
            insert(&store, &entry("p2", "pow", 2_000_000_001), 0, 1).unwrap(),
            BotStashInsertOutcome::PrefixCapExceeded
        );
        // Different prefix: accepted.
        let mut other = entry("p3", "pow", 2_000_000_002);
        other.ip_prefix_bytes = vec![198, 51, 100];
        assert_eq!(
            insert(&store, &other, 0, 1).unwrap(),
            BotStashInsertOutcome::Inserted
        );
    }

    #[test]
    fn the_per_prefix_cap_counts_every_ipv6_prefix_of_one_network() {
        let store = ConfigStore::open_in_memory().unwrap();
        let v6 = |nonce: &str, prefix: [u8; 8]| {
            let mut e = entry(nonce, "pow", 2_000_000_000);
            e.ip_prefix_disc = 2;
            e.ip_prefix_bytes = prefix.to_vec();
            e
        };
        // Two /64 of 2001:db8:1::/48, its first and its last.
        let first = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0];
        let last = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0xff, 0xff];
        for (nonce, prefix) in [("a", first), ("b", last)] {
            assert_eq!(
                insert(&store, &v6(nonce, prefix), 0, 2).unwrap(),
                BotStashInsertOutcome::Inserted
            );
        }
        let another = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0x12, 0x34];
        assert_eq!(
            insert(&store, &v6("c", another), 0, 2).unwrap(),
            BotStashInsertOutcome::PrefixCapExceeded
        );
        // Its neighbours, and an IPv4 prefix of the same leading bytes.
        let mut v4 = entry("d", "pow", 2_000_000_000);
        v4.ip_prefix_bytes = vec![0x20, 0x01, 0x0d];
        for neighbour in [
            v6("e", [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0xff, 0xff]),
            v6("f", [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0]),
            v4,
        ] {
            assert_eq!(
                insert(&store, &neighbour, 0, 2).unwrap(),
                BotStashInsertOutcome::Inserted,
                "{}",
                neighbour.nonce
            );
        }
    }

    #[test]
    fn zero_caps_disable_enforcement() {
        let store = ConfigStore::open_in_memory().unwrap();
        for n in 0..5 {
            assert_eq!(
                insert(&store, &entry(&format!("n{n}"), "pow", 2_000_000_000), 0, 0).unwrap(),
                BotStashInsertOutcome::Inserted
            );
        }
        assert_eq!(store.bot_stash_len().unwrap(), 5);
    }

    #[test]
    fn replace_on_nonce_collision() {
        let store = ConfigStore::open_in_memory().unwrap();
        insert(&store, &entry("dup", "pow", 2_000_000_000), 10_000, 100).unwrap();
        // Same nonce, different mode → replaces.
        let mut e2 = entry("dup", "captcha", 2_000_000_100);
        e2.mode = 3;
        insert(&store, &e2, 10_000, 100).unwrap();
        let taken = store.bot_stash_take("dup", 1_900_000_000).unwrap().unwrap();
        assert_eq!(taken.kind, "captcha");
        assert_eq!(taken.mode, 3);
        assert_eq!(store.bot_stash_len().unwrap(), 0);
    }
}
