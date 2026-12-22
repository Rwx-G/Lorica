// Copyright 2026 Cloudflare, Inc.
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

//! Hash map based in memory cache
//!
//! For testing only, not for production use

//TODO: Mark this module #[test] only

use super::*;
use crate::key::CompactCacheKey;
use crate::storage::{streaming_write::U64WriteId, HandleHit, HandleMiss};
use crate::trace::SpanHandle;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use lorica_core::protocols::http::v1::common::header_value_content_length;
use parking_lot::RwLock;
use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

type BinaryMeta = (Vec<u8>, Vec<u8>);

pub(crate) struct CacheObject {
    pub meta: BinaryMeta,
    // Lorica: handed to the readers as is, never copied for one
    pub body: Bytes,
}

/// Lorica: what an entry takes beside its key, header and body: the map slots, the LRU node and
/// the allocations around them, rounded up.
const ENTRY_OVERHEAD: usize = 512;

impl CacheObject {
    /// Lorica: what the entry counts for against the size limit. Never the body alone: an entry
    /// with an empty body would count for nothing, and there would be no end to them.
    fn weight(&self, key: &str) -> usize {
        ENTRY_OVERHEAD + key.len() + self.meta.0.len() + self.meta.1.len() + self.body.len()
    }
}

/// Lorica: what all the bodies share.
struct Budget {
    limit: usize,
    spent: AtomicUsize,
    refusals: AtomicU64,
}

/// Lorica: the bytes a body holds of the budget all of them share, given back with its last
/// reference.
struct Held {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Held {
    /// Makes sure `total` bytes are held, or changes nothing. Returns whether they are.
    fn hold(&mut self, total: usize) -> bool {
        let Budget { limit, spent, .. } = &*self.budget;
        let more = total.saturating_sub(self.bytes);
        if more == 0 {
            return true;
        }
        // Taken, then given back if it was too much: two writes that meet at the limit may both be
        // refused, never both admitted.
        if more > *limit || spent.fetch_add(more, Ordering::Relaxed) > limit - more {
            if more <= *limit {
                spent.fetch_sub(more, Ordering::Relaxed);
            }
            return false;
        }
        self.bytes = total;
        true
    }

    /// Gives back all but `total` bytes.
    fn keep(&mut self, total: usize) {
        let excess = self.bytes.saturating_sub(total);
        self.budget.spent.fetch_sub(excess, Ordering::Relaxed);
        self.bytes -= excess;
    }

    fn refuse<T>(&self) -> Result<T> {
        self.budget.refusals.fetch_add(1, Ordering::Relaxed);
        Error::e_explain(
            ERR_STORAGE_FULL,
            "the cached bodies in memory take all they may",
        )
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.keep(0);
    }
}

/// Lorica: a body, which holds what is allocated for it rather than what is in it yet.
pub(crate) struct HeldBody {
    data: Vec<u8>,
    held: Held,
}

impl HeldBody {
    /// Allocates room for `total` bytes, or fails if the budget has none.
    fn reserve(&mut self, total: usize) -> Result<()> {
        if !self.held.hold(total) {
            return self.held.refuse();
        }
        self.allocate(total)
    }

    fn append(&mut self, data: &[u8]) -> Result<()> {
        let needed = self.data.len() + data.len();
        if needed > self.held.bytes {
            // Doubled as `Vec` does, so that a long body is not moved for each of its pieces.
            let doubled = needed.max(self.held.bytes.saturating_mul(2));
            if self.held.hold(doubled) {
                self.allocate(doubled)?;
            } else {
                self.reserve(needed)?;
            }
        }
        self.data.extend_from_slice(data);
        Ok(())
    }

    fn allocate(&mut self, total: usize) -> Result<()> {
        // The size is what a backend declares: more than there is must not end the process.
        match self.data.try_reserve_exact(total - self.data.len()) {
            Ok(()) => Ok(()),
            Err(_) => self.held.refuse(),
        }
    }
}

impl AsRef<[u8]> for HeldBody {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Lorica: the most a reader copies out of a body still being written. It may be far behind the
/// write, and what it copied stays in memory until its client took it.
const PARTIAL_READ_MAX: usize = 64 * 1024;

/// Lorica: the body of a write, shared with the readers that follow it.
pub(crate) enum WrittenBody {
    Growing(HeldBody),
    Complete(Bytes),
}

impl WrittenBody {
    fn append(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::Growing(body) => body.append(data),
            Self::Complete(_) => panic!("already EOF"),
        }
    }

    /// The bytes from `start` to `end`, or the first of them.
    fn read(&self, start: usize, end: usize) -> Bytes {
        match self {
            Self::Growing(body) => {
                let end = end.min(start + PARTIAL_READ_MAX);
                Bytes::copy_from_slice(&body.data[start..end])
            }
            Self::Complete(body) => body.slice(start..end),
        }
    }

    /// Makes the body the one the cache keeps, without a copy for either.
    fn complete(&mut self) -> Bytes {
        let body = match std::mem::replace(self, Self::Complete(Bytes::new())) {
            Self::Growing(mut body) => {
                body.data.shrink_to_fit();
                body.held.keep(body.data.capacity());
                Bytes::from_owner(body)
            }
            Self::Complete(body) => body,
        };
        *self = Self::Complete(body.clone());
        body
    }
}

pub(crate) struct TempObject {
    pub meta: BinaryMeta,
    // these are Arc because they need to continue to exist after this TempObject is removed
    pub body: Arc<RwLock<WrittenBody>>,
    bytes_written: Arc<watch::Sender<PartialState>>, // this should match body.len()
    /// Lorica: whether readers may follow the write. Only for a response
    /// that declares its length: the write of another may be given up on
    /// reaching the size cap, and its readers could not tell a body cut
    /// short from a complete one.
    readable_while_written: bool,
}

/// key -> (temp writer id -> temp object) to support concurrent writers
type TempObjects = HashMap<String, HashMap<u64, TempObject>>;

/// Takes one write's object out, and its key with the last of them.
fn remove_temp(temp: &mut TempObjects, key: &str, temp_id: u64) -> Option<TempObject> {
    let writes = temp.get_mut(key)?;
    let removed = writes.remove(&temp_id);
    if writes.is_empty() {
        temp.remove(key);
    }
    removed
}

impl TempObject {
    fn new(meta: BinaryMeta, readable_while_written: bool, body: HeldBody) -> Self {
        let (tx, _rx) = watch::channel(PartialState::Partial(0));
        TempObject {
            meta,
            body: Arc::new(RwLock::new(WrittenBody::Growing(body))),
            bytes_written: Arc::new(tx),
            readable_while_written,
        }
    }
}

/// Hash map based in memory cache
///
/// For testing only, not for production use.
pub struct MemCache {
    pub(crate) cached: Arc<RwLock<HashMap<String, CacheObject>>>,
    pub(crate) temp: Arc<RwLock<TempObjects>>,
    pub(crate) last_temp_id: AtomicU64,
    body_budget: Arc<Budget>,
}

impl MemCache {
    /// Create a new [MemCache]
    pub fn new() -> Self {
        Self::with_body_budget(usize::MAX)
    }

    /// Lorica: a [MemCache] whose bodies take at most `body_budget` bytes together: those stored,
    /// those being written, and those out of the cache that a reader still holds. The eviction
    /// manager only counts the first, and the others last as long as a client makes them. A
    /// response that does not fit is not stored.
    pub fn with_body_budget(body_budget: usize) -> Self {
        MemCache {
            cached: Arc::new(RwLock::new(HashMap::new())),
            temp: Arc::new(RwLock::new(HashMap::new())),
            last_temp_id: AtomicU64::new(0),
            body_budget: Arc::new(Budget {
                limit: body_budget,
                spent: AtomicUsize::new(0),
                refusals: AtomicU64::new(0),
            }),
        }
    }

    /// Lorica: the bytes the bodies hold now of the budget of [`Self::with_body_budget`]: what is
    /// allocated for them, so a body being written may count for more than it has yet.
    pub fn body_bytes_held(&self) -> usize {
        self.body_budget.spent.load(Ordering::Relaxed)
    }

    /// Lorica: the responses not stored, since this cache was made, because the bodies held all
    /// they may.
    pub fn body_refusals(&self) -> u64 {
        self.body_budget.refusals.load(Ordering::Relaxed)
    }

    fn empty_body(&self) -> HeldBody {
        HeldBody {
            data: Vec::new(),
            held: Held {
                budget: self.body_budget.clone(),
                bytes: 0,
            },
        }
    }

    /// Remove all cached entries (both completed and in-progress).
    ///
    /// Returns the number of completed entries that were removed.
    pub fn clear_all(&self) -> usize {
        // The writes first: one that finishes in between then stores nothing.
        self.temp.write().clear();
        let mut cached = self.cached.write();
        let count = cached.len();
        cached.clear();
        count
    }
}

pub enum MemHitHandler {
    Complete(CompleteHit),
    Partial(PartialHit),
}

#[derive(Copy, Clone)]
enum PartialState {
    Partial(usize),
    Complete(usize),
}

pub struct CompleteHit {
    body: Bytes,
    weight: usize,
    done: bool,
    range_start: usize,
    range_end: usize,
}

impl CompleteHit {
    fn get(&mut self) -> Option<Bytes> {
        if self.done {
            None
        } else {
            self.done = true;
            Some(self.body.slice(self.range_start..self.range_end))
        }
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        if start >= self.body.len() {
            return Error::e_explain(
                ErrorType::InternalError,
                format!("seek start out of range {start} >= {}", self.body.len()),
            );
        }
        self.range_start = start;
        if let Some(end) = end {
            // end over the actual last byte is allowed, we just need to return the actual bytes
            self.range_end = std::cmp::min(self.body.len(), end);
        }
        // seek resets read so that one handler can be used for multiple ranges
        self.done = false;
        Ok(())
    }
}

pub struct PartialHit {
    body: Arc<RwLock<WrittenBody>>,
    bytes_written: watch::Receiver<PartialState>,
    bytes_read: usize,
}

impl PartialHit {
    async fn read(&mut self) -> Result<Option<Bytes>> {
        loop {
            let bytes_written = *self.bytes_written.borrow_and_update();
            let bytes_end = match bytes_written {
                PartialState::Partial(s) => s,
                PartialState::Complete(c) => {
                    // no more data will arrive
                    if c == self.bytes_read {
                        return Ok(None);
                    }
                    c
                }
            };
            assert!(bytes_end >= self.bytes_read);

            // more data available to read
            if bytes_end > self.bytes_read {
                let new_bytes = self.body.read().read(self.bytes_read, bytes_end);
                self.bytes_read += new_bytes.len();
                return Ok(Some(new_bytes));
            }

            // wait for more data
            if self.bytes_written.changed().await.is_err() {
                // Lorica: the write was given up before its end, so what was read is truncated
                return Error::e_explain(
                    ErrorType::ReadError,
                    "the response being cached was abandoned",
                );
            }
        }
    }
}

#[async_trait]
impl HandleHit for MemHitHandler {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        match self {
            Self::Complete(c) => Ok(c.get()),
            Self::Partial(p) => p.read().await,
        }
    }
    async fn finish(
        self: Box<Self>, // because self is always used as a trait object
        _storage: &'static (dyn storage::Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        match self {
            Self::Complete(_) => true,
            Self::Partial(_) => false, // TODO: support seeking in partial reads
        }
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        match self {
            Self::Complete(c) => c.seek(start, end),
            Self::Partial(_) => Error::e_explain(
                ErrorType::InternalError,
                "seek not supported for partial cache",
            ),
        }
    }

    fn should_count_access(&self) -> bool {
        match self {
            // avoid counting accesses for partial reads to keep things simple
            Self::Complete(_) => true,
            Self::Partial(_) => false,
        }
    }

    fn get_eviction_weight(&self) -> usize {
        match self {
            Self::Complete(c) => c.weight,
            // partial read cannot be estimated since body size is unknown
            Self::Partial(_) => 0,
        }
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

pub struct MemMissHandler {
    body: Arc<RwLock<WrittenBody>>,
    bytes_written: Arc<watch::Sender<PartialState>>,
    // these are used only in finish() to data from temp to cache
    key: String,
    temp_id: U64WriteId,
    // key -> cache object
    cache: Arc<RwLock<HashMap<String, CacheObject>>>,
    temp: Arc<RwLock<TempObjects>>,
}

#[async_trait]
impl HandleMiss for MemMissHandler {
    async fn write_body(&mut self, data: bytes::Bytes, eof: bool) -> Result<()> {
        let current_bytes = match *self.bytes_written.borrow() {
            PartialState::Partial(p) => p,
            PartialState::Complete(_) => panic!("already EOF"),
        };
        let written = current_bytes + data.len();
        self.body.write().append(&data)?;
        let new_state = if eof {
            PartialState::Complete(written)
        } else {
            PartialState::Partial(written)
        };
        self.bytes_written.send_replace(new_state);
        Ok(())
    }

    async fn finish(self: Box<Self>) -> Result<MissFinishType> {
        // Lorica: the end of the body may not have come with its last bytes, and a reader takes
        // a write that ends without it for an abandoned one.
        self.bytes_written.send_modify(|state| {
            if let PartialState::Partial(written) = *state {
                *state = PartialState::Complete(written);
            }
        });
        let body = self.body.write().complete();
        // Lorica: a purge or an eviction takes the object away while it is
        // written, and what it covers must not come back. The lock is held
        // across the insertion so that one cannot slip in between.
        let mut temp = self.temp.write();
        match remove_temp(&mut temp, &self.key, self.temp_id.into()) {
            Some(written) => {
                let cache_object = CacheObject {
                    meta: written.meta,
                    body,
                };
                let size = cache_object.weight(&self.key);
                self.cache.write().insert(self.key.clone(), cache_object);
                Ok(MissFinishType::Created(size))
            }
            // Nothing for the eviction manager to admit.
            None => Ok(MissFinishType::Appended(0, None)),
        }
    }

    fn streaming_write_tag(&self) -> Option<&[u8]> {
        Some(self.temp_id.as_bytes())
    }
}

impl Drop for MemMissHandler {
    fn drop(&mut self) {
        remove_temp(&mut self.temp.write(), &self.key, self.temp_id.into());
    }
}

/// Lorica: what a hit takes of an object under the lock of the cache. Its meta is decoded by
/// [`FoundObject::into_hit`] after the lock: a decompression there would hold every write back.
struct FoundObject {
    meta: BinaryMeta,
    reader: MemHitHandler,
}

impl FoundObject {
    fn written(temp_obj: &TempObject) -> Self {
        Self {
            meta: temp_obj.meta.clone(),
            reader: MemHitHandler::Partial(PartialHit {
                body: temp_obj.body.clone(),
                bytes_written: temp_obj.bytes_written.subscribe(),
                bytes_read: 0,
            }),
        }
    }

    fn stored(obj: &CacheObject, key: &str) -> Self {
        Self {
            meta: obj.meta.clone(),
            reader: MemHitHandler::Complete(CompleteHit {
                body: obj.body.clone(),
                weight: obj.weight(key),
                done: false,
                range_start: 0,
                range_end: obj.body.len(),
            }),
        }
    }

    fn into_hit(self) -> Result<(CacheMeta, HitHandler)> {
        let meta = CacheMeta::deserialize(&self.meta.0, &self.meta.1)?;
        Ok((meta, Box::new(self.reader)))
    }
}

#[async_trait]
impl Storage for MemCache {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<Option<(CacheMeta, HitHandler)>> {
        let hash = key.combined();
        // always prefer partial read otherwise fresh asset will not be visible on expired asset
        // until it is fully updated
        // no preference on which partial read we get (if there are multiple writers)
        let written = self
            .temp
            .read()
            .get(&hash)
            .and_then(|map| map.values().find(|obj| obj.readable_while_written))
            .map(FoundObject::written);
        // A write that finished in between is found here: `finish` holds the lock above until it
        // stored the object.
        let found = written.or_else(|| {
            self.cached
                .read()
                .get(&hash)
                .map(|obj| FoundObject::stored(obj, &hash))
        });
        found.map(FoundObject::into_hit).transpose()
    }

    async fn lookup_streaming_write(
        &'static self,
        key: &CacheKey,
        streaming_write_tag: Option<&[u8]>,
        _trace: &SpanHandle,
    ) -> Result<Option<(CacheMeta, HitHandler)>> {
        let hash = key.combined();
        let write_tag: U64WriteId = streaming_write_tag
            .expect("tag must be set during streaming write")
            .try_into()
            .expect("tag must be correct length");
        // Lorica: `None` for a write readers may not follow, or one a purge
        // took away since it began.
        let written = self
            .temp
            .read()
            .get(&hash)
            .and_then(|map| map.get(&write_tag.into()))
            .filter(|obj| obj.readable_while_written)
            .map(FoundObject::written);
        written.map(FoundObject::into_hit).transpose()
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<MissHandler> {
        let hash = key.combined();
        let declared_length = header_value_content_length(meta.headers().get(CONTENT_LENGTH));
        // The declared bytes are held from the start: once readers follow the write, there is no
        // giving it up. So a length that says nothing is no declared length.
        let mut body = self.empty_body();
        if let Some(length) = declared_length {
            body.reserve(length)?;
        }
        let temp_obj = TempObject::new(meta.serialize()?, declared_length.is_some(), body);
        let temp_id = self.last_temp_id.fetch_add(1, Ordering::Relaxed);
        let miss_handler = MemMissHandler {
            body: temp_obj.body.clone(),
            bytes_written: temp_obj.bytes_written.clone(),
            key: hash.clone(),
            cache: self.cached.clone(),
            temp: self.temp.clone(),
            temp_id: temp_id.into(),
        };
        self.temp
            .write()
            .entry(hash)
            .or_default()
            .insert(miss_handler.temp_id.into(), temp_obj);
        Ok(Box::new(miss_handler))
    }

    async fn purge(
        &'static self,
        key: &CompactCacheKey,
        _type: PurgeType,
        _trace: &SpanHandle,
    ) -> Result<bool> {
        // This usually purges the primary key because, without a lookup, the variance key is usually
        // empty
        let hash = key.combined();
        let temp_removed = self.temp.write().remove(&hash).is_some();
        let cache_removed = self.cached.write().remove(&hash).is_some();
        Ok(temp_removed || cache_removed)
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<bool> {
        let hash = key.combined();
        if let Some(obj) = self.cached.write().get_mut(&hash) {
            obj.meta = meta.serialize()?;
            Ok(true)
        } else {
            // Lorica: purged or evicted since it was looked up
            Ok(false)
        }
    }

    fn support_streaming_partial_write(&self) -> bool {
        true
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::trace::Span;
    use once_cell::sync::Lazy;

    fn gen_meta() -> CacheMeta {
        let mut header = ResponseHeader::build(200, None).unwrap();
        header.append_header("foo1", "bar1").unwrap();
        header.append_header("foo2", "bar2").unwrap();
        header.append_header("foo3", "bar3").unwrap();
        header.append_header("Server", "Lorica").unwrap();
        let internal = crate::meta::InternalMeta::default();
        CacheMeta(Box::new(crate::meta::CacheMetaInner {
            internal,
            header,
            extensions: http::Extensions::new(),
        }))
    }

    #[tokio::test]
    async fn test_write_then_read() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();

        let key1 = CacheKey::new("", "a", "1");
        let res = MEM_CACHE.lookup(&key1, span).await.unwrap();
        assert!(res.is_none());

        let cache_meta = gen_meta();

        let mut miss_handler = MEM_CACHE
            .get_miss_handler(&key1, &cache_meta, span)
            .await
            .unwrap();
        miss_handler
            .write_body(b"test1"[..].into(), false)
            .await
            .unwrap();
        miss_handler
            .write_body(b"test2"[..].into(), false)
            .await
            .unwrap();
        miss_handler.finish().await.unwrap();

        let (cache_meta2, mut hit_handler) = MEM_CACHE.lookup(&key1, span).await.unwrap().unwrap();
        assert_eq!(
            cache_meta.0.internal.fresh_until,
            cache_meta2.0.internal.fresh_until
        );

        let data = hit_handler.read_body().await.unwrap().unwrap();
        assert_eq!("test1test2", data);
        let data = hit_handler.read_body().await.unwrap();
        assert!(data.is_none());
    }

    #[tokio::test]
    async fn test_read_range() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();

        let key1 = CacheKey::new("", "a", "1");
        let res = MEM_CACHE.lookup(&key1, span).await.unwrap();
        assert!(res.is_none());

        let cache_meta = gen_meta();

        let mut miss_handler = MEM_CACHE
            .get_miss_handler(&key1, &cache_meta, span)
            .await
            .unwrap();
        miss_handler
            .write_body(b"test1test2"[..].into(), false)
            .await
            .unwrap();
        miss_handler.finish().await.unwrap();

        let (cache_meta2, mut hit_handler) = MEM_CACHE.lookup(&key1, span).await.unwrap().unwrap();
        assert_eq!(
            cache_meta.0.internal.fresh_until,
            cache_meta2.0.internal.fresh_until
        );

        // out of range
        assert!(hit_handler.seek(10000, None).is_err());

        assert!(hit_handler.seek(5, None).is_ok());
        let data = hit_handler.read_body().await.unwrap().unwrap();
        assert_eq!("test2", data);
        let data = hit_handler.read_body().await.unwrap();
        assert!(data.is_none());

        assert!(hit_handler.seek(4, Some(5)).is_ok());
        let data = hit_handler.read_body().await.unwrap().unwrap();
        assert_eq!("1", data);
        let data = hit_handler.read_body().await.unwrap();
        assert!(data.is_none());
    }

    #[tokio::test]
    async fn test_write_while_read() {
        use futures::FutureExt;

        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();

        let key1 = CacheKey::new("", "a", "1");
        let res = MEM_CACHE.lookup(&key1, span).await.unwrap();
        assert!(res.is_none());

        let mut cache_meta = gen_meta();
        cache_meta
            .response_header_mut()
            .insert_header("content-length", "10")
            .unwrap();

        let mut miss_handler = MEM_CACHE
            .get_miss_handler(&key1, &cache_meta, span)
            .await
            .unwrap();

        // first reader
        let (cache_meta1, mut hit_handler1) = MEM_CACHE.lookup(&key1, span).await.unwrap().unwrap();
        assert_eq!(
            cache_meta.0.internal.fresh_until,
            cache_meta1.0.internal.fresh_until
        );

        // No body to read
        let res = hit_handler1.read_body().now_or_never();
        assert!(res.is_none());

        miss_handler
            .write_body(b"test1"[..].into(), false)
            .await
            .unwrap();

        let data = hit_handler1.read_body().await.unwrap().unwrap();
        assert_eq!("test1", data);
        let res = hit_handler1.read_body().now_or_never();
        assert!(res.is_none());

        miss_handler
            .write_body(b"test2"[..].into(), false)
            .await
            .unwrap();
        let data = hit_handler1.read_body().await.unwrap().unwrap();
        assert_eq!("test2", data);

        // second reader
        let (cache_meta2, mut hit_handler2) = MEM_CACHE.lookup(&key1, span).await.unwrap().unwrap();
        assert_eq!(
            cache_meta.0.internal.fresh_until,
            cache_meta2.0.internal.fresh_until
        );

        let data = hit_handler2.read_body().await.unwrap().unwrap();
        assert_eq!("test1test2", data);
        let res = hit_handler2.read_body().now_or_never();
        assert!(res.is_none());

        let res = hit_handler1.read_body().now_or_never();
        assert!(res.is_none());

        miss_handler.finish().await.unwrap();

        let data = hit_handler1.read_body().await.unwrap();
        assert!(data.is_none());
        let data = hit_handler2.read_body().await.unwrap();
        assert!(data.is_none());
    }

    #[tokio::test]
    async fn test_purge_partial() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let cache = &MEM_CACHE;

        let key = CacheKey::new("", "a", "1").to_compact();
        let hash = key.combined();
        let meta = (
            "meta_key".as_bytes().to_vec(),
            "meta_value".as_bytes().to_vec(),
        );

        let temp_obj = TempObject::new(meta, true, cache.empty_body());
        let mut map = HashMap::new();
        map.insert(0, temp_obj);
        cache.temp.write().insert(hash.clone(), map);

        assert!(cache.temp.read().contains_key(&hash));

        let result = cache
            .purge(&key, PurgeType::Invalidation, &Span::inactive().handle())
            .await;
        assert!(result.is_ok());

        assert!(!cache.temp.read().contains_key(&hash));
    }

    #[tokio::test]
    async fn test_purge_complete() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let cache = &MEM_CACHE;

        let key = CacheKey::new("", "a", "1").to_compact();
        let hash = key.combined();
        let meta = (
            "meta_key".as_bytes().to_vec(),
            "meta_value".as_bytes().to_vec(),
        );
        let body = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 0];
        let cache_obj = CacheObject {
            meta,
            body: Bytes::from(body),
        };
        cache.cached.write().insert(hash.clone(), cache_obj);

        assert!(cache.cached.read().contains_key(&hash));

        let result = cache
            .purge(&key, PurgeType::Invalidation, &Span::inactive().handle())
            .await;
        assert!(result.is_ok());

        assert!(!cache.cached.read().contains_key(&hash));
    }

    /// Lorica: until it is complete, a response of undeclared length is
    /// not there for readers, who get the one it replaces if any.
    #[tokio::test]
    async fn a_write_of_undeclared_length_is_not_read_while_it_goes_on() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let key = CacheKey::new("", "undeclared", "1");
        for (previous, body) in [(None, "first"), (Some("first"), "second")] {
            let mut writer = MEM_CACHE
                .get_miss_handler(&key, &gen_meta(), span)
                .await
                .unwrap();
            writer
                .write_body(Bytes::from_static(body.as_bytes()), false)
                .await
                .unwrap();
            let own = MEM_CACHE
                .lookup_streaming_write(&key, writer.streaming_write_tag(), span)
                .await
                .unwrap();
            assert!(own.is_none(), "{body}: its own reader");
            let found = match MEM_CACHE.lookup(&key, span).await.unwrap() {
                Some((_, mut reader)) => reader.read_body().await.unwrap(),
                None => None,
            };
            assert_eq!(found.as_deref(), previous.map(str::as_bytes), "{body}");

            writer.finish().await.unwrap();
            let (_, mut reader) = MEM_CACHE.lookup(&key, span).await.unwrap().unwrap();
            assert_eq!(reader.read_body().await.unwrap().unwrap(), body);
        }
    }

    /// Lorica: a purge, or the eviction of the object a write replaces,
    /// while the write is going on.
    #[tokio::test]
    async fn a_write_purged_while_it_goes_on_finishes_and_stores_nothing() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        for clear_everything in [false, true] {
            let key = CacheKey::new("", "purged-in-flight", "1");
            let mut writer = MEM_CACHE
                .get_miss_handler(&key, &gen_meta(), span)
                .await
                .unwrap();
            writer.write_body(b"old"[..].into(), false).await.unwrap();
            if clear_everything {
                MEM_CACHE.clear_all();
            } else {
                MEM_CACHE
                    .purge(&key.to_compact(), PurgeType::Invalidation, span)
                    .await
                    .unwrap();
            }
            writer.write_body(b"er"[..].into(), true).await.unwrap();
            writer.finish().await.unwrap();
            assert!(MEM_CACHE.lookup(&key, span).await.unwrap().is_none());
        }
    }

    /// Lorica: a reader that follows a write tells one given up from one
    /// completed, or a truncated response would pass for a whole one.
    #[tokio::test]
    async fn a_reader_of_an_abandoned_write_gets_an_error() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let mut meta = gen_meta();
        meta.response_header_mut()
            .insert_header("content-length", "10")
            .unwrap();

        for completed in [true, false] {
            let key = CacheKey::new("", format!("completed {completed}"), "1");
            let mut write = MEM_CACHE.get_miss_handler(&key, &meta, span).await.unwrap();
            let (_, mut reader) = MEM_CACHE.lookup(&key, span).await.unwrap().unwrap();
            write.write_body(b"test1"[..].into(), false).await.unwrap();
            assert_eq!(reader.read_body().await.unwrap().unwrap(), "test1");
            if completed {
                // The end of the body may only show when the write finishes.
                write.finish().await.unwrap();
                assert!(reader.read_body().await.unwrap().is_none());
            } else {
                drop(write);
                assert!(reader.read_body().await.is_err());
            }
        }
    }

    /// Lorica: an entry counts for all it takes, whatever its body.
    #[tokio::test]
    async fn an_entry_weighs_more_than_its_body() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let mut long_header = gen_meta();
        // Headers are stored compressed: nothing here repeats.
        let value: String = (1..=1_024u32)
            .map(|i| format!("{:08x}", i.wrapping_mul(2_654_435_761)))
            .collect();
        long_header
            .response_header_mut()
            .insert_header("location", value)
            .unwrap();
        for (name, meta, body, at_least) in [
            ("empty", gen_meta(), 0, ENTRY_OVERHEAD),
            ("header", long_header, 0, ENTRY_OVERHEAD + 2_048),
            ("body", gen_meta(), 1_000, ENTRY_OVERHEAD + 1_000),
        ] {
            let key = CacheKey::new("", name, "1");
            let mut write = MEM_CACHE.get_miss_handler(&key, &meta, span).await.unwrap();
            write.write_body(vec![0; body].into(), true).await.unwrap();
            let MissFinishType::Created(admitted) = write.finish().await.unwrap() else {
                panic!("{name}: not stored");
            };
            assert!(admitted > at_least, "{name}: {admitted}");
            let (_, hit) = MEM_CACHE.lookup(&key, span).await.unwrap().unwrap();
            assert_eq!(hit.get_eviction_weight(), admitted, "{name}: on a hit");
        }
    }

    /// Lorica: the readers of an object share its body.
    #[tokio::test]
    async fn a_hit_copies_nothing() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let key = CacheKey::new("", "shared", "1");
        let mut write = MEM_CACHE
            .get_miss_handler(&key, &gen_meta(), span)
            .await
            .unwrap();
        write.write_body(vec![7; 1_000].into(), true).await.unwrap();
        write.finish().await.unwrap();
        let mut bodies = Vec::new();
        for _ in 0..2 {
            let (_, mut hit) = MEM_CACHE.lookup(&key, span).await.unwrap().unwrap();
            bodies.push(hit.read_body().await.unwrap().unwrap());
        }
        assert_eq!(bodies[0].as_ptr(), bodies[1].as_ptr());
    }

    /// Lorica: a body counts from its first byte until nobody has it any more.
    #[tokio::test]
    async fn bodies_share_one_budget_as_long_as_a_reader_has_them() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(|| MemCache::with_body_budget(100));
        let span = &Span::inactive().handle();
        let key = |name: &str| CacheKey::new("", name, "1");
        let mut declaring = gen_meta();
        declaring
            .response_header_mut()
            .insert_header("content-length", "60")
            .unwrap();

        // A declared length is held at once, before its first byte.
        let first = MEM_CACHE
            .get_miss_handler(&key("first"), &declaring, span)
            .await
            .unwrap();
        let Err(refusal) = MEM_CACHE
            .get_miss_handler(&key("second"), &declaring, span)
            .await
        else {
            panic!("more than the budget was admitted");
        };
        assert_eq!(
            NoCacheReason::for_write_error(&refusal),
            NoCacheReason::StorageFull
        );
        assert_eq!(MEM_CACHE.body_refusals(), 1);
        // Any other is held as it comes.
        let mut third = MEM_CACHE
            .get_miss_handler(&key("third"), &gen_meta(), span)
            .await
            .unwrap();
        third.write_body(vec![0; 40].into(), false).await.unwrap();
        let refusal = third
            .write_body(vec![0; 1].into(), false)
            .await
            .unwrap_err();
        assert_eq!(
            NoCacheReason::for_write_error(&refusal),
            NoCacheReason::StorageFull
        );
        assert_eq!(MEM_CACHE.body_refusals(), 2);

        drop(first);
        third.write_body(vec![0; 60].into(), true).await.unwrap();
        let spent = || MEM_CACHE.body_bytes_held();
        let (_, mut follower) = {
            // Reads the write it began to follow, then the body the cache keeps of it.
            let temp = MEM_CACHE.temp.read();
            let written = temp.values().next().unwrap().values().next().unwrap();
            FoundObject::written(written).into_hit().unwrap()
        };
        third.finish().await.unwrap();
        let (_, mut stored) = MEM_CACHE
            .lookup(&key("third"), span)
            .await
            .unwrap()
            .unwrap();
        MEM_CACHE.clear_all();
        assert_eq!(spent(), 100);
        let read = follower.read_body().await.unwrap().unwrap();
        assert_eq!(read, stored.read_body().await.unwrap().unwrap());
        assert_eq!(read.len(), 100);
        drop((follower, stored));
        assert_eq!(spent(), 100);
        drop(read);
        assert_eq!(spent(), 0);
    }

    /// Lorica: what is allocated counts, not what is written yet, and a declared length is
    /// allocated once.
    #[tokio::test]
    async fn a_body_holds_what_is_allocated_for_it() {
        const PIECES: usize = 9;
        const PIECE: usize = 1_000;
        for declared in [true, false] {
            static MEM_CACHE: Lazy<MemCache> = Lazy::new(|| MemCache::with_body_budget(1 << 20));
            let span = &Span::inactive().handle();
            let mut meta = gen_meta();
            if declared {
                meta.response_header_mut()
                    .insert_header("content-length", (PIECES * PIECE).to_string())
                    .unwrap();
            }
            let key = CacheKey::new("", format!("allocated {declared}"), "1");
            let mut write = MEM_CACHE.get_miss_handler(&key, &meta, span).await.unwrap();
            let allocation = || {
                let temp = MEM_CACHE.temp.read();
                let written = temp.values().next().unwrap().values().next().unwrap();
                let body = written.body.read();
                let WrittenBody::Growing(body) = &*body else {
                    panic!("still being written");
                };
                (body.data.as_ptr(), body.data.capacity())
            };
            let first = allocation();
            for _ in 0..PIECES {
                assert_eq!(MEM_CACHE.body_bytes_held(), allocation().1);
                write
                    .write_body(vec![0; PIECE].into(), false)
                    .await
                    .unwrap();
            }
            assert_eq!(MEM_CACHE.body_bytes_held(), allocation().1);
            if declared {
                assert_eq!(first, allocation(), "moved");
                assert_eq!(first.1, PIECES * PIECE);
            }
            write.finish().await.unwrap();
            assert_eq!(MEM_CACHE.body_bytes_held(), PIECES * PIECE);
            MEM_CACHE.clear_all();
            assert_eq!(MEM_CACHE.body_bytes_held(), 0);
        }
    }

    /// Lorica: a length that cannot be read is none: nothing is held for it, so readers may not
    /// follow the write.
    #[tokio::test]
    async fn an_unreadable_length_is_not_a_declared_one() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        for length in ["ten", "-1", ""] {
            let mut meta = gen_meta();
            meta.response_header_mut()
                .insert_header("content-length", length)
                .unwrap();
            let key = CacheKey::new("", format!("length {length}"), "1");
            let write = MEM_CACHE.get_miss_handler(&key, &meta, span).await.unwrap();
            assert_eq!(MEM_CACHE.body_bytes_held(), 0, "{length:?}");
            let follower = MEM_CACHE
                .lookup_streaming_write(&key, write.streaming_write_tag(), span)
                .await
                .unwrap();
            assert!(follower.is_none(), "{length:?}");
        }
    }

    /// Lorica: a reader far behind the write takes it a piece at a time.
    #[tokio::test]
    async fn a_reader_behind_the_write_copies_little_at_once() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let key = CacheKey::new("", "behind", "1");
        let body: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let mut meta = gen_meta();
        meta.response_header_mut()
            .insert_header("content-length", body.len().to_string())
            .unwrap();
        let mut write = MEM_CACHE.get_miss_handler(&key, &meta, span).await.unwrap();
        write.write_body(body.clone().into(), true).await.unwrap();
        let (_, mut follower) = MEM_CACHE.lookup(&key, span).await.unwrap().unwrap();
        let mut read = Vec::new();
        while let Some(piece) = follower.read_body().await.unwrap() {
            assert!(piece.len() <= PARTIAL_READ_MAX);
            read.extend_from_slice(&piece);
        }
        assert_eq!(read, body);
    }

    /// Lorica: a purge can take the object away while the origin is asked
    /// whether it is still current.
    #[tokio::test]
    async fn refreshing_a_purged_object_stores_nothing() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        let key = CacheKey::new("", "purged", "1");
        assert!(!MEM_CACHE
            .update_meta(&key, &gen_meta(), span)
            .await
            .unwrap());
        assert!(MEM_CACHE.lookup(&key, span).await.unwrap().is_none());
    }

    /// Lorica: neither a finished write nor an abandoned one leaves
    /// anything behind under its key.
    #[tokio::test]
    async fn a_write_that_ends_leaves_no_temporary_entry() {
        static MEM_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);
        let span = &Span::inactive().handle();
        for finished in [true, false] {
            let key = CacheKey::new("", format!("ends-{finished}"), "1");
            let mut writer = MEM_CACHE
                .get_miss_handler(&key, &gen_meta(), span)
                .await
                .unwrap();
            writer.write_body(b"body"[..].into(), true).await.unwrap();
            if finished {
                writer.finish().await.unwrap();
            } else {
                drop(writer);
            }
            assert!(MEM_CACHE.temp.read().is_empty(), "finished: {finished}");
        }
    }
}
