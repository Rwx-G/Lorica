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

//! Whether a route's cache stores a response, decided on its header.
//!
//! Two callers ask: the cache itself (`response_cache_filter`), and the
//! compression hook, which runs just before it and must know whether the
//! route's body rewrite can still run. Both ask here, so they cannot
//! disagree.

use std::time::Duration;

use lorica_cache::cache_control::CacheControl;
use lorica_cache::filters::resp_cacheable;
use lorica_cache::{CacheMeta, NoCacheReason, RespCacheable};
use lorica_config::models::Route;
use lorica_core::protocols::http::v1::common::header_value_content_length;
use lorica_http::ResponseHeader;

use super::CACHE_DEFAULTS_5MIN;

/// Whether the cache of `route` stores `response`.
///
/// When the origin sends `Cache-Control`, it decides alone. When it sends
/// none, a 200 or 301 is stored with the route's TTL and stale windows.
/// The size cap is not judged here ([`over_cache_cap`]).
pub(crate) fn cache_admission(route: Option<&Route>, response: &ResponseHeader) -> RespCacheable {
    let cache_control = CacheControl::from_resp_headers(response);
    if cache_control.is_some() {
        return resp_cacheable(
            cache_control.as_ref(),
            response.clone(),
            false, // auth requests already filtered in request_cache_filter
            &CACHE_DEFAULTS_5MIN,
        );
    }

    let status = response.status.as_u16();
    if status != 200 && status != 301 {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    }
    let now = std::time::SystemTime::now();
    let ttl_s = route.map_or(300, |r| r.cache_ttl_s as u64);
    RespCacheable::Cacheable(CacheMeta::new(
        now + Duration::from_secs(ttl_s),
        now,
        route.map_or(10, |r| r.stale_while_revalidate_s.max(0) as u32),
        route.map_or(60, |r| r.stale_if_error_s.max(0) as u32),
        response.clone(),
    ))
}

/// Whether `response` declares a body over `cap`, the route's
/// `cache_max_bytes`. A body of undeclared length is not known to be.
pub(crate) fn over_cache_cap(cap: Option<usize>, response: &ResponseHeader) -> bool {
    let declared = header_value_content_length(response.headers.get(http::header::CONTENT_LENGTH));
    matches!((cap, declared), (Some(cap), Some(length)) if length > cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declaring(length: Option<usize>) -> ResponseHeader {
        let mut response = ResponseHeader::build(200, None).expect("test setup: header");
        if let Some(length) = length {
            response
                .insert_header(http::header::CONTENT_LENGTH, length.to_string())
                .expect("test setup: length");
        }
        response
    }

    #[test]
    fn only_a_declared_length_past_the_cap_is_over_it() {
        assert!(!over_cache_cap(Some(100), &declaring(Some(100))));
        assert!(over_cache_cap(Some(100), &declaring(Some(101))));
        assert!(!over_cache_cap(Some(100), &declaring(None)));
        assert!(!over_cache_cap(None, &declaring(Some(101))));
    }

    #[test]
    fn the_origin_s_cache_control_decides_over_the_route() {
        let mut response = declaring(Some(10));
        assert!(matches!(
            cache_admission(None, &response),
            RespCacheable::Cacheable(_)
        ));
        response
            .insert_header(http::header::CACHE_CONTROL, "no-store")
            .expect("test setup: cache-control");
        assert!(matches!(
            cache_admission(None, &response),
            RespCacheable::Uncacheable(_)
        ));
    }

    #[test]
    fn an_error_without_cache_control_is_not_stored() {
        let mut response = declaring(Some(10));
        response
            .set_status(404)
            .expect("test setup: a valid status");
        assert!(matches!(
            cache_admission(None, &response),
            RespCacheable::Uncacheable(NoCacheReason::OriginNotCache)
        ));
    }
}
