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
//! route's body rewrite can still run. Both ask here, so they apply one
//! rule.

use std::time::Duration;

use lorica_cache::cache_control::CacheControl;
use lorica_cache::filters::resp_cacheable;
use lorica_cache::{CacheMeta, CacheMetaDefaults, NoCacheReason, RespCacheable};
use lorica_config::models::Route;
use lorica_core::protocols::http::v1::common::header_value_content_length;
use lorica_http::ResponseHeader;

/// How long a response stays fresh when the origin sent a `Cache-Control`
/// that does not say.
fn default_freshness(status: http::StatusCode) -> Option<Duration> {
    matches!(status.as_u16(), 200 | 301).then_some(Duration::from_secs(300))
}

/// Whether the cache of `route` stores `response`.
///
/// A response that sets a cookie or varies on everything (`Vary: *`) was
/// made for one client and never is. For any other, `Cache-Control` decides
/// when the origin sends it; when it sends none, a 200 or 301 is stored
/// with the route's TTL. The stale windows are the route's unless the
/// origin sets its own. The size cap is not judged here
/// ([`over_cache_cap`]).
pub(crate) fn cache_admission(route: Option<&Route>, response: &ResponseHeader) -> RespCacheable {
    let varies_on_everything = response
        .headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .any(|name| name.trim() == "*");
    if varies_on_everything || response.headers.contains_key(http::header::SET_COOKIE) {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    }
    let stale_while_revalidate_s = route.map_or(10, |r| r.stale_while_revalidate_s.max(0) as u32);
    let stale_if_error_s = route.map_or(60, |r| r.stale_if_error_s.max(0) as u32);
    let cache_control = CacheControl::from_resp_headers(response);
    if cache_control.is_some() {
        return resp_cacheable(
            cache_control.as_ref(),
            response.clone(),
            false, // auth requests already filtered in request_cache_filter
            &CacheMetaDefaults::new(
                default_freshness,
                stale_while_revalidate_s,
                stale_if_error_s,
            ),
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
        stale_while_revalidate_s,
        stale_if_error_s,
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
    fn a_response_made_for_one_client_is_not_stored() {
        for (name, value) in [
            ("set-cookie", "sid=x"),
            ("vary", "*"),
            ("vary", "origin, *"),
        ] {
            for cache_control in [None, Some("public, max-age=60")] {
                let mut response = declaring(None);
                response
                    .insert_header(name, value)
                    .expect("test setup: header");
                if let Some(value) = cache_control {
                    response
                        .insert_header(http::header::CACHE_CONTROL, value)
                        .expect("test setup: cache-control");
                }
                assert!(
                    matches!(
                        cache_admission(None, &response),
                        RespCacheable::Uncacheable(_)
                    ),
                    "{name}: {value}, {cache_control:?}"
                );
            }
        }
    }

    #[test]
    fn the_stale_windows_are_the_routes_unless_the_backend_sets_them() {
        let mut route = crate::proxy_wiring::tests::make_route("r1", "app.example.com", "/", true);
        route.stale_while_revalidate_s = 0;
        route.stale_if_error_s = 0;
        for (cache_control, stale) in [
            (None, false),
            (Some("max-age=60"), false),
            (
                Some("max-age=60, stale-while-revalidate=9, stale-if-error=9"),
                true,
            ),
        ] {
            let mut response = declaring(None);
            if let Some(value) = cache_control {
                response
                    .insert_header(http::header::CACHE_CONTROL, value)
                    .expect("test setup: cache-control");
            }
            let RespCacheable::Cacheable(meta) = cache_admission(Some(&route), &response) else {
                panic!("{cache_control:?}: not admitted");
            };
            let expired = meta.fresh_until() + Duration::from_secs(1);
            assert_eq!(
                meta.serve_stale_while_revalidate(expired),
                stale,
                "{cache_control:?}"
            );
            assert_eq!(
                meta.serve_stale_if_error(expired),
                stale,
                "{cache_control:?}"
            );
        }
    }

    #[test]
    fn a_response_that_says_no_cache_is_never_served_stale() {
        for (cache_control, stale) in [
            ("no-cache", false),
            (
                "no-cache, stale-while-revalidate=30, stale-if-error=30",
                false,
            ),
            ("max-age=60", true),
        ] {
            let mut response = declaring(None);
            response
                .insert_header(http::header::CACHE_CONTROL, cache_control)
                .expect("test setup: cache-control");
            let RespCacheable::Cacheable(meta) = cache_admission(None, &response) else {
                panic!("{cache_control}: not admitted");
            };
            // Just expired: inside both stale windows when there are any.
            let expired = meta.fresh_until() + Duration::from_secs(1);
            assert_eq!(
                meta.serve_stale_while_revalidate(expired),
                stale,
                "{cache_control}"
            );
            assert_eq!(meta.serve_stale_if_error(expired), stale, "{cache_control}");
        }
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
