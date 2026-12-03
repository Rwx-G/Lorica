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

//! A route SLA config edited after a worker started reaches that
//! worker's collector on the next reload.
//!
//! Its own test binary because the registration is process-wide: a
//! test beside the others in the library would race every other test
//! that reloads against a different store.

use std::sync::Arc;

use chrono::{Duration, Utc};
use lorica_bench::SlaCollector;
use lorica_config::models::Route;
use lorica_config::ConfigStore;
use tokio::sync::Mutex;

fn route(id: &str) -> Route {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "hostname": format!("{id}.example.com"),
        "path_prefix": "/",
        "certificate_id": null,
        "load_balancing": "round_robin",
        "waf_enabled": false,
        "waf_mode": "detection",
        "enabled": true,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    }))
    .expect("test setup: a route with every defaulted field left out")
}

#[tokio::test]
async fn a_worker_judges_against_the_sla_config_edited_after_it_started() {
    let store = ConfigStore::open_in_memory().expect("test setup: store opens");
    store.create_route(&route("r1")).expect("test setup: route");
    let store = Arc::new(Mutex::new(store));

    // What a worker does at start.
    let collector = Arc::new(SlaCollector::new());
    collector.load_configs(&*store.lock().await);
    lorica::reload::register_route_sla_collector(Arc::clone(&collector));

    // The dashboard narrows the success range so a 404 now fails.
    {
        let s = store.lock().await;
        let mut config = s.get_sla_config("r1").expect("config");
        assert!(
            config.is_success(404, 1),
            "test setup: the default range counts a 404 as a success"
        );
        config.success_status_max = 299;
        s.upsert_sla_config(&config).expect("config write");
    }

    // What the worker's reload commit runs.
    lorica::reload::apply_per_process_reload_state(&store).await;

    collector.record("r1", 404, 1);
    let s = store.lock().await;
    collector.flush_all(&s);
    let now = Utc::now();
    let buckets = s
        .query_sla_buckets(
            "r1",
            &(now - Duration::hours(1)),
            &(now + Duration::hours(1)),
            "passive",
        )
        .expect("buckets");
    let requests: i64 = buckets.iter().map(|b| b.request_count).sum();
    let successes: i64 = buckets.iter().map(|b| b.success_count).sum();
    assert_eq!(requests, 1);
    assert_eq!(successes, 0, "the 404 was judged against the stale range");
}
