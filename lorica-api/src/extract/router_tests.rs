//! A request the extractors refuse, through the real routers: the
//! management API behind the dashboard's session, and the automation
//! plane behind a bearer token. Each answers the JSON error envelope
//! with axum's status, never a plain-text body.

use crate::automation::build_automation_router;
use crate::automation::test_support::a_node_with_something_to_write;
use crate::extract::UNSUPPORTED_MEDIA_TYPE;
use crate::server::build_router;
use crate::tests::{setup_admin_and_login, test_state};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use tower::ServiceExt;

/// One malformed request and what it must answer.
struct Refused {
    what: &'static str,
    content_type: Option<&'static str>,
    body: String,
    status: StatusCode,
    code: &'static str,
    /// A fragment the message must carry, naming the problem.
    names: Option<&'static str>,
}

/// The four refusals of a body built from `valid`, a JSON object the
/// endpoint would read: `valid` plus an unknown field, `valid` with
/// `typed_field` set to a value of the wrong type, the body cut short,
/// and `valid` sent without a `Content-Type`.
fn refusals_of(valid: &serde_json::Value, typed_field: &'static str) -> Vec<Refused> {
    let mut with_unknown = valid.clone();
    with_unknown["no_such_field"] = serde_json::json!(true);
    let mut with_wrong_type = valid.clone();
    with_wrong_type[typed_field] = serde_json::json!({ "not": "this" });
    let whole = valid.to_string();
    vec![
        Refused {
            what: "an unknown field",
            content_type: Some("application/json"),
            body: with_unknown.to_string(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "unprocessable_entity",
            names: Some("no_such_field"),
        },
        Refused {
            what: "a wrong type",
            content_type: Some("application/json"),
            body: with_wrong_type.to_string(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "unprocessable_entity",
            names: Some(typed_field),
        },
        Refused {
            what: "malformed JSON",
            content_type: Some("application/json"),
            body: whole[..whole.len() - 1].to_string(),
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            names: None,
        },
        Refused {
            what: "a missing content type",
            content_type: None,
            body: whole,
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: UNSUPPORTED_MEDIA_TYPE,
            names: None,
        },
    ]
}

async fn assert_refused(
    router: Router,
    method: &str,
    uri: &str,
    credential: (&str, &str),
    refused: &Refused,
) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(credential.0, credential.1);
    if let Some(content_type) = refused.content_type {
        request = request.header("Content-Type", content_type);
    }
    let response = router
        .oneshot(
            request
                .body(Body::from(refused.body.clone()))
                .expect("test setup"),
        )
        .await
        .expect("test setup");
    let what = refused.what;
    assert_eq!(response.status(), refused.status, "{method} {uri}, {what}");
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.starts_with("application/json"),
        "{method} {uri}, {what}: answered `{content_type}`"
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "{method} {uri}, {what}: not JSON ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    assert_eq!(
        json["error"]["code"], refused.code,
        "{method} {uri}, {what}"
    );
    let message = json["error"]["message"].as_str().unwrap_or_default();
    assert!(!message.is_empty(), "{method} {uri}, {what}: no message");
    if let Some(fragment) = refused.names {
        assert!(
            message.contains(fragment),
            "{method} {uri}, {what}: the message does not name `{fragment}`: {message}"
        );
    }
}

#[tokio::test]
async fn the_management_api_answers_a_refused_body_with_the_json_envelope() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let stream = serde_json::json!({
        "name": "refused-body",
        "protocol": "tcp",
        "listen_address": "127.0.0.1",
        "port_first": 9000,
    });
    let acknowledgement = serde_json::json!({ "up_to": "2026-12-01T00:00:00Z" });
    for (uri, valid, typed_field) in [
        ("/api/v1/streams", &stream, "port_first"),
        (
            "/api/v1/notifications/history/acknowledge",
            &acknowledgement,
            "up_to",
        ),
    ] {
        for refused in refusals_of(valid, typed_field) {
            let router = build_router(state.clone(), session_store.clone(), rate_limiter.clone());
            assert_refused(router, "POST", uri, ("Cookie", &cookie), &refused).await;
        }
    }
}

#[tokio::test]
async fn the_automation_plane_answers_a_refused_body_with_the_json_envelope() {
    let f = a_node_with_something_to_write().await;

    let binding = serde_json::json!({ "certificate_id": "" });
    for refused in refusals_of(&binding, "certificate_id") {
        let router = build_automation_router(f.state.clone());
        assert_refused(
            router,
            "PUT",
            "/automation/v1/routes/no-such-route/certificate",
            ("Authorization", &f.bearer),
            &refused,
        )
        .await;
    }
}

/// A refusal of the path, the query string or the upload, which reads
/// the same whatever the body: the request is refused before the body
/// is looked at, or the body is the wrong kind.
fn refused_with(
    what: &'static str,
    content_type: &'static str,
    body: &str,
    names: Option<&'static str>,
) -> Refused {
    Refused {
        what,
        content_type: Some(content_type),
        body: body.to_string(),
        status: StatusCode::BAD_REQUEST,
        code: "bad_request",
        names,
    }
}

#[tokio::test]
async fn the_management_api_answers_a_refused_path_query_or_upload_with_the_json_envelope() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    for (method, uri, refused) in [
        (
            "PUT",
            "/api/v1/waf/rules/seven",
            refused_with(
                "a path segment that is not a rule number",
                "application/json",
                r#"{"enabled":true}"#,
                Some("seven"),
            ),
        ),
        (
            "GET",
            "/api/v1/audit?limit=many",
            refused_with(
                "a query parameter of the wrong type",
                "application/json",
                "",
                Some("limit"),
            ),
        ),
        (
            "POST",
            "/api/v1/system/upgrade",
            refused_with(
                "an upload that is not multipart",
                "application/json",
                "{}",
                None,
            ),
        ),
    ] {
        let router = build_router(state.clone(), session_store.clone(), rate_limiter.clone());
        assert_refused(router, method, uri, ("Cookie", &cookie), &refused).await;
    }
}

#[tokio::test]
async fn the_automation_plane_answers_a_refused_query_with_the_json_envelope() {
    let f = a_node_with_something_to_write().await;

    let router = build_automation_router(f.state.clone());
    assert_refused(
        router,
        "PUT",
        "/automation/v1/routes/no-such-route/certificate?dry_run=true&bogus=1",
        ("Authorization", &f.bearer),
        &refused_with(
            "a query key `DryRunQuery` does not know",
            "application/json",
            r#"{"certificate_id":""}"#,
            Some("bogus"),
        ),
    )
    .await;
}
