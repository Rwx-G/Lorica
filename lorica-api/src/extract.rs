//! The extractors every handler reads its request through: the JSON
//! body, the path parameters, the query string and a multipart upload.
//!
//! axum's own extractors answer a request they cannot read with a
//! plain-text 4xx, while every other refusal of this API, and the
//! OpenAPI documents that describe them, is the JSON [`ApiError`]
//! envelope. A client then had to parse two shapes, and the dashboard
//! showed "invalid response" instead of the field it got wrong. Each
//! wrapper here is the axum extractor with its rejection mapped onto
//! that envelope, keeping axum's classification of the status.
//!
//! `axum::Json` stays the response type; only extraction goes through
//! here. `tests/extractors.rs` fails when a handler extracts through a
//! bare axum `Json`, `Path`, `Query` or `Multipart` again, so the
//! mapping cannot be bypassed by one new endpoint.

use axum::extract::multipart::MultipartError;
use axum::extract::{
    FromRequest, FromRequestParts, Multipart, OptionalFromRequest, Path, Query, Request,
};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::Json;
use serde::de::DeserializeOwned;

use crate::error::ApiError;

/// The envelope `code` of a body sent without the content type its
/// extractor reads: `application/json` (or a `+json` suffix) for a JSON
/// body (415).
pub const UNSUPPORTED_MEDIA_TYPE: &str = "unsupported_media_type";

/// The envelope `code` of a body over the route's size limit (413).
pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";

/// The envelope `code` of a refusal axum classifies under a status this
/// mapping has no named variant for. axum's rejections are
/// `#[non_exhaustive]`; a status one adds later keeps its number and
/// still answers the envelope.
pub const REQUEST_REFUSED: &str = "request_refused";

/// The [`ApiError`] a refusal with axum's `status` and text answers. A
/// 5xx is axum saying the route and its extractor disagree, a bug of
/// ours rather than of the request, so it is an `Internal` whose detail
/// is logged and never sent.
fn refused(status: StatusCode, message: String) -> ApiError {
    match status {
        StatusCode::UNPROCESSABLE_ENTITY => ApiError::Unprocessable(message),
        StatusCode::BAD_REQUEST => ApiError::BadRequest(message),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ApiError::coded(status, UNSUPPORTED_MEDIA_TYPE, message)
        }
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::coded(status, PAYLOAD_TOO_LARGE, message),
        status if status.is_server_error() => ApiError::Internal(message),
        _ => ApiError::coded(status, REQUEST_REFUSED, message),
    }
}

/// A JSON request body, deserialised as `axum::Json` does it, whose
/// rejection is the API's JSON error envelope.
///
/// - a body that parses but does not fit the type (an unknown field on
///   a `deny_unknown_fields` struct, a wrong type, a missing field) is
///   `422 unprocessable_entity`, and the message names the field;
/// - a body that is not JSON is `400 bad_request`;
/// - a request without a JSON `Content-Type` is `415
///   unsupported_media_type`;
/// - a body over the route's limit is `413 payload_too_large`.
///
/// As `Option<JsonBody<T>>` it is absent when the request carries no
/// `Content-Type` at all, as `Option<axum::Json<T>>` is.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonBody<T>(pub T);

impl<T, S> FromRequest<S> for JsonBody<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        <Json<T> as FromRequest<S>>::from_request(req, state)
            .await
            .map(|Json(value)| JsonBody(value))
            .map_err(|rejection| refused(rejection.status(), rejection.body_text()))
    }
}

impl<T, S> OptionalFromRequest<S> for JsonBody<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        <Json<T> as OptionalFromRequest<S>>::from_request(req, state)
            .await
            .map(|body| body.map(|Json(value)| JsonBody(value)))
            .map_err(|rejection| refused(rejection.status(), rejection.body_text()))
    }
}

/// The route's path parameters, deserialised as `axum::extract::Path`
/// does it. A segment that does not parse as its type (`abc` for a
/// number) is `400 bad_request` naming the value; a route whose
/// parameters do not match the type is a 500 `internal_error`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PathParams<T>(pub T);

impl<T, S> FromRequestParts<S> for PathParams<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        <Path<T> as FromRequestParts<S>>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| PathParams(value))
            .map_err(|rejection| refused(rejection.status(), rejection.body_text()))
    }
}

/// The query string, deserialised as `axum::extract::Query` does it. A
/// parameter of the wrong type, a missing one, or one a
/// `deny_unknown_fields` struct does not know (`DryRunQuery`'s) is
/// `400 bad_request`, the message naming the parameter.
#[derive(Debug, Clone, Copy, Default)]
pub struct QueryParams<T>(pub T);

impl<T, S> FromRequestParts<S> for QueryParams<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        <Query<T> as FromRequestParts<S>>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| QueryParams(value))
            .map_err(|rejection| refused(rejection.status(), rejection.body_text()))
    }
}

/// A `multipart/form-data` upload, as `axum::extract::Multipart` reads
/// it. A request that is not multipart, or carries no boundary, is
/// `400 bad_request`; a field the handler then fails to read answers
/// through [`multipart_refusal`].
#[derive(Debug)]
pub struct MultipartBody(pub Multipart);

impl<S> FromRequest<S> for MultipartBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        <Multipart as FromRequest<S>>::from_request(req, state)
            .await
            .map(MultipartBody)
            .map_err(|rejection| refused(rejection.status(), rejection.body_text()))
    }
}

/// The [`ApiError`] a multipart field that cannot be read answers, with
/// the status axum gives it: `413 payload_too_large` past the route's
/// size limit, `400 bad_request` for a malformed part. `what` names the
/// part, or the upload, for the message.
pub fn multipart_refusal(what: &str, error: MultipartError) -> ApiError {
    refused(error.status(), format!("{what}: {}", error.body_text()))
}

#[cfg(test)]
mod router_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::{get, post};
    use axum::Router;
    use serde::Deserialize;
    use tower::ServiceExt;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)] // the fields only exist to be deserialised into
    struct Probe {
        name: String,
        weight: u32,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)] // the field only exists to be deserialised into
    struct Page {
        limit: u32,
    }

    async fn accept(JsonBody(_): JsonBody<Probe>) -> StatusCode {
        StatusCode::NO_CONTENT
    }

    async fn accept_optional(body: Option<JsonBody<Probe>>) -> StatusCode {
        match body {
            Some(_) => StatusCode::NO_CONTENT,
            None => StatusCode::ACCEPTED,
        }
    }

    async fn one_number(PathParams(_): PathParams<u32>) -> StatusCode {
        StatusCode::NO_CONTENT
    }

    async fn two_numbers(PathParams(_): PathParams<(u32, u32)>) -> StatusCode {
        StatusCode::NO_CONTENT
    }

    async fn page(QueryParams(_): QueryParams<Page>) -> StatusCode {
        StatusCode::NO_CONTENT
    }

    async fn upload(MultipartBody(mut multipart): MultipartBody) -> Result<StatusCode, ApiError> {
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| multipart_refusal("malformed multipart upload", e))?
        {
            field
                .bytes()
                .await
                .map_err(|e| multipart_refusal("the part", e))?;
        }
        Ok(StatusCode::NO_CONTENT)
    }

    fn router() -> Router {
        Router::new()
            .route("/required", post(accept))
            .route("/optional", post(accept_optional))
            .route("/numbers/{id}", get(one_number))
            .route("/pairs/{id}", get(two_numbers))
            .route("/page", get(page))
            .layer(axum::extract::DefaultBodyLimit::max(64))
            // Added after the layer, so it is not under it: a multipart
            // envelope alone is longer than the 64 bytes above.
            .route(
                "/upload",
                post(upload).layer(axum::extract::DefaultBodyLimit::max(256)),
            )
    }

    async fn answer_to(
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = axum::http::Request::builder().method(method).uri(uri);
        if let Some(content_type) = content_type {
            request = request.header("Content-Type", content_type);
        }
        let response = router()
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                panic!(
                    "the answer is not JSON ({e}): {}",
                    String::from_utf8_lossy(&bytes)
                )
            })
        };
        (status, json)
    }

    async fn answer(
        handler_path: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        answer_to("POST", handler_path, content_type, body).await
    }

    fn message(json: &serde_json::Value) -> &str {
        json["error"]["message"].as_str().expect("a message")
    }

    #[tokio::test]
    async fn a_well_formed_body_reaches_the_handler() {
        let (status, _) = answer(
            "/required",
            Some("application/json"),
            r#"{"name":"a","weight":1}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn an_unknown_field_is_a_422_envelope_naming_the_field() {
        let (status, json) = answer(
            "/required",
            Some("application/json"),
            r#"{"name":"a","weight":1,"intruder":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["error"]["code"], "unprocessable_entity");
        assert!(
            message(&json).contains("unknown field `intruder`"),
            "{json}"
        );
    }

    #[tokio::test]
    async fn a_wrong_type_is_a_422_envelope_naming_the_field() {
        let (status, json) = answer(
            "/required",
            Some("application/json"),
            r#"{"name":"a","weight":"heavy"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["error"]["code"], "unprocessable_entity");
        assert!(message(&json).contains("weight"), "{json}");
        assert!(message(&json).contains("invalid type"), "{json}");
    }

    #[tokio::test]
    async fn malformed_json_is_a_400_envelope() {
        let (status, json) = answer("/required", Some("application/json"), r#"{"name":"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"]["code"], "bad_request");
    }

    #[tokio::test]
    async fn a_missing_or_foreign_content_type_is_a_415_envelope() {
        for content_type in [None, Some("text/plain")] {
            let (status, json) =
                answer("/required", content_type, r#"{"name":"a","weight":1}"#).await;
            assert_eq!(
                status,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?}"
            );
            assert_eq!(json["error"]["code"], UNSUPPORTED_MEDIA_TYPE);
        }
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_a_413_envelope() {
        let padding = "a".repeat(128);
        let (status, json) = answer(
            "/required",
            Some("application/json"),
            &format!(r#"{{"name":"{padding}","weight":1}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(json["error"]["code"], PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn an_optional_body_is_absent_without_a_content_type_and_refused_when_wrong() {
        let (status, _) = answer("/optional", None, "").await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let (status, json) = answer(
            "/optional",
            Some("application/json"),
            r#"{"name":"a","weight":1,"intruder":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["error"]["code"], "unprocessable_entity");

        let (status, json) = answer("/optional", Some("text/plain"), "x").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(json["error"]["code"], UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn a_path_segment_of_the_wrong_type_is_a_400_envelope_naming_it() {
        let (status, _) = answer_to("GET", "/numbers/7", None, "").await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let (status, json) = answer_to("GET", "/numbers/seven", None, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"]["code"], "bad_request");
        assert!(message(&json).contains("seven"), "{json}");
    }

    #[tokio::test]
    async fn a_route_its_path_type_does_not_fit_is_an_internal_error_that_leaks_nothing() {
        let (status, json) = answer_to("GET", "/pairs/7", None, "").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json["error"]["code"], "internal_error");
        assert_eq!(message(&json), "internal error");
    }

    #[tokio::test]
    async fn a_query_parameter_refused_is_a_400_envelope_naming_it() {
        let (status, _) = answer_to("GET", "/page?limit=5", None, "").await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        for (query, named) in [
            ("limit=five", "limit"),
            ("limit=5&intruder=1", "intruder"),
            ("", "limit"),
        ] {
            let (status, json) = answer_to("GET", &format!("/page?{query}"), None, "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(json["error"]["code"], "bad_request", "{query}");
            assert!(message(&json).contains(named), "{query}: {json}");
        }
    }

    #[tokio::test]
    async fn an_upload_that_is_not_multipart_is_a_400_envelope() {
        for content_type in [None, Some("application/json"), Some("multipart/form-data")] {
            let (status, json) = answer("/upload", content_type, "{}").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{content_type:?}");
            assert_eq!(json["error"]["code"], "bad_request", "{content_type:?}");
        }
    }

    #[tokio::test]
    async fn a_multipart_part_over_the_limit_is_a_413_envelope() {
        let boundary = "lorica-test-boundary";
        let part = |content: &str| {
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"binary\"\r\n\r\n{content}\r\n--{boundary}--\r\n"
            )
        };
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let (status, _) = answer("/upload", Some(&content_type), &part("x")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let (status, json) = answer("/upload", Some(&content_type), &part(&"x".repeat(512))).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(json["error"]["code"], PAYLOAD_TOO_LARGE);
    }
}
