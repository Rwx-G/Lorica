//! Header-based routing rule types and validator.

use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Header-based routing rule (matches a header value, picks a backend pool).
#[derive(Serialize, Deserialize, Clone)]
pub struct HeaderRuleRequest {
    /// HTTP header name the rule tests.
    pub header_name: String,
    /// Match-type name : `"exact"` (default), `"prefix"`, or `"regex"`.
    #[serde(default)]
    pub match_type: Option<String>,
    /// Literal string / regex source compared against the header.
    pub value: String,
    /// Backends that serve matching requests.
    #[serde(default)]
    pub backend_ids: Vec<String>,
    /// Response-only indicator. Set to `true` by `route_to_response`
    /// when the rule's regex fails to compile at read time (meaning
    /// the proxy also skips this rule at runtime). Never read from
    /// the body on write paths - `#[serde(default)]` makes it
    /// ignored on deserialization so an attacker / stale dashboard
    /// can't disable a rule by posting `disabled: true`.
    #[serde(default, skip_deserializing)]
    pub disabled: bool,
}

/// Parse and validate an incoming `HeaderRuleRequest`: an unknown match
/// type is refused here, the rest by
/// [`validate_header_rule`](lorica_config::validation::route::validate_header_rule),
/// the rule the TOML import holds a header rule to as well. Returns the
/// fully-typed `HeaderRule` the store can persist.
pub(super) fn build_header_rule(
    body: &HeaderRuleRequest,
) -> Result<lorica_config::models::HeaderRule, ApiError> {
    let match_type: lorica_config::models::HeaderMatchType = body
        .match_type
        .as_deref()
        .unwrap_or("exact")
        .parse()
        .map_err(|e: strum::ParseError| ApiError::BadRequest(e.to_string()))?;
    let rule = lorica_config::models::HeaderRule {
        header_name: body.header_name.trim().to_string(),
        match_type,
        value: body.value.clone(),
        backend_ids: body.backend_ids.clone(),
    };
    lorica_config::validation::route::validate_header_rule(&rule).map_err(ApiError::BadRequest)?;
    Ok(rule)
}
