//! Response body rewrite configuration types and validator.

use lorica_config::models::RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// One literal-or-regex find/replace rule applied to response bodies.
#[derive(Serialize, Deserialize, Clone)]
pub struct ResponseRewriteRuleRequest {
    /// Literal string or regex source searched against the response
    /// body.
    pub pattern: String,
    /// Replacement string (`$N` capture groups allowed when
    /// `is_regex`).
    pub replacement: String,
    /// Whether `pattern` compiles as a regex (default literal).
    #[serde(default)]
    pub is_regex: bool,
    /// Cap on the number of matches replaced per response. `None` =
    /// unlimited.
    #[serde(default)]
    pub max_replacements: Option<u32>,
}

/// Response body rewrite configuration: ordered rules, body size cap, content-type filter.
#[derive(Serialize, Deserialize, Clone)]
pub struct ResponseRewriteConfigRequest {
    /// Ordered list of rewrite rules (applied sequentially).
    #[serde(default)]
    pub rules: Vec<ResponseRewriteRuleRequest>,
    /// Maximum buffered body size (bytes) ; larger responses pass
    /// through unchanged.
    #[serde(default = "default_rewrite_max_body_bytes")]
    pub max_body_bytes: u32,
    /// Response Content-Type prefixes that enable rewriting.
    #[serde(default)]
    pub content_type_prefixes: Vec<String>,
}

fn default_rewrite_max_body_bytes() -> u32 {
    RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT
}

/// Validate a ResponseRewriteConfigRequest and convert to stored model,
/// with
/// [`validate_response_rewrite`](lorica_config::validation::route::validate_response_rewrite),
/// the rule the TOML import holds a rewrite to as well. It refuses the
/// operator mistakes that would brick the feature:
///   - an empty rules vec with a non-null config object (should have
///     sent null instead),
///   - rules with empty pattern,
///   - regex patterns that fail to compile,
///   - max_body_bytes over 128 MiB (buffering cap across requests
///     has a real memory cost),
///   - max_replacements zero (would no-op; operator probably meant to
///     leave it unset).
pub(super) fn build_response_rewrite(
    body: &ResponseRewriteConfigRequest,
) -> Result<lorica_config::models::ResponseRewriteConfig, ApiError> {
    // Trim content-type prefixes; drop empties.
    let prefixes: Vec<String> = body
        .content_type_prefixes
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    let config = lorica_config::models::ResponseRewriteConfig {
        rules: body
            .rules
            .iter()
            .map(|rule| lorica_config::models::ResponseRewriteRule {
                pattern: rule.pattern.clone(),
                replacement: rule.replacement.clone(),
                is_regex: rule.is_regex,
                max_replacements: rule.max_replacements,
            })
            .collect(),
        max_body_bytes: body.max_body_bytes,
        content_type_prefixes: prefixes,
    };
    lorica_config::validation::route::validate_response_rewrite(&config)
        .map_err(ApiError::BadRequest)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr_rule(pattern: &str, replacement: &str, is_regex: bool) -> ResponseRewriteRuleRequest {
        ResponseRewriteRuleRequest {
            pattern: pattern.into(),
            replacement: replacement.into(),
            is_regex,
            max_replacements: None,
        }
    }

    fn rr_cfg(rules: Vec<ResponseRewriteRuleRequest>) -> ResponseRewriteConfigRequest {
        ResponseRewriteConfigRequest {
            rules,
            max_body_bytes: 1_048_576,
            content_type_prefixes: vec![],
        }
    }

    #[test]
    fn build_response_rewrite_accepts_valid_config() {
        let cfg = rr_cfg(vec![
            rr_rule("internal", "public", false),
            rr_rule(r"\d+", "***", true),
        ]);
        let built = build_response_rewrite(&cfg).expect("test setup");
        assert_eq!(built.rules.len(), 2);
    }

    #[test]
    fn build_response_rewrite_rejects_empty_rules() {
        let cfg = rr_cfg(vec![]);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("must not be empty")));
    }

    #[test]
    fn build_response_rewrite_rejects_zero_max_body_bytes() {
        let mut cfg = rr_cfg(vec![rr_rule("a", "b", false)]);
        cfg.max_body_bytes = 0;
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("> 0")));
    }

    #[test]
    fn build_response_rewrite_rejects_excessive_max_body_bytes() {
        let mut cfg = rr_cfg(vec![rr_rule("a", "b", false)]);
        cfg.max_body_bytes = 200 * 1_048_576;
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("128 MiB")));
    }

    #[test]
    fn build_response_rewrite_rejects_empty_pattern() {
        let cfg = rr_cfg(vec![rr_rule("", "x", false)]);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(
            matches!(err, ApiError::BadRequest(ref m) if m.contains("pattern must not be empty"))
        );
    }

    #[test]
    fn build_response_rewrite_rejects_invalid_regex_at_write_time() {
        // Operator shouldn't have to wait until reload + first request
        // to find out their regex is broken. Fail fast.
        let cfg = rr_cfg(vec![rr_rule("(unclosed", "x", true)]);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("invalid regex")));
    }

    #[test]
    fn build_response_rewrite_rejects_zero_max_replacements() {
        // 0 would be a no-op rule. Probably operator meant unlimited.
        let mut cfg = rr_cfg(vec![rr_rule("a", "b", false)]);
        cfg.rules[0].max_replacements = Some(0);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("max_replacements")));
    }

    #[test]
    fn build_response_rewrite_rejects_pattern_too_long() {
        let long = "a".repeat(8192);
        let cfg = rr_cfg(vec![rr_rule(&long, "x", false)]);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("4096")));
    }

    #[test]
    fn build_response_rewrite_rejects_out_of_range_capture_reference() {
        // Pattern has no capture groups; `$1` in the replacement would
        // render as literal `$1` at runtime - almost certainly not what
        // the operator wanted.
        let cfg = rr_cfg(vec![rr_rule(r"\d+", "value: $1", true)]);
        let err = build_response_rewrite(&cfg).expect_err("test setup");
        assert!(
            matches!(err, ApiError::BadRequest(ref m) if m.contains("`$1`") && m.contains("only 0"))
        );
    }

    #[test]
    fn build_response_rewrite_accepts_dollar_dollar_escape() {
        // `$$5` in the replacement is a literal `$5`, not a capture
        // reference. The validator must not flag it.
        let cfg = rr_cfg(vec![rr_rule(r"\d+", "price: $$5", true)]);
        assert!(build_response_rewrite(&cfg).is_ok());
    }

    #[test]
    fn build_response_rewrite_accepts_in_range_capture_reference() {
        let cfg = rr_cfg(vec![rr_rule(r"(\d+) apples", "$1 oranges", true)]);
        assert!(build_response_rewrite(&cfg).is_ok());
    }

    #[test]
    fn build_response_rewrite_trims_and_drops_blank_content_types() {
        let mut cfg = rr_cfg(vec![rr_rule("a", "b", false)]);
        cfg.content_type_prefixes =
            vec!["  text/  ".into(), "   ".into(), "application/json".into()];
        let built = build_response_rewrite(&cfg).expect("test setup");
        assert_eq!(
            built.content_type_prefixes,
            vec!["text/".to_string(), "application/json".to_string()]
        );
    }
}
