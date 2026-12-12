//! The rule a backend's HTTP health check path is held to where a write
//! sets one (`Backend::validate_http_check_path`): the store's backend
//! create and update, which the management API and the automation plane
//! go through, and the TOML import, which refuses a file holding such a
//! path.
//!
//! The probe sends the path as the target of its request line, so a
//! path the request cannot carry (no leading `/`, a space, a control
//! character) was stored and then failed every probe, marking the
//! backend down for a reason no form had named.
//!
//! A path stored before the rule (1.11.2) is not refused for itself:
//! an update leaving it as it is goes through, the node loads it, and a
//! follower applies it from a control plane that stored it, logging the
//! backend it accepted it for (`ConfigStore::prepare_replica`).

/// Longest `health_check.path` of an `http` check, in bytes.
pub const HEALTH_CHECK_PATH_MAX_BYTES: usize = 1024;

/// Validate the path of an `http` health check: it starts with `/`, is
/// at most [`HEALTH_CHECK_PATH_MAX_BYTES`] bytes, and holds no
/// whitespace or control character. The path is checked as stored,
/// never trimmed: surrounding whitespace is refused like any other.
///
/// # Errors
///
/// The rule the path breaks, naming `health_check.path`.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::backend::validate_health_check_path;
/// assert!(validate_health_check_path("/ready?deep=1").is_ok());
/// assert!(validate_health_check_path("ready").is_err());
/// assert!(validate_health_check_path("/a b").is_err());
/// ```
pub fn validate_health_check_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("health_check.path must start with '/'".to_string());
    }
    if path.len() > HEALTH_CHECK_PATH_MAX_BYTES {
        return Err(format!(
            "health_check.path must be <= {HEALTH_CHECK_PATH_MAX_BYTES} bytes"
        ));
    }
    if path.chars().any(char::is_whitespace) {
        return Err("health_check.path must not contain whitespace".to_string());
    }
    if path.chars().any(char::is_control) {
        return Err("health_check.path contains a control character".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_at_the_bound_is_accepted_and_one_byte_past_it_refused() {
        let at = format!("/{}", "a".repeat(HEALTH_CHECK_PATH_MAX_BYTES - 1));
        assert_eq!(validate_health_check_path(&at), Ok(()));
        let past = format!("{at}a");
        let reason = validate_health_check_path(&past).expect_err("past the bound");
        assert!(
            reason.contains(&HEALTH_CHECK_PATH_MAX_BYTES.to_string()),
            "{reason}"
        );
    }

    #[test]
    fn the_bound_counts_bytes_not_characters() {
        let two_byte = "\u{e9}";
        let path = format!("/{}", two_byte.repeat(HEALTH_CHECK_PATH_MAX_BYTES / 2));
        assert!(path.chars().count() <= HEALTH_CHECK_PATH_MAX_BYTES);
        assert!(validate_health_check_path(&path).is_err());
    }

    #[test]
    fn a_path_the_request_line_cannot_carry_is_refused() {
        for refused in [
            "",
            "healthz",
            " /healthz",
            "/healthz ",
            "/a b",
            "/a\tb",
            "/a\u{0}b",
            "/a\u{7f}b",
        ] {
            let reason = validate_health_check_path(refused).expect_err(refused);
            assert!(reason.starts_with("health_check.path"), "{reason}");
        }
        for accepted in ["/", "/healthz", "/ready?deep=1&x=%20"] {
            assert_eq!(validate_health_check_path(accepted), Ok(()), "{accepted}");
        }
    }
}
