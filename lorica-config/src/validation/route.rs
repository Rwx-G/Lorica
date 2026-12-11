//! The rules a route is held to, whoever writes it.
//!
//! The management API's route handlers call these on each field of a
//! request, and [`validate_route`] calls them on a whole stored route,
//! which is how the TOML import is held to the same rules. Each refusal
//! is the operator-facing reason, naming the field.

use crate::models::{
    builtin_security_presets, validate_node_selector_names, BotBypassRules, BotProtectionConfig,
    HeaderMatchType, HeaderRule, MirrorConfig, PathRule, RateLimit, ResponseRewriteConfig, Route,
    SecurityHeaderPreset, TrafficSplit,
};

/// Upper bound of a rate limit's `capacity` and `refill_per_sec`: large
/// enough for any realistic proxy workload, small enough that an
/// accidental `u32::MAX` cannot overflow the token-bucket refill.
pub const RATE_LIMIT_MAX: u32 = 1_000_000;

/// Maximum bot-protection cookie TTL (7 days).
pub const BOT_COOKIE_TTL_MAX: u32 = 604_800;

/// Minimum bot-protection PoW difficulty (leading zero bits of the
/// challenge digest). Below this a phone CPU solves it trivially.
pub const BOT_POW_DIFFICULTY_MIN: u8 = 14;

/// Maximum PoW difficulty. Above this a desktop browser may take
/// seconds to solve the challenge.
pub const BOT_POW_DIFFICULTY_MAX: u8 = 22;

/// Minimum captcha alphabet length: below it the answer space is too
/// small to be useful.
pub const BOT_CAPTCHA_ALPHABET_MIN: usize = 10;

/// Maximum captcha alphabet length: above it the rendered image gets
/// unreadable.
pub const BOT_CAPTCHA_ALPHABET_MAX: usize = 128;

/// Maximum entries per bot-protection bypass category. Above it the
/// per-request bypass evaluation lets one broad config load the proxy.
pub const BOT_MAX_BYPASS_ENTRIES_PER_CATEGORY: usize = 500;

/// Smallest `waf_body_scan_max_bytes` a route may set (4 KiB): below
/// it the window is narrower than a TLS record, and every inspected
/// body would be reported oversize.
pub const WAF_BODY_SCAN_MAX_BYTES_MIN: u64 = 4_096;

/// Largest `waf_body_scan_max_bytes` a route may set (64 MiB). The cost
/// is this value times the concurrent inspectable requests; the global
/// in-flight budget bounds the total, this only keeps one route from
/// asking for an absurd shape.
pub const WAF_BODY_SCAN_MAX_BYTES_MAX: u64 = 67_108_864;

/// Longest `cache_ttl_s`, route-level or on a path rule: one year.
pub const CACHE_TTL_S_MAX: i32 = 31_536_000;

/// Largest `rate_limit_rps` or `rate_limit_burst`, route-level or on a
/// path rule. `0` is accepted and means "no limit"; the ceiling keeps
/// `rps + burst` well inside a `u32`.
pub const LEGACY_RATE_LIMIT_MAX: u32 = 1_000_000;

/// Refuse `value` outside `min..=max`, naming `field_label`.
///
/// # Errors
///
/// `"<field_label> must be in <min>..=<max>"`.
pub fn check_range<T: PartialOrd + std::fmt::Display>(
    value: T,
    min: T,
    max: T,
    field_label: &str,
) -> Result<(), String> {
    if value < min || value > max {
        return Err(format!("{field_label} must be in {min}..={max}"));
    }
    Ok(())
}

/// A route's numeric fields, each `None` when the write does not set
/// it: a create or an update checks what it was sent, [`validate_route`]
/// checks a whole route through [`RouteNumbers::of`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RouteNumbers {
    /// `connect_timeout_s`, 1..=3600.
    pub connect_timeout_s: Option<i32>,
    /// `read_timeout_s`, 1..=3600.
    pub read_timeout_s: Option<i32>,
    /// `send_timeout_s`, 1..=3600.
    pub send_timeout_s: Option<i32>,
    /// `cache_ttl_s`, 0..=[`CACHE_TTL_S_MAX`]; 0 stores entries already
    /// stale, forcing revalidation on every hit.
    pub cache_ttl_s: Option<i32>,
    /// `cache_max_bytes`, 0..=128 GiB; 0 is "no per-entry cap".
    pub cache_max_bytes: Option<i64>,
    /// `max_connections`, 0..=1 000 000; 0 clears it.
    pub max_connections: Option<u32>,
    /// `slowloris_threshold_ms`, 100..=600 000.
    pub slowloris_threshold_ms: Option<i32>,
    /// `auto_ban_threshold`, 0..=10 000; 0 clears it.
    pub auto_ban_threshold: Option<u32>,
    /// `auto_ban_duration_s`, 1..=one year.
    pub auto_ban_duration_s: Option<i32>,
    /// `return_status`, 0 (clear) or an HTTP status 100..=599.
    pub return_status: Option<u16>,
    /// `retry_attempts`, 0..=10.
    pub retry_attempts: Option<u32>,
    /// `stale_while_revalidate_s`, 0..=one day.
    pub stale_while_revalidate_s: Option<i32>,
    /// `stale_if_error_s`, 0..=one day.
    pub stale_if_error_s: Option<i32>,
    /// `cors_max_age_s`, 0..=one day.
    pub cors_max_age_s: Option<i32>,
    /// `max_request_body_bytes`, 0..=128 GiB; 0 is "unlimited".
    pub max_request_body_bytes: Option<u64>,
    /// `rate_limit_rps`, 0..=[`LEGACY_RATE_LIMIT_MAX`].
    pub rate_limit_rps: Option<u32>,
    /// `rate_limit_burst`, 0..=[`LEGACY_RATE_LIMIT_MAX`].
    pub rate_limit_burst: Option<u32>,
}

impl RouteNumbers {
    /// Every numeric field of `route`.
    pub fn of(route: &Route) -> Self {
        Self {
            connect_timeout_s: Some(route.connect_timeout_s),
            read_timeout_s: Some(route.read_timeout_s),
            send_timeout_s: Some(route.send_timeout_s),
            cache_ttl_s: Some(route.cache_ttl_s),
            cache_max_bytes: Some(route.cache_max_bytes),
            max_connections: route.max_connections,
            slowloris_threshold_ms: Some(route.slowloris_threshold_ms),
            auto_ban_threshold: route.auto_ban_threshold,
            auto_ban_duration_s: Some(route.auto_ban_duration_s),
            return_status: route.return_status,
            retry_attempts: route.retry_attempts,
            stale_while_revalidate_s: Some(route.stale_while_revalidate_s),
            stale_if_error_s: Some(route.stale_if_error_s),
            cors_max_age_s: route.cors_max_age_s,
            max_request_body_bytes: route.max_request_body_bytes,
            rate_limit_rps: route.rate_limit_rps,
            rate_limit_burst: route.rate_limit_burst,
        }
    }

    /// Refuse the first field set outside its bounds.
    ///
    /// # Errors
    ///
    /// The field and its bounds.
    pub fn validate(&self) -> Result<(), String> {
        const GIB_128: u64 = 137_438_953_472;
        if let Some(v) = self.connect_timeout_s {
            check_range(v, 1, 3600, "connect_timeout_s")?;
        }
        if let Some(v) = self.read_timeout_s {
            check_range(v, 1, 3600, "read_timeout_s")?;
        }
        if let Some(v) = self.send_timeout_s {
            check_range(v, 1, 3600, "send_timeout_s")?;
        }
        if let Some(v) = self.cache_ttl_s {
            check_range(v, 0, CACHE_TTL_S_MAX, "cache_ttl_s")?;
        }
        if let Some(v) = self.cache_max_bytes {
            check_range(v, 0, GIB_128 as i64, "cache_max_bytes")?;
        }
        if let Some(v) = self.max_connections {
            check_range(v, 0, 1_000_000, "max_connections")?;
        }
        if let Some(v) = self.slowloris_threshold_ms {
            check_range(v, 100, 600_000, "slowloris_threshold_ms")?;
        }
        if let Some(v) = self.auto_ban_threshold {
            check_range(v, 0, 10_000, "auto_ban_threshold")?;
        }
        if let Some(v) = self.auto_ban_duration_s {
            check_range(v, 1, 31_536_000, "auto_ban_duration_s")?;
        }
        // 0 is the clear sentinel; any other value is written on the
        // status line, so it must be a real HTTP status.
        if let Some(v) = self.return_status.filter(|&v| v != 0) {
            check_range(v, 100, 599, "return_status")?;
        }
        if let Some(v) = self.retry_attempts {
            check_range(v, 0, 10, "retry_attempts")?;
        }
        if let Some(v) = self.stale_while_revalidate_s {
            check_range(v, 0, 86_400, "stale_while_revalidate_s")?;
        }
        if let Some(v) = self.stale_if_error_s {
            check_range(v, 0, 86_400, "stale_if_error_s")?;
        }
        if let Some(v) = self.cors_max_age_s {
            check_range(v, 0, 86_400, "cors_max_age_s")?;
        }
        if let Some(v) = self.max_request_body_bytes {
            check_range(v, 0, GIB_128, "max_request_body_bytes")?;
        }
        if let Some(v) = self.rate_limit_rps {
            check_range(v, 0, LEGACY_RATE_LIMIT_MAX, "rate_limit_rps")?;
        }
        if let Some(v) = self.rate_limit_burst {
            check_range(v, 0, LEGACY_RATE_LIMIT_MAX, "rate_limit_burst")?;
        }
        Ok(())
    }
}

/// Refuse a WAF body-scan window outside
/// [`WAF_BODY_SCAN_MAX_BYTES_MIN`]..=[`WAF_BODY_SCAN_MAX_BYTES_MAX`];
/// `0` is accepted as "the built-in default".
///
/// # Errors
///
/// The bounds, naming the field.
pub fn validate_waf_body_scan_max_bytes(value: Option<u64>) -> Result<(), String> {
    match value {
        Some(v)
            if v != 0
                && !(WAF_BODY_SCAN_MAX_BYTES_MIN..=WAF_BODY_SCAN_MAX_BYTES_MAX).contains(&v) =>
        {
            Err(format!(
                "waf_body_scan_max_bytes must be 0 (use the built-in 1 MiB default) or in \
                 {WAF_BODY_SCAN_MAX_BYTES_MIN}..={WAF_BODY_SCAN_MAX_BYTES_MAX}"
            ))
        }
        _ => Ok(()),
    }
}

/// Refuse a token-bucket rate limit with no capacity, or one past
/// [`RATE_LIMIT_MAX`].
///
/// # Errors
///
/// The field and its bound.
pub fn validate_rate_limit(rate_limit: &RateLimit) -> Result<(), String> {
    if rate_limit.capacity == 0 {
        return Err(
            "rate_limit.capacity must be > 0 (use `rate_limit: null` or omit to disable)".into(),
        );
    }
    if rate_limit.capacity > RATE_LIMIT_MAX {
        return Err(format!("rate_limit.capacity must be <= {RATE_LIMIT_MAX}"));
    }
    if rate_limit.refill_per_sec > RATE_LIMIT_MAX {
        return Err(format!(
            "rate_limit.refill_per_sec must be <= {RATE_LIMIT_MAX}"
        ));
    }
    Ok(())
}

/// Refuse an IP allow or deny list holding an entry that is not an IP
/// address or a CIDR. The proxy drops such an entry when it compiles
/// the list, so a typo in a denylist would leave that client admitted.
///
/// # Errors
///
/// The field and the entry's reason.
pub fn validate_ip_list(entries: &[String], field: &str) -> Result<(), String> {
    for entry in entries {
        crate::connection_filter::parse_cidr(entry)
            .map_err(|reason| format!("{field}: {reason}"))?;
    }
    Ok(())
}

/// Validate a `group_name` for a route or a backend: empty (after trim)
/// is "ungrouped", anything else is `^[a-z0-9_-]{1,64}$`. Returns the
/// trimmed value.
///
/// # Errors
///
/// The rule the value breaks.
pub fn validate_group_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64 {
        return Err("group_name must be <= 64 characters".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(
            "group_name may only contain ASCII lowercase letters, digits, `-` and `_`".into(),
        );
    }
    Ok(trimmed.to_string())
}

/// Validate a `redirect_to` URL: empty (after trim) is "clear",
/// anything else is an `http://` or `https://` URL with a host, no
/// whitespace, at most 2048 characters. Returns it trimmed.
///
/// # Errors
///
/// The rule the value breaks, under `field_label`.
pub fn validate_redirect_to(raw: &str, field_label: &str) -> Result<String, String> {
    const MAX_URL_LEN: usize = 2048;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(format!(
            "{field_label} is longer than {MAX_URL_LEN} characters"
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(format!("{field_label} must not contain whitespace"));
    }
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return Err(format!(
            "{field_label} must start with `http://` or `https://`"
        ));
    };
    if rest.find(['/', '?', '#']).unwrap_or(rest.len()) == 0 {
        return Err(format!(
            "{field_label} must include a host after the scheme"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a `path_rewrite_pattern`: empty is "clear", anything else a
/// regex the `regex` crate compiles, at most 1024 characters. Returns it
/// trimmed.
///
/// # Errors
///
/// The length bound, or the pattern that does not compile.
pub fn validate_path_rewrite_pattern(pattern: &str) -> Result<String, String> {
    const MAX_PATTERN_LEN: usize = 1024;
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_PATTERN_LEN {
        return Err(format!(
            "path_rewrite_pattern must be <= {MAX_PATTERN_LEN} characters"
        ));
    }
    if regex::Regex::new(trimmed).is_err() {
        return Err(format!(
            "path_rewrite_pattern is not a valid regex: {trimmed}"
        ));
    }
    Ok(trimmed.to_string())
}

/// The highest `$N` a replacement may name against a pattern with
/// `captures` groups (group 0 counted), or the first reference past it.
/// `$$` is a literal `$` and names nothing.
fn first_reference_past(replacement: &str, captures: usize) -> Option<(usize, usize)> {
    static REFERENCE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let reference =
        REFERENCE.get_or_init(|| regex::Regex::new(r"\$(\d+)").expect("a static regex"));
    let max_ref = captures.saturating_sub(1);
    let scan = replacement.replace("$$", "");
    reference
        .captures_iter(&scan)
        .map(|cap| cap[1].parse::<usize>().unwrap_or(0))
        .find(|&n| n > max_ref)
        .map(|n| (n, max_ref))
}

/// `"group"` or `"groups"` for `n`.
fn groups(n: usize) -> &'static str {
    if n == 1 {
        "group"
    } else {
        "groups"
    }
}

/// Validate a `path_rewrite_replacement`: at most 2048 characters, and
/// no `$N` the pattern has no group for (it would be sent literally).
///
/// # Errors
///
/// The length bound, or the reference past the pattern's groups.
pub fn validate_path_rewrite_replacement(
    replacement: &str,
    pattern: Option<&str>,
) -> Result<String, String> {
    const MAX_REPLACEMENT_LEN: usize = 2048;
    if replacement.len() > MAX_REPLACEMENT_LEN {
        return Err(format!(
            "path_rewrite_replacement must be <= {MAX_REPLACEMENT_LEN} characters"
        ));
    }
    if let Some(p) = pattern.filter(|p| !p.is_empty()) {
        let captures = regex::Regex::new(p).map(|r| r.captures_len()).unwrap_or(1);
        if let Some((n, max_ref)) = first_reference_past(replacement, captures) {
            return Err(format!(
                "path_rewrite_replacement references `${n}` but the pattern has \
                 only {max_ref} capture {}",
                groups(max_ref)
            ));
        }
    }
    Ok(replacement.to_string())
}

/// Validate an HTTP method token: 1 to 32 ASCII uppercase letters.
///
/// # Errors
///
/// The rule the method breaks, under `field_label`.
pub fn validate_http_method(method: &str, field_label: &str) -> Result<(), String> {
    if method.is_empty() {
        return Err(format!("{field_label}: method must not be empty"));
    }
    if method.len() > 32 {
        return Err(format!(
            "{field_label}: method {method:?} is longer than 32 characters"
        ));
    }
    if !method.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!(
            "{field_label}: method {method:?} must be ASCII uppercase letters only \
             (e.g. `GET`, `POST`, `PATCH`)"
        ));
    }
    Ok(())
}

/// Validate an `error_page_html` body: at most 128 KiB.
///
/// # Errors
///
/// The size bound.
pub fn validate_error_page_html(raw: &str) -> Result<(), String> {
    const ERROR_PAGE_MAX_BYTES: usize = 128 * 1024;
    if raw.len() > ERROR_PAGE_MAX_BYTES {
        return Err(format!(
            "error_page_html must be <= {ERROR_PAGE_MAX_BYTES} bytes (128 KiB)"
        ));
    }
    Ok(())
}

/// Validate a path-prefix field (`path_prefix`, `strip_path_prefix`,
/// `add_path_prefix`): empty is "clear", anything else starts with `/`,
/// holds no whitespace or control character, at most 1024 characters.
/// Returns it trimmed.
///
/// # Errors
///
/// The rule the value breaks, under `field_label`.
pub fn validate_route_path(raw: &str, field_label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if !trimmed.starts_with('/') {
        return Err(format!("{field_label} must start with '/'"));
    }
    if trimmed.len() > 1024 {
        return Err(format!("{field_label} must be <= 1024 characters"));
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(format!("{field_label} must not contain whitespace"));
    }
    if trimmed.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err(format!("{field_label} contains a control character"));
    }
    Ok(trimmed.to_string())
}

/// Validate a CORS origin: `*`, `null`, or an `http(s)://host[:port]`
/// URL with no path, query or fragment.
///
/// # Errors
///
/// The rule the origin breaks, under `field_label`.
pub fn validate_cors_origin(origin: &str, field_label: &str) -> Result<(), String> {
    if origin == "*" || origin == "null" {
        return Ok(());
    }
    if origin.len() > 2048 {
        return Err(format!(
            "{field_label}: origin {origin:?} is longer than 2048 characters"
        ));
    }
    if origin.chars().any(|c| c.is_whitespace()) {
        return Err(format!(
            "{field_label}: origin {origin:?} contains whitespace"
        ));
    }
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return Err(format!(
            "{field_label}: origin {origin:?} must be `*`, `null`, or a full \
             `http(s)://host[:port]` URL"
        ));
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "{field_label}: origin {origin:?} must not contain a path, query, or fragment"
        ));
    }
    if rest.is_empty() {
        return Err(format!(
            "{field_label}: origin {origin:?} must include a host after the scheme"
        ));
    }
    Ok(())
}

/// Refuse a route whose Basic auth names a user but holds no password
/// hash: the proxy enforces Basic auth only with both, so it would show
/// as protected while letting every request through.
///
/// # Errors
///
/// The missing password.
pub fn validate_basic_auth_pair(route: &Route) -> Result<(), String> {
    if route.basic_auth_username.is_some() && route.basic_auth_password_hash.is_none() {
        return Err(
            "basic_auth_password is required when basic_auth_username is set; clear the username to turn Basic auth off"
                .into(),
        );
    }
    Ok(())
}

/// Refuse a `security_headers` value that names no preset, built-in or
/// among `custom_presets`: the proxy sends no security header at all
/// for a name it cannot find.
///
/// # Errors
///
/// The name that resolves to nothing.
pub fn validate_security_headers_preset(
    name: &str,
    custom_presets: &[SecurityHeaderPreset],
) -> Result<(), String> {
    let known = builtin_security_presets()
        .iter()
        .chain(custom_presets)
        .any(|preset| preset.name == name);
    if known {
        return Ok(());
    }
    Err(format!(
        "security_headers: `{name}` names no built-in or custom security header preset"
    ))
}

/// The routes a change of the custom security header presets from
/// `before` to `after` would leave naming no preset: each route whose
/// `security_headers` resolves with `before` and no longer with `after`
/// (a removed or renamed preset). A route that already named nothing is
/// not this change's doing and is left out.
pub fn routes_losing_their_preset<'a>(
    routes: &'a [Route],
    before: &[SecurityHeaderPreset],
    after: &[SecurityHeaderPreset],
) -> Vec<&'a Route> {
    routes
        .iter()
        .filter(|route| {
            validate_security_headers_preset(&route.security_headers, before).is_ok()
                && validate_security_headers_preset(&route.security_headers, after).is_err()
        })
        .collect()
}

/// Validate a `BotProtectionConfig` and return it normalised: country
/// codes uppercased, bypass entries trimmed, rDNS suffixes lowercased.
/// Bounds every numeric knob and compiles every user-agent regex, so a
/// hand-written config cannot reach the request filter out of spec.
///
/// # Errors
///
/// The first rule broken, naming the field and the value.
pub fn validate_bot_protection(cfg: &BotProtectionConfig) -> Result<BotProtectionConfig, String> {
    if cfg.cookie_ttl_s == 0 {
        return Err("bot_protection.cookie_ttl_s must be > 0".into());
    }
    if cfg.cookie_ttl_s > BOT_COOKIE_TTL_MAX {
        return Err(format!(
            "bot_protection.cookie_ttl_s must be <= {BOT_COOKIE_TTL_MAX} (7 days)"
        ));
    }
    if !(BOT_POW_DIFFICULTY_MIN..=BOT_POW_DIFFICULTY_MAX).contains(&cfg.pow_difficulty) {
        return Err(format!(
            "bot_protection.pow_difficulty must be in {BOT_POW_DIFFICULTY_MIN}..={BOT_POW_DIFFICULTY_MAX}"
        ));
    }
    let alpha_chars: Vec<char> = cfg.captcha_alphabet.chars().collect();
    if alpha_chars.len() < BOT_CAPTCHA_ALPHABET_MIN {
        return Err(format!(
            "bot_protection.captcha_alphabet shorter than minimum of \
             {BOT_CAPTCHA_ALPHABET_MIN} characters"
        ));
    }
    if alpha_chars.len() > BOT_CAPTCHA_ALPHABET_MAX {
        return Err(format!(
            "bot_protection.captcha_alphabet longer than maximum of \
             {BOT_CAPTCHA_ALPHABET_MAX} characters"
        ));
    }
    let mut seen = Vec::<char>::with_capacity(alpha_chars.len());
    for c in &alpha_chars {
        if !c.is_ascii_graphic() {
            return Err(
                "bot_protection.captcha_alphabet contains non-ASCII-printable \
                 character (must be ASCII 0x21..=0x7e)"
                    .into(),
            );
        }
        if seen.contains(c) {
            return Err(format!(
                "bot_protection.captcha_alphabet contains duplicate '{c}'"
            ));
        }
        seen.push(*c);
    }

    let check_cap = |label: &str, len: usize| -> Result<(), String> {
        if len > BOT_MAX_BYPASS_ENTRIES_PER_CATEGORY {
            return Err(format!(
                "bot_protection.bypass.{label}: at most \
                 {BOT_MAX_BYPASS_ENTRIES_PER_CATEGORY} entries allowed"
            ));
        }
        Ok(())
    };
    let country = |label: &str, raw: &str| -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.len() != 2 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(format!(
                "bot_protection.{label}: '{trimmed}' is not a valid ISO 3166-1 alpha-2 code"
            ));
        }
        Ok(trimmed.to_ascii_uppercase())
    };

    check_cap("ip_cidrs", cfg.bypass.ip_cidrs.len())?;
    let mut ip_cidrs = Vec::with_capacity(cfg.bypass.ip_cidrs.len());
    for raw in &cfg.bypass.ip_cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("bot_protection.bypass.ip_cidrs: empty entry".into());
        }
        if crate::connection_filter::parse_cidr(trimmed).is_err() {
            return Err(format!(
                "bot_protection.bypass.ip_cidrs: '{trimmed}' is not a valid IP or CIDR"
            ));
        }
        ip_cidrs.push(trimmed.to_string());
    }

    check_cap("asns", cfg.bypass.asns.len())?;
    if cfg.bypass.asns.contains(&0) {
        return Err("bot_protection.bypass.asns: 0 is not a valid ASN (IANA reserves 0)".into());
    }

    check_cap("countries", cfg.bypass.countries.len())?;
    let countries = cfg
        .bypass
        .countries
        .iter()
        .map(|raw| country("bypass.countries", raw))
        .collect::<Result<Vec<String>, String>>()?;

    check_cap("user_agents", cfg.bypass.user_agents.len())?;
    let mut user_agents = Vec::with_capacity(cfg.bypass.user_agents.len());
    for raw in &cfg.bypass.user_agents {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("bot_protection.bypass.user_agents: empty pattern".into());
        }
        regex::Regex::new(trimmed).map_err(|e| {
            format!("bot_protection.bypass.user_agents: '{trimmed}' is not a valid regex: {e}")
        })?;
        user_agents.push(trimmed.to_string());
    }

    // A bare TLD would match every host under it, almost always a
    // mistake; a trailing dot (canonical DNS form) is accepted.
    check_cap("rdns", cfg.bypass.rdns.len())?;
    let mut rdns = Vec::with_capacity(cfg.bypass.rdns.len());
    for raw in &cfg.bypass.rdns {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err("bot_protection.bypass.rdns: empty entry".into());
        }
        if !trimmed.chars().all(|c| c.is_ascii_graphic()) {
            return Err(format!(
                "bot_protection.bypass.rdns: '{trimmed}' contains non-ASCII-printable character"
            ));
        }
        if trimmed.starts_with('.') {
            return Err(format!(
                "bot_protection.bypass.rdns: '{trimmed}' must not start with a dot"
            ));
        }
        if !trimmed.trim_end_matches('.').contains('.') {
            return Err(format!(
                "bot_protection.bypass.rdns: '{trimmed}' must contain at least one \
                 dot (a bare TLD like 'com' would match every `.com` host and \
                 is almost always a mistake)"
            ));
        }
        rdns.push(trimmed);
    }

    let only_country = match cfg.only_country.as_ref() {
        Some(list) if list.is_empty() => {
            return Err(
                "bot_protection.only_country: empty list; use null instead to \
                 signal 'challenge applies to all traffic'"
                    .into(),
            );
        }
        Some(list) => {
            check_cap("only_country", list.len())?;
            Some(
                list.iter()
                    .map(|raw| country("only_country", raw))
                    .collect::<Result<Vec<String>, String>>()?,
            )
        }
        None => None,
    };

    Ok(BotProtectionConfig {
        mode: cfg.mode,
        cookie_ttl_s: cfg.cookie_ttl_s,
        pow_difficulty: cfg.pow_difficulty,
        captcha_alphabet: cfg.captcha_alphabet.clone(),
        bypass: BotBypassRules {
            ip_cidrs,
            asns: cfg.bypass.asns.clone(),
            countries,
            user_agents,
            rdns,
        },
        only_country,
    })
}

/// Validate one path rule, `index` naming it: an origin-form path of at
/// most 1024 characters, a redirect URL, an HTTP `return_status`, and
/// the route-level bounds on its cache TTL and rate-limit overrides
/// (a negative TTL would wrap to a practically endless freshness).
///
/// # Errors
///
/// The rule broken, naming `path_rules[index]` and the field.
pub fn validate_path_rule(index: usize, rule: &PathRule) -> Result<(), String> {
    let label = |field: &str| format!("path_rules[{index}].{field}");
    if !rule.path.starts_with('/') {
        return Err(format!(
            "{} must start with '/': {}",
            label("path"),
            rule.path
        ));
    }
    if rule.path.len() > 1024 {
        return Err(format!("{} must be <= 1024 characters", label("path")));
    }
    if rule.path.chars().any(|c| c.is_whitespace()) {
        return Err(format!("{} must not contain whitespace", label("path")));
    }
    if let Some(target) = &rule.redirect_to {
        validate_redirect_to(target, &label("redirect_to"))?;
    }
    if let Some(status) = rule.return_status {
        check_range(status, 100, 599, &label("return_status"))?;
    }
    if let Some(ttl) = rule.cache_ttl_s {
        check_range(ttl, 0, CACHE_TTL_S_MAX, &label("cache_ttl_s"))?;
    }
    if let Some(rps) = rule.rate_limit_rps {
        check_range(rps, 0, LEGACY_RATE_LIMIT_MAX, &label("rate_limit_rps"))?;
    }
    if let Some(burst) = rule.rate_limit_burst {
        check_range(burst, 0, LEGACY_RATE_LIMIT_MAX, &label("rate_limit_burst"))?;
    }
    Ok(())
}

/// Whether `name` is an RFC 7230 token, the alphabet of an HTTP field
/// name.
fn is_token(name: &str) -> Option<char> {
    name.chars().find(|&c| {
        !(c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '.'
                    | '^'
                    | '_'
                    | '`'
                    | '|'
                    | '~'
            ))
    })
}

/// Validate a header-routing rule: a header name of 1 to 256 token
/// characters, a non-empty value for an exact or prefix match (an
/// empty one would match every request), and a regex the `regex` crate
/// compiles.
///
/// # Errors
///
/// The rule broken, naming `header_rules`.
pub fn validate_header_rule(rule: &HeaderRule) -> Result<(), String> {
    let name = &rule.header_name;
    if name.is_empty() {
        return Err("header_rules: header_name must not be empty".into());
    }
    if name.len() > 256 {
        return Err("header_rules: header_name must be <= 256 characters".into());
    }
    if let Some(c) = is_token(name) {
        return Err(format!(
            "header_rules: header_name {name:?} contains `{c}` which is not a \
             valid HTTP field-name character (RFC 7230 token)"
        ));
    }
    match rule.match_type {
        HeaderMatchType::Exact | HeaderMatchType::Prefix if rule.value.is_empty() => Err(format!(
            "header_rules: {} match requires a non-empty value (use regex '.*' if you really want match-all)",
            rule.match_type.as_str()
        )),
        HeaderMatchType::Regex => regex::Regex::new(&rule.value)
            .map(|_| ())
            .map_err(|e| format!("header_rules: invalid regex for header {name}: {e}")),
        _ => Ok(()),
    }
}

/// Largest `response_rewrite.max_body_bytes`: 128 MiB, since every
/// rewritten response is buffered whole.
pub const RESPONSE_REWRITE_MAX_BODY_CEILING: u32 = 128 * 1_048_576;

/// Validate a response-body rewrite: at least one rule, a body cap in
/// `1..=`[`RESPONSE_REWRITE_MAX_BODY_CEILING`], and each rule a
/// non-empty pattern of at most 4096 characters, a replacement of at
/// most 4096, a regex that compiles and names no group it lacks, and a
/// `max_replacements` that is not 0.
///
/// # Errors
///
/// The rule broken, naming `response_rewrite` and the rule index.
pub fn validate_response_rewrite(config: &ResponseRewriteConfig) -> Result<(), String> {
    const PATTERN_MAX_LEN: usize = 4096;
    const REPLACEMENT_MAX_LEN: usize = 4096;
    if config.rules.is_empty() {
        return Err(
            "response_rewrite.rules must not be empty (use null/missing to disable)".into(),
        );
    }
    if config.max_body_bytes == 0 {
        return Err("response_rewrite.max_body_bytes must be > 0".into());
    }
    if config.max_body_bytes > RESPONSE_REWRITE_MAX_BODY_CEILING {
        return Err(format!(
            "response_rewrite.max_body_bytes must be <= {RESPONSE_REWRITE_MAX_BODY_CEILING} ({} MiB)",
            RESPONSE_REWRITE_MAX_BODY_CEILING / 1_048_576
        ));
    }
    for (i, rule) in config.rules.iter().enumerate() {
        if rule.pattern.is_empty() {
            return Err(format!(
                "response_rewrite.rules[{i}]: pattern must not be empty"
            ));
        }
        if rule.pattern.len() > PATTERN_MAX_LEN {
            return Err(format!(
                "response_rewrite.rules[{i}]: pattern must be <= {PATTERN_MAX_LEN} characters"
            ));
        }
        if rule.replacement.len() > REPLACEMENT_MAX_LEN {
            return Err(format!(
                "response_rewrite.rules[{i}]: replacement must be <= {REPLACEMENT_MAX_LEN} characters"
            ));
        }
        if rule.is_regex {
            let compiled = regex::Regex::new(&rule.pattern)
                .map_err(|e| format!("response_rewrite.rules[{i}]: invalid regex: {e}"))?;
            if let Some((n, max_ref)) =
                first_reference_past(&rule.replacement, compiled.captures_len())
            {
                return Err(format!(
                    "response_rewrite.rules[{i}]: replacement references `${n}` \
                     but the pattern has only {max_ref} capture {}",
                    groups(max_ref)
                ));
            }
        }
        if rule.max_replacements == Some(0) {
            return Err(format!(
                "response_rewrite.rules[{i}]: max_replacements must be > 0 (or null for unlimited)"
            ));
        }
    }
    Ok(())
}

/// Longest traffic split `name`, after trimming.
pub const TRAFFIC_SPLIT_NAME_MAX: usize = 128;

/// Refuse a traffic split that would silently break the feature: a
/// weight outside 0..=100 (the `u8` lets 101..=255 through), a non-zero
/// weight with no backend (it would take its band of traffic and divert
/// none of it), or a name too long or holding a control character.
///
/// # Errors
///
/// The first rule broken, naming the field.
pub fn validate_traffic_split(split: &TrafficSplit) -> Result<(), String> {
    if split.weight_percent > 100 {
        return Err(format!(
            "traffic_splits: weight_percent must be 0..=100, got {}",
            split.weight_percent
        ));
    }
    if split.weight_percent > 0 && split.backend_ids.is_empty() {
        return Err(
            "traffic_splits: a split with weight > 0 must list at least one backend".into(),
        );
    }
    let name = split.name.trim();
    if name.len() > TRAFFIC_SPLIT_NAME_MAX {
        return Err(format!(
            "traffic_splits: name must be <= {TRAFFIC_SPLIT_NAME_MAX} characters"
        ));
    }
    if name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("traffic_splits: name contains a control character".into());
    }
    Ok(())
}

/// Refuse a route's traffic splits when one breaks
/// [`validate_traffic_split`] or their weights add up past 100%. The
/// engine would clamp the total silently; refusing names the typo.
///
/// # Errors
///
/// The first rule broken, naming the field.
pub fn validate_traffic_splits(splits: &[TrafficSplit]) -> Result<(), String> {
    for split in splits {
        validate_traffic_split(split)?;
    }
    let total: u32 = splits.iter().map(|s| u32::from(s.weight_percent)).sum();
    if total > 100 {
        return Err(format!(
            "traffic_splits: cumulative weight_percent must be <= 100, got {total}"
        ));
    }
    Ok(())
}

/// Longest `mirror.timeout_ms` (60 s).
pub const MIRROR_TIMEOUT_MS_MAX: u32 = 60_000;

/// Largest `mirror.max_body_bytes` (128 MiB): beyond it, the concurrent
/// mirrors' buffered bodies amplify memory without the operator
/// noticing. `0` mirrors headers only.
pub const MIRROR_MAX_BODY_BYTES_MAX: u32 = 128 * 1_048_576;

/// Refuse a mirror configuration that would be silently broken: no
/// shadow backend, a blank backend id, a sample outside 0..=100, a zero
/// or overlong timeout, or a body cap past [`MIRROR_MAX_BODY_BYTES_MAX`].
///
/// # Errors
///
/// The first rule broken, naming the field.
pub fn validate_mirror(mirror: &MirrorConfig) -> Result<(), String> {
    if mirror.backend_ids.is_empty() {
        return Err("mirror.backend_ids must not be empty (use null/missing to disable)".into());
    }
    if mirror.backend_ids.iter().any(|id| id.trim().is_empty()) {
        return Err("mirror.backend_ids entries must be non-empty".into());
    }
    if mirror.sample_percent > 100 {
        return Err(format!(
            "mirror.sample_percent must be 0..=100, got {}",
            mirror.sample_percent
        ));
    }
    if mirror.timeout_ms == 0 {
        return Err("mirror.timeout_ms must be > 0".into());
    }
    if mirror.timeout_ms > MIRROR_TIMEOUT_MS_MAX {
        return Err(format!(
            "mirror.timeout_ms must be <= {MIRROR_TIMEOUT_MS_MAX} ({} seconds)",
            MIRROR_TIMEOUT_MS_MAX / 1_000
        ));
    }
    if mirror.max_body_bytes > MIRROR_MAX_BODY_BYTES_MAX {
        return Err(format!(
            "mirror.max_body_bytes must be <= {MIRROR_MAX_BODY_BYTES_MAX} ({} MiB); larger \
             bodies should be mirrored via a dedicated replay tool",
            MIRROR_MAX_BODY_BYTES_MAX / 1_048_576
        ));
    }
    Ok(())
}

/// Refuse a whole route that breaks a rule the route write handlers
/// apply field by field, `custom_presets` being the custom security
/// header presets the route may name. What it does not cover: the
/// hostname shapes and the compression settings (checked beside it by
/// the import), and the rules that need a parser this crate does not
/// carry, which the API runs on an imported route with the functions
/// its handlers use: header names and values (`http`), the forward-auth
/// address (`http`) and the mTLS CA bundle (`x509-parser`).
///
/// # Errors
///
/// The first rule broken, naming the field.
pub fn validate_route(
    route: &Route,
    custom_presets: &[SecurityHeaderPreset],
) -> Result<(), String> {
    RouteNumbers::of(route).validate()?;
    validate_waf_body_scan_max_bytes(route.waf_body_scan_max_bytes)?;
    validate_route_path(&route.path_prefix, "path_prefix")?;
    for (value, label) in [
        (&route.strip_path_prefix, "strip_path_prefix"),
        (&route.add_path_prefix, "add_path_prefix"),
    ] {
        if let Some(path) = value {
            validate_route_path(path, label)?;
        }
    }
    if let Some(target) = &route.redirect_to {
        validate_redirect_to(target, "redirect_to")?;
    }
    if let Some(pattern) = &route.path_rewrite_pattern {
        validate_path_rewrite_pattern(pattern)?;
    }
    if let Some(replacement) = &route.path_rewrite_replacement {
        validate_path_rewrite_replacement(replacement, route.path_rewrite_pattern.as_deref())?;
    }
    for origin in &route.cors_allowed_origins {
        validate_cors_origin(origin.trim(), "cors_allowed_origins")?;
    }
    for method in &route.cors_allowed_methods {
        validate_http_method(method.trim(), "cors_allowed_methods")?;
    }
    for method in &route.retry_on_methods {
        validate_http_method(method.trim(), "retry_on_methods")?;
    }
    validate_ip_list(&route.ip_allowlist, "ip_allowlist")?;
    validate_ip_list(&route.ip_denylist, "ip_denylist")?;
    validate_security_headers_preset(&route.security_headers, custom_presets)?;
    if let Some(html) = &route.error_page_html {
        validate_error_page_html(html)?;
    }
    validate_group_name(&route.group_name)?;
    validate_node_selector_names(&route.node_selector)?;
    validate_basic_auth_pair(route)?;
    if let Some(rate_limit) = &route.rate_limit {
        validate_rate_limit(rate_limit)?;
    }
    if let Some(geoip) = &route.geoip {
        geoip.normalised()?;
    }
    if let Some(bot) = &route.bot_protection {
        validate_bot_protection(bot)?;
    }
    for (index, rule) in route.path_rules.iter().enumerate() {
        validate_path_rule(index, rule)?;
    }
    for rule in &route.header_rules {
        validate_header_rule(rule)?;
    }
    if let Some(rewrite) = &route.response_rewrite {
        validate_response_rewrite(rewrite)?;
    }
    validate_traffic_splits(&route.traffic_splits)?;
    if let Some(mirror) = &route.mirror {
        validate_mirror(mirror)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A route holding only what its serde defaults do not fill.
    fn route() -> Route {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "round_robin",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a minimal route")
    }

    fn path_rule(fields: serde_json::Value) -> PathRule {
        let mut rule = serde_json::json!({ "path": "/api" });
        for (key, value) in fields.as_object().expect("an object") {
            rule[key] = value.clone();
        }
        serde_json::from_value(rule).expect("test setup: a path rule")
    }

    #[test]
    fn a_default_route_passes() {
        validate_route(&route(), &[]).expect("the defaults are valid");
    }

    #[test]
    fn a_path_rule_override_is_held_to_the_route_level_bounds() {
        for (field, refused) in [
            ("cache_ttl_s", serde_json::json!(-1)),
            ("cache_ttl_s", serde_json::json!(CACHE_TTL_S_MAX + 1)),
            (
                "rate_limit_rps",
                serde_json::json!(LEGACY_RATE_LIMIT_MAX + 1),
            ),
            (
                "rate_limit_burst",
                serde_json::json!(LEGACY_RATE_LIMIT_MAX + 1),
            ),
        ] {
            let rule = path_rule(serde_json::json!({ field: refused }));
            let reason = validate_path_rule(0, &rule).expect_err(field);
            assert!(
                reason.contains(&format!("path_rules[0].{field}")),
                "{reason}"
            );
        }
        // 0 lifts the limit, or stores the entry already stale; both
        // are values in their own right.
        for field in ["cache_ttl_s", "rate_limit_rps", "rate_limit_burst"] {
            validate_path_rule(0, &path_rule(serde_json::json!({ field: 0 }))).expect(field);
        }
    }

    #[test]
    fn a_route_whose_path_rule_breaks_a_bound_is_refused_whole() {
        let mut route = route();
        route.path_rules = vec![path_rule(serde_json::json!({ "cache_ttl_s": -5 }))];
        assert!(validate_route(&route, &[]).is_err());
    }

    #[test]
    fn a_header_rule_regex_that_does_not_compile_is_refused() {
        let rule: HeaderRule = serde_json::from_value(serde_json::json!({
            "header_name": "X-Tenant", "match_type": "regex", "value": "(unclosed",
            "backend_ids": [],
        }))
        .expect("test setup: a header rule");
        assert!(validate_header_rule(&rule)
            .expect_err("does not compile")
            .contains("invalid regex"));
    }

    #[test]
    fn a_security_header_preset_resolves_built_in_or_custom_and_nothing_else() {
        let custom = SecurityHeaderPreset {
            name: "house".into(),
            headers: Default::default(),
        };
        for builtin in builtin_security_presets() {
            validate_security_headers_preset(&builtin.name, &[]).expect("built-in");
        }
        validate_security_headers_preset("house", std::slice::from_ref(&custom)).expect("custom");
        assert!(validate_security_headers_preset("house", &[]).is_err());
    }

    #[test]
    fn only_the_routes_a_preset_change_strands_are_reported() {
        let house = SecurityHeaderPreset {
            name: "house".into(),
            headers: Default::default(),
        };
        let mut on_house = route();
        on_house.security_headers = "house".into();
        let mut already_stranded = route();
        already_stranded.security_headers = "gone-before".into();
        let on_builtin = route();
        let routes = [on_house, already_stranded, on_builtin];
        let stranded = routes_losing_their_preset(&routes, std::slice::from_ref(&house), &[]);
        assert_eq!(stranded.len(), 1);
        assert_eq!(stranded[0].security_headers, "house");
    }
}
