// Rendered from lorica-config's `validation::route` bounds, route model
// defaults and `LoadBalancing` variants and lorica-waf's `SEVERITY_SCALE` by
// lorica-api/tests/route_bounds_fixture.rs, which prints the whole file as it
// must read when the committed one differs. Replace the file with that output;
// never edit it by hand.

/** The range a route field accepts, both ends inclusive. */
export interface RouteFieldBound {
  readonly min: number;
  readonly max: number;
}

/** A route field the API holds to a range. */
export type RouteBoundedField =
  | 'connect_timeout_s'
  | 'read_timeout_s'
  | 'send_timeout_s'
  | 'cache_ttl_s'
  | 'cache_max_bytes'
  | 'max_connections'
  | 'slowloris_threshold_ms'
  | 'auto_ban_threshold'
  | 'auto_ban_duration_s'
  | 'return_status'
  | 'retry_attempts'
  | 'stale_while_revalidate_s'
  | 'stale_if_error_s'
  | 'cors_max_age_s'
  | 'max_request_body_bytes'
  | 'rate_limit_rps'
  | 'rate_limit_burst'
  | 'waf_body_scan_max_bytes';

/**
 * Every bounded numeric field of a route, by its name on the route
 * (`ROUTE_FIELD_BOUNDS`). A few also take a 0 below the range that clears
 * them; the form says which.
 */
export const ROUTE_FIELD_BOUNDS: Readonly<Record<RouteBoundedField, RouteFieldBound>> = {
  connect_timeout_s: { min: 1, max: 3600 },
  read_timeout_s: { min: 1, max: 3600 },
  send_timeout_s: { min: 1, max: 3600 },
  cache_ttl_s: { min: 0, max: 31536000 },
  cache_max_bytes: { min: 0, max: 137438953472 },
  max_connections: { min: 0, max: 1000000 },
  slowloris_threshold_ms: { min: 100, max: 600000 },
  auto_ban_threshold: { min: 0, max: 10000 },
  auto_ban_duration_s: { min: 1, max: 31536000 },
  return_status: { min: 100, max: 599 },
  retry_attempts: { min: 0, max: 10 },
  stale_while_revalidate_s: { min: 0, max: 86400 },
  stale_if_error_s: { min: 0, max: 86400 },
  cors_max_age_s: { min: 0, max: 86400 },
  max_request_body_bytes: { min: 0, max: 137438953472 },
  rate_limit_rps: { min: 0, max: 1000000 },
  rate_limit_burst: { min: 0, max: 1000000 },
  waf_body_scan_max_bytes: { min: 4096, max: 67108864 },
};

/** `RATE_LIMIT_MAX` of lorica-config's `validation::route`. */
export const RATE_LIMIT_MAX = 1000000;

/** `HEADER_NAME_MAX_LEN` of lorica-config's `validation::route`. */
export const HEADER_NAME_MAX_LEN = 256;

/** `HEADER_VALUE_MAX_BYTES` of lorica-config's `validation::route`. */
export const HEADER_VALUE_MAX_BYTES = 4096;

/** `HTTP_METHOD_MAX_LEN` of lorica-config's `validation::route`. */
export const HTTP_METHOD_MAX_LEN = 32;

/** `CORS_ORIGIN_MAX_LEN` of lorica-config's `validation::route`. */
export const CORS_ORIGIN_MAX_LEN = 2048;

/** `GROUP_NAME_MAX_LEN` of lorica-config's `validation::route`. */
export const GROUP_NAME_MAX_LEN = 64;

/** `ROUTE_PATH_MAX_LEN` of lorica-config's `validation::route`. */
export const ROUTE_PATH_MAX_LEN = 1024;

/** `PATH_REWRITE_REPLACEMENT_MAX_LEN` of lorica-config's `validation::route`. */
export const PATH_REWRITE_REPLACEMENT_MAX_LEN = 2048;

/** `ERROR_PAGE_HTML_MAX_BYTES` of lorica-config's `validation::route`. */
export const ERROR_PAGE_HTML_MAX_BYTES = 131072;

/** `DNS_NAME_MAX_LEN` of lorica-config's `validation::route`. */
export const DNS_NAME_MAX_LEN = 253;

/** `DNS_LABEL_MAX_LEN` of lorica-config's `validation::route`. */
export const DNS_LABEL_MAX_LEN = 63;

/** `FORWARD_AUTH_TIMEOUT_MS_MIN` of lorica-config's `validation::route`. */
export const FORWARD_AUTH_TIMEOUT_MS_MIN = 1;

/** `FORWARD_AUTH_TIMEOUT_MS_MAX` of lorica-config's `validation::route`. */
export const FORWARD_AUTH_TIMEOUT_MS_MAX = 60000;

/** `FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX` of lorica-config's `validation::route`. */
export const FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX = 60000;

/** `BOT_COOKIE_TTL_MAX` of lorica-config's `validation::route`. */
export const BOT_COOKIE_TTL_MAX = 604800;

/** `BOT_POW_DIFFICULTY_MIN` of lorica-config's `validation::route`. */
export const BOT_POW_DIFFICULTY_MIN = 14;

/** `BOT_POW_DIFFICULTY_MAX` of lorica-config's `validation::route`. */
export const BOT_POW_DIFFICULTY_MAX = 22;

/** `BOT_CAPTCHA_ALPHABET_MIN` of lorica-config's `validation::route`. */
export const BOT_CAPTCHA_ALPHABET_MIN = 10;

/** `BOT_CAPTCHA_ALPHABET_MAX` of lorica-config's `validation::route`. */
export const BOT_CAPTCHA_ALPHABET_MAX = 128;

/** `BOT_MAX_BYPASS_ENTRIES_PER_CATEGORY` of lorica-config's `validation::route`. */
export const BOT_MAX_BYPASS_ENTRIES_PER_CATEGORY = 500;

/** `MIRROR_TIMEOUT_MS_MAX` of lorica-config's `validation::route`. */
export const MIRROR_TIMEOUT_MS_MAX = 60000;

/** `MIRROR_MAX_BODY_BYTES_MAX` of lorica-config's `validation::route`. */
export const MIRROR_MAX_BODY_BYTES_MAX = 134217728;

/** `RESPONSE_REWRITE_MAX_BODY_CEILING` of lorica-config's `validation::route`. */
export const RESPONSE_REWRITE_MAX_BODY_CEILING = 134217728;

/** `RESPONSE_REWRITE_PATTERN_MAX_LEN` of lorica-config's `validation::route`. */
export const RESPONSE_REWRITE_PATTERN_MAX_LEN = 4096;

/** `RESPONSE_REWRITE_REPLACEMENT_MAX_LEN` of lorica-config's `validation::route`. */
export const RESPONSE_REWRITE_REPLACEMENT_MAX_LEN = 4096;

/** `TRAFFIC_SPLIT_NAME_MAX` of lorica-config's `validation::route`. */
export const TRAFFIC_SPLIT_NAME_MAX = 128;

/** `MTLS_CA_PEM_MAX_BYTES` of lorica-config's `validation::route`. */
export const MTLS_CA_PEM_MAX_BYTES = 1048576;

/** `MTLS_ALLOWED_ORGANIZATIONS_MAX` of lorica-config's `validation::route`. */
export const MTLS_ALLOWED_ORGANIZATIONS_MAX = 100;

/** `MTLS_ORGANIZATION_MAX_LEN` of lorica-config's `validation::route`. */
export const MTLS_ORGANIZATION_MAX_LEN = 256;

/** `GEOIP_COUNTRIES_MAX` of lorica-config's `validation::route`. */
export const GEOIP_COUNTRIES_MAX = 300;

/** `ABSOLUTE_PATH_MAX_LEN` of lorica-config's `validation::settings`. */
export const ABSOLUTE_PATH_MAX_LEN = 4096;

/** `CONNECT_TIMEOUT_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const CONNECT_TIMEOUT_S_DEFAULT = 5;

/** `READ_TIMEOUT_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const READ_TIMEOUT_S_DEFAULT = 60;

/** `SEND_TIMEOUT_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const SEND_TIMEOUT_S_DEFAULT = 60;

/** `CACHE_TTL_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const CACHE_TTL_S_DEFAULT = 300;

/** `CACHE_MAX_BYTES_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const CACHE_MAX_BYTES_DEFAULT = 52428800;

/** `SLOWLORIS_THRESHOLD_MS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const SLOWLORIS_THRESHOLD_MS_DEFAULT = 5000;

/** `AUTO_BAN_DURATION_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const AUTO_BAN_DURATION_S_DEFAULT = 3600;

/** `WAF_BODY_SCAN_MAX_BYTES_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const WAF_BODY_SCAN_MAX_BYTES_DEFAULT = 1048576;

/** `STALE_WHILE_REVALIDATE_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const STALE_WHILE_REVALIDATE_S_DEFAULT = 10;

/** `STALE_IF_ERROR_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const STALE_IF_ERROR_S_DEFAULT = 60;

/** `FORWARD_AUTH_TIMEOUT_MS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const FORWARD_AUTH_TIMEOUT_MS_DEFAULT = 5000;

/** `FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT = 0;

/** `MIRROR_SAMPLE_PERCENT_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const MIRROR_SAMPLE_PERCENT_DEFAULT = 100;

/** `MIRROR_TIMEOUT_MS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const MIRROR_TIMEOUT_MS_DEFAULT = 5000;

/** `MIRROR_MAX_BODY_BYTES_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const MIRROR_MAX_BODY_BYTES_DEFAULT = 1048576;

/** `RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT = 1048576;

/** `BOT_COOKIE_TTL_S_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const BOT_COOKIE_TTL_S_DEFAULT = 86400;

/** `BOT_POW_DIFFICULTY_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const BOT_POW_DIFFICULTY_DEFAULT = 18;

/** `WAF_ENABLED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const WAF_ENABLED_DEFAULT = false;

/** `FORCE_HTTPS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const FORCE_HTTPS_DEFAULT = false;

/** `ACCESS_LOG_ENABLED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const ACCESS_LOG_ENABLED_DEFAULT = true;

/** `WEBSOCKET_ENABLED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const WEBSOCKET_ENABLED_DEFAULT = true;

/** `COMPRESSION_ENABLED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const COMPRESSION_ENABLED_DEFAULT = false;

/** `CACHE_ENABLED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const CACHE_ENABLED_DEFAULT = false;

/** `STICKY_SESSION_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const STICKY_SESSION_DEFAULT = false;

/** `SERVE_ROBOTS_TXT_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const SERVE_ROBOTS_TXT_DEFAULT = false;

/** `CASE_INSENSITIVE_PATHS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const CASE_INSENSITIVE_PATHS_DEFAULT = false;

/** `MTLS_REQUIRED_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const MTLS_REQUIRED_DEFAULT = false;

/** `PATH_PREFIX_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const PATH_PREFIX_DEFAULT = "/";

/** `SECURITY_HEADERS_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const SECURITY_HEADERS_DEFAULT = "moderate";

/** `RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT = "text/";

/** `BOT_CAPTCHA_ALPHABET_DEFAULT` of lorica-config's route model, applied when the field is left unset. */
export const BOT_CAPTCHA_ALPHABET_DEFAULT = "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ";

/** `LoadBalancing::default()` of lorica-config's route model, applied when the field is left unset. */
export const LOAD_BALANCING_DEFAULT = "round_robin";

/** `WafMode::default()` of lorica-config's route model, applied when the field is left unset. */
export const WAF_MODE_DEFAULT = "detection";

/** `RateLimitScope::default()` of lorica-config's route model, applied when the field is left unset. */
export const RATE_LIMIT_SCOPE_DEFAULT = "per_ip";

/** Every balancing algorithm, routes and streams alike, in the order of lorica-config's `LoadBalancing::VARIANTS`. */
export const LOAD_BALANCING_VALUES = ['round_robin', 'consistent_hash', 'random', 'peak_ewma', 'least_conn', 'p2c'] as const;

/** The WAF severity scale every rule is scored on (`lorica_waf::SEVERITY_SCALE`). */
export const WAF_SEVERITY_MIN = 1;
export const WAF_SEVERITY_MAX = 5;

/** The severity a custom rule takes when created without one (`lorica_waf::DEFAULT_CUSTOM_RULE_SEVERITY`). */
export const WAF_CUSTOM_RULE_DEFAULT_SEVERITY = 3;
