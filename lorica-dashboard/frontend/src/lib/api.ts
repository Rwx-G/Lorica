const BASE = '/api/v1';

/**
 * Defense-in-depth sanitisation of a `Content-Disposition` filename
 * extracted from a server response (v1.5.1 audit L-8).
 *
 * The server side already runs `sanitize_filename` on the cert
 * `domain` (rejects path traversal, non-ASCII, etc.) and falls
 * back to the opaque cert id when the result is empty, so the
 * happy path returns a clean ASCII string. This helper is the
 * browser-side belt that keeps `<a download>` honest if a future
 * regression, a malformed response, or a different endpoint that
 * borrows the same client code ever surfaces a header with
 * control characters or path separators.
 *
 * - Strips `[\x00-\x1f]` (NUL, CR, LF, BEL, all C0 controls) and
 *   `/` `\` path separators - the browser already strips path
 *   components from `<a download>`, so the worst case absent this
 *   helper is "confusing filename", but the explicit replace
 *   removes the ambiguity.
 * - Caps the result at 255 chars (POSIX `NAME_MAX`) so a 4 MiB
 *   header value cannot grow `a.download` to a string browsers
 *   then refuse to handle.
 * - Returns `fallback` when the header is missing, malformed
 *   (no `filename="..."` token), or the sanitised result is
 *   empty - never returns `""`.
 *
 * Only handles the basic RFC 6266 `filename="..."` form ; the
 * `filename*=UTF-8''...` extended form is not used by any Lorica
 * endpoint today, so adding parsing for it would be dead code.
 */
export function sanitizeFilenameFromHeader(
  contentDisposition: string,
  fallback: string,
): string {
  const match = /filename="([^"]+)"/.exec(contentDisposition);
  if (!match) return fallback;
  // eslint-disable-next-line no-control-regex
  const cleaned = match[1].replace(/[\x00-\x1f\\/]/g, '_').slice(0, 255);
  return cleaned.length > 0 ? cleaned : fallback;
}

import { get } from 'svelte/store';
import type {
  ClusterNodeResponse,
  ClusterStatus,
  DriftReport,
  FleetAccessRow,
  FleetBanRow,
  FleetWafRow,
  JoinTokenResponse,
  ReplicationStatus,
  RevokeNodeResponse,
} from './cluster';
import type {
  AdcsKeyType,
  AdcsSubjectField,
  AdoptionUnavailableReason,
  CertificateSource,
} from './adcs.generated';
import type {
  MatchAnchor,
  TcpCheckTemplateName,
  UdpCheckTemplateName,
} from './health-check-templates.generated';
import type { CompressionEncoding } from './compression.generated';
import type { LOAD_BALANCING_VALUES } from './route-bounds.generated';
import type {
  STREAM_BIND_FAILURE_KINDS,
  STREAM_BIND_STATE_KINDS,
  STREAM_CEILING_BOUNDS,
  STREAM_MATCHER_KINDS,
  STREAM_PROTOCOLS,
  STREAM_PROXY_PROTOCOLS,
  STREAM_TLS_MODES,
} from './stream-vocabulary.generated';

export type { AdcsKeyType, AdcsSubjectField, CertificateSource };
export type { MatchAnchor, TcpCheckTemplateName, UdpCheckTemplateName };

export interface ApiError {
  code: string;
  message: string;
  /**
   * The HTTP status of a refused request, absent on a network failure.
   * Some answers are told apart by status alone: a 504 can come from a
   * reverse proxy in front of the node, with no JSON envelope and so
   * no `code` the node chose.
   */
  status?: number;
  /** The failing step's closed name, on an AD CS `adcs_error` (Epic 13). */
  step?: string;
}

/** Body of `POST /api/v1/cluster/tokens` (Story 9.3, 9.5 D15). */
export interface MintTokenRequest {
  ttl_seconds?: number;
  /**
   * Mandatory since Story 9.5 D15. A route's `node_selector` names
   * nodes, and that name decides which private keys a node receives,
   * so the token, not the joining machine, chooses it.
   */
  node_name: string;
  source_cidr?: string;
}

/** Filters accepted by the two fleet fan-in endpoints. */
export interface FleetQueryParams {
  node?: string;
  route?: string;
  /** Exact WAF rule category. Ignored by the access-log endpoint. */
  category?: string;
  /** First digit of the response status. Ignored by the WAF endpoint. */
  status_class?: number;
  from?: string;
  to?: string;
  before_id?: number;
  limit?: number;
}

/**
 * One page of fan-in rows. `next_cursor` is `null` on the last page,
 * and there is deliberately no total (Story 9.6 AC #9).
 */
export interface FleetPage<T> {
  rows: T[];
  next_cursor: number | null;
}

/**
 * Build the query string, omitting every unset filter.
 *
 * Exported for its unit tests: an omitted filter and a filter set to
 * the empty string must produce the same URL, because the backend
 * treats a present-but-empty `node` as "match the node whose id is the
 * empty string" and would return nothing.
 */
/**
 * `?node=` for the SLA reads (Story 9.7 AC #5): one follower's own
 * figures, computed on that follower and served by the control plane.
 * Empty or absent is this node, so nothing is sent.
 */
export function nodeQuery(node?: string): string {
  return node ? `?node=${encodeURIComponent(node)}` : '';
}

/**
 * The windows the two SLA overviews compute, by the label their rows
 * carry (`SlaOverviewWindow` in `openapi.yaml`, which a test pins).
 */
export const SLA_OVERVIEW_WINDOWS = ['1h', '24h'] as const;
export type SlaOverviewWindow = (typeof SLA_OVERVIEW_WINDOWS)[number];

/** `?node=` and `?window=` for an SLA overview; absent ones are not sent. */
function overviewQuery(node?: string, window?: SlaOverviewWindow): string {
  const query = new URLSearchParams();
  if (node) query.set('node', node);
  if (window) query.set('window', window);
  const qs = query.toString();
  return qs ? `?${qs}` : '';
}

export function fleetQuery(params: FleetQueryParams): string {
  const q = new URLSearchParams();
  if (params.node) q.set('node', params.node);
  if (params.route) q.set('route', params.route);
  if (params.category) q.set('category', params.category);
  if (params.status_class) q.set('status_class', String(params.status_class));
  if (params.from) q.set('from', params.from);
  if (params.to) q.set('to', params.to);
  if (params.before_id !== undefined) q.set('before_id', String(params.before_id));
  if (params.limit !== undefined) q.set('limit', String(params.limit));
  const s = q.toString();
  return s ? `?${s}` : '';
}

/** A follower's break-glass window (Story 9.4 AC #11). */
export interface BreakGlassState {
  active: boolean;
  until: string | null;
  remaining_s: number | null;
}

/** What `POST /api/v1/cluster/leave` reports. */
export interface LeaveFleetResult {
  node_id: string;
  /**
   * `false` when the control plane could not be told. The node has
   * still left; the operator must revoke it on the control plane.
   */
  control_plane_notified: boolean;
}

/** The token, shown once and never recoverable. */
export interface MintedTokenResponse {
  token: string;
  public_id: string;
  expires_at: string;
  bound_node_name: string | null;
  bound_source_cidr: string | null;
}

export interface ApiResponse<T> {
  data?: T;
  error?: ApiError;
}

/**
 * The header that marks a request no user action caused, so the server
 * checks the session without renewing it (`BACKGROUND_REQUEST_HEADER`
 * in `lorica-api/src/middleware/auth.rs`). Without it every poll slid
 * the 30-minute idle window and a tab left open never signed out.
 */
export const BACKGROUND_REQUEST_HEADER = 'X-Lorica-Background';

/**
 * How long after a click or a key press a request still counts as the
 * user's. A page a click opens fetches at once, and a save answers and
 * reloads within a few seconds; a timer that fires later is a poll.
 */
export const USER_ACTIVITY_WINDOW_MS = 10_000;

let lastUserActivity = Number.NEGATIVE_INFINITY;

/** Record a user action now; the requests of the next few seconds renew the session. */
export function markUserActivity(now: number = Date.now()): void {
  lastUserActivity = now;
}

/** Whether a request sent at `now` is a background one. */
export function isBackgroundRequest(now: number = Date.now()): boolean {
  return now - lastUserActivity > USER_ACTIVITY_WINDOW_MS;
}

/**
 * Listen for the user's clicks and key presses on `target`, so a
 * request sent shortly after one renews the session and a poll does
 * not. Returns the function that stops listening.
 */
export function trackUserActivity(target: EventTarget = window): () => void {
  const mark = () => markUserActivity();
  target.addEventListener('pointerdown', mark, { capture: true });
  target.addEventListener('keydown', mark, { capture: true });
  return () => {
    target.removeEventListener('pointerdown', mark, { capture: true });
    target.removeEventListener('keydown', mark, { capture: true });
  };
}

/** The `code` of the 403 a session owing a password change gets anywhere else. */
export const PASSWORD_CHANGE_REQUIRED = 'password_change_required';

/**
 * A 401 on a call the dashboard made with its session: back to the
 * sign-in screen, which says why, and the error the page that asked
 * shows. Shared by `request` and the binary upload, which sends its own
 * multipart body, so the two cannot drift apart again. Only a session the dashboard held can expire: the `/auth/me` probe of
 * a first visit answers 401 too, and must leave the sign-in screen as
 * it is.
 */
async function sessionEnded(): Promise<ApiError> {
  const { auth } = await import('./auth');
  if (get(auth).status !== 'unauthenticated') {
    auth.set({ status: 'unauthenticated', reason: 'expired' });
  }
  return { code: 'unauthorized', message: 'Session expired. Please sign in again.', status: 401 };
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<ApiResponse<T>> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (isBackgroundRequest()) headers[BACKGROUND_REQUEST_HEADER] = '1';
  const opts: RequestInit = {
    method,
    credentials: 'same-origin',
    headers,
  };
  if (body !== undefined) {
    opts.body = JSON.stringify(body);
  }
  if (signal) {
    opts.signal = signal;
  }

  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, opts);
  } catch {
    // Network error (backend unreachable, connection refused)
    return { error: { code: 'network_error', message: 'Unable to reach the server. Is Lorica running?' } };
  }

  // A wrong current password on a password change is a 400, so a typo
  // there does not land here.
  if (res.status === 401 && path !== '/auth/login') return { error: await sessionEnded() };

  let json: Record<string, unknown>;
  try {
    json = await res.json();
  } catch {
    // Non-JSON response (e.g., backend returned HTML error page)
    return {
      error: {
        code: 'parse_error',
        message: `Server returned invalid response (${res.status})`,
        status: res.status,
      },
    };
  }

  if (!res.ok) {
    const err = json.error && typeof json.error === 'object' && 'code' in json.error
      ? (json.error as ApiError)
      : { code: 'unknown', message: res.statusText };
    if (res.status === 403) return { error: await forbidden(err) };
    return { error: { ...err, status: res.status } };
  }
  return { data: json.data as T };
}

/**
 * A 403, as the page that asked shows it.
 *
 * A session that owes a password change is sent to the change screen:
 * the server refuses it everything else. A role refusal keeps the
 * server's reason (which role the action needs) in the message the
 * page toasts; there is no second, generic toast on top of it, and a
 * background poll a Viewer cannot make stays silent.
 */
async function forbidden(err: ApiError): Promise<ApiError> {
  if (err.code === PASSWORD_CHANGE_REQUIRED) {
    const { auth } = await import('./auth');
    auth.set({ status: 'must_change_password' });
    return { ...err, status: 403 };
  }
  const reason = err.message.replace(/^forbidden:\s*/, '');
  // The authorize layer's refusal reads `requires <role> role`; any
  // other 403 keeps its own reason.
  const message = reason.startsWith('requires ')
    ? `Your role does not allow this action: it ${reason}.`
    : reason || 'This action is not allowed.';
  return { ...err, message, status: 403 };
}

export interface LoginRequest {
  username: string;
  password: string;
}

export type Role = 'super_admin' | 'operator' | 'viewer';

export interface LoginResponse {
  username: string;
  role: Role;
  must_change_password: boolean;
  session_expires_at: string;
}

/** The policy a new password must meet, as `/auth/me` serves it. */
export interface PasswordPolicy {
  /** Fewest characters (code points). */
  min_length: number;
  /** Most bytes of UTF-8. */
  max_length_bytes: number;
  /** Upper, lower, digit and symbol required. */
  require_complexity: boolean;
}

export interface MeResponse {
  username: string;
  role: Role;
  session_expires_at: string;
  /** Every call but the change, `me` and logout answers 403 while set. */
  must_change_password: boolean;
  password_policy: PasswordPolicy;
}

export interface UserResponse {
  id: string;
  username: string;
  role: Role;
  must_change_password: boolean;
  created_at: string;
  last_login_at: string | null;
  disabled: boolean;
  created_by: string | null;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  role: Role;
  /** Force a change at the first sign-in; the server defaults it to true. */
  must_change_password?: boolean;
}

export interface UpdateUserRequest {
  password?: string;
  role?: Role;
  disabled?: boolean;
}

export interface StatusResponse {
  routes_count: number;
  backends_count: number;
  backends_healthy: number;
  backends_degraded: number;
  backends_down: number;
  /** Not probed yet or no active check; the four health counts sum to `backends_count`. */
  backends_unknown: number;
  /** Being drained (`lifecycle_state` `closing`), counted across the four health counts. */
  backends_draining: number;
  /** The same counts by what each backend serves; the four sets partition the backends. */
  backends_by_use: {
    routes: BackendHealthCounts;
    streams: BackendHealthCounts;
    both: BackendHealthCounts;
    unused: BackendHealthCounts;
  };
  certificates_count: number;
  /** Past `not_after`. */
  certificates_expired: number;
  /** Not expired, at most `cert_critical_days` whole days left. */
  certificates_critical: number;
  /** More than `cert_critical_days`, at most `cert_warning_days` whole days left. */
  certificates_warning: number;
  /** @deprecated The three tiers above summed; read them instead. */
  certificates_expiring_soon: number;
  /** The setting the tiers above were counted on. */
  cert_warning_days: number;
  /** The setting the tiers above were counted on. */
  cert_critical_days: number;
  log_store: LogStoreStatus;
}

/** The health counts of one set of backends in `StatusResponse.backends_by_use`. */
export interface BackendHealthCounts {
  total: number;
  healthy: number;
  degraded: number;
  down: number;
  unknown: number;
  /** Of `total`, being drained, counted apart from the health. */
  draining: number;
}

/** Whether the node persists its audit trail, access logs and WAF events. */
export interface LogStoreStatus {
  persisting: boolean;
  /** Why not, while `persisting` is false. */
  cause: string | null;
}

export interface PathRuleResponse {
  path: string;
  match_type: string;
  backend_ids?: string[];
  cache_enabled?: boolean;
  cache_ttl_s?: number;
  response_headers?: Record<string, string>;
  response_headers_remove?: string[];
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  redirect_to?: string;
  return_status?: number;
}

export interface PathRuleRequest {
  path: string;
  match_type?: string;
  backend_ids?: string[];
  cache_enabled?: boolean;
  cache_ttl_s?: number;
  response_headers?: Record<string, string>;
  response_headers_remove?: string[];
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  redirect_to?: string;
  return_status?: number;
}

/// Who manages a route or a backend when it is not the operator (Story
/// 10.4 AC #8). Mirrors `lorica_config::models::ManagedBy`, a
/// `#[serde(tag = "kind")]` enum with one variant today. Absent on the
/// wire means operator-managed.
export interface ManagedBy {
  kind: 'automation';
  /// The `automation_environments.name` the row belongs to.
  environment: string;
}

export interface RouteResponse {
  id: string;
  hostname: string;
  path_prefix: string;
  backends: string[];
  certificate_id: string | null;
  load_balancing: string;
  waf_enabled: boolean;
  waf_mode: string;
  enabled: boolean;
  force_https: boolean;
  redirect_hostname: string | null;
  redirect_to: string | null;
  hostname_aliases: string[];
  proxy_headers: Record<string, string>;
  response_headers: Record<string, string>;
  security_headers: string;
  connect_timeout_s: number;
  read_timeout_s: number;
  send_timeout_s: number;
  strip_path_prefix: string | null;
  add_path_prefix: string | null;
  path_rewrite_pattern: string | null;
  path_rewrite_replacement: string | null;
  access_log_enabled: boolean;
  proxy_headers_remove: string[];
  response_headers_remove: string[];
  max_request_body_bytes: number | null;
  // How much of an inspectable body the WAF reads (Story 10.6 AC #5).
  // `null` = the engine default (1 MiB). Unrelated to
  // `max_request_body_bytes`, which caps what the proxy accepts at all.
  waf_body_scan_max_bytes: number | null;
  websocket_enabled: boolean;
  rate_limit_rps: number | null;
  rate_limit_burst: number | null;
  ip_allowlist: string[];
  ip_denylist: string[];
  cors_allowed_origins: string[];
  cors_allowed_methods: string[];
  cors_max_age_s: number | null;
  compression_enabled: boolean;
  /// The codings compression may use, most preferred first.
  compression_encodings: CompressionEncoding[];
  compression_gzip_level: number;
  compression_brotli_level: number;
  compression_zstd_level: number;
  retry_attempts: number | null;
  cache_enabled: boolean;
  cache_ttl_s: number;
  cache_max_bytes: number;
  max_connections: number | null;
  slowloris_threshold_ms: number;
  auto_ban_threshold: number | null;
  auto_ban_duration_s: number;
  path_rules: PathRuleResponse[];
  return_status: number | null;
  sticky_session: boolean;
  basic_auth_username: string | null;
  stale_while_revalidate_s: number;
  stale_if_error_s: number;
  retry_on_methods: string[];
  maintenance_mode: boolean;
  error_page_html: string | null;
  cache_vary_headers: string[];
  header_rules: HeaderRuleResponse[];
  traffic_splits: TrafficSplitResponse[];
  forward_auth?: ForwardAuthConfigResponse | null;
  mirror?: MirrorConfigResponse | null;
  response_rewrite?: ResponseRewriteConfigResponse | null;
  mtls?: MtlsConfigResponse | null;
  rate_limit?: RateLimitConfig | null;
  geoip?: GeoIpConfig | null;
  bot_protection?: BotProtectionConfig | null;
  /// AI crawler policy (Story 8.2). `null` / absent = off.
  ai_bot_policy?: AiBotPolicy | null;
  /// Action for a spoofed AI bot (UA matches but verification fails).
  /// `null` = inherit the global default.
  ai_bot_spoofed_fallback?: AiBotSpoofedFallback | null;
  /// When true, Lorica auto-serves a registry-driven `/robots.txt` for
  /// this route instead of passing the path through to the backend.
  serve_robots_txt?: boolean;
  /// The backend treats paths case-insensitively: the prefix and the
  /// path rules match with ASCII case folded. Absent = false.
  case_insensitive_paths?: boolean;
  /// Free-form classification label (prod / staging / homelab / ...).
  /// Empty string = ungrouped. Mirrors `Backend.group_name`.
  group_name?: string;
  /// Cluster node names the route is pinned to. Empty = every node.
  node_selector?: string[];
  /// Set when the automation API owns the row. The dashboard badges it
  /// and refuses in-place edits, so a manual fix is not silently
  /// overwritten by the next pipeline `PUT`.
  managed_by?: ManagedBy;
  created_at: string;
  updated_at: string;
}

export type AiBotPolicy = 'off' | 'deny' | 'log';

export type AiBotSpoofedFallback = 'deny' | 'log' | 'allow';

export type RateLimitScope = 'per_ip' | 'per_route';

export interface RateLimitConfig {
  capacity: number;
  refill_per_sec: number;
  scope: RateLimitScope;
}

export type GeoIpMode = 'allowlist' | 'denylist';

export interface GeoIpConfig {
  mode: GeoIpMode;
  countries: string[];
}

export type BotProtectionMode = 'cookie' | 'javascript' | 'captcha';

export interface BotBypassRules {
  ip_cidrs?: string[];
  asns?: number[];
  countries?: string[];
  user_agents?: string[];
  rdns?: string[];
}

export interface BotProtectionConfig {
  mode: BotProtectionMode;
  cookie_ttl_s: number;
  pow_difficulty: number;
  captcha_alphabet: string;
  bypass: BotBypassRules;
  only_country?: string[] | null;
}

export interface HeaderRuleResponse {
  header_name: string;
  match_type?: string;
  value: string;
  backend_ids: string[];
  // True when the proxy skipped this rule at load time because its
  // regex failed to compile (e.g. regex-crate version drift after an
  // upgrade, or out-of-band DB edit). The UI should surface a warning
  // badge so the operator republishes the rule.
  disabled?: boolean;
}

export interface HeaderRuleRequest {
  header_name: string;
  match_type?: string;
  value: string;
  backend_ids: string[];
}

export interface TrafficSplitResponse {
  name: string;
  weight_percent: number;
  backend_ids: string[];
}

export interface TrafficSplitRequest {
  name: string;
  weight_percent: number;
  backend_ids: string[];
}

export interface ForwardAuthConfigResponse {
  address: string;
  timeout_ms: number;
  response_headers: string[];
  /** How long an `Allow` verdict is cached, in ms. 0 = not cached. */
  verdict_cache_ttl_ms?: number;
}

export interface ForwardAuthConfigRequest {
  address: string;
  timeout_ms: number;
  response_headers: string[];
  /**
   * Sent on every save: the API reads an absent value as 0, so leaving
   * it out would switch the cache off.
   */
  verdict_cache_ttl_ms: number;
}

export interface MirrorConfigResponse {
  backend_ids: string[];
  sample_percent: number;
  timeout_ms: number;
  max_body_bytes: number;
}

export interface ResponseRewriteRuleResponse {
  pattern: string;
  replacement: string;
  is_regex: boolean;
  max_replacements?: number | null;
}

export interface ResponseRewriteConfigResponse {
  rules: ResponseRewriteRuleResponse[];
  max_body_bytes: number;
  content_type_prefixes: string[];
}

export interface ResponseRewriteRuleRequest {
  pattern: string;
  replacement: string;
  is_regex: boolean;
  max_replacements?: number | null;
}

export interface ResponseRewriteConfigRequest {
  rules: ResponseRewriteRuleRequest[];
  max_body_bytes: number;
  content_type_prefixes: string[];
}

export interface MirrorConfigRequest {
  backend_ids: string[];
  sample_percent: number;
  timeout_ms: number;
  max_body_bytes: number;
}

export interface MtlsConfigResponse {
  ca_cert_pem: string;
  required: boolean;
  allowed_organizations: string[];
}

export interface MtlsConfigRequest {
  ca_cert_pem: string;
  required: boolean;
  allowed_organizations: string[];
}

export interface CreateRouteRequest {
  hostname: string;
  path_prefix?: string;
  backend_ids?: string[];
  certificate_id?: string;
  load_balancing?: string;
  waf_enabled?: boolean;
  waf_mode?: string;
  force_https?: boolean;
  redirect_hostname?: string;
  redirect_to?: string;
  hostname_aliases?: string[];
  proxy_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  security_headers?: string;
  connect_timeout_s?: number;
  read_timeout_s?: number;
  send_timeout_s?: number;
  strip_path_prefix?: string;
  add_path_prefix?: string;
  path_rewrite_pattern?: string;
  path_rewrite_replacement?: string;
  access_log_enabled?: boolean;
  proxy_headers_remove?: string[];
  response_headers_remove?: string[];
  max_request_body_bytes?: number;
  // 4 KiB to 64 MiB, or 0 to fall back to the engine default.
  waf_body_scan_max_bytes?: number;
  websocket_enabled?: boolean;
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  ip_allowlist?: string[];
  ip_denylist?: string[];
  cors_allowed_origins?: string[];
  cors_allowed_methods?: string[];
  /** `null` or absent: the header is not sent. */
  cors_max_age_s?: number | null;
  compression_enabled?: boolean;
  compression_encodings?: CompressionEncoding[];
  compression_gzip_level?: number;
  compression_brotli_level?: number;
  compression_zstd_level?: number;
  /** `null` or absent: the proxy default. */
  retry_attempts?: number | null;
  cache_enabled?: boolean;
  cache_ttl_s?: number;
  cache_max_bytes?: number;
  max_connections?: number;
  slowloris_threshold_ms?: number;
  auto_ban_threshold?: number;
  auto_ban_duration_s?: number;
  path_rules?: PathRuleRequest[];
  return_status?: number;
  sticky_session?: boolean;
  basic_auth_username?: string;
  basic_auth_password?: string;
  stale_while_revalidate_s?: number;
  stale_if_error_s?: number;
  retry_on_methods?: string[];
  maintenance_mode?: boolean;
  error_page_html?: string;
  cache_vary_headers?: string[];
  header_rules?: HeaderRuleRequest[];
  traffic_splits?: TrafficSplitRequest[];
  forward_auth?: ForwardAuthConfigRequest;
  mirror?: MirrorConfigRequest;
  response_rewrite?: ResponseRewriteConfigRequest;
  mtls?: MtlsConfigRequest;
  rate_limit?: RateLimitConfig;
  geoip?: GeoIpConfig;
  bot_protection?: BotProtectionConfig;
  ai_bot_policy?: AiBotPolicy;
  ai_bot_spoofed_fallback?: AiBotSpoofedFallback | null;
  serve_robots_txt?: boolean;
  case_insensitive_paths?: boolean;
  group_name?: string;
  node_selector?: string[];
}


export interface UpdateRouteRequest {
  hostname?: string;
  path_prefix?: string;
  backend_ids?: string[];
  certificate_id?: string;
  load_balancing?: string;
  waf_enabled?: boolean;
  waf_mode?: string;
  enabled?: boolean;
  force_https?: boolean;
  redirect_hostname?: string;
  redirect_to?: string;
  hostname_aliases?: string[];
  proxy_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  security_headers?: string;
  connect_timeout_s?: number;
  read_timeout_s?: number;
  send_timeout_s?: number;
  strip_path_prefix?: string;
  add_path_prefix?: string;
  path_rewrite_pattern?: string;
  path_rewrite_replacement?: string;
  access_log_enabled?: boolean;
  proxy_headers_remove?: string[];
  response_headers_remove?: string[];
  max_request_body_bytes?: number;
  // 4 KiB to 64 MiB, or 0 to fall back to the engine default.
  waf_body_scan_max_bytes?: number;
  websocket_enabled?: boolean;
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  ip_allowlist?: string[];
  ip_denylist?: string[];
  cors_allowed_origins?: string[];
  cors_allowed_methods?: string[];
  /** 0 is a value (preflight not cached); `null` clears it. */
  cors_max_age_s?: number | null;
  compression_enabled?: boolean;
  compression_encodings?: CompressionEncoding[];
  compression_gzip_level?: number;
  compression_brotli_level?: number;
  compression_zstd_level?: number;
  /** 0 is "never retry"; `null` clears the setting. */
  retry_attempts?: number | null;
  cache_enabled?: boolean;
  cache_ttl_s?: number;
  cache_max_bytes?: number;
  max_connections?: number;
  slowloris_threshold_ms?: number;
  auto_ban_threshold?: number;
  auto_ban_duration_s?: number;
  path_rules?: PathRuleRequest[];
  return_status?: number;
  sticky_session?: boolean;
  basic_auth_username?: string;
  basic_auth_password?: string;
  stale_while_revalidate_s?: number;
  stale_if_error_s?: number;
  retry_on_methods?: string[];
  maintenance_mode?: boolean;
  error_page_html?: string;
  cache_vary_headers?: string[];
  header_rules?: HeaderRuleRequest[];
  traffic_splits?: TrafficSplitRequest[];
  forward_auth?: ForwardAuthConfigRequest;
  mirror?: MirrorConfigRequest;
  response_rewrite?: ResponseRewriteConfigRequest;
  mtls?: MtlsConfigRequest;
  rate_limit?: RateLimitConfig;
  geoip?: GeoIpConfig;
  bot_protection?: BotProtectionConfig;
  /// Explicit "clear" flag on update PUT: wipes the existing
  /// `bot_protection` column. Omitting the flag AND omitting
  /// `bot_protection` leaves the stored value alone - the
  /// "missing = no-op" contract preserved for every other field.
  bot_protection_disable?: boolean;
  ai_bot_policy?: AiBotPolicy;
  ai_bot_spoofed_fallback?: AiBotSpoofedFallback | null;
  /** `true` drops a stored spoofed-bot override (inherit the global). */
  ai_bot_spoofed_fallback_inherit?: boolean;
  serve_robots_txt?: boolean;
  case_insensitive_paths?: boolean;
  /// Free-form operator classification (prod / staging / homelab / ...).
  /// Empty string clears the grouping. `undefined` leaves the field
  /// unchanged (follows the same missing-= no-op rule as every other
  /// UpdateRouteRequest field).
  group_name?: string;
  /** Replaced whole; empty widens the route back to every node. */
  node_selector?: string[];
}

/// Bytes on the wire of a custom check, in exactly one spelling: the
/// UTF-8 bytes of `text`, or `hex` digits for bytes a JSON string cannot
/// carry as themselves (Story 12.7, `Payload` in `lorica-config`).
export type HealthCheckPayload = { text: string } | { hex: string };

/// One answer a custom check accepts (`Expectation` in `lorica-config`).
export interface HealthCheckExpectation {
  match: MatchAnchor;
  bytes: HealthCheckPayload;
}

/// What one active probe of a backend is, tagged by `kind` (Story 12.1,
/// `HealthCheck` in `lorica-config`). A later release adds a kind as a
/// new member of this union.
export type HealthCheck =
  /// An HTTP GET of `path`; a 2xx answer is healthy. A route's or a TCP
  /// stream's backend; a UDP stream's backend refuses it.
  | { kind: 'http'; path: string }
  /// A TCP connection that completes is healthy.
  | { kind: 'tcp_connect' }
  /// A protocol check the release ships, by name (Story 12.7).
  | { kind: 'tcp_template'; template: TcpCheckTemplateName; timeout_ms?: number }
  /// Bytes of the operator's own to send, and the answers that make the
  /// probe healthy. A Viewer session reads `send` as
  /// `{ text: '[redacted]' }`; sent back unchanged it keeps the stored one.
  | {
      kind: 'tcp_send_expect';
      send?: HealthCheckPayload;
      expect: HealthCheckExpectation[];
      timeout_ms?: number;
    }
  /// A UDP protocol check the release ships, by name (Story 12.14). For
  /// a backend of UDP streams only.
  | { kind: 'udp_template'; template: UdpCheckTemplateName; timeout_ms?: number }
  /// A datagram of the operator's own and the answers that make the
  /// probe healthy; an empty `expect` takes any datagram back. `send` is
  /// read masked below Operator, as for `tcp_send_expect`.
  | {
      kind: 'udp_send_expect';
      send: HealthCheckPayload;
      expect: HealthCheckExpectation[];
      timeout_ms?: number;
    };

export interface BackendResponse {
  id: string;
  address: string;
  name: string;
  group_name: string;
  weight: number;
  health_status: string;
  lifecycle_state: string;
  active_connections: number;
  health_check_enabled: boolean;
  health_check_interval_s: number;
  health_check: HealthCheck;
  /** The port every probe targets instead of the traffic port (Story 12.14); `null` probes the traffic port. */
  health_check_port: number | null;
  /** @deprecated since 1.11.0: `health_check`'s path when it is an `http` check. Read `health_check`. */
  health_check_path: string | null;
  tls_upstream: boolean;
  tls_skip_verify: boolean;
  tls_sni: string | null;
  h2_upstream: boolean;
  ewma_score_us: number;
  /// Same contract as `RouteResponse.managed_by`.
  managed_by?: ManagedBy;
  created_at: string;
  updated_at: string;
}

export interface CertificateResponse {
  id: string;
  domain: string;
  san_domains: string[];
  /**
   * The leaf's IP address SANs, derived by the API from the PEM, for
   * display and for checking a route whose hostname is an IP. Never
   * part of `san_domains`, which renewal reads as DNS names.
   */
  san_ips: string[];
  fingerprint: string;
  issuer: string;
  /**
   * The subject as the certificate carries it, RFC 4514 (`CN=...,O=...`),
   * empty when the API could not read it. For an AD CS certificate it is
   * what the authority issued, which its template may have rewritten.
   */
  subject: string;
  not_before: string;
  not_after: string;
  is_acme: boolean;
  /** Auto-renew for both ACME and AD CS certificates; `source` says which. */
  acme_auto_renew: boolean;
  created_at: string;
  acme_method?: string;
  acme_dns_provider_id?: string;
  /** The ACME account contact its orders and renewals use; absent for none. */
  acme_contact_email?: string;
  /**
   * Where the certificate comes from, derived by the API (Epic 13 D14);
   * the dashboard reads it and never re-derives it.
   */
  source: CertificateSource;
  adcs_authority_id: string | null;
  /** The template name requested at issuance. */
  adcs_template: string | null;
  /** The template OID observed in the issued certificate. */
  adcs_template_oid: string | null;
  adcs_request_id: string | null;
  /**
   * The last renewal attempt this node recorded, on the list and detail
   * reads; absent when none is recorded. Never replicated: a follower
   * shows none.
   */
  last_renewal?: CertificateLastRenewal;
}

/** A certificate's last renewal attempt. */
export interface CertificateLastRenewal {
  attempted_at: string;
  /** `pending`: an AD CS request the authority holds; nothing was stored. */
  outcome: 'renewed' | 'failed' | 'pending';
  /**
   * For `failed`, a closed word: `rate_limited`, the step `error.step`
   * names, `configuration` or `internal`; `null` otherwise.
   */
  error_class: string | null;
}

export interface CertificateDetailResponse extends CertificateResponse {
  cert_pem: string;
  associated_routes: string[];
}

export interface CreateCertificateRequest {
  domain: string;
  cert_pem: string;
  key_pem: string;
}

/**
 * A part of `GET /api/v1/certificates/{id}/download`. `key` and
 * `bundle` carry the private key, which an AD CS certificate never
 * releases (Epic 13 D16).
 */
export type CertificateDownloadPart = 'cert' | 'key' | 'chain' | 'bundle';

export interface UpdateCertificateRequest {
  domain?: string;
  cert_pem?: string;
  key_pem?: string;
  acme_method?: string;
  acme_dns_provider_id?: string;
  acme_auto_renew?: boolean;
  /** ACME certificates only; an empty string removes the contact. */
  acme_contact_email?: string;
}

export interface GenerateSelfSignedRequest {
  domain: string;
}

export interface LogEntry {
  id: number;
  timestamp: string;
  method: string;
  path: string;
  host: string;
  status: number;
  latency_ms: number;
  backend: string;
  error: string | null;
  client_ip: string;
  is_xff: boolean;
  xff_proxy_ip: string;
  source: string;
  request_id: string;
}

export interface LogsResponse {
  entries: LogEntry[];
  total: number;
}

export interface LogsQuery {
  route?: string;
  status?: number;
  status_min?: number;
  status_max?: number;
  time_from?: string;
  time_to?: string;
  client_ip?: string;
  search?: string;
  limit?: number;
  after_id?: number;
}

/**
 * One stream access-log row (`StreamLogEntry`, Story 12.9): a TCP
 * connection or UDP session at its end, an admitted refusal, or a count
 * of refusals held back. Word fields carry their enums' words as the
 * server wrote them; a word a later release wrote reads back as it is.
 */
export interface StreamLogEntry {
  id: number;
  timestamp: string;
  /**
   * `ended`, `refusals_suppressed` for a count of held-back refusals, or
   * `transferred` for a connection a hot upgrade handed to the new
   * generation (Story 12.16), which is not an end: its `end_reason` is
   * empty and a later `ended` row carries the cumulative counters.
   */
  entry: string;
  stream_id: string;
  stream_name: string;
  protocol: string;
  /** 0 on a `refusals_suppressed` row. */
  listen_port: number;
  client_ip: string;
  client_port: number;
  /** The socket peer when a PROXY header replaced it, else empty. */
  proxied_from: string;
  backend_id: string;
  /** The address connected, else empty. */
  backend_address: string;
  attempts: number;
  bytes_upload: number;
  bytes_download: number;
  /** Null on TCP. */
  datagrams_upload: number | null;
  datagrams_download: number | null;
  duration_ms: number;
  /** Null when nothing connected. */
  connect_ms: number | null;
  /** Empty on refusal and suppressed rows. */
  tls_mode: string;
  sni: string;
  alpn: string;
  /** Null when the stream does not verify client certificates. */
  client_cert: string | null;
  detected_protocol: string | null;
  end_reason: string;
  /** The refusal word when `end_reason` is `refused`, else empty. */
  refusal_reason: string;
  /** The count on a `refusals_suppressed` row, else 0. */
  suppressed: number;
}

/** `GET /api/v1/stream-logs`: the newest page matching the filters, oldest first. */
export interface StreamLogsResponse {
  entries: StreamLogEntry[];
  total: number;
}

/** The filters of `GET /api/v1/stream-logs`, which its export shares. */
export interface StreamLogsFilter {
  stream_id?: string;
  /** An end reason word; an unknown one is a 400 naming the words accepted. */
  end_reason?: string;
  /** A refusal reason word; an unknown one is a 400 naming the words accepted. */
  refusal_reason?: string;
  /** Client address prefix. */
  client_ip?: string;
  /** RFC 3339, inclusive. */
  from?: string;
  to?: string;
}

export interface StreamLogsQuery extends StreamLogsFilter {
  limit?: number;
  after_id?: number;
  before_id?: number;
}

/**
 * `GET /api/v1/stream-logs?node=`: the rows one follower fanned in, the
 * newest page oldest first, ids being the fan-in store's. No count, as
 * every fan-in page.
 */
export interface NodeStreamLogsResponse {
  node: string;
  entries: StreamLogEntry[];
}

/** The query string of a stream log read or export, every unset filter omitted. */
export function streamLogsQuery(
  params: StreamLogsQuery & { format?: 'csv' | 'json'; node?: string },
): string {
  const query = new URLSearchParams();
  for (const key of [
    'stream_id',
    'end_reason',
    'refusal_reason',
    'client_ip',
    'from',
    'to',
    'format',
    'node',
  ] as const) {
    const value = params[key];
    if (value) query.set(key, value);
  }
  for (const key of ['limit', 'after_id', 'before_id'] as const) {
    const value = params[key];
    if (value !== undefined) query.set(key, String(value));
  }
  const qs = query.toString();
  return qs ? `?${qs}` : '';
}

// --- Audit log (Story 8.9) ---

/// One hash-chained operator-action record. `chain_hash` is the
/// running chain digest ; `prev_chain_hash` links to the record
/// before it. Newest first in list responses.
export interface AuditRecord {
  id: number;
  timestamp: string;
  operator_username: string;
  operator_role: string;
  action: string;
  target_type: string;
  target_id: string;
  before_payload_hash: string;
  after_payload_hash: string;
  ip: string;
  user_agent: string;
  prev_chain_hash: string;
  chain_hash: string;
  /**
   * The node this row was recorded on (Story 9.9 AC #2). Empty means
   * this node, on every install.
   */
  node_id: string;
  /**
   * The row id the origin node assigned. Zero on a local row, where
   * `id` already is that id; on a fanned-in row it is what matches
   * this row against the origin's own copy.
   */
  origin_id: number;
}

export interface AuditQuery {
  operator?: string;
  action?: string;
  from?: string;
  to?: string;
  limit?: number;
  before_id?: number;
  /**
   * Restrict to one node's rows (Story 9.9 AC #5). The empty string
   * is a real filter selecting this node's own rows, so this is
   * compared against undefined rather than for truthiness.
   */
  node?: string;
}

/// Result of the SuperAdmin-only chain integrity check. When
/// `verified` is false, `first_break_id` / `first_break_reason`
/// pinpoint the first row whose chain digest does not reconcile.
export interface AuditVerifyResult {
  verified: boolean;
  total_rows: number;
  first_break_id?: number;
  first_break_reason?: string;
}

/** One chain's verdict (Story 9.9 AC #3). */
export interface NodeVerifyResult extends AuditVerifyResult {
  /** The chain's node; the empty string is this node's own. */
  node_id: string;
  /**
   * The rows the per-node fan-in cap moved out of this follower's chain
   * instead of deleting them, verified from the backup's own first row.
   * Absent when the cap has moved none. The fields above keep describing
   * the live chain; the report's `verified` covers both.
   */
  backup?: AuditVerifyResult;
}

/**
 * `GET /api/v1/audit/verify`, which reports per chain.
 *
 * An aggregated table holds one chain per node, so a single verdict
 * over the whole table would be meaningless: it would chain one node's
 * row to another's and break at the first interleave. `verified` is
 * the conjunction.
 */
export interface AuditVerifyReport {
  verified: boolean;
  nodes: NodeVerifyResult[];
}

export interface DiskUsage {
  /// Short role label for the mount: `"root"` or `"data"`. The
  /// absolute path is intentionally not exposed (v1.5.0 hardening).
  mount_label: string;
  total_bytes: number;
  used_bytes: number;
  usage_percent: number;
}

export interface HostMetrics {
  cpu_usage_percent: number;
  cpu_count: number;
  memory_total_bytes: number;
  memory_used_bytes: number;
  memory_usage_percent: number;
  /// Root filesystem (`/`). `null` when sysinfo cannot read it.
  disk_root: DiskUsage | null;
  /// Filesystem holding the Lorica data-dir (typically `/var/lib/lorica`).
  /// Same mount as `disk_root` on a single-disk host.
  disk_data: DiskUsage | null;
}

/** Lorica's own usage, summed over the API's process and, under `--workers`, every worker. */
export interface ProcessMetrics {
  memory_bytes: number;
  /** Summed over the processes and over cores: 100 is one core fully busy. */
  cpu_usage_percent: number;
  /** How many processes the figures cover. */
  process_count: number;
}

export interface ProxyInfo {
  version: string;
  uptime_seconds: number;
  active_connections: number;
  http_port: number;
  https_port: number;
  /// OS process id of the running proxy. Changes after a hot binary
  /// upgrade (Story 8.4), letting an operator confirm the swap landed.
  pid: number;
}

export interface SystemResponse {
  host: HostMetrics;
  process: ProcessMetrics;
  proxy: ProxyInfo;
}

/// Whether the upload actually started a live handoff or only staged the
/// binary (audit H1): `triggered` = the supervisor is performing the
/// zero-downtime swap; `staged_only` = single-process mode, effective on
/// the next restart; `trigger_unavailable` = staged but the signal could
/// not be delivered (a handoff may already be running).
export type UpgradeHandoff = 'triggered' | 'staged_only' | 'trigger_unavailable';

/// Successful result of `POST /api/v1/system/upgrade` (Story 8.4):
/// the verified binary has been staged and the handoff signalled.
export interface UpgradeStageResult {
  staged_path: string;
  size: number;
  sha256: string;
  handoff: UpgradeHandoff;
}

/// What a hot upgrade does to a stream's open connections or sessions
/// (Story 12.11 D-c, D-e, Story 12.16): `transfer` hands them to the new
/// generation, which carries on forwarding them, what it cannot take
/// draining by the rule below; `drain` serves them until they end or the
/// drain delay runs out, `relay_in_flight` relays the UDP responses
/// already owed then ends each session, `close` ends every session at
/// once.
export type UpgradePolicy = 'transfer' | 'drain' | 'relay_in_flight' | 'close';

/// What decided whether a stream's connections cross a hot upgrade
/// (Story 12.16): the first switch that says no, `transfer` when none
/// does. `UpgradePreviewStream.transfer` in `openapi.yaml` defines each
/// word; a test pins this list to it.
export const TRANSFER_DECISIONS = [
  'transfer',
  'single_process',
  'node_switch',
  'not_eligible',
  'stream_setting',
] as const;
export type TransferDecision = (typeof TRANSFER_DECISIONS)[number];

/// One stream this node binds, in an upgrade preview.
export interface UpgradePreviewStream {
  stream_id: string;
  name: string;
  protocol: StreamProtocol;
  /// Connections (TCP) or sessions (UDP) open on this node now.
  established: number;
  on_upgrade: UpgradePolicy;
  transfer: TransferDecision;
  /// Of `established`, those a transfer would hand over now; 0 unless
  /// `transfer` is `transfer`.
  transfer_eligible: number;
  /// Of `established`, those the old generation would drain: all of them
  /// on a stream that does not transfer, and on one that does, those not
  /// forwarding yet (first reads, backend connect, a UDP session still
  /// opening), those to the HTTPS hairpin, and those already draining.
  draining: number;
  drains_on_upgrade: boolean;
}

/// `GET /api/v1/system/upgrade/preview` (Story 12.11 D-f): what an
/// upgrade started now would do on the node that answers.
export interface UpgradePreview {
  /// The stored `worker_drain_timeout_s`, the drain the old binary applies.
  drain_timeout_s: number;
  /// False in single-process mode: the upload only stages the binary.
  handoff_available: boolean;
  /// An earlier generation still draining from the previous upgrade.
  previous_generation: { pid: number } | null;
  streams: UpgradePreviewStream[];
  as_of: string;
}

/// How an outgoing generation's drain ended. `DrainReport.end` in
/// `openapi.yaml` defines each word; a test pins this list to it.
export const GENERATION_DRAIN_ENDS = ['idle', 'deadline', 'killed'] as const;
export type GenerationDrainEnd = (typeof GENERATION_DRAIN_ENDS)[number];

/// Why a hot upgrade ran no live transfer. `DrainReport.transfer.skipped`
/// in `openapi.yaml` defines each word; a test pins this list to it.
export const TRANSFER_SKIPS = ['node_switch', 'not_pulled'] as const;
export type TransferSkip = (typeof TRANSFER_SKIPS)[number];

/// Why one worker pair's live transfer kept everything on the old side.
/// `DrainReport.transfer.pair_aborts[].reason` in `openapi.yaml` defines
/// each word; a test pins this list to it.
export const PAIR_ABORTS = [
  'no_peer',
  'send_failed',
  'no_ready',
  'ready_mismatch',
  'not_committed',
  'too_many_kept',
  'violation',
  'not_run',
  'no_answer',
] as const;
export type PairAbort = (typeof PAIR_ABORTS)[number];

/// The worker pairs a live transfer aborted for one reason.
export interface PairAborts {
  reason: PairAbort;
  pairs: number;
}

/// Whether an outgoing generation handed connections over (Story 12.16),
/// and how each of its worker pairs ended.
export interface GenerationTransfer {
  /// The node switch was on and the new generation took its channels.
  /// How far it went is the pair counts; a stream's own setting or its
  /// TLS still kept its connections out: its `transferred` says.
  applied: boolean;
  /// What decided against it, `null` when it ran.
  skipped: TransferSkip | null;
  /// `stream_transfer_timeout_ms` as read at the handoff.
  timeout_ms: number;
  /// Worker pairs the transfer ran on, one per worker slot: the sum of
  /// the three counts below. 0 when it did not run.
  worker_pairs: number;
  /// Pairs whose new worker took what crossed.
  pairs_committed: number;
  /// Pairs whose old worker had nothing to hand over.
  pairs_idle: number;
  /// Pairs that kept everything on the old side, to drain.
  pairs_aborted: number;
  /// The aborted pairs per reason, only reasons with a pair.
  pair_aborts: PairAborts[];
}

/// One stream's counts in a drain report, summed over the workers.
export interface StreamDrainCounts {
  /// Ended by the upgrade, `drained_by_upgrade`.
  closed: number;
  /// Marked draining, ended on their own.
  finished: number;
  /// Handed to the new generation.
  transferred: number;
  /// Datagrams dropped on the stream's full slot sockets that the replaced
  /// generation counted over its life; 0 in a report written before the
  /// field.
  slot_overflow: number;
}

/// What an outgoing generation's drain did, as it wrote it for the new one.
export interface DrainReport {
  old_pid: number;
  new_pid: number;
  /// `worker_drain_timeout_s` as read at the handoff.
  drain_timeout_s: number;
  /// From the SIGTERM to the last worker's exit.
  drain_secs: number;
  end: GenerationDrainEnd;
  /// Workers that sent no end of report; their streams count what they sent.
  workers_unreported: number;
  /// HTTP requests in flight at the deadline.
  http_cut: number;
  /// Per stream id.
  streams: Record<string, StreamDrainCounts>;
  /// `null` in a report a 1.11.x generation wrote, which never transfers.
  transfer: GenerationTransfer | null;
}

/// `GET /api/v1/system/upgrade/report` (Story 12.16): the drain report the
/// previous generation of the answering node wrote for it.
export interface UpgradeReport {
  /// `null` until a hot upgrade started this process and its
  /// predecessor's report arrived. Kept in memory: a restart forgets it.
  last: {
    /// When this process read the report.
    received_at: string;
    report: DrainReport;
  } | null;
}

/// A detached Ed25519 signature is the 64-byte sig hex-encoded, i.e.
/// exactly 128 lower/upper-case hex characters. Validate client-side so
/// the operator gets immediate feedback before the multipart upload.
export function isValidUpgradeSignatureHex(sig: string): boolean {
  return /^[0-9a-fA-F]{128}$/.test(sig.trim());
}

export interface SecurityHeaderPreset {
  name: string;
  headers: Record<string, string>;
}

/**
 * Whether a listener reads a PROXY protocol header from the trusted
 * peers (Story 12.8): `required` closes a trusted peer that sends none,
 * `optional` serves it on its socket address (load balancer health
 * checks).
 */
export type ProxyProtocolMode = 'off' | 'required' | 'optional';

export interface GlobalSettingsResponse {
  management_port: number;
  log_level: string;
  default_health_check_interval_s: number;
  health_max_concurrent_probes: number;
  cert_warning_days: number;
  cert_critical_days: number;
  max_global_connections: number;
  flood_threshold_rps: number;
  // Per-IP admission rate in flood mode; 0 = auto (half the threshold).
  flood_strict_rps: number;
  // Global header-phase read timeout (s); never 0.
  header_timeout_s: number;
  // Downstream idle timeout (s), HTTP/1.1 keepalive and HTTP/2; never 0.
  downstream_idle_timeout_s: number;
  // Drain given to connections a stop or a stream removal ends (s) (Story 12.2).
  worker_drain_timeout_s: number;
  // Listening sockets the streams of one node may hold (Story 12.2).
  stream_listen_socket_cap: number;
  // Whether a hot upgrade hands established stream connections and
  // sessions to the new worker generation: the node-wide switch beside
  // each stream's own `transfer_on_upgrade` (Story 12.16).
  stream_transfer_on_upgrade: boolean;
  // How long (ms) an outgoing worker waits for its successor to accept
  // a live transfer before it drains what it parked (Story 12.16).
  stream_transfer_timeout_ms: number;
  waf_ban_threshold: number;
  waf_ban_duration_s: number;
  // Process-wide ceiling on the bytes the WAF holds in body-scan
  // buffers at once (Story 10.6 AC #7).
  waf_body_scan_max_inflight_bytes: number;
  access_log_retention: number;
  waf_event_retention: number;
  // Stream access-log rows kept, 0 unlimited (Story 12.9). Replicated.
  stream_access_log_retention: number;
  sla_purge_enabled: boolean;
  sla_purge_retention_days: number;
  sla_purge_schedule: string;
  // Synthetic probe cap and the load-test ceilings above which a run
  // asks for confirmation (backlog #89).
  max_active_probes: number;
  loadtest_max_concurrency: number;
  loadtest_max_duration_s: number;
  loadtest_max_rps: number;
  custom_security_presets?: SecurityHeaderPreset[];
  trusted_proxies: string[];
  // PROXY protocol on the HTTP and HTTPS listeners (Story 12.8).
  // Node-local, never replicated.
  proxy_protocol_http: ProxyProtocolMode;
  proxy_protocol_https: ProxyProtocolMode;
  proxy_protocol_trusted_cidrs: string[];
  waf_whitelist_ips: string[];
  connection_deny_cidrs: string[];
  connection_allow_cidrs: string[];
  // Automation listener source allowlist (Story 10.3). Empty = the
  // listener refuses to open, so this is not an optional hardening
  // knob but the switch that makes the plane reachable at all.
  automation_allowed_cidrs: string[];
  // Observability (v1.4.0 OTel). Empty endpoint = exporter off.
  otlp_endpoint?: string | null;
  otlp_protocol: string;
  otlp_service_name: string;
  otlp_sampling_ratio: number;
  // GeoIP + ASN DBs. Empty path = feature off.
  geoip_db_path?: string | null;
  geoip_auto_update_enabled: boolean;
  asn_db_path?: string | null;
  asn_auto_update_enabled: boolean;
  // Filesystem certificate export (v1.4.1).
  cert_export_enabled: boolean;
  cert_export_dir?: string | null;
  cert_export_owner_uid?: number | null;
  cert_export_group_gid?: number | null;
  cert_export_file_mode: number;
  cert_export_dir_mode: number;
  // Defense-in-depth data-plane bounds (Story 8.9).
  audit_log_retention_days: number;
  connection_limits_per_ip: number | null;
  bot_stash_max_entries: number;
  bot_stash_per_prefix_max: number;
  mirror_max_concurrent_per_route: number;
  mirror_max_concurrent_global: number;
  // Log-export sinks (Story 9.8). Empty endpoint = syslog sink off.
  syslog_endpoint?: string | null;
  syslog_transport: string;
  syslog_facility: number;
  syslog_severity_access: number;
  syslog_severity_waf: number;
  syslog_severity_audit: number;
  syslog_access_enabled: boolean;
  syslog_waf_enabled: boolean;
  syslog_audit_enabled: boolean;
  syslog_capture_enabled: boolean;
  syslog_tls_ca_pem?: string | null;
  syslog_tls_client_cert_pem?: string | null;
  // SECRET: GET returns "**REDACTED**" when a key is stored.
  syslog_tls_client_key_pem?: string | null;
  syslog_extra_sd?: string | null;
  otlp_logs_enabled: boolean;
  // SECRET: GET returns "**REDACTED**" when a header is stored.
  otlp_logs_auth_header?: string | null;
  // Per-kind OTLP lane toggles (backlog #50).
  otlp_logs_access_enabled: boolean;
  otlp_logs_waf_enabled: boolean;
  otlp_logs_audit_enabled: boolean;
  otlp_logs_capture_enabled: boolean;
  // Stream access-log rows on each sink (Story 12.9); node-local.
  syslog_stream_enabled: boolean;
  otlp_logs_stream_enabled: boolean;
  // AI crawler global policy (Story 8.2): what a crawler whose
  // verification fails is answered, and whether a verified one is
  // announced to the backend in headers.
  ai_bot_treat_spoofed_as: AiBotSpoofedFallback;
  ai_bot_inject_headers: boolean;
  // Ed25519 verifying key file of the hot binary upgrade (Story 8.4);
  // null = upgrade disabled.
  upgrade_signing_pubkey_path: string | null;
  // `/metrics` access (Story 8.8 AC #4). SECRET: the token comes back
  // as "**REDACTED**" when one is stored.
  metrics_require_auth: boolean;
  prometheus_scrape_token: string | null;
  // Operator certificate of the management listener (Story 8.8 AC #2),
  // read when the listener starts.
  management_cert_pem_path: string | null;
  management_key_pem_path: string | null;
  // Password policy applied where a password is set (Story 8.3 AC #8).
  password_min_length: number;
  password_require_complexity: boolean;
}

export interface UpdateSettingsRequest {
  management_port?: number;
  log_level?: string;
  default_health_check_interval_s?: number;
  health_max_concurrent_probes?: number;
  cert_warning_days?: number;
  cert_critical_days?: number;
  max_global_connections?: number;
  flood_threshold_rps?: number;
  flood_strict_rps?: number;
  header_timeout_s?: number;
  downstream_idle_timeout_s?: number;
  worker_drain_timeout_s?: number;
  stream_listen_socket_cap?: number;
  stream_transfer_on_upgrade?: boolean;
  stream_transfer_timeout_ms?: number;
  waf_ban_threshold?: number;
  waf_ban_duration_s?: number;
  waf_body_scan_max_inflight_bytes?: number;
  access_log_retention?: number;
  waf_event_retention?: number;
  stream_access_log_retention?: number;
  sla_purge_enabled?: boolean;
  sla_purge_retention_days?: number;
  sla_purge_schedule?: string;
  max_active_probes?: number;
  loadtest_max_concurrency?: number;
  loadtest_max_duration_s?: number;
  loadtest_max_rps?: number;
  custom_security_presets?: SecurityHeaderPreset[];
  trusted_proxies?: string[];
  // The server refuses a `/0` in the list, and a mode other than off
  // while the list is empty, on the merged settings.
  proxy_protocol_http?: ProxyProtocolMode;
  proxy_protocol_https?: ProxyProtocolMode;
  proxy_protocol_trusted_cidrs?: string[];
  waf_whitelist_ips?: string[];
  connection_deny_cidrs?: string[];
  connection_allow_cidrs?: string[];
  automation_allowed_cidrs?: string[];
  otlp_endpoint?: string | null;
  otlp_protocol?: string;
  otlp_service_name?: string;
  otlp_sampling_ratio?: number;
  geoip_db_path?: string | null;
  geoip_auto_update_enabled?: boolean;
  asn_db_path?: string | null;
  asn_auto_update_enabled?: boolean;
  cert_export_enabled?: boolean;
  cert_export_dir?: string | null;
  cert_export_owner_uid?: number | null;
  cert_export_group_gid?: number | null;
  cert_export_file_mode?: number;
  cert_export_dir_mode?: number;
  // Defense-in-depth data-plane bounds (Story 8.9). The per-IP cap is
  // lifted by 0; a null leaves it as stored.
  audit_log_retention_days?: number;
  connection_limits_per_ip?: number;
  bot_stash_max_entries?: number;
  bot_stash_per_prefix_max?: number;
  mirror_max_concurrent_per_route?: number;
  mirror_max_concurrent_global?: number;
  // Log-export sinks (Story 9.8). Sending "" clears a string field;
  // sending back the "**REDACTED**" sentinel leaves a secret unchanged.
  syslog_endpoint?: string | null;
  syslog_transport?: string;
  syslog_facility?: number;
  syslog_severity_access?: number;
  syslog_severity_waf?: number;
  syslog_severity_audit?: number;
  syslog_access_enabled?: boolean;
  syslog_waf_enabled?: boolean;
  syslog_audit_enabled?: boolean;
  syslog_capture_enabled?: boolean;
  syslog_tls_ca_pem?: string | null;
  syslog_tls_client_cert_pem?: string | null;
  syslog_tls_client_key_pem?: string | null;
  syslog_extra_sd?: string | null;
  otlp_logs_enabled?: boolean;
  otlp_logs_auth_header?: string | null;
  otlp_logs_access_enabled?: boolean;
  otlp_logs_waf_enabled?: boolean;
  otlp_logs_audit_enabled?: boolean;
  otlp_logs_capture_enabled?: boolean;
  syslog_stream_enabled?: boolean;
  otlp_logs_stream_enabled?: boolean;
  ai_bot_treat_spoofed_as?: AiBotSpoofedFallback;
  ai_bot_inject_headers?: boolean;
  // "" clears the path, which disables hot binary upgrade.
  upgrade_signing_pubkey_path?: string;
  metrics_require_auth?: boolean;
  // "" clears the token; the "**REDACTED**" sentinel leaves it unchanged.
  prometheus_scrape_token?: string;
  // "" clears a path.
  management_cert_pem_path?: string;
  management_key_pem_path?: string;
  password_min_length?: number;
  password_require_complexity?: boolean;
  // Issue #74. "" returns to the built-in feed. Never in an automation
  // write: the server refuses both keys to every token.
  ip_blocklist_source_url?: string;
  // Issue #88. The whole list: what is left out is removed.
  ip_blocklist_extra_source_urls?: string[];
  ip_blocklist_refresh_interval_s?: number;
}

/**
 * Bounds for a single operator-tunable global-settings field
 * (Story 8.10 AC #7). `min` is present on numeric fields; `max` is
 * present only when the server enforces an upper bound; `choices` is
 * present on enum fields; `max_length`, in bytes of UTF-8, on the
 * string fields whose length the server bounds. `default` is the
 * server default.
 */
export interface SettingsFieldSchema {
  type: 'integer' | 'number' | 'boolean' | 'string' | 'enum' | 'list';
  min?: number;
  max?: number;
  max_length?: number;
  /** The most entries of a `list`. */
  max_items?: number;
  default?: number | string | boolean | string[];
  choices?: string[];
}

/** Field name -> bounds: what the settings forms render constraints from. */
export type SettingsFieldBounds = Record<string, SettingsFieldSchema>;

/** A security header preset the server ships, as the schema publishes it. */
export interface BuiltinSecurityPreset {
  name: string;
  headers: Record<string, string>;
}

/**
 * `GET /settings/schema` payload: field name -> bounds, beside two
 * lists the dashboard reads instead of restating them: the built-in
 * security header presets, and the settings that are node-local (never
 * replicated). Split by `splitSettingsSchema` in `lib/settings-form.ts`.
 */
export interface SettingsSchemaResponse {
  [field: string]: SettingsFieldSchema | BuiltinSecurityPreset[] | string[] | undefined;
  builtin_security_presets?: BuiltinSecurityPreset[];
  node_local_fields?: string[];
}

export interface CertExportAclResponse {
  id: string;
  hostname_pattern: string;
  allowed_uid?: number | null;
  allowed_gid?: number | null;
  created_at: string;
}

export interface CreateCertExportAclRequest {
  hostname_pattern: string;
  allowed_uid?: number | null;
  allowed_gid?: number | null;
}

/** A per-host export directory the exporter refused for its owner. */
export interface CertExportRefusedDirectory {
  /** Its name under the export root. */
  directory: string;
  /** The uid that owns it, neither Lorica's nor the reader's. */
  owner_uid: number;
}

export interface CertExportReapplyResponse {
  enabled: boolean;
  exported: number;
  /**
   * Of `exported`, the certificates whose owner, group or ACLs could
   * not be made what the settings say (a chown refused, or a network
   * filesystem whose ACLs Lorica cannot see).
   */
  permissions_skipped: number;
  failed: number;
  /**
   * Certificates skipped because their hostname did not match
   * any configured ACL pattern. Distinct from `failed` : the
   * ACL is the documented allowlist, so a skip is an intentional
   * operator decision, not an error.
   */
  skipped: number;
  /**
   * The per-host directories not written into because another
   * account owns them, counted in `failed`, sorted by name.
   */
  refused_directories: CertExportRefusedDirectory[];
}

export interface CertExportOrphan {
  name: string;
  modified_at: string;
  size_bytes: number;
}

export interface CertExportOrphansResponse {
  enabled: boolean;
  orphans: CertExportOrphan[];
}

/// Result of the "Test connection" probe on the OTel settings
/// section. The backend mints a canary span with the
/// currently-configured endpoint + protocol and reports whether
/// the collector accepted it.
export interface OtelTestResponse {
  ok: boolean;
  message: string;
  latency_ms?: number;
}

/// Result of the "Test syslog" / "Test OTLP logs" probes on the
/// Log Export settings section (Story 9.8). Same contract as
/// `OtelTestResponse`: always HTTP 200, `ok` carries the verdict.
export interface LogSinkTestResponse {
  ok: boolean;
  message: string;
  latency_ms?: number;
}

export interface NotificationConfigResponse {
  id: string;
  channel: string;
  enabled: boolean;
  config: string;
  alert_types: string[];
}

export interface CreateNotificationRequest {
  channel: string;
  enabled?: boolean;
  config: string;
  alert_types: string[];
}

/** What one configured channel's sends achieved on this node. */
export interface ChannelDeliveries {
  id: string;
  channel: string;
  enabled: boolean;
  last_success_at: string | null;
  last_failure_at: string | null;
  /** The `outcome` word `lorica_notification_dispatch_total` files the last failure under. */
  last_failure_class: string | null;
  /** Failed sends within `window_seconds`. */
  failures_in_window: number;
}

/** `GET /notifications/deliveries`. The record starts with the process (`since`). */
export interface NotificationDeliveries {
  since: string;
  window_seconds: number;
  channels: ChannelDeliveries[];
}

/**
 * The acknowledgement of this node's problem alerts, shared by every
 * operator: each problem alert raised at or before `up_to` has been seen.
 */
export interface NotificationAcknowledgement {
  up_to: string;
  /** The username that acknowledged; absent from a Viewer's history. */
  acknowledged_by?: string;
  acknowledged_at: string;
}

/** One alert of `GET /notifications/history`. */
export interface NotificationHistoryEvent {
  alert_type: string;
  summary: string;
  timestamp: string;
  details: Record<string, string>;
  /** A problem alert the acknowledgement covers; always false for the other tones. */
  acknowledged: boolean;
}

/** `GET /notifications/history`: this node's newest alerts, newest first. */
export interface NotificationHistory {
  events: NotificationHistoryEvent[];
  total: number;
  /** `null` before the first acknowledgement, or without a log store. */
  acknowledgement: NotificationAcknowledgement | null;
}

// ---- DNS Providers ----

export interface DnsProviderResponse {
  id: string;
  name: string;
  provider_type: string;
  created_at: string;
}

export interface DnsProviderConfig {
  // OVH
  ovh_endpoint?: string;
  ovh_application_key?: string;
  ovh_application_secret?: string;
  ovh_consumer_key?: string;
  // Cloudflare
  api_token?: string;
  zone_id?: string;
  // Route53
  aws_access_key_id?: string;
  aws_secret_access_key?: string;
  hosted_zone_id?: string;
  // Aliyun
  aliyun_access_key_id?: string;
  aliyun_access_key_secret?: string;
}

export interface CreateDnsProviderRequest {
  name: string;
  provider_type: string;
  config: DnsProviderConfig;
}

// ---- AD CS authority (Story 13.2) ----

/** The fixed part of every CSR subject; blank fields are `null`. */
export type AdcsSubjectDefaults = Record<AdcsSubjectField, string | null>;

/**
 * The authority as a read returns it. There is no password field: the
 * password is write-only and only `password_set` says whether one is
 * stored.
 */
export interface AdcsAuthority {
  id: string;
  endpoint: string;
  realm: string;
  kdcs: string[];
  principal: string;
  endpoint_ca_pem: string | null;
  issuing_ca_pem: string | null;
  default_template: string;
  /** The templates an issuance may request, the default first (Epic 13 D17). */
  allowed_templates: string[];
  default_key_type: AdcsKeyType;
  subject: AdcsSubjectDefaults;
  allowed_suffixes: string[];
  auto_renew_default: boolean;
  /** Set while the authority is in the failed state (Epic 13 D15). */
  failed_since: string | null;
  failed_step: string | null;
  failed_kdc_code: number | null;
  created_at: string;
  updated_at: string;
  password_set: boolean;
}

/** What every role reads of the authority (Epic 13 D18). */
export interface AdcsAuthoritySummary {
  allowed_suffixes: string[];
  /** Set while the authority is in the failed state (Epic 13 D15). */
  failed_since: string | null;
  failed_step: string | null;
  failed_kdc_code: number | null;
  /** What the KDC code means for the service account, worded by the API. */
  failed_reason: string | null;
}

/** Body of `GET /api/v1/adcs/authority`. */
export interface AdcsAuthorityState {
  /** Whether an authority is configured on this node; `false` on a follower. */
  configured: boolean;
  /** `true` on a follower: the authority lives on the control plane only. */
  managed_on_control_plane: boolean;
  /** `null` when none is configured, and always on a follower. */
  summary: AdcsAuthoritySummary | null;
  /**
   * The connection details, for Operators and SuperAdmins only (D18):
   * `null` for a Viewer as well as when `summary` is.
   */
  authority: AdcsAuthority | null;
}

/** Body of `PUT /api/v1/adcs/authority`. */
export interface AdcsAuthorityRequest {
  endpoint: string;
  realm: string;
  kdcs: string[];
  principal: string;
  /**
   * Required on creation and with any change of `endpoint`, `realm`,
   * `kdcs`, `principal` or `endpoint_ca_pem`; omitted otherwise to keep
   * the stored one.
   */
  password?: string;
  endpoint_ca_pem: string | null;
  /**
   * Omitted (or `null`) to keep the stored certificate, which an
   * issuance may have learned since the form was loaded; blank clears it.
   */
  issuing_ca_pem?: string;
  default_template: string;
  /** The other templates an issuance may request; the default always may. */
  allowed_templates: string[];
  default_key_type: AdcsKeyType;
  subject: AdcsSubjectDefaults;
  allowed_suffixes: string[];
  auto_renew_default: boolean;
}

/** Body of a completed `POST /api/v1/adcs/authority/test`. */
export interface AdcsConnectionTestResult {
  ok: boolean;
  /** The failing step's closed name, `null` on success. */
  step: string | null;
  /** The client's error text, `null` on success. */
  message: string | null;
  /** Whether this test put the authority in the failed state. */
  authority_failed: boolean;
}

/** Subject overrides of an issuance; an absent field takes the authority's default. */
export type AdcsSubjectOverrides = Partial<Record<AdcsSubjectField, string>>;

/** Body of `POST /api/v1/certificates/adcs` (Story 13.3). */
export interface AdcsIssueRequest {
  /** The first one is the subject's `CN`. */
  sans: string[];
  /** One of the authority's `allowed_templates`; its default when absent. */
  template?: string;
  key_type?: AdcsKeyType;
  subject?: AdcsSubjectOverrides;
  auto_renew?: boolean;
}

/**
 * The 202 body: the template needs CA manager approval, which v1.10.0
 * does not support, so nothing was stored.
 */
export interface AdcsIssuePending {
  outcome: 'pending';
  request_id: string;
  message: string;
}

/** 201 carries the stored certificate, 202 the pending answer. */
export type AdcsIssueResult = CertificateResponse | AdcsIssuePending;

/** The ACME answer of `POST /api/v1/certificates/:id/renew`: in place, so both ids are equal. */
export interface AcmeRenewResult {
  renewed: boolean;
  old_cert_id: string;
  new_cert_id: string;
  domain: string;
}

/**
 * `POST /api/v1/certificates/:id/renew`: the ACME shape, or for an AD CS
 * certificate (Story 13.4) the renewed certificate under the same id,
 * or the 202 pending body.
 */
export type CertificateRenewResult = AcmeRenewResult | CertificateResponse | AdcsIssuePending;

/** Why `GET /api/v1/adcs/adoption-candidates` lists nothing without looking (Story 13.5). */
export type AdcsAdoptionUnavailableReason = AdoptionUnavailableReason;

/** A manual certificate the authority's issuing CA signed (Story 13.5). */
export interface AdcsAdoptionCandidate {
  certificate_id: string;
  domain: string;
  san_domains: string[];
  subject: string;
  not_after: string;
  /** The template read from the certificate: an OID, or a version 1 template name. */
  issued_template: string | null;
  /** The template seen on certificates Lorica issued; null when it has issued none. */
  observed_template: string | null;
  template_mismatch: boolean;
}

/** Body of `GET /api/v1/adcs/adoption-candidates`. */
export interface AdcsAdoptionCandidates {
  reason: AdcsAdoptionUnavailableReason | null;
  candidates: AdcsAdoptionCandidate[];
}

/** Body of `POST /api/v1/certificates/{id}/adcs/adopt`; absent, the authority's default applies. */
export interface AdcsAdoptRequest {
  auto_renew?: boolean;
}

export interface UserPreferenceResponse {
  id: string;
  preference_key: string;
  value: string;
  created_at: string;
  updated_at: string;
}

export interface EntityDiff {
  added: string[];
  modified: string[];
  removed: string[];
}

export interface SettingChange {
  key: string;
  old_value: string;
  new_value: string;
}

/// What `POST /config/import/preview` answers: `ConfigDiff` in
/// `lorica-config/src/diff.rs`, one `EntityDiff` per table, flattened
/// beside `warnings`. The dashboard renders every `EntityDiff` it finds
/// in the answer rather than a list of its own, so a table the diff
/// gains is shown without a dashboard change.
export interface ImportDiffResponse {
  routes: EntityDiff;
  backends: EntityDiff;
  certificates: EntityDiff;
  route_backends: EntityDiff;
  streams: EntityDiff;
  stream_backends: EntityDiff;
  notification_configs: EntityDiff;
  user_preferences: EntityDiff;
  users: EntityDiff;
  global_settings: { changes: SettingChange[] };
  /// The nodes whose fd budget the preview could not check, which the
  /// import would report too. Absent when there is none.
  warnings?: string[];
}

/// Result of an applied import. `warnings` lists what the import
/// changed on its own initiative, such as an AD CS certificate made
/// manual because its authority is absent on this node; the response
/// is the only place the operator learns it.
export interface ImportConfigResponse {
  message: string;
  warnings: string[];
}

// --- AI crawler management (Story 8.2) ---

/// Verification strategy attached to a crawler entry. A discriminated
/// union on `kind`: `rdns` carries DNS suffixes, `ip_ranges` carries
/// CIDRs, `ua_only` matches on the User-Agent pattern alone.
export type AiCrawlerVerification =
  | { kind: 'rdns'; suffixes: string[] }
  | { kind: 'ip_ranges'; cidrs: string[] }
  | { kind: 'ua_only' };

export type AiCrawlerVerificationKind = AiCrawlerVerification['kind'];

export interface CustomCrawler {
  id: number;
  name: string;
  user_agent_pattern: string;
  verification: AiCrawlerVerification;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CustomCrawlerBody {
  name: string;
  user_agent_pattern: string;
  verification: AiCrawlerVerification;
  enabled: boolean;
}

export interface AiCrawlersCustomResponse {
  entries: CustomCrawler[];
  built_in_count: number;
  max_count: number;
  /** The most CIDRs an `ip_ranges` verification may list. */
  max_cidrs: number;
}

export interface BuiltinCrawler {
  name: string;
  user_agent_pattern: string;
  verification_kind: AiCrawlerVerificationKind;
  source: string;
}

export interface AiCrawlersBuiltinResponse {
  entries: BuiltinCrawler[];
}

export interface AiCrawlerTestResponse {
  matched_crawler: string | null;
  verification_kind: AiCrawlerVerificationKind | null;
  would_apply_policy: AiBotPolicy;
  note: string;
}

export interface AiCrawlerRobotsPreviewResponse {
  body: string;
  route_id: string;
  generated_at: string;
}

export interface AiCrawlerStatActionBreakdown {
  deny: number;
  log: number;
  spoofed: number;
  ua_only_match: number;
}

export interface AiCrawlerStatEntry {
  crawler: string;
  count: number;
  action_breakdown: AiCrawlerStatActionBreakdown;
}

export interface AiCrawlerStatsResponse {
  window: '5m';
  route_id: string;
  top_5: AiCrawlerStatEntry[];
}

export const api = {
  login: (creds: LoginRequest) =>
    request<LoginResponse>('POST', '/auth/login', creds),

  logout: () => request<void>('POST', '/auth/logout'),

  changePassword: (current_password: string, new_password: string) =>
    request<{ message: string }>('PUT', '/auth/password', {
      current_password,
      new_password,
    }),

  getMe: () => request<MeResponse>('GET', '/auth/me'),

  listUsers: () => request<UserResponse[]>('GET', '/users'),

  createUser: (body: CreateUserRequest) =>
    request<UserResponse>('POST', '/users', body),

  updateUser: (id: string, body: UpdateUserRequest) =>
    request<UserResponse>('PUT', `/users/${id}`, body),

  deleteUser: (id: string) =>
    request<{ message: string }>('DELETE', `/users/${id}`),

  getStatus: () => request<StatusResponse>('GET', '/status'),

  // ---- Cluster (Stories 9.3-9.7) ----

  getClusterStatus: () => request<ClusterStatus>('GET', '/cluster/status'),

  listClusterNodes: () => request<ClusterNodeResponse[]>('GET', '/cluster/nodes'),

  activateClusterNode: (id: string) =>
    request<ClusterNodeResponse>(
      'POST',
      `/cluster/nodes/${encodeURIComponent(id)}/activate`,
    ),

  revokeClusterNode: (id: string) =>
    request<RevokeNodeResponse>('DELETE', `/cluster/nodes/${encodeURIComponent(id)}`),

  mintClusterToken: (body: MintTokenRequest) =>
    request<MintedTokenResponse>('POST', '/cluster/tokens', body),

  /** Every join token's public facts, newest first (SuperAdmin, control plane). */
  listClusterTokens: () => request<JoinTokenResponse[]>('GET', '/cluster/tokens'),

  /** Withdraw an unused join token (SuperAdmin, control plane). */
  revokeClusterToken: (publicId: string) =>
    request<void>('DELETE', `/cluster/tokens/${encodeURIComponent(publicId)}`),

  /** The last replication round and the generation in flight (Operator+, control plane). */
  getClusterReplication: () => request<ReplicationStatus>('GET', '/cluster/replication'),

  /** The nodes whose applied configuration differs (Operator+, control plane). */
  getClusterDrift: () => request<DriftReport>('GET', '/cluster/drift'),

  /**
   * The fleet's access logs (Story 9.6 AC #9).
   *
   * Cursor-paginated with no total: on an aggregated table a
   * `COUNT(*)` per page is a full scan under the store lock, which
   * would stall the control plane's telemetry ingest.
   */
  getFleetLogs: (params: FleetQueryParams) =>
    request<FleetPage<FleetAccessRow>>('GET', `/cluster/logs${fleetQuery(params)}`),

  /** The fleet's WAF events (Story 9.6 AC #9). */
  getFleetWafEvents: (params: FleetQueryParams) =>
    request<FleetPage<FleetWafRow>>('GET', `/cluster/waf-events${fleetQuery(params)}`),

  /**
   * The follower's break-glass window (Story 9.4 AC #11).
   *
   * These three plus `leaveCluster` are the only cluster mutations a
   * follower serves, and they are why `isSuperAdminRole` exists: they
   * are how an operator gets out of read-only mode, so gating them on
   * read-only mode would lock the door from the inside.
   */
  openBreakGlass: (duration_s: number) =>
    request<BreakGlassState>('POST', '/cluster/break-glass', { duration_s }),

  closeBreakGlass: () =>
    request<BreakGlassState>('DELETE', '/cluster/break-glass'),

  /** Leave the fleet (SuperAdmin, follower only, Story 9.3 AC #13). */
  leaveCluster: () =>
    request<LeaveFleetResult>('POST', '/cluster/leave'),

  /**
   * Ban a client on every active node (SuperAdmin, control plane,
   * Story 9.6 AC #10). Best effort: `unreachable` names the nodes that
   * did not take it, and they do not receive it later.
   */
  banAcrossFleet: (body: FleetBanRequest) =>
    request<FleetBanResult>('POST', '/cluster/bans', body),

  /** Every node's live bans, as last reported (Story 9.6 AC #10). */
  getFleetBans: (node?: string) =>
    request<FleetBanRow[]>(
      'GET',
      `/cluster/bans${node ? `?node=${encodeURIComponent(node)}` : ''}`,
    ),

  listRoutes: () =>
    request<{ routes: RouteResponse[] }>('GET', '/routes'),

  createRoute: (body: CreateRouteRequest) =>
    request<RouteResponse>('POST', '/routes', body),

  getRoute: (id: string) =>
    request<RouteResponse>('GET', `/routes/${id}`),

  updateRoute: (id: string, body: UpdateRouteRequest) =>
    request<RouteResponse>('PUT', `/routes/${id}`, body),

  validateMtlsPem: (ca_cert_pem: string) =>
    request<{ ca_count: number; subjects: string[]; warnings: string[] }>(
      'POST',
      '/validate/mtls-pem',
      { ca_cert_pem },
    ),

  validateForwardAuth: (address: string, timeout_ms: number) =>
    request<{ status: number; elapsed_ms: number; headers: Record<string, string> }>(
      'POST',
      '/validate/forward-auth',
      { address, timeout_ms },
    ),

  deleteRoute: (id: string) =>
    request<{ message: string }>('DELETE', `/routes/${id}`),

  /** Empties the whole response cache (keys are not per route); 503 under `--workers`. */
  purgeRouteCache: (id: string) =>
    request<{ message: string; entries_cleared: number }>('DELETE', `/cache/routes/${id}`),

  listBackends: () =>
    request<{ backends: BackendResponse[] }>('GET', '/backends'),

  listCertificates: () =>
    request<{ certificates: CertificateResponse[] }>('GET', '/certificates'),

  getCertificate: (id: string) =>
    request<CertificateDetailResponse>('GET', `/certificates/${id}`),

  createCertificate: (body: CreateCertificateRequest) =>
    request<CertificateResponse>('POST', '/certificates', body),

  updateCertificate: (id: string, body: UpdateCertificateRequest) =>
    request<CertificateResponse>('PUT', `/certificates/${id}`, body),

  deleteCertificate: (id: string) =>
    request<{ message: string }>('DELETE', `/certificates/${id}`),

  /**
   * Renew a certificate in place, ACME or AD CS. An AD CS renewal is an
   * issuance at the authority, so callers confirm it with the operator.
   */
  renewCertificate: (id: string) =>
    request<CertificateRenewResult>('POST', `/certificates/${id}/renew`),

  /**
   * Trigger a browser download of the PEM payload for one certificate.
   * Bypasses the `request()` wrapper (which expects a JSON envelope) and
   * talks directly to the endpoint via fetch + Blob so the browser's
   * native download flow picks up the `Content-Disposition` filename.
   * `part` selects `cert` / `key` / `chain` / `bundle` (default); the
   * API refuses `key` and `bundle` of an AD CS certificate with 403
   * `adcs_key_not_exportable`, whose message comes back as returned.
   * Returns `{ ok }` on success, or `{ ok: false, message }` on error;
   * callers surface a toast and never auto-retry (rate-limit is 5 per
   * 60 s).
   */
  downloadCertificate: async (id: string, part: CertificateDownloadPart = 'bundle'): Promise<{ ok: true } | { ok: false; message: string }> => {
    const qs = new URLSearchParams({ part }).toString();
    const res = await fetch(`/api/v1/certificates/${id}/download?${qs}`, {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        if (j?.error?.message) message = j.error.message;
      } catch { /* ignore */ }
      return { ok: false, message };
    }
    const blob = await res.blob();
    // Prefer the server-supplied filename from Content-Disposition ;
    // fall back to `{id}-{part}.pem` if the header is missing or
    // malformed. The helper sanitises away control chars / path
    // separators in case the server ever surfaces a name through
    // a future regression (v1.5.1 audit L-8).
    const cd = res.headers.get('Content-Disposition') ?? '';
    const filename = sanitizeFilenameFromHeader(cd, `${id}-${part}.pem`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { ok: true };
  },

  generateSelfSigned: (body: GenerateSelfSignedRequest) =>
    request<CertificateResponse>('POST', '/certificates/self-signed', body),

  getLogs: (params?: LogsQuery) => {
    const query = new URLSearchParams();
    if (params?.route) query.set('route', params.route);
    if (params?.status !== undefined) query.set('status', String(params.status));
    if (params?.status_min !== undefined) query.set('status_min', String(params.status_min));
    if (params?.status_max !== undefined) query.set('status_max', String(params.status_max));
    if (params?.time_from) query.set('time_from', params.time_from);
    if (params?.time_to) query.set('time_to', params.time_to);
    if (params?.client_ip) query.set('client_ip', params.client_ip);
    if (params?.search) query.set('search', params.search);
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    if (params?.after_id !== undefined) query.set('after_id', String(params.after_id));
    const qs = query.toString();
    return request<LogsResponse>('GET', `/logs${qs ? `?${qs}` : ''}`);
  },

  clearLogs: () =>
    request<{ message: string }>('DELETE', '/logs'),

  // Stream access log (Story 12.9): Viewer reads, Operator clears.
  getStreamLogs: (params: StreamLogsQuery = {}) =>
    request<StreamLogsResponse>('GET', `/stream-logs${streamLogsQuery(params)}`),

  /**
   * The stream rows one follower fanned in (Story 12.9 D-i), on a
   * control plane, Operator and above. One follower per read: the server
   * has no all-followers aggregate for stream rows.
   */
  getFleetStreamLogs: (node: string, params: StreamLogsQuery = {}) =>
    request<NodeStreamLogsResponse>('GET', `/stream-logs${streamLogsQuery({ ...params, node })}`),

  clearStreamLogs: () =>
    request<{ message: string }>('DELETE', '/stream-logs'),

  /** The download URL of the rows matching `filter`. */
  streamLogsExportUrl: (filter: StreamLogsFilter, format: 'csv' | 'json') =>
    `${BASE}/stream-logs/export${streamLogsQuery({ ...filter, format })}`,

  /** Every stream's bind state per node and this node's live counters (Story 12.10). */
  getStreamStatus: () =>
    request<{ streams: StreamStatus[] }>('GET', '/streams/status'),

  // Streams (Story 12.1): Viewer reads, Operator writes.
  listStreams: () =>
    request<{ streams: StreamReadResponse[] }>('GET', '/streams'),

  getStream: (id: string) =>
    request<StreamReadResponse>('GET', `/streams/${id}`),

  createStream: (body: CreateStreamRequest) =>
    request<StreamWriteResponse>('POST', '/streams', body),

  updateStream: (id: string, body: UpdateStreamRequest) =>
    request<StreamWriteResponse>('PUT', `/streams/${id}`, body),

  deleteStream: (id: string) =>
    request<{ message: string }>('DELETE', `/streams/${id}`),

  // Audit log (Story 8.9)
  listAudit: (params: AuditQuery) => {
    const query = new URLSearchParams();
    if (params.operator) query.set('operator', params.operator);
    if (params.action) query.set('action', params.action);
    if (params.from) query.set('from', params.from);
    if (params.to) query.set('to', params.to);
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    if (params.before_id !== undefined) query.set('before_id', String(params.before_id));
    // Compared against undefined, not for truthiness: the empty string
    // is a real filter that selects this node's own rows, and dropping
    // it would silently widen the query to the whole fleet.
    if (params.node !== undefined) query.set('node', params.node);
    const qs = query.toString();
    return request<{ entries: AuditRecord[]; total: number }>('GET', `/audit${qs ? `?${qs}` : ''}`);
  },

  /** Verify the audit chains; one verdict per node (Story 9.9 AC #3). */
  verifyAudit: (node?: string) =>
    request<AuditVerifyReport>(
      'GET',
      `/audit/verify${node !== undefined ? `?node=${encodeURIComponent(node)}` : ''}`,
    ),

  getSystem: () =>
    request<SystemResponse>('GET', '/system'),

  /**
   * Upload + verify + stage a new `lorica` binary (Story 8.4).
   *
   * Posts a `multipart/form-data` body with two parts the backend
   * expects by name: `binary` (the raw executable) and `signature`
   * (the detached Ed25519 signature as 128 hex chars, supplied either
   * as a `.sig` File or a pasted hex string). The shared `request<T>`
   * wrapper forces a JSON body, so this writes its own credentialed
   * fetch and mirrors the same error-envelope handling: a 4xx
   * `{error:{code,message}}` surfaces verbatim so the panel can show
   * "no upgrade signing key configured" or a signature-mismatch
   * message inline.
   */
  uploadUpgradeBinary: async (
    binary: File,
    signature: File | string,
  ): Promise<ApiResponse<UpgradeStageResult>> => {
    const form = new FormData();
    form.append('binary', binary);
    form.append('signature', signature);

    let res: Response;
    try {
      res = await fetch(`${BASE}/system/upgrade`, {
        method: 'POST',
        credentials: 'same-origin',
        body: form,
      });
    } catch {
      return { error: { code: 'network_error', message: 'Unable to reach the server. Is Lorica running?' } };
    }

    if (res.status === 401) return { error: await sessionEnded() };

    let json: Record<string, unknown>;
    try {
      json = await res.json();
    } catch {
      return { error: { code: 'parse_error', message: `Server returned invalid response (${res.status})` } };
    }

    if (!res.ok) {
      const err = json.error && typeof json.error === 'object' && 'code' in json.error
        ? (json.error as ApiError)
        : { code: 'unknown', message: res.statusText };
      return { error: err };
    }
    return { data: json.data as UpgradeStageResult };
  },

  // Story 12.11 D-f, SuperAdmin like the upload it previews.
  getUpgradePreview: () =>
    request<UpgradePreview>('GET', '/system/upgrade/preview'),

  // Story 12.16, SuperAdmin like the preview beside it.
  getUpgradeReport: () =>
    request<UpgradeReport>('GET', '/system/upgrade/report'),

  // Settings
  getSettings: () =>
    request<GlobalSettingsResponse>('GET', '/settings'),

  updateSettings: (body: UpdateSettingsRequest) =>
    request<GlobalSettingsResponse>('PUT', '/settings', body),

  // Story 8.10 AC #7. Server-authoritative field bounds so forms
  // render input constraints (min/max/choices) from the backend
  // instead of hardcoding them. Read-only, Viewer+.
  getSettingsSchema: () =>
    request<SettingsSchemaResponse>('GET', '/settings/schema'),

  // Mint a single canary OTel span via the CURRENTLY persisted
  // `otlp_endpoint` + `otlp_protocol`. Used by the "Test
  // connection" button on the Observability settings section so
  // the operator sees "collector reachable" before saving a
  // change. Does not mutate state.
  testOtel: () =>
    request<OtelTestResponse>('POST', '/settings/otel/test', {}),

  // Emit a canary syslog message via the CURRENTLY persisted
  // syslog sink settings (Story 9.8). Does not mutate state.
  testSyslog: () =>
    request<LogSinkTestResponse>('POST', '/settings/syslog/test', {}),

  // Emit a canary OTLP log record via the CURRENTLY persisted
  // OTLP endpoint + protocol (Story 9.8). Does not mutate state.
  testOtlpLogs: () =>
    request<LogSinkTestResponse>('POST', '/settings/otlp-logs/test', {}),

  // Notifications
  listNotifications: () =>
    request<{ notifications: NotificationConfigResponse[] }>('GET', '/notifications'),

  createNotification: (body: CreateNotificationRequest) =>
    request<NotificationConfigResponse>('POST', '/notifications', body),

  updateNotification: (id: string, body: CreateNotificationRequest) =>
    request<NotificationConfigResponse>('PUT', `/notifications/${id}`, body),

  deleteNotification: (id: string) =>
    request<{ message: string }>('DELETE', `/notifications/${id}`),

  testNotification: (id: string) =>
    request<{ message: string; channel: string }>('POST', `/notifications/${id}/test`),

  notificationHistory: () =>
    request<NotificationHistory>('GET', '/notifications/history'),

  /** Operator and above; `upTo` is the newest problem alert's `timestamp`, as the history answered it. */
  acknowledgeProblemAlerts: (upTo: string) =>
    request<NotificationAcknowledgement>('POST', '/notifications/history/acknowledge', { up_to: upTo }),

  notificationDeliveries: () =>
    request<NotificationDeliveries>('GET', '/notifications/deliveries'),

  // DNS Providers
  listDnsProviders: () =>
    request<{ dns_providers: DnsProviderResponse[] }>('GET', '/dns-providers'),

  createDnsProvider: (body: CreateDnsProviderRequest) =>
    request<DnsProviderResponse>('POST', '/dns-providers', body),

  updateDnsProvider: (id: string, body: CreateDnsProviderRequest) =>
    request<DnsProviderResponse>('PUT', `/dns-providers/${id}`, body),

  deleteDnsProvider: (id: string) =>
    request<{ message: string }>('DELETE', `/dns-providers/${id}`),

  testDnsProvider: (id: string) =>
    request<{ message: string; provider_type: string }>('POST', `/dns-providers/${id}/test`),

  // AD CS authority (Story 13.2). Reads are Viewer, writes SuperAdmin,
  // the connection test Operator; `required_role` is the enforcement.
  getAdcsAuthority: () =>
    request<AdcsAuthorityState>('GET', '/adcs/authority'),

  /** Create (201) or update (200) the one authority. */
  putAdcsAuthority: (body: AdcsAuthorityRequest) =>
    request<AdcsAuthority>('PUT', '/adcs/authority', body),

  /** Refused with 409, naming them, while certificates reference it. */
  deleteAdcsAuthority: () =>
    request<{ message: string }>('DELETE', '/adcs/authority'),

  testAdcsAuthority: () =>
    request<AdcsConnectionTestResult>('POST', '/adcs/authority/test'),

  /**
   * Issue a certificate from the AD CS authority (Story 13.3), Operator
   * and above. The authority records the issuance and only its
   * administrators can revoke it, so callers confirm the full request
   * with the operator first.
   */
  issueAdcsCertificate: (body: AdcsIssueRequest) =>
    request<AdcsIssueResult>('POST', '/certificates/adcs', body),

  // AD CS adoption (Story 13.5). Detection is computed on every read.
  listAdcsAdoptionCandidates: () =>
    request<AdcsAdoptionCandidates>('GET', '/adcs/adoption-candidates'),

  /**
   * Hand a manual certificate to the AD CS authority, Operator and
   * above. It issues nothing: renewal takes over at the next window.
   */
  adoptAdcsCertificate: (id: string, body: AdcsAdoptRequest) =>
    request<CertificateResponse>('POST', `/certificates/${id}/adcs/adopt`, body),

  /** Make an AD CS certificate manual again; the current certificate stays in service. */
  revertAdcsCertificate: (id: string) =>
    request<CertificateResponse>('POST', `/certificates/${id}/adcs/revert`),

  // Cert export ACLs (v1.4.1)
  listCertExportAcls: () =>
    request<{ acls: CertExportAclResponse[] }>('GET', '/cert-export/acls'),

  createCertExportAcl: (body: CreateCertExportAclRequest) =>
    request<CertExportAclResponse>('POST', '/cert-export/acls', body),

  deleteCertExportAcl: (id: string) =>
    request<{ deleted: string }>('DELETE', `/cert-export/acls/${id}`),

  reapplyCertExport: () =>
    request<CertExportReapplyResponse>('POST', '/cert-export/reapply', {}),

  listCertExportOrphans: () =>
    request<CertExportOrphansResponse>('GET', '/cert-export/orphans'),

  deleteCertExportOrphan: (name: string) =>
    request<{ name: string; removed: boolean }>(
      'DELETE',
      `/cert-export/orphans/${encodeURIComponent(name)}`,
    ),

  // Preferences
  listPreferences: () =>
    request<{ preferences: UserPreferenceResponse[] }>('GET', '/preferences'),

  updatePreference: (id: string, value: string) =>
    request<UserPreferenceResponse>('PUT', `/preferences/${id}`, { value }),

  deletePreference: (id: string) =>
    request<{ message: string }>('DELETE', `/preferences/${id}`),

  // Config export/import
  exportConfig: async (): Promise<ApiResponse<string>> => {
    const res = await fetch(`${BASE}/config/export`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
    });
    if (!res.ok) {
      const json = await res.json();
      return { error: json.error ?? { code: 'unknown', message: res.statusText } };
    }
    const text = await res.text();
    return { data: text };
  },

  importPreview: (toml_content: string) =>
    request<ImportDiffResponse>('POST', '/config/import/preview', { toml_content }),

  importConfig: (toml_content: string) =>
    request<ImportConfigResponse>('POST', '/config/import', { toml_content }),

  getWorkers: () =>
    request<{ workers: WorkerStatus[]; total: number }>('GET', '/workers'),

  // Operator and above: a Viewer is refused, and a refusal raises the
  // role toast, so callers gate on the role before asking.
  getStreamBudget: () =>
    request<StreamBudgetView>('GET', '/streams/budget'),

  // WAF
  getWafEvents: (params?: { limit?: number; category?: string }) => {
    const query = new URLSearchParams();
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    if (params?.category) query.set('category', params.category);
    const qs = query.toString();
    return request<WafEventsResponse>('GET', `/waf/events${qs ? `?${qs}` : ''}`);
  },

  getSecuritySummary: () =>
    request<SecuritySummary>('GET', '/security/summary'),

  getWafStats: () =>
    request<WafStatsResponse>('GET', '/waf/stats'),

  clearWafEvents: () =>
    request<{ cleared: boolean }>('DELETE', '/waf/events'),

  getWafRules: () =>
    request<WafRulesResponse>('GET', '/waf/rules'),

  toggleWafRule: (ruleId: number, enabled: boolean) =>
    request<{ rule_id: number; enabled: boolean }>('PUT', `/waf/rules/${ruleId}`, { enabled }),

  // IP Blocklist
  getBlocklistStatus: () =>
    request<BlocklistStatus>('GET', '/waf/blocklist'),

  toggleBlocklist: (enabled: boolean) =>
    request<BlocklistToggleResult>('PUT', '/waf/blocklist', { enabled }),

  reloadBlocklist: () =>
    request<{ reloaded: boolean; ip_count: number; source: string; failed_sources: number }>('POST', '/waf/blocklist/reload'),

  // WAF Custom Rules
  listCustomRules: () =>
    request<CustomWafRulesResponse>('GET', '/waf/rules/custom'),

  createCustomRule: (body: CreateCustomRuleRequest) =>
    request<{ id: number; description: string; created: boolean }>('POST', '/waf/rules/custom', body),

  deleteCustomRule: (id: number) =>
    request<{ deleted: boolean; id: number }>('DELETE', `/waf/rules/custom/${id}`),

  // ACME Certificate Provisioning
  provisionAcme: (body: AcmeProvisionRequest) =>
    request<AcmeProvisionResponse>('POST', '/acme/provision', body),

  provisionAcmeDns: (body: AcmeDnsProvisionRequest) =>
    request<AcmeProvisionResponse>('POST', '/acme/provision-dns', body),

  provisionAcmeDnsManual: (body: AcmeDnsManualRequest) =>
    request<AcmeDnsManualResponse>('POST', '/acme/provision-dns-manual', body),

  checkAcmeDnsManual: (body: AcmeDnsManualConfirmRequest) =>
    request<AcmeDnsCheckResponse>('POST', '/acme/provision-dns-manual/check', body),

  confirmAcmeDnsManual: (body: AcmeDnsManualConfirmRequest) =>
    request<AcmeProvisionResponse>('POST', '/acme/provision-dns-manual/confirm', body),

  /** The manual DNS-01 orders waiting for their TXT records; Operator and above (403 below). */
  listPendingAcmeDnsManual: () =>
    request<{ pending: PendingDnsChallenge[] }>('GET', '/acme/provision-dns-manual/pending'),

  // Backends CRUD
  getBackend: (id: string) =>
    request<BackendResponse>('GET', `/backends/${id}`),

  createBackend: (body: CreateBackendRequest) =>
    request<BackendResponse>('POST', '/backends', body),

  updateBackend: (id: string, body: UpdateBackendRequest) =>
    request<BackendResponse>('PUT', `/backends/${id}`, body),

  /**
   * A backend in service is drained first: the answer then carries
   * `lifecycle_state: 'closing'` and the row stays until its connections
   * end. One already closing or closed is removed at once.
   */
  deleteBackend: (id: string) =>
    request<{ message: string; lifecycle_state?: string }>('DELETE', `/backends/${id}`),

  // SLA
  /** Every route's rows over the overview windows, or `window`'s alone. */
  getSlaOverview: (node?: string, window?: SlaOverviewWindow) =>
    request<SlaSummary[]>('GET', `/sla/overview${overviewQuery(node, window)}`),

  getRouteSla: (routeId: string, node?: string) =>
    request<SlaSummary[]>('GET', `/sla/routes/${routeId}${nodeQuery(node)}`),

  getRouteSlaActive: (routeId: string, node?: string) =>
    request<SlaSummary[]>('GET', `/sla/routes/${routeId}/active${nodeQuery(node)}`),

  getRouteSlaBuckets: (
    routeId: string,
    params?: { from?: string; to?: string; source?: string; node?: string },
  ) => {
    const query = new URLSearchParams();
    if (params?.from) query.set('from', params.from);
    if (params?.to) query.set('to', params.to);
    if (params?.source) query.set('source', params.source);
    if (params?.node) query.set('node', params.node);
    const qs = query.toString();
    return request<SlaBucket[]>('GET', `/sla/routes/${routeId}/buckets${qs ? `?${qs}` : ''}`);
  },

  getSlaConfig: (routeId: string) =>
    request<SlaConfigResponse>('GET', `/sla/routes/${routeId}/config`),

  updateSlaConfig: (routeId: string, body: UpdateSlaConfigRequest) =>
    request<SlaConfigResponse>('PUT', `/sla/routes/${routeId}/config`, body),

  clearRouteSla: (routeId: string) =>
    request<{ route_id: string; deleted_buckets: number }>('DELETE', `/sla/routes/${routeId}/data`),

  /** Where one route's passive SLA export downloads from; fetched with `downloadFrom`, which reports a refusal. */
  slaExportUrl: (routeId: string, format: 'json' | 'csv') =>
    `${BASE}/sla/routes/${encodeURIComponent(routeId)}/export?format=${format}`,

  /** Where this node's access-log export downloads from, with the filters and the window given. */
  logsExportUrl: (params: LogsQuery & { format: 'csv' | 'json' }) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== '') query.set(key, String(value));
    }
    return `${BASE}/logs/export?${query}`;
  },

  // Stream SLA (Story 12.9). The three reads take `node` as the route
  // reads do, a follower's own figures read over its session; the
  // configuration, export and clear act on this node only.
  /** The 1h and 24h summaries of every stream with a target or data, or `window`'s alone. */
  getStreamSlaOverview: (node?: string, window?: SlaOverviewWindow) =>
    request<StreamSlaSummary[]>('GET', `/sla/streams${overviewQuery(node, window)}`),

  /** One stream's summaries over every standard window. */
  getStreamSla: (streamId: string, node?: string) =>
    request<StreamSlaSummary[]>('GET', `/sla/streams/${streamId}${nodeQuery(node)}`),

  /** Raw minute buckets, the last 24 hours unless `from` and `to` say otherwise. */
  getStreamSlaBuckets: (streamId: string, params?: { from?: string; to?: string; node?: string }) => {
    const query = new URLSearchParams();
    if (params?.from) query.set('from', params.from);
    if (params?.to) query.set('to', params.to);
    if (params?.node) query.set('node', params.node);
    const qs = query.toString();
    return request<StreamSlaBucket[]>('GET', `/sla/streams/${streamId}/buckets${qs ? `?${qs}` : ''}`);
  },

  getStreamSlaConfig: (streamId: string) =>
    request<StreamSlaConfig>('GET', `/sla/streams/${streamId}/config`),

  updateStreamSlaConfig: (streamId: string, body: UpdateStreamSlaConfigRequest) =>
    request<StreamSlaConfig>('PUT', `/sla/streams/${streamId}/config`, body),

  clearStreamSla: (streamId: string) =>
    request<{ stream_id: string; deleted_buckets: number }>('DELETE', `/sla/streams/${streamId}/data`),

  exportStreamSla: (streamId: string, format: 'json' | 'csv') =>
    fetch(`${BASE}/sla/streams/${streamId}/export?format=${format}`, { credentials: 'same-origin' }),

  // Probes
  listProbes: () =>
    request<ProbeConfigResponse[]>('GET', '/probes'),

  listProbesForRoute: (routeId: string) =>
    request<ProbeConfigResponse[]>('GET', `/probes/route/${routeId}`),

  createProbe: (body: CreateProbeRequest) =>
    request<ProbeConfigResponse>('POST', '/probes', body),

  updateProbe: (id: string, body: UpdateProbeRequest) =>
    request<ProbeConfigResponse>('PUT', `/probes/${id}`, body),

  deleteProbe: (id: string) =>
    request<{ deleted: string }>('DELETE', `/probes/${id}`),

  probeHistory: (id: string, limit = 100) =>
    request<{ results: ProbeResultResponse[]; total: number }>('GET', `/probes/${id}/history?limit=${limit}`),

  // ---- Traffic capture (Stories 10.1 and 10.2) ----

  listCaptureRules: () =>
    request<{ rules: CaptureRuleResponse[] }>('GET', '/capture/rules'),

  createCaptureRule: (body: CaptureRuleRequest) =>
    request<CaptureRuleResponse>('POST', '/capture/rules', body),

  updateCaptureRule: (id: string, body: CaptureRuleRequest) =>
    request<CaptureRuleResponse>('PUT', `/capture/rules/${encodeURIComponent(id)}`, body),

  deleteCaptureRule: (id: string) =>
    request<{ message: string }>('DELETE', `/capture/rules/${encodeURIComponent(id)}`),

  disableCaptureRule: (id: string) =>
    request<CaptureRuleResponse>('POST', `/capture/rules/${encodeURIComponent(id)}/disable`),

  /**
   * The recent-captures ring. On a `--workers` node the error carries
   * `code: 'service_unavailable'`: the ring is per worker and the
   * supervisor serving the API holds an empty one, so the page shows
   * where the records went instead of an empty list.
   *
   * `signal` lets a polling caller drop the in-flight read when its
   * component goes away, so a slow answer never lands on a torn-down
   * page.
   */
  listRecentCaptures: (signal?: AbortSignal) =>
    request<RecentCapturesResponse>('GET', '/capture/recent', undefined, signal),

  /**
   * Trigger a browser download of one full capture record while it is
   * still in the ring. Same fetch + Blob flow as `downloadCertificate`
   * so the server's `Content-Disposition` name is honoured and a 404
   * (evicted) or 503 (`--workers`) surfaces as a message, not as a
   * downloaded error document.
   */
  downloadRecentCapture: async (
    requestId: string,
    ruleId: string,
  ): Promise<{ ok: true } | { ok: false; message: string }> => {
    const qs = new URLSearchParams({ rule_id: ruleId }).toString();
    const res = await fetch(`${BASE}/capture/recent/${encodeURIComponent(requestId)}?${qs}`, {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        if (j?.error?.message) message = j.error.message;
      } catch { /* ignore */ }
      return { ok: false, message };
    }
    const blob = await res.blob();
    const cd = res.headers.get('Content-Disposition') ?? '';
    const filename = sanitizeFilenameFromHeader(cd, `${requestId}.json`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { ok: true };
  },

  // Load Testing
  listLoadTestConfigs: () =>
    request<LoadTestConfigResponse[]>('GET', '/loadtest/configs'),

  createLoadTestConfig: (body: CreateLoadTestRequest) =>
    request<LoadTestConfigResponse>('POST', '/loadtest/configs', body),

  updateLoadTestConfig: (id: string, body: UpdateLoadTestRequest) =>
    request<LoadTestConfigResponse>('PUT', `/loadtest/configs/${id}`, body),

  deleteLoadTestConfig: (id: string) =>
    request<{ deleted: string }>('DELETE', `/loadtest/configs/${id}`),

  cloneLoadTestConfig: (id: string, name?: string) =>
    request<LoadTestConfigResponse>('POST', `/loadtest/configs/${id}/clone`, { name }),

  startLoadTest: (configId: string) =>
    request<{ status: string; warnings?: string[] }>('POST', `/loadtest/start/${configId}`),

  startLoadTestConfirmed: (configId: string) =>
    request<{ status: string }>('POST', `/loadtest/start/${configId}/confirm`),

  getLoadTestStatus: () =>
    request<LoadTestProgress>('GET', '/loadtest/status'),

  abortLoadTest: () =>
    request<{ status: string }>('POST', '/loadtest/abort'),

  getLoadTestResults: (configId: string) =>
    request<LoadTestResultResponse[]>('GET', `/loadtest/results/${configId}`),

  compareLoadTestResults: (configId: string) =>
    request<LoadTestComparison>('GET', `/loadtest/results/${configId}/compare`),

  // Cache Stats
  getCacheStats: () =>
    request<CacheStatsResponse>('GET', '/cache/stats'),

  /** HTTP traffic counts over the intervals `edges` draws (`docs/architecture/traffic-history.md`). */
  getTrafficHistory: (params: TrafficHistoryQuery) =>
    request<TrafficHistory>('GET', `/traffic/history${trafficHistoryQuery(params)}`),

  // Ban List
  listBans: () =>
    request<BanListResponse>('GET', '/bans'),

  deleteBan: (ip: string) =>
    request<{ unbanned: boolean; ip: string }>('DELETE', `/bans/${encodeURIComponent(ip)}`),

  // AI crawler management (Story 8.2)
  getAiCrawlersCustom: () =>
    request<AiCrawlersCustomResponse>('GET', '/ai-crawlers/custom'),

  createAiCrawlerCustom: (body: CustomCrawlerBody) =>
    request<CustomCrawler>('POST', '/ai-crawlers/custom', body),

  updateAiCrawlerCustom: (id: number, body: CustomCrawlerBody) =>
    request<CustomCrawler>('PUT', `/ai-crawlers/custom/${id}`, body),

  deleteAiCrawlerCustom: (id: number) =>
    request<{ deleted: number }>('DELETE', `/ai-crawlers/custom/${id}`),

  getAiCrawlersBuiltin: () =>
    request<AiCrawlersBuiltinResponse>('GET', '/ai-crawlers/builtin'),

  testAiCrawler: (ua: string, routeId?: string | null) => {
    const qs = new URLSearchParams({ ua });
    if (routeId) qs.set('route_id', routeId);
    return request<AiCrawlerTestResponse>('GET', `/ai-crawlers/test?${qs.toString()}`);
  },

  getAiCrawlerRobotsPreview: (routeId: string) => {
    const qs = new URLSearchParams({ route_id: routeId });
    return request<AiCrawlerRobotsPreviewResponse>('GET', `/ai-crawlers/robots-preview?${qs.toString()}`);
  },

  getAiCrawlerStats: (routeId: string) => {
    const qs = new URLSearchParams({ route_id: routeId, window: '5m' });
    return request<AiCrawlerStatsResponse>('GET', `/ai-crawlers/stats?${qs.toString()}`);
  },

  // Automation tokens (Story 10.3 AC #6). SuperAdmin on every verb;
  // the server's `required_role` is the enforcement, the dashboard
  // only mirrors it.
  listAutomationTokens: () =>
    request<{ tokens: AutomationTokenResponse[] }>('GET', '/automation/tokens'),

  /**
   * Mint a token. The `token` field of the answer is the only time
   * the secret exists outside the automation that will hold it: the
   * node stores an HMAC of it and nothing else, so it can never be
   * fetched again. Show it once, then drop it.
   */
  createAutomationToken: (body: CreateAutomationTokenRequest) =>
    request<MintedAutomationTokenResponse>('POST', '/automation/tokens', body),

  /**
   * Revoke a token. Revocation, not deletion: the row stays with
   * `revoked_at` stamped so the audit trail survives, which is why
   * this returns the token rather than a bare confirmation.
   */
  revokeAutomationToken: (publicId: string) =>
    request<AutomationTokenResponse>('DELETE', `/automation/tokens/${encodeURIComponent(publicId)}`),

  // Route protection records (backlog #93). Operator on both verbs; the
  // server's `required_role` is the enforcement.
  listRouteProtectionRecords: () =>
    request<{ records: RouteProtectionRecord[] }>('GET', '/automation/route-protection-records'),

  /**
   * Clear one record. Afterwards an automation token's route may serve
   * the record's names weaker than the deleted route did. Answers the
   * record as it was.
   */
  clearRouteProtectionRecord: (id: string) =>
    request<RouteProtectionRecord>(
      'DELETE',
      `/automation/route-protection-records/${encodeURIComponent(id)}`,
    ),
};

/**
 * One control a route protection record holds: the fields its rule
 * weighs and the safe direction, never a value. The server renders both
 * from `ROUTE_PROTECTIONS`; nothing here lists a control.
 */
export interface RecordedControl {
  fields: string[];
  rule: string;
}

/**
 * What a route an automation token deleted served, and which controls
 * it carried. The automation plane holds every later route write on
 * these names to them until an operator clears the record.
 */
export interface RouteProtectionRecord {
  id: string;
  /** The id the deleted route had. */
  route_id: string;
  hostname: string;
  hostname_aliases: string[];
  path_prefix: string;
  /** The token that deleted the route, as its audit row names it. */
  deleted_by: string;
  deleted_at: string;
  /** Empty when `readable` is false. */
  controls: RecordedControl[];
  /**
   * An unreadable record refuses every token route create or update,
   * and every environment write, until it is cleared.
   */
  readable: boolean;
}

/**
 * The closed scope enum an automation token carries (Story 10.3, widened
 * by the read tier of the management MCP server).
 *
 * Owned by `AutomationScope` in Rust. This union is not the guard: the
 * guard is that `automation-scopes.generated.ts` is typed as an array of
 * this union AND diffed against the Rust enum by
 * `lorica-api/tests/automation_scope_fixture.rs`, so a scope missing
 * here makes that file fail `npm run check` and a scope missing there
 * fails `cargo test`.
 */
export type AutomationScope =
  | 'environments:write'
  | 'environments:read'
  | 'routes:read'
  | 'certificates:read'
  | 'logs:read'
  | 'waf:read'
  | 'sla:read'
  | 'cluster:read'
  | 'backends:read'
  | 'streams:read'
  | 'routes:write'
  | 'backends:write'
  | 'certificates:write'
  | 'settings:write';

/**
 * One automation token as the API renders it. There is no field for
 * the secret and none for its HMAC, by design on the server side.
 */
export interface AutomationTokenResponse {
  public_id: string;
  name: string;
  scopes: AutomationScope[];
  allowed_hostnames: string[];
  allowed_backend_cidrs: string[];
  max_ttl_seconds: number;
  created_by: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

/**
 * Body of `POST /api/v1/automation/tokens`. The two grants are sent when
 * a scope in `GRANT_BOUNDED_SCOPES` is, and omitted otherwise: the node
 * requires them in the first case and refuses them in the second.
 */
export interface CreateAutomationTokenRequest {
  name: string;
  scopes: AutomationScope[];
  allowed_hostnames?: string[];
  allowed_backend_cidrs?: string[];
  max_ttl_seconds?: number;
  /** Mutually exclusive with `expires_at`, which the UI does not send. */
  lifetime_days?: number;
}

/** The mint answer: the stored row plus the one-time secret. */
export interface MintedAutomationTokenResponse extends AutomationTokenResponse {
  /** The full `<public_id>.<secret>` string. Never returned again. */
  token: string;
}

export interface WafEvent {
  rule_id: number;
  description: string;
  category: string;
  severity: number;
  matched_field: string;
  matched_value: string;
  timestamp: string;
  client_ip: string;
  route_hostname: string;
  action: string;
}

export interface WafEventsResponse {
  events: WafEvent[];
  total: number;
  rule_count: number;
}

export interface WafCategoryCount {
  category: string;
  count: number;
}

export interface WafStatsResponse {
  /** Events held: the retained table, or the in-memory ring without a log store. */
  total_events: number;
  total_24h: number;
  total_1h: number;
  rule_count: number;
  /** Over the events `total_events` counts. */
  by_category: WafCategoryCount[];
  /** Over the last hour, the window `total_1h` counts. */
  by_category_1h: WafCategoryCount[];
  /** Where the events `total_events` counts are held. */
  stored_in: WafEventStorage;
}

/** What was counted over one window of `GET /security/summary`. */
export interface SecurityWindowCounts {
  /** How much of the window the counts cover; less while the process is younger than it. */
  covered_seconds: number;
  bot_challenges_shown: number;
  /** An answer that verified, or a cookie-mode page that issued its verdict. */
  bot_challenges_solved: number;
  bot_challenges_failed: number;
  ai_crawlers_denied: number;
  /** Refused or not as the route's spoofed fallback says. */
  ai_crawlers_spoofed: number;
  geoip_blocked_requests: number;
  geoip_refused_stream_connections: number;
}

/** How old a loaded `.mmdb` database is. */
export interface GeoDatabaseFreshness {
  /** When this process loaded it (RFC 3339). */
  loaded_at: string;
  /** When its publisher built it (RFC 3339), null when its metadata holds no valid time. */
  built_at: string | null;
  node_count: number;
}

/** `GET /security/summary`: this node's security activity. */
export interface SecuritySummary {
  last_hour: SecurityWindowCounts;
  last_24h: SecurityWindowCounts;
  flood_defence: {
    /** 0 is off. */
    threshold_rps: number;
    /** Null when the defence is off. */
    proxy_rps: number | null;
    /** Null when the rate is unknown. */
    active: boolean | null;
  };
  /** Null when no database is loaded. */
  geoip_database: GeoDatabaseFreshness | null;
  asn_database: GeoDatabaseFreshness | null;
}

/**
 * `log_store`: the retained table, bounded by `waf_event_retention`.
 * `memory`: no log store is open; the in-memory ring of the most recent
 * events since the process started. `none`: nothing is wired.
 */
export type WafEventStorage = 'log_store' | 'memory' | 'none';

export interface WafRuleSummary {
  id: number;
  description: string;
  category: string;
  severity: number;
  enabled: boolean;
}

export interface WafRulesResponse {
  rules: WafRuleSummary[];
  total: number;
  enabled: number;
  /** Every category a WAF event can carry, by its wire name. */
  categories: string[];
}

export interface CustomWafRulesResponse {
  rules: CustomWafRule[];
  total: number;
  /** The categories a custom rule can take. */
  categories: string[];
}

export interface BlocklistToggleResult {
  enabled: boolean;
  ip_count: number;
  /** Why the list could not be fetched when it was turned on. */
  load_error?: string;
  /** The class of that failure, as `BlocklistLoadError.class`. */
  load_error_class?: string;
  /** How many sources failed, when it was turned on. */
  failed_sources?: number;
}

/** Body of `POST /api/v1/cluster/bans`. */
export interface FleetBanRequest {
  client_ip: string;
  duration_s: number;
}

/** Which nodes took a fleet-wide ban. */
export interface FleetBanResult {
  applied: string[];
  unreachable: string[];
}

export interface CustomWafRule {
  id: number;
  description: string;
  category: string;
  severity: number;
  pattern: string;
}

export interface CreateCustomRuleRequest {
  id: number;
  description: string;
  category: string;
  pattern: string;
  severity?: number;
}

export interface AcmeProvisionRequest {
  domain: string;
  staging?: boolean;
  contact_email?: string;
}

export interface AcmeDnsProvisionRequest {
  domain: string;
  staging?: boolean;
  contact_email?: string;
  dns?: {
    provider: string;
    zone_id: string;
    api_token: string;
    api_secret?: string;
    ovh_endpoint?: string;
    ovh_consumer_key?: string;
  };
  dns_provider_id?: string;
}

export interface AcmeProvisionResponse {
  status: string;
  domain: string;
  staging: boolean;
  message: string;
}

export interface AcmeDnsManualRequest {
  domain: string;
  staging?: boolean;
  contact_email?: string;
  /** A manual DNS-01 certificate to renew in place. */
  certificate_id?: string;
}

export interface AcmeDnsManualConfirmRequest {
  domain: string;
  dns_server?: string;
}

export interface AcmeDnsCheckResponse {
  all_found: boolean;
  records: { domain: string; record_name: string; expected_value: string; found: boolean }[];
}

/** A manual DNS-01 order waiting for its TXT records, soonest to expire first. */
export interface PendingDnsChallenge {
  /** The primary domain, the key the check and confirm steps take. */
  domain: string;
  domains: string[];
  /** The TXT record names to publish, one per name of the order. */
  record_names: string[];
  staging: boolean;
  /** The certificate the order renews in place; `null` for a new one. */
  certificate_id: string | null;
  created_at: string;
  /** When the confirm step starts refusing the order. */
  expires_at: string;
}

export interface DnsManualTxtRecord {
  domain: string;
  name: string;
  value: string;
}

export interface AcmeDnsManualResponse {
  status: string;
  domain: string;
  /** Backwards-compatible: first TXT record name. */
  txt_record_name: string;
  /** Backwards-compatible: first TXT record value. */
  txt_record_value: string;
  /** All TXT records to create (for multi-domain / wildcard). */
  txt_records: DnsManualTxtRecord[];
  message: string;
}

/**
 * Why a blocklist fetch failed. Nothing the source answered ever reaches
 * the dashboard: `class` is a short name from the server's closed
 * vocabulary (`BlocklistFetchError::CLASSES`), shown as is.
 */
export interface BlocklistLoadError {
  class: string;
  /** A sentence of the server's, never text the source answered. */
  message: string;
}

/** One source of the IP blocklist, with a count, an age and a failure of its own. */
export interface BlocklistSourceStatus {
  /** `null` for a Viewer, unless it is the built-in feed. */
  url: string | null;
  /** Fetched over plaintext `http`. */
  plaintext: boolean;
  /** How many addresses it brings; another source may list some of them too. */
  ip_count: number;
  excluded_count: number;
  /** When it last answered with a list (RFC 3339), null before the first time. */
  last_refreshed_at: string | null;
  /** Why its last fetch failed; what it brought before stays enforced. */
  last_error: BlocklistLoadError | null;
}

/**
 * The IP blocklist this node enforces. Under `--workers` the supervisor
 * fetches the list and hands every worker a copy, so the counts describe
 * every process of the node.
 */
export interface BlocklistStatus {
  enabled: boolean;
  ip_count: number;
  /**
   * How many addresses the source listed that this node never blocks
   * (loopback, unspecified, link-local, the trusted proxies and PROXY
   * protocol peers), left out of the list.
   */
  excluded_count: number;
  /**
   * The URL the list is fetched from: the stored one or the default.
   * `null` for a Viewer when a source is configured: the server shows
   * it to the roles that act on the blocklist only.
   */
  source: string | null;
  /** One source at least is fetched over plaintext `http`. */
  source_plaintext: boolean;
  /** Every source, in the order they are fetched; `source` is the first. */
  sources: BlocklistSourceStatus[];
  /** The built-in feed, fetched when no source is stored. */
  default_source: string;
  /** Seconds between two fetches, as the refresh runs it: the stored interval held to its bounds. */
  refresh_interval_s: number;
  /** Why the first failing source failed, null when every one loaded. */
  last_error: BlocklistLoadError | null;
  /** When the oldest source loaded was last loaded (RFC 3339), null before the first load; a failed refresh leaves it unchanged. */
  last_refreshed_at: string | null;
}

export interface WorkerStatus {
  worker_id: number;
  pid: number;
  last_heartbeat_ms: number;
  last_heartbeat_ago_s: number;
  healthy: boolean;
}

// --- Stream plane (Story 12.2) ---

export type StreamProtocol = (typeof STREAM_PROTOCOLS)[number];

/**
 * A stream's bind state on one node. `unknown` is the control plane's
 * answer for a node whose state it cannot vouch for: the node drifts
 * from its configuration, or its report was cut.
 */
export type StreamBindStateKind = (typeof STREAM_BIND_STATE_KINDS)[number];

/** Why a bind failed (`StreamBindFailureKind` in `openapi.yaml`). */
export type StreamBindFailureKind = (typeof STREAM_BIND_FAILURE_KINDS)[number];

/** One stream's share of a node's fd budget. */
export interface StreamBudgetShare {
  id: string;
  name: string;
  protocol: StreamProtocol;
  /** One per port. */
  listen_sockets: number;
  /**
   * The connection cap of a TCP stream or the session ceiling of a UDP
   * one. `null` only for a UDP stream stored without its settings, which
   * validation never stores: both engines declare a ceiling. Not a
   * ceiling of 0; such a stream counts only its listening sockets.
   */
  ceiling: number | null;
  /** Fds each connection or session holds; `null` as `ceiling`. */
  fds_per_unit: number | null;
  /** `listen_sockets + ceiling x fds_per_unit`, what the stream costs one worker. */
  fds_committed: number;
  bind_state: StreamBindStateKind;
}

/** One node's stream fd budget, `GET /api/v1/streams/budget`. */
export interface NodeStreamBudget {
  /** `null` for a node with no roster row: standalone, or the control plane itself. */
  node_id: string | null;
  node_name: string | null;
  reported_at: string;
  /** The process's soft `RLIMIT_NOFILE`; 0 when it could not be read. */
  fd_limit: number;
  base_reserve: number;
  http_reserve: number;
  stream_budget: number;
  worker_count: number;
  listen_socket_cap: number;
  listen_sockets_used: number;
  worker_fds_committed: number;
  supervisor_fds_committed: number;
  worker_drain_timeout_s: number;
  /**
   * The UDP source ports one source address can use (Story 12.5 D-e);
   * `null` when the node could not read its range or has not reported
   * it, which leaves its writes checked on fds alone.
   */
  usable_source_ports: number | null;
  /** The UDP sessions the node can hold across its UDP streams. */
  session_ceiling: number;
  /** The limit that set `session_ceiling`, `fd_budget` on a tie. */
  session_ceiling_bound_by: (typeof STREAM_CEILING_BOUNDS)[number];
  /** The UDP streams' shares added up, each its `udp.max_sessions`. */
  udp_sessions_committed: number;
  /** Committed sessions past the ceiling or a pool's ports: writes that raise the demand are refused. */
  over_ceiling: boolean;
  source_pools: StreamSourcePool[];
  streams: StreamBudgetShare[];
}

/** The UDP sessions leaving from one source address, or `default` for streams without one. */
export interface StreamSourcePool {
  pool: string;
  committed: number;
  /** `usable_source_ports`, `null` as there. */
  usable: number | null;
}

export interface StreamBudgetView {
  nodes: NodeStreamBudget[];
}

/** A stream a node binds once active (the enrollment preview's `stream_ports`). */
export interface StreamPortsEntry {
  id: string;
  name: string;
  protocol: StreamProtocol;
  listen_address: string;
  port_first: number;
  port_last: number;
}

/** One binding a node holds that is not bound. The `failed` fields are absent otherwise. */
export interface NodeStreamBinding {
  stream_id: string;
  /**
   * The stream's name in this control plane's configuration; `null` for
   * a stream it no longer holds, which a node may still report.
   */
  stream_name: string | null;
  state: Exclude<StreamBindStateKind, 'bound'>;
  kind?: StreamBindFailureKind;
  os_error?: string;
  port?: number;
  since?: string;
}

/**
 * A node's stream plane as its heartbeat last reported it, on the
 * cluster node view. A stream of the node's `stream_ports` absent from
 * `bindings` is bound. `fd_limit` and `worker_count` are withheld from
 * Viewers.
 */
export interface NodeStreamPlane {
  bound_count: number;
  listen_sockets_used: number;
  bindings: NodeStreamBinding[];
  truncated: boolean;
  fd_limit?: number;
  worker_count?: number;
}

// --- SLA ---

export interface SlaSummary {
  route_id: string;
  window: string;
  total_requests: number;
  successful_requests: number;
  sla_pct: number;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  target_pct: number;
  meets_target: boolean;
}

export interface SlaBucket {
  id: number;
  route_id: string;
  bucket_start: string;
  request_count: number;
  success_count: number;
  error_count: number;
  latency_sum_ms: number;
  latency_min_ms: number;
  latency_max_ms: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_p99_ms: number;
  source: string;
  cfg_max_latency_ms: number;
  cfg_status_min: number;
  cfg_status_max: number;
  cfg_target_pct: number;
}

export interface SlaConfigResponse {
  route_id: string;
  target_pct: number;
  max_latency_ms: number;
  success_status_min: number;
  success_status_max: number;
  created_at: string;
  updated_at: string;
}

export interface UpdateSlaConfigRequest {
  target_pct?: number;
  max_latency_ms?: number;
  success_status_min?: number;
  success_status_max?: number;
}

/**
 * One stream's passive SLA over one window (Story 12.9). A stream judges
 * connections, not bytes; a UDP stream has no connect, so its latency
 * fields are `null`, as are a TCP stream's while nothing connected.
 */
export interface StreamSlaSummary {
  stream_id: string;
  window: string;
  judged_count: number;
  success_count: number;
  failure_count: number;
  /** Percent of the judged connections that succeeded; 0 when none was judged. */
  sla_pct: number;
  avg_connect_latency_ms: number | null;
  p50_connect_latency_ms: number | null;
  p95_connect_latency_ms: number | null;
  p99_connect_latency_ms: number | null;
  target_pct: number;
  meets_target: boolean;
}

/** One stream's judged connections over one minute. */
export interface StreamSlaBucket {
  id: number | null;
  stream_id: string;
  bucket_start: string;
  source: string;
  judged_count: number;
  success_count: number;
  failure_count: number;
  /** The judged connections that connected: the sample count behind the latencies. */
  connected_count: number;
  connect_latency_sum_ms: number | null;
  connect_latency_min_ms: number | null;
  connect_latency_max_ms: number | null;
  connect_latency_p50_ms: number | null;
  connect_latency_p95_ms: number | null;
  connect_latency_p99_ms: number | null;
  cfg_target_pct: number;
  cfg_max_connect_latency_ms: number;
}

/** A stream's SLA target, the shipped default until one is written. */
export interface StreamSlaConfig {
  stream_id: string;
  target_pct: number;
  /** A TCP connection connecting slower than this is a failure; UDP never reads it. */
  max_connect_latency_ms: number;
  created_at: string;
  updated_at: string;
}

/** `PUT /api/v1/sla/streams/{id}/config`: only the fields sent change. */
export interface UpdateStreamSlaConfigRequest {
  target_pct?: number;
  max_connect_latency_ms?: number;
}

// --- Streams (Stories 12.1 to 12.6, 12.10) ---

/** The PROXY protocol header a stream sends its backends after connect. */
export type StreamProxyProtocol = (typeof STREAM_PROXY_PROTOCOLS)[number];

/** A balancing algorithm, routes and streams alike, read from the list Rust renders. */
export type StreamLoadBalancing = (typeof LOAD_BALANCING_VALUES)[number];

/** What a TCP stream reads before choosing a backend and how it treats TLS (Stories 12.4, 12.15). */
export type StreamTlsMode = (typeof STREAM_TLS_MODES)[number];

/** The kind of a rule's matcher, read from the list Rust renders. */
export type StreamMatcherKind = (typeof STREAM_MATCHER_KINDS)[number];

/** A country allow or deny list, as on a route. */
export interface StreamGeoIp {
  mode: GeoIpMode;
  countries: string[];
}

/** A ClientHello naming one of `server_names`. */
export interface StreamTlsMatcher {
  kind: 'tls';
  server_names: string[];
  alpn?: string[];
}

/** A ClientHello naming no server, which `no_sni_acknowledged` or a source allowlist admits. */
export interface StreamNoSniMatcher {
  kind: 'no_sni';
  alpn?: string[];
}

/**
 * A client whose first bytes open the protocol `kind` names, on a
 * `detect` stream (Story 12.15): every kind that carries no field.
 */
export interface StreamProtocolMatcher {
  kind: Exclude<StreamMatcherKind, 'tls' | 'no_sni' | 'silent_client'>;
}

/** A client that sends nothing for `after_ms`, which `silent_client_acknowledged` or a source allowlist admits. */
export interface StreamSilentClientMatcher {
  kind: 'silent_client';
  /** Absent on a write for the server default. */
  after_ms?: number;
}

export type StreamMatcher = StreamTlsMatcher | StreamNoSniMatcher | StreamProtocolMatcher | StreamSilentClientMatcher;

/** One rule of a stream that reads before choosing, and the backends serving it. */
export interface StreamMatchRule {
  name: string;
  matcher: StreamMatcher;
  backend_ids?: string[];
  backup_backend_ids?: string[];
  backend_max_active?: Record<string, number>;
}

export interface StreamClientAuth {
  ca_cert_pem: string;
  required?: boolean;
  allowed_organizations?: string[];
}

/** What a terminating stream presents and verifies. */
export interface StreamTlsTerminate {
  certificate_ids: string[];
  client_auth?: StreamClientAuth | null;
}

export type StreamUpstreamServerName =
  | { mode: 'backend_address' }
  | { mode: 'client' }
  | { mode: 'fixed'; name: string };

/** TLS from Lorica to the stream's backends. */
export interface StreamUpstreamTls {
  server_name?: StreamUpstreamServerName;
  ca_cert_pem?: string | null;
  skip_verify?: boolean;
  client_certificate_id?: string | null;
  alpn?: string[];
}

/** The settings of a UDP stream (Story 12.5), every cap per node. */
export interface StreamUdpSettings {
  max_sessions: number;
  source_session_cap: number | null;
  requests_per_session: number | null;
  responses_per_request: number;
  response_bytes_ratio: number;
  unbounded_responses: boolean;
  source_datagram_rate: number;
  source_byte_rate: number;
  max_datagram_bytes: number;
}

/** The `udp` object of a write: an absent setting keeps the value it is written over. */
export type StreamUdpSettingsInput = Partial<StreamUdpSettings>;

/** A stream as the API stores it (`StreamResponse`). */
export interface StreamResponse {
  id: string;
  name: string;
  group_name: string;
  protocol: StreamProtocol;
  enabled: boolean;
  listen_address: string;
  port_first: number;
  port_last: number;
  node_selector: string[];
  load_balancing: StreamLoadBalancing;
  connect_timeout_ms: number;
  idle_timeout_s: number;
  total_timeout_s: number | null;
  max_connect_attempts: number;
  backend_keepalive: boolean;
  backend_keepalive_idle_s: number;
  close_on_backend_down: boolean;
  proxy_protocol_send: StreamProxyProtocol;
  proxy_protocol_accept: boolean;
  proxy_protocol_trusted_cidrs: string[];
  source_addresses: string[];
  /** Backend connections leave from the client's address (Story 12.13); TCP only, exclusive with `source_addresses`. */
  transparent: boolean;
  allow_local_backend: boolean;
  upload_rate_bps: number | null;
  download_rate_bps: number | null;
  max_connections: number;
  source_max_connections: number | null;
  max_pending_connections: number;
  source_allow_cidrs: string[];
  source_deny_cidrs: string[];
  geoip: StreamGeoIp | null;
  source_open_rate: number | null;
  open_rate: number | null;
  /** `null` on a TCP stream. */
  udp: StreamUdpSettings | null;
  tls_mode: StreamTlsMode;
  match_rules: StreamMatchRule[];
  no_sni_acknowledged: boolean;
  /** A `silent_client` rule admits clients that send nothing; needed without a source allowlist. */
  silent_client_acknowledged: boolean;
  clienthello_timeout_ms: number | null;
  tls_terminate: StreamTlsTerminate | null;
  upstream_tls: StreamUpstreamTls | null;
  /**
   * Whether a hot upgrade hands the stream's connections or sessions to
   * the new generation (Story 12.16), beside the node-wide
   * `stream_transfer_on_upgrade`; no effect on a stream that `drains_on_upgrade`.
   */
  transfer_on_upgrade: boolean;
  /** Read-only: the stream terminates or originates TLS, so a hot upgrade drains it whatever the transfer settings say. */
  drains_on_upgrade: boolean;
  /** Empty on a stream whose `tls_mode` is not `none`, whose backends are listed per rule. */
  backend_ids: string[];
  backup_backend_ids: string[];
  backend_max_active: Record<string, number>;
  created_at: string;
  updated_at: string;
}

/** A stream as the reads answer it, with this node's bind state of it. */
export interface StreamReadResponse extends StreamResponse {
  bind: StreamBindState | null;
}

/** A stream as a create or an update answers it. */
export interface StreamWriteResponse extends StreamResponse {
  warnings?: string[];
}

/**
 * The settable fields of a stream: every one optional in an update,
 * and `name`, `protocol`, `listen_address` and `port_first` required in
 * a create. A field left out keeps its stored value, or the server
 * default on a create.
 */
export type StreamWritableFields = Omit<
  StreamResponse,
  'id' | 'drains_on_upgrade' | 'created_at' | 'updated_at' | 'udp'
> & { udp: StreamUdpSettingsInput | null };

export type UpdateStreamRequest = Partial<StreamWritableFields>;

export type CreateStreamRequest = UpdateStreamRequest &
  Pick<StreamWritableFields, 'name' | 'protocol' | 'listen_address' | 'port_first'>;

// --- Stream status (Story 12.10) ---

/** A stream's bind state on the answering node (`StreamBindState`). */
export interface StreamBindState {
  state: Exclude<StreamBindStateKind, 'unknown'>;
  /** `bound` only. */
  workers_serving?: number;
  workers?: number;
  /** `failed` only, as the four below. */
  kind?: StreamBindFailureKind;
  os_error?: string;
  port?: number;
  since?: string;
}

/** One node's bind state of a stream, on a control plane. */
export interface StreamNodeState {
  node_id: string;
  node_name: string;
  state: StreamBindStateKind;
  kind?: StreamBindFailureKind;
  os_error?: string;
  port?: number;
  since?: string;
}

/** A count under one reason word of the metric family its field names. */
export interface StreamReasonCount {
  reason: string;
  count: number;
}

/** One stream's counters on the answering node, as its `/metrics` renders them. */
export interface StreamLiveCounters {
  /** The answering node's name on a follower; `null` standalone and on a control plane. */
  node_name: string | null;
  active: number;
  pending: number;
  accepted_total: number;
  bytes_upload_total: number;
  bytes_download_total: number;
  /** Non-zero reasons only. */
  refused: StreamReasonCount[];
  ended: StreamReasonCount[];
  datagrams_dropped: StreamReasonCount[];
}

/** One entry of `GET /api/v1/streams/status`. */
export interface StreamStatus {
  id: string;
  name: string;
  protocol: StreamProtocol;
  /** This node's state; `null` when this node does not bind the stream. */
  bind: StreamBindState | null;
  /** On a control plane, every active node binding the stream; `null` elsewhere. */
  nodes: StreamNodeState[] | null;
  /** `null` while nothing has counted the stream on this node. */
  counters: StreamLiveCounters | null;
}

// --- Probes ---

export interface ProbeConfigResponse {
  id: string;
  route_id: string;
  method: string;
  path: string;
  expected_status: number;
  interval_s: number;
  timeout_ms: number;
  enabled: boolean;
  /**
   * Whether this node's probe scheduler runs it: enabled, and within the
   * `max_active_probes` setting.
   */
  running: boolean;
  /**
   * The newest run on this node, `null` before the first. Present on the
   * list reads only; a create or an update answers without it.
   */
  last_result?: ProbeLastResult | null;
  created_at: string;
  updated_at: string;
}

/** A probe's newest run, as the probe list carries it. */
export interface ProbeLastResult {
  executed_at: string;
  /** Whether the status matched `expected_status`. */
  success: boolean;
  /** 0 when no answer came. */
  status_code: number;
  latency_ms: number;
  /** Why no answer came, when none did. */
  error: string | null;
}

export interface CreateProbeRequest {
  route_id: string;
  method?: string;
  path?: string;
  expected_status?: number;
  interval_s?: number;
  timeout_ms?: number;
}

export interface UpdateProbeRequest {
  method?: string;
  path?: string;
  expected_status?: number;
  interval_s?: number;
  timeout_ms?: number;
  enabled?: boolean;
}

export interface ProbeResultResponse {
  id: number;
  probe_id: string;
  route_id: string;
  status_code: number;
  latency_ms: number;
  success: boolean;
  error: string | null;
  executed_at: string;
}

// --- Load Testing ---

export interface LoadTestConfigResponse {
  id: string;
  name: string;
  target_url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  concurrency: number;
  requests_per_second: number;
  duration_s: number;
  error_threshold_pct: number;
  schedule_cron: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateLoadTestRequest {
  name: string;
  target_url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  concurrency?: number;
  requests_per_second?: number;
  duration_s?: number;
  error_threshold_pct?: number;
  schedule_cron?: string;
}

export interface UpdateLoadTestRequest {
  name?: string;
  target_url?: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  concurrency?: number;
  requests_per_second?: number;
  duration_s?: number;
  error_threshold_pct?: number;
  /** A 5-field cron in UTC; the empty string clears it (manual runs only). */
  schedule_cron?: string;
  enabled?: boolean;
}

export interface LoadTestResultResponse {
  id: string;
  config_id: string;
  started_at: string;
  finished_at: string;
  total_requests: number;
  successful_requests: number;
  failed_requests: number;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  min_latency_ms: number;
  max_latency_ms: number;
  throughput_rps: number;
  aborted: boolean;
  abort_reason: string | null;
}

/**
 * The run holding the engine. `active` stays true until the run's result
 * is stored, an aborted run included: `aborted` and `abort_reason` say
 * why it stops.
 */
export interface LoadTestProgress {
  config_id: string;
  config_name: string;
  total_requests: number;
  successful_requests: number;
  failed_requests: number;
  current_rps: number;
  avg_latency_ms: number;
  error_rate_pct: number;
  elapsed_s: number;
  active: boolean;
  aborted: boolean;
  abort_reason: string | null;
}

export interface LoadTestComparison {
  current: LoadTestResultResponse;
  previous: LoadTestResultResponse | null;
  latency_delta_pct: number | null;
  throughput_delta_pct: number | null;
}

// --- Backend Management ---

export interface CreateBackendRequest {
  address: string;
  name?: string;
  group_name?: string;
  weight?: number;
  health_check_enabled?: boolean;
  health_check_interval_s?: number;
  health_check?: HealthCheck;
  /** The port every probe targets instead of the traffic port; absent probes the traffic port. */
  health_check_port?: number;
  /** @deprecated since 1.11.0: send `health_check`. Sent beside it, it must be the same path. */
  health_check_path?: string;
  tls_upstream?: boolean;
  tls_skip_verify?: boolean;
  tls_sni?: string;
  h2_upstream?: boolean;
}

export interface UpdateBackendRequest {
  address?: string;
  name?: string;
  group_name?: string;
  weight?: number;
  health_check_enabled?: boolean;
  health_check_interval_s?: number;
  health_check?: HealthCheck;
  /** Absent keeps the stored check port, `null` clears it back to the traffic port. */
  health_check_port?: number | null;
  /** @deprecated since 1.11.0: send `health_check`. Sent beside it, it must be the same path. */
  health_check_path?: string;
  tls_upstream?: boolean;
  tls_skip_verify?: boolean;
  tls_sni?: string;
  h2_upstream?: boolean;
}

// ---- Traffic history ----

/** What security refused, by the feature that refused. */
export interface TrafficBlocked {
  total: number;
  waf: number;
  rate_limit: number;
  banned_ip: number;
  /** The IP blocklist, or a route's allow and deny lists. */
  ip_list: number;
  country: number;
  ai_crawler: number;
  slow_request: number;
}

/** Latency read from added histograms: the percentiles are estimates. */
export interface TrafficLatency {
  count: number;
  average_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
}

/** The counts every object of the traffic history carries. */
export interface TrafficCounts {
  requests: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  status_500: number;
  status_502: number;
  status_503: number;
  status_504: number;
  blocked: TrafficBlocked;
  bytes_sent: number;
  cache_lookups: number;
  cache_hits: number;
  sla_judged: number;
  sla_met: number;
  /** `null` when nothing was timed. */
  latency: TrafficLatency | null;
}

/** `[start, end)`, in Unix seconds. */
export interface TrafficInterval extends TrafficCounts {
  start: number;
  end: number;
  /** By the node that recorded the most of it; 0 is a gap, not a quiet interval. */
  recorded_minutes: number;
  /** How many of the chosen nodes recorded any of it. */
  nodes: number;
}

export interface TrafficRoute extends TrafficCounts {
  route_id: string;
}

export interface TrafficNode extends TrafficCounts {
  /** `TRAFFIC_LOCAL_NODE` for the node that answers. */
  node_id: string;
  name: string | null;
  /** The node left the cluster and had recorded part of the range. */
  removed: boolean;
  /** Unix seconds; `null` for a node that never recorded. */
  recorded_from: number | null;
  recorded_until: number | null;
}

/** `GET /api/v1/traffic/history`. */
export interface TrafficHistory {
  /** False when the node could not open its history database: every list is then empty. */
  available: boolean;
  recording_since: number | null;
  span_seconds: number;
  intervals: TrafficInterval[];
  total: TrafficCounts;
  /** Honours the node of the query, not its route. */
  routes: TrafficRoute[];
  /** Honours the route of the query, not its node. */
  nodes: TrafficNode[];
  /** The last whole minutes the chosen nodes had time to report; `null` before any was recorded. */
  recent: (TrafficCounts & { start: number; end: number }) | null;
  pace: { requests: number; requests_yesterday: number | null } | null;
}

export interface TrafficHistoryQuery {
  /** Unix seconds, ascending, on whole minutes. */
  edges: readonly number[];
  /** Where the totals stop, inside the edges. */
  until?: number;
  route?: string;
  /** Absent for every node. */
  node?: string;
}

/** The node id the history gives to the node that answers. */
export const TRAFFIC_LOCAL_NODE = 'local';

/** The route id the history files the requests that matched no route under. */
export const TRAFFIC_NO_ROUTE = '_unknown';

/** The query string of a traffic history read; an absent filter is not sent. */
export function trafficHistoryQuery(params: TrafficHistoryQuery): string {
  const query = new URLSearchParams({ edges: params.edges.join(',') });
  if (params.until !== undefined) query.set('until', String(params.until));
  if (params.route) query.set('route', params.route);
  if (params.node) query.set('node', params.node);
  return `?${query}`;
}

export interface CacheStatsResponse {
  hits: number;
  misses: number;
  total: number;
  hit_rate: number;
}

export type BanReason = 'rate_limit' | 'waf_flood' | 'waf_critical_rule' | 'manual';

export interface BanEntry {
  ip: string;
  banned_seconds_ago: number;
  remaining_seconds: number;
  reason: BanReason;
}

export interface BanListResponse {
  bans: BanEntry[];
  total: number;
}

// ---- Traffic capture (Stories 10.1 and 10.2) ----

/**
 * One `emit.status` entry. The three classes are bare strings, an
 * exact code is `{ exact: 503 }`, mirroring the server's enum.
 */
export type CaptureStatusMatch =
  | 'client_error'
  | 'server_error'
  | 'client_aborted'
  | { exact: number };

export interface CaptureHeaderMatch {
  name: string;
  match_type: 'exact' | 'prefix' | 'regex';
  value: string;
}

/** Request-side predicates: which requests the rule considers. */
export interface CaptureMatch {
  source_cidrs: string[];
  methods: string[];
  path_prefix: string | null;
  path_regex: string | null;
  headers: CaptureHeaderMatch[];
}

/** Response-side predicates: which considered requests are written out. */
export interface CaptureEmit {
  always: boolean;
  status: CaptureStatusMatch[];
  min_latency_ms: number | null;
  upstream_error: boolean;
}

export interface CaptureScope {
  request_body: boolean;
  response_body: boolean;
  request_body_max_bytes: number;
  response_body_max_bytes: number;
}

export interface CaptureLimits {
  max_captures: number;
  rate_per_minute: number;
  ttl_seconds: number;
}

export interface CaptureOutput {
  dir: string | null;
  max_dir_bytes: number | null;
}

export interface CaptureRedaction {
  headers: string[];
  query: string[];
}

export interface CaptureRuleResponse {
  id: string;
  name: string;
  route_id: string;
  enabled: boolean;
  match: CaptureMatch;
  emit: CaptureEmit;
  capture: CaptureScope;
  limits: CaptureLimits;
  output: CaptureOutput;
  redact: CaptureRedaction;
  created_by: string;
  created_at: string;
  /** Absolute UTC instant; the one bound every node in a fleet agrees on. */
  expires_at: string;
  captures_emitted: number;
  captures_dropped: number;
}

/**
 * Body of `POST /capture/rules` and `PUT /capture/rules/{id}`. The
 * server refuses unknown fields, which is what keeps `expires_at` and
 * the two counters server-owned.
 */
export interface CaptureRuleRequest {
  name: string;
  route_id: string;
  enabled?: boolean;
  match?: Partial<CaptureMatch>;
  emit?: Partial<CaptureEmit>;
  capture?: Partial<CaptureScope>;
  limits?: Partial<CaptureLimits>;
  output?: Partial<CaptureOutput>;
  redact?: Partial<CaptureRedaction>;
}

/** One direction of a listed capture record. */
export interface RecentCaptureHalf {
  headers: [string, string][];
  body: string | null;
  body_encoding: 'utf8' | 'base64' | null;
  body_bytes_total: number;
  truncated: boolean;
  body_skipped: 'streaming' | 'budget' | 'disabled' | null;
  /**
   * Whether the listing cut `body`. The cap is the node's, not this
   * client's, and is not on the wire; only the fact and the stored
   * length are. Absent when `body` is null.
   */
  body_elided?: boolean;
  /** Stored length of `body` before the cut; present only when elided. */
  body_elided_total?: number;
}

export interface RecentCaptureRequest extends RecentCaptureHalf {
  method: string;
  uri: string;
  version: string;
}

export interface RecentCaptureResponse extends RecentCaptureHalf {
  status: number;
}

/** One record as `GET /capture/recent` lists it. */
export interface RecentCapture {
  kind: 'capture';
  rule_id: string;
  rule_name: string;
  route_id: string;
  request_id: string;
  timestamp: string;
  client_ip: string;
  is_xff: boolean;
  backend: string;
  latency_ms: number;
  error: string | null;
  request: RecentCaptureRequest;
  response: RecentCaptureResponse;
}

export interface RecentCapturesResponse {
  captures: RecentCapture[];
  capacity: number;
}
