/**
 * The nginx `stream {}` directive map (Story 12.17): every directive,
 * `listen` parameter, upstream `server` parameter and `map` parameter the
 * stream importer knows, where nginx accepts it, and either the Lorica
 * fields it becomes or the diagnostic it yields.
 *
 * One table drives three surfaces: the importer (`nginx-stream-import.ts`)
 * maps or reports each statement by its entry, the wizard annotates each
 * line from it, and the "Directive by directive" table of
 * `docs/streams.md` is asserted against it. A statement with no entry is
 * reported as unknown, with its line; nothing is dropped silently.
 *
 * @module nginx-stream-map
 * @author Romain G.
 * @license Apache-2.0
 */

import {
  CIRCUIT_BREAKER_COOLDOWN_S,
  CIRCUIT_BREAKER_FAILURE_THRESHOLD,
  STREAM_DNS_MAX_INTERVAL_S,
  STREAM_DNS_MIN_INTERVAL_S,
} from './stream-vocabulary.generated';

/**
 * Where nginx accepts a statement: directly in `stream {}`, in a stream
 * `server` or `upstream` block, as a parameter of an upstream `server`
 * line or of a `listen` line, or as a parameter of a `map` block.
 */
export type NginxStreamContext = 'stream' | 'server' | 'upstream' | 'upstream_server' | 'listen' | 'map';

export interface NginxStreamDirectiveEntry {
  /** The directive or parameter name, as nginx spells it. */
  directive: string;
  contexts: readonly NginxStreamContext[];
  /**
   * The Lorica fields the statement becomes: a stream field
   * (`connect_timeout_ms`), a UDP setting (`udp.source_session_cap`), a
   * TLS sub-field (`upstream_tls.skip_verify`) or the backend's own
   * (`weight`). Empty when the statement is not mapped and yields the
   * diagnostic `note`.
   */
  lorica: readonly string[];
  /** For a mapped entry, what the preview annotates the line with; for an unmapped one, the diagnostic. */
  note: string;
  /** The level of the diagnostic an unmapped entry yields: `info` where nothing the operator relied on is lost. */
  level: 'info' | 'warning';
}

const SERVER: readonly NginxStreamContext[] = ['stream', 'server'];

function mapped(directive: string, contexts: readonly NginxStreamContext[], lorica: readonly string[], note: string): NginxStreamDirectiveEntry {
  return { directive, contexts, lorica, note, level: 'info' };
}

function reported(
  directive: string,
  contexts: readonly NginxStreamContext[],
  level: 'info' | 'warning',
  note: string,
): NginxStreamDirectiveEntry {
  return { directive, contexts, lorica: [], note, level };
}

const TLS_MANAGED = 'not imported: Lorica sets the protocol versions, ciphers, sessions and stapling of the TLS it terminates itself.';
const OUTBOUND_TLS = "not imported: TLS towards backends follows Lorica's one outbound TLS policy.";
const SOCKET_TUNING = 'not imported: Lorica sets its listening sockets itself.';
const LOGGING = 'not imported: the stream access log is always on, in its own format.';
const BREAKER = `not imported: Lorica's circuit breaker opens a (stream, backend) pair after ${CIRCUIT_BREAKER_FAILURE_THRESHOLD} failures in a row and lets one probe through ${CIRCUIT_BREAKER_COOLDOWN_S} seconds later, the same for every backend, not per server.`;
const RESOLVER = `not imported: a backend given as a host name is resolved by the system resolver, again at its record's TTL clamped between ${STREAM_DNS_MIN_INTERVAL_S} and ${STREAM_DNS_MAX_INTERVAL_S} seconds.`;
const REVOCATION =
  'not imported: Lorica reads no certificate revocation list; a stream that verifies certificates waits in the preview until that is acknowledged.';

/**
 * Every stream statement the importer knows, grouped as the docs table
 * groups them. `nginx-stream-map-docs.test.ts` holds the table to this
 * list both ways, so an entry added here needs its row there.
 */
export const NGINX_STREAM_DIRECTIVES: readonly NginxStreamDirectiveEntry[] = [
  // Listening
  mapped('listen', ['server'], ['listen_address', 'port_first', 'port_last'], 'one Lorica stream per listen line'),
  mapped('udp', ['listen'], ['protocol'], 'protocol: udp'),
  mapped('ssl', ['listen'], ['tls_mode', 'tls_terminate.certificate_ids'], 'tls_mode: terminate'),
  mapped('proxy_protocol', ['listen'], ['proxy_protocol_accept', 'proxy_protocol_trusted_cidrs'], 'proxy_protocol_accept, trusted peers from set_real_ip_from'),
  mapped('set_real_ip_from', SERVER, ['proxy_protocol_trusted_cidrs'], 'the trusted PROXY peers of a listen ... proxy_protocol'),
  reported('ipv6only', ['listen'], 'info', 'not imported: Lorica binds :: dual-stack.'),
  reported('default_server', ['listen'], 'info', 'not imported: a Lorica stream owns its address and ports; no server is chosen by name.'),
  ...['backlog', 'rcvbuf', 'sndbuf', 'bind', 'reuseport', 'fastopen', 'so_keepalive', 'deferred', 'setfib', 'accept_filter', 'multipath'].map((p) =>
    reported(p, ['listen'], 'info', SOCKET_TUNING),
  ),
  reported('proxy_protocol_timeout', SERVER, 'info', 'not imported: the PROXY header read has its own deadline in Lorica.'),

  // Upstreams and backends
  mapped('server', ['stream'], ['name'], 'one Lorica stream per listen line, named after what it proxies to'),
  mapped('server', ['upstream'], ['backend_ids'], 'a backend linked to the stream'),
  mapped('upstream', ['stream'], ['backend_ids', 'load_balancing'], "the streams' backends"),
  mapped('proxy_pass', ['server'], ['backend_ids', 'match_rules'], 'the stream backend links'),
  mapped('weight', ['upstream_server'], ['weight'], "the backend's weight"),
  mapped('backup', ['upstream_server'], ['backup_backend_ids'], 'a backup link'),
  mapped('max_conns', ['upstream_server'], ['backend_max_active'], 'the link cap (excess is refused, backend_cap)'),
  reported(
    'max_fails',
    ['upstream_server'],
    'warning',
    BREAKER,
  ),
  reported(
    'fail_timeout',
    ['upstream_server'],
    'warning',
    BREAKER,
  ),
  reported('down', ['upstream_server'], 'warning', 'not imported: a server marked down is left out; add it as a backend when it returns.'),
  reported('resolve', ['upstream_server'], 'info', RESOLVER),
  reported('service', ['upstream_server'], 'warning', 'not imported: Lorica does not read DNS SRV records; the server is left out.'),
  reported('slow_start', ['upstream_server'], 'warning', 'not imported: Lorica has no slow start.'),
  reported('zone', ['upstream'], 'info', 'not imported: Lorica shares backend state across its workers itself.'),
  reported('state', ['upstream'], 'warning', 'not imported: the servers of a state file are not read.'),
  reported('resolver', ['stream', 'server', 'upstream'], 'info', RESOLVER),
  reported('resolver_timeout', ['stream', 'server', 'upstream'], 'info', RESOLVER),
  reported(
    'health_check',
    ['server'],
    'warning',
    "not imported: give each backend its health_check (tcp_template, tcp_send_expect, udp_template or udp_send_expect) and health_check_port after import.",
  ),
  reported('health_check_timeout', SERVER, 'warning', "not imported: set on the backend's health_check after import."),
  reported('match', ['stream'], 'warning', "not imported: set on the backend's health_check after import."),

  // Balancing
  mapped('hash', ['upstream'], ['load_balancing'], 'consistent_hash (on the client address)'),
  mapped('least_conn', ['upstream'], ['load_balancing'], 'least_conn'),
  mapped('random', ['upstream'], ['load_balancing'], 'random, or p2c for random two'),
  mapped('least_time', ['upstream'], ['load_balancing'], 'peak_ewma (connect latency)'),

  // Connection
  mapped('proxy_connect_timeout', SERVER, ['connect_timeout_ms'], 'connect_timeout_ms'),
  mapped('proxy_timeout', SERVER, ['idle_timeout_s'], 'idle_timeout_s'),
  mapped('proxy_next_upstream', SERVER, ['max_connect_attempts'], 'max_connect_attempts'),
  mapped('proxy_next_upstream_tries', SERVER, ['max_connect_attempts'], 'max_connect_attempts'),
  reported('proxy_next_upstream_timeout', SERVER, 'warning', 'not imported: Lorica bounds retries by max_connect_attempts and connect_timeout_ms.'),
  mapped('proxy_socket_keepalive', SERVER, ['backend_keepalive'], 'backend_keepalive'),
  mapped('proxy_protocol', SERVER, ['proxy_protocol_send'], 'proxy_protocol_send: v1 for on, v2 for v2'),
  mapped('proxy_bind', SERVER, ['source_addresses', 'transparent'], 'source_addresses, or transparent'),
  reported('proxy_bind_dynamic', SERVER, 'info', 'not imported: Lorica binds the source address at each connection attempt.'),
  reported(
    'proxy_session_drop',
    SERVER,
    'warning',
    'not imported: set close_on_backend_down after import, which ends the connections of a backend its active check marks down.',
  ),
  ...['proxy_socket_rcvbuf', 'proxy_socket_sndbuf'].map((d) => reported(d, SERVER, 'info', 'not imported: Lorica sets its backend sockets itself.')),
  mapped('proxy_upload_rate', SERVER, ['upload_rate_bps'], 'upload_rate_bps'),
  mapped('proxy_download_rate', SERVER, ['download_rate_bps'], 'download_rate_bps'),
  reported('proxy_buffer_size', SERVER, 'info', 'not imported: the forwarding buffer is a constant, FORWARD_BUFFER_SIZE.'),
  reported('proxy_half_close', SERVER, 'info', 'not imported: Lorica always forwards a half-close.'),
  reported('tcp_nodelay', SERVER, 'info', 'not imported: Lorica sets TCP_NODELAY on both sides of every connection.'),

  // UDP
  mapped('proxy_responses', SERVER, ['udp.responses_per_request'], 'udp.responses_per_request'),
  mapped('proxy_requests', SERVER, ['udp.requests_per_session'], 'udp.requests_per_session'),

  // TLS read before choosing, and termination
  mapped('ssl_preread', SERVER, ['tls_mode', 'match_rules'], 'tls_mode: passthrough, rules from the map on $ssl_preread_server_name'),
  mapped('preread_timeout', SERVER, ['clienthello_timeout_ms'], 'clienthello_timeout_ms'),
  reported('preread_buffer_size', SERVER, 'info', 'not imported: the ClientHello read is bounded by a constant, CLIENTHELLO_MAX_LEN.'),
  mapped('ssl_certificate', SERVER, ['tls_terminate.certificate_ids'], 'a stored certificate, matched by its path'),
  mapped('ssl_certificate_key', SERVER, ['tls_terminate.certificate_ids'], 'the key of the certificate matched'),
  mapped('ssl_handshake_timeout', SERVER, ['clienthello_timeout_ms'], 'clienthello_timeout_ms, which covers the handshake'),
  mapped('ssl_verify_client', SERVER, ['tls_terminate.client_auth'], 'tls_terminate.client_auth, a certificate required, its CA pasted in the preview'),
  mapped('ssl_client_certificate', SERVER, ['tls_terminate.client_auth.ca_cert_pem'], 'the CA the preview asks for; the file is not read'),
  reported('ssl_crl', SERVER, 'warning', REVOCATION),
  reported('ssl_alpn', SERVER, 'warning', 'not imported: a terminating stream negotiates the alpn of its rules; set it on the rule after import.'),
  reported('ssl_ech_file', SERVER, 'warning', 'not imported: Lorica does not decrypt Encrypted Client Hello; a stream routes on the outer name.'),
  ...[
    'ssl_protocols',
    'ssl_ciphers',
    'ssl_prefer_server_ciphers',
    'ssl_session_cache',
    'ssl_session_timeout',
    'ssl_session_tickets',
    'ssl_session_ticket_key',
    'ssl_dhparam',
    'ssl_ecdh_curve',
    'ssl_conf_command',
    'ssl_password_file',
    'ssl_trusted_certificate',
    'ssl_verify_depth',
    'ssl_ocsp',
    'ssl_ocsp_cache',
    'ssl_ocsp_responder',
    'ssl_stapling',
    'ssl_stapling_file',
    'ssl_stapling_responder',
    'ssl_stapling_verify',
    'ssl_reject_handshake',
    'ssl_certificate_cache',
    'ssl_certificate_compression',
    'ssl_key_log',
  ].map((d) => reported(d, SERVER, 'info', TLS_MANAGED)),

  // TLS towards backends
  mapped('proxy_ssl', SERVER, ['upstream_tls'], 'upstream_tls'),
  mapped('proxy_ssl_verify', SERVER, ['upstream_tls.skip_verify'], 'upstream_tls.skip_verify'),
  mapped('proxy_ssl_trusted_certificate', SERVER, ['upstream_tls.ca_cert_pem'], 'the CA the preview asks for; the file is not read'),
  reported('proxy_ssl_crl', SERVER, 'warning', REVOCATION),
  mapped('proxy_ssl_server_name', SERVER, ['upstream_tls.server_name'], 'upstream_tls.server_name'),
  mapped('proxy_ssl_name', SERVER, ['upstream_tls.server_name'], 'upstream_tls.server_name'),
  mapped('proxy_ssl_certificate', SERVER, ['upstream_tls.client_certificate_id'], 'a stored certificate, matched by its path'),
  mapped('proxy_ssl_certificate_key', SERVER, ['upstream_tls.client_certificate_id'], 'the key of the certificate matched'),
  reported('proxy_ssl_alpn', SERVER, 'warning', 'not imported: set upstream_tls.alpn after import.'),
  ...[
    'proxy_ssl_protocols',
    'proxy_ssl_ciphers',
    'proxy_ssl_session_reuse',
    'proxy_ssl_conf_command',
    'proxy_ssl_password_file',
    'proxy_ssl_verify_depth',
    'proxy_ssl_key_log',
    'proxy_ssl_certificate_cache',
  ].map((d) => reported(d, SERVER, 'info', OUTBOUND_TLS)),

  // Access and admission
  mapped('allow', SERVER, ['source_allow_cidrs'], 'source_allow_cidrs'),
  mapped('deny', SERVER, ['source_deny_cidrs'], 'source_deny_cidrs'),
  mapped('limit_conn', SERVER, ['source_max_connections', 'udp.source_session_cap'], 'source_max_connections (TCP), udp.source_session_cap (UDP)'),
  mapped('limit_conn_zone', ['stream'], ['source_max_connections', 'udp.source_session_cap'], 'the key a limit_conn reads'),
  reported('limit_conn_log_level', SERVER, 'info', 'not imported: every refusal is counted and logged, rate-limited.'),
  reported('limit_conn_dry_run', SERVER, 'warning', 'not imported: Lorica has no dry run of a source cap.'),
  reported('geoip_country', ['stream'], 'warning', 'not imported: set the stream geoip (mode and countries) after import; Lorica uses its own database.'),
  ...['geoip_city', 'geoip_org'].map((d) => reported(d, ['stream'], 'info', 'not imported: a stream geoip reads the country only.')),

  // Variables, routing and logging
  mapped('map', ['stream'], ['match_rules'], 'TLS rules, when read on $ssl_preread_server_name'),
  mapped('hostnames', ['map'], ['match_rules'], 'exact and *. names'),
  reported('default', ['map'], 'warning', 'not imported: Lorica has no default backend; a client naming no rule is closed.'),
  reported('volatile', ['map'], 'info', 'not imported: Lorica does not cache rule matches.'),
  reported('server_name', ['server'], 'warning', 'not imported: route on the client name with a passthrough or terminate stream and its rules.'),
  ...['access_log', 'log_format', 'error_log', 'open_log_file_cache'].map((d) => reported(d, SERVER, 'info', LOGGING)),
  ...['variables_hash_bucket_size', 'variables_hash_max_size', 'map_hash_bucket_size', 'map_hash_max_size'].map((d) =>
    reported(d, SERVER, 'info', 'not imported: Lorica has no variables.'),
  ),
  ...['server_names_hash_bucket_size', 'server_names_hash_max_size'].map((d) =>
    reported(d, SERVER, 'info', 'not imported: Lorica chooses no server by name.'),
  ),
];

const BY_CONTEXT = new Map<NginxStreamContext, Map<string, NginxStreamDirectiveEntry>>();
for (const entry of NGINX_STREAM_DIRECTIVES) {
  for (const context of entry.contexts) {
    let byName = BY_CONTEXT.get(context);
    if (!byName) {
      byName = new Map();
      BY_CONTEXT.set(context, byName);
    }
    byName.set(entry.directive, entry);
  }
}

/**
 * The entry of `name` written in `context`, or `undefined` for a
 * statement the importer does not know there.
 *
 * @param context - Where the statement is written
 * @param name - The directive or parameter name, lowercased
 */
export function streamDirectiveEntry(context: NginxStreamContext, name: string): NginxStreamDirectiveEntry | undefined {
  return BY_CONTEXT.get(context)?.get(name);
}
