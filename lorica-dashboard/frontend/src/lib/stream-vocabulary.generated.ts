// Rendered from the Rust enums and field rules of the stream plane by
// lorica-api/tests/stream_vocabulary_fixture.rs, which prints the whole file as
// it must read when the committed one differs. Replace the file with that
// output; never edit it by hand.

/** A stream's protocol, in the order of lorica-config's `StreamProtocol::VARIANTS`. */
export const STREAM_PROTOCOLS = ['tcp', 'udp'] as const;

/** A stream's bind state on one node, in the order of lorica-stream's `BindStateKind::ALL`. */
export const STREAM_BIND_STATE_KINDS = ['pending', 'bound', 'failed', 'unknown'] as const;

/** Why a stream failed to bind, in the order of lorica-worker's `stream_sockets::BindFailureKind::ALL`. */
export const STREAM_BIND_FAILURE_KINDS = ['address_in_use', 'permission_denied', 'address_not_available', 'reserved_port', 'fd_budget', 'source_ports', 'transparent_capability', 'hairpin_untrusted', 'other'] as const;

/** The limit that set a node's UDP session ceiling, in the order of lorica-stream's `CeilingBound::ALL`. */
export const STREAM_CEILING_BOUNDS = ['fd_budget', 'source_ports'] as const;

/** The PROXY protocol header a stream sends its backends, in the order of lorica-config's `StreamProxyProtocol::VARIANTS`. */
export const STREAM_PROXY_PROTOCOLS = ['off', 'v1', 'v2'] as const;

/** How a TCP stream treats TLS, in the order of lorica-config's `StreamTlsMode::VARIANTS`. */
export const STREAM_TLS_MODES = ['none', 'passthrough', 'terminate', 'detect'] as const;

/** The kind of a stream rule's matcher, in the order of lorica-config's `StreamMatcherKind::VARIANTS`. */
export const STREAM_MATCHER_KINDS = ['tls', 'no_sni', 'http1', 'http2', 'ssh', 'postgresql', 'rdp', 'openvpn', 'silent_client'] as const;

/** The matcher kinds whose clients may wait for the server before sending, which a silent_client rule is refused beside, in the order of lorica-config's `StreamMatcherKind::VARIANTS` whose `clients_may_wait()` holds. */
export const STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT = ['ssh', 'openvpn'] as const;

/** The TCP engine settings a UDP stream gives a meaning to, in the order of lorica-config's `TCP_ENGINE_FIELDS` marked `OnUdp::Applies`. */
export const STREAM_FIELDS_APPLYING_ON_UDP = ['load_balancing', 'idle_timeout_s', 'total_timeout_s', 'close_on_backend_down', 'proxy_protocol_send', 'source_addresses', 'allow_local_backend'] as const;

/** The TCP engine settings a UDP stream keeps at their default, in the order of lorica-config's `TCP_ENGINE_FIELDS` marked `OnUdp::KeepsDefault`. */
export const STREAM_FIELDS_DEFAULT_ON_UDP = ['connect_timeout_ms', 'max_connect_attempts', 'backend_keepalive', 'backend_keepalive_idle_s', 'proxy_protocol_accept', 'proxy_protocol_trusted_cidrs', 'transparent', 'upload_rate_bps', 'download_rate_bps', 'max_connections', 'source_max_connections', 'max_pending_connections'] as const;

/** The matcher kinds a rule may carry on a stream of each TLS mode, from lorica-config's `StreamTlsMode::accepts_matcher`, both in their `VARIANTS` order. */
export const STREAM_MATCHER_KINDS_BY_TLS_MODE = {
  none: [],
  passthrough: ['tls', 'no_sni'],
  terminate: ['tls', 'no_sni'],
  detect: ['tls', 'no_sni', 'http1', 'http2', 'ssh', 'postgresql', 'rdp', 'openvpn', 'silent_client'],
} as const;

/** Whether a hot upgrade drains a stream of each shape lorica-config's `Stream::validate` accepts, from `Stream::drains_on_upgrade`: every protocol and TLS mode in their `VARIANTS` order, without then with upstream TLS. */
export const STREAM_UPGRADE_DRAIN_VECTORS = [
  { protocol: 'tcp', tls_mode: 'none', upstream_tls: false, drains: false },
  { protocol: 'tcp', tls_mode: 'none', upstream_tls: true, drains: true },
  { protocol: 'tcp', tls_mode: 'passthrough', upstream_tls: false, drains: false },
  { protocol: 'tcp', tls_mode: 'terminate', upstream_tls: false, drains: true },
  { protocol: 'tcp', tls_mode: 'terminate', upstream_tls: true, drains: true },
  { protocol: 'tcp', tls_mode: 'detect', upstream_tls: false, drains: false },
  { protocol: 'udp', tls_mode: 'none', upstream_tls: false, drains: false },
] as const;
