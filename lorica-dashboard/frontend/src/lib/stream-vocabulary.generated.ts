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

/** The highest explicit `udp.source_session_cap` that lets a UDP stream listen on an exposed address without a source allowlist: lorica-config's `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`. */
export const UDP_EXPOSED_SOURCE_SESSION_CAP_MAX = 64;

/** Whether a UDP stream listening on each address is exposed, from lorica-config's `is_unexposed_udp_listen_address`, the classification `udp_exposure_check` applies; each address as the API reads it, not always in its canonical spelling. */
export const STREAM_UDP_LISTEN_ADDRESS_VECTORS = [
  { address: '0.0.0.0', exposed: true },
  { address: '127.0.0.1', exposed: false },
  { address: '126.255.255.255', exposed: true },
  { address: '127.0.0.0', exposed: false },
  { address: '127.255.255.255', exposed: false },
  { address: '128.0.0.0', exposed: true },
  { address: '9.255.255.255', exposed: true },
  { address: '10.0.0.0', exposed: false },
  { address: '10.255.255.255', exposed: false },
  { address: '11.0.0.0', exposed: true },
  { address: '172.15.255.255', exposed: true },
  { address: '172.16.0.0', exposed: false },
  { address: '172.31.255.255', exposed: false },
  { address: '172.32.0.0', exposed: true },
  { address: '192.167.255.255', exposed: true },
  { address: '192.168.0.0', exposed: false },
  { address: '192.168.255.255', exposed: false },
  { address: '192.169.0.0', exposed: true },
  { address: '169.254.1.1', exposed: true },
  { address: '100.64.0.1', exposed: true },
  { address: '192.0.2.10', exposed: true },
  { address: '203.0.113.5', exposed: true },
  { address: '224.0.0.1', exposed: true },
  { address: '255.255.255.255', exposed: true },
  { address: '::', exposed: true },
  { address: '::1', exposed: false },
  { address: '0:0:0:0:0:0:0:1', exposed: false },
  { address: '::2', exposed: true },
  { address: 'fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', exposed: true },
  { address: 'fc00::', exposed: false },
  { address: 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', exposed: false },
  { address: 'fe00::', exposed: true },
  { address: 'FD12:3456::1', exposed: false },
  { address: 'fe80::1', exposed: true },
  { address: '2001:db8::1', exposed: true },
  { address: 'ff02::1', exposed: true },
  { address: '::ffff:10.0.0.1', exposed: false },
  { address: '0:0:0:0:0:ffff:a00:1', exposed: false },
  { address: '::ffff:127.0.0.1', exposed: false },
  { address: '::ffff:192.168.1.1', exposed: false },
  { address: '::ffff:192.0.2.10', exposed: true },
  { address: '::ffff:0.0.0.0', exposed: true },
  { address: '::10.0.0.1', exposed: true },
  { address: '64:ff9b::a00:1', exposed: true },
] as const;

/** Whether lorica-config's `udp_exposure_check` refuses a UDP stream, called as `Stream::validate` calls it: the first unexposed then exposed address of each family of `STREAM_UDP_LISTEN_ADDRESS_VECTORS`, without then with a source allowlist, each with no explicit `udp.source_session_cap`, then both ends of its range and both sides of `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`. */
export const STREAM_UDP_EXPOSURE_VECTORS = [
  { listen_address: '127.0.0.1', source_allow_cidrs: [], source_session_cap: null, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: [], source_session_cap: 1, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: [], source_session_cap: 64, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: [], source_session_cap: 65, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: [], source_session_cap: 65535, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: null, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 1, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 64, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65, refused: false },
  { listen_address: '127.0.0.1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65535, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: [], source_session_cap: null, refused: true },
  { listen_address: '0.0.0.0', source_allow_cidrs: [], source_session_cap: 1, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: [], source_session_cap: 64, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: [], source_session_cap: 65, refused: true },
  { listen_address: '0.0.0.0', source_allow_cidrs: [], source_session_cap: 65535, refused: true },
  { listen_address: '0.0.0.0', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: null, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 1, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 64, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65, refused: false },
  { listen_address: '0.0.0.0', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65535, refused: false },
  { listen_address: '::1', source_allow_cidrs: [], source_session_cap: null, refused: false },
  { listen_address: '::1', source_allow_cidrs: [], source_session_cap: 1, refused: false },
  { listen_address: '::1', source_allow_cidrs: [], source_session_cap: 64, refused: false },
  { listen_address: '::1', source_allow_cidrs: [], source_session_cap: 65, refused: false },
  { listen_address: '::1', source_allow_cidrs: [], source_session_cap: 65535, refused: false },
  { listen_address: '::1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: null, refused: false },
  { listen_address: '::1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 1, refused: false },
  { listen_address: '::1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 64, refused: false },
  { listen_address: '::1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65, refused: false },
  { listen_address: '::1', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65535, refused: false },
  { listen_address: '::', source_allow_cidrs: [], source_session_cap: null, refused: true },
  { listen_address: '::', source_allow_cidrs: [], source_session_cap: 1, refused: false },
  { listen_address: '::', source_allow_cidrs: [], source_session_cap: 64, refused: false },
  { listen_address: '::', source_allow_cidrs: [], source_session_cap: 65, refused: true },
  { listen_address: '::', source_allow_cidrs: [], source_session_cap: 65535, refused: true },
  { listen_address: '::', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: null, refused: false },
  { listen_address: '::', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 1, refused: false },
  { listen_address: '::', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 64, refused: false },
  { listen_address: '::', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65, refused: false },
  { listen_address: '::', source_allow_cidrs: ['192.0.2.0/24'], source_session_cap: 65535, refused: false },
] as const;

/** The longest stream name, in bytes: lorica-config's `STREAM_NAME_MAX_LEN`. */
export const STREAM_NAME_MAX_LEN = 64;

/** The longest name of a stream's rule, in bytes: lorica-config's `Stream::MATCH_RULE_NAME_MAX_LEN`. */
export const STREAM_MATCH_RULE_NAME_MAX_LEN = 64;

/** The characters a stream name and a rule name may hold, from lorica-config's `Stream::validate`: each printable ASCII character it accepts in a name, in code point order. */
export const STREAM_NAME_CHARACTERS = "-0123456789_abcdefghijklmnopqrstuvwxyz";

/** The health check kinds that probe over UDP, from lorica-config's `HealthCheck::probes_over_udp`. */
export const STREAM_UDP_HEALTH_CHECK_KINDS = ['udp_template', 'udp_send_expect'] as const;

/** How a backend address reads, from lorica-config's `backend_address_host` and `backend_address_port` (an address the store refuses read as carrying a port, as `check_backend_attachments` reads it). */
export const STREAM_BACKEND_ADDRESS_VECTORS: readonly { address: string; host: string; portless: boolean }[] = [
  {"address":"192.0.2.10:5432","host":"192.0.2.10","portless":false},
  {"address":"192.0.2.10","host":"192.0.2.10","portless":true},
  {"address":"backend.example.com:53","host":"backend.example.com","portless":false},
  {"address":"backend.example.com","host":"backend.example.com","portless":true},
  {"address":"localhost:8080","host":"localhost","portless":false},
  {"address":"[2001:db8::1]:443","host":"2001:db8::1","portless":false},
  {"address":"[2001:db8::1]","host":"2001:db8::1","portless":true},
  {"address":"[::1]:80","host":"::1","portless":false},
  {"address":"[::ffff:127.0.0.1]:80","host":"::ffff:127.0.0.1","portless":false},
  {"address":"2001:db8::1","host":"2001:db8:","portless":false},
];

/** The cloud instance metadata addresses a stream needs `allow_local_backend` to reach, from lorica-config's `INSTANCE_METADATA_ADDRESSES`. */
export const STREAM_INSTANCE_METADATA_ADDRESSES = ['fd00:ec2::254', 'fd20:ce::254', '100.100.100.200'] as const;

/** Whether a stream needs `allow_local_backend` to reach a backend host, from lorica-config's `needs_local_backend_flag`: loopback, unspecified and link-local addresses, `localhost` names and the instance metadata addresses with their neighbours. */
export const STREAM_LOCAL_BACKEND_HOST_VECTORS: readonly { host: string; local: boolean }[] = [
  {"host":"127.0.0.1","local":true},
  {"host":"127.255.255.255","local":true},
  {"host":"126.255.255.255","local":false},
  {"host":"128.0.0.0","local":false},
  {"host":"0.0.0.0","local":true},
  {"host":"0.0.0.1","local":false},
  {"host":"169.254.0.0","local":true},
  {"host":"169.254.255.255","local":true},
  {"host":"169.253.255.255","local":false},
  {"host":"169.255.0.0","local":false},
  {"host":"10.0.0.1","local":false},
  {"host":"192.0.2.10","local":false},
  {"host":"::1","local":true},
  {"host":"::","local":true},
  {"host":"::2","local":false},
  {"host":"fe80::1","local":true},
  {"host":"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff","local":true},
  {"host":"fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff","local":false},
  {"host":"fec0::","local":false},
  {"host":"2001:db8::1","local":false},
  {"host":"FE80::1","local":true},
  {"host":"::ffff:127.0.0.1","local":true},
  {"host":"::ffff:169.254.1.1","local":true},
  {"host":"::ffff:192.0.2.10","local":false},
  {"host":"::127.0.0.1","local":false},
  {"host":"localhost","local":true},
  {"host":"LOCALHOST","local":true},
  {"host":"localhost.","local":true},
  {"host":"db.localhost","local":true},
  {"host":"db.LOCALHOST.","local":true},
  {"host":"localhost.example.com","local":false},
  {"host":"notlocalhost","local":false},
  {"host":"backend.example.com","local":false},
  {"host":"fd00:ec2::254","local":true},
  {"host":"fd00:ec2::253","local":false},
  {"host":"fd00:ec2::255","local":false},
  {"host":"fd20:ce::254","local":true},
  {"host":"fd20:ce::253","local":false},
  {"host":"fd20:ce::255","local":false},
  {"host":"100.100.100.200","local":true},
  {"host":"::ffff:100.100.100.200","local":true},
  {"host":"100.100.100.199","local":false},
  {"host":"100.100.100.201","local":false},
];

/** How an address or CIDR entry of a stream reads, from lorica-config's `parse_cidr` (`network`, the `IpNet` it reads written as Rust writes it, `null` for none), and whether `Stream::validate` refuses it as the one entry of a source list (`source_allow_cidrs`, `source_deny_cidrs`) and of `proxy_protocol_trusted_cidrs` with PROXY accept on. */
export const STREAM_CIDR_VECTORS: readonly { entry: string; network: string | null; refused_as_source: boolean; refused_as_trusted: boolean }[] = [
  {"entry":"192.0.2.10","network":"192.0.2.10/32","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"192.0.2.0/24","network":"192.0.2.0/24","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"192.0.2.10/24","network":"192.0.2.10/24","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"192.0.2.0/32","network":"192.0.2.0/32","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"192.0.2.0/33","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"192.0.2.0/08","network":"192.0.2.0/8","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"192.0.2.0/008","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"192.0.2.0/","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"192.0.2.0/+8","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"192.0.2.0/24/8","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"0.0.0.0/0","network":"0.0.0.0/0","refused_as_source":true,"refused_as_trusted":true},
  {"entry":"0.0.0.0/1","network":"0.0.0.0/1","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"010.0.0.1","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"10.0.0.01","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"010.0.0.0/8","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"256.0.0.1","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"1.2.3","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"1.2.3.4.5","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"0x0a.0.0.1","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":" 192.0.2.10 ","network":"192.0.2.10/32","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"all","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"unix:","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"2001:db8::/32","network":"2001:db8::/32","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"2001:DB8::1","network":"2001:db8::1/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"2001:0db8::1","network":"2001:db8::1/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"2001:db8::00001","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"2001:db8::/128","network":"2001:db8::/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"2001:db8::/129","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"2001:db8::/064","network":"2001:db8::/64","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"2001:db8::/0064","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"::/0","network":"::/0","refused_as_source":true,"refused_as_trusted":true},
  {"entry":"::","network":"::/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"::1","network":"::1/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"::1.2.3.4","network":"::102:304/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"1.2.3.4::","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"::ffff:192.0.2.10","network":"::ffff:192.0.2.10/128","refused_as_source":true,"refused_as_trusted":false},
  {"entry":"::ffff:192.0.2.0/120","network":"::ffff:192.0.2.0/120","refused_as_source":true,"refused_as_trusted":false},
  {"entry":"::ffff:c000:20a","network":"::ffff:192.0.2.10/128","refused_as_source":true,"refused_as_trusted":false},
  {"entry":"::ffff:010.0.0.1","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"1:2:3:4:5:6:7:8","network":"1:2:3:4:5:6:7:8/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"1:2:3:4:5:6:7:8:9","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"1::2:3:4:5:6:7","network":"1:0:2:3:4:5:6:7/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"1::2:3:4:5:6:7:8","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"1:2:3:4:5:6:7::","network":"1:2:3:4:5:6:7:0/128","refused_as_source":false,"refused_as_trusted":false},
  {"entry":"[2001:db8::1]","network":null,"refused_as_source":true,"refused_as_trusted":true},
  {"entry":"fe80::1%eth0","network":null,"refused_as_source":true,"refused_as_trusted":true},
];

/** A rule of lorica-config's `AttachmentRule`, the variant's name in snake case. */
export type StreamAttachmentRule = 'managed_backend' | 'udp_shared_with_route' | 'udp_shared_with_tcp_stream' | 'non_udp_check_on_udp_stream' | 'udp_check_on_route' | 'udp_check_on_tcp_stream' | 'ported_on_range_stream' | 'portless_on_single_port_stream' | 'portless_on_route' | 'portless_with_active_checks' | 'range_close_without_check' | 'local_backend' | 'no_primary_backend' | 'source_family_mismatch' | 'link_without_rule' | 'unknown_rule' | 'rule_without_primary' | 'rule_on_non_tls_stream' | 'silent_client_links';

/** A backend as the attachment rule reads it from the API. */
export interface StreamAttachmentBackend {
  readonly id: string;
  readonly address: string;
  readonly managed: boolean;
  readonly health_check_enabled: boolean;
  readonly health_check: { readonly kind: string };
  readonly health_check_port: number | null;
}

/** A stream as the attachment rule reads it from the API. */
export interface StreamAttachmentStream {
  readonly id: string;
  readonly name: string;
  readonly protocol: (typeof STREAM_PROTOCOLS)[number];
  readonly port_first: number;
  readonly port_last: number;
  readonly tls_mode: (typeof STREAM_TLS_MODES)[number];
  readonly allow_local_backend: boolean;
  readonly close_on_backend_down: boolean;
  readonly source_addresses: readonly string[];
  readonly match_rules: readonly { readonly name: string; readonly matcher: { readonly kind: (typeof STREAM_MATCHER_KINDS)[number] } }[];
}

/** One link of a stream to a backend: a primary or a backup, serving a rule or none. */
export interface StreamAttachmentLink {
  readonly stream_id: string;
  readonly backend_id: string;
  readonly backup: boolean;
  readonly rule: string | null;
}

/** One link of a route to a backend. */
export interface StreamAttachmentRouteLink {
  readonly route_id: string;
  readonly backend_id: string;
}

/** The backends to check and every stream and link that may reach them. */
export interface StreamAttachmentSnapshot {
  readonly backends: readonly StreamAttachmentBackend[];
  readonly streams: readonly StreamAttachmentStream[];
  readonly stream_backends: readonly StreamAttachmentLink[];
  readonly route_backends: readonly StreamAttachmentRouteLink[];
}

/** The first refusal of a snapshot: the backend, the stream named (`null` for none), the rule and the one value it carries. */
export interface StreamAttachmentConflict {
  readonly backend_id: string;
  readonly stream: string | null;
  readonly rule: StreamAttachmentRule;
  readonly detail: string | null;
}

/** What lorica-config's `check_backend_attachments` then `check_range_close_backends` answer, as the management writes run them, for snapshots reaching every `AttachmentRule`, their accepted neighbours and the orders the rule reports in. */
export const STREAM_ATTACHMENT_VECTORS: readonly { readonly case: string; readonly snapshot: StreamAttachmentSnapshot; readonly conflict: StreamAttachmentConflict | null }[] = [
  {"case":"a remote backend on a TCP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a managed backend on a stream","conflict":{"backend_id":"b1","detail":null,"rule":"managed_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":true}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a managed backend on a route only","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":true}],"route_backends":[{"backend_id":"b1","route_id":"r1"}],"stream_backends":[],"streams":[]}},
  {"case":"a UDP stream's backend on a route","conflict":{"backend_id":"b1","detail":"r1","rule":"udp_shared_with_route","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[{"backend_id":"b1","route_id":"r1"}],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a UDP stream's backend on a TCP stream","conflict":{"backend_id":"b1","detail":"tcp","rule":"udp_shared_with_tcp_stream","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"},{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"},{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend on two TCP streams and a route","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[{"backend_id":"b1","route_id":"r1"}],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"},{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp2"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"},{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp2","match_rules":[],"name":"tcp2","port_first":5433,"port_last":5433,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled http check on a UDP stream","conflict":{"backend_id":"b1","detail":"http","rule":"non_udp_check_on_udp_stream","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"http"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled http check on a TCP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"http"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_connect check on a UDP stream","conflict":{"backend_id":"b1","detail":"tcp_connect","rule":"non_udp_check_on_udp_stream","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_connect check on a TCP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_template check on a UDP stream","conflict":{"backend_id":"b1","detail":"tcp_template","rule":"non_udp_check_on_udp_stream","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_template"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_template check on a TCP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_template"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_send_expect check on a UDP stream","conflict":{"backend_id":"b1","detail":"tcp_send_expect","rule":"non_udp_check_on_udp_stream","stream":"udp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_send_expect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled tcp_send_expect check on a TCP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_send_expect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled udp_template check on a UDP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"udp_template"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled udp_template check on a TCP stream","conflict":{"backend_id":"b1","detail":null,"rule":"udp_check_on_tcp_stream","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"udp_template"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled udp_send_expect check on a UDP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"udp_send_expect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with an enabled udp_send_expect check on a TCP stream","conflict":{"backend_id":"b1","detail":null,"rule":"udp_check_on_tcp_stream","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"udp_send_expect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with a disabled TCP check on a UDP stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-udp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-udp","match_rules":[],"name":"udp","port_first":53,"port_last":53,"protocol":"udp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a backend with a UDP check on a route","conflict":{"backend_id":"b1","detail":"r1","rule":"udp_check_on_route","stream":null},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"udp_template"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[{"backend_id":"b1","route_id":"r1"}],"stream_backends":[],"streams":[]}},
  {"case":"a ported backend on a range stream","conflict":{"backend_id":"b1","detail":null,"rule":"ported_on_range_stream","stream":"range"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a portless backend on a single-port stream","conflict":{"backend_id":"b1","detail":null,"rule":"portless_on_single_port_stream","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a portless backend on a range stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a portless backend on a range stream and a route","conflict":{"backend_id":"b1","detail":"r1","rule":"portless_on_route","stream":"range"},"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[{"backend_id":"b1","route_id":"r1"}],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a portless backend with an enabled check and no check port","conflict":{"backend_id":"b1","detail":null,"rule":"portless_with_active_checks","stream":"range"},"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":true,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a portless backend with an enabled check on a check port","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":true,"health_check_port":7300,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a range stream closing on backend down, backend without a check","conflict":{"backend_id":"b1","detail":null,"rule":"range_close_without_check","stream":"range"},"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":true,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a range stream closing on backend down, backend checked","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10","health_check":{"kind":"tcp_connect"},"health_check_enabled":true,"health_check_port":7300,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-range"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":true,"id":"stream-range","match_rules":[],"name":"range","port_first":7300,"port_last":7315,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the local backend 127.0.0.1:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"127.0.0.1:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the local backend localhost:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"localhost:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the local backend [::1]:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"[::1]:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the instance metadata backend [fd00:ec2::254]:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"[fd00:ec2::254]:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the instance metadata backend [fd20:ce::254]:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"[fd20:ce::254]:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"the instance metadata backend 100.100.100.200:80","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"100.100.100.200:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a local backend on a stream allowing it","conflict":null,"snapshot":{"backends":[{"address":"127.0.0.1:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":true,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a local backend on two streams, reported on the first by name","conflict":{"backend_id":"b1","detail":null,"rule":"local_backend","stream":"alpha"},"snapshot":{"backends":[{"address":"127.0.0.1:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-zeta"},{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-alpha"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-zeta","match_rules":[],"name":"zeta","port_first":81,"port_last":81,"protocol":"tcp","source_addresses":[],"tls_mode":"none"},{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-alpha","match_rules":[],"name":"alpha","port_first":82,"port_last":82,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"two backends, the local one checked second","conflict":{"backend_id":"b2","detail":null,"rule":"local_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false},{"address":"127.0.0.1:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b2","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"},{"backend_id":"b2","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a stream whose only backend is a backup","conflict":{"backend_id":"b1","detail":null,"rule":"no_primary_backend","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":true,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"an IPv6 backend from IPv4 sources","conflict":{"backend_id":"b1","detail":null,"rule":"source_family_mismatch","stream":"tcp"},"snapshot":{"backends":[{"address":"[2001:db8::1]:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":["192.0.2.1"],"tls_mode":"none"}]}},
  {"case":"an IPv4 backend from IPv6 sources","conflict":{"backend_id":"b1","detail":null,"rule":"source_family_mismatch","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":["2001:db8::2"],"tls_mode":"none"}]}},
  {"case":"an IPv4 backend from IPv4 sources","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":["192.0.2.1"],"tls_mode":"none"}]}},
  {"case":"an IPv4-mapped backend from IPv4 sources","conflict":null,"snapshot":{"backends":[{"address":"[::ffff:192.0.2.10]:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":["192.0.2.1"],"tls_mode":"none"}]}},
  {"case":"a named backend from IPv6 sources","conflict":null,"snapshot":{"backends":[{"address":"backend.example.com:80","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":["2001:db8::2"],"tls_mode":"none"}]}},
  {"case":"a link naming no rule on a passthrough stream","conflict":{"backend_id":"b1","detail":null,"rule":"link_without_rule","stream":"tls"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":null,"stream_id":"stream-tls"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tls","match_rules":[{"matcher":{"kind":"tls"},"name":"web"}],"name":"tls","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"passthrough"}]}},
  {"case":"a link naming a rule of a passthrough stream","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":"web","stream_id":"stream-tls"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tls","match_rules":[{"matcher":{"kind":"tls"},"name":"web"}],"name":"tls","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"passthrough"}]}},
  {"case":"a link naming a rule the stream lacks","conflict":{"backend_id":"b1","detail":"mail","rule":"unknown_rule","stream":"tls"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":"mail","stream_id":"stream-tls"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tls","match_rules":[{"matcher":{"kind":"tls"},"name":"web"}],"name":"tls","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"passthrough"}]}},
  {"case":"a rule served by a backup only, beside a rule with a primary","conflict":{"backend_id":"b1","detail":"web","rule":"rule_without_primary","stream":"tls"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false},{"address":"192.0.2.11:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b2","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":true,"rule":"web","stream_id":"stream-tls"},{"backend_id":"b2","backup":false,"rule":"mail","stream_id":"stream-tls"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tls","match_rules":[{"matcher":{"kind":"tls"},"name":"web"},{"matcher":{"kind":"tls"},"name":"mail"}],"name":"tls","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"passthrough"}]}},
  {"case":"a link naming a rule on a stream that reads nothing","conflict":{"backend_id":"b1","detail":"web","rule":"rule_on_non_tls_stream","stream":"tcp"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":"web","stream_id":"stream-tcp"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-tcp","match_rules":[],"name":"tcp","port_first":5432,"port_last":5432,"protocol":"tcp","source_addresses":[],"tls_mode":"none"}]}},
  {"case":"a silent_client rule served by two backends","conflict":{"backend_id":"b1","detail":"quiet","rule":"silent_client_links","stream":"detect"},"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false},{"address":"192.0.2.11:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b2","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":"quiet","stream_id":"stream-detect"},{"backend_id":"b2","backup":false,"rule":"quiet","stream_id":"stream-detect"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-detect","match_rules":[{"matcher":{"kind":"silent_client"},"name":"quiet"}],"name":"detect","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"detect"}]}},
  {"case":"a silent_client rule served by one primary","conflict":null,"snapshot":{"backends":[{"address":"192.0.2.10:5432","health_check":{"kind":"tcp_connect"},"health_check_enabled":false,"health_check_port":null,"id":"b1","managed":false}],"route_backends":[],"stream_backends":[{"backend_id":"b1","backup":false,"rule":"quiet","stream_id":"stream-detect"}],"streams":[{"allow_local_backend":false,"close_on_backend_down":false,"id":"stream-detect","match_rules":[{"matcher":{"kind":"silent_client"},"name":"quiet"}],"name":"detect","port_first":443,"port_last":443,"protocol":"tcp","source_addresses":[],"tls_mode":"detect"}]}},
];
