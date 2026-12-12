// Rendered from the Rust enums of the stream plane by
// lorica-api/tests/stream_vocabulary_fixture.rs, which prints the whole file as
// it must read when the committed one differs. Replace the file with that
// output; never edit it by hand.

/** A stream's protocol, in the order of lorica-config's `StreamProtocol::VARIANTS`. */
export const STREAM_PROTOCOLS = ['tcp', 'udp'] as const;

/** A stream's bind state on one node, in the order of lorica-stream's `BindStateKind::ALL`. */
export const STREAM_BIND_STATE_KINDS = ['pending', 'bound', 'failed', 'unknown'] as const;

/** Why a stream failed to bind, in the order of lorica-worker's `stream_sockets::BindFailureKind::ALL`. */
export const STREAM_BIND_FAILURE_KINDS = ['address_in_use', 'permission_denied', 'address_not_available', 'reserved_port', 'fd_budget', 'source_ports', 'transparent_capability', 'other'] as const;

/** The limit that set a node's UDP session ceiling, in the order of lorica-stream's `CeilingBound::ALL`. */
export const STREAM_CEILING_BOUNDS = ['fd_budget', 'source_ports'] as const;

/** The PROXY protocol header a stream sends its backends, in the order of lorica-config's `StreamProxyProtocol::VARIANTS`. */
export const STREAM_PROXY_PROTOCOLS = ['off', 'v1', 'v2'] as const;

/** How a TCP stream treats TLS, in the order of lorica-config's `StreamTlsMode::VARIANTS`. */
export const STREAM_TLS_MODES = ['none', 'passthrough', 'terminate'] as const;
