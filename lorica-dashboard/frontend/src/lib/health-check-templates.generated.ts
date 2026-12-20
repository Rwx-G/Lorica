// Rendered from Rust by lorica-api/tests/health_check_template_fixture.rs, which
// prints the whole file as it must read when the committed one differs. Replace
// the file with that output; never edit it by hand.

/** Where an expected answer must appear in the bytes a probe reads (`MatchAnchor`). */
export type MatchAnchor = 'prefix' | 'contains';

/**
 * Bytes as a template carries them: lowercase `hex`, and the same bytes
 * `shown` with printable ASCII kept, `\r`, `\n`, `\t` and `\\` escaped, and
 * every other byte as `\xNN`.
 */
export interface TemplateBytes {
  readonly hex: string;
  readonly shown: string;
}

/** One answer a template accepts. */
export interface TemplateExpectation {
  readonly match: MatchAnchor;
  readonly bytes: TemplateBytes;
}

/** The name a `tcp_template` check stores. */
export type TcpCheckTemplateName = 'redis_ping' | 'smtp_banner' | 'postgresql_ssl_request';

/** The name a `udp_template` check stores. */
export type UdpCheckTemplateName = 'dns';

/** A check the release ships, referenced by name (`CheckTemplate`). */
export interface CheckTemplate<Name extends string = TcpCheckTemplateName | UdpCheckTemplateName> {
  readonly name: Name;
  readonly summary: string;
  readonly send: TemplateBytes | null;
  readonly expect: readonly TemplateExpectation[];
  /** The port the dashboard suggests the template for, `null` for none. */
  readonly wellKnownPort: number | null;
  /**
   * The bytes of `send` each probe draws afresh and every answer must carry
   * back at the same place, which the template holds as zeros; `null` for none.
   */
  readonly nonce: { readonly offset: number; readonly length: number } | null;
}

/** Every `tcp_template` template, in `TCP_CHECK_TEMPLATES` order. */
export const TCP_CHECK_TEMPLATES: readonly CheckTemplate<TcpCheckTemplateName>[] = [
  {
    name: 'redis_ping',
    summary: 'Redis: PING answered by +PONG, or by -NOAUTH from a server that requires authentication (it is up and speaking its protocol)',
    send: { hex: '50494e470d0a', shown: 'PING\\r\\n' },
    expect: [
      { match: 'prefix', bytes: { hex: '2b504f4e47', shown: '+PONG' } },
      { match: 'prefix', bytes: { hex: '2d4e4f41555448', shown: '-NOAUTH' } },
    ],
    wellKnownPort: null,
    nonce: null,
  },
  {
    name: 'smtp_banner',
    summary: 'SMTP: the server\'s greeting starts with 220',
    send: null,
    expect: [
      { match: 'prefix', bytes: { hex: '323230', shown: '220' } },
    ],
    wellKnownPort: null,
    nonce: null,
  },
  {
    name: 'postgresql_ssl_request',
    summary: 'PostgreSQL: an SSLRequest answered by S (TLS offered) or N (TLS declined)',
    send: { hex: '0000000804d2162f', shown: '\\x00\\x00\\x00\\x08\\x04\\xd2\\x16/' },
    expect: [
      { match: 'prefix', bytes: { hex: '53', shown: 'S' } },
      { match: 'prefix', bytes: { hex: '4e', shown: 'N' } },
    ],
    wellKnownPort: null,
    nonce: null,
  },
];

/** Every `udp_template` template, in `UDP_CHECK_TEMPLATES` order. */
export const UDP_CHECK_TEMPLATES: readonly CheckTemplate<UdpCheckTemplateName>[] = [
  {
    name: 'dns',
    summary: 'DNS: a query for the root name servers under a transaction ID each probe draws afresh, answered by any DNS response carrying that ID back, whatever its response code (the server answers, whether or not a name resolves)',
    send: { hex: '0000000000010000000000000000020001', shown: '\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x01' },
    expect: [
      { match: 'prefix', bytes: { hex: '000080', shown: '\\x00\\x00\\x80' } },
      { match: 'prefix', bytes: { hex: '000081', shown: '\\x00\\x00\\x81' } },
      { match: 'prefix', bytes: { hex: '000082', shown: '\\x00\\x00\\x82' } },
      { match: 'prefix', bytes: { hex: '000083', shown: '\\x00\\x00\\x83' } },
      { match: 'prefix', bytes: { hex: '000084', shown: '\\x00\\x00\\x84' } },
      { match: 'prefix', bytes: { hex: '000085', shown: '\\x00\\x00\\x85' } },
      { match: 'prefix', bytes: { hex: '000086', shown: '\\x00\\x00\\x86' } },
      { match: 'prefix', bytes: { hex: '000087', shown: '\\x00\\x00\\x87' } },
    ],
    wellKnownPort: 53,
    nonce: { offset: 0, length: 2 },
  },
];

// The limits a custom send/expect check is held to when written, by their Rust names.
/** The most bytes a custom `send` carries, decoded. */
export const SEND_MAX_BYTES = 1024;
/** The most alternatives a custom `expect` lists. */
export const EXPECT_MAX_ALTERNATIVES = 8;
/** The most bytes one expected alternative carries, decoded. */
export const EXPECT_MAX_BYTES = 256;
/** The most bytes one TCP probe reads, whatever the check says (a UDP probe matches each datagram whole). */
export const PROBE_READ_MAX_BYTES = 4096;
/** The shortest `timeout_ms` a check may set. */
export const PROBE_TIMEOUT_MS_MIN = 100;
/** The longest `timeout_ms` a check may set. */
export const PROBE_TIMEOUT_MS_MAX = 10000;
/** The `timeout_ms` of a check that sets none. */
export const PROBE_TIMEOUT_MS_DEFAULT = 5000;
