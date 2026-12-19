/**
 * The stream form's rules (Story 12.10 D-b): which field applies to
 * which stream, which tab holds it, and the body a save sends.
 *
 * The form refuses nothing itself. No range is copied here: an empty
 * field means the server default, and the server's refusal is shown on
 * the tab holding the field it names (`fieldTab`). What it gives up: a
 * range error appears on save, not on keystroke.
 */

import type { DrawerChip } from './drawer';
import { GROUP_PLACEHOLDER, LOAD_BALANCING_LABELS, geoipChipLabel, groupHint } from './proxy-wording';
import { streamEndpoint, tlsModeBadge } from './streams';
import {
  STREAM_FIELDS_APPLYING_ON_UDP,
  STREAM_MATCHER_KINDS_BY_TLS_MODE,
  STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT,
  STREAM_TLS_MODES,
} from './stream-vocabulary.generated';
import type {
  CreateStreamRequest,
  GeoIpMode,
  StreamMatcher,
  StreamMatcherKind,
  StreamMatchRule,
  StreamProtocol,
  StreamProxyProtocol,
  StreamResponse,
  StreamTlsMode,
  StreamUdpSettings,
  StreamUdpSettingsInput,
  StreamUpstreamServerName,
  StreamWritableFields,
  UpdateStreamRequest,
} from './api';

export type StreamField = keyof StreamWritableFields;

export type StreamTab = 'general' | 'backends' | 'tls' | 'connection' | 'udp' | 'protection';

export const STREAM_TABS: { id: StreamTab; label: string }[] = [
  { id: 'general', label: 'General' },
  { id: 'backends', label: 'Backends' },
  { id: 'tls', label: 'TLS' },
  { id: 'connection', label: 'Connection' },
  { id: 'udp', label: 'UDP' },
  { id: 'protection', label: 'Protection' },
];

/**
 * The tab holding each writable field, in the order the tab shows them
 * (`scalarsOn`). A field added to the view is a type error here until
 * placed.
 */
export const FIELD_TAB: Record<StreamField, StreamTab> = {
  name: 'general',
  group_name: 'general',
  protocol: 'general',
  enabled: 'general',
  listen_address: 'general',
  port_first: 'general',
  port_last: 'general',
  node_selector: 'general',
  backend_ids: 'backends',
  backup_backend_ids: 'backends',
  backend_max_active: 'backends',
  tls_mode: 'tls',
  match_rules: 'tls',
  clienthello_timeout_ms: 'tls',
  no_sni_acknowledged: 'tls',
  silent_client_acknowledged: 'tls',
  tls_terminate: 'tls',
  upstream_tls: 'tls',
  load_balancing: 'connection',
  connect_timeout_ms: 'connection',
  idle_timeout_s: 'connection',
  total_timeout_s: 'connection',
  max_connect_attempts: 'connection',
  backend_keepalive: 'connection',
  backend_keepalive_idle_s: 'connection',
  close_on_backend_down: 'connection',
  max_connections: 'connection',
  upload_rate_bps: 'connection',
  download_rate_bps: 'connection',
  proxy_protocol_send: 'connection',
  proxy_protocol_accept: 'connection',
  proxy_protocol_trusted_cidrs: 'connection',
  source_addresses: 'connection',
  transparent: 'connection',
  allow_local_backend: 'connection',
  transfer_on_upgrade: 'connection',
  udp: 'udp',
  source_allow_cidrs: 'protection',
  source_deny_cidrs: 'protection',
  geoip: 'protection',
  source_max_connections: 'protection',
  max_pending_connections: 'protection',
  source_open_rate: 'protection',
  open_rate: 'protection',
};

const ALWAYS: readonly StreamField[] = [
  'name',
  'group_name',
  'protocol',
  'enabled',
  'listen_address',
  'port_first',
  'port_last',
  'node_selector',
  'source_allow_cidrs',
  'source_deny_cidrs',
  'geoip',
  'source_open_rate',
  'open_rate',
  'transfer_on_upgrade',
];

/**
 * The settings of Story 12.3 a UDP stream gives a meaning to (Story 12.5 D-l), rendered from the Rust rule
 * (`TCP_ENGINE_FIELDS`, `OnUdp::Applies`); the others must hold their default there.
 */
const LIFTED_ON_UDP: readonly StreamField[] = STREAM_FIELDS_APPLYING_ON_UDP;

/** Every Connection field, TCP's whole set. */
const CONNECTION: readonly StreamField[] = (Object.keys(FIELD_TAB) as StreamField[]).filter(
  (field) => FIELD_TAB[field] === 'connection',
);

/** Stream-level links, which a stream routing by rules carries per rule instead. */
const STREAM_LINKS: readonly StreamField[] = ['backend_ids', 'backup_backend_ids', 'backend_max_active'];

/**
 * The matcher kinds a rule may carry on a stream of `tlsMode`, in the
 * order Rust renders them (`StreamTlsMode::accepts_matcher`); none on a
 * stream that reads nothing before choosing.
 */
export function matcherKindsOf(tlsMode: StreamTlsMode): readonly StreamMatcherKind[] {
  const kinds: readonly StreamMatcherKind[] = STREAM_MATCHER_KINDS_BY_TLS_MODE[tlsMode];
  return kinds;
}

/**
 * The fields a stream of `protocol` and `tlsMode` takes. The server
 * refuses a field that does not apply rather than ignoring it, so a
 * field not taken is never shown nor sent. A mode taking rules takes the
 * acknowledgement of each kind that needs one among the kinds it takes.
 * What a draft shows and sends is `draftFields`, which narrows this by
 * what the draft's other fields make moot.
 */
export function fieldsFor(protocol: StreamProtocol, tlsMode: StreamTlsMode): ReadonlySet<StreamField> {
  const fields = new Set<StreamField>(ALWAYS);
  if (protocol === 'udp') {
    for (const f of [...LIFTED_ON_UDP, ...STREAM_LINKS, 'udp' as const]) fields.add(f);
    return fields;
  }
  for (const f of [...CONNECTION, 'source_max_connections', 'max_pending_connections', 'tls_mode'] as const) {
    fields.add(f);
  }
  const kinds = matcherKindsOf(tlsMode);
  if (kinds.length === 0) {
    for (const f of [...STREAM_LINKS, 'upstream_tls' as const]) fields.add(f);
  } else {
    for (const f of ['match_rules', 'clienthello_timeout_ms'] as const) fields.add(f);
    if (kinds.includes('no_sni')) fields.add('no_sni_acknowledged');
    if (kinds.includes('silent_client')) fields.add('silent_client_acknowledged');
    if (tlsMode === 'terminate') {
      fields.add('tls_terminate');
      fields.add('upstream_tls');
    }
  }
  return fields;
}

/** The tabs a stream of `protocol` and `tlsMode` shows: those holding at least one of its fields. */
export function tabsFor(protocol: StreamProtocol, tlsMode: StreamTlsMode): StreamTab[] {
  const fields = fieldsFor(protocol, tlsMode);
  const shown = new Set([...fields].map((f) => FIELD_TAB[f]));
  // A stream routing by rules lists its backends per rule, which the
  // Backends tab edits too.
  if (fields.has('match_rules')) shown.add('backends');
  return STREAM_TABS.map((t) => t.id).filter((id) => shown.has(id));
}

const FIELDS_LONGEST_FIRST = (Object.keys(FIELD_TAB) as StreamField[]).sort((a, b) => b.length - a.length);

/**
 * The tab holding the field a server refusal names, so the message is
 * shown where the field is. A field is named whole (`max_connections`
 * is not read inside `source_max_connections`); a rule's links are on
 * the Backends tab, the rest of a rule on the TLS one. A refusal naming
 * a rule by its name is about that rule whatever word it reads as a
 * field (two rules of one protocol kind name "a protocol matcher").
 * `general` when neither a field nor a rule is named (a port conflict,
 * the fd budget).
 */
export function fieldTab(message: string): StreamTab {
  const reason = reasonOf(message);
  const field = fieldNamedIn(reason);
  if (/\brules? `/.test(reason)) {
    const onLinks = /^backend /.test(reason) || (field !== null && STREAM_LINKS.includes(field));
    return onLinks ? 'backends' : 'tls';
  }
  if (field === null) return 'general';
  if (field === 'match_rules' && /backend/.test(reason)) return 'backends';
  return FIELD_TAB[field];
}

/**
 * The id of the control a server refusal names, for the drawer to focus
 * it; `null` when the field it names has no control of its own (a
 * rule's list, the links) or no field is named.
 */
export function refusedFieldId(message: string): string | null {
  const reason = reasonOf(message);
  const udp = /(?:^|[^a-z_])udp\.([a-z_]+)/.exec(reason);
  if (udp && udp[1] in UDP_SPECS) return `stream-udp-${udp[1]}`;
  const field = fieldNamedIn(reason);
  if (field === null) return null;
  if (field in SCALAR_SPECS) return `stream-${field}`;
  return OWN_CONTROL_ID[field] ?? null;
}

/** The fields built by hand that are still one control each, by that control's id. */
const OWN_CONTROL_ID: Partial<Record<StreamField, string>> = {
  node_selector: 'stream-node_selector',
  geoip: 'stream-geoip-mode',
};

/**
 * The server opens with the stream's own name (stream `udp`: ...),
 * which may spell a field: only what follows names one.
 */
function reasonOf(message: string): string {
  return message.replace(/^stream `[^`]*`:\s*/, '');
}

/** The field a reason names, read whole (`max_connections` is not read inside `source_max_connections`). */
function fieldNamedIn(reason: string): StreamField | null {
  return FIELDS_LONGEST_FIRST.find((field) => new RegExp(`(^|[^a-z_])${field}([^a-z_]|$)`).test(reason)) ?? null;
}

// --- Scalar fields: how each is edited ---

/**
 * `text`: a string. `int`: a number the server requires, empty for its
 * default. `optional`: a nullable number, empty for `null` (no limit, or
 * the default the field documents). `bool`: on, off, or on a create the
 * server default. `lines`: a list, one entry per line. `cidrs`: a list of
 * CIDRs or addresses, as chips that mark a malformed entry. `choice`: one
 * of `choices`.
 */
export type ScalarKind = 'text' | 'int' | 'optional' | 'bool' | 'lines' | 'cidrs' | 'choice';

export interface ScalarSpec {
  label: string;
  kind: ScalarKind;
  /** A cap or rate that applies on each node binding the stream (12.6 D-k). */
  perNode?: boolean;
  /** One line next to the control: what the field opens or bounds. */
  help?: string;
  /** What an empty input means, as the placeholder. */
  empty?: string;
  /** Shown on an edit only: a create leaves it to the server. */
  editOnly?: boolean;
  /** The section of its tab the field sits in. */
  section?: StreamSection;
  /** Shares a row with the field before it: two numbers read together (a range, both directions, both rates). */
  pairsWithPrevious?: boolean;
}

/**
 * The sections of the tabs built from field specs, each tab's in display
 * order: General's identity, listener and placement; Connection's
 * balancing, timeouts, keepalive, limits, PROXY and source; TLS's mode
 * and rules; Protection's access and admission.
 */
export type StreamSection =
  | 'identity'
  | 'listener'
  | 'placement'
  | 'balancing'
  | 'timeouts'
  | 'keepalive'
  | 'limits'
  | 'proxy'
  | 'source'
  | 'tls_mode'
  | 'rules'
  | 'access'
  | 'admission'
  | 'upgrade';

/** The fields edited as one control, every one of them, keyed so a missing one is a type error. */
export type ScalarField = Exclude<
  StreamField,
  | 'node_selector'
  | 'backend_ids'
  | 'backup_backend_ids'
  | 'backend_max_active'
  | 'match_rules'
  | 'tls_terminate'
  | 'upstream_tls'
  | 'geoip'
  | 'udp'
>;

export const SCALAR_SPECS: Record<ScalarField, ScalarSpec & { section: StreamSection }> = {
  name: { section: 'identity', label: 'Name', kind: 'text', help: 'Lowercase letters, digits, - and _; unique in the fleet.' },
  group_name: { section: 'identity', label: 'Group', kind: 'text', empty: GROUP_PLACEHOLDER, help: groupHint('streams') },
  protocol: { section: 'listener', label: 'Protocol', kind: 'choice' },
  enabled: {
    section: 'identity',
    label: 'Enabled',
    kind: 'bool',
    editOnly: true,
    help: 'A disabled stream is bound on no node and keeps its ports reserved.',
  },
  listen_address: { section: 'listener', label: 'Listen address', kind: 'text', help: '0.0.0.0, or :: for dual-stack; any other address binds that one only.' },
  port_first: { section: 'listener', label: 'Port (first)', kind: 'int' },
  port_last: {
    section: 'listener',
    pairsWithPrevious: true,
    label: 'Last port of a range',
    kind: 'optional',
    empty: 'single port',
    help: 'A range forwards listen port N to backend port N, so its backends carry no port.',
  },
  tls_mode: { section: 'tls_mode', label: 'TLS mode', kind: 'choice' },
  no_sni_acknowledged: {
    section: 'rules',
    label: 'Acknowledge clients without SNI',
    kind: 'bool',
    help: 'A no-SNI rule admits clients that name no server; without a source allowlist the server asks for this acknowledgement.',
  },
  silent_client_acknowledged: {
    section: 'rules',
    label: 'Acknowledge clients that send nothing',
    kind: 'bool',
    help: 'A silent-client rule admits clients that send no byte before its delay; without a source allowlist the server asks for this acknowledgement.',
  },
  clienthello_timeout_ms: {
    section: 'tls_mode',
    label: 'Read deadline (ms)',
    kind: 'optional',
    empty: 'server default',
    help: 'How long a client has, from accept, to send a whole ClientHello, or on a detecting stream the bytes that tell its protocol.',
  },
  load_balancing: {
    section: 'balancing',
    label: 'Load balancing',
    kind: 'choice',
    help: 'Consistent hash keys on the client address; Peak EWMA weighs connect latency, so a TCP stream only; power of two choices counts a UDP session as a connection.',
  },
  connect_timeout_ms: { section: 'timeouts', label: 'Connect timeout (ms)', kind: 'int', empty: 'server default' },
  idle_timeout_s: { section: 'timeouts', label: 'Idle timeout (s)', kind: 'int', empty: 'server default' },
  total_timeout_s: { section: 'timeouts', pairsWithPrevious: true, label: 'Total timeout (s)', kind: 'optional', empty: 'no limit' },
  max_connect_attempts: { section: 'balancing', label: 'Connect attempts', kind: 'int', empty: 'server default' },
  backend_keepalive: { section: 'keepalive', label: 'TCP keepalive to backends', kind: 'bool' },
  backend_keepalive_idle_s: { section: 'keepalive', label: 'Keepalive idle (s)', kind: 'int', empty: 'server default' },
  close_on_backend_down: {
    section: 'balancing',
    label: 'Close connections to a backend that goes down',
    kind: 'bool',
    help: 'A backend goes down by its active health check, so this acts only on backends that carry one; on a port range the server refuses it while any linked backend has none.',
  },
  proxy_protocol_send: { section: 'proxy', label: 'Send PROXY protocol', kind: 'choice' },
  proxy_protocol_accept: {
    section: 'proxy',
    label: 'Accept PROXY protocol',
    kind: 'bool',
    help: 'Trusts the client address a peer in the trusted list writes: a wrong list lets that peer pose as any client.',
  },
  proxy_protocol_trusted_cidrs: { section: 'proxy', label: 'Trusted PROXY peers', kind: 'cidrs', empty: '192.0.2.0/24', help: 'CIDRs or addresses.' },
  source_addresses: { section: 'source', label: 'Source addresses', kind: 'lines', empty: 'kernel choice', help: 'Local addresses backend connections leave from, in turn; one per line.' },
  transparent: {
    section: 'source',
    label: 'Transparent (connect from the client address)',
    kind: 'bool',
    help: "Backends see the client's own address, the PROXY-carried one behind a trusted load balancer. Excludes source addresses; needs CAP_NET_RAW or CAP_NET_ADMIN in the workers and policy routing outside Lorica, else the stream fails to bind.",
  },
  allow_local_backend: {
    section: 'source',
    label: 'Allow a local backend',
    kind: 'bool',
    help: "Lets the stream reach a local address of the node (loopback, link-local, localhost or its own), never a reserved port but one: a TCP backend on a loopback address and the node's HTTPS port is the HTTPS hairpin, which always receives a PROXY v2 header (Send PROXY protocol decides for the other backends) and needs no source address and no transparent mode, since it leaves from the node's own loopback.",
  },
  transfer_on_upgrade: {
    section: 'upgrade',
    label: 'Transfer connections on a hot upgrade',
    kind: 'bool',
    help: "Hands the stream's established connections or UDP sessions to the new worker generation, which carries on forwarding them, while the node-wide setting (Settings, Global configuration) is on too; workers mode only. Off, they drain: for clients that must reconnect to pick up new backends or weights, or to keep a sensitive stream draining.",
  },
  upload_rate_bps: { section: 'limits', label: 'Upload rate (bytes/s per connection)', kind: 'optional', empty: 'no limit' },
  download_rate_bps: { section: 'limits', pairsWithPrevious: true, label: 'Download rate (bytes/s per connection)', kind: 'optional', empty: 'no limit' },
  max_connections: { section: 'limits', label: 'Max connections', kind: 'int', perNode: true, empty: 'server default' },
  source_allow_cidrs: {
    section: 'access',
    label: 'Source allowlist',
    kind: 'cidrs',
    empty: '192.168.1.0/24',
    help: 'CIDRs or addresses; when set, every other source is refused.',
  },
  source_deny_cidrs: { section: 'access', label: 'Source denylist', kind: 'cidrs', empty: '203.0.113.0/24', help: 'CIDRs or addresses; a deny entry always wins.' },
  source_max_connections: { section: 'admission', label: 'Max connections per source', kind: 'optional', perNode: true, empty: 'bounded by max connections' },
  max_pending_connections: { section: 'admission', pairsWithPrevious: true, label: 'Max pending connections', kind: 'int', perNode: true, empty: 'server default' },
  source_open_rate: { section: 'admission', label: 'Openings per second per source', kind: 'optional', perNode: true, empty: 'no limit' },
  open_rate: { section: 'admission', pairsWithPrevious: true, label: 'Openings per second', kind: 'optional', perNode: true, empty: 'no limit' },
};

export type UdpField = keyof StreamUdpSettings;

export const UDP_SPECS: Record<UdpField, ScalarSpec> = {
  max_sessions: { label: 'Max sessions', kind: 'int', perNode: true, empty: 'server default', help: "The stream's share of the node's session ceiling." },
  source_session_cap: { pairsWithPrevious: true, label: 'Sessions per source', kind: 'optional', perNode: true, empty: 'server default' },
  requests_per_session: { label: 'Requests per session', kind: 'int', empty: 'server default' },
  responses_per_request: { label: 'Responses per request', kind: 'int', empty: 'server default', help: '0 for a one-way protocol (syslog).' },
  response_bytes_ratio: { pairsWithPrevious: true, label: 'Response bytes per request byte', kind: 'int', empty: 'server default' },
  unbounded_responses: {
    label: 'Unbounded responses',
    kind: 'bool',
    help: 'Lifts both response bounds: a backend may send any amount back, which a spoofed source can turn into reflection.',
  },
  source_datagram_rate: { label: 'Datagrams per second per source', kind: 'int', perNode: true, empty: 'server default' },
  source_byte_rate: { pairsWithPrevious: true, label: 'Bytes per second per source', kind: 'int', perNode: true, empty: 'server default' },
  max_datagram_bytes: { label: 'Max datagram bytes', kind: 'int', empty: 'server default' },
};

/**
 * The scalar fields `section` of `tab` shows for a stream taking
 * `fields`, in display order and in rows: one control each, or two side
 * by side where the second `pairsWithPrevious`. A field the stream does
 * not take is left out, and so is an `editOnly` one on a create.
 */
export function scalarRows(
  tab: StreamTab,
  section: StreamSection,
  fields: ReadonlySet<StreamField>,
  creating: boolean,
): ScalarField[][] {
  const keys = (Object.keys(FIELD_TAB) as StreamField[]).filter(
    (field): field is ScalarField =>
      FIELD_TAB[field] === tab &&
      field in SCALAR_SPECS &&
      SCALAR_SPECS[field as ScalarField].section === section &&
      fields.has(field) &&
      !(creating && SCALAR_SPECS[field as ScalarField].editOnly),
  );
  return pairRows(keys, SCALAR_SPECS);
}

/** `keys` in rows: a key whose spec `pairsWithPrevious` joins the row of the key before it, if that one is alone. */
export function pairRows<K extends string>(keys: readonly K[], specs: Record<K, ScalarSpec>): K[][] {
  const rows: K[][] = [];
  for (const key of keys) {
    const last = rows[rows.length - 1];
    if (specs[key].pairsWithPrevious && last?.length === 1) last.push(key);
    else rows.push([key]);
  }
  return rows;
}

/** The label a control shows: every cap says it applies per node (12.6 D-k). */
export function labelOf(spec: ScalarSpec): string {
  return spec.perNode ? `${spec.label} (per node)` : spec.label;
}

/** The choices of each `choice` field, the stream's protocol narrowing two of them (12.5 D-l). */
const PROXY_SEND: Record<StreamProxyProtocol, string> = { off: 'Off', v1: 'v1', v2: 'v2' };
const PROTOCOLS: Record<StreamProtocol, string> = { tcp: 'TCP', udp: 'UDP' };
const TLS_MODES: Record<StreamTlsMode, string> = {
  none: 'None (forward bytes)',
  passthrough: 'Passthrough (route on SNI)',
  terminate: 'Terminate',
  detect: 'Detect (route on the protocol)',
};

/** What a rule of each matcher kind matches, as its select offers it. */
export const MATCHER_KIND_LABELS: Record<StreamMatcherKind, string> = {
  tls: 'Server names (TLS)',
  no_sni: 'TLS clients naming no server',
  http1: 'HTTP/1.x',
  http2: 'HTTP/2 (prior knowledge)',
  ssh: 'SSH',
  postgresql: 'PostgreSQL',
  rdp: 'RDP',
  openvpn: 'OpenVPN over TCP',
  silent_client: 'Clients that send nothing',
};

/**
 * Why the server will refuse `rules` for holding a silent-client rule
 * beside a kind whose clients may wait for the server before sending
 * (the list Rust renders), or `null`. A hint beside the rules: the
 * form refuses nothing itself.
 */
export function silentClientConflict(rules: readonly RuleDraft[]): string | null {
  if (!rules.some((rule) => rule.kind === 'silent_client')) return null;
  const waiting: readonly StreamMatcherKind[] = STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT;
  const beside = waiting.filter((kind) => rules.some((rule) => rule.kind === kind));
  if (beside.length === 0) return null;
  const named = beside.map((kind) => MATCHER_KIND_LABELS[kind]).join(' and ');
  return `A client of ${named} may wait for the server before it sends, so it would be taken for a silent one: the server refuses a silent-client rule beside it.`;
}

export function choicesOf(field: ScalarField, protocol: StreamProtocol): { value: string; label: string }[] {
  const pairs = (record: Record<string, string>) => Object.entries(record).map(([value, label]) => ({ value, label }));
  switch (field) {
    case 'protocol':
      return pairs(PROTOCOLS);
    case 'tls_mode':
      return pairs(TLS_MODES);
    case 'load_balancing':
      // Peak EWMA weighs connect latency, which a UDP session has not.
      return pairs(LOAD_BALANCING_LABELS).filter((c) => protocol === 'tcp' || c.value !== 'peak_ewma');
    case 'proxy_protocol_send':
      // A UDP stream sends v2 per datagram; v1 is text over a connection.
      return pairs(PROXY_SEND).filter((c) => protocol === 'tcp' || c.value !== 'v1');
    default:
      return [];
  }
}

// --- The draft the drawer edits ---

/** `null` is an empty input: the server default, no limit, or on a create a boolean left to the server. */
export type DraftValue = string | number | boolean | null;

export interface RuleDraft {
  name: string;
  kind: StreamMatcherKind;
  /** One per line. */
  server_names: string;
  alpn: string;
  /** A silent client's delay; `null` for the server default. */
  after_ms: number | null;
  backend_ids: string[];
  backup_backend_ids: string[];
  backend_max_active: Record<string, number | null>;
}

export interface StreamDraft {
  scalars: Record<ScalarField, DraftValue>;
  /** Node names, comma-separated, as the route form holds them; empty for every node. */
  nodeSelector: string;
  backend_ids: string[];
  backup_backend_ids: string[];
  backend_max_active: Record<string, number | null>;
  rules: RuleDraft[];
  udp: Record<UdpField, DraftValue>;
  /** `requests_per_session` is `null` for no bound, which an empty input cannot say: it means the default. */
  udpRequestsUnbounded: boolean;
  /** `''` for no country list. */
  geoipMode: GeoIpMode | '';
  /** Comma-separated codes, the country picker's shape. */
  geoipCountries: string;
  certificateIds: string[];
  clientAuth: boolean;
  clientAuthCaPem: string;
  clientAuthRequired: boolean;
  clientAuthOrganizations: string;
  upstreamTls: boolean;
  upstreamServerName: StreamUpstreamServerName['mode'] | '';
  upstreamFixedName: string;
  upstreamCaPem: string;
  upstreamSkipVerify: boolean;
  upstreamClientCertificateId: string;
  upstreamAlpn: string;
}

const lines = (list: readonly string[]) => list.join('\n');

function emptyScalars(): Record<ScalarField, DraftValue> {
  const scalars = {} as Record<ScalarField, DraftValue>;
  for (const field of Object.keys(SCALAR_SPECS) as ScalarField[]) {
    const kind = SCALAR_SPECS[field].kind;
    scalars[field] = kind === 'lines' || kind === 'cidrs' || kind === 'text' ? '' : null;
  }
  return scalars;
}

function emptyUdp(): Record<UdpField, DraftValue> {
  const udp = {} as Record<UdpField, DraftValue>;
  for (const field of Object.keys(UDP_SPECS) as UdpField[]) udp[field] = null;
  return udp;
}

/**
 * A create's draft: a TCP stream on every address, nothing else set, so
 * every field the operator leaves alone takes the server default.
 */
export function newDraft(): StreamDraft {
  const scalars = emptyScalars();
  scalars.protocol = 'tcp';
  scalars.listen_address = '0.0.0.0';
  return {
    scalars,
    nodeSelector: '',
    backend_ids: [],
    backup_backend_ids: [],
    backend_max_active: {},
    rules: [],
    udp: emptyUdp(),
    udpRequestsUnbounded: false,
    geoipMode: '',
    geoipCountries: '',
    certificateIds: [],
    clientAuth: false,
    clientAuthCaPem: '',
    clientAuthRequired: false,
    clientAuthOrganizations: '',
    upstreamTls: false,
    upstreamServerName: '',
    upstreamFixedName: '',
    upstreamCaPem: '',
    upstreamSkipVerify: false,
    upstreamClientCertificateId: '',
    upstreamAlpn: '',
  };
}

export function emptyRule(): RuleDraft {
  return {
    name: '',
    kind: 'tls',
    server_names: '',
    alpn: '',
    after_ms: null,
    backend_ids: [],
    backup_backend_ids: [],
    backend_max_active: {},
  };
}

/** An edit's draft: every field as stored. */
export function draftOf(stream: StreamResponse): StreamDraft {
  const scalars = emptyScalars();
  for (const field of Object.keys(SCALAR_SPECS) as ScalarField[]) {
    const value = stream[field];
    scalars[field] = Array.isArray(value) ? lines(value) : value;
  }
  // A single port is stored as last = first; the form shows it empty.
  if (stream.port_last === stream.port_first) scalars.port_last = null;
  const udp = emptyUdp();
  if (stream.udp) {
    for (const field of Object.keys(UDP_SPECS) as UdpField[]) udp[field] = stream.udp[field];
  }
  const upstream = stream.upstream_tls;
  const auth = stream.tls_terminate?.client_auth ?? null;
  return {
    scalars,
    nodeSelector: stream.node_selector.join(', '),
    backend_ids: [...stream.backend_ids],
    backup_backend_ids: [...stream.backup_backend_ids],
    backend_max_active: { ...stream.backend_max_active },
    rules: stream.match_rules.map((rule) => ({
      name: rule.name,
      kind: rule.matcher.kind,
      server_names: rule.matcher.kind === 'tls' ? lines(rule.matcher.server_names) : '',
      alpn: rule.matcher.kind === 'tls' || rule.matcher.kind === 'no_sni' ? lines(rule.matcher.alpn ?? []) : '',
      after_ms: rule.matcher.kind === 'silent_client' ? (rule.matcher.after_ms ?? null) : null,
      backend_ids: [...(rule.backend_ids ?? [])],
      backup_backend_ids: [...(rule.backup_backend_ids ?? [])],
      backend_max_active: { ...(rule.backend_max_active ?? {}) },
    })),
    udp,
    udpRequestsUnbounded: stream.udp !== null && stream.udp.requests_per_session === null,
    geoipMode: stream.geoip?.mode ?? '',
    geoipCountries: (stream.geoip?.countries ?? []).join(','),
    certificateIds: [...(stream.tls_terminate?.certificate_ids ?? [])],
    clientAuth: auth !== null,
    clientAuthCaPem: auth?.ca_cert_pem ?? '',
    clientAuthRequired: auth?.required ?? false,
    clientAuthOrganizations: lines(auth?.allowed_organizations ?? []),
    upstreamTls: upstream !== null,
    upstreamServerName: upstream?.server_name?.mode ?? '',
    upstreamFixedName: upstream?.server_name?.mode === 'fixed' ? upstream.server_name.name : '',
    upstreamCaPem: upstream?.ca_cert_pem ?? '',
    upstreamSkipVerify: upstream?.skip_verify ?? false,
    upstreamClientCertificateId: upstream?.client_certificate_id ?? '',
    upstreamAlpn: lines(upstream?.alpn ?? []),
  };
}

/** The protocol and TLS mode a draft is for; a TLS mode is TCP only. */
export function shapeOf(draft: StreamDraft): { protocol: StreamProtocol; tlsMode: StreamTlsMode } {
  const protocol = draft.scalars.protocol === 'udp' ? 'udp' : 'tcp';
  const mode = draft.scalars.tls_mode;
  const tlsMode = protocol === 'tcp' ? (STREAM_TLS_MODES.find((m) => m === mode) ?? 'none') : 'none';
  return { protocol, tlsMode };
}

/**
 * Whether the stream the save would leave drains on a hot upgrade
 * whatever its transfer setting says: `Stream::drains_on_upgrade`, TLS
 * it terminates or originates, read from the draft's own fields.
 */
export function draftDrainsOnUpgrade(draft: StreamDraft): boolean {
  const { protocol, tlsMode } = shapeOf(draft);
  return tlsMode === 'terminate' || (fieldsFor(protocol, tlsMode).has('upstream_tls') && draft.upstreamTls);
}

/**
 * The fields the form shows for `draft`, and the only ones a save
 * sends: `fieldsFor` its shape, less `transfer_on_upgrade` on a stream
 * that drains on upgrade, where the server accepts it but it decides
 * nothing (Story 12.16).
 */
export function draftFields(draft: StreamDraft): ReadonlySet<StreamField> {
  const { protocol, tlsMode } = shapeOf(draft);
  const fields = new Set(fieldsFor(protocol, tlsMode));
  if (draftDrainsOnUpgrade(draft)) fields.delete('transfer_on_upgrade');
  return fields;
}

function splitLines(value: DraftValue | string): string[] {
  return String(value ?? '')
    .split('\n')
    .map((s) => s.trim())
    .filter((s) => s !== '');
}

function caps(record: Record<string, number | null>, linked: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const id of linked) {
    const cap = record[id];
    if (typeof cap === 'number') out[id] = cap;
  }
  return out;
}

/** The matcher a rule's draft writes: each kind with its own fields only, an empty delay left to the server. */
function matcherOf(rule: RuleDraft): StreamMatcher {
  switch (rule.kind) {
    case 'tls':
      return { kind: 'tls', server_names: splitLines(rule.server_names), alpn: splitLines(rule.alpn) };
    case 'no_sni':
      return { kind: 'no_sni', alpn: splitLines(rule.alpn) };
    case 'silent_client':
      return typeof rule.after_ms === 'number' ? { kind: 'silent_client', after_ms: rule.after_ms } : { kind: 'silent_client' };
    default:
      return { kind: rule.kind };
  }
}

function ruleOf(rule: RuleDraft): StreamMatchRule {
  const linked = [...rule.backend_ids, ...rule.backup_backend_ids];
  return {
    name: rule.name.trim(),
    matcher: matcherOf(rule),
    backend_ids: rule.backend_ids,
    backup_backend_ids: rule.backup_backend_ids,
    backend_max_active: caps(rule.backend_max_active, linked),
  };
}

function udpOf(draft: StreamDraft, mode: 'create' | 'edit'): StreamUdpSettingsInput {
  const out: Record<string, number | boolean | null> = {};
  for (const field of Object.keys(UDP_SPECS) as UdpField[]) {
    const value = draft.udp[field];
    if (field === 'requests_per_session' && draft.udpRequestsUnbounded) {
      out[field] = null;
    } else if (value !== null && value !== '') {
      out[field] = value as number | boolean;
    } else if (mode === 'edit' && UDP_SPECS[field].kind === 'optional') {
      // An emptied optional setting goes back to its default, which is
      // `null` on the wire: left out, an edit keeps the stored value.
      out[field] = null;
    }
  }
  return out as StreamUdpSettingsInput;
}

function scalarOf(field: ScalarField, value: DraftValue, mode: 'create' | 'edit'): { send: boolean; value?: unknown } {
  const spec = SCALAR_SPECS[field];
  switch (spec.kind) {
    case 'text':
      return { send: mode === 'edit' || String(value ?? '').trim() !== '', value: String(value ?? '').trim() };
    case 'lines':
    case 'cidrs': {
      const list = splitLines(value);
      return { send: mode === 'edit' || list.length > 0, value: list };
    }
    case 'int':
    case 'bool':
    case 'choice':
      // Empty: the server default on a create, the stored value on an edit.
      return value === null || value === '' ? { send: false } : { send: true, value };
    case 'optional':
      // Empty is `null`, which the field documents (no limit, or its default).
      return value === null || value === '' ? { send: mode === 'edit', value: null } : { send: true, value };
  }
}

/**
 * Why an edit cannot be sent as it stands, or `null`, with the tab that
 * holds the field. An emptied required number keeps its stored value
 * on an edit; for `requests_per_session` that stored value may be
 * `null`, no bound, so unticking "No bound" with the input left empty
 * would save nothing and leave the stream unbounded. The operator
 * enters the bound instead.
 */
export function editDraftError(draft: StreamDraft): { tab: StreamTab; message: string } | null {
  if (shapeOf(draft).protocol !== 'udp' || draft.udpRequestsUnbounded) return null;
  const requests = draft.udp.requests_per_session;
  if (requests === null || requests === '') {
    return { tab: 'udp', message: 'Requests per session: enter a bound, or tick "No bound on requests per session"' };
  }
  return null;
}

/**
 * The body a save sends: only the fields `draftFields` shows. On an
 * edit, every one of them with its value, except a required number left
 * empty, which keeps its stored value. On a create, only those the
 * operator set, so the server fills the rest.
 */
export function buildBody(draft: StreamDraft, mode: 'create' | 'edit'): UpdateStreamRequest {
  const { protocol } = shapeOf(draft);
  const fields = draftFields(draft);
  const body: Record<string, unknown> = {};
  for (const field of fields) {
    if (field in SCALAR_SPECS) {
      const scalar = field as ScalarField;
      let value = draft.scalars[scalar];
      if (scalar === 'port_last' && (value === null || value === '')) {
        // An empty last port is a single port: on an edit, the update
        // that leaves `port_last` out makes the stream one port.
        continue;
      }
      if (scalar === 'protocol') value = protocol;
      const out = scalarOf(scalar, value, mode);
      if (out.send) body[field] = out.value;
      continue;
    }
    switch (field) {
      case 'node_selector': {
        const nodes = draft.nodeSelector.split(/[,\n]/).map((n) => n.trim()).filter((n) => n !== '');
        if (mode === 'edit' || nodes.length > 0) body[field] = nodes;
        break;
      }
      case 'backend_ids':
        if (mode === 'edit' || draft.backend_ids.length > 0) body[field] = draft.backend_ids;
        break;
      case 'backup_backend_ids':
        if (mode === 'edit' || draft.backup_backend_ids.length > 0) body[field] = draft.backup_backend_ids;
        break;
      case 'backend_max_active': {
        const linked = caps(draft.backend_max_active, [...draft.backend_ids, ...draft.backup_backend_ids]);
        if (mode === 'edit' || Object.keys(linked).length > 0) body[field] = linked;
        break;
      }
      case 'match_rules':
        if (mode === 'edit' || draft.rules.length > 0) body[field] = draft.rules.map(ruleOf);
        break;
      case 'udp': {
        const udp = udpOf(draft, mode);
        if (mode === 'edit' || Object.keys(udp).length > 0) body[field] = udp;
        break;
      }
      case 'geoip':
        if (draft.geoipMode === '') {
          if (mode === 'edit') body[field] = null;
        } else {
          body[field] = {
            mode: draft.geoipMode,
            countries: draft.geoipCountries.split(',').map((c) => c.trim()).filter((c) => c !== ''),
          };
        }
        break;
      case 'tls_terminate':
        if (mode === 'edit' || draft.certificateIds.length > 0 || draft.clientAuth) {
          body[field] = {
            certificate_ids: draft.certificateIds,
            client_auth: draft.clientAuth
              ? {
                  ca_cert_pem: draft.clientAuthCaPem,
                  required: draft.clientAuthRequired,
                  allowed_organizations: splitLines(draft.clientAuthOrganizations),
                }
              : null,
          };
        }
        break;
      case 'upstream_tls':
        if (!draft.upstreamTls) {
          if (mode === 'edit') body[field] = null;
        } else {
          const upstream: Record<string, unknown> = {
            skip_verify: draft.upstreamSkipVerify,
            alpn: splitLines(draft.upstreamAlpn),
            ca_cert_pem: draft.upstreamCaPem.trim() === '' ? null : draft.upstreamCaPem,
            client_certificate_id: draft.upstreamClientCertificateId === '' ? null : draft.upstreamClientCertificateId,
          };
          if (draft.upstreamServerName === 'fixed') {
            upstream.server_name = { mode: 'fixed', name: draft.upstreamFixedName.trim() };
          } else if (draft.upstreamServerName !== '') {
            upstream.server_name = { mode: draft.upstreamServerName };
          }
          body[field] = upstream;
        }
        break;
    }
  }
  return body as UpdateStreamRequest;
}

/** The body of a create: the four fields the server requires are the draft's own. */
export function buildCreateBody(draft: StreamDraft): CreateStreamRequest {
  return buildBody(draft, 'create') as CreateStreamRequest;
}

// --- What the drawer says about the draft ---

function numberOf(value: DraftValue): number | null {
  if (value === null || value === '' || typeof value === 'boolean') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Where the draft listens, as the save would leave it: an emptied
 * address or first port keeps `saved`'s on an edit, an empty last port
 * is a single port. `null` before a create has a port.
 */
function draftEndpoint(draft: StreamDraft, saved: StreamResponse | null): string | null {
  const first = numberOf(draft.scalars.port_first) ?? saved?.port_first ?? null;
  if (first === null) return null;
  const typed = String(draft.scalars.listen_address ?? '').trim();
  const address = typed !== '' ? typed : (saved?.listen_address ?? '0.0.0.0');
  return streamEndpoint(address, first, numberOf(draft.scalars.port_last) ?? first);
}

/** The header's one line, from the draft as it stands: `pg on 0.0.0.0:5432`, or what is set of it. */
export function draftPreview(draft: StreamDraft, saved: StreamResponse | null): string {
  const name = String(draft.scalars.name ?? '').trim();
  const endpoint = draftEndpoint(draft, saved);
  if (name && endpoint) return `${name} on ${endpoint}`;
  return name || endpoint || '';
}

/** The header chips: what the draft arms, among the fields its shape takes. */
export function draftChips(draft: StreamDraft): DrawerChip[] {
  const { protocol, tlsMode } = shapeOf(draft);
  const fields = fieldsFor(protocol, tlsMode);
  const { scalars } = draft;
  const chips: DrawerChip[] = [{ label: PROTOCOLS[protocol], tone: 'blue' }];
  if (tlsMode !== 'none') chips.push({ label: tlsModeBadge(tlsMode), tone: 'green' });
  const first = numberOf(scalars.port_first);
  const last = numberOf(scalars.port_last);
  if (first !== null && last !== null && last > first) chips.push({ label: `${last - first + 1} ports`, tone: 'slate' });
  const send = scalars.proxy_protocol_send;
  if (fields.has('proxy_protocol_send') && (send === 'v1' || send === 'v2')) chips.push({ label: `PROXY ${send} out`, tone: 'purple' });
  if (fields.has('proxy_protocol_accept') && scalars.proxy_protocol_accept === true) chips.push({ label: 'PROXY in', tone: 'purple' });
  const countries = draft.geoipCountries.split(',').map((c) => c.trim()).filter((c) => c !== '');
  if (draft.geoipMode !== '' && countries.length > 0) chips.push({ label: geoipChipLabel(draft.geoipMode, countries), tone: 'orange' });
  const rates: [ScalarField, (n: number) => string][] = [
    ['open_rate', (n) => `Open ${n}/s`],
    ['source_open_rate', (n) => `Open ${n}/s per source`],
    ['upload_rate_bps', (n) => `Up ${n} B/s`],
    ['download_rate_bps', (n) => `Down ${n} B/s`],
  ];
  for (const [field, label] of rates) {
    const n = numberOf(scalars[field]);
    if (fields.has(field) && n !== null) chips.push({ label: label(n), tone: 'teal' });
  }
  return chips;
}

/**
 * The changes of an edit with a large blast radius if saved by mistake,
 * one sentence each, for the drawer's footer.
 */
export function riskyDraftChanges(saved: StreamResponse, draft: StreamDraft): string[] {
  const risks: string[] = [];
  const before = { protocol: saved.protocol, tlsMode: saved.protocol === 'udp' ? 'none' : saved.tls_mode };
  const after = shapeOf(draft);
  if (before.protocol !== after.protocol) {
    risks.push(
      `Protocol: ${PROTOCOLS[before.protocol]} -> ${PROTOCOLS[after.protocol]}. Saving resets every setting the old protocol held that the new one does not take: the UDP settings, the rules and the termination, and the TCP settings UDP keeps at their default.`,
    );
  } else if (before.tlsMode !== after.tlsMode) {
    risks.push(
      `TLS mode: ${TLS_MODES[before.tlsMode]} -> ${TLS_MODES[after.tlsMode]}. Saving resets every setting the old mode held that the new one does not take: the rules and their acknowledgements, the termination, or the stream-level backends.`,
    );
  }
  const was = streamEndpoint(saved.listen_address, saved.port_first, saved.port_last);
  const will = draftEndpoint(draft, saved);
  if (will !== null && will !== was) {
    risks.push(`Listener: ${was} -> ${will}. Clients still pointed at the old address or port can no longer connect.`);
  }
  if (saved.enabled && draft.scalars.enabled === false) {
    risks.push('Stream disabled: its listeners close on every node, so it takes no new client; its ports stay reserved.');
  }
  return risks;
}
