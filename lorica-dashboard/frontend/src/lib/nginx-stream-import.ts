/**
 * The nginx `stream {}` importer (Story 12.17): turns what
 * `parseNginxConfig` read inside `stream {}` into stream and backend
 * drafts and per-line diagnostics, by the directive map of
 * `nginx-stream-map.ts`.
 *
 * Every stream `server` becomes one stream per `listen` line, every
 * upstream `server` a backend draft. The drafts are the bodies of the
 * creates the wizard sends, with one difference: a stream links its
 * backends by the backend drafts' `key`, which the apply replaces with
 * the id each create answers. What the server would refuse is predicted
 * where the import can know it, by rules held to Rust by rendered
 * vectors: a value outside a range is clamped to it with a warning
 * (`stream-import-rules.ts`), a shape the server refuses is a blocker,
 * and an attachment it refuses is a refusal shown on the stream
 * (`stream-attachments.ts`). What the importer decides itself is which
 * field a directive reaches, by `fieldsFor` and `choicesOf` of the
 * stream form, the rule of D6, by `udpStreamNeedsSourceLimit`, and which
 * existing backend an upstream server may reuse.
 *
 * Fail closed: an imported stream is never more open, and trusts no
 * more, than the nginx original. Where the import cannot say what nginx
 * says (a refused access entry, a CA file it does not read, a name it
 * cannot hold), the stream carries a question the operator answers in
 * the preview (`StreamImportAnswers`), or leaves the stream out.
 *
 * @module nginx-stream-import
 * @author Romain G.
 * @license Apache-2.0
 */

import type {
  BackendResponse,
  CertificateResponse,
  CreateBackendRequest,
  CreateStreamRequest,
  StreamLoadBalancing,
  StreamMatchRule,
  StreamProtocol,
  StreamTlsMode,
  StreamUdpSettingsInput,
  StreamUpstreamTls,
  StreamResponse,
  RouteResponse,
} from './api';
import type {
  NginxDiagnostic,
  NginxDirective,
  NginxParseResult,
  NginxStreamMap,
  NginxStreamParam,
  NginxStreamServer,
  NginxStreamUpstream,
} from './nginx-parser';
import { parseNginxSize } from './nginx-parser';
import { streamDirectiveEntry, type NginxStreamContext, type NginxStreamDirectiveEntry } from './nginx-stream-map';
import { choicesOf, fieldsFor, type StreamField } from './stream-form';
import { udpStreamNeedsSourceLimit } from './stream-exposure';
import { IP_REFUSAL_REASONS, parseIpNetwork, readIp, readIpOrRefusal, type IpNetwork } from './ip-parse';
import { canonicalNetwork, networkCoveredBy, networksOverlap, readSourceCidr, trustedCidrRefusal } from './stream-cidrs';
import {
  attachmentBackendOf,
  attachmentLinksOf,
  attachmentReason,
  attachmentRouteLinksOf,
  attachmentStreamOf,
  backendAddressHost,
  backendAddressKey,
  checkBackendAttachments,
  isPortlessBackendAddress,
  needsLocalBackendFlag,
  type AttachmentStreamSource,
} from './stream-attachments';
import {
  canonicalServerName,
  clampToRange,
  fixedServerNameRefusal,
  inRange,
  listenAddressesConflict,
  listenAddressRefusal,
  pemBundleRefusal,
  serverNameRefusal,
  tlsModeRequiresRules,
  upstreamTlsRefusal,
  type StreamRangedField,
} from './stream-import-rules';
import { BACKEND_WEIGHT_MAX, BACKEND_WEIGHT_MIN } from './bench-limits.generated';
import {
  STREAM_FIELD_RANGES,
  STREAM_MATCH_RULE_NAME_MAX_LEN,
  STREAM_NAME_CHARACTERS,
  STREAM_NAME_MAX_LEN,
  STREAM_RULE_SERVER_NAMES_MAX,
  STREAM_SERVER_NAMES_MAX,
  type StreamAttachmentBackend,
  type StreamAttachmentLink,
  type StreamAttachmentStream,
} from './stream-vocabulary.generated';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** A stored certificate, as the importer matches a path against it. */
export type ImportCertificate = Pick<CertificateResponse, 'id' | 'domain' | 'san_domains'>;

export interface StreamImportContext {
  /** The names of the streams that exist: a generated name is unique against them. */
  existingStreamNames: readonly string[];
  /** The stored certificates a certificate path is matched against. */
  certificates: readonly ImportCertificate[];
  /** What exists already, which a backend draft may reuse; absent, every backend draft is created. */
  existing?: ExistingConfig;
  /** What the HTTP side of the same import creates and links, applied before the streams. */
  http?: HttpImportPlan;
  /** The certificate the operator chose for a path in the preview, by path, over the path's own match. */
  certificateChoices?: Readonly<Record<string, string>>;
  /** The streams the operator leaves out of the apply, by name: their links count in no reuse decision, refusal or listener check. */
  excludedStreams?: readonly string[];
}

/**
 * What the HTTP side of the same import creates before the streams are
 * applied: a backend it creates is a reuse candidate for a backend draft
 * at the same address, as a stored one is, so one import creates each
 * address once; its route links count against the attachment rule as
 * the server will hold them when the streams are created.
 */
export interface HttpImportPlan {
  /** The create bodies of the backends it creates. */
  backends: readonly CreateBackendRequest[];
  /**
   * The backend links of the routes it creates, as `route_backends` will
   * hold them (a route's own list, not its path rules'): a stored
   * backend by id, a backend it creates by address.
   */
  routeLinks: readonly {
    /** The route's label, its hostname and path. */
    route: string;
    backend: { id: string } | { address: string };
  }[];
}

/**
 * The stored configuration the import is checked against. A list the
 * API did not answer is `null`, and what it would have decided blocks
 * the streams it concerns (`stored_lists_unread`) rather than pass
 * unchecked: the backends, every stream linking one; the streams, every
 * stream, whose name and listener go unchecked; the routes, every
 * stream linking a backend that exists.
 */
export interface ExistingConfig {
  backends: readonly BackendResponse[] | null;
  streams: readonly (AttachmentStreamSource & Pick<StreamResponse, 'listen_address'>)[] | null;
  routes: readonly Pick<RouteResponse, 'id' | 'backends'>[] | null;
}

/**
 * Why a stream draft cannot be applied as it stands: the preview asks the
 * operator for what is missing. The first group follows from the create
 * body (`streamBlockers`) and is recomputed after every answer; the
 * second is what the import could not carry (`StreamImportDraft.questions`),
 * settled by an answer (`StreamImportAnswers`) or not at all.
 */
export type StreamImportBlocker =
  /** D6: a UDP stream on an exposed address with no source allowlist and no explicit cap within the bound. */
  | { kind: 'udp_exposed'; message: string }
  /** A terminating stream with no certificate chosen. */
  | { kind: 'certificate'; message: string }
  /** PROXY accept with no trusted peer (`set_real_ip_from`). */
  | { kind: 'proxy_trusted_cidrs'; message: string }
  /** A backend on a local or cloud instance metadata address: the operator acknowledges it, which sets `allow_local_backend`. */
  | { kind: 'local_backend'; message: string; addresses: string[] }
  /** A TLS mode the server refuses without a rule, and no rule. */
  | { kind: 'no_rule'; message: string }
  /** Server names of the rules the server refuses: too many, or one claimed twice. */
  | { kind: 'rule_names'; message: string }
  /** Upstream TLS the server refuses as combined: a client certificate presented to a backend not verified. */
  | { kind: 'upstream_tls_refused'; message: string }
  /** An answer the server would refuse: it is not applied, and what it answers stays open. */
  | { kind: 'invalid_answer'; message: string }
  /**
   * A stored list the stream is judged against could not be read (see
   * `ExistingConfig`): the stream waits for a reload. `addresses` names
   * the backends concerned, empty when the whole stream is.
   */
  | { kind: 'stored_lists_unread'; message: string; addresses: string[] }
  /** An `include` the stream reads, not pasted yet. */
  | { kind: 'unresolved_include'; message: string; line: number }
  /** A stored stream, or one before it in this import, listens on the same socket: the server refuses the second. */
  | { kind: 'listener_taken'; message: string }
  /**
   * An `allow` or `deny` entry Lorica refuses, whose loss would admit
   * clients nginx refuses or refuse clients it admits. A non-empty source
   * allowlist settles it; so does a deny list covering every network of
   * `denyCover`, when that is not `null`: the networks the refused deny
   * entries name and the imported deny entries, each as a client is
   * judged in it. `null` where no deny list can stand for what is lost (a
   * refused allow, or a deny entry naming no network Lorica reads).
   */
  | { kind: 'access_refused'; message: string; entries: string[]; denyCover: IpNetwork[] | null }
  /** Client certificates verified (`ssl_verify_client`): the CA the clients chain to settles it. */
  | { kind: 'client_ca'; message: string }
  /** Backends verified (`proxy_ssl_verify on`): the CA they chain to settles it. */
  | { kind: 'upstream_ca'; message: string }
  /** A name nginx verifies the backends against that Lorica cannot hold: the name settles it. */
  | { kind: 'upstream_name'; message: string }
  /** A revocation list Lorica does not read beside a verification: the operator's acknowledgement settles it. */
  | { kind: 'revocation_list'; message: string };

/**
 * The operator's answers to a stream's blockers in the preview. Each is
 * checked as the server checks the field it fills; an answer it would
 * refuse is not applied and raises `invalid_answer`.
 */
export interface StreamImportAnswers {
  /** The local backend acknowledged. */
  allow_local_backend?: boolean;
  /** The source allowlist, over the imported one. */
  source_allow_cidrs?: string[];
  /** The source deny list, over the imported one. */
  source_deny_cidrs?: string[];
  /** D6: a per-source session cap. */
  source_session_cap?: number | null;
  /** The peers trusted to send the PROXY header. */
  proxy_protocol_trusted_cidrs?: string[];
  /** The CA (PEM) client certificates chain to, for `client_ca`. */
  client_ca_pem?: string;
  /** The CA (PEM) the backends' certificates chain to: verification on, for `upstream_ca` and `upstream_tls_refused`. */
  upstream_ca_pem?: string;
  /** The name the backends are verified against, for `upstream_name`. */
  upstream_server_name?: string;
  /** No client certificate presented to the backends, for `upstream_tls_refused`. */
  drop_client_certificate?: boolean;
  /** The revocation list not read acknowledged, for `revocation_list`. */
  revocation_acknowledged?: boolean;
}

/** A certificate path of the configuration and the stored certificates it may name. */
export interface CertificateChoice {
  /** `tls_terminate` for `ssl_certificate`, `upstream_client` for `proxy_ssl_certificate`. */
  target: 'tls_terminate' | 'upstream_client';
  path: string;
  line: number;
  /** The ids of the certificates whose domain or a SAN the path names, in the order given. */
  candidates: string[];
  /** The id in use: the operator's choice, else the only candidate; `null` when neither. */
  selected: string | null;
}

export interface StreamImportDraft {
  /** The create body; its backend links hold backend draft keys. */
  request: CreateStreamRequest;
  /** Line of the stream `server` opener. */
  serverLine: number;
  /** Line of the `listen` the stream comes from. */
  listenLine: number;
  certificates: CertificateChoice[];
  /** What keeps the draft from being applied as it stands: `streamBlockers` of its body, an invalid answer, and the questions not settled. */
  blockers: StreamImportBlocker[];
  /** What the import could not carry, each settled by an answer or a reload (the second group of `StreamImportBlocker`). */
  questions: StreamImportBlocker[];
  /**
   * What the server would refuse of the stream as the attachment rule
   * reads it (a local backend aside, which is a blocker): applying it
   * shows that refusal on the item.
   */
  refusals: string[];
}

export interface BackendImportDraft {
  /** The address, with `#2`, `#3` for a second draft at one address. Stream links name it. */
  key: string;
  /** The protocol of the streams it serves: a UDP stream's backend serves no TCP stream. */
  protocol: StreamProtocol;
  request: CreateBackendRequest;
  /** The upstream `server` or `proxy_pass` lines it comes from. */
  lines: number[];
  /** The stored backend at the same address the draft reuses, every attachment rule allowing it; `null` when it reuses none. */
  existingId: string | null;
  /**
   * Whether the draft reuses the backend the HTTP side of this import
   * creates at its address ({@link HttpImportPlan}), every attachment
   * rule allowing it: the apply creates nothing for it and links the id
   * that create answers. A draft that reuses neither creates one.
   */
  reusesHttpBackend: boolean;
  /** The backends at the same address not reused, each with why: a stored one by id, the HTTP side's by `http:` and its address. */
  notReused: { id: string; reason: string }[];
}

/** What the wizard shows beside one line of the configuration. */
export interface StreamLineAnnotation {
  line: number;
  directive: string;
  kind: 'mapped' | 'reported' | 'unknown';
  text: string;
}

export interface NginxStreamImport {
  streams: StreamImportDraft[];
  backends: BackendImportDraft[];
  diagnostics: NginxDiagnostic[];
  annotations: StreamLineAnnotation[];
  /**
   * Whether the reuse of stored backends and the `refusals` were judged
   * against every stored backend, stream and route; false when a list
   * could not be read, which blocks the streams it would have decided
   * (`stored_lists_unread`).
   */
  attachmentsChecked: boolean;
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

const DURATION_UNITS_MS: Record<string, number> = {
  ms: 1,
  '': 1000,
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
  M: 2_592_000_000,
  y: 31_536_000_000,
};

/**
 * An nginx time in milliseconds: one or more `<n><unit>` parts (`1m30s`,
 * `500ms`), a bare number in seconds. `null` when it is no time.
 */
export function parseNginxDurationMs(value: string): number | null {
  const text = value.trim();
  if (text === '') return null;
  // One part per step, each read once: the time taken grows with the
  // length of the value, whatever it holds.
  const part = /(\d+)(ms|[smhdwMy])?\s*/y;
  let total = 0;
  while (part.lastIndex < text.length) {
    const match = part.exec(text);
    if (!match) return null;
    total += Number(match[1]) * DURATION_UNITS_MS[match[2] ?? ''];
  }
  return total;
}

/** An nginx size in bytes (`10k`, `1m`), or `null` when it is no size. */
function parseSize(value: string): number | null {
  return /^\d+[kKmMgG]?$/.test(value.trim()) ? parseNginxSize(value) : null;
}

/** A positive integer, or `null`. */
function parseCount(value: string): number | null {
  return /^\d+$/.test(value.trim()) ? Number(value.trim()) : null;
}

/**
 * Why `text` is no address of `family` a stream takes, or null when it
 * is one: what keeps Rust's `IpAddr` from reading it, a name, or the
 * other family.
 */
function addressRefusal(text: string, family: 4 | 6): string | null {
  const ip = readIpOrRefusal(text);
  if (ip === 'not_an_address') return `"${text}" is no IP address: a Lorica stream listens on an address, not a name`;
  if (typeof ip === 'string') return `"${text}" is no address Lorica reads: ${IP_REFUSAL_REASONS[ip]}`;
  if (family === 6 && 'v4' in ip) return `"${text}" is no IPv6 address`;
  if (family === 4 && 'v6' in ip) return `"${text}" is an IPv6 address: write it in brackets, [${text}]`;
  return null;
}

/** Whether `text` is an unspecified address, of either family. */
function isUnspecified(text: string): boolean {
  const ip = readIp(text);
  return ip !== null && ('v4' in ip ? ip.v4 : ip.v6).every((part) => part === 0);
}

// ---------------------------------------------------------------------------
// listen
// ---------------------------------------------------------------------------

interface ParsedListen {
  address: string;
  ipv6: boolean;
  portFirst: number;
  portLast: number;
  udp: boolean;
  ssl: boolean;
  proxyProtocol: boolean;
  /** Every other parameter. */
  others: NginxStreamParam[];
}

function parsePorts(text: string): [number, number] | null {
  const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(text);
  if (!match) return null;
  const first = Number(match[1]);
  const last = match[2] === undefined ? first : Number(match[2]);
  if (first < 1 || last > 65535 || last < first) return null;
  return [first, last];
}

/** A `listen` value, or the reason it cannot be a Lorica stream. */
function parseListen(value: string): ParsedListen | string {
  const [spec = '', ...words] = value.split(/\s+/).filter(Boolean);
  if (spec.startsWith('unix:')) return 'a Unix socket listener has no Lorica equivalent';
  let address = '0.0.0.0';
  let ports: string;
  let ipv6 = false;
  if (spec.startsWith('[')) {
    const close = spec.indexOf(']');
    if (close === -1 || spec[close + 1] !== ':') return `"${spec}" names no port`;
    address = spec.slice(1, close);
    ports = spec.slice(close + 2);
    const refusal = addressRefusal(address, 6);
    if (refusal) return refusal;
    ipv6 = true;
  } else if (spec.includes(':')) {
    const cut = spec.lastIndexOf(':');
    const host = spec.slice(0, cut);
    ports = spec.slice(cut + 1);
    if (host !== '*') {
      const refusal = addressRefusal(host, 4);
      if (refusal) return refusal;
      address = host;
    }
  } else if (/^[\d-]+$/.test(spec)) {
    ports = spec;
  } else {
    return `"${spec}" names no port`;
  }
  const refused = listenAddressRefusal(address);
  if (refused) return refused;
  const range = parsePorts(ports);
  if (!range) return `"${ports}" is no port or port range`;
  const params = words.map((word): NginxStreamParam => {
    const eq = word.indexOf('=');
    return eq === -1 ? { name: word, value: null } : { name: word.slice(0, eq), value: word.slice(eq + 1) };
  });
  const has = (name: string) => params.some((p) => p.name === name);
  return {
    address,
    ipv6,
    portFirst: range[0],
    portLast: range[1],
    udp: has('udp'),
    ssl: has('ssl'),
    proxyProtocol: has('proxy_protocol'),
    others: params.filter((p) => !['udp', 'ssl', 'proxy_protocol'].includes(p.name)),
  };
}

// ---------------------------------------------------------------------------
// Names and certificates
// ---------------------------------------------------------------------------

const NAME_CHARACTERS: ReadonlySet<string> = new Set(STREAM_NAME_CHARACTERS);

/**
 * `text` in the alphabet the server takes in stream and rule names
 * (`STREAM_NAME_CHARACTERS`): lowercased, each run of other characters
 * one `-`, none at either end.
 */
function nameWords(text: string): string {
  return [...text.toLowerCase()]
    .map((c) => (NAME_CHARACTERS.has(c) ? c : '-'))
    .join('')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** `base` cut to `max`, or with the first `-<n>` suffix that is not in `taken`. */
function uniqueName(base: string, taken: Set<string>, max: number): string {
  const root = base || 'stream';
  let candidate = root.slice(0, max);
  for (let n = 2; taken.has(candidate); n++) {
    const suffix = `-${n}`;
    candidate = root.slice(0, Math.max(1, max - suffix.length)) + suffix;
  }
  taken.add(candidate);
  return candidate;
}

/** A host name as a certificate names it, without case, a trailing dot or a leading wildcard label. */
function bareName(name: string): string {
  return name.toLowerCase().replace(/\.$/, '').replace(/^(\*|_|wildcard|star)\./, '');
}

/**
 * The names a certificate path carries: each directory, the file name,
 * and the file name without its extensions and a trailing `fullchain`,
 * `chain`, `cert`, `crt` or `bundle` word (`/etc/letsencrypt/live/
 * example.com/fullchain.pem` names `example.com`, `/etc/ssl/
 * example.com.crt` too).
 */
function pathNames(path: string): Set<string> {
  const names = new Set<string>();
  for (const segment of path.split(/[/\\]/).filter(Boolean)) {
    let stem = segment.toLowerCase();
    names.add(bareName(stem));
    for (let previous = ''; previous !== stem; ) {
      previous = stem;
      stem = stem.replace(/\.(pem|crt|cer|cert|key)$/, '').replace(/[._-](fullchain|chain|cert|crt|bundle)$/, '');
    }
    names.add(bareName(stem));
  }
  return names;
}

/**
 * The stored certificates `path` names: those whose domain or a SAN is a
 * directory or the file name of the path, wildcards compared on the name
 * under them. The operator confirms or picks among them in the preview.
 */
export function certificateCandidates(path: string, certificates: readonly ImportCertificate[]): string[] {
  const names = pathNames(path);
  return certificates
    .filter((cert) => [cert.domain, ...cert.san_domains].some((name) => names.has(bareName(name))))
    .map((cert) => cert.id);
}

// ---------------------------------------------------------------------------
// Blockers
// ---------------------------------------------------------------------------

/** The address of a backend draft from its key: the address, `#<n>` appended for a second draft at it. */
export function backendDraftAddress(key: string): string {
  return key.replace(/#\d+$/, '');
}

/** Every backend key or id a stream body links, at the stream level and in its rules, each once. */
export function linkedBackendKeys(request: CreateStreamRequest): string[] {
  const keys = [
    ...(request.backend_ids ?? []),
    ...(request.backup_backend_ids ?? []),
    ...(request.match_rules ?? []).flatMap((rule) => [...(rule.backend_ids ?? []), ...(rule.backup_backend_ids ?? [])]),
  ];
  return [...new Set(keys)];
}

/**
 * Why `request` cannot be applied as it stands, recomputed after every
 * operator edit in the preview: D6 for a UDP stream
 * (`udpStreamNeedsSourceLimit`), a terminating stream without a
 * certificate, PROXY accept without a trusted peer.
 */
export function streamBlockers(request: CreateStreamRequest): StreamImportBlocker[] {
  const blockers: StreamImportBlocker[] = [];
  const local = [...new Set(linkedBackendKeys(request).map(backendDraftAddress))].filter((address) =>
    needsLocalBackendFlag(backendAddressHost(address)),
  );
  if (local.length > 0 && !request.allow_local_backend) {
    blockers.push({
      kind: 'local_backend',
      addresses: local,
      message: `Stream "${request.name}" forwards to ${local.join(', ')}, a local or cloud instance metadata address: acknowledge it to set allow_local_backend before it is applied.`,
    });
  }
  if (
    request.protocol === 'udp' &&
    udpStreamNeedsSourceLimit(request.listen_address, request.source_allow_cidrs ?? [], request.udp?.source_session_cap ?? null)
  ) {
    blockers.push({
      kind: 'udp_exposed',
      message: `UDP stream "${request.name}" listens on an exposed address (${request.listen_address}): give it a source allowlist or a per-source session cap before it is applied.`,
    });
  }
  if (request.tls_mode === 'terminate' && (request.tls_terminate?.certificate_ids ?? []).length === 0) {
    blockers.push({
      kind: 'certificate',
      message: `Stream "${request.name}" terminates TLS: choose the certificate it serves before it is applied.`,
    });
  }
  if (request.proxy_protocol_accept && (request.proxy_protocol_trusted_cidrs ?? []).length === 0) {
    blockers.push({
      kind: 'proxy_trusted_cidrs',
      message: `Stream "${request.name}" accepts the PROXY protocol: give the peers trusted to send it before it is applied.`,
    });
  }
  const rules = request.match_rules ?? [];
  if (request.tls_mode && tlsModeRequiresRules(request.tls_mode) && rules.length === 0) {
    blockers.push({
      kind: 'no_rule',
      message: `Stream "${request.name}" (${request.tls_mode}) has no rule, and the server refuses it without one: leave the stream out, or fix the configuration and import again.`,
    });
  }
  const names = ruleNameRefusals(rules);
  if (names.length > 0) {
    blockers.push({ kind: 'rule_names', message: `The server refuses the rules of stream "${request.name}": ${names.join('; ')}. Leave the stream out, or split the names in the configuration and import again.` });
  }
  const tlsRefusal = request.upstream_tls ? upstreamTlsRefusal(request.upstream_tls) : null;
  if (tlsRefusal) {
    blockers.push({
      kind: 'upstream_tls_refused',
      message: `Stream "${request.name}" does not verify its backends and presents them a client certificate, which the server refuses (${tlsRefusal}): give the CA of the backends so it verifies them, or drop the client certificate.`,
    });
  }
  return blockers;
}

/** What the server refuses of the server names of `rules`: more than a rule or a stream takes, a name claimed twice, a name no ClientHello carries. */
function ruleNameRefusals(rules: readonly StreamMatchRule[]): string[] {
  const refusals: string[] = [];
  const claimed = new Map<string, string>();
  let total = 0;
  for (const rule of rules) {
    if (rule.matcher.kind !== 'tls') continue;
    const names = rule.matcher.server_names;
    total += names.length;
    if (names.length > STREAM_RULE_SERVER_NAMES_MAX) {
      refusals.push(`rule ${rule.name} lists ${names.length} names, more than the ${STREAM_RULE_SERVER_NAMES_MAX} one rule takes`);
    }
    for (const name of names) {
      const refusal = serverNameRefusal(name);
      if (refusal) refusals.push(`rule ${rule.name} names "${name}", ${refusal}`);
      const canonical = canonicalServerName(name);
      const owner = claimed.get(canonical);
      if (owner !== undefined) refusals.push(`"${canonical}" is claimed by rule ${owner} and rule ${rule.name}`);
      else claimed.set(canonical, rule.name);
    }
  }
  if (total > STREAM_SERVER_NAMES_MAX) refusals.push(`the rules list ${total} names, more than the ${STREAM_SERVER_NAMES_MAX} one stream takes`);
  return refusals;
}

/** Each entry of `entries` the server takes, trimmed; the others, with why, in `invalid`. */
function acceptedEntries(entries: readonly string[], field: string, refusal: (entry: string) => string | null, invalid: string[]): string[] {
  const accepted: string[] = [];
  for (const entry of entries) {
    const why = refusal(entry);
    if (why === null) accepted.push(entry.trim());
    else invalid.push(`${field} ${entry}: ${why}`);
  }
  return accepted;
}

const sourceEntryRefusal = (entry: string): string | null => {
  const read = readSourceCidr(entry);
  return typeof read === 'string' ? read : null;
};

/** An answer given in a text field, or `undefined` for an empty one, which answers nothing. */
function given(text: string | undefined): string | undefined {
  return text === undefined || text.trim() === '' ? undefined : text;
}

/**
 * What a restated deny list must cover to stand for the refused entries
 * `blocking`: each one's network as a client is judged in it, then the
 * imported deny entries `carried`, which the restated list replaces.
 * `null` when a refused `allow` is among them, or a refused `deny` names
 * no network Lorica can stand for (one it cannot read, or an IPv4-mapped
 * network wider than the mapped range): only an allowlist settles those.
 */
function denyCoverOf(blocking: readonly NginxDirective[], carried: readonly IpNetwork[]): IpNetwork[] | null {
  const cover: IpNetwork[] = [];
  for (const d of blocking) {
    if (d.name !== 'deny') return null;
    const network = parseIpNetwork(d.value);
    const judged = network && canonicalNetwork(network);
    if (!judged) return null;
    cover.push(judged);
  }
  return [...cover, ...carried];
}

/**
 * `draft` with `answers` written over its create body and its blockers
 * recomputed: those the body decides (`streamBlockers`), an
 * `invalid_answer` for every answer the server would refuse (which is
 * not applied), and the questions of the import no answer settles.
 */
export function answeredDraft(draft: StreamImportDraft, answers: StreamImportAnswers = {}): StreamImportDraft {
  const request: CreateStreamRequest = { ...draft.request };
  const invalid: string[] = [];
  if (answers.allow_local_backend !== undefined) request.allow_local_backend = answers.allow_local_backend;
  if (answers.source_allow_cidrs !== undefined) {
    request.source_allow_cidrs = acceptedEntries(answers.source_allow_cidrs, 'source allowlist entry', sourceEntryRefusal, invalid);
  }
  if (answers.source_deny_cidrs !== undefined) {
    request.source_deny_cidrs = acceptedEntries(answers.source_deny_cidrs, 'source deny entry', sourceEntryRefusal, invalid);
  }
  if (answers.proxy_protocol_trusted_cidrs !== undefined) {
    request.proxy_protocol_trusted_cidrs = acceptedEntries(answers.proxy_protocol_trusted_cidrs, 'trusted PROXY peer', trustedCidrRefusal, invalid);
  }
  const cap = answers.source_session_cap;
  if (cap !== undefined) {
    if (cap === null || inRange('source_session_cap', cap)) request.udp = { ...request.udp, source_session_cap: cap };
    else {
      const { min, max } = STREAM_FIELD_RANGES.source_session_cap;
      invalid.push(`per-source session cap ${cap}: not a whole number from ${min} to ${max}`);
    }
  }
  const clientCa = given(answers.client_ca_pem);
  if (clientCa !== undefined && request.tls_terminate) {
    const refusal = pemBundleRefusal(clientCa);
    if (refusal) invalid.push(`client CA: ${refusal}`);
    else request.tls_terminate = { ...request.tls_terminate, client_auth: { ca_cert_pem: clientCa, required: true } };
  }
  let nameAnswered = false;
  if (request.upstream_tls) {
    const tls: StreamUpstreamTls = { ...request.upstream_tls };
    const upstreamCa = given(answers.upstream_ca_pem);
    if (upstreamCa !== undefined) {
      const refusal = pemBundleRefusal(upstreamCa);
      if (refusal) invalid.push(`backend CA: ${refusal}`);
      else {
        tls.ca_cert_pem = upstreamCa;
        tls.skip_verify = false;
      }
    }
    const name = given(answers.upstream_server_name);
    if (name !== undefined) {
      const refusal = fixedServerNameRefusal(name);
      if (refusal) invalid.push(`backend name ${name.trim()}: ${refusal}`);
      else {
        tls.server_name = { mode: 'fixed', name: name.trim() };
        nameAnswered = true;
      }
    }
    if (answers.drop_client_certificate) delete tls.client_certificate_id;
    request.upstream_tls = tls;
  }
  const settled = (question: StreamImportBlocker): boolean => {
    switch (question.kind) {
      case 'access_refused': {
        if (answers.source_allow_cidrs !== undefined && (request.source_allow_cidrs ?? []).length > 0) return true;
        if (answers.source_deny_cidrs === undefined || question.denyCover === null) return false;
        const denied = (request.source_deny_cidrs ?? []).flatMap((entry) => {
          const read = readSourceCidr(entry);
          return typeof read === 'string' ? [] : [read];
        });
        const cover = question.denyCover;
        return cover.length > 0 && cover.every((network) => networkCoveredBy(network, denied));
      }
      case 'client_ca':
        return request.tls_terminate?.client_auth != null;
      case 'upstream_ca':
        return request.upstream_tls?.ca_cert_pem != null;
      case 'upstream_name':
        return nameAnswered;
      case 'revocation_list':
        return answers.revocation_acknowledged === true;
      default:
        return false;
    }
  };
  const blockers: StreamImportBlocker[] = [...streamBlockers(request)];
  if (invalid.length > 0) {
    blockers.push({ kind: 'invalid_answer', message: `The server would refuse ${invalid.length === 1 ? 'an answer' : 'answers'} given for stream "${request.name}", not applied: ${invalid.join('; ')}.` });
  }
  blockers.push(...draft.questions.filter((question) => !settled(question)));
  return { ...draft, request, blockers };
}

// ---------------------------------------------------------------------------
// Upstreams and backends
// ---------------------------------------------------------------------------

interface UpstreamServerPlan {
  address: string;
  /** `undefined` for the server default: no server of the upstream sets a weight. */
  weight: number | undefined;
  /** The weight nginx gives it: its own, else 1. */
  nginxWeight: number;
  backup: boolean;
  maxConns: number | undefined;
  line: number;
}

interface UpstreamPlan {
  servers: UpstreamServerPlan[];
  /** `undefined` when the method has no Lorica equivalent (reported). */
  loadBalancing: StreamLoadBalancing | undefined;
  balancingLine: number;
}

/** A target with the stream's single listen port given when it names none. */
function withListenPort(address: string, port: number): string {
  return address.includes(':') && !address.startsWith('[') ? `[${address}]:${port}` : `${address}:${port}`;
}

class BackendPool {
  readonly drafts: BackendImportDraft[] = [];
  /** Per draft key, the stream and rule each link was made for. */
  private readonly links = new Map<string, { stream: string; rule: string | null }[]>();

  /**
   * The key of a backend draft at `address` for `stream` (and `rule`):
   * a draft of the same protocol already at that address that does not
   * serve another rule of the same stream, else a new one. A UDP
   * stream's backend is never shared with a TCP stream, a backend serves
   * one rule of a stream, and a portless backend or one of a UDP stream
   * is created with its active check off, since a check could not probe
   * it (nginx's own checks are passive). A weight differing from the
   * draft's keeps the draft's; what that does to the shares of a
   * stream's backends is reported by `reportWeightShares`.
   */
  take(
    address: string,
    weight: number | undefined,
    protocol: StreamProtocol,
    line: number,
    stream: string,
    rule: string | null,
  ): string {
    const reusable = this.drafts.find(
      (d) =>
        d.request.address === address &&
        d.protocol === protocol &&
        !(this.links.get(d.key) ?? []).some((l) => l.stream === stream && l.rule !== rule),
    );
    if (reusable) {
      if (!reusable.lines.includes(line)) reusable.lines.push(line);
      this.linkTo(reusable.key, stream, rule);
      return reusable.key;
    }
    const sameAddress = this.drafts.filter((d) => d.request.address === address).length;
    const key = sameAddress === 0 ? address : `${address}#${sameAddress + 1}`;
    const request: CreateBackendRequest = { address };
    if (weight !== undefined) request.weight = weight;
    if (protocol === 'udp' || isPortlessBackendAddress(address)) request.health_check_enabled = false;
    this.drafts.push({ key, protocol, request, lines: [line], existingId: null, reusesHttpBackend: false, notReused: [] });
    this.linkTo(key, stream, rule);
    return key;
  }

  private linkTo(key: string, stream: string, rule: string | null): void {
    const links = this.links.get(key) ?? [];
    links.push({ stream, rule });
    this.links.set(key, links);
  }
}

// ---------------------------------------------------------------------------
// Importer
// ---------------------------------------------------------------------------

/** The statements nginx inherits from `stream {}` as one array: a server setting any of a group inherits none of it. */
function inheritGroup(name: string): string {
  return name === 'allow' || name === 'deny' ? 'access' : name;
}

const CLIENT_ADDRESS_KEYS = new Set(['$remote_addr', '$binary_remote_addr']);

function describeProtocol(protocol: StreamProtocol, tlsMode: StreamTlsMode): string {
  return tlsMode === 'none' ? protocol.toUpperCase() : `${protocol.toUpperCase()} ${tlsMode}`;
}

/** A stream's primary links of one list (the stream's, or a rule's), with the weight nginx gives each: what `reportWeightShares` compares with the weights Lorica applies. */
interface WeightedLinks {
  where: string;
  line: number;
  /** Each backend key with nginx's weight, the weight imported for it (`undefined` for the server default) and its line. */
  links: { key: string; weight: number; imported: number | undefined; line: number }[];
}

/** A statement as the importer reports it: its name, value and line. */
type Statement = Pick<NginxDirective, 'name' | 'value' | 'line'>;

class Importer {
  readonly diagnostics: NginxDiagnostic[] = [];
  readonly annotations: StreamLineAnnotation[] = [];
  readonly streams: StreamImportDraft[] = [];
  readonly pool = new BackendPool();
  /** The primary links of every stream and rule, with nginx's weights. */
  readonly weightedLinks: WeightedLinks[] = [];
  private readonly takenNames: Set<string>;
  private readonly upstreamPlans = new Map<NginxStreamUpstream, UpstreamPlan>();
  private readonly mapRules = new Map<NginxStreamMap, { target: string; names: string[]; line: number }[]>();
  /** The `limit_conn_zone` keys by zone name. */
  private readonly zoneKeys = new Map<string, string>();
  /** The `stream {}` statements its servers inherit. */
  private readonly inherited: NginxDirective[] = [];
  /** The `include` statements not pasted yet, by the block holding them (`parsed` for `stream {}` itself). */
  private readonly includes = new Map<object, Statement[]>();
  /** Per statement (`<line> <name>`), how many streams read it and how many of those did not import it. */
  private readonly reach = new Map<string, { read: number; unapplied: number }>();
  /** The statements the stream being imported did not import. */
  private unappliedHere = new Set<string>();
  /** The blocks the stream being imported reads: `stream {}`, its server, map and upstreams. */
  private scopes = new Set<object>();

  constructor(
    private readonly parsed: NginxParseResult,
    private readonly context: StreamImportContext,
  ) {
    this.takenNames = new Set(context.existingStreamNames);
  }

  run(): void {
    this.readStreamLevel();
    const declared = new Map<string, NginxStreamUpstream>();
    for (const upstream of this.parsed.streamUpstreams) {
      const first = declared.get(upstream.name);
      if (first) {
        this.annotations.push({ line: upstream.line, directive: 'upstream', kind: 'reported', text: 'declared twice: not imported' });
        this.report(
          'error',
          upstream.line,
          'upstream',
          `upstream "${upstream.name}" is declared twice (first at line ${first.line}), which nginx refuses: this one is not imported.`,
        );
        continue;
      }
      declared.set(upstream.name, upstream);
      this.planUpstream(upstream);
    }
    for (const map of this.parsed.streamMaps) this.readMap(map);
    for (const server of this.parsed.streamServers) this.importServer(server);
    this.settleAnnotations();
  }

  private report(level: NginxDiagnostic['level'], line: number, directive: string, message: string): void {
    this.diagnostics.push({ level, line, message, directive });
  }

  private annotate(line: number, directive: string, entry: NginxStreamDirectiveEntry | undefined): void {
    if (this.annotations.some((a) => a.line === line && a.directive === directive)) return;
    if (!entry) this.annotations.push({ line, directive, kind: 'unknown', text: 'not imported' });
    else if (entry.lorica.length > 0) this.annotations.push({ line, directive, kind: 'mapped', text: entry.note });
    else this.annotations.push({ line, directive, kind: 'reported', text: entry.note });
  }

  /** A line annotated as mapped that no stream reading it imported is annotated as reported: its diagnostic says why. */
  private settleAnnotations(): void {
    for (const a of this.annotations) {
      const reach = this.reach.get(`${a.line} ${a.directive}`);
      if (a.kind === 'mapped' && reach && reach.read > 0 && reach.unapplied === reach.read) {
        a.kind = 'reported';
        a.text = 'not imported: see the diagnostic of this line';
      }
    }
  }

  private markUnapplied(d: Statement): void {
    this.unappliedHere.add(`${d.line} ${d.name}`);
  }

  /**
   * An `include` the paste has not expanded yet: the parser reports it,
   * the wizard asks for the file it names, and every stream reading the
   * block holding it waits for it (`unresolved_include`).
   */
  private annotateInclude(d: Statement, scope: object): void {
    this.includes.set(scope, [...(this.includes.get(scope) ?? []), d]);
    if (this.annotations.some((a) => a.line === d.line && a.directive === 'include')) return;
    this.annotations.push({ line: d.line, directive: 'include', kind: 'reported', text: 'unresolved include: paste the file it names' });
  }

  /**
   * The entry of a statement, its line annotated; an unknown statement
   * and one the map only reports yield their diagnostic here and
   * `undefined`, so the caller maps what is left.
   */
  private entryFor(context: NginxStreamContext, d: Statement, where: string, scope: object): NginxStreamDirectiveEntry | undefined {
    if (d.name === 'include') {
      this.annotateInclude(d, scope);
      return undefined;
    }
    const entry = streamDirectiveEntry(context, d.name);
    this.annotate(d.line, d.name, entry);
    if (!entry) {
      this.report('warning', d.line, d.name, `"${d.name}" ${where} is not a stream directive Lorica knows: not imported.`);
      return undefined;
    }
    if (entry.lorica.length === 0) {
      this.report(entry.level, d.line, d.name, `"${d.name}" ${where}: ${entry.note}`);
      return undefined;
    }
    return entry;
  }

  private readStreamLevel(): void {
    for (const d of this.parsed.streamDirectives) {
      const entry = this.entryFor('stream', d, 'in stream {}', this.parsed);
      if (entry && d.name === 'limit_conn_zone') {
        const zone = /zone=([^:\s]+)/.exec(d.value);
        const key = d.value.split(/\s+/)[0];
        if (zone) this.zoneKeys.set(zone[1], key);
        else this.report('warning', d.line, d.name, 'limit_conn_zone names no zone: not imported.');
      } else if (streamDirectiveEntry('stream', d.name)?.contexts.includes('server')) {
        // A statement the map only reports is inherited too: it can still
        // decide a question (`ssl_crl` beside a verification).
        this.inherited.push(d);
      }
    }
  }

  private planUpstream(upstream: NginxStreamUpstream): void {
    this.annotate(upstream.line, 'upstream', streamDirectiveEntry('stream', 'upstream'));
    for (const d of upstream.directives) this.entryFor('upstream', d, `in upstream "${upstream.name}"`, upstream);
    const anyWeight = upstream.servers.some((s) => s.params.some((p) => p.name === 'weight'));
    const servers: UpstreamServerPlan[] = [];
    for (const server of upstream.servers) {
      this.annotate(server.line, 'server', streamDirectiveEntry('upstream', 'server'));
      if (server.address.startsWith('unix:')) {
        this.report('warning', server.line, 'server', `Server ${server.address} of upstream "${upstream.name}" is a Unix socket, which no Lorica backend reaches: not imported.`);
        continue;
      }
      if (server.address.includes('$')) {
        this.report('warning', server.line, 'server', `Server ${server.address} of upstream "${upstream.name}" holds a variable, which no Lorica backend address does: not imported.`);
        continue;
      }
      const plan: UpstreamServerPlan = {
        address: server.address,
        weight: anyWeight ? 1 : undefined,
        nginxWeight: 1,
        backup: false,
        maxConns: undefined,
        line: server.line,
      };
      let leftOut = false;
      for (const param of server.params) {
        const entry = streamDirectiveEntry('upstream_server', param.name);
        if (!entry) {
          this.report('warning', server.line, 'server', `Parameter "${param.name}" of server ${server.address} is not one Lorica knows: not imported.`);
          continue;
        }
        if (entry.lorica.length === 0) {
          this.report(entry.level, server.line, 'server', `Parameter "${param.name}" of server ${server.address}: ${entry.note}`);
          if (param.name === 'down' || param.name === 'service') leftOut = true;
          continue;
        }
        const count = param.value === null ? null : parseCount(param.value);
        if (param.name === 'backup') plan.backup = true;
        else if (param.name === 'weight' && count !== null && count > 0) {
          plan.nginxWeight = count;
          plan.weight = Math.min(BACKEND_WEIGHT_MAX, Math.max(BACKEND_WEIGHT_MIN, count));
          if (plan.weight !== count) {
            this.report(
              'warning',
              server.line,
              'server',
              `weight=${count} of server ${server.address} is outside the ${BACKEND_WEIGHT_MIN} to ${BACKEND_WEIGHT_MAX} Lorica takes: the backend gets ${plan.weight}.`,
            );
          }
        } else if (param.name === 'max_conns' && count !== null) {
          if (count === 0) plan.maxConns = undefined;
          else {
            const { value, clamped } = clampToRange('backend_max_active', count);
            plan.maxConns = value;
            if (clamped) {
              const { min, max } = STREAM_FIELD_RANGES.backend_max_active;
              this.report('warning', server.line, 'server', `max_conns=${count} of server ${server.address} is outside the ${min} to ${max} Lorica takes: the link cap is ${value}.`);
            }
          }
        } else this.report('warning', server.line, 'server', `"${param.name}=${param.value ?? ''}" of server ${server.address} is no count: not imported.`);
      }
      if (!leftOut) servers.push(plan);
    }
    const plan: UpstreamPlan = { servers, loadBalancing: 'round_robin', balancingLine: upstream.line };
    const b = upstream.balancing;
    if (b) {
      plan.balancingLine = b.line;
      plan.loadBalancing = undefined;
      const directive = b.method;
      if (b.method === 'hash') {
        if (!CLIENT_ADDRESS_KEYS.has(b.key)) {
          this.report('warning', b.line, directive, `hash ${b.key}: Lorica hashes on the client address only; upstream "${upstream.name}" keeps the default balancing.`);
        } else {
          plan.loadBalancing = 'consistent_hash';
          if (!b.consistent) {
            this.report('info', b.line, directive, `hash ${b.key} without "consistent": Lorica's hash is consistent, so a backend change remaps fewer clients than nginx's.`);
          }
        }
      } else if (b.method === 'least_conn') {
        plan.loadBalancing = 'least_conn';
      } else if (b.method === 'random') {
        if (!b.two) plan.loadBalancing = 'random';
        else if (b.twoMethod === null || b.twoMethod === 'least_conn') plan.loadBalancing = 'p2c';
        else this.report('warning', b.line, directive, `random two ${b.twoMethod}: Lorica's power of two choices weighs open connections only; upstream "${upstream.name}" keeps the default balancing.`);
      } else if (b.args[0] === 'connect') {
        plan.loadBalancing = 'peak_ewma';
      } else {
        this.report('warning', b.line, directive, `least_time ${b.args.join(' ')}: Lorica weighs connect latency only (peak_ewma); upstream "${upstream.name}" keeps the default balancing.`);
      }
      if (plan.loadBalancing === undefined) plan.loadBalancing = 'round_robin';
    }
    this.upstreamPlans.set(upstream, plan);
  }

  private readMap(map: NginxStreamMap): void {
    this.annotate(map.line, 'map', streamDirectiveEntry('stream', 'map'));
    if (map.source !== '$ssl_preread_server_name') {
      this.report('warning', map.line, 'map', `map on ${map.source}: only a map on $ssl_preread_server_name becomes TLS rules; not imported.`);
      for (const entry of map.entries) this.annotations.push({ line: entry.line, directive: entry.key, kind: 'reported', text: 'not imported' });
      return;
    }
    const hostnames = map.entries.some((e) => e.key === 'hostnames' && e.value === '');
    const byTarget = new Map<string, { target: string; names: string[]; line: number }>();
    /** Each name read, canonical, with the value and line it was first read for. */
    const claimed = new Map<string, { target: string; line: number }>();
    for (const entry of map.entries) {
      const statement: Statement = { name: entry.key, value: entry.value, line: entry.line };
      if (entry.key === 'include') {
        this.annotateInclude(statement, map);
        continue;
      }
      if (entry.value === '' || entry.key === 'default') {
        this.entryFor('map', statement, `in map ${map.variable}`, map);
        continue;
      }
      const key = entry.key;
      let names: string[] = [];
      if (key === '') {
        this.report(
          'warning',
          entry.line,
          'map',
          `Map key "" matches clients that send no server name: Lorica rules match names, so no rule is imported for it; add a no_sni rule to the stream after import if they must reach ${entry.value}.`,
        );
      } else if (key.startsWith('~')) {
        this.report('warning', entry.line, 'map', `Map key ${key} is a regular expression: Lorica rules match exact and *. names only; not imported.`);
      } else if (key.startsWith('*.') || key.startsWith('.')) {
        if (!hostnames) {
          this.report('warning', entry.line, 'map', `Map key ${key} is a wildcard, which nginx reads as one only with "hostnames": not imported.`);
        } else if (key.startsWith('.')) {
          names.push(canonicalServerName(key.slice(1)), canonicalServerName(`*${key}`));
        } else {
          names.push(canonicalServerName(key));
        }
      } else if (key.endsWith('.*') || key.includes('*')) {
        this.report('warning', entry.line, 'map', `Map key ${key} has a wildcard Lorica rules do not take (only a leading *.): not imported.`);
      } else {
        names.push(canonicalServerName(key));
      }
      const refusal = names.map(serverNameRefusal).find((why) => why !== null);
      if (refusal) {
        this.report('warning', entry.line, 'map', `Map key ${key} is ${refusal}: a Lorica rule takes no such name; not imported.`);
        names = [];
      }
      const kept: string[] = [];
      for (const name of names) {
        const owner = claimed.get(name);
        if (owner === undefined) {
          claimed.set(name, { target: entry.value, line: entry.line });
          kept.push(name);
        } else if (owner.target === entry.value) {
          kept.push(name);
        } else {
          this.report(
            'warning',
            entry.line,
            'map',
            `Map key ${key} names ${name}, which line ${owner.line} gives to ${owner.target}: Lorica refuses one name in two rules, so the first is kept.`,
          );
        }
      }
      if (kept.length === 0) {
        this.annotations.push({ line: entry.line, directive: key, kind: 'reported', text: 'not imported' });
        continue;
      }
      this.annotations.push({ line: entry.line, directive: key, kind: 'mapped', text: `a TLS rule for ${entry.value}` });
      const group = byTarget.get(entry.value) ?? { target: entry.value, names: [], line: entry.line };
      for (const name of kept) if (!group.names.includes(name)) group.names.push(name);
      byTarget.set(entry.value, group);
    }
    this.mapRules.set(map, [...byTarget.values()]);
  }

  /** The servers' own statements, after those inherited from `stream {}` for every group the server does not set. */
  private effectiveDirectives(server: NginxStreamServer): NginxDirective[] {
    const own = new Set(server.directives.map((d) => inheritGroup(d.name)));
    return [...this.inherited.filter((d) => !own.has(inheritGroup(d.name))), ...server.directives];
  }

  private importServer(server: NginxStreamServer): void {
    this.annotate(server.line, 'server', streamDirectiveEntry('stream', 'server'));
    const settings: NginxDirective[] = [];
    for (const d of server.directives) {
      this.entryFor('server', d, `in the stream server at line ${server.line}`, server);
      // A statement the map only reports is kept too: it can still decide a question.
      if (streamDirectiveEntry('server', d.name)) settings.push(d);
    }
    const effective = this.effectiveDirectives({ ...server, directives: settings });
    const listens = settings.filter((d) => d.name === 'listen');
    if (listens.length === 0) {
      this.report('warning', server.line, 'server', `The stream server at line ${server.line} has no listen directive: not imported.`);
      return;
    }
    const listenProxy = listens.some((d) => {
      const parsed = parseListen(d.value);
      return typeof parsed !== 'string' && parsed.proxyProtocol;
    });
    for (const d of effective.filter((d) => d.name === 'set_real_ip_from')) {
      if (!listenProxy) {
        this.report('warning', d.line, d.name, `set_real_ip_from: the stream server at line ${server.line} has no listen ... proxy_protocol, so no trusted peer is imported for it.`);
      }
    }
    const read: { listen: NginxDirective; parsed: ParsedListen }[] = [];
    for (const listen of listens) {
      const parsed = parseListen(listen.value);
      if (typeof parsed === 'string') {
        this.report('warning', listen.line, 'listen', `listen ${listen.value}: ${parsed}; not imported.`);
        continue;
      }
      for (const param of parsed.others) {
        const entry = streamDirectiveEntry('listen', param.name);
        if (!entry) this.report('warning', listen.line, 'listen', `Parameter "${param.name}" of listen ${listen.value} is not one Lorica knows: not imported.`);
        else this.report(entry.level, listen.line, 'listen', `Parameter "${param.name}" of listen ${listen.value}: ${entry.note}`);
      }
      read.push({ listen, parsed });
    }
    for (const { listen, parsed } of this.mergeWildcards(read)) this.importListen(server, listen, parsed, effective);
  }

  /**
   * The listens of one server with the IPv4 and IPv6 wildcards of one
   * port made one listen on `::` (owner amendment of 2026-12-19): Lorica
   * binds `::` dual-stack, so the two would be one socket and the second
   * stream would be refused. Listens on specific addresses stay apart.
   * Two wildcards of one port that differ in what else they say are kept
   * apart: the listener check (`checkListeners`) blocks the second.
   */
  private mergeWildcards(read: { listen: NginxDirective; parsed: ParsedListen }[]): { listen: NginxDirective; parsed: ParsedListen }[] {
    const isWildcard = (l: ParsedListen) => isUnspecified(l.address);
    const samePorts = (a: ParsedListen, b: ParsedListen) => a.portFirst === b.portFirst && a.portLast === b.portLast && a.udp === b.udp;
    const sameParameters = (a: ParsedListen, b: ParsedListen) => a.ssl === b.ssl && a.proxyProtocol === b.proxyProtocol;
    const out: { listen: NginxDirective; parsed: ParsedListen }[] = [];
    const absorbed = new Set<NginxDirective>();
    for (const entry of read) {
      if (absorbed.has(entry.listen)) continue;
      const twin = isWildcard(entry.parsed)
        ? read.find(
            (other) =>
              other !== entry &&
              !absorbed.has(other.listen) &&
              isWildcard(other.parsed) &&
              other.parsed.ipv6 !== entry.parsed.ipv6 &&
              samePorts(entry.parsed, other.parsed) &&
              sameParameters(entry.parsed, other.parsed),
          )
        : undefined;
      if (!twin) {
        out.push(entry);
        continue;
      }
      absorbed.add(twin.listen);
      this.report(
        'info',
        twin.listen.line,
        'listen',
        `listen ${twin.listen.value} and listen ${entry.listen.value} (line ${entry.listen.line}) are the IPv4 and IPv6 wildcards of one port: Lorica binds :: dual-stack, so they become one stream on ::.`,
      );
      out.push({ listen: entry.listen, parsed: { ...entry.parsed, address: '::', ipv6: false } });
    }
    return out;
  }

  private importListen(server: NginxStreamServer, listen: NginxDirective, l: ParsedListen, directives: NginxDirective[]): void {
    const all = (name: string) => directives.filter((d) => d.name === name);
    const last = (name: string) => all(name).at(-1);
    const protocol: StreamProtocol = l.udp ? 'udp' : 'tcp';
    const proxyPass = last('proxy_pass');
    const target = proxyPass?.value.trim() ?? '';
    const preread = last('ssl_preread');
    const prereadOn = preread?.value.trim() === 'on';
    const map = target.startsWith('$') ? this.parsed.streamMaps.find((m) => m.variable === target) : undefined;
    this.unappliedHere = new Set();
    this.scopes = new Set<object>([this.parsed, server, ...(map ? [map] : [])]);

    let tlsMode: StreamTlsMode = 'none';
    if (l.ssl && protocol === 'udp') {
      this.report('warning', listen.line, 'listen', `listen ${listen.value}: nginx stream terminates no TLS over UDP; the ssl parameter is not imported.`);
    } else if (l.ssl) {
      tlsMode = 'terminate';
    } else if (prereadOn && map && map.source === '$ssl_preread_server_name') {
      tlsMode = protocol === 'tcp' ? 'passthrough' : 'none';
    }

    const base = nameWords(map ? map.variable : this.parsed.streamUpstreams.some((u) => u.name === target) ? target : 'stream');
    const ports = l.portFirst === l.portLast ? `${l.portFirst}` : `${l.portFirst}-${l.portLast}`;
    const name = uniqueName(
      [base, ports, protocol === 'udp' ? 'udp' : '', l.ipv6 ? 'v6' : ''].filter(Boolean).join('-'),
      this.takenNames,
      STREAM_NAME_MAX_LEN,
    );
    const fields = fieldsFor(protocol, tlsMode);
    const request: CreateStreamRequest = { name, protocol, listen_address: l.address, port_first: l.portFirst };
    if (l.portLast !== l.portFirst) request.port_last = l.portLast;
    if (tlsMode !== 'none') request.tls_mode = tlsMode;
    const where = `stream "${name}" (${describeProtocol(protocol, tlsMode)})`;
    const draft: StreamImportDraft = { request, serverLine: server.line, listenLine: listen.line, certificates: [], blockers: [], questions: [], refusals: [] };
    const writable = request as Record<string, unknown>;
    const notApplicable = (d: Statement, why = '') => {
      this.markUnapplied(d);
      this.report('warning', d.line, d.name, `${d.name} does not apply to ${where}${why}: not imported there.`);
    };
    const put = (field: StreamField, value: unknown, d: Statement): boolean => {
      if (!fields.has(field)) {
        notApplicable(d);
        return false;
      }
      writable[field] = value;
      return true;
    };
    const udp: StreamUdpSettingsInput = {};
    const putUdp = <K extends keyof StreamUdpSettingsInput>(key: K, value: StreamUdpSettingsInput[K], d: Statement): boolean => {
      if (!fields.has('udp')) {
        notApplicable(d);
        return false;
      }
      udp[key] = value;
      return true;
    };

    if (l.ipv6 && isUnspecified(l.address) && !l.others.some((p) => p.name === 'ipv6only' && p.value === 'off')) {
      this.report('info', listen.line, 'listen', `listen ${listen.value}: nginx binds IPv6 only here (ipv6only=on); Lorica binds :: dual-stack.`);
    }
    if (l.proxyProtocol) {
      const trusted: string[] = [];
      for (const d of all('set_real_ip_from')) {
        const refusal = trustedCidrRefusal(d.value);
        if (refusal === null) trusted.push(d.value.trim());
        else {
          this.markUnapplied(d);
          this.report('warning', d.line, d.name, `set_real_ip_from ${d.value.trim()}: ${refusal}; not imported.`);
        }
      }
      const pseudo: Statement = { name: 'proxy_protocol', value: '', line: listen.line };
      if (put('proxy_protocol_accept', true, pseudo)) {
        request.proxy_protocol_trusted_cidrs = trusted;
        if (trusted.length === 0) {
          this.report('warning', listen.line, 'listen', `listen ${listen.value} accepts the PROXY protocol, and no set_real_ip_from Lorica takes names the peers trusted to send it: give them in the preview.`);
        }
      }
    }
    if (prereadOn && !l.ssl && tlsMode === 'none' && preread) {
      if (protocol === 'udp') notApplicable(preread);
      else if (!map) {
        this.report('info', preread.line, 'ssl_preread', `ssl_preread on: proxy_pass of ${where} routes on no map of $ssl_preread_server_name, so the stream forwards every client to its backends without reading the ClientHello.`);
      }
    } else if (prereadOn && l.ssl && preread) {
      notApplicable(preread, ', which terminates TLS');
    }

    this.applySettings(draft, directives, put, putUdp, protocol, notApplicable, where);
    if (Object.keys(udp).length > 0) request.udp = udp;
    this.applyCertificates(draft, directives, tlsMode, notApplicable, where);
    this.applyBackends(draft, proxyPass, map, l, protocol, tlsMode, fields);
    for (const scope of this.scopes) {
      for (const include of this.includes.get(scope) ?? []) {
        draft.questions.push({
          kind: 'unresolved_include',
          line: include.line,
          message: `${where} reads include ${include.value.trim()} (line ${include.line}), not pasted yet: paste the file it names and re-parse, or leave the stream out.`,
        });
      }
    }
    for (const d of directives) {
      const key = `${d.line} ${d.name}`;
      const reach = this.reach.get(key) ?? { read: 0, unapplied: 0 };
      reach.read++;
      if (this.unappliedHere.has(key)) reach.unapplied++;
      this.reach.set(key, reach);
    }
    this.streams.push(draft);
  }

  private applySettings(
    draft: StreamImportDraft,
    directives: NginxDirective[],
    put: (field: StreamField, value: unknown, d: Statement) => boolean,
    putUdp: <K extends keyof StreamUdpSettingsInput>(key: K, value: StreamUdpSettingsInput[K], d: Statement) => boolean,
    protocol: StreamProtocol,
    notApplicable: (d: Statement, why?: string) => void,
    where: string,
  ): void {
    const request = draft.request;
    const access: NginxDirective[] = [];
    let nextUpstreamOff = false;
    let tries: NginxDirective | undefined;
    let sourceCap: { value: number; d: NginxDirective } | undefined;
    const proxySsl: NginxDirective[] = [];
    const bad = (d: NginxDirective, what: string) => {
      this.markUnapplied(d);
      this.report('warning', d.line, d.name, `${d.name} ${d.value}: ${what}; not imported.`);
    };
    /** `value` brought within the range of `range`, reported when it moves. */
    const within = (d: Statement, range: StreamRangedField, value: number, apply: (inRange: number) => boolean): boolean => {
      const { value: inRange, clamped } = clampToRange(range, value);
      const applied = apply(inRange);
      if (applied && clamped) {
        const { min, max } = STREAM_FIELD_RANGES[range];
        this.report(
          'warning',
          d.line,
          d.name,
          `${d.name} ${d.value.trim()} reads as ${value} for ${range}, outside the ${min} to ${max} Lorica takes: ${where} gets ${inRange}.`,
        );
      }
      return applied;
    };

    for (const d of directives) {
      const value = d.value.trim();
      switch (d.name) {
        case 'proxy_connect_timeout': {
          const ms = parseNginxDurationMs(value);
          if (ms === null) bad(d, 'no time');
          else within(d, 'connect_timeout_ms', ms, (v) => put('connect_timeout_ms', v, d));
          break;
        }
        case 'proxy_timeout': {
          const ms = parseNginxDurationMs(value);
          if (ms === null) bad(d, 'no time');
          else if (
            within(d, protocol === 'udp' ? 'udp_idle_timeout_s' : 'tcp_idle_timeout_s', Math.max(1, Math.ceil(ms / 1000)), (v) => put('idle_timeout_s', v, d)) &&
            ms % 1000 !== 0
          ) {
            this.report('info', d.line, d.name, `proxy_timeout ${value} is rounded up to whole seconds on ${where}.`);
          }
          break;
        }
        case 'preread_timeout':
        case 'ssl_handshake_timeout': {
          const ms = parseNginxDurationMs(value);
          if (ms === null) bad(d, 'no time');
          else {
            if (request.clienthello_timeout_ms !== undefined) {
              this.report('info', d.line, d.name, `${d.name} also sets the one read deadline of ${where}, clienthello_timeout_ms; the last one read is kept.`);
            }
            within(d, 'clienthello_timeout_ms', ms, (v) => put('clienthello_timeout_ms', v, d));
          }
          break;
        }
        case 'proxy_responses': {
          const n = parseCount(value);
          if (n === null) bad(d, 'no count');
          else within(d, 'responses_per_request', n, (v) => putUdp('responses_per_request', v, d));
          break;
        }
        case 'proxy_requests': {
          const n = parseCount(value);
          if (n === null) bad(d, 'no count');
          else if (n === 0) {
            this.markUnapplied(d);
            this.report('warning', d.line, d.name, 'proxy_requests 0 lifts the bound in nginx; an import never lifts a UDP bound, so the server default applies.');
          } else within(d, 'requests_per_session', n, (v) => putUdp('requests_per_session', v, d));
          break;
        }
        case 'proxy_protocol':
          if (value === 'on' || value === 'v2') {
            // nginx sends v1 for `on` and v2 for `v2`.
            const version = value === 'on' ? 'v1' : 'v2';
            if (choicesOf('proxy_protocol_send', protocol).some((c) => c.value === version)) put('proxy_protocol_send', version, d);
            else notApplicable(d, `: nginx sends PROXY ${version}, which Lorica sends over TCP only`);
          } else if (value !== 'off') bad(d, 'none of on, v2 and off');
          break;
        case 'proxy_bind': {
          const words = value.split(/\s+/);
          if (words[0] === 'off') break;
          if (words[1] === 'transparent') {
            if (words[0] === '$remote_addr') put('transparent', true, d);
            else bad(d, 'a transparent bind from anything but $remote_addr has no Lorica equivalent');
          } else if (words.length === 1) {
            const source = readIpOrRefusal(words[0]);
            if (typeof source === 'string') bad(d, IP_REFUSAL_REASONS[source]);
            else put('source_addresses', [words[0]], d);
          } else bad(d, 'no address');
          break;
        }
        case 'proxy_socket_keepalive':
          if (value === 'on' || value === 'off') put('backend_keepalive', value === 'on', d);
          else bad(d, 'neither on nor off');
          break;
        case 'proxy_upload_rate':
        case 'proxy_download_rate': {
          const bytes = parseSize(value);
          if (bytes === null) bad(d, 'no size');
          else if (bytes > 0) within(d, 'rate_bps', bytes, (v) => put(d.name === 'proxy_upload_rate' ? 'upload_rate_bps' : 'download_rate_bps', v, d));
          break;
        }
        case 'proxy_next_upstream':
          if (value === 'off') nextUpstreamOff = true;
          break;
        case 'proxy_next_upstream_tries':
          tries = d;
          break;
        case 'allow':
        case 'deny':
          access.push(d);
          break;
        case 'limit_conn': {
          const [zone = '', countText = ''] = value.split(/\s+/);
          const key = this.zoneKeys.get(zone);
          const n = parseCount(countText);
          if (n === null || n === 0) bad(d, 'no connection count');
          else if (key === undefined) bad(d, `no limit_conn_zone declares zone "${zone}"`);
          else if (!CLIENT_ADDRESS_KEYS.has(key)) {
            this.markUnapplied(d);
            this.report('warning', d.line, d.name, `limit_conn ${value} counts by ${key}: Lorica caps connections per client address only; not imported.`);
          } else if (!sourceCap || n < sourceCap.value) {
            if (sourceCap) this.report('info', d.line, d.name, `Several limit_conn on the client address: the smallest, ${n}, is kept on ${where}.`);
            sourceCap = { value: n, d };
          }
          break;
        }
        case 'proxy_ssl':
        case 'proxy_ssl_verify':
        case 'proxy_ssl_server_name':
        case 'proxy_ssl_name':
        case 'proxy_ssl_trusted_certificate':
          proxySsl.push(d);
          break;
        default:
          break;
      }
    }

    const nextUpstream = directives.filter((d) => d.name === 'proxy_next_upstream').at(-1);
    if (nextUpstreamOff && nextUpstream) put('max_connect_attempts', 1, nextUpstream);
    else if (tries) {
      const t = tries;
      const n = parseCount(t.value);
      if (n === null) bad(t, 'no count');
      else if (n === 0) {
        this.markUnapplied(t);
        this.report('info', t.line, t.name, 'proxy_next_upstream_tries 0 is unlimited in nginx; Lorica keeps its own bound on connect attempts.');
      } else within(t, 'max_connect_attempts', n, (v) => put('max_connect_attempts', v, t));
    }
    if (sourceCap) {
      const cap = sourceCap;
      if (protocol === 'udp') within(cap.d, 'source_session_cap', cap.value, (v) => putUdp('source_session_cap', v, cap.d));
      else within(cap.d, 'source_max_connections', cap.value, (v) => put('source_max_connections', v, cap.d));
    }
    this.applyAccess(draft, access, put, where);
    this.applyUpstreamTls(draft, proxySsl, directives, put, notApplicable, where);
  }

  /**
   * `allow` and `deny` in nginx's order, translated to Lorica's lists:
   * nginx takes the first rule that matches and admits a client none
   * matches; Lorica refuses a denied source whatever its allowlist says
   * and admits only the allowlist when one is set. Every case where the
   * two would decide differently is reported. An entry Lorica refuses is
   * not carried. Behind a `deny all` with no allow left, the stream is
   * imported disabled. Where losing an entry would admit clients nginx
   * refuses (a deny entry), or refuse clients it admits beside an allow
   * that is carried, the stream waits for the operator's allowlist, or a
   * deny list covering what the deny entries named (`access_refused`).
   * A `unix:` entry names no client a Lorica stream can have.
   */
  private applyAccess(
    draft: StreamImportDraft,
    rules: NginxDirective[],
    put: (field: StreamField, value: unknown, d: Statement) => boolean,
    where: string,
  ): void {
    if (rules.length === 0) return;
    const terminalIndex = rules.findIndex((d) => d.value.trim() === 'all');
    const terminal = terminalIndex === -1 ? undefined : rules[terminalIndex];
    const reached = terminal ? rules.slice(0, terminalIndex) : rules;
    if (terminal) {
      for (const d of rules.slice(terminalIndex + 1)) {
        this.markUnapplied(d);
        this.report('warning', d.line, d.name, `${d.name} ${d.value} comes after ${terminal.name} all (line ${terminal.line}), which nginx never reads past: not imported.`);
      }
    }
    const entries: { d: NginxDirective; network: IpNetwork }[] = [];
    const refused: { d: NginxDirective; reason: string }[] = [];
    for (const d of reached) {
      if (d.value.trim().startsWith('unix:')) {
        this.markUnapplied(d);
        this.report('info', d.line, d.name, `${d.name} ${d.value.trim()} names the clients of a Unix socket listener, which a Lorica stream never has: not imported.`);
        continue;
      }
      const read = readSourceCidr(d.value);
      if (typeof read === 'string') refused.push({ d, reason: read });
      else entries.push({ d, network: read });
    }
    const allows = entries.filter((e) => e.d.name === 'allow');
    const denies = entries.filter((e) => e.d.name === 'deny');
    for (const allow of allows) {
      for (const deny of denies) {
        if (entries.indexOf(deny) > entries.indexOf(allow) && networksOverlap(allow.network, deny.network)) {
          this.report(
            'warning',
            deny.d.line,
            'deny',
            `allow ${allow.d.value} (line ${allow.d.line}) comes before deny ${deny.d.value}: nginx admits the addresses both name, Lorica refuses them on ${where} (a deny entry always wins).`,
          );
        }
      }
    }
    const allowList = terminal?.name === 'allow' ? [] : allows.map((e) => e.d.value.trim());
    // Behind a deny all with no allow Lorica carries, the stream is
    // imported disabled: closed, as nginx is to every client its refused
    // allow entries do not name. Where another allow is carried, a refused
    // one would leave its clients refused, so it waits for the operator.
    const disabled = terminal?.name === 'deny' && allowList.length === 0;
    const blocking = refused.filter(({ d }) => d.name === 'deny' || (terminal?.name === 'deny' && !disabled));
    for (const { d, reason } of refused) {
      this.markUnapplied(d);
      this.report(
        'warning',
        d.line,
        d.name,
        `${d.name} ${d.value.trim()}: ${reason}; not imported${blocking.some((b) => b.d === d) ? `, and ${where} waits for an answer in the preview` : ''}.`,
      );
    }
    if (blocking.length > 0) {
      const named = blocking.map(({ d, reason }) => `${d.name} ${d.value.trim()} (line ${d.line}: ${reason})`);
      const denyCover = denyCoverOf(blocking.map(({ d }) => d), denies.map((e) => e.network));
      const restate = denyCover === null ? '' : ', or a deny list covering every network its deny rules name,';
      draft.questions.push({
        kind: 'access_refused',
        entries: blocking.map(({ d }) => `${d.name} ${d.value.trim()}`),
        denyCover,
        message: `Lorica refuses ${named.join(', ')}, and without ${blocking.length === 1 ? 'it' : 'them'} ${where} would not admit and refuse the clients nginx does: give it a source allowlist${restate} before it is applied.`,
      });
    }
    if (!terminal && allows.length > 0) {
      this.report(
        'warning',
        allows[0].d.line,
        'allow',
        `No "deny all" follows the allow rules: nginx admits every client no rule names, Lorica admits only the allowlist on ${where}.`,
      );
    }
    if (disabled && terminal) {
      put('enabled', false, terminal);
      const refusedAllows = refused.filter(({ d }) => d.name === 'allow');
      this.report(
        'warning',
        terminal.line,
        'deny',
        refusedAllows.length === 0
          ? `deny all with no allow before it refuses every client: ${where} is imported disabled.`
          : `deny all with no allow before it that Lorica carries (${refusedAllows.map(({ d }) => `allow ${d.value.trim()}`).join(', ')} refused): ${where} is imported disabled; give it a source allowlist before enabling it.`,
      );
    }
    if (allowList.length > 0) put('source_allow_cidrs', allowList, allows[0].d);
    if (denies.length > 0) put('source_deny_cidrs', denies.map((e) => e.d.value.trim()), denies[0].d);
  }

  /**
   * TLS towards the backends. nginx verifies the backend against
   * `proxy_ssl_name` (the host of `proxy_pass` by default) and sends that
   * name only with `proxy_ssl_server_name on`; Lorica sends and verifies
   * one name, the backend's own address (`backend_address`), the client's
   * (`client`), or a fixed one. The name nginx verifies is the one kept;
   * where Lorica cannot hold it, the stream waits for the operator's
   * (`upstream_name`). Verification waits for the CA (`upstream_ca`):
   * the file is not read, and the public roots would trust more.
   */
  private applyUpstreamTls(
    draft: StreamImportDraft,
    proxySsl: NginxDirective[],
    directives: NginxDirective[],
    put: (field: StreamField, value: unknown, d: Statement) => boolean,
    notApplicable: (d: Statement, why?: string) => void,
    where: string,
  ): void {
    const last = (name: string) => proxySsl.filter((d) => d.name === name).at(-1);
    const on = last('proxy_ssl');
    const certificate = directives.filter((d) => d.name === 'proxy_ssl_certificate').at(-1);
    const keys = directives.filter((d) => d.name === 'proxy_ssl_certificate_key');
    const certificateDirectives = [...(certificate ? [certificate] : []), ...keys];
    if (on?.value.trim() !== 'on') {
      for (const d of [...proxySsl.filter((d) => d.name !== 'proxy_ssl'), ...certificateDirectives]) {
        this.markUnapplied(d);
        this.report('warning', d.line, d.name, `${d.name} has no effect without proxy_ssl on: not imported on ${where}.`);
      }
      return;
    }
    const tls: StreamUpstreamTls = {};
    // Put first: the field holds this object, filled below, and a stream it
    // does not apply to gets no certificate choice to answer.
    if (!put('upstream_tls', tls, on)) {
      for (const d of [...proxySsl.filter((d) => d !== on), ...certificateDirectives]) notApplicable(d);
      return;
    }
    const verify = last('proxy_ssl_verify');
    const verifyOn = verify?.value.trim() === 'on';
    tls.skip_verify = !verifyOn;
    const trusted = last('proxy_ssl_trusted_certificate');
    if (verifyOn) {
      draft.questions.push({
        kind: 'upstream_ca',
        message: `${where} verifies its backends (proxy_ssl_verify on${trusted ? `, CA file ${trusted.value.trim()}` : ''}): paste the CA certificate (PEM) they chain to before it is applied; the file is not read, and the public roots would trust more.`,
      });
      const crl = directives.filter((d) => d.name === 'proxy_ssl_crl').at(-1);
      if (crl) {
        draft.questions.push({
          kind: 'revocation_list',
          message: `proxy_ssl_crl ${crl.value.trim()} (line ${crl.line}): nginx refuses a backend whose certificate the list revokes, and Lorica reads no revocation list: acknowledge that ${where} connects to them, or leave it out.`,
        });
      }
    } else if (trusted) {
      notApplicable(trusted, ' without proxy_ssl_verify on');
    }
    this.applyUpstreamName(draft, tls, last('proxy_ssl_server_name'), last('proxy_ssl_name'), verifyOn, directives, where);
    if (certificate) {
      const choice = this.chooseCertificate('upstream_client', certificate);
      draft.certificates.push(choice);
      if (choice.selected) tls.client_certificate_id = choice.selected;
      else {
        this.report('warning', certificate.line, certificate.name, `proxy_ssl_certificate ${certificate.value}: no stored certificate is chosen for it on ${where}; choose one in the preview.`);
      }
    } else {
      for (const d of keys) notApplicable(d, ' without a proxy_ssl_certificate');
    }
  }

  private applyUpstreamName(
    draft: StreamImportDraft,
    tls: StreamUpstreamTls,
    serverName: NginxDirective | undefined,
    sslName: NginxDirective | undefined,
    verifyOn: boolean,
    directives: NginxDirective[],
    where: string,
  ): void {
    const sendOn = serverName?.value.trim() === 'on';
    const target = (directives.filter((d) => d.name === 'proxy_pass').at(-1)?.value.trim() ?? '').replace(/:\$server_port$/, '');
    const direct = !this.parsed.streamUpstreams.some((u) => u.name === target);
    const host = direct ? backendAddressHost(target) : target;
    const explicit = sslName?.value.trim();
    if (!sendOn && !verifyOn) {
      if (sslName) {
        this.markUnapplied(sslName);
        this.report('warning', sslName.line, sslName.name, `proxy_ssl_name has no effect without proxy_ssl_server_name on or proxy_ssl_verify on: not imported on ${where}.`);
      }
      if (readIp(host) === null) {
        this.report('info', serverName?.line ?? draft.serverLine, 'proxy_ssl_server_name', `nginx sends the backends no server name (proxy_ssl_server_name off); ${where} sends a backend's host name when its address is a name.`);
      }
      return;
    }
    const alsoSent = () => {
      if (!sendOn) {
        this.report('info', serverName?.line ?? draft.serverLine, 'proxy_ssl_server_name', `nginx verifies the backends' name without sending it (proxy_ssl_server_name off); ${where} sends the name it verifies.`);
      }
    };
    if (explicit === '$ssl_server_name') {
      tls.server_name = { mode: 'client' };
      alsoSent();
      return;
    }
    const name = explicit ?? host;
    const what = explicit === undefined ? `${name}, the host of proxy_pass` : name;
    if (name.includes('$')) {
      const line = sslName?.line ?? draft.serverLine;
      if (verifyOn) {
        draft.questions.push({
          kind: 'upstream_name',
          message: `nginx verifies the backends of ${where} against ${what}, a variable Lorica does not read: give the name their certificates carry before it is applied.`,
        });
      } else {
        this.report('warning', line, 'proxy_ssl_name', `nginx sends ${what} as the server name, a variable Lorica does not read: ${where} sends each backend's host name instead.`);
      }
      return;
    }
    if (direct && name.toLowerCase() === host.toLowerCase()) {
      tls.server_name = { mode: 'backend_address' };
      if (verifyOn) alsoSent();
      return;
    }
    const refusal = fixedServerNameRefusal(name);
    if (refusal === null) {
      tls.server_name = { mode: 'fixed', name };
      if (verifyOn) alsoSent();
      return;
    }
    if (verifyOn) {
      draft.questions.push({
        kind: 'upstream_name',
        message: `nginx verifies the backends of ${where} against ${what}, which Lorica cannot hold as the name (${refusal}): give the name their certificates carry before it is applied.`,
      });
    } else {
      this.report('warning', sslName?.line ?? serverName?.line ?? draft.serverLine, 'proxy_ssl_name', `nginx sends ${what} as the server name, which Lorica cannot send (${refusal}): ${where} sends each backend's host name instead.`);
    }
  }

  private chooseCertificate(target: CertificateChoice['target'], d: NginxDirective): CertificateChoice {
    const path = d.value.trim();
    const candidates = certificateCandidates(path, this.context.certificates);
    const chosen = this.context.certificateChoices?.[path];
    const selected = chosen ?? (candidates.length === 1 ? candidates[0] : null);
    return { target, path, line: d.line, candidates, selected };
  }

  /**
   * The certificates a terminating stream serves, and the client
   * certificates it verifies. nginx's `ssl_verify_client optional`
   * admits a client with no certificate and refuses one that does not
   * chain; Lorica's optional mode admits both, so the import requires a
   * certificate, which refuses more and never admits what nginx refuses.
   */
  private applyCertificates(
    draft: StreamImportDraft,
    directives: NginxDirective[],
    tlsMode: StreamTlsMode,
    notApplicable: (d: Statement, why?: string) => void,
    where: string,
  ): void {
    const last = (name: string) => directives.filter((d) => d.name === name).at(-1);
    const certificates = directives.filter((d) => d.name === 'ssl_certificate');
    const keys = directives.filter((d) => d.name === 'ssl_certificate_key');
    const verifyClient = last('ssl_verify_client');
    const clientCa = last('ssl_client_certificate');
    const clientDirectives = [verifyClient, clientCa].filter((d): d is NginxDirective => d !== undefined);
    if (tlsMode !== 'terminate') {
      for (const d of [...certificates, ...keys, ...clientDirectives]) notApplicable(d, ', which terminates no TLS');
      return;
    }
    if (certificates.length === 0) {
      for (const d of keys) notApplicable(d, ' without an ssl_certificate');
    }
    const ids: string[] = [];
    for (const d of certificates) {
      const choice = this.chooseCertificate('tls_terminate', d);
      draft.certificates.push(choice);
      if (choice.selected && !ids.includes(choice.selected)) ids.push(choice.selected);
    }
    draft.request.tls_terminate = { certificate_ids: ids };

    const mode = verifyClient?.value.trim() ?? 'off';
    if (verifyClient && (mode === 'on' || mode === 'optional')) {
      if (mode === 'optional') {
        this.report(
          'warning',
          verifyClient.line,
          verifyClient.name,
          `ssl_verify_client optional: nginx admits a client that sends no certificate, and ${where} requires one, as Lorica's optional mode would also admit a certificate that does not chain to the CA, which nginx refuses.`,
        );
      }
      draft.questions.push({
        kind: 'client_ca',
        message: `${where} verifies client certificates (ssl_verify_client ${mode}${clientCa ? `, CA file ${clientCa.value.trim()}` : ''}): paste the CA certificate (PEM) they chain to before it is applied; the file is not read.`,
      });
      const crl = last('ssl_crl');
      if (crl) {
        draft.questions.push({
          kind: 'revocation_list',
          message: `ssl_crl ${crl.value.trim()} (line ${crl.line}): nginx refuses a client whose certificate the list revokes, and Lorica reads no revocation list: acknowledge that ${where} admits them, or leave it out.`,
        });
      }
      return;
    }
    if (verifyClient && mode === 'optional_no_ca') {
      this.markUnapplied(verifyClient);
      this.report('info', verifyClient.line, verifyClient.name, `ssl_verify_client optional_no_ca: nginx requests a certificate it does not verify and refuses no client for it; ${where} requests none.`);
    } else if (verifyClient && mode !== 'off') {
      this.markUnapplied(verifyClient);
      this.report('warning', verifyClient.line, verifyClient.name, `ssl_verify_client ${mode}: none of on, optional, optional_no_ca and off; not imported.`);
    }
    if (clientCa) notApplicable(clientCa, ' without ssl_verify_client on or optional');
  }

  /** The backends one `proxy_pass` target reaches, with the link each needs; `asAddress` reads the target as an address, never an upstream. */
  private targetServers(
    target: string,
    line: number,
    l: ParsedListen,
    where: string,
    asAddress = false,
  ): { servers: UpstreamServerPlan[]; loadBalancing: StreamLoadBalancing | undefined; balancingLine: number } {
    const upstream = asAddress ? undefined : this.parsed.streamUpstreams.find((u) => u.name === target);
    if (upstream) this.scopes.add(upstream);
    const plan = upstream ? this.upstreamPlans.get(upstream) : undefined;
    const raw: UpstreamServerPlan[] = plan
      ? plan.servers
      : target.startsWith('unix:')
        ? []
        : [{ address: target, weight: undefined, nginxWeight: 1, backup: false, maxConns: undefined, line }];
    if (!plan && target.startsWith('unix:')) {
      this.report('warning', line, 'proxy_pass', `proxy_pass ${target}: a Unix socket is no Lorica backend; ${where} gets no backend from it.`);
    }
    const range = l.portFirst !== l.portLast;
    const servers: UpstreamServerPlan[] = [];
    for (const server of raw) {
      const ported = !isPortlessBackendAddress(server.address);
      if (range && ported) {
        this.report(
          'warning',
          server.line,
          'server',
          `Backend ${server.address} carries a port and cannot serve port-range ${where}, which forwards each port to the same backend port: not linked; give the host without a port.`,
        );
      } else if (!range && !ported) {
        this.report('info', server.line, 'server', `Backend ${server.address} names no port: ${where} reaches it on its listen port, ${l.portFirst}.`);
        servers.push({ ...server, address: withListenPort(server.address, l.portFirst) });
      } else {
        servers.push(server);
      }
    }
    return { servers, loadBalancing: plan?.loadBalancing, balancingLine: plan?.balancingLine ?? line };
  }

  private applyBackends(
    draft: StreamImportDraft,
    proxyPass: NginxDirective | undefined,
    map: NginxStreamMap | undefined,
    l: ParsedListen,
    protocol: StreamProtocol,
    tlsMode: StreamTlsMode,
    fields: ReadonlySet<StreamField>,
  ): void {
    const request = draft.request;
    const where = `stream "${request.name}" (${describeProtocol(protocol, tlsMode)})`;
    if (!proxyPass) {
      this.report('warning', draft.serverLine, 'proxy_pass', `${where} has no proxy_pass: it is imported with no backend.`);
      return;
    }
    const balancing = new Set<StreamLoadBalancing>();
    const setBalancing = (lb: StreamLoadBalancing | undefined, line: number) => {
      if (lb === undefined || balancing.has(lb)) return;
      if (balancing.size > 0) {
        this.report('warning', line, 'upstream', `The upstreams of ${where} balance differently; Lorica balances a stream one way, the first one read (${[...balancing][0]}).`);
        return;
      }
      if (!choicesOf('load_balancing', protocol).some((c) => c.value === lb)) {
        this.report('warning', line, 'upstream', `${lb} does not apply to ${where}: the server default balancing is kept.`);
        return;
      }
      balancing.add(lb);
      request.load_balancing = lb;
    };
    const link = (servers: UpstreamServerPlan[], rule: string | null, line: number) => {
      const primary: string[] = [];
      const backup: string[] = [];
      const caps: Record<string, number> = {};
      const weighted: WeightedLinks['links'] = [];
      for (const server of servers) {
        const key = this.pool.take(server.address, server.weight, protocol, server.line, request.name, rule);
        const list = server.backup ? backup : primary;
        if (primary.includes(key) || backup.includes(key)) {
          this.report('info', server.line, 'server', `Backend ${server.address} is listed twice for ${where}: one link is made.`);
          continue;
        }
        list.push(key);
        if (!server.backup) weighted.push({ key, weight: server.nginxWeight, imported: server.weight, line: server.line });
        if (server.maxConns !== undefined) caps[key] = server.maxConns;
      }
      this.weightedLinks.push({ where: rule === null ? where : `rule ${rule} of ${where}`, line, links: weighted });
      return { primary, backup, caps };
    };

    if (tlsMode === 'passthrough' && map) {
      const rules: StreamMatchRule[] = [];
      const ruleNames = new Set<string>();
      for (const group of this.mapRules.get(map) ?? []) {
        if (group.target.includes('$')) {
          this.report('warning', group.line, 'map', `Map value ${group.target} is a variable: no rule is imported for it.`);
          continue;
        }
        const target = this.targetServers(group.target, group.line, l, where);
        setBalancing(target.loadBalancing, target.balancingLine);
        const ruleName = uniqueName(nameWords(group.target), ruleNames, STREAM_MATCH_RULE_NAME_MAX_LEN);
        const links = link(target.servers, ruleName, group.line);
        const rule: StreamMatchRule = { name: ruleName, matcher: { kind: 'tls', server_names: group.names }, backend_ids: links.primary };
        if (links.backup.length > 0) rule.backup_backend_ids = links.backup;
        if (Object.keys(links.caps).length > 0) rule.backend_max_active = links.caps;
        rules.push(rule);
      }
      request.match_rules = rules;
      if (rules.length === 0) {
        this.report('warning', map.line, 'map', `map ${map.variable} gives ${where} no rule Lorica can import, and the server refuses a passthrough stream without one.`);
      }
      return;
    }

    let target = proxyPass.value.trim();
    let asAddress = false;
    const portIdiom = /^(.+):\$server_port$/.exec(target);
    if (portIdiom && !portIdiom[1].includes('$') && !this.parsed.streamUpstreams.some((u) => u.name === portIdiom[1])) {
      target = portIdiom[1];
      asAddress = true;
      this.report(
        'info',
        proxyPass.line,
        'proxy_pass',
        `proxy_pass ${proxyPass.value.trim()} reaches ${target} on the port the client connected to: ${where} links it with no port, which Lorica forwards to the port each connection arrived on.`,
      );
    } else if (target.includes('$')) {
      this.markUnapplied(proxyPass);
      this.report(
        'warning',
        proxyPass.line,
        'proxy_pass',
        `proxy_pass ${target}: ${where} routes on a variable Lorica cannot read (only a map of $ssl_preread_server_name with ssl_preread on, and host:$server_port); it is imported with no backend.`,
      );
      return;
    }
    const resolved = this.targetServers(target, proxyPass.line, l, where, asAddress);
    setBalancing(resolved.loadBalancing, resolved.balancingLine);
    if (tlsMode === 'terminate') {
      const ruleName = uniqueName(nameWords(target) || 'backends', new Set(), STREAM_MATCH_RULE_NAME_MAX_LEN);
      const links = link(resolved.servers, ruleName, proxyPass.line);
      const served = this.context.certificates.filter((c) => request.tls_terminate?.certificate_ids.includes(c.id));
      const serverNames = [...new Set(served.flatMap((c) => [c.domain, ...c.san_domains].map(canonicalServerName)))];
      const rule: StreamMatchRule = { name: ruleName, matcher: { kind: 'tls', server_names: serverNames }, backend_ids: links.primary };
      if (links.backup.length > 0) rule.backup_backend_ids = links.backup;
      if (Object.keys(links.caps).length > 0) rule.backend_max_active = links.caps;
      request.match_rules = [rule];
      this.report(
        'info',
        proxyPass.line,
        'proxy_pass',
        `${where} routes the names its certificate serves to these backends; a client naming another, or sending no server name, is closed, as Lorica has no default backend.`,
      );
      return;
    }
    if (!fields.has('backend_ids')) return;
    const links = link(resolved.servers, null, proxyPass.line);
    request.backend_ids = links.primary;
    if (links.backup.length > 0) request.backup_backend_ids = links.backup;
    if (Object.keys(links.caps).length > 0) request.backend_max_active = links.caps;
    if (resolved.servers.length === 0) {
      this.report('warning', proxyPass.line, 'proxy_pass', `${where} is imported with no backend: proxy_pass ${target} names none Lorica can reach.`);
    }
  }
}

// ---------------------------------------------------------------------------
// Against what exists
// ---------------------------------------------------------------------------

/** The id a draft stream is given in an attachment snapshot. */
const draftStreamId = (draft: StreamImportDraft) => `draft:${draft.request.name}`;

/** The id the backend the HTTP side of the import creates at `address` is given in an attachment snapshot. */
const httpBackendId = (address: string) => `http:${address}`;

/** The backend `request` creates, as the attachment rule reads it, under `id`. */
function createdBackendView(id: string, request: CreateBackendRequest): StreamAttachmentBackend {
  return {
    id,
    address: request.address,
    managed: false,
    health_check_enabled: request.health_check_enabled ?? true,
    health_check: { kind: request.health_check?.kind ?? 'tcp_connect' },
    health_check_port: request.health_check_port ?? null,
  };
}

/** A backend draft as the attachment rule reads the backend its create body makes. */
const draftBackendView = (draft: BackendImportDraft) => createdBackendView(draft.key, draft.request);

/** A backend at a draft's address the draft may reuse: a stored one, or one the HTTP side of the import creates. */
interface ReuseCandidate {
  view: StreamAttachmentBackend;
  stored: boolean;
}

type Report = (level: NginxDiagnostic['level'], line: number, directive: string, message: string) => void;

/** A stream as written: its listen address and ports, written as `<address>:<ports>`. */
function describeListener(stream: { listen_address: string; port_first: number; port_last?: number | null }): string {
  const address = stream.listen_address.includes(':') ? `[${stream.listen_address}]` : stream.listen_address;
  const last = stream.port_last ?? stream.port_first;
  return `${address}:${stream.port_first}${last !== stream.port_first ? `-${last}` : ''}`;
}

/** Whether two streams would bind one socket (lorica-config's `listen_addresses_conflict`, on one protocol and overlapping ports). */
function sameSocket(
  a: Pick<CreateStreamRequest, 'protocol' | 'listen_address' | 'port_first' | 'port_last'>,
  b: Pick<CreateStreamRequest, 'protocol' | 'listen_address' | 'port_first' | 'port_last'>,
): boolean {
  const lastA = a.port_last ?? a.port_first;
  const lastB = b.port_last ?? b.port_first;
  return a.protocol === b.protocol && a.port_first <= lastB && b.port_first <= lastA && listenAddressesConflict(a.listen_address, b.listen_address);
}

/**
 * Block each stream the server would refuse for its listener: one a
 * stored stream binds, or one a stream before it in this import binds
 * (both kept). `::` is dual-stack and `0.0.0.0` takes every IPv4
 * address, so a wildcard conflicts with what it covers.
 */
function checkListeners(
  streams: readonly StreamImportDraft[],
  stored: NonNullable<ExistingConfig['streams']>,
  excluded: ReadonlySet<string>,
): void {
  const kept = streams.filter((draft) => !excluded.has(draft.request.name));
  for (const [i, draft] of kept.entries()) {
    const holder = stored.find((s) => sameSocket(s, draft.request));
    const earlier = kept.slice(0, i).find((other) => sameSocket(other.request, draft.request));
    const by = holder
      ? `stored stream "${holder.name}" (${describeListener(holder)})`
      : earlier
        ? `stream "${earlier.request.name}" of this import (line ${earlier.listenLine})`
        : null;
    if (by === null) continue;
    draft.questions.push({
      kind: 'listener_taken',
      message: `Stream "${draft.request.name}" (${describeListener(draft.request)}) binds the socket ${by} binds, and the server refuses a second listener there (:: is dual-stack, 0.0.0.0 takes every IPv4 address): leave one of them out.`,
    });
  }
}

/**
 * Decide, for each backend draft a kept stream links, whether it reuses
 * a backend at its address (one host and port, `backendAddressKey`): the
 * first stored one, then the one the HTTP side of the import creates,
 * that the attachment rule lets serve every link the draft makes,
 * beside the links that backend already has or the HTTP side gives it.
 * A refusal the draft's own create would meet too (a local address, a
 * backup with no primary) is the stream's, not the reuse's, and does not
 * stop it. Then note, on each kept stream, what the server would still
 * refuse when the kept streams before it are created: a refusal is the
 * stream's own, never one a later stream causes. A list that could not
 * be read blocks what it would have decided (`ExistingConfig`).
 *
 * @returns Whether every stored list was read.
 */
function resolveExisting(
  streams: readonly StreamImportDraft[],
  backends: readonly BackendImportDraft[],
  existing: ExistingConfig,
  http: HttpImportPlan,
  excluded: ReadonlySet<string>,
  report: Report,
): boolean {
  const checked = existing.backends !== null && existing.streams !== null && existing.routes !== null;
  const kept = streams.filter((draft) => !excluded.has(draft.request.name));
  const storedStreams = (existing.streams ?? []).map(attachmentStreamOf);
  const storedLinks = (existing.streams ?? []).flatMap(attachmentLinksOf);
  const routeLinks = [
    ...(existing.routes ?? []).flatMap(attachmentRouteLinksOf),
    // A route not yet created goes by its label (hostname and path), which a refusal names.
    ...http.routeLinks.map(({ route, backend }) => ({
      route_id: route,
      backend_id: 'id' in backend ? backend.id : httpBackendId(backend.address),
    })),
  ];
  const candidatesAt = (address: string): ReuseCandidate[] => {
    const key = backendAddressKey(address);
    const at = (other: string) => backendAddressKey(other) === key;
    return [
      ...(existing.backends ?? []).filter((b) => at(b.address)).map((b) => ({ view: attachmentBackendOf(b), stored: true })),
      ...http.backends.filter((b) => at(b.address)).map((b) => ({ view: createdBackendView(httpBackendId(b.address), b), stored: false })),
    ];
  };
  const asSource = (draft: StreamImportDraft) => ({ ...draft.request, id: draftStreamId(draft) });
  const draftStreams = kept.map((d) => attachmentStreamOf(asSource(d)));
  const draftLinks = kept.flatMap((d) => attachmentLinksOf(asSource(d)));
  /** Backend key to the id it resolves to: a stored backend's when reused, the key itself otherwise. */
  const resolved = new Map<string, string>();
  const idOf = (key: string) => resolved.get(key) ?? key;
  const linksNow = (): StreamAttachmentLink[] => [
    ...storedLinks,
    ...draftLinks.map((link) => ({ ...link, backend_id: idOf(link.backend_id) })),
  ];
  const allStreams: StreamAttachmentStream[] = [...storedStreams, ...draftStreams];
  const check = (backend: StreamAttachmentBackend, links: StreamAttachmentLink[]) =>
    checkBackendAttachments({ backends: [backend], streams: allStreams, stream_backends: links, route_backends: routeLinks });

  const reused = new Map<string, StreamAttachmentBackend>();
  /** The drafts with a stored backend at their address that the rule could not judge, a stored list unread. */
  const unjudged = new Set<string>();
  for (const draft of backends) {
    if (!draftLinks.some((link) => link.backend_id === draft.key)) continue;
    const candidates = candidatesAt(draft.request.address);
    if (candidates.length === 0) continue;
    if (!checked && candidates.some((candidate) => candidate.stored)) {
      unjudged.add(draft.key);
      continue;
    }
    const fresh = checkBackendAttachments({
      backends: [draftBackendView(draft)],
      streams: draftStreams,
      stream_backends: draftLinks.map((link) => ({ ...link, backend_id: idOf(link.backend_id) })),
      route_backends: [],
    });
    const draftStreamIds = new Set(draftLinks.filter((link) => link.backend_id === draft.key).map((link) => link.stream_id));
    const refused: { candidate: ReuseCandidate; reason: string }[] = [];
    for (const candidate of candidates) {
      const id = candidate.view.id;
      const conflict = check(candidate.view, [
        ...linksNow().filter((link) => link.backend_id !== draft.key),
        ...draftLinks.filter((link) => link.backend_id === draft.key).map((link) => ({ ...link, backend_id: id })),
      ]);
      const own = conflict !== null && fresh !== null && fresh.rule === conflict.rule && fresh.stream === conflict.stream;
      if (conflict !== null && !own) {
        refused.push({ candidate, reason: attachmentReason(conflict) });
        continue;
      }
      // A backend serves one rule of a stream: the store's key, not the rule's.
      const sharing = draftLinks.find((link) => idOf(link.backend_id) === id && draftStreamIds.has(link.stream_id));
      if (sharing) {
        const name = draftStreams.find((stream) => stream.id === sharing.stream_id)?.name ?? sharing.stream_id;
        refused.push({ candidate, reason: `it already serves another rule of stream "${name}" in this import` });
        continue;
      }
      if (candidate.stored) draft.existingId = id;
      else draft.reusesHttpBackend = true;
      resolved.set(draft.key, id);
      reused.set(draft.key, candidate.view);
      break;
    }
    draft.notReused = refused.map(({ candidate, reason }) => ({ id: candidate.view.id, reason }));
    if (!reused.has(draft.key)) {
      for (const { candidate, reason } of refused) {
        report(
          'info',
          draft.lines[0],
          'server',
          candidate.stored
            ? `Backend ${draft.request.address} exists but is not reused, as ${reason}: a new backend is created at the same address.`
            : `Backend ${draft.request.address}, which the HTTP side of this import creates, is not reused, as ${reason}: a second backend is created at the same address.`,
        );
      }
    }
  }

  const views = new Map<string, StreamAttachmentBackend>();
  for (const draft of backends) views.set(draft.key, reused.get(draft.key) ?? draftBackendView(draft));
  const judged: StreamImportDraft[] = [];
  for (const draft of kept) {
    const keys = linkedBackendKeys(draft.request);
    const unread = (addresses: string[], message: string) => draft.questions.push({ kind: 'stored_lists_unread', addresses, message });
    if (existing.streams === null) {
      unread([], `The stored streams could not be read, so the name and listener of stream "${draft.request.name}" are not checked against them: reload the import once they can be read, or leave the stream out.`);
    }
    if (existing.backends === null && keys.length > 0) {
      const addresses = [...new Set(keys.map(backendDraftAddress))];
      unread(
        addresses,
        `The stored backends could not be read, so whether stream "${draft.request.name}" reuses or shares one at ${addresses.join(', ')} is not known: reload the import once they can be read, or leave the stream out.`,
      );
    }
    const waiting = [...new Set(keys.filter((key) => unjudged.has(key)).map(backendDraftAddress))];
    if (waiting.length > 0) {
      unread(
        waiting,
        `Backend ${waiting.join(', ')} exists in Lorica, and the stored streams or routes could not be read to check whether stream "${draft.request.name}" may share it: reload the import once they can be read, or leave the stream out.`,
      );
    }
    const backendViews = keys.map((key) => views.get(key)).filter((v): v is StreamAttachmentBackend => v !== undefined);
    // Judged beside the stored streams and the kept streams before it,
    // their local backends acknowledged, as the apply creates them: a
    // local backend is a blocker the operator acknowledges, the rest is
    // judged as if every stream had.
    const beside = [...judged, draft];
    const conflict = checkBackendAttachments({
      backends: backendViews,
      streams: [...storedStreams, ...beside.map((d) => ({ ...attachmentStreamOf(asSource(d)), allow_local_backend: true }))],
      stream_backends: [
        ...storedLinks,
        ...beside.flatMap((d) => attachmentLinksOf(asSource(d))).map((link) => ({ ...link, backend_id: idOf(link.backend_id) })),
      ],
      route_backends: routeLinks,
    });
    if (conflict) {
      const address = backendViews.find((v) => v.id === conflict.backend_id)?.address ?? conflict.backend_id;
      draft.refusals.push(`Backend ${address}: ${attachmentReason(conflict)}.`);
    } else {
      judged.push(draft);
    }
  }
  return checked;
}

/**
 * Report each list of primary backends whose shares of the connections
 * differ from nginx's: the weight a backend keeps belongs to the backend
 * (a stored or HTTP-created one reused, or a draft another upstream
 * weighed first), and the server default is not a number the import
 * knows, so a list mixing it with weights is reported too.
 */
function reportWeightShares(
  weighted: readonly WeightedLinks[],
  backends: readonly BackendImportDraft[],
  existing: ExistingConfig,
  http: HttpImportPlan,
  report: Report,
): void {
  const applied = (key: string): number | undefined => {
    const draft = backends.find((b) => b.key === key);
    if (!draft) return undefined;
    if (draft.existingId !== null) return (existing.backends ?? []).find((b) => b.id === draft.existingId)?.weight;
    if (draft.reusesHttpBackend) {
      const address = backendAddressKey(draft.request.address);
      return http.backends.find((b) => backendAddressKey(b.address) === address)?.weight;
    }
    return draft.request.weight;
  };
  for (const { where, line, links } of weighted) {
    if (links.length < 2) continue;
    const lorica = links.map((link) => applied(link.key));
    const nginx = links.map((link) => link.weight);
    const defaults = lorica.filter((w) => w === undefined).length;
    let differs: boolean;
    if (defaults === lorica.length) differs = nginx.some((w) => w !== nginx[0]);
    else if (defaults > 0) differs = true;
    else differs = links.some((_, i) => (lorica[i] as number) * nginx[0] !== (lorica[0] as number) * nginx[i]);
    if (!differs) continue;
    const listed = links.map((link, i) => `${backendDraftAddress(link.key)} ${lorica[i] ?? 'the server default'} (nginx ${nginx[i]})`);
    // On the line of the first backend whose weight is not the one imported for it.
    const cause = links.find((link, i) => lorica[i] !== link.imported);
    report(
      'warning',
      cause?.line ?? line,
      'server',
      `The backends of ${where} keep weights that share connections otherwise than nginx: ${listed.join(', ')}. A backend's weight belongs to the backend, which this import reuses or another upstream weighed first.`,
    );
  }
}

/**
 * Import the `stream {}` blocks `parsed` holds: one stream draft per
 * `listen` line of each stream server, the backend drafts they link,
 * and a diagnostic for every statement not mapped. Pure: the wizard
 * runs it again with the operator's certificate choices and the streams
 * left out, and writes the other answers over it (`answeredDraft`).
 *
 * @param parsed - Output of `parseNginxConfig`
 * @param context - What exists already, and the operator's choices
 */
export function importNginxStreams(parsed: NginxParseResult, context: StreamImportContext): NginxStreamImport {
  const importer = new Importer(parsed, context);
  importer.run();
  const report: Report = (level, line, directive, message) => importer.diagnostics.push({ level, line, message, directive });
  const existing = context.existing ?? { backends: [], streams: [], routes: [] };
  const http = context.http ?? { backends: [], routeLinks: [] };
  const excluded = new Set(context.excludedStreams ?? []);
  checkListeners(importer.streams, existing.streams ?? [], excluded);
  const attachmentsChecked = resolveExisting(importer.streams, importer.pool.drafts, existing, http, excluded, report);
  reportWeightShares(importer.weightedLinks, importer.pool.drafts, existing, http, report);
  const streams = importer.streams.map((draft) => answeredDraft(draft));
  const seen = new Set<string>();
  const diagnostics = importer.diagnostics.filter((d) => {
    const key = `${d.line}\u0000${d.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return {
    streams,
    backends: importer.pool.drafts,
    diagnostics,
    annotations: importer.annotations.sort((a, b) => a.line - b.line),
    attachmentsChecked,
  };
}
