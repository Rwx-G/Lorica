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
 * the id each create answers. Nothing here refuses what the server
 * would: a value outside a range is sent as read, and the server's
 * refusal is shown on that item. What the importer decides itself is
 * which field a directive reaches, by `fieldsFor` and `choicesOf` of the
 * stream form, the rule of D6, by `udpStreamNeedsSourceLimit`, and
 * which existing backend an upstream server may reuse, by the attachment
 * rule of `stream-attachments.ts`.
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
import {
  attachmentBackendOf,
  attachmentLinksOf,
  attachmentReason,
  attachmentRouteLinksOf,
  attachmentStreamOf,
  backendAddressHost,
  checkBackendAttachments,
  needsLocalBackendFlag,
  type AttachmentStreamSource,
} from './stream-attachments';
import {
  STREAM_MATCH_RULE_NAME_MAX_LEN,
  STREAM_NAME_MAX_LEN,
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
 * API did not answer is `null`: the attachment rule is then left to the
 * server, which refuses a link it does not allow when the stream is
 * created.
 */
export interface ExistingConfig {
  backends: readonly BackendResponse[];
  streams: readonly AttachmentStreamSource[] | null;
  routes: readonly Pick<RouteResponse, 'id' | 'backends'>[] | null;
}

/** Why a stream draft cannot be applied as it stands: the preview asks the operator for what is missing. */
export type StreamImportBlocker =
  /** D6: a UDP stream on an exposed address with no source allowlist and no explicit cap within the bound. */
  | { kind: 'udp_exposed'; message: string }
  /** A terminating stream with no certificate chosen. */
  | { kind: 'certificate'; message: string }
  /** PROXY accept with no trusted peer (`set_real_ip_from`). */
  | { kind: 'proxy_trusted_cidrs'; message: string }
  /** A backend on a local or cloud instance metadata address: the operator acknowledges it, which sets `allow_local_backend`. */
  | { kind: 'local_backend'; message: string; addresses: string[] };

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
  blockers: StreamImportBlocker[];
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
   * against every stored stream and route; false when a list could not
   * be read, leaving the attachment rule to the server.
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
  if (!/^(\d+(ms|[smhdwMy])?\s*)+$/.test(text)) return null;
  let total = 0;
  for (const part of text.matchAll(/(\d+)(ms|[smhdwMy])?/g)) {
    total += Number(part[1]) * DURATION_UNITS_MS[part[2] ?? ''];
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

interface IpValue {
  family: 4 | 6;
  value: bigint;
}

function parseIpv4(text: string): bigint | null {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null;
  return parts.reduce((acc, p) => (acc << 8n) | BigInt(Number(p)), 0n);
}

/** `count` 16-bit groups written with at most one `::`, or `null`. */
function parseIpv6Groups(text: string, count: number): bigint[] | null {
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const split = (s: string) => (s === '' ? [] : s.split(':'));
  const head = split(halves[0]);
  const tail = halves.length === 2 ? split(halves[1]) : [];
  if (halves.length === 1 ? head.length !== count : head.length + tail.length > count - 1) return null;
  const groups = halves.length === 1 ? head : [...head, ...new Array<string>(count - head.length - tail.length).fill('0'), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.map((g) => BigInt(parseInt(g, 16)));
}

/** An IPv6 address, its last 32 bits possibly written as IPv4 (`::ffff:192.0.2.1`), or `null`. */
function parseIpv6(text: string): bigint | null {
  let groups: bigint[] | null;
  if (text.includes('.')) {
    const cut = text.lastIndexOf(':');
    const v4 = parseIpv4(text.slice(cut + 1));
    const head = text.slice(0, cut + 1);
    const prefix = parseIpv6Groups(head.endsWith('::') ? head : head.slice(0, -1), 6);
    groups = v4 === null || prefix === null ? null : [...prefix, v4 >> 16n, v4 & 0xffffn];
  } else {
    groups = parseIpv6Groups(text, 8);
  }
  return groups === null ? null : groups.reduce((acc, g) => (acc << 16n) | g, 0n);
}

function parseIp(text: string): IpValue | null {
  const v4 = parseIpv4(text);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = text.includes(':') ? parseIpv6(text) : null;
  return v6 === null ? null : { family: 6, value: v6 };
}

interface Cidr {
  family: 4 | 6;
  network: bigint;
  prefix: number;
}

/** An address or CIDR as `allow`, `deny` and `set_real_ip_from` write it, or `null`. */
function parseCidr(text: string): Cidr | null {
  const [addr, prefixText, extra] = text.split('/');
  if (extra !== undefined) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  const bits = ip.family === 4 ? 32 : 128;
  const prefix = prefixText === undefined ? bits : /^\d{1,3}$/.test(prefixText) ? Number(prefixText) : NaN;
  if (!(prefix >= 0 && prefix <= bits)) return null;
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(bits - prefix);
  return { family: ip.family, network: ip.value & mask, prefix };
}

/** Whether two CIDRs share an address. */
function cidrsOverlap(a: Cidr, b: Cidr): boolean {
  if (a.family !== b.family) return false;
  const bits = a.family === 4 ? 32 : 128;
  const shorter = Math.min(a.prefix, b.prefix);
  const shift = BigInt(bits - shorter);
  return a.network >> shift === b.network >> shift;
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
    if (parseIp(address)?.family !== 6) return `"${address}" is no IPv6 address`;
    ipv6 = true;
  } else if (spec.includes(':')) {
    const cut = spec.lastIndexOf(':');
    const host = spec.slice(0, cut);
    ports = spec.slice(cut + 1);
    if (host !== '*') {
      if (parseIp(host)?.family !== 4) return `"${host}" is no IP address: a Lorica stream listens on an address, not a name`;
      address = host;
    }
  } else if (/^[\d-]+$/.test(spec)) {
    ports = spec;
  } else {
    return `"${spec}" names no port`;
  }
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

/** `text` in the alphabet of stream and rule names: lowercase letters, digits, `-` and `_`. */
function nameWords(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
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
  return blockers;
}

// ---------------------------------------------------------------------------
// Upstreams and backends
// ---------------------------------------------------------------------------

interface UpstreamServerPlan {
  address: string;
  /** `undefined` for the server default: no server of the upstream sets a weight. */
  weight: number | undefined;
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

/** Whether a backend address carries a port: `host:port` or `[v6]:port`. */
function hasPort(address: string): boolean {
  if (address.startsWith('[')) return /\]:\d+$/.test(address);
  return /^[^:]+:\d+$/.test(address);
}

/** A target with the stream's single listen port given when it names none. */
function withListenPort(address: string, port: number): string {
  return address.includes(':') && !address.startsWith('[') ? `[${address}]:${port}` : `${address}:${port}`;
}

class BackendPool {
  readonly drafts: BackendImportDraft[] = [];
  /** Per draft key, the stream and rule each link was made for. */
  private readonly links = new Map<string, { stream: string; rule: string | null }[]>();

  constructor(private readonly diagnostics: NginxDiagnostic[]) {}

  /**
   * The key of a backend draft at `address` for `stream` (and `rule`):
   * a draft of the same protocol already at that address that does not
   * serve another rule of the same stream, else a new one. A UDP
   * stream's backend is never shared with a TCP stream, a backend serves
   * one rule of a stream, and a portless backend or one of a UDP stream
   * is created with its active check off, since a check could not probe
   * it (nginx's own checks are passive). A weight differing from the
   * draft's keeps the draft's and is reported.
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
      if (weight !== undefined && reusable.request.weight !== weight) {
        this.diagnostics.push({
          level: 'warning',
          line,
          message: `Backend ${address} is imported once with weight ${reusable.request.weight ?? 'default'}; the weight ${weight} given here is not applied, as the weight belongs to the backend.`,
          directive: 'server',
        });
      }
      this.linkTo(reusable.key, stream, rule);
      return reusable.key;
    }
    const sameAddress = this.drafts.filter((d) => d.request.address === address).length;
    const key = sameAddress === 0 ? address : `${address}#${sameAddress + 1}`;
    const request: CreateBackendRequest = { address };
    if (weight !== undefined) request.weight = weight;
    if (protocol === 'udp' || !hasPort(address)) request.health_check_enabled = false;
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

class Importer {
  readonly diagnostics: NginxDiagnostic[] = [];
  readonly annotations: StreamLineAnnotation[] = [];
  readonly streams: StreamImportDraft[] = [];
  readonly pool = new BackendPool(this.diagnostics);
  private readonly takenNames: Set<string>;
  private readonly upstreamPlans = new Map<NginxStreamUpstream, UpstreamPlan>();
  private readonly mapRules = new Map<NginxStreamMap, { target: string; names: string[]; line: number }[]>();
  /** The `limit_conn_zone` keys by zone name. */
  private readonly zoneKeys = new Map<string, string>();
  /** The mapped `stream {}` statements its servers inherit. */
  private readonly inherited: NginxDirective[] = [];

  constructor(
    private readonly parsed: NginxParseResult,
    private readonly context: StreamImportContext,
  ) {
    this.takenNames = new Set(context.existingStreamNames);
  }

  run(): void {
    this.readStreamLevel();
    for (const upstream of this.parsed.streamUpstreams) this.planUpstream(upstream);
    for (const map of this.parsed.streamMaps) this.readMap(map);
    for (const server of this.parsed.streamServers) this.importServer(server);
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

  /**
   * The entry of a statement, its line annotated; an unknown statement
   * and one the map only reports yield their diagnostic here and
   * `undefined`, so the caller maps what is left.
   */
  private entryFor(context: NginxStreamContext, name: string, line: number, where: string): NginxStreamDirectiveEntry | undefined {
    const entry = streamDirectiveEntry(context, name);
    this.annotate(line, name, entry);
    if (!entry) {
      this.report('warning', line, name, `"${name}" ${where} is not a stream directive Lorica knows: not imported.`);
      return undefined;
    }
    if (entry.lorica.length === 0) {
      this.report(entry.level, line, name, `"${name}" ${where}: ${entry.note}`);
      return undefined;
    }
    return entry;
  }

  private readStreamLevel(): void {
    for (const d of this.parsed.streamDirectives) {
      const entry = this.entryFor('stream', d.name, d.line, 'in stream {}');
      if (!entry) continue;
      if (d.name === 'limit_conn_zone') {
        const zone = /zone=([^:\s]+)/.exec(d.value);
        const key = d.value.split(/\s+/)[0];
        if (zone) this.zoneKeys.set(zone[1], key);
        else this.report('warning', d.line, d.name, 'limit_conn_zone names no zone: not imported.');
      } else if (entry.contexts.includes('server')) {
        this.inherited.push(d);
      }
    }
  }

  private planUpstream(upstream: NginxStreamUpstream): void {
    this.annotate(upstream.line, 'upstream', streamDirectiveEntry('stream', 'upstream'));
    for (const d of upstream.directives) this.entryFor('upstream', d.name, d.line, `in upstream "${upstream.name}"`);
    const anyWeight = upstream.servers.some((s) => s.params.some((p) => p.name === 'weight'));
    const servers: UpstreamServerPlan[] = [];
    for (const server of upstream.servers) {
      this.annotate(server.line, 'server', streamDirectiveEntry('upstream', 'server'));
      if (server.address.startsWith('unix:')) {
        this.report('warning', server.line, 'server', `Server ${server.address} of upstream "${upstream.name}" is a Unix socket, which no Lorica backend reaches: not imported.`);
        continue;
      }
      const plan: UpstreamServerPlan = { address: server.address, weight: anyWeight ? 1 : undefined, backup: false, maxConns: undefined, line: server.line };
      let down = false;
      for (const param of server.params) {
        const entry = streamDirectiveEntry('upstream_server', param.name);
        if (!entry) {
          this.report('warning', server.line, 'server', `Parameter "${param.name}" of server ${server.address} is not one Lorica knows: not imported.`);
          continue;
        }
        if (entry.lorica.length === 0) {
          this.report(entry.level, server.line, 'server', `Parameter "${param.name}" of server ${server.address}: ${entry.note}`);
          if (param.name === 'down') down = true;
          continue;
        }
        const count = param.value === null ? null : parseCount(param.value);
        if (param.name === 'backup') plan.backup = true;
        else if (param.name === 'weight' && count !== null && count > 0) plan.weight = count;
        else if (param.name === 'max_conns' && count !== null) plan.maxConns = count === 0 ? undefined : count;
        else this.report('warning', server.line, 'server', `"${param.name}=${param.value ?? ''}" of server ${server.address} is no count: not imported.`);
      }
      if (!down) servers.push(plan);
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
    for (const entry of map.entries) {
      const special = entry.value === '' || entry.key === 'default' || entry.key === 'include';
      if (special) {
        if (entry.key === 'include') {
          this.annotate(entry.line, 'include', undefined);
          this.report('error', entry.line, 'include', `Unresolved include in map ${map.variable}: ${entry.value}. Paste file contents to resolve.`);
          continue;
        }
        this.entryFor('map', entry.key, entry.line, `in map ${map.variable}`);
        continue;
      }
      const key = entry.key.replace(/^(["'])(.*)\1$/, '$2');
      const names: string[] = [];
      if (key.startsWith('~')) {
        this.report('warning', entry.line, 'map', `Map key ${key} is a regular expression: Lorica rules match exact and *. names only; not imported.`);
      } else if (key.startsWith('*.') || key.startsWith('.')) {
        if (!hostnames) {
          this.report('warning', entry.line, 'map', `Map key ${key} is a wildcard, which nginx reads as one only with "hostnames": not imported.`);
        } else if (key.startsWith('.')) {
          names.push(key.slice(1).toLowerCase(), `*${key.toLowerCase()}`);
        } else {
          names.push(key.toLowerCase());
        }
      } else if (key.endsWith('.*') || key.includes('*')) {
        this.report('warning', entry.line, 'map', `Map key ${key} has a wildcard Lorica rules do not take (only a leading *.): not imported.`);
      } else {
        names.push(key.toLowerCase());
      }
      if (names.length === 0) {
        this.annotations.push({ line: entry.line, directive: key, kind: 'reported', text: 'not imported' });
        continue;
      }
      this.annotations.push({ line: entry.line, directive: key, kind: 'mapped', text: `a TLS rule for ${entry.value}` });
      const group = byTarget.get(entry.value) ?? { target: entry.value, names: [], line: entry.line };
      for (const name of names) if (!group.names.includes(name)) group.names.push(name);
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
      if (this.entryFor('server', d.name, d.line, `in the stream server at line ${server.line}`)) settings.push(d);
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
   * apart and reported, since one stream cannot be both.
   */
  private mergeWildcards(read: { listen: NginxDirective; parsed: ParsedListen }[]): { listen: NginxDirective; parsed: ParsedListen }[] {
    const isWildcard = (l: ParsedListen) => parseIp(l.address)?.value === 0n;
    const samePorts = (a: ParsedListen, b: ParsedListen) => a.portFirst === b.portFirst && a.portLast === b.portLast && a.udp === b.udp;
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
              samePorts(entry.parsed, other.parsed),
          )
        : undefined;
      if (!twin) {
        out.push(entry);
        continue;
      }
      if (twin.parsed.ssl !== entry.parsed.ssl || twin.parsed.proxyProtocol !== entry.parsed.proxyProtocol) {
        this.report(
          'warning',
          twin.listen.line,
          'listen',
          `listen ${twin.listen.value} and listen ${entry.listen.value} (line ${entry.listen.line}) are the IPv4 and IPv6 wildcards of one port with different parameters: Lorica binds :: dual-stack, so the two streams share one socket and the second is refused when applied.`,
        );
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
    const draft: StreamImportDraft = { request, serverLine: server.line, listenLine: listen.line, certificates: [], blockers: [], refusals: [] };
    const writable = request as Record<string, unknown>;
    const notApplicable = (d: NginxDirective, why = '') =>
      this.report('warning', d.line, d.name, `${d.name} does not apply to ${where}${why}: not imported there.`);
    const put = (field: StreamField, value: unknown, d: NginxDirective): boolean => {
      if (!fields.has(field)) {
        notApplicable(d);
        return false;
      }
      writable[field] = value;
      return true;
    };
    const udp: StreamUdpSettingsInput = {};
    const putUdp = <K extends keyof StreamUdpSettingsInput>(key: K, value: StreamUdpSettingsInput[K], d: NginxDirective) => {
      if (!fields.has('udp')) notApplicable(d);
      else udp[key] = value;
    };

    if (l.ipv6 && !l.others.some((p) => p.name === 'ipv6only' && p.value === 'off')) {
      this.report('info', listen.line, 'listen', `listen ${listen.value}: nginx binds IPv6 only here (ipv6only=on); Lorica binds :: dual-stack.`);
    }
    if (l.proxyProtocol) {
      const trusted = all('set_real_ip_from').map((d) => d.value.trim());
      const pseudo: NginxDirective = { name: 'proxy_protocol', value: '', line: listen.line };
      if (put('proxy_protocol_accept', true, pseudo)) {
        request.proxy_protocol_trusted_cidrs = trusted;
        if (trusted.length === 0) {
          this.report('warning', listen.line, 'listen', `listen ${listen.value} accepts the PROXY protocol, and no set_real_ip_from names the peers trusted to send it: give them in the preview.`);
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
    this.applyCertificates(draft, directives, tlsMode, notApplicable);
    this.applyBackends(draft, proxyPass, map, l, protocol, tlsMode, fields);
    draft.blockers = streamBlockers(request);
    this.streams.push(draft);
  }

  private applySettings(
    draft: StreamImportDraft,
    directives: NginxDirective[],
    put: (field: StreamField, value: unknown, d: NginxDirective) => boolean,
    putUdp: <K extends keyof StreamUdpSettingsInput>(key: K, value: StreamUdpSettingsInput[K], d: NginxDirective) => void,
    protocol: StreamProtocol,
    notApplicable: (d: NginxDirective, why?: string) => void,
    where: string,
  ): void {
    const request = draft.request;
    const access: NginxDirective[] = [];
    let nextUpstreamOff = false;
    let tries: NginxDirective | undefined;
    let sourceCap: { value: number; d: NginxDirective } | undefined;
    const proxySsl: NginxDirective[] = [];
    const bad = (d: NginxDirective, what: string) => this.report('warning', d.line, d.name, `${d.name} ${d.value}: ${what}; not imported.`);

    for (const d of directives) {
      const value = d.value.trim();
      switch (d.name) {
        case 'proxy_connect_timeout': {
          const ms = parseNginxDurationMs(value);
          if (ms === null) bad(d, 'no time');
          else put('connect_timeout_ms', ms, d);
          break;
        }
        case 'proxy_timeout': {
          const ms = parseNginxDurationMs(value);
          if (ms === null) bad(d, 'no time');
          else if (put('idle_timeout_s', Math.max(1, Math.ceil(ms / 1000)), d) && ms % 1000 !== 0) {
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
            put('clienthello_timeout_ms', ms, d);
          }
          break;
        }
        case 'proxy_responses': {
          const n = parseCount(value);
          if (n === null) bad(d, 'no count');
          else putUdp('responses_per_request', n, d);
          break;
        }
        case 'proxy_requests': {
          const n = parseCount(value);
          if (n === null) bad(d, 'no count');
          else if (n === 0) {
            this.report('warning', d.line, d.name, 'proxy_requests 0 lifts the bound in nginx; an import never lifts a UDP bound, so the server default applies.');
          } else putUdp('requests_per_session', n, d);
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
          } else if (words.length === 1 && parseIp(words[0]) !== null) {
            put('source_addresses', [words[0]], d);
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
          else if (bytes > 0) put(d.name === 'proxy_upload_rate' ? 'upload_rate_bps' : 'download_rate_bps', bytes, d);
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
          proxySsl.push(d);
          break;
        default:
          break;
      }
    }

    const nextUpstream = directives.filter((d) => d.name === 'proxy_next_upstream').at(-1);
    if (nextUpstreamOff && nextUpstream) put('max_connect_attempts', 1, nextUpstream);
    else if (tries) {
      const n = parseCount(tries.value);
      if (n === null) bad(tries, 'no count');
      else if (n === 0) this.report('info', tries.line, tries.name, 'proxy_next_upstream_tries 0 is unlimited in nginx; Lorica keeps its own bound on connect attempts.');
      else put('max_connect_attempts', n, tries);
    }
    if (sourceCap) {
      if (protocol === 'udp') putUdp('source_session_cap', sourceCap.value, sourceCap.d);
      else put('source_max_connections', sourceCap.value, sourceCap.d);
    }
    this.applyAccess(access, put, where);
    this.applyUpstreamTls(draft, proxySsl, directives, put, notApplicable, where);
  }

  /**
   * `allow` and `deny` in nginx's order, translated to Lorica's lists:
   * nginx takes the first rule that matches and admits a client none
   * matches; Lorica refuses a denied source whatever its allowlist says
   * and admits only the allowlist when one is set. Every case where the
   * two would decide differently is reported.
   */
  private applyAccess(
    rules: NginxDirective[],
    put: (field: StreamField, value: unknown, d: NginxDirective) => boolean,
    where: string,
  ): void {
    if (rules.length === 0) return;
    const terminalIndex = rules.findIndex((d) => d.value.trim() === 'all');
    const terminal = terminalIndex === -1 ? undefined : rules[terminalIndex];
    const reached = terminal ? rules.slice(0, terminalIndex) : rules;
    if (terminal) {
      for (const d of rules.slice(terminalIndex + 1)) {
        this.report('warning', d.line, d.name, `${d.name} ${d.value} comes after ${terminal.name} all (line ${terminal.line}), which nginx never reads past: not imported.`);
      }
    }
    const entries: { d: NginxDirective; cidr: Cidr }[] = [];
    for (const d of reached) {
      const cidr = parseCidr(d.value.trim());
      if (!cidr) this.report('warning', d.line, d.name, `${d.name} ${d.value}: no address or CIDR; not imported.`);
      else if (cidr.prefix === 0) this.report('warning', d.line, d.name, `${d.name} ${d.value}: Lorica refuses a /0 entry; not imported.`);
      else entries.push({ d, cidr });
    }
    const allows = entries.filter((e) => e.d.name === 'allow');
    const denies = entries.filter((e) => e.d.name === 'deny');
    for (const allow of allows) {
      for (const deny of denies) {
        if (entries.indexOf(deny) > entries.indexOf(allow) && cidrsOverlap(allow.cidr, deny.cidr)) {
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
    if (!terminal && allows.length > 0) {
      this.report(
        'warning',
        allows[0].d.line,
        'allow',
        `No "deny all" follows the allow rules: nginx admits every client no rule names, Lorica admits only the allowlist on ${where}.`,
      );
    }
    if (terminal?.name === 'deny' && allowList.length === 0) {
      put('enabled', false, terminal);
      this.report('warning', terminal.line, 'deny', `deny all with no allow before it refuses every client: ${where} is imported disabled.`);
    }
    if (allowList.length > 0) put('source_allow_cidrs', allowList, allows[0].d);
    if (denies.length > 0) put('source_deny_cidrs', denies.map((e) => e.d.value.trim()), denies[0].d);
  }

  private applyUpstreamTls(
    draft: StreamImportDraft,
    proxySsl: NginxDirective[],
    directives: NginxDirective[],
    put: (field: StreamField, value: unknown, d: NginxDirective) => boolean,
    notApplicable: (d: NginxDirective, why?: string) => void,
    where: string,
  ): void {
    const last = (name: string) => proxySsl.filter((d) => d.name === name).at(-1);
    const on = last('proxy_ssl');
    const certificate = directives.filter((d) => d.name === 'proxy_ssl_certificate').at(-1);
    if (on?.value.trim() !== 'on') {
      for (const d of [...proxySsl.filter((d) => d.name !== 'proxy_ssl'), ...(certificate ? [certificate] : [])]) {
        this.report('warning', d.line, d.name, `${d.name} has no effect without proxy_ssl on: not imported on ${where}.`);
      }
      return;
    }
    const tls: StreamUpstreamTls = {};
    const verify = last('proxy_ssl_verify');
    tls.skip_verify = verify?.value.trim() !== 'on';
    if (verify?.value.trim() === 'on') {
      this.report(
        'warning',
        verify.line,
        verify.name,
        `proxy_ssl_verify on: ${where} verifies its backends; give upstream_tls.ca_cert_pem the CA certificate (PEM) of proxy_ssl_trusted_certificate after import, the file is not read.`,
      );
    }
    const serverName = last('proxy_ssl_server_name');
    const sslName = last('proxy_ssl_name');
    if (serverName?.value.trim() === 'on') {
      const nameValue = sslName?.value.trim();
      if (nameValue === undefined) tls.server_name = { mode: 'backend_address' };
      else if (nameValue === '$ssl_server_name') tls.server_name = { mode: 'client' };
      else if (nameValue.includes('$')) {
        this.report('warning', sslName!.line, sslName!.name, `proxy_ssl_name ${nameValue}: Lorica sends a fixed name, the backend address or the client's name only; not imported.`);
      } else tls.server_name = { mode: 'fixed', name: nameValue };
    } else if (sslName) {
      this.report('warning', sslName.line, sslName.name, `proxy_ssl_name has no effect without proxy_ssl_server_name on: not imported on ${where}.`);
    }
    if (certificate) {
      const choice = this.chooseCertificate('upstream_client', certificate);
      draft.certificates.push(choice);
      if (choice.selected) tls.client_certificate_id = choice.selected;
      else {
        this.report('warning', certificate.line, certificate.name, `proxy_ssl_certificate ${certificate.value}: no stored certificate is chosen for it on ${where}; choose one in the preview.`);
      }
    }
    if (!put('upstream_tls', tls, on)) {
      for (const d of proxySsl.filter((d) => d !== on)) notApplicable(d);
    }
  }

  private chooseCertificate(target: CertificateChoice['target'], d: NginxDirective): CertificateChoice {
    const path = d.value.trim();
    const candidates = certificateCandidates(path, this.context.certificates);
    const chosen = this.context.certificateChoices?.[path];
    const selected = chosen ?? (candidates.length === 1 ? candidates[0] : null);
    return { target, path, line: d.line, candidates, selected };
  }

  private applyCertificates(
    draft: StreamImportDraft,
    directives: NginxDirective[],
    tlsMode: StreamTlsMode,
    notApplicable: (d: NginxDirective, why?: string) => void,
  ): void {
    const certificates = directives.filter((d) => d.name === 'ssl_certificate');
    if (tlsMode !== 'terminate') {
      for (const d of certificates) notApplicable(d, ', which terminates no TLS');
      return;
    }
    const ids: string[] = [];
    for (const d of certificates) {
      const choice = this.chooseCertificate('tls_terminate', d);
      draft.certificates.push(choice);
      if (choice.selected && !ids.includes(choice.selected)) ids.push(choice.selected);
    }
    draft.request.tls_terminate = { certificate_ids: ids };
  }

  /** The backends one `proxy_pass` target reaches, with the link each needs. */
  private targetServers(
    target: string,
    line: number,
    l: ParsedListen,
    where: string,
  ): { servers: UpstreamServerPlan[]; loadBalancing: StreamLoadBalancing | undefined; balancingLine: number } {
    const upstream = this.parsed.streamUpstreams.find((u) => u.name === target);
    const plan = upstream ? this.upstreamPlans.get(upstream) : undefined;
    const raw: UpstreamServerPlan[] = plan
      ? plan.servers
      : target.startsWith('unix:')
        ? []
        : [{ address: target, weight: undefined, backup: false, maxConns: undefined, line }];
    if (!plan && target.startsWith('unix:')) {
      this.report('warning', line, 'proxy_pass', `proxy_pass ${target}: a Unix socket is no Lorica backend; ${where} gets no backend from it.`);
    }
    const range = l.portFirst !== l.portLast;
    const servers: UpstreamServerPlan[] = [];
    for (const server of raw) {
      const ported = hasPort(server.address);
      if (range && ported) {
        this.report(
          'warning',
          server.line,
          'server',
          `Backend ${server.address} carries a port and cannot serve port-range ${where}, which forwards each port to the same backend port: not linked; give the host without a port.`,
        );
      } else if (!range && !ported) {
        this.report('info', server.line, 'server', `Backend ${server.address} names no port: ${where} reaches it on its listen port, ${l.portFirst}, as nginx does.`);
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
    const link = (servers: UpstreamServerPlan[], rule: string | null) => {
      const primary: string[] = [];
      const backup: string[] = [];
      const caps: Record<string, number> = {};
      for (const server of servers) {
        const key = this.pool.take(server.address, server.weight, protocol, server.line, request.name, rule);
        const list = server.backup ? backup : primary;
        if (primary.includes(key) || backup.includes(key)) {
          this.report('info', server.line, 'server', `Backend ${server.address} is listed twice for ${where}: one link is made.`);
          continue;
        }
        list.push(key);
        if (server.maxConns !== undefined) caps[key] = server.maxConns;
      }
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
        const links = link(target.servers, ruleName);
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

    const target = proxyPass.value.trim();
    if (target.startsWith('$')) {
      this.report(
        'warning',
        proxyPass.line,
        'proxy_pass',
        `proxy_pass ${target}: ${where} routes on a variable Lorica cannot read (only a map of $ssl_preread_server_name with ssl_preread on); it is imported with no backend.`,
      );
      return;
    }
    const resolved = this.targetServers(target, proxyPass.line, l, where);
    setBalancing(resolved.loadBalancing, resolved.balancingLine);
    if (tlsMode === 'terminate') {
      const ruleName = uniqueName(nameWords(target) || 'backends', new Set(), STREAM_MATCH_RULE_NAME_MAX_LEN);
      const links = link(resolved.servers, ruleName);
      const served = this.context.certificates.filter((c) => request.tls_terminate?.certificate_ids.includes(c.id));
      const serverNames = [...new Set(served.flatMap((c) => [c.domain, ...c.san_domains].map((n) => n.toLowerCase())))];
      const rule: StreamMatchRule = { name: ruleName, matcher: { kind: 'tls', server_names: serverNames }, backend_ids: links.primary };
      if (links.backup.length > 0) rule.backup_backend_ids = links.backup;
      if (Object.keys(links.caps).length > 0) rule.backend_max_active = links.caps;
      request.match_rules = [rule];
      this.report(
        'info',
        proxyPass.line,
        'proxy_pass',
        `${where} routes the names its certificate serves to these backends; a client naming another is closed, as Lorica has no default backend.`,
      );
      return;
    }
    if (!fields.has('backend_ids')) return;
    const links = link(resolved.servers, null);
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
  /** `undefined` for the server default. */
  weight: number | undefined;
  stored: boolean;
}

/** Two drafts whose listens are one socket for Lorica: the IPv4 and IPv6 wildcards, or one address, of one protocol on overlapping ports. */
function sameSocket(a: CreateStreamRequest, b: CreateStreamRequest): boolean {
  if (a.protocol !== b.protocol) return false;
  const lastA = a.port_last ?? a.port_first;
  const lastB = b.port_last ?? b.port_first;
  if (a.port_first > lastB || b.port_first > lastA) return false;
  const wildcard = (address: string) => address === '0.0.0.0' || address === '::';
  return a.listen_address === b.listen_address || (wildcard(a.listen_address) && wildcard(b.listen_address));
}

/**
 * Decide, for each backend draft, whether it reuses a backend at its
 * address: the first stored one, then the one the HTTP side of the
 * import creates, that the attachment rule lets serve every link the
 * draft makes, beside the links that backend already has or the HTTP
 * side gives it. A refusal the draft's own create would meet too (a
 * local address, a backup with no primary) is the stream's, not the
 * reuse's, and does not stop it. Then note, on each stream draft, what
 * the server would still refuse, and report weights that differ from a
 * reused backend's, which stay.
 *
 * @returns Whether every stored stream and route was read.
 */
function resolveExisting(
  streams: readonly StreamImportDraft[],
  backends: readonly BackendImportDraft[],
  existing: ExistingConfig,
  http: HttpImportPlan,
  report: (level: NginxDiagnostic['level'], line: number, directive: string, message: string) => void,
): boolean {
  const checked = existing.streams !== null && existing.routes !== null;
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
  const candidatesAt = (address: string): ReuseCandidate[] => [
    ...existing.backends
      .filter((b) => b.address === address)
      .map((b) => ({ view: attachmentBackendOf(b), weight: b.weight, stored: true })),
    ...http.backends
      .filter((b) => b.address === address)
      .map((b) => ({ view: createdBackendView(httpBackendId(b.address), b), weight: b.weight, stored: false })),
  ];
  const draftStreams = streams.map((d) => attachmentStreamOf({ ...d.request, id: draftStreamId(d) }));
  const draftLinks = streams.flatMap((d) => attachmentLinksOf({ ...d.request, id: draftStreamId(d) }));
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
  for (const draft of backends) {
    const candidates = candidatesAt(draft.request.address);
    if (candidates.length === 0) continue;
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
      const conflict = checked
        ? check(candidate.view, [
            ...linksNow().filter((link) => link.backend_id !== draft.key),
            ...draftLinks.filter((link) => link.backend_id === draft.key).map((link) => ({ ...link, backend_id: id })),
          ])
        : null;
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
      if (draft.request.weight !== undefined && draft.request.weight !== candidate.weight) {
        const weight = candidate.weight ?? 'default';
        report(
          'warning',
          draft.lines[0],
          'server',
          candidate.stored
            ? `Backend ${draft.request.address} exists with weight ${weight} and is reused: the imported weight ${draft.request.weight} is not applied, the existing weight stays.`
            : `Backend ${draft.request.address} is created by the HTTP side of this import with weight ${weight}, and the stream reuses it: the imported weight ${draft.request.weight} is not applied.`,
        );
      }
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
  for (const draft of streams) {
    const keys = linkedBackendKeys(draft.request);
    const backendViews = keys.map((key) => views.get(key)).filter((v): v is StreamAttachmentBackend => v !== undefined);
    // A local backend is a blocker the operator acknowledges; the rest is judged as if they had.
    const id = draftStreamId(draft);
    const conflict = checkBackendAttachments({
      backends: backendViews,
      streams: allStreams.map((s) => (s.id === id ? { ...s, allow_local_backend: true } : s)),
      stream_backends: linksNow(),
      route_backends: routeLinks,
    });
    if (conflict) {
      const address = backendViews.find((v) => v.id === conflict.backend_id)?.address ?? conflict.backend_id;
      draft.refusals = [`Backend ${address}: ${attachmentReason(conflict)}.`];
    }
  }
  return checked;
}

/**
 * Report the drafts of different servers that Lorica would bind as one
 * socket (the wildcards of one server are merged, or reported, by
 * `mergeWildcards`): the second is refused when applied.
 */
function reportSharedSockets(
  streams: readonly StreamImportDraft[],
  report: (level: NginxDiagnostic['level'], line: number, directive: string, message: string) => void,
): void {
  for (const [i, a] of streams.entries()) {
    const b = streams.slice(i + 1).find((other) => other.serverLine !== a.serverLine && sameSocket(a.request, other.request));
    if (b) {
      report(
        'warning',
        b.listenLine,
        'listen',
        `Stream "${b.request.name}" listens where stream "${a.request.name}" does (line ${a.listenLine}): Lorica binds :: dual-stack, so the second is refused when applied.`,
      );
    }
  }
}

/**
 * Import the `stream {}` blocks `parsed` holds: one stream draft per
 * `listen` line of each stream server, the backend drafts they link,
 * and a diagnostic for every statement not mapped. Pure: the wizard
 * runs it again with the operator's certificate choices.
 *
 * @param parsed - Output of `parseNginxConfig`
 * @param context - What exists already, and the operator's choices
 */
export function importNginxStreams(parsed: NginxParseResult, context: StreamImportContext): NginxStreamImport {
  const importer = new Importer(parsed, context);
  importer.run();
  const report = (level: NginxDiagnostic['level'], line: number, directive: string, message: string) =>
    importer.diagnostics.push({ level, line, message, directive });
  reportSharedSockets(importer.streams, report);
  const attachmentsChecked =
    context.existing || context.http
      ? resolveExisting(
          importer.streams,
          importer.pool.drafts,
          context.existing ?? { backends: [], streams: [], routes: [] },
          context.http ?? { backends: [], routeLinks: [] },
          report,
        )
      : true;
  const seen = new Set<string>();
  const diagnostics = importer.diagnostics.filter((d) => {
    const key = `${d.line}\u0000${d.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return {
    streams: importer.streams,
    backends: importer.pool.drafts,
    diagnostics,
    annotations: importer.annotations.sort((a, b) => a.line - b.line),
    attachmentsChecked,
  };
}
