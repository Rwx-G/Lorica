// Import pipeline helpers for the Nginx import wizard.
//
// These helpers encapsulate the synchronous route-request build and the
// async import orchestration (backends, security presets, certificates,
// routes, then the streams and their backends). Kept in a plain TypeScript module so the Svelte component
// stays focused on state and presentation.

import { api, type CreateBackendRequest, type CreateStreamRequest, type StreamMatchRule } from '../../lib/api';
import {
  formStateToCreateRequest,
  ROUTE_DEFAULTS,
  type RouteFormState,
} from '../../lib/route-form';
import type { LoricaRouteImport, PathRuleImport } from '../../lib/nginx-parser';
import {
  linkedBackendKeys,
  type BackendImportDraft,
  type HttpImportPlan,
  type StreamImportDraft,
} from '../../lib/nginx-stream-import';
import { backendAddressKey } from '../../lib/stream-attachments';
import type { ApplyResult, BackendCheck, CertEntry } from './types';

/**
 * Build a CreateRouteRequest from a LoricaRouteImport using a
 * (backend_address -> backend_id) map to resolve references.
 */
export function buildCreateRequest(
  route: LoricaRouteImport,
  backendIdMap: Map<string, string>,
): ReturnType<typeof formStateToCreateRequest> {
  const backendIds: string[] = [];
  for (const addr of route.backend_addresses) {
    const id = backendIdMap.get(addr);
    if (id) backendIds.push(id);
  }

  const form: RouteFormState = {
    ...ROUTE_DEFAULTS,
    hostname: route.hostname,
    path_prefix: route.path_prefix || '/',
    backend_ids: backendIds,
    force_https: route.force_https,
    redirect_to: route.redirect_to ?? '',
    redirect_hostname: route.redirect_hostname ?? '',
    connect_timeout_s: route.connect_timeout_s,
    read_timeout_s: route.read_timeout_s,
    send_timeout_s: route.send_timeout_s,
    security_headers: route.security_headers,
    cache_enabled: route.cache_enabled,
    cache_ttl_s: route.cache_ttl_s,
    compression_enabled: route.compression_enabled,
    compression_encodings: [...route.compression_encodings],
    compression_gzip_level: route.compression_gzip_level,
    compression_brotli_level: route.compression_brotli_level,
    hostname_aliases: route.hostname_aliases.join(', '),
    strip_path_prefix: route.strip_path_prefix ?? '',
    add_path_prefix: route.add_path_prefix ?? '',
    path_rewrite_pattern: route.path_rewrite_pattern ?? '',
    path_rewrite_replacement: route.path_rewrite_replacement ?? '',
    max_body_mb:
      route.max_request_body_bytes != null
        ? String(route.max_request_body_bytes / (1024 * 1024))
        : '',
    ...importedRateLimit(route),
    proxy_headers: Object.entries(route.proxy_headers)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
    proxy_headers_remove: route.proxy_headers_remove.join(', '),
    response_headers: Object.entries(route.response_headers)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
    response_headers_remove: route.response_headers_remove.join(', '),
    path_rules: (route.path_rules ?? []).map((pr: PathRuleImport) => ({
      path: pr.path,
      match_type: pr.match_type ?? 'prefix',
      backend_ids: (pr.backend_addresses ?? [])
        .map((a) => backendIdMap.get(a))
        .filter((id): id is string => !!id),
      cache_enabled: pr.cache_enabled ?? null,
      cache_ttl_s: pr.cache_ttl_s ?? null,
      response_headers: pr.response_headers
        ? Object.entries(pr.response_headers)
            .map(([k, v]) => `${k}=${v}`)
            .join('\n')
        : '',
      response_headers_remove: '',
      rate_limit_rps: pr.rate_limit_rps != null ? String(pr.rate_limit_rps) : '',
      rate_limit_burst: pr.rate_limit_burst != null ? String(pr.rate_limit_burst) : '',
      redirect_to: pr.redirect_to ?? '',
      return_status: pr.return_status != null ? String(pr.return_status) : '',
    })),
    return_status: route.return_status != null ? String(route.return_status) : '',
  };

  return formStateToCreateRequest(form);
}

/**
 * The token bucket an nginx `limit_req` becomes: the same limit the API
 * synthesises from a legacy `rate_limit_rps` / `rate_limit_burst` pair
 * (`RateLimit::from_legacy`), capacity the burst (or the rate when no
 * burst is set) and refilled at the rate, per client IP. Written as the
 * route's `rate_limit`, which the route drawer shows and edits.
 */
function importedRateLimit(
  route: LoricaRouteImport,
): Pick<RouteFormState, 'rate_limit_capacity' | 'rate_limit_refill_per_sec' | 'rate_limit_scope'> {
  const rps = route.rate_limit_rps ?? 0;
  if (rps <= 0) {
    return { rate_limit_capacity: '', rate_limit_refill_per_sec: '', rate_limit_scope: 'per_ip' };
  }
  const burst = route.rate_limit_burst ?? 0;
  return {
    rate_limit_capacity: Math.max(burst > 0 ? burst : rps, 1),
    rate_limit_refill_per_sec: rps,
    rate_limit_scope: 'per_ip',
  };
}

/** Case-insensitive equality of two header maps. */
function headersMatch(
  a: Record<string, string>,
  b: Record<string, string>,
): boolean {
  const normA = Object.fromEntries(
    Object.entries(a).map(([k, v]) => [k.toLowerCase(), v]),
  );
  const normB = Object.fromEntries(
    Object.entries(b).map(([k, v]) => [k.toLowerCase(), v]),
  );
  const keysA = Object.keys(normA).sort();
  const keysB = Object.keys(normB).sort();
  if (keysA.length !== keysB.length) return false;
  return keysA.every((k, i) => k === keysB[i] && normA[k] === normB[k]);
}

/**
 * The built-in preset sharing the most headers (name and value) with
 * `imported`, `none` when none shares any. Name and value compare as
 * `headersMatch` compares them.
 */
export function nearestBuiltinPreset(
  imported: Record<string, string>,
  builtins: readonly { name: string; headers: Record<string, string> }[],
): string {
  const wanted = new Map(Object.entries(imported).map(([k, v]) => [k.toLowerCase(), v]));
  let best = 'none';
  let bestShared = 0;
  for (const preset of builtins) {
    const shared = Object.entries(preset.headers).filter(
      ([k, v]) => wanted.get(k.toLowerCase()) === v,
    ).length;
    if (shared > bestShared) {
      best = preset.name;
      bestShared = shared;
    }
  }
  return best;
}

/** What the import may do beyond creating backends and routes. */
export interface ImportPermissions {
  /**
   * Creating a custom security preset writes the settings, a Super
   * Admin action. Without it, a route whose headers match no existing
   * preset gets the nearest built-in one, with a warning.
   */
  canCreatePresets: boolean;
}

/**
 * Resolve `security_headers === 'auto'` references on imported routes by
 * matching their _securityHeaders against known builtin/custom presets,
 * creating new custom presets for unmatched configurations when allowed.
 *
 * Mutates `importRoutes[i].security_headers` in place and appends to
 * `applyResults`.
 */
export async function resolveSecurityPresets(
  importRoutes: LoricaRouteImport[],
  appendResult: (r: ApplyResult) => void,
  permissions: ImportPermissions,
): Promise<void> {
  const routesWithAuto = importRoutes.filter(
    (r) => r.security_headers === 'auto' && r._securityHeaders,
  );
  if (routesWithAuto.length === 0) return;

  const [settingsRes, schemaRes] = await Promise.all([api.getSettings(), api.getSettingsSchema()]);
  const builtins = schemaRes.data?.builtin_security_presets ?? [];
  const allPresets: Record<string, Record<string, string>> = {};
  for (const p of builtins) {
    allPresets[p.name] = p.headers;
  }
  for (const p of settingsRes.data?.custom_security_presets ?? []) {
    allPresets[p.name] = p.headers;
  }

  const newPresets: { name: string; headers: Record<string, string> }[] = [];

  for (const route of routesWithAuto) {
    const imported = route._securityHeaders!;

    let matched: string | null = null;
    for (const [name, headers] of Object.entries(allPresets)) {
      if (headersMatch(imported, headers)) {
        matched = name;
        break;
      }
    }

    if (matched) {
      route.security_headers = matched;
    } else if (!permissions.canCreatePresets) {
      const nearest = nearestBuiltinPreset(imported, builtins);
      route.security_headers = nearest;
      appendResult({
        type: 'route',
        label: `${route.hostname}${route.path_prefix} security headers`,
        success: true,
        warning: `Its headers match no existing preset, and creating one needs a Super Admin: the built-in "${nearest}" preset is used instead.`,
      });
    } else {
      const presetName = route.hostname || 'imported';
      if (!allPresets[presetName]) {
        newPresets.push({ name: presetName, headers: imported });
        allPresets[presetName] = imported;
      }
      route.security_headers = presetName;
    }
  }

  if (newPresets.length > 0) {
    const existingList = settingsRes.data?.custom_security_presets ?? [];
    const merged = [...existingList, ...newPresets];
    const res = await api.updateSettings({ custom_security_presets: merged });
    if (res.error) {
      appendResult({
        type: 'backend',
        label: 'Security presets',
        success: false,
        error: res.error.message,
      });
    } else {
      for (const p of newPresets) {
        appendResult({
          type: 'backend',
          label: `Security preset "${p.name}"`,
          success: true,
        });
      }
    }
  }
}

/**
 * The backend addresses an import reaches over TLS (`proxy_pass
 * https://`), and those whose certificate goes unchecked: the TLS ones,
 * as nginx leaves `proxy_ssl_verify` off by default, and every backend
 * of a route that turns it off.
 */
export function importedBackendTls(
  importRoutes: readonly LoricaRouteImport[],
): { tls: Set<string>; skipVerify: Set<string> } {
  const tls = new Set<string>();
  const skipVerify = new Set<string>();
  for (const route of importRoutes) {
    for (const addr of route._tlsBackendAddresses ?? []) {
      tls.add(addr);
      skipVerify.add(addr);
    }
    if (route._backendTlsSkipVerify) {
      for (const addr of route.backend_addresses) skipVerify.add(addr);
    }
  }
  return { tls, skipVerify };
}

/**
 * What the HTTP side of the import creates and links, as `runImport`
 * applies it: the backends the operator left to create, and the links of
 * each route to the backends of its own list that will exist (a stored
 * one, or one created here; one left uncreated is not linked).
 */
export function httpImportPlan(
  importRoutes: readonly LoricaRouteImport[],
  backendChecks: readonly BackendCheck[],
): HttpImportPlan {
  const { tls, skipVerify } = importedBackendTls(importRoutes);
  const backends = backendChecks
    .filter((check) => check.willCreate && !check.exists)
    .map(
      (check): CreateBackendRequest => ({
        address: check.address,
        name: check.address,
        tls_upstream: tls.has(check.address) || undefined,
        tls_skip_verify: skipVerify.has(check.address) || undefined,
      }),
    );
  const created = new Set(backends.map((backend) => backend.address));
  const routeLinks = importRoutes.flatMap((route) =>
    route.backend_addresses.flatMap((address) => {
      const stored = backendChecks.find((check) => check.address === address && check.exists && check.existingId);
      const backend = stored?.existingId ? { id: stored.existingId } : created.has(address) ? { address } : null;
      return backend ? [{ route: `${route.hostname}${route.path_prefix}`, backend }] : [];
    }),
  );
  return { backends, routeLinks };
}

/** The streams the operator keeps, as edited in the preview, and the backend drafts of the import. */
export interface StreamApply {
  streams: readonly StreamImportDraft[];
  backends: readonly BackendImportDraft[];
}

/** `request` with every backend draft key it links replaced by the backend id `ids` gives it. */
export function withBackendIds(request: CreateStreamRequest, ids: ReadonlyMap<string, string>): CreateStreamRequest {
  const id = (key: string) => ids.get(key) ?? key;
  const caps = (map: Record<string, number>) => Object.fromEntries(Object.entries(map).map(([key, cap]) => [id(key), cap]));
  const out: CreateStreamRequest = { ...request };
  if (request.backend_ids) out.backend_ids = request.backend_ids.map(id);
  if (request.backup_backend_ids) out.backup_backend_ids = request.backup_backend_ids.map(id);
  if (request.backend_max_active) out.backend_max_active = caps(request.backend_max_active);
  if (request.match_rules) {
    out.match_rules = request.match_rules.map((rule): StreamMatchRule => {
      const mapped: StreamMatchRule = { ...rule };
      if (rule.backend_ids) mapped.backend_ids = rule.backend_ids.map(id);
      if (rule.backup_backend_ids) mapped.backup_backend_ids = rule.backup_backend_ids.map(id);
      if (rule.backend_max_active) mapped.backend_max_active = caps(rule.backend_max_active);
      return mapped;
    });
  }
  return out;
}

/**
 * Apply the streams last: create the backend drafts they link that reuse
 * no backend, then each stream with its links. A draft that reuses the
 * backend the HTTP side created links the id `httpBackendIds` holds for
 * its address. A stream one of whose backends could not be created, on
 * either side, is not sent; any other stream the server refuses fails
 * alone, with the server's message.
 *
 * @param httpBackendIds - The id of each backend the HTTP side created, by address
 */
export async function runStreamImport(
  plan: StreamApply,
  appendResult: (r: ApplyResult) => void,
  httpBackendIds: ReadonlyMap<string, string> = new Map(),
): Promise<void> {
  const needed = new Set(plan.streams.flatMap((draft) => linkedBackendKeys(draft.request)));
  // A draft reuses the HTTP backend at its host and port, however each side spells them.
  const httpIdAt = new Map([...httpBackendIds].map(([address, id]) => [backendAddressKey(address), id]));
  const ids = new Map<string, string>();
  const failed = new Set<string>();
  /** The backends created here, by key: the only ones the cleanup below may delete. */
  const created = new Map<string, string>();
  for (const draft of plan.backends.filter((b) => needed.has(b.key))) {
    if (draft.existingId !== null) {
      ids.set(draft.key, draft.existingId);
      continue;
    }
    if (draft.reusesHttpBackend) {
      const id = httpIdAt.get(backendAddressKey(draft.request.address));
      if (id === undefined) failed.add(draft.key);
      else ids.set(draft.key, id);
      continue;
    }
    const res = await api.createBackend({ ...draft.request, name: draft.request.address });
    if (res.data) {
      ids.set(draft.key, res.data.id);
      created.set(draft.key, res.data.id);
      appendResult({ type: 'backend', label: draft.request.address, success: true });
    } else {
      failed.add(draft.key);
      appendResult({ type: 'backend', label: draft.request.address, success: false, error: res.error?.message ?? 'not created' });
    }
  }
  /** The backend keys a created stream links. */
  const linked = new Set<string>();
  for (const draft of plan.streams) {
    const label = draft.request.name;
    const missing = linkedBackendKeys(draft.request).filter((key) => failed.has(key));
    if (missing.length > 0) {
      appendResult({
        type: 'stream',
        label,
        success: false,
        error: `Not created: its backend ${missing.join(', ')} could not be created.`,
      });
      continue;
    }
    const res = await api.createStream(withBackendIds(draft.request, ids));
    if (res.data) {
      for (const key of linkedBackendKeys(draft.request)) linked.add(key);
      const warnings = res.data.warnings ?? [];
      appendResult({ type: 'stream', label, success: true, streamId: res.data.id, ...(warnings.length > 0 ? { warning: warnings.join(' ') } : {}) });
    } else {
      appendResult({ type: 'stream', label, success: false, error: res.error?.message ?? 'not created' });
    }
  }
  // A backend created for streams none of which was created would be
  // left serving nothing: it is deleted again. One reused, or created by
  // the HTTP side, is not this step's to delete.
  for (const [key, id] of created) {
    if (linked.has(key)) continue;
    const address = plan.backends.find((b) => b.key === key)?.request.address ?? key;
    const res = await api.deleteBackend(id);
    appendResult(
      res.error
        ? { type: 'backend', label: `${address} (created for streams that were not, left in place)`, success: false, error: res.error.message }
        : { type: 'backend', label: `${address} (deleted again: no stream created links it)`, success: true },
    );
  }
}

/**
 * Full import orchestration:
 *   1. Sync tls_skip_verify on existing backends that need it.
 *   2. Create new backends flagged in backendChecks.
 *   3. Resolve security-header presets.
 *   4. Provision/import TLS certificates.
 *   5. Create routes, attaching certificate_id when available.
 *   6. Create the stream backends that reuse no backend, stored or
 *      created in step 2, then the streams (`runStreamImport`).
 *
 * Returns the ordered list of ApplyResult entries. Mutates
 * `importRoutes[i].security_headers` as a side-effect of preset resolution.
 */
export async function runImport(
  importRoutes: LoricaRouteImport[],
  backendChecks: BackendCheck[],
  certEntries: CertEntry[],
  permissions: ImportPermissions,
  streams?: StreamApply,
): Promise<ApplyResult[]> {
  const applyResults: ApplyResult[] = [];
  const appendResult = (r: ApplyResult) => {
    applyResults.push(r);
  };

  const { tls: tlsAddresses, skipVerify: tlsSkipVerifyAddresses } = importedBackendTls(importRoutes);

  const backendIdMap = new Map<string, string>();
  const createdIds = new Map<string, string>();

  // An existing backend the import reaches over TLS, or without
  // checking its certificate, is switched to it.
  for (const check of backendChecks) {
    if (check.exists && check.existingId) {
      backendIdMap.set(check.address, check.existingId);
      const update: { tls_upstream?: boolean; tls_skip_verify?: boolean } = {};
      if (tlsAddresses.has(check.address)) update.tls_upstream = true;
      if (tlsSkipVerifyAddresses.has(check.address)) update.tls_skip_verify = true;
      if (Object.keys(update).length === 0) continue;
      const res = await api.updateBackend(check.existingId, update);
      appendResult(
        res.error
          ? { type: 'backend', label: `${check.address} (TLS settings)`, success: false, error: res.error.message }
          : { type: 'backend', label: `${check.address} (TLS settings updated)`, success: true },
      );
    }
  }

  // Create new backends
  for (const body of httpImportPlan(importRoutes, backendChecks).backends) {
    const res = await api.createBackend(body);
    if (res.error) {
      appendResult({
        type: 'backend',
        label: body.address,
        success: false,
        error: res.error.message,
      });
    } else if (res.data) {
      backendIdMap.set(body.address, res.data.id);
      createdIds.set(body.address, res.data.id);
      appendResult({ type: 'backend', label: body.address, success: true });
    }
  }

  // Resolve / create security presets
  await resolveSecurityPresets(importRoutes, appendResult, permissions);

  // Create TLS certificates
  const certIdMap = new Map<string, string>();
  for (const cert of certEntries) {
    if (cert.mode === 'skip') continue;

    if (cert.mode === 'acme') {
      const allDomains = [cert.hostname, ...cert.aliases].join(', ');
      const res = await api.provisionAcme({ domain: allDomains, staging: false });
      if (res.error) {
        appendResult({
          type: 'backend',
          label: `ACME certificate ${cert.hostname}`,
          success: false,
          error: res.error.message,
        });
      } else if (res.data) {
        const certsRes = await api.listCertificates();
        if (certsRes.data) {
          const newCert = certsRes.data.certificates.find(
            (c) => c.domain === cert.hostname,
          );
          if (newCert) {
            certIdMap.set(cert.hostname, newCert.id);
            for (const alias of cert.aliases) {
              certIdMap.set(alias, newCert.id);
            }
          }
        }
        appendResult({
          type: 'backend',
          label: `ACME certificate ${allDomains}`,
          success: true,
        });
      }
    } else if (cert.mode === 'import') {
      if (!cert.certContent.trim() || !cert.keyContent.trim()) continue;
      const res = await api.createCertificate({
        domain: cert.hostname,
        cert_pem: cert.certContent.trim(),
        key_pem: cert.keyContent.trim(),
      });
      if (res.error) {
        appendResult({
          type: 'backend',
          label: `Certificate ${cert.hostname}`,
          success: false,
          error: res.error.message,
        });
      } else if (res.data) {
        certIdMap.set(cert.hostname, res.data.id);
        for (const alias of cert.aliases) {
          certIdMap.set(alias, res.data.id);
        }
        appendResult({
          type: 'backend',
          label: `Certificate ${cert.hostname}`,
          success: true,
        });
      }
    }
  }

  // Create routes
  for (const route of importRoutes) {
    const req = buildCreateRequest(route, backendIdMap);
    const certId = certIdMap.get(route.hostname);
    if (certId) {
      req.certificate_id = certId;
    }
    const label = `${route.hostname}${route.path_prefix}`;
    const res = await api.createRoute(req);
    if (res.error) {
      appendResult({
        type: 'route',
        label,
        success: false,
        error: res.error.message,
      });
    } else if (res.data) {
      appendResult({ type: 'route', label, success: true, routeId: res.data.id });
    }
  }

  if (streams && streams.streams.length > 0) await runStreamImport(streams, appendResult, createdIds);

  return applyResults;
}
