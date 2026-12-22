<script lang="ts">
  import type { CreateStreamRequest } from '../../lib/api';
  import {
    backendDraftAddress,
    type BackendImportDraft,
    type CertificateChoice,
    type ImportCertificate,
    type StreamImportDraft,
  } from '../../lib/nginx-stream-import';
  import { STREAM_BADGES } from '../../lib/streams';
  import { STREAM_FIELD_RANGES, UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } from '../../lib/stream-vocabulary.generated';
  import { cidrList, type StreamEdit } from './stream-preview';

  interface Props {
    /** The draft as edited, its blockers recomputed. */
    draft: StreamImportDraft;
    edit: StreamEdit;
    backends: readonly BackendImportDraft[];
    certificates: readonly ImportCertificate[];
    onEdit: (patch: Partial<StreamEdit>) => void;
    onChooseCertificate: (path: string, certificateId: string) => void;
  }

  let { draft, edit, backends, certificates, onEdit, onChooseCertificate }: Props = $props();

  let request = $derived(draft.request);
  let blocked = $derived(new Set(draft.blockers.map((b) => b.kind)));
  let listen = $derived(
    `${request.listen_address.includes(':') ? `[${request.listen_address}]` : request.listen_address}:${request.port_first}${
      request.port_last !== undefined && request.port_last !== request.port_first ? `-${request.port_last}` : ''
    }`,
  );

  /** The fields the import set, the ones shown on their own left out. */
  const SHOWN_APART = new Set([
    'name',
    'protocol',
    'listen_address',
    'port_first',
    'port_last',
    'backend_ids',
    'backup_backend_ids',
    'backend_max_active',
    'match_rules',
    'tls_terminate',
  ]);
  let settings = $derived(
    Object.entries(request)
      .filter(([field]) => !SHOWN_APART.has(field))
      .map(([field, value]) => [field, typeof value === 'object' ? JSON.stringify(value) : String(value)]),
  );

  /** The backend lists of the stream: its own, or one per rule. */
  let groups = $derived.by(() => {
    const of = (primary: readonly string[] | undefined, backup: readonly string[] | undefined) => [
      ...(primary ?? []).map((key) => ({ key, backup: false })),
      ...(backup ?? []).map((key) => ({ key, backup: true })),
    ];
    if (request.match_rules && request.match_rules.length > 0) {
      return request.match_rules.map((rule) => ({
        title: `rule ${rule.name}${rule.matcher.kind === 'tls' ? `: ${rule.matcher.server_names.join(', ') || '(no name)'}` : ''}`,
        links: of(rule.backend_ids, rule.backup_backend_ids),
      }));
    }
    return [{ title: 'backends', links: of(request.backend_ids, request.backup_backend_ids) }];
  });

  function backendOf(key: string): BackendImportDraft | undefined {
    return backends.find((b) => b.key === key);
  }

  function certificateLabel(id: string): string {
    const cert = certificates.find((c) => c.id === id);
    return cert ? [cert.domain, ...cert.san_domains.filter((n) => n !== cert.domain)].join(', ') : id;
  }

  /** The candidates of a path first, then every other stored certificate. */
  function certificateOptions(choice: CertificateChoice): string[] {
    return [...choice.candidates, ...certificates.map((c) => c.id).filter((id) => !choice.candidates.includes(id))];
  }

  function capValue(r: CreateStreamRequest): string {
    const cap = r.udp?.source_session_cap;
    return cap === undefined || cap === null ? '' : String(cap);
  }
</script>

<div class="stream-import-card" class:stream-import-excluded={!edit.include}>
  <div class="stream-import-header">
    <label class="stream-import-include">
      <input type="checkbox" checked={edit.include} onchange={(e) => onEdit({ include: e.currentTarget.checked })} />
      <code>{request.name}</code>
    </label>
    <span class="badge badge-imported">{request.protocol.toUpperCase()}{request.tls_mode && request.tls_mode !== 'none' ? ` ${request.tls_mode}` : ''}</span>
    <code class="stream-import-listen">{listen}</code>
    <span class="diag-line">L{draft.listenLine}</span>
    {#if request.upstream_tls?.skip_verify}
      <span class="badge badge-tls" title={STREAM_BADGES.unverified_upstream.help}>{STREAM_BADGES.unverified_upstream.label}</span>
    {/if}
    {#if request.allow_local_backend}
      <span class="badge badge-tls" title={STREAM_BADGES.local_backend.help}>{STREAM_BADGES.local_backend.label}</span>
    {/if}
    {#if draft.blockers.length > 0 && edit.include}
      <span class="badge badge-error">blocked</span>
    {/if}
  </div>

  {#if edit.include}
    {#if settings.length > 0}
      <div class="stream-import-settings">
        {#each settings as [field, value] (field)}
          <span><code>{field}</code> {value}</span>
        {/each}
      </div>
    {/if}

    {#each groups as group, g (g)}
      <div class="stream-import-group">
        <span class="stream-import-group-title">{group.title}</span>
        {#if group.links.length === 0}
          <span class="step-hint">no backend</span>
        {/if}
        {#each group.links as link (link.key)}
          {@const backend = backendOf(link.key)}
          <div class="backend-check-row">
            <code class="backend-addr">{backendDraftAddress(link.key)}</code>
            {#if backend?.existingId}
              <span class="badge badge-success">Exists in Lorica</span>
            {:else if backend?.reusesHttpBackend}
              <span class="badge badge-success">Created for an imported route</span>
            {:else}
              <span class="badge badge-create">Will be created</span>
            {/if}
            {#if link.backup}<span class="badge badge-tls">backup</span>{/if}
            {#if backend?.request.weight !== undefined && !backend.existingId && !backend.reusesHttpBackend}<span class="step-hint">weight {backend.request.weight}</span>{/if}
          </div>
          {#if backend && !backend.existingId && !backend.reusesHttpBackend && backend.notReused.length > 0}
            <p class="step-hint stream-import-reason">
              Not reused: {backend.notReused.map((n) => n.reason).join('; ')}.
            </p>
          {/if}
        {/each}
      </div>
    {/each}

    {#each draft.certificates as choice (`${choice.target}:${choice.line}`)}
      <label class="stream-import-field">
        <span>
          {choice.target === 'tls_terminate' ? 'Certificate served' : 'Client certificate to backends'} for <code>{choice.path}</code>
          {#if choice.candidates.length === 1 && choice.selected === choice.candidates[0]}(matched by its path){/if}
        </span>
        <select
          class="stream-import-input"
          value={choice.selected ?? ''}
          onchange={(e) => onChooseCertificate(choice.path, e.currentTarget.value)}
        >
          <option value="" disabled>Choose a stored certificate</option>
          {#each certificateOptions(choice) as id (id)}
            <option value={id}>{certificateLabel(id)}{choice.candidates.includes(id) ? '' : ' (path does not name it)'}</option>
          {/each}
        </select>
      </label>
    {/each}
    {#if blocked.has('certificate') && certificates.length === 0}
      <p class="stream-import-blocker">No certificate is stored: import or provision one in the Certificates page, then run the import again.</p>
    {/if}

    {#each draft.blockers as blocker, b (b)}
      <p class="stream-import-blocker">{blocker.message}</p>
    {/each}

    {#if blocked.has('udp_exposed') || blocked.has('access_refused') || edit.source_allow_cidrs !== undefined || edit.source_session_cap !== undefined}
      <label class="stream-import-field">
        <span>Source allowlist (CIDRs)</span>
        <input
          class="stream-import-input"
          value={(request.source_allow_cidrs ?? []).join(', ')}
          placeholder="192.0.2.0/24, 2001:db8::/32"
          onchange={(e) => onEdit({ source_allow_cidrs: cidrList(e.currentTarget.value) })}
        />
      </label>
    {/if}
    {#if draft.blockers.some((b) => b.kind === 'access_refused' && b.denyCover !== null) || edit.source_deny_cidrs !== undefined}
      <label class="stream-import-field">
        <span>Source deny list (CIDRs), covering every network the deny rules name</span>
        <input
          class="stream-import-input"
          value={(request.source_deny_cidrs ?? []).join(', ')}
          placeholder="198.51.100.0/24"
          onchange={(e) => onEdit({ source_deny_cidrs: cidrList(e.currentTarget.value) })}
        />
      </label>
    {/if}
    {#if request.protocol === 'udp' && (blocked.has('udp_exposed') || edit.source_session_cap !== undefined)}
      <label class="stream-import-field">
        <span>Per-source session cap, {STREAM_FIELD_RANGES.source_session_cap.min} to {STREAM_FIELD_RANGES.source_session_cap.max}, at most {UDP_EXPOSED_SOURCE_SESSION_CAP_MAX} without an allowlist</span>
        <input
          class="stream-import-input"
          type="number"
          min={STREAM_FIELD_RANGES.source_session_cap.min}
          max={STREAM_FIELD_RANGES.source_session_cap.max}
          value={capValue(request)}
          onchange={(e) => onEdit({ source_session_cap: e.currentTarget.value === '' ? null : Number(e.currentTarget.value) })}
        />
      </label>
    {/if}

    {#if blocked.has('client_ca') || edit.client_ca_pem !== undefined}
      <label class="stream-import-field">
        <span>CA certificate (PEM) client certificates chain to</span>
        <textarea
          class="stream-import-input stream-import-pem"
          value={edit.client_ca_pem ?? ''}
          placeholder="-----BEGIN CERTIFICATE-----"
          onchange={(e) => onEdit({ client_ca_pem: e.currentTarget.value })}
        ></textarea>
      </label>
    {/if}

    {#if blocked.has('upstream_ca') || blocked.has('upstream_tls_refused') || edit.upstream_ca_pem !== undefined}
      <label class="stream-import-field">
        <span>CA certificate (PEM) the backends chain to; given, the backends are verified</span>
        <textarea
          class="stream-import-input stream-import-pem"
          value={edit.upstream_ca_pem ?? ''}
          placeholder="-----BEGIN CERTIFICATE-----"
          onchange={(e) => onEdit({ upstream_ca_pem: e.currentTarget.value })}
        ></textarea>
      </label>
    {/if}

    {#if blocked.has('upstream_name') || edit.upstream_server_name !== undefined}
      <label class="stream-import-field">
        <span>Name the backends' certificates carry, sent and verified</span>
        <input
          class="stream-import-input"
          value={edit.upstream_server_name ?? ''}
          placeholder="backend.example.com"
          onchange={(e) => onEdit({ upstream_server_name: e.currentTarget.value })}
        />
      </label>
    {/if}

    {#if blocked.has('upstream_tls_refused') || edit.drop_client_certificate !== undefined}
      <label class="stream-import-include">
        <input
          type="checkbox"
          checked={edit.drop_client_certificate === true}
          onchange={(e) => onEdit({ drop_client_certificate: e.currentTarget.checked })}
        />
        <span>Present no client certificate to the backends</span>
      </label>
    {/if}

    {#if blocked.has('revocation_list') || edit.revocation_acknowledged !== undefined}
      <label class="stream-import-include">
        <input
          type="checkbox"
          checked={edit.revocation_acknowledged === true}
          onchange={(e) => onEdit({ revocation_acknowledged: e.currentTarget.checked })}
        />
        <span>Import without the revocation list: certificates it revokes are accepted</span>
      </label>
    {/if}

    {#if blocked.has('proxy_trusted_cidrs') || edit.proxy_protocol_trusted_cidrs !== undefined}
      <label class="stream-import-field">
        <span>Peers trusted to send the PROXY header (CIDRs)</span>
        <input
          class="stream-import-input"
          value={(request.proxy_protocol_trusted_cidrs ?? []).join(', ')}
          placeholder="192.0.2.10/32"
          onchange={(e) => onEdit({ proxy_protocol_trusted_cidrs: cidrList(e.currentTarget.value) })}
        />
      </label>
    {/if}

    {#if blocked.has('local_backend') || edit.allow_local_backend !== undefined}
      <label class="stream-import-include">
        <input
          type="checkbox"
          checked={request.allow_local_backend === true}
          onchange={(e) => onEdit({ allow_local_backend: e.currentTarget.checked })}
        />
        <span>Allow this stream to reach a local or instance metadata backend (<code>allow_local_backend</code>)</span>
      </label>
    {/if}

    {#each draft.refusals as refusal, r (r)}
      <p class="stream-import-refusal">The server will refuse this stream as it stands: {refusal}</p>
    {/each}
  {/if}
</div>
