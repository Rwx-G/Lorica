<script lang="ts">
  import type { CertificateDetailResponse, RouteResponse, StreamResponse } from '../../lib/api';
  import { CERTIFICATE_SOURCE_LABELS } from '../../lib/adcs.generated';
  import { acmeAutoRenews, certificateUsers } from '../../lib/cert-usage';
  import { formatDateTime } from '../../lib/format';
  import CertExpiryBadge from '../CertExpiryBadge.svelte';
  import Modal from '../Modal.svelte';

  interface Props {
    detailCert: CertificateDetailResponse | null;
    detailLoading: boolean;
    routes: RouteResponse[];
    streams: StreamResponse[];
    warningDays: number;
    criticalDays: number;
    onClose: () => void;
  }

  let { detailCert, detailLoading, routes, streams, warningDays, criticalDays, onClose }: Props = $props();

  /** The streams naming this certificate; the API lists only the routes. */
  const usingStreams = $derived(detailCert ? certificateUsers(detailCert.id, routes, streams).streams : []);
  const autoRenews = $derived(
    detailCert === null
      ? false
      : detailCert.source === 'acme'
        ? acmeAutoRenews(detailCert)
        : detailCert.source === 'adcs' && detailCert.acme_auto_renew,
  );

  function formatDate(iso: string): string {
    return new Date(iso).toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  /** What a renewal attempt came to, as the detail row words it. */
  const RENEWAL_OUTCOMES = {
    renewed: 'renewed',
    failed: 'failed',
    pending: 'pending at the authority',
  } as const satisfies Record<NonNullable<CertificateDetailResponse['last_renewal']>['outcome'], string>;

  function getRouteHostname(routeId: string): string {
    const r = routes.find((r) => r.id === routeId);
    return r ? `${r.hostname}${r.path_prefix}` : routeId.slice(0, 8);
  }
</script>

<Modal title={detailCert ? `Certificate: ${detailCert.domain}` : 'Certificate'} size="lg" onrequestclose={onClose}>
  {#if detailLoading}
    <p class="loading">Loading certificate details...</p>
  {:else if detailCert}
    <div class="detail-grid">
      <div class="detail-row">
        <span class="detail-label">Domain</span>
        <span class="detail-value">{detailCert.domain}</span>
      </div>
      {#if detailCert.san_domains.length > 0}
        <div class="detail-row">
          <span class="detail-label">SAN Domains</span>
          <span class="detail-value">{detailCert.san_domains.join(', ')}</span>
        </div>
      {/if}
      {#if detailCert.san_ips.length > 0}
        <div class="detail-row">
          <span class="detail-label">SAN IP Addresses</span>
          <span class="detail-value mono" data-testid="cert-detail-san-ips">{detailCert.san_ips.join(', ')}</span>
        </div>
      {/if}
      <div class="detail-row">
        <span class="detail-label">Subject</span>
        <span class="detail-value mono" data-testid="cert-detail-subject">{detailCert.subject || 'not readable'}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Issuer</span>
        <span class="detail-value">{detailCert.issuer}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Valid From</span>
        <span class="detail-value">{formatDate(detailCert.not_before)}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Valid Until</span>
        <span class="detail-value">
          {formatDate(detailCert.not_after)}
          <CertExpiryBadge notAfter={detailCert.not_after} {warningDays} {criticalDays} />
        </span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Fingerprint (SHA-256)</span>
        <span class="detail-value mono">{detailCert.fingerprint}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Source</span>
        <span class="detail-value" data-testid="cert-detail-source">
          {CERTIFICATE_SOURCE_LABELS[detailCert.source]}{autoRenews ? ' (auto-renew)' : ''}
        </span>
      </div>
      {#if detailCert.source === 'adcs'}
        <div class="detail-row">
          <span class="detail-label">AD CS template</span>
          <span class="detail-value">{detailCert.adcs_template ?? 'unknown'}</span>
        </div>
        <div class="detail-row">
          <span class="detail-label">Template OID</span>
          <span class="detail-value mono">{detailCert.adcs_template_oid ?? 'not observed'}</span>
        </div>
        <div class="detail-row">
          <span class="detail-label">AD CS request id</span>
          <span class="detail-value">{detailCert.adcs_request_id ?? 'unknown'}</span>
        </div>
      {/if}
      {#if detailCert.acme_method}
        <div class="detail-row">
          <span class="detail-label">ACME Method</span>
          <span class="detail-value">
            {detailCert.acme_method}
            {#if detailCert.acme_method.startsWith('dns01-') && detailCert.acme_method !== 'dns01-manual'}
              {#if detailCert.acme_dns_provider_id}
                <span class="method-badge ok" data-testid="cert-detail-credentials">DNS provider stored</span>
              {:else}
                <span class="method-badge missing" data-testid="cert-detail-credentials">no DNS provider: cannot renew</span>
              {/if}
            {:else if detailCert.acme_method === 'dns01-manual'}
              <span class="method-hint">Renewed by running the manual DNS-01 flow again.</span>
            {/if}
          </span>
        </div>
      {/if}
      {#if detailCert.is_acme}
        <div class="detail-row">
          <span class="detail-label">ACME contact</span>
          <span class="detail-value" data-testid="cert-detail-acme-contact">{detailCert.acme_contact_email ?? 'none'}</span>
        </div>
      {/if}
      {#if detailCert.last_renewal}
        {@const renewal = detailCert.last_renewal}
        <div class="detail-row">
          <span class="detail-label">Last renewal</span>
          <span class="detail-value" data-testid="cert-detail-last-renewal">
            {formatDateTime(renewal.attempted_at)}: {RENEWAL_OUTCOMES[renewal.outcome]}
            {#if renewal.error_class}
              <span class="method-badge missing" title="The class of the error the attempt ended on">{renewal.error_class}</span>
            {/if}
          </span>
        </div>
      {/if}
      <div class="detail-row">
        <span class="detail-label">Created</span>
        <span class="detail-value">{formatDate(detailCert.created_at)}</span>
      </div>
    </div>

    <div class="detail-section">
      <h3>Used by</h3>
      {#if detailCert.associated_routes.length === 0 && usingStreams.length === 0}
        <p class="text-muted">No route or stream uses this certificate.</p>
      {:else}
        <ul class="route-list">
          {#each detailCert.associated_routes as routeId (routeId)}
            <li>Route {getRouteHostname(routeId)}</li>
          {/each}
          {#each usingStreams as stream (stream.id)}
            <li>Stream {stream.name}</li>
          {/each}
        </ul>
      {/if}
    </div>

    <div class="detail-section">
      <h3>Certificate Chain (PEM)</h3>
      <pre class="pem-block">{detailCert.cert_pem}</pre>
    </div>

    <div class="form-actions">
      <button class="btn btn-cancel" onclick={onClose}>Close</button>
    </div>
  {/if}
</Modal>

<style>
  .method-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: 9999px;
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    margin-left: 0.375rem;
  }

  .method-badge.ok {
    background: var(--color-green-subtle);
    color: var(--color-green);
  }

  .method-badge.missing {
    background: var(--color-red-subtle);
    color: var(--color-red);
  }

  .method-hint {
    margin-left: 0.375rem;
    color: var(--color-text-muted);
    font-size: 0.75rem;
  }

  .text-muted {
    color: var(--color-text-muted);
  }

  .mono {
    font-family: var(--mono);
    font-size: 0.75rem;
    word-break: break-all;
  }

  .detail-grid {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    margin-bottom: 1.25rem;
  }

  .detail-row {
    display: flex;
    gap: 1rem;
    align-items: baseline;
    font-size: 0.875rem;
  }

  .detail-label {
    flex: 0 0 160px;
    color: var(--color-text-muted);
    font-size: 0.8125rem;
    font-weight: 500;
  }

  .detail-value {
    color: var(--color-text);
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }

  .detail-section {
    margin-bottom: 1.25rem;
  }

  .detail-section h3 {
    margin-bottom: 0.5rem;
  }

  .route-list {
    list-style: none;
    padding: 0;
    margin: 0;
  }

  .route-list li {
    padding: 0.375rem 0;
    font-size: 0.875rem;
    color: var(--color-text);
    border-bottom: 1px solid var(--color-border);
  }

  .route-list li:last-child {
    border-bottom: none;
  }

  .pem-block {
    background: var(--color-bg-input);
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    padding: 0.75rem;
    font-family: var(--mono);
    font-size: 0.75rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 200px;
    overflow-y: auto;
    color: var(--color-text-muted);
    margin: 0;
  }

  .form-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.75rem;
    margin-top: 1.5rem;
  }
</style>
