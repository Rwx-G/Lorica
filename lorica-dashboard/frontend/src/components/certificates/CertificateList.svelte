<script lang="ts">
  import type { CertificateDownloadPart, CertificateResponse, RouteResponse, StreamResponse } from '../../lib/api';
  import CertExpiryBadge from '../CertExpiryBadge.svelte';
  import { canWrite, canWriteRole } from '../../lib/auth';
  import {
    acmeAutoRenews,
    acmeRenewable,
    certificateUsers,
    daysLeftTier,
    usageSummary,
  } from '../../lib/cert-usage';
  import { downloadPartRefusal } from '../../lib/adcs-issuance';
  import { CERTIFICATE_SOURCE_LABELS } from '../../lib/adcs.generated';

  interface Props {
    certificates: CertificateResponse[];
    routes: RouteResponse[];
    /** Streams name certificates too: the usage column counts them. */
    streams: StreamResponse[];
    warningDays: number;
    criticalDays: number;
    renewingId: string;
    /**
     * Whether "Renew now" is offered on AD CS certificates, decided by
     * the page from the role, the node and the authority state.
     */
    adcsRenewable: boolean;
    /**
     * Whether "Revert to manual" is offered on AD CS certificates. It
     * does not depend on the authority's health, unlike renewal.
     */
    adcsRevertable: boolean;
    onView: (cert: CertificateResponse) => void;
    onEdit: (cert: CertificateResponse) => void;
    onRenew: (cert: CertificateResponse) => void;
    onRevert: (cert: CertificateResponse) => void;
    onDelete: (cert: CertificateResponse) => void;
    onDownload: (cert: CertificateResponse, part: CertificateDownloadPart) => void;
  }

  let {
    certificates,
    routes,
    streams,
    warningDays,
    criticalDays,
    renewingId,
    adcsRenewable,
    adcsRevertable,
    onView,
    onEdit,
    onRenew,
    onRevert,
    onDelete,
    onDownload,
  }: Props = $props();

  // `openMenuId` tracks which row's download menu is expanded. Only
  // one open at a time so the actions column does not grow a mile
  // when every row's menu pops at once.
  let openMenuId: string | null = $state(null);
  function toggleMenu(id: string) {
    openMenuId = openMenuId === id ? null : id;
  }

  // The bundle carries the private key, so it is as sensitive as the
  // key alone and takes the same confirmation.
  const DOWNLOAD_CHOICES: { part: CertificateDownloadPart; label: string; sensitive: boolean }[] = [
    { part: 'cert', label: 'Certificate only', sensitive: false },
    { part: 'chain', label: 'Certificate + chain', sensitive: false },
    { part: 'bundle', label: 'Bundle (cert + key, sensitive)', sensitive: true },
    { part: 'key', label: 'Private key (sensitive)', sensitive: true },
  ];

  function downloadRefusal(cert: CertificateResponse): string | null {
    for (const choice of DOWNLOAD_CHOICES) {
      const refusal = downloadPartRefusal(cert, choice.part);
      if (refusal) return refusal;
    }
    return null;
  }

  function formatDate(iso: string): string {
    return new Date(iso).toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  const TIER_COLOURS = {
    critical: 'var(--color-red)',
    warning: 'var(--color-orange, #fb923c)',
    ok: 'var(--color-green)',
  } as const;

  const eyeIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  const editIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>';
  const trashIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>';
  const renewIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>';
  const revertIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 14 4 9 9 4"/><path d="M20 20v-7a4 4 0 0 0-4-4H4"/></svg>';
  const downloadIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>';
</script>

<div class="table-wrapper">
  <table>
    <thead>
      <tr>
        <th>Domain</th>
        <th>Issuer</th>
        <th>Expires</th>
        <th>Days Left</th>
        <th>Status</th>
        <th>Routes</th>
        <th class="col-actions">Actions</th>
      </tr>
    </thead>
    <tbody>
      {#each certificates as cert (cert.id)}
        <tr>
          <td class="domain">
            <button class="link-btn" onclick={() => onView(cert)}>{cert.domain}</button>
            {#if cert.san_domains.length > 0}
              <span class="san-count" title={cert.san_domains.join(', ')}>+{cert.san_domains.length} SAN</span>
            {/if}
            {#if cert.source === 'acme'}
              <span class="cert-source-badge acme" title={cert.acme_method || 'http01'}>{CERTIFICATE_SOURCE_LABELS.acme}{#if cert.acme_method && cert.acme_method !== 'http01'} ({cert.acme_method.replace('dns01-', '')}){/if}{#if acmeAutoRenews(cert)} <span title="Renewed automatically">&#x21bb;</span>{/if}</span>
            {:else if cert.source === 'adcs'}
              <span class="cert-source-badge adcs" title={cert.adcs_template ? `Template ${cert.adcs_template}` : CERTIFICATE_SOURCE_LABELS.adcs}>{CERTIFICATE_SOURCE_LABELS.adcs}{#if cert.acme_auto_renew} &#x21bb;{/if}</span>
            {:else}
              <span class="cert-source-badge manual">{CERTIFICATE_SOURCE_LABELS.manual}</span>
            {/if}
          </td>
          <td class="issuer">{cert.issuer}</td>
          <td>{formatDate(cert.not_after)}</td>
          <td>
            {#if true}
              {@const daysLeft = Math.floor((new Date(cert.not_after).getTime() - Date.now()) / (1000 * 60 * 60 * 24))}
              <span class="days-left" data-testid="days-left" style="color: {TIER_COLOURS[daysLeftTier(daysLeft, warningDays, criticalDays)]}; font-weight: 700; font-size: 1rem;">
                {daysLeft}d
              </span>
            {/if}
          </td>
          <td><CertExpiryBadge notAfter={cert.not_after} {warningDays} {criticalDays} /></td>
          <td>
            {#if true}
              {@const usage = usageSummary(certificateUsers(cert.id, routes, streams))}
              {#if usage === null}
                <span class="text-muted">None</span>
              {:else}
                <span class="route-count" data-testid="cert-usage">{usage}</span>
              {/if}
            {/if}
          </td>
          <td class="col-actions">
            <div class="row-actions">
              <button class="btn-icon" title="View details" aria-label="View details" onclick={() => onView(cert)}>
                <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                {@html eyeIcon}
              </button>
              {#if $canWrite}
                <button class="btn-icon" title="Edit" aria-label="Edit" onclick={() => onEdit(cert)}>
                  <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                  {@html editIcon}
                </button>
                {#if cert.is_acme}
                  <!-- A manual DNS-01 certificate renews by running the manual flow again, in place. -->
                  <button
                    class="btn-icon"
                    title={acmeRenewable(cert) ? 'Renew' : 'Renew via manual DNS-01'}
                    aria-label={acmeRenewable(cert) ? 'Renew certificate' : 'Renew certificate via manual DNS-01'}
                    onclick={() => onRenew(cert)}
                    disabled={renewingId === cert.id}
                  >
                    <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                    {@html renewIcon}
                  </button>
                {:else if cert.source === 'adcs' && adcsRenewable}
                  <button class="btn-icon" title="Renew now from AD CS" aria-label="Renew certificate from AD CS" onclick={() => onRenew(cert)} disabled={renewingId === cert.id}>
                    <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                    {@html renewIcon}
                  </button>
                {/if}
                {#if cert.source === 'adcs' && adcsRevertable}
                  <button class="btn-icon" title="Revert to manual" aria-label="Revert to manual" onclick={() => onRevert(cert)}>
                    <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                    {@html revertIcon}
                  </button>
                {/if}
              {/if}
              <!--
                Downloading is a read the server serves to an Operator on a
                follower too (`follower_local_request` admits every GET), so
                it follows the role rather than the node's read-only mode.
              -->
              {#if $canWriteRole}
                <div class="download-menu-wrap">
                  <button
                    class="btn-icon"
                    title="Download PEM"
                    aria-label="Download certificate"
                    aria-haspopup="menu"
                    aria-expanded={openMenuId === cert.id}
                    onclick={() => toggleMenu(cert.id)}
                  >
                    <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                    {@html downloadIcon}
                  </button>
                  {#if openMenuId === cert.id}
                    {@const refusal = downloadRefusal(cert)}
                    <div class="download-menu" role="menu">
                      {#each DOWNLOAD_CHOICES as choice (choice.part)}
                        {@const refused = downloadPartRefusal(cert, choice.part) !== null}
                        <button
                          role="menuitem"
                          class:danger={choice.sensitive}
                          disabled={refused}
                          aria-describedby={refused ? `download-refusal-${cert.id}` : undefined}
                          onclick={() => { onDownload(cert, choice.part); openMenuId = null; }}
                        >{choice.label}</button>
                      {/each}
                      {#if refusal}
                        <p class="download-refusal" id="download-refusal-{cert.id}" role="none" data-testid="download-refusal">{refusal}</p>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}
              {#if $canWrite}
                <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete" onclick={() => onDelete(cert)}>
                  <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                  {@html trashIcon}
                </button>
              {/if}
            </div>
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .domain {
    font-weight: 600;
    color: var(--color-text-heading);
  }

  .cert-source-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: 9999px;
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    margin-left: 0.375rem;
    vertical-align: middle;
  }

  .cert-source-badge.acme {
    background: rgba(34, 197, 94, 0.15);
    color: var(--color-green-text);
  }

  .cert-source-badge.adcs {
    background: rgba(59, 130, 246, 0.15);
    color: var(--color-primary-text);
  }

  .cert-source-badge.manual {
    background: rgba(148, 163, 184, 0.15);
    color: var(--color-text);
  }

  .san-count {
    margin-left: 0.5rem;
    font-size: 0.7rem;
    font-weight: 400;
    color: var(--color-text-muted);
    background: rgba(148, 163, 184, 0.1);
    padding: 0.1rem 0.4rem;
    border-radius: 9999px;
  }

  .issuer {
    color: var(--color-text-muted);
  }

  .text-muted {
    color: var(--color-text-muted);
  }

  .route-count {
    color: var(--color-text);
  }

  .download-menu-wrap {
    position: relative;
    display: inline-block;
  }
  .download-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 0.25rem);
    z-index: 10;
    min-width: 13rem;
    padding: 0.25rem 0;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.18);
    display: flex;
    flex-direction: column;
  }
  .download-menu button {
    all: unset;
    padding: 0.5rem 0.75rem;
    font-size: 0.8125rem;
    cursor: pointer;
    text-align: left;
    color: var(--color-text);
  }
  .download-menu button:hover {
    background: var(--color-bg-hover, rgba(127, 127, 127, 0.08));
  }
  .download-menu button.danger {
    color: var(--color-red);
    border-top: 1px solid var(--color-border);
  }
  .download-menu button:disabled {
    cursor: not-allowed;
    color: var(--color-text-muted);
    text-decoration: line-through;
  }
  .download-menu button:disabled:hover {
    background: none;
  }
  .download-refusal {
    margin: 0;
    padding: 0.5rem 0.75rem;
    max-width: 16rem;
    border-top: 1px solid var(--color-border);
    font-size: 0.75rem;
    line-height: 1.4;
    white-space: normal;
    color: var(--color-text-muted);
  }
</style>
