<script lang="ts">
  import { untrack } from 'svelte';
  import {
    api,
    type AcmeProvisionRequest,
    type AcmeDnsProvisionRequest,
    type AcmeDnsManualRequest,
    type AcmeDnsManualConfirmRequest,
    type AcmeDnsCheckResponse,
    type CertificateResponse,
    type DnsManualTxtRecord,
    type DnsProviderResponse,
  } from '../../lib/api';
  import ConfirmDialog from '../ConfirmDialog.svelte';

  let {
    dnsProviders,
    renewing = null,
    onClose,
    onReload,
  }: {
    dnsProviders: DnsProviderResponse[];
    /**
     * A manual DNS-01 certificate to renew in place: the form runs the
     * manual flow for its names and the new leaf replaces it, keeping
     * its id and every route and stream naming it.
     */
    renewing?: CertificateResponse | null;
    onClose: () => void;
    onReload: () => Promise<void>;
  } = $props();

  /** The names a renewal orders again: the domain, then its SANs. */
  function renewalNames(cert: CertificateResponse): string {
    return [cert.domain, ...cert.san_domains.filter((d) => d !== cert.domain)].join(', ');
  }

  // ACME provisioning state. A renewal is a manual DNS-01 order for
  // the certificate's names, fixed at mount.
  let acmeMode: 'http01' | 'dns01' | 'dns01-manual' = $state(untrack(() => (renewing ? 'dns01-manual' : 'http01')));
  let acmeDomain = $state(untrack(() => (renewing ? renewalNames(renewing) : '')));
  const acmeStagingDefault = untrack(() => renewing?.issuer.includes('STAGING') ?? false);
  let acmeEmail = $state('');
  let acmeStaging = $state(acmeStagingDefault);
  let acmeDnsProvider = $state('cloudflare');
  let acmeDnsProviderId = $state('');
  let acmeDnsZoneId = $state('');
  let acmeDnsApiToken = $state('');
  let acmeDnsApiSecret = $state('');
  // OVH-specific fields
  let acmeOvhConsumerKey = $state('');
  let acmeOvhEndpoint = $state('eu.api.ovh.com');
  let acmeError = $state('');
  let acmeSubmitting = $state(false);
  let acmeSuccess = $state('');
  // Manual DNS-01 two-step state
  let manualTxtName = $state('');
  let manualTxtValue = $state('');
  let manualTxtRecords: DnsManualTxtRecord[] = $state([]);
  let manualPendingDomain = $state('');
  let manualStep: 1 | 2 = $state(1);
  const titleId = $props.id();
  /**
   * Where the operator asked to go while a manual DNS-01 challenge is
   * pending: back to the form or out of it. Either way the challenge is
   * abandoned, so both ask first, whichever control was used.
   */
  let abandoning: 'back' | 'close' | null = $state(null);

  function leave(to: 'back' | 'close') {
    if (manualStep === 2 && !acmeSuccess) abandoning = to;
    else if (to === 'close') onClose();
  }

  function abandonChallenge() {
    const to = abandoning;
    abandoning = null;
    if (to === 'close') {
      onClose();
      return;
    }
    manualStep = 1;
    manualTxtName = '';
    manualTxtValue = '';
    manualTxtRecords = [];
  }
  let manualCopied = $state('');
  // Propagation check (`POST /acme/provision-dns-manual/check`): asks
  // a resolver, the system's or the one named, whether every TXT record
  // is visible yet, before the confirm spends the order.
  let manualDnsServer = $state('');
  let manualChecking = $state(false);
  let manualCheck: AcmeDnsCheckResponse | null = $state(null);

  async function handleManualDnsCheck() {
    manualChecking = true;
    acmeError = '';
    const body: AcmeDnsManualConfirmRequest = { domain: manualPendingDomain };
    if (manualDnsServer.trim()) body.dns_server = manualDnsServer.trim();
    const res = await api.checkAcmeDnsManual(body);
    manualChecking = false;
    if (res.error) {
      manualCheck = null;
      acmeError = res.error.message;
    } else if (res.data) {
      manualCheck = res.data;
    }
  }

  async function copyToClipboard(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      manualCopied = label;
      setTimeout(() => { manualCopied = ''; }, 3000);
    } catch {
      // Fallback: select the text
      manualCopied = '';
    }
  }

  async function handleAcmeProvision() {
    if (!acmeDomain.trim()) {
      acmeError = 'Domain is required';
      return;
    }
    if (acmeEmail.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(acmeEmail.trim())) {
      acmeError = 'Invalid email address';
      return;
    }
    acmeSubmitting = true;
    acmeError = '';
    acmeSuccess = '';

    if (acmeMode === 'http01') {
      const body: AcmeProvisionRequest = {
        domain: acmeDomain,
        staging: acmeStaging,
        contact_email: acmeEmail || undefined,
      };
      const res = await api.provisionAcme(body);
      acmeSubmitting = false;
      if (res.error) {
        acmeError = res.error.message;
      } else if (res.data) {
        acmeSuccess = res.data.message;
        await onReload();
      }
    } else if (acmeMode === 'dns01') {
      // Use global DNS provider if selected, otherwise inline credentials
      if (acmeDnsProviderId) {
        const body: AcmeDnsProvisionRequest = {
          domain: acmeDomain,
          staging: acmeStaging,
          contact_email: acmeEmail || undefined,
          dns_provider_id: acmeDnsProviderId,
        };
        const res = await api.provisionAcmeDns(body);
        acmeSubmitting = false;
        if (res.error) {
          acmeError = res.error.message;
        } else if (res.data) {
          acmeSuccess = res.data.message;
          await onReload();
        }
      } else {
        // Legacy inline credentials
        if (acmeDnsProvider === 'ovh') {
          if (!acmeDnsApiToken.trim() || !acmeDnsApiSecret.trim() || !acmeOvhConsumerKey.trim()) {
            acmeError = 'Application Key, Application Secret and Consumer Key are required for OVH';
            acmeSubmitting = false;
            return;
          }
        } else if (acmeDnsProvider === 'aliyun') {
          if (!acmeDnsApiToken.trim() || !acmeDnsApiSecret.trim()) {
            acmeError = 'AccessKey ID and AccessKey Secret are required for Alibaba Cloud DNS';
            acmeSubmitting = false;
            return;
          }
        } else if (acmeDnsProvider === 'route53') {
          if (!acmeDnsZoneId.trim() || !acmeDnsApiToken.trim() || !acmeDnsApiSecret.trim()) {
            acmeError = 'Hosted zone ID, access key ID and secret access key are required for Route53';
            acmeSubmitting = false;
            return;
          }
        } else {
          if (!acmeDnsZoneId.trim() || !acmeDnsApiToken.trim()) {
            acmeError = 'Zone ID and API token are required for DNS-01';
            acmeSubmitting = false;
            return;
          }
        }
        const body: AcmeDnsProvisionRequest = {
          domain: acmeDomain,
          staging: acmeStaging,
          contact_email: acmeEmail || undefined,
          dns: {
            provider: acmeDnsProvider,
            zone_id: acmeDnsZoneId,
            api_token: acmeDnsApiToken,
            api_secret: acmeDnsApiSecret || undefined,
            ovh_endpoint: acmeDnsProvider === 'ovh' ? acmeOvhEndpoint : undefined,
            ovh_consumer_key: acmeDnsProvider === 'ovh' ? acmeOvhConsumerKey : undefined,
          },
        };
        const res = await api.provisionAcmeDns(body);
        acmeSubmitting = false;
        if (res.error) {
          acmeError = res.error.message;
        } else if (res.data) {
          acmeSuccess = res.data.message;
          await onReload();
        }
      }
    } else if (acmeMode === 'dns01-manual') {
      // Step 1: get the TXT record info
      const body: AcmeDnsManualRequest = {
        domain: acmeDomain,
        staging: acmeStaging,
        contact_email: acmeEmail || undefined,
        certificate_id: renewing?.id,
      };
      const res = await api.provisionAcmeDnsManual(body);
      acmeSubmitting = false;
      if (res.error) {
        acmeError = res.error.message;
      } else if (res.data) {
        manualTxtName = res.data.txt_record_name;
        manualTxtValue = res.data.txt_record_value;
        manualTxtRecords = res.data.txt_records || [];
        manualPendingDomain = res.data.domain;
        manualCheck = null;
        manualStep = 2;
      }
    }
  }

  async function handleManualDnsConfirm() {
    acmeSubmitting = true;
    acmeError = '';
    const body: AcmeDnsManualConfirmRequest = { domain: manualPendingDomain };
    const res = await api.confirmAcmeDnsManual(body);
    acmeSubmitting = false;
    if (res.error) {
      acmeError = res.error.message;
    } else if (res.data) {
      acmeSuccess = res.data.message;
      manualStep = 1;
      manualTxtName = '';
      manualTxtValue = '';
      manualTxtRecords = [];
      manualPendingDomain = '';
      await onReload();
    }
  }
</script>

<!-- ACME Provisioning Modal -->
<div class="overlay" role="dialog" aria-modal="true" aria-labelledby={titleId} tabindex="-1" onclick={(e) => { if (e.target === e.currentTarget) leave('close'); }} onkeydown={(e) => { if (e.key === 'Escape' && abandoning === null) leave('close'); }}>
  <div class="modal">
    <h2 id={titleId}>{renewing ? `Renew ${renewing.domain} (manual DNS-01)` : "New Let's Encrypt Certificate"}</h2>

    {#if acmeSuccess}
      <div class="success-banner">{acmeSuccess}</div>
      <div class="form-actions">
        <button class="btn btn-primary" onclick={onClose}>Close</button>
      </div>
    {:else if acmeMode === 'dns01-manual' && manualStep === 2}
      <!-- Manual DNS-01 Step 2: show TXT record and confirm -->
      {#if acmeError}
        <div class="form-error">{acmeError}</div>
      {/if}

      <h3>Step 2 of 2 - Create DNS Record{manualTxtRecords.length > 1 ? 's' : ''}</h3>

      {#if manualTxtRecords.length <= 1}
        <p>Add this TXT record at your DNS provider for <strong>{manualPendingDomain}</strong>, then click confirm.</p>

        <div class="form-group">
          <label for="acme-manual-txt-name-copy">TXT Record Name</label>
          <div class="copyable-field">
            <code class="copyable-value">{manualTxtName}</code>
            <button id="acme-manual-txt-name-copy" class="btn btn-secondary btn-sm" onclick={() => copyToClipboard(manualTxtName, 'name')}>
              {manualCopied === 'name' ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>

        <div class="form-group">
          <label for="acme-manual-txt-value-copy">TXT Record Value</label>
          <div class="copyable-field">
            <code class="copyable-value">{manualTxtValue}</code>
            <button id="acme-manual-txt-value-copy" class="btn btn-secondary btn-sm" onclick={() => copyToClipboard(manualTxtValue, 'value')}>
              {manualCopied === 'value' ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      {:else}
        <p>Add the following {manualTxtRecords.length} TXT records at your DNS provider, then click confirm.</p>

        {#each manualTxtRecords as rec, i (i)}
          <div class="form-group" style="border-left: 3px solid var(--border-color); padding-left: 12px; margin-bottom: 16px;">
            <div class="form-section-label"><strong>{rec.domain}</strong></div>
            <div style="margin-top: 4px;">
              <label for="acme-manual-rec-name-copy-{i}">TXT Record Name</label>
              <div class="copyable-field">
                <code class="copyable-value">{rec.name}</code>
                <button id="acme-manual-rec-name-copy-{i}" class="btn btn-secondary btn-sm" onclick={() => copyToClipboard(rec.name, `name-${i}`)}>
                  {manualCopied === `name-${i}` ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
            <div style="margin-top: 4px;">
              <label for="acme-manual-rec-value-copy-{i}">TXT Record Value</label>
              <div class="copyable-field">
                <code class="copyable-value">{rec.value}</code>
                <button id="acme-manual-rec-value-copy-{i}" class="btn btn-secondary btn-sm" onclick={() => copyToClipboard(rec.value, `value-${i}`)}>
                  {manualCopied === `value-${i}` ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </div>
        {/each}
      {/if}

      <span class="hint">After creating the record{manualTxtRecords.length > 1 ? 's' : ''}, wait a minute or two for DNS propagation before confirming. The challenge expires after 10 minutes.</span>

      <div class="form-group propagation-check">
        <label for="acme-manual-dns-server">Check propagation (optional DNS server)</label>
        <div class="copyable-field">
          <input id="acme-manual-dns-server" type="text" bind:value={manualDnsServer} placeholder="System resolver, or e.g. ns1.example.net" />
          <button class="btn btn-secondary btn-sm" onclick={handleManualDnsCheck} disabled={manualChecking}>
            {manualChecking ? 'Checking...' : 'Check propagation'}
          </button>
        </div>
        <span class="hint">Asking the zone's authoritative server sees a new record before caches do.</span>
        {#if manualCheck}
          <ul class="propagation-results" data-testid="dns-check-results">
            {#each manualCheck.records as rec (rec.record_name + rec.expected_value)}
              <li class:found={rec.found} class:missing={!rec.found}>
                {rec.found ? 'Found' : 'Not found yet'}: <code>{rec.record_name}</code>
              </li>
            {/each}
          </ul>
          <span class="hint" role="status">
            {manualCheck.all_found ? 'Every record is visible: you can confirm.' : 'Some records are not visible yet; confirming now is likely to fail.'}
          </span>
        {/if}
      </div>

      <div class="form-actions">
        <button class="btn btn-cancel" onclick={() => leave('back')}>Back</button>
        <button class="btn btn-primary" onclick={handleManualDnsConfirm} disabled={acmeSubmitting}>
          {acmeSubmitting ? 'Verifying...' : `I have created the record${manualTxtRecords.length > 1 ? 's' : ''} - Confirm`}
        </button>
      </div>
    {:else}
      {#if acmeError}
        <div class="form-error">{acmeError}</div>
      {/if}

      <div class="form-group">
        <label for="acme-domain">Domain(s) <span class="required">*</span></label>
        <input id="acme-domain" type="text" bind:value={acmeDomain} placeholder="example.com, www.example.com" readonly={renewing !== null} />
        {#if renewing}
          <span class="hint">The certificate's names. The new certificate replaces it in place: its routes and streams keep using it.</span>
        {:else}
          <span class="hint">Separate multiple domains with commas for a SAN certificate. Use *.example.com for wildcards (DNS-01 only).</span>
        {/if}
      </div>

      <div class="form-group">
        <label for="acme-email">Contact Email</label>
        <input id="acme-email" type="text" bind:value={acmeEmail} placeholder="admin@example.com" />
      </div>

      {#if !renewing}
      <div class="form-group">
        <label for="acme-mode-http01">Challenge Method</label>
        <div class="radio-group">
          <label class="radio-item">
            <input id="acme-mode-http01" type="radio" bind:group={acmeMode} value="http01" />
            HTTP-01 (port 80 must be reachable)
          </label>
          <label class="radio-item">
            <input type="radio" bind:group={acmeMode} value="dns01" />
            DNS-01 Automatic (Cloudflare, Route53, OVH, Alibaba Cloud DNS)
          </label>
          <label class="radio-item">
            <input type="radio" bind:group={acmeMode} value="dns01-manual" />
            DNS-01 Manual (any provider)
          </label>
        </div>
      </div>
      {/if}

      {#if acmeMode === 'dns01'}
        {#if dnsProviders.length > 0}
          <div class="form-group">
            <label for="acme-dns-provider-id">DNS Provider</label>
            <select id="acme-dns-provider-id" bind:value={acmeDnsProviderId}>
              <option value="">-- Enter credentials manually --</option>
              {#each dnsProviders as dp (dp.id)}
                <option value={dp.id}>{dp.name} ({dp.provider_type})</option>
              {/each}
            </select>
          </div>
        {:else}
          <p class="hint">No DNS providers configured. <a href="#/settings">Add one in Settings</a> or enter credentials below.</p>
        {/if}

        {#if !acmeDnsProviderId}
          <div class="form-group">
            <label for="acme-dns-provider-type">DNS Provider Type</label>
            <select id="acme-dns-provider-type" bind:value={acmeDnsProvider}>
              <option value="cloudflare">Cloudflare</option>
              <option value="route53">AWS Route53</option>
              <option value="ovh">OVH</option>
              <option value="aliyun">Alibaba Cloud DNS</option>
            </select>
          </div>
          {#if acmeDnsProvider === 'ovh'}
            <div class="form-group">
              <label for="acme-ovh-app-key">Application Key <span class="required">*</span></label>
              <input id="acme-ovh-app-key" type="text" bind:value={acmeDnsApiToken} placeholder="OVH Application Key" />
            </div>
            <div class="form-group">
              <label for="acme-ovh-app-secret">Application Secret <span class="required">*</span></label>
              <input id="acme-ovh-app-secret" type="password" bind:value={acmeDnsApiSecret} placeholder="OVH Application Secret" />
            </div>
            <div class="form-group">
              <label for="acme-ovh-consumer-key">Consumer Key <span class="required">*</span></label>
              <input id="acme-ovh-consumer-key" type="password" bind:value={acmeOvhConsumerKey} placeholder="OVH Consumer Key" />
            </div>
            <div class="form-group">
              <label for="acme-ovh-endpoint">API Endpoint</label>
              <select id="acme-ovh-endpoint" bind:value={acmeOvhEndpoint}>
                <option value="eu.api.ovh.com">Europe (eu.api.ovh.com)</option>
                <option value="ca.api.ovh.com">Canada (ca.api.ovh.com)</option>
                <option value="api.us.ovhcloud.com">US (api.us.ovhcloud.com)</option>
              </select>
            </div>
          {:else if acmeDnsProvider === 'aliyun'}
            <div class="form-group">
              <label for="acme-aliyun-key-id">AccessKey ID <span class="required">*</span></label>
              <input id="acme-aliyun-key-id" type="text" bind:value={acmeDnsApiToken} placeholder="Alibaba Cloud DNS AccessKey ID" />
            </div>
            <div class="form-group">
              <label for="acme-aliyun-key-secret">AccessKey Secret <span class="required">*</span></label>
              <input id="acme-aliyun-key-secret" type="password" bind:value={acmeDnsApiSecret} placeholder="Alibaba Cloud DNS AccessKey secret" />
            </div>
          {:else}
            <!-- Route53 carries the access key id in `api_token` and the secret in `api_secret` (`DnsChallengeConfig`). -->
            <div class="form-group">
              <label for="acme-dns-zone-id">{acmeDnsProvider === 'route53' ? 'Hosted Zone ID' : 'Zone ID'} <span class="required">*</span></label>
              <input id="acme-dns-zone-id" type="text" bind:value={acmeDnsZoneId} placeholder="Zone identifier" />
            </div>
            <div class="form-group">
              <label for="acme-dns-api-token">{acmeDnsProvider === 'route53' ? 'AWS Access Key ID' : 'API Token'} <span class="required">*</span></label>
              <input id="acme-dns-api-token" type="password" bind:value={acmeDnsApiToken} placeholder={acmeDnsProvider === 'route53' ? 'AKIA...' : 'API token'} />
            </div>
            {#if acmeDnsProvider === 'route53'}
              <div class="form-group">
                <label for="acme-route53-secret-key">AWS Secret Access Key <span class="required">*</span></label>
                <input id="acme-route53-secret-key" type="password" bind:value={acmeDnsApiSecret} placeholder="Secret key" />
              </div>
            {/if}
          {/if}
          <span class="hint" data-testid="inline-credentials-hint">These credentials are saved as a DNS provider, named after the domain, so the certificate can renew. Manage it in Settings.</span>
        {/if}
        <span class="hint">Automated DNS-01 via Cloudflare, AWS Route53, OVH or Alibaba Cloud DNS API.</span>
      {/if}

      {#if acmeMode === 'dns01-manual'}
        <span class="hint">You will be given a TXT record to create manually at your DNS provider. Works with any DNS provider. The challenge expires after 10 minutes. A manual DNS-01 certificate does not renew by itself: run this flow again from its Renew action.</span>
      {/if}

      <div class="form-group" style="margin-top: var(--space-4);">
        <label class="checkbox-item">
          <input type="checkbox" bind:checked={acmeStaging} />
          Use staging environment (for testing)
        </label>
        <span class="hint">Staging uses Let's Encrypt test servers - certificates won't be trusted by browsers but there are no rate limits. Disable for production certificates (rate limited to 50 per week per domain).</span>
      </div>

      <div class="form-actions">
        <button class="btn btn-cancel" onclick={onClose}>Cancel</button>
        <button class="btn btn-primary" onclick={handleAcmeProvision} disabled={acmeSubmitting}>
          {#if acmeMode === 'dns01-manual'}
            {acmeSubmitting ? 'Requesting...' : 'Get TXT Record'}
          {:else}
            {acmeSubmitting ? 'Provisioning...' : 'Provision Certificate'}
          {/if}
        </button>
      </div>
    {/if}
  </div>
</div>

{#if abandoning}
  <ConfirmDialog
    title="Abandon ACME Challenge"
    message={`The TXT record${manualTxtRecords.length > 1 ? 's' : ''} shown here will not be checked: ${abandoning === 'back' ? 'going back' : 'closing'} abandons the pending challenge, and a new request starts a new one.`}
    confirmLabel="Abandon"
    onconfirm={abandonChallenge}
    oncancel={() => (abandoning = null)}
  />
{/if}

<style>
  .propagation-results {
    margin: var(--space-2) 0 0;
    padding-left: var(--space-4);
    font-size: var(--text-base);
  }

  .propagation-results .found {
    color: var(--color-green);
  }

  .propagation-results .missing {
    color: var(--color-red);
  }
</style>
