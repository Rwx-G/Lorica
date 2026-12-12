<script lang="ts">
  import { untrack } from 'svelte';
  import {
    api,
    type CertificateResponse,
    type UpdateCertificateRequest,
    type DnsProviderResponse,
  } from '../../lib/api';
  import { adcsManagedCertificateNotice } from '../../lib/adcs-issuance';
  import { validCertificateDomain } from '../../lib/cert-usage';
  import Modal from '../Modal.svelte';

  let {
    editingCert,
    dnsProviders,
    onClose,
    onReload,
  }: {
    editingCert: CertificateResponse;
    dnsProviders: DnsProviderResponse[];
    onClose: () => void;
    onReload: () => Promise<void>;
  } = $props();

  // Edit form state - initialized from props once at mount; bind:value mutates locally.
  // untrack() silences the "locally captured" warning since reading editingCert here is intentional.
  let editDomain = $state(untrack(() => editingCert.domain));
  let editCertPem = $state('');
  let editKeyPem = $state('');
  let editError = $state('');
  let editSubmitting = $state(false);
  let editDnsProviderId = $state(untrack(() => editingCert.acme_dns_provider_id ?? ''));
  let editAcmeMethod = $state(untrack(() => editingCert.acme_method ?? ''));
  let editAutoRenew = $state(untrack(() => editingCert.acme_auto_renew));
  let editContactEmail = $state(untrack(() => editingCert.acme_contact_email ?? ''));

  const managedNotice = $derived(adcsManagedCertificateNotice(editingCert));
  // Auto-renew drives both renewal loops, ACME and AD CS (Epic 13 D14);
  // a manual certificate has nothing to renew from, and the loop never
  // renews a manual DNS-01 one, whose TXT records a person publishes.
  const manualDns = $derived(editAcmeMethod === 'dns01-manual');
  const renewable = $derived(editingCert.source !== 'manual' && !manualDns);

  function validateEditForm(): string {
    if (!editDomain.trim()) return 'Domain is required';
    if (!validCertificateDomain(editDomain)) return 'Invalid domain pattern';
    if (editCertPem.trim() && !editCertPem.trim().startsWith('-----BEGIN CERTIFICATE-----')) {
      return 'Certificate PEM must start with -----BEGIN CERTIFICATE-----';
    }
    if (editKeyPem.trim() && !editKeyPem.trim().startsWith('-----BEGIN')) {
      return 'Key PEM must start with -----BEGIN (RSA/EC/PRIVATE KEY)';
    }
    return '';
  }

  async function handleEditSubmit() {
    const valErr = validateEditForm();
    if (valErr) {
      editError = valErr;
      return;
    }
    editSubmitting = true;
    editError = '';

    const body: UpdateCertificateRequest = {};
    if (!managedNotice) {
      if (editDomain.trim() !== editingCert.domain) body.domain = editDomain.trim();
      if (editCertPem.trim()) body.cert_pem = editCertPem;
      if (editKeyPem.trim()) body.key_pem = editKeyPem;
    }
    if (editingCert.is_acme) {
      const origMethod = editingCert.acme_method ?? '';
      if (editAcmeMethod !== origMethod) body.acme_method = editAcmeMethod || undefined;
      if (editDnsProviderId !== (editingCert.acme_dns_provider_id ?? '')) body.acme_dns_provider_id = editDnsProviderId || '';
      // The API checks the address; an empty one removes the contact.
      if (editContactEmail.trim() !== (editingCert.acme_contact_email ?? '')) body.acme_contact_email = editContactEmail.trim();
    }
    if (renewable && editAutoRenew !== editingCert.acme_auto_renew) body.acme_auto_renew = editAutoRenew;

    if (Object.keys(body).length === 0) {
      editError = 'No changes to save';
      editSubmitting = false;
      return;
    }

    const res = await api.updateCertificate(editingCert.id, body);
    if (res.error) {
      editError = res.error.message;
      editSubmitting = false;
      return;
    }

    editSubmitting = false;
    onClose();
    await onReload();
  }
</script>

<!-- Edit Form Modal -->
<Modal title="Edit Certificate" onrequestclose={onClose}>
  {#if editError}
    <div class="form-error" role="alert">{editError}</div>
  {/if}

  {#if managedNotice}
    <p class="managed-notice" role="note" id="edit-managed-notice" data-testid="adcs-managed-notice">{managedNotice}</p>
  {/if}

  <fieldset class="replace-fields" disabled={managedNotice !== null} aria-describedby={managedNotice ? 'edit-managed-notice' : undefined}>
    <legend class="sr-only">Domain, certificate and key</legend>
    <div class="form-group">
      <label for="edit-domain">Domain</label>
      <input id="edit-domain" type="text" bind:value={editDomain} />
    </div>

    <div class="form-group">
      <label for="edit-cert">Replace Certificate PEM (optional)</label>
      <textarea id="edit-cert" bind:value={editCertPem} placeholder="Leave empty to keep current certificate" rows="4"></textarea>
    </div>

    <div class="form-group">
      <label for="edit-key">Replace Private Key PEM (optional)</label>
      <textarea id="edit-key" bind:value={editKeyPem} placeholder="Leave empty to keep current key" rows="4"></textarea>
    </div>
  </fieldset>

  {#if editingCert?.is_acme}
    <div class="form-group">
      <label for="edit-acme-method">ACME Method</label>
      <select id="edit-acme-method" bind:value={editAcmeMethod}>
        <option value="http01">HTTP-01</option>
        <option value="dns01-ovh">DNS-01 (OVH)</option>
        <option value="dns01-cloudflare">DNS-01 (Cloudflare)</option>
        <option value="dns01-route53">DNS-01 (Route53)</option>
        <option value="dns01-aliyun">DNS-01 (Alibaba Cloud DNS)</option>
        <option value="dns01-manual">DNS-01 (Manual)</option>
      </select>
    </div>

    {#if editAcmeMethod.startsWith('dns01-') && editAcmeMethod !== 'dns01-manual'}
      <div class="form-group">
        <label for="edit-dns-provider">DNS Provider</label>
        <select id="edit-dns-provider" bind:value={editDnsProviderId}>
          <option value="">-- Select provider --</option>
          {#each dnsProviders as p (p.id)}
            <option value={p.id}>{p.name} ({p.provider_type})</option>
          {/each}
        </select>
        <span class="hint">Select the DNS provider for auto-renewal. Configure providers in Settings.</span>
      </div>
    {/if}
    <div class="form-group">
      <label for="edit-acme-contact">ACME Contact Email</label>
      <input id="edit-acme-contact" type="email" bind:value={editContactEmail} placeholder="admin@example.com" aria-describedby="edit-acme-contact-hint" />
      <span class="hint" id="edit-acme-contact-hint">The address the CA writes to about this certificate; every renewal orders with it. Leave empty for none.</span>
    </div>

    {#if manualDns}
      <p class="hint" data-testid="manual-dns-renewal-hint">A manual DNS-01 certificate does not renew automatically: renew it by running the manual DNS-01 flow again.</p>
    {/if}
  {/if}

  {#if renewable}
    <div class="form-group">
      <label>
        <input type="checkbox" bind:checked={editAutoRenew} />
        Auto-renew
      </label>
    </div>
  {/if}

  <div class="form-actions">
    <button class="btn btn-cancel" onclick={onClose}>Cancel</button>
    <button class="btn btn-primary" disabled={editSubmitting} onclick={handleEditSubmit}>
      {editSubmitting ? 'Saving...' : 'Update'}
    </button>
  </div>
</Modal>

<style>
  .replace-fields {
    border: none;
    padding: 0;
    margin: 0;
    min-width: 0;
  }
  .managed-notice {
    padding: 0.5rem 0.75rem;
    background: var(--color-primary-subtle);
    border-left: 3px solid var(--color-primary);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    line-height: 1.45;
    color: var(--color-text);
  }
</style>
