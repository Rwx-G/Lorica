<script lang="ts">
  import {
    api,
    type DnsProviderResponse,
    type DnsProviderConfig,
  } from '../../lib/api';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { modalFocus } from '../../lib/modal-focus';
  import { showToast } from '../../lib/toast';
  import { formatDate } from '../../lib/format';
  import { isSuperAdmin, isSuperAdminRole } from '../../lib/auth';
  import Icon from '../Icon.svelte';

  let {
    dnsProviders = $bindable([]),
    loadError = '',
    expandedSections = $bindable({}),
    toggleSection,
    onReload,
  }: {
    dnsProviders: DnsProviderResponse[];
    /** Why the list could not be read, or ''; shown instead of an empty list. */
    loadError?: string;
    expandedSections: Record<string, boolean>;
    toggleSection: (key: string) => void;
    onReload: () => Promise<void>;
  } = $props();

  // Names the open dialog after its title (aria-labelledby).
  const dialogTitleId = $props.id();

  // DNS Provider form state
  let showDnsProviderForm = $state(false);
  let dnsProviderEditing: DnsProviderResponse | null = $state(null);
  let dnsProviderName = $state('');
  let dnsProviderType = $state('ovh');
  // OVH fields
  let dpOvhEndpoint = $state('eu.api.ovh.com');
  let dpOvhAppKey = $state('');
  let dpOvhAppSecret = $state('');
  let dpOvhConsumerKey = $state('');
  // Cloudflare fields
  let dpCfApiToken = $state('');
  let dpCfZoneId = $state('');
  // Route53 fields
  let dpR53AccessKey = $state('');
  let dpR53SecretKey = $state('');
  let dpR53HostedZoneId = $state('');
  // Aliyun fields
  let dpAliAccessKeyId = $state('');
  let dpAliAccessKeySecret = $state('');
  let dnsProviderError = $state('');
  let dnsProviderSaving = $state(false);
  let deletingDnsProvider: DnsProviderResponse | null = $state(null);
  let testingDnsProvider = $state('');

  function openDnsProviderCreate() {
    dnsProviderEditing = null;
    dnsProviderName = '';
    dnsProviderType = 'ovh';
    dpOvhEndpoint = 'eu.api.ovh.com';
    dpOvhAppKey = '';
    dpOvhAppSecret = '';
    dpOvhConsumerKey = '';
    dpCfApiToken = '';
    dpCfZoneId = '';
    dpR53AccessKey = '';
    dpR53SecretKey = '';
    dpR53HostedZoneId = '';
    dpAliAccessKeyId = '';
    dpAliAccessKeySecret = '';
    dnsProviderError = '';
    showDnsProviderForm = true;
  }

  function openDnsProviderEdit(p: DnsProviderResponse) {
    dnsProviderEditing = p;
    dnsProviderName = p.name;
    dnsProviderType = p.provider_type;
    // Credentials are write-only, fields start empty on edit. The stored
    // OVH endpoint is not shown back either, and an update replaces the
    // whole configuration: preselecting one would move a provider to it
    // silently, so the operator picks it again.
    dpOvhEndpoint = '';
    dpOvhAppKey = '';
    dpOvhAppSecret = '';
    dpOvhConsumerKey = '';
    dpCfApiToken = '';
    dpCfZoneId = '';
    dpR53AccessKey = '';
    dpR53SecretKey = '';
    dpR53HostedZoneId = '';
    dpAliAccessKeyId = '';
    dpAliAccessKeySecret = '';
    dnsProviderError = '';
    showDnsProviderForm = true;
  }

  async function saveDnsProvider() {
    dnsProviderSaving = true;
    dnsProviderError = '';

    if (!dnsProviderName.trim()) {
      dnsProviderError = 'Name is required';
      dnsProviderSaving = false;
      return;
    }
    if (dnsProviderType === 'ovh' && dpOvhEndpoint === '') {
      dnsProviderError = 'Choose the OVH API endpoint: the stored one is not shown back, and the update replaces it.';
      dnsProviderSaving = false;
      return;
    }

    const config: DnsProviderConfig = {};
    if (dnsProviderType === 'ovh') {
      config.ovh_endpoint = dpOvhEndpoint;
      config.ovh_application_key = dpOvhAppKey;
      config.ovh_application_secret = dpOvhAppSecret;
      config.ovh_consumer_key = dpOvhConsumerKey;
    } else if (dnsProviderType === 'cloudflare') {
      config.api_token = dpCfApiToken;
      config.zone_id = dpCfZoneId;
    } else if (dnsProviderType === 'route53') {
      config.aws_access_key_id = dpR53AccessKey;
      config.aws_secret_access_key = dpR53SecretKey;
      config.hosted_zone_id = dpR53HostedZoneId;
    } else if (dnsProviderType === 'aliyun') {
      config.aliyun_access_key_id = dpAliAccessKeyId;
      config.aliyun_access_key_secret = dpAliAccessKeySecret;
    }

    const body = { name: dnsProviderName.trim(), provider_type: dnsProviderType, config };

    const editing = dnsProviderEditing !== null;
    const res = dnsProviderEditing
      ? await api.updateDnsProvider(dnsProviderEditing.id, body)
      : await api.createDnsProvider(body);
    dnsProviderSaving = false;
    if (res.error) {
      dnsProviderError = res.error.message;
      showToast(`Failed to save the DNS provider: ${res.error.message}`, 'error');
      return;
    }
    showDnsProviderForm = false;
    showToast(editing ? `DNS provider ${body.name} updated` : `DNS provider ${body.name} created`, 'success');
    await onReload();
  }

  async function confirmDeleteDnsProvider() {
    if (!deletingDnsProvider) return;
    const target = deletingDnsProvider;
    deletingDnsProvider = null;
    const res = await api.deleteDnsProvider(target.id);
    if (res.error) {
      showToast(`Failed to delete ${target.name}: ${res.error.message}`, 'error');
      return;
    }
    showToast(`DNS provider ${target.name} deleted`, 'success');
    await onReload();
  }

  async function handleTestDnsProvider(id: string) {
    testingDnsProvider = id;
    const res = await api.testDnsProvider(id);
    if (res.error) {
      showToast(`Test failed: ${res.error.message}`, 'error');
    } else {
      showToast(`DNS provider configuration is valid`, 'success');
    }
    testingDnsProvider = '';
  }
</script>

<!-- DNS Providers -->
<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expandedSections.dns_providers} aria-expanded={Boolean(expandedSections.dns_providers)} onclick={() => toggleSection('dns_providers')}>
    <h2>DNS providers</h2>
    <span class="settings-chevron" class:expanded={expandedSections.dns_providers}></span>
  </button>
  {#if expandedSections.dns_providers}
    <div class="settings-section-body">
      <p class="settings-hint">Global DNS provider credentials for ACME DNS-01 certificate provisioning. Credentials are stored encrypted and never shown back.</p>

      {#if loadError}
        <div class="settings-form-error" role="alert">The DNS providers could not be loaded: {loadError}</div>
      {:else if dnsProviders.length === 0}
        <p class="settings-empty-text">No DNS providers configured.</p>
      {:else}
        <div class="settings-table-wrap">
          <table class="settings-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Created</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each dnsProviders as dp (dp.id)}
                <tr>
                  <td>{dp.name}</td>
                  <td class="settings-capitalize">{dp.provider_type}</td>
                  <td class="mono">{formatDate(dp.created_at)}</td>
                  <td class="col-actions">
                    <div class="row-actions">
                      <!-- The probe is served on a follower (`follower_local_request`), so it gates on the role alone. -->
                      {#if $isSuperAdminRole}
                        <button class="btn-icon" title={testingDnsProvider === dp.id ? 'Testing...' : 'Test'} aria-label="Test {dp.name}" onclick={() => handleTestDnsProvider(dp.id)} disabled={testingDnsProvider === dp.id}>
                          <Icon name="send" />
                        </button>
                      {/if}
                      {#if $isSuperAdmin}
                        <button class="btn-icon" title="Edit" aria-label="Edit {dp.name}" onclick={() => openDnsProviderEdit(dp)}><Icon name="edit" /></button>
                        <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete {dp.name}" onclick={() => deletingDnsProvider = dp}><Icon name="trash" /></button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      {#if $isSuperAdmin}
        <div class="settings-dialog-actions">
          <button class="btn btn-primary" onclick={openDnsProviderCreate}>+ New Provider</button>
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- DNS Provider form modal -->
{#if showDnsProviderForm}
  <div class="settings-overlay" onclick={(e) => { if (e.target === e.currentTarget) showDnsProviderForm = false; }} onkeydown={(e) => { if (e.key === 'Escape') showDnsProviderForm = false; }} role="dialog" aria-modal="true" aria-labelledby={dialogTitleId} tabindex="-1" {@attach modalFocus}>
    <div class="settings-dialog" role="document">
      <h3 id={dialogTitleId}>{dnsProviderEditing ? 'Edit' : 'New'} DNS Provider</h3>

      <div class="settings-form-row">
        <label for="dp-name">Name <span class="settings-required">*</span></label>
        <input id="dp-name" type="text" bind:value={dnsProviderName} placeholder="e.g. OVH example.com" />
      </div>

      <div class="settings-form-row">
        <label for="dp-type">Provider type</label>
        <select id="dp-type" bind:value={dnsProviderType}>
          <option value="ovh">OVH</option>
          <option value="cloudflare">Cloudflare</option>
          <option value="route53">AWS Route53</option>
          <option value="aliyun">Alibaba Cloud DNS</option>
        </select>
      </div>

      {#if dnsProviderType === 'ovh'}
        <div class="settings-form-row">
          <label for="dp-ovh-appkey">Application key <span class="settings-required">*</span></label>
          <input id="dp-ovh-appkey" type="text" bind:value={dpOvhAppKey} placeholder="OVH Application Key" />
        </div>
        <div class="settings-form-row">
          <label for="dp-ovh-appsecret">Application secret <span class="settings-required">*</span></label>
          <input id="dp-ovh-appsecret" type="password" bind:value={dpOvhAppSecret} placeholder="OVH Application Secret" />
        </div>
        <div class="settings-form-row">
          <label for="dp-ovh-ck">Consumer key <span class="settings-required">*</span></label>
          <input id="dp-ovh-ck" type="password" bind:value={dpOvhConsumerKey} placeholder="OVH Consumer Key" />
        </div>
        <div class="settings-form-row">
          <label for="dp-ovh-endpoint">API endpoint <span class="settings-required">*</span></label>
          <select id="dp-ovh-endpoint" bind:value={dpOvhEndpoint}>
            {#if dpOvhEndpoint === ''}
              <option value="" disabled>Choose the endpoint</option>
            {/if}
            <option value="eu.api.ovh.com">Europe (eu.api.ovh.com)</option>
            <option value="ca.api.ovh.com">Canada (ca.api.ovh.com)</option>
            <option value="api.us.ovhcloud.com">US (api.us.ovhcloud.com)</option>
          </select>
        </div>
      {:else if dnsProviderType === 'cloudflare'}
        <div class="settings-form-row">
          <label for="dp-cf-token">API token <span class="settings-required">*</span></label>
          <input id="dp-cf-token" type="password" bind:value={dpCfApiToken} placeholder="Cloudflare API token" />
        </div>
        <div class="settings-form-row">
          <label for="dp-cf-zone">Zone ID <span class="settings-required">*</span></label>
          <input id="dp-cf-zone" type="text" bind:value={dpCfZoneId} placeholder="Zone identifier" />
        </div>
      {:else if dnsProviderType === 'route53'}
        <div class="settings-form-row">
          <label for="dp-r53-key">AWS access key ID <span class="settings-required">*</span></label>
          <input id="dp-r53-key" type="text" bind:value={dpR53AccessKey} placeholder="Access key ID" />
        </div>
        <div class="settings-form-row">
          <label for="dp-r53-secret">AWS secret access key <span class="settings-required">*</span></label>
          <input id="dp-r53-secret" type="password" bind:value={dpR53SecretKey} placeholder="Secret access key" />
        </div>
        <div class="settings-form-row">
          <label for="dp-r53-zone">Hosted zone ID <span class="settings-required">*</span></label>
          <input id="dp-r53-zone" type="text" bind:value={dpR53HostedZoneId} placeholder="Hosted zone ID" />
        </div>
      {:else if dnsProviderType === 'aliyun'}
        <div class="settings-form-row">
          <label for="dp-ali-key-id">AccessKey ID <span class="settings-required">*</span></label>
          <input id="dp-ali-key-id" type="text" bind:value={dpAliAccessKeyId} placeholder="Alibaba Cloud DNS AccessKey ID" />
        </div>
        <div class="settings-form-row">
          <label for="dp-ali-key-secret">AccessKey Secret <span class="settings-required">*</span></label>
          <input id="dp-ali-key-secret" type="password" bind:value={dpAliAccessKeySecret} placeholder="Alibaba Cloud DNS AccessKey secret" />
        </div>
      {/if}

      {#if dnsProviderEditing}
        <p class="settings-hint">Credentials are write-only. Fill in all required fields to update them.</p>
      {/if}

      {#if dnsProviderError}
        <p class="settings-form-error">{dnsProviderError}</p>
      {/if}

      <div class="settings-dialog-actions">
        <button class="btn btn-cancel" onclick={() => showDnsProviderForm = false}>Cancel</button>
        <button class="btn btn-primary" onclick={saveDnsProvider} disabled={dnsProviderSaving}>
          {dnsProviderSaving ? 'Saving...' : (dnsProviderEditing ? 'Update' : 'Create')}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- Delete DNS provider confirm -->
{#if deletingDnsProvider}
  <ConfirmDialog
    title="Delete DNS Provider"
    message="Are you sure you want to delete the DNS provider '{deletingDnsProvider.name}'?"
    onconfirm={confirmDeleteDnsProvider}
    oncancel={() => deletingDnsProvider = null}
  />
{/if}

