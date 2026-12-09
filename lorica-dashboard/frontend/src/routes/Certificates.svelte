<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    type AdcsAdoptionCandidates,
    type AdcsAuthorityState,
    type CertificateDownloadPart,
    type CertificateResponse,
    type CertificateDetailResponse,
    type RouteResponse,
    type StreamResponse,
    type DnsProviderResponse,
  } from '../lib/api';
  import { acmeRenewable, certificateUsers, type CertificateUsers } from '../lib/cert-usage';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import CertificateAcmeForm from '../components/certificates/CertificateAcmeForm.svelte';
  import AdcsAdoptionPanel from '../components/certificates/AdcsAdoptionPanel.svelte';
  import CertificateAdcsForm from '../components/certificates/CertificateAdcsForm.svelte';
  import CertificateEditForm from '../components/certificates/CertificateEditForm.svelte';
  import CertificateList from '../components/certificates/CertificateList.svelte';
  import CertificateUploadForm from '../components/certificates/CertificateUploadForm.svelte';
  import CertificateDetail from '../components/certificates/CertificateDetail.svelte';
  import CertificateSelfSignedForm from '../components/certificates/CertificateSelfSignedForm.svelte';
  import CertificateSelfSignedPrefPrompt from '../components/certificates/CertificateSelfSignedPrefPrompt.svelte';
  import CertificateThresholdsForm from '../components/certificates/CertificateThresholdsForm.svelte';
  import { showToast } from '../lib/toast';
  import { canWrite, canWriteRole, isSuperAdmin } from '../lib/auth';
  import { nodeRole } from '../lib/cluster';
  import {
    adcsErrorMessage,
    adcsRenewalOffered,
    adcsRenewOutcome,
    downloadPartRefusal,
    isAdcsFollower,
    type AdcsRenewOutcome,
  } from '../lib/adcs-issuance';
  import { ADCS_NO_ISSUING_CA_HINT, adcsAdoptionBanner } from '../lib/adcs-adoption';
  import { CERTIFICATE_SOURCE_LABELS } from '../lib/adcs.generated';

  let certificates: CertificateResponse[] = $state([]);
  let routes: RouteResponse[] = $state([]);
  let streams: StreamResponse[] = $state([]);
  let dnsProviders: DnsProviderResponse[] = $state([]);
  let error = $state('');
  let loading = $state(true);

  let searchQuery = $state('');
  const filteredCertificates: CertificateResponse[] = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return certificates;
    return certificates.filter((cert) =>
      [cert.domain, cert.issuer, CERTIFICATE_SOURCE_LABELS[cert.source], ...cert.san_domains, ...cert.san_ips]
        .some((field) => field.toLowerCase().includes(q)),
    );
  });

  // Threshold configuration
  let warningDays = $state(30);
  let criticalDays = $state(7);
  let showThresholdConfig = $state(false);

  // Upload form state
  let showUploadForm = $state(false);

  // Edit form state
  let editingCert: CertificateResponse | null = $state(null);
  let showEditForm = $state(false);

  // Detail view state
  let detailCert: CertificateDetailResponse | null = $state(null);
  let showDetail = $state(false);
  let detailLoading = $state(false);

  // Delete state
  let deletingCert: CertificateResponse | null = $state(null);
  let deleteUsers: CertificateUsers = $state({ routes: [], streams: [] });

  // Renew state
  let renewingId = $state('');

  // AD CS renewal (Story 13.4). `canWriteRole`, not `canWrite`: a
  // follower in a break-glass window regains `canWrite`, but the API
  // refuses every AD CS operation on a follower.
  let adcsState = $state<AdcsAuthorityState | null>(null);
  let adcsRenewable = $derived(
    adcsRenewalOffered({
      canIssue: $canWriteRole,
      follower: $nodeRole === 'follower',
      state: adcsState,
    }),
  );
  let adcsRenewConfirm: CertificateResponse | null = $state(null);
  let adcsRenewResult: { domain: string; outcome: AdcsRenewOutcome } | null = $state(null);

  async function loadAdcsState() {
    // Renewal is never offered to a Viewer or on a follower, so the
    // read is skipped rather than made for nothing.
    if (!$canWriteRole || $nodeRole === 'follower') return;
    const res = await api.getAdcsAuthority();
    if (res.data) adcsState = res.data;
  }

  // AD CS adoption (Story 13.5). Same `canWriteRole` reason as renewal:
  // adopting and reverting are refused on a follower in every window.
  // Neither issues anything, so the authority's failed state does not
  // gate them.
  const onFollower = $derived(isAdcsFollower($nodeRole, adcsState));
  const adcsOperable = $derived($canWriteRole && !onFollower);
  let adoption = $state<AdcsAdoptionCandidates | null>(null);
  let showAdoption = $state(false);
  let adoptionBanner = $derived(
    adcsAdoptionBanner({ canAdopt: $canWriteRole, follower: onFollower, candidates: adoption }),
  );
  let revertConfirm: CertificateResponse | null = $state(null);

  async function loadAdoptionCandidates() {
    if (!$canWriteRole || $nodeRole === 'follower') return;
    const res = await api.listAdcsAdoptionCandidates();
    if (res.data) adoption = res.data;
  }

  async function revertToManual() {
    const cert = revertConfirm;
    if (!cert) return;
    revertConfirm = null;
    const res = await api.revertAdcsCertificate(cert.id);
    if (res.error) {
      showToast(adcsErrorMessage(res.error), 'error');
    } else {
      showToast(`${cert.domain} is a manual certificate again`, 'success');
    }
    await loadData();
  }

  function revertMessage(cert: CertificateResponse): string {
    return `Revert ${cert.domain} to manual? Lorica stops renewing it from the AD CS authority and keeps the current certificate in service until you replace it. To pause renewal and keep it AD CS managed, turn auto-renew off in Edit instead.`;
  }

  // Self-signed generation state
  let showSelfSigned = $state(false);
  const SS_PREF_KEY = 'lorica_self_signed_pref';
  let selfSignedPref: 'never' | 'always' | 'once' | null = $state(
    (() => {
      const v = localStorage.getItem(SS_PREF_KEY);
      return v === 'never' || v === 'always' || v === 'once' ? v : null;
    })()
  );
  let showSelfSignedPrefPrompt = $state(false);
  let showSelfSignedConfirm = $state(false);

  // ACME provisioning state
  let showAcmeForm = $state(false);
  /** The manual DNS-01 certificate the ACME form renews in place, if any. */
  let acmeRenewing: CertificateResponse | null = $state(null);

  function openAcmeForm() {
    acmeRenewing = null;
    showAcmeForm = true;
  }

  // AD CS issuance state (Story 13.3)
  let showAdcsForm = $state(false);

  function viewIssuedCertificate(cert: CertificateResponse) {
    showAdcsForm = false;
    void openDetail(cert);
  }

  /**
   * `candidates: false` after a renewal: renewing keeps a certificate's
   * source, so it cannot add or remove an adoption candidate, and the
   * listing verifies a signature per stored certificate on the server.
   */
  async function loadData({ candidates = true }: { candidates?: boolean } = {}) {
    loading = true;
    error = '';
    // Any other certificate change can add or remove a candidate, so
    // the candidates are re-read with the list, in parallel with it.
    const adoptionRead = candidates ? loadAdoptionCandidates() : Promise.resolve();
    const [certsRes, routesRes, streamsRes, settingsRes, dnsRes] = await Promise.all([
      api.listCertificates(),
      api.listRoutes(),
      api.listStreams(),
      api.getSettings(),
      api.listDnsProviders(),
    ]);
    if (certsRes.error) {
      error = certsRes.error.message;
    } else if (certsRes.data) {
      certificates = certsRes.data.certificates;
    }
    if (routesRes.data) {
      routes = routesRes.data.routes;
    }
    if (streamsRes.data) {
      streams = streamsRes.data.streams;
    }
    if (settingsRes.data) {
      warningDays = settingsRes.data.cert_warning_days;
      criticalDays = settingsRes.data.cert_critical_days;
    }
    if (dnsRes.data) {
      dnsProviders = dnsRes.data.dns_providers;
    }
    await adoptionRead;
    loading = false;
  }

  onMount(() => {
    void loadData();
    void loadAdcsState();
  });

  function openEditForm(cert: CertificateResponse) {
    editingCert = cert;
    showEditForm = true;
  }

  async function openDetail(cert: CertificateResponse) {
    detailLoading = true;
    showDetail = true;
    detailCert = null;
    const res = await api.getCertificate(cert.id);
    if (res.error) {
      error = res.error.message;
      showDetail = false;
    } else if (res.data) {
      detailCert = res.data;
    }
    detailLoading = false;
  }

  function openDelete(cert: CertificateResponse) {
    deletingCert = cert;
    deleteUsers = certificateUsers(cert.id, routes, streams);
  }

  async function handleDelete() {
    if (!deletingCert) return;
    const res = await api.deleteCertificate(deletingCert.id);
    if (res.error) {
      showToast(res.error.message, 'error');
    } else {
      showToast('Certificate deleted', 'success');
    }
    deletingCert = null;
    deleteUsers = { routes: [], streams: [] };
    await loadData();
  }

  async function handleRenew(cert: CertificateResponse) {
    if (cert.source === 'adcs') {
      adcsRenewConfirm = cert;
      return;
    }
    if (!acmeRenewable(cert)) {
      // The renew endpoint refuses a manual DNS-01 certificate: it is
      // renewed by publishing new TXT records, in the ACME form.
      acmeRenewing = cert;
      showAcmeForm = true;
      return;
    }
    renewingId = cert.id;
    const res = await api.renewCertificate(cert.id);
    if (res.error) {
      showToast(res.error.message, 'error');
    } else {
      showToast(`Certificate for ${cert.domain} renewed successfully`, 'success');
    }
    renewingId = '';
    await loadData({ candidates: false });
  }

  async function renewFromAdcs() {
    const cert = adcsRenewConfirm;
    if (!cert) return;
    adcsRenewConfirm = null;
    adcsRenewResult = null;
    renewingId = cert.id;
    const res = await api.renewCertificate(cert.id);
    renewingId = '';
    adcsRenewResult = { domain: cert.domain, outcome: adcsRenewOutcome(res) };
    // A credential rejection puts the authority in the failed state;
    // re-reading it hides "Renew now" until a SuperAdmin fixes it.
    await Promise.all([loadData({ candidates: false }), loadAdcsState()]);
  }

  function adcsRenewMessage(cert: CertificateResponse): string {
    const template = cert.adcs_template ? `template ${cert.adcs_template}` : 'its recorded template';
    return `Renew ${cert.domain} from the AD CS authority? The authority records a new issuance under ${template}, for the same names and subject, with a new key. Only its administrators can revoke it. The current certificate stays in service until the new one is stored.`;
  }

  // Two-stage download for private keys: the `key` and `bundle` parts
  // include the private key PEM bytes. We surface an explicit confirm
  // modal so one click never silently drops a private key onto the
  // operator's filesystem. `cert` and `chain` bypass the confirm -
  // they carry no secret material.
  let pendingDownload: { cert: CertificateResponse; part: CertificateDownloadPart } | null = $state(null);

  function requestDownload(cert: CertificateResponse, part: CertificateDownloadPart) {
    const refusal = downloadPartRefusal(cert, part);
    if (refusal) {
      showToast(refusal, 'error');
      return;
    }
    if (part === 'key' || part === 'bundle') {
      pendingDownload = { cert, part };
      return;
    }
    void performDownload(cert, part);
  }

  async function confirmPrivateKeyDownload() {
    if (!pendingDownload) return;
    const { cert, part } = pendingDownload;
    pendingDownload = null;
    await performDownload(cert, part);
  }

  async function performDownload(cert: CertificateResponse, part: CertificateDownloadPart) {
    const res = await api.downloadCertificate(cert.id, part);
    if (res.ok) {
      showToast(`Downloaded ${cert.domain} (${part})`, 'success');
    } else {
      showToast(`Download failed: ${res.message}`, 'error');
    }
  }

  function deleteMessage(): string {
    if (!deletingCert) return '';
    const question = `Are you sure you want to delete the certificate for "${deletingCert.domain}"?`;
    // PRD out of scope: Lorica cannot revoke, so a deletion must not
    // read as one.
    const base =
      deletingCert.source === 'adcs'
        ? `${question} Deleting it in Lorica does not revoke it: the AD CS authority still holds it as issued, and only its administrators can revoke it.`
        : question;
    const { routes: usingRoutes, streams: usingStreams } = deleteUsers;
    if (usingRoutes.length === 0 && usingStreams.length === 0) {
      return `${base} No route or stream uses this certificate.`;
    }
    const users = [
      ...usingRoutes.map((r) => `route ${r.hostname}${r.path_prefix}`),
      ...usingStreams.map((s) => `stream ${s.name}`),
    ].join(', ');
    return `${base} It is still used by ${users}. The server refuses to delete a certificate a route or a stream references: detach it there first.`;
  }

  // Self-signed generation. "Never" is a choice remembered in this
  // browser, not a lock: the button asks again rather than doing
  // nothing, which read as a broken button.
  function openSelfSigned() {
    if (selfSignedPref === null || selfSignedPref === 'never') {
      showSelfSignedPrefPrompt = true;
      return;
    }
    if (selfSignedPref === 'once') {
      showSelfSignedConfirm = true;
      return;
    }
    showSelfSigned = true;
  }

  function confirmSelfSigned() {
    showSelfSignedConfirm = false;
    showSelfSigned = true;
  }

  async function handleSelfSignedPref(choice: 'never' | 'always' | 'once') {
    selfSignedPref = choice;
    showSelfSignedPrefPrompt = false;
    localStorage.setItem(SS_PREF_KEY, choice);
    if (choice === 'never') {
      showToast('No self-signed certificate generated. The button asks again next time.', 'warning');
      return;
    }
    showSelfSigned = true;
  }

  async function onSelfSignedReloaded() {
    if (selfSignedPref === 'once') {
      selfSignedPref = null;
    }
    await loadData();
  }

  function onThresholdsSaved(warning: number, critical: number) {
    warningDays = warning;
    criticalDays = critical;
  }
</script>

<div class="certs-page">
  <div class="page-header">
    <h1>Certificates</h1>
    <div class="header-actions">
      {#if $isSuperAdmin}
        <button class="btn btn-secondary" onclick={() => showThresholdConfig = true} title="Configure expiration thresholds">
          <!-- eslint-disable-next-line svelte/no-at-html-tags -->
          {@html gearIcon}
        </button>
      {/if}
      {#if $canWrite}
        <button class="btn btn-secondary" onclick={openSelfSigned}>Self-signed</button>
        <button class="btn btn-acme" onclick={openAcmeForm}>Let's Encrypt</button>
        <button class="btn btn-secondary" onclick={() => showAdcsForm = true}>AD CS</button>
        <button class="btn btn-primary" onclick={() => showUploadForm = true}>+ Upload Certificate</button>
      {/if}
    </div>
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if adoptionBanner?.kind === 'candidates' && !showAdoption}
    <div class="adcs-adoption-banner" role="status" data-testid="adcs-adoption-banner">
      <span>
        {adoptionBanner.count === 1
          ? '1 certificate can be managed by the AD CS authority.'
          : `${adoptionBanner.count} certificates can be managed by the AD CS authority.`}
      </span>
      <button class="btn btn-secondary" onclick={() => (showAdoption = true)}>Review</button>
    </div>
  {:else if adoptionBanner?.kind === 'no_issuing_ca'}
    <div class="adcs-adoption-banner" role="status" data-testid="adcs-adoption-banner">
      <span>{ADCS_NO_ISSUING_CA_HINT}</span>
    </div>
  {/if}

  {#if showAdoption && adoption && adcsOperable}
    <AdcsAdoptionPanel
      candidates={adoption.candidates}
      autoRenewDefault={adcsState?.authority?.auto_renew_default ?? true}
      onReload={loadData}
      onClose={() => (showAdoption = false)}
    />
  {/if}

  {#if adcsRenewResult}
    {@const outcome = adcsRenewResult.outcome}
    {@const domain = adcsRenewResult.domain}
    <div
      class="adcs-renew-result"
      class:ok={outcome.kind === 'renewed'}
      role={outcome.kind === 'renewed' ? 'status' : 'alert'}
      data-testid="adcs-renew-outcome"
    >
      <span>
        {#if outcome.kind === 'renewed'}
          Renewed {domain} from AD CS.
          {#if outcome.certificate}
            Subject as issued by the authority:
            <code>{outcome.certificate.subject || 'not readable'}</code>. Valid until
            {new Date(outcome.certificate.not_after).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' })}.
          {/if}
        {:else if outcome.kind === 'pending'}
          The authority answered that the renewal of {domain} is pending, under request id
          <code>{outcome.requestId}</code>: {outcome.message}
          Nothing was stored and the current certificate stays in service.
        {:else}
          Renewing {domain} from AD CS did not complete: {outcome.message}
        {/if}
      </span>
      <button class="btn-dismiss" aria-label="Dismiss" onclick={() => (adcsRenewResult = null)}>&times;</button>
    </div>
  {/if}

  {#if loading}
    <p class="loading">Loading...</p>
  {:else if certificates.length === 0}
    <div class="empty-state">
      <p>No certificates configured yet.</p>
      <p class="text-muted">You can upload a PEM certificate, generate a self-signed certificate for testing, or provision a free Let's Encrypt certificate.</p>
      {#if $canWrite}
        <button class="btn btn-primary" onclick={() => showUploadForm = true}>Upload your first certificate</button>
      {/if}
    </div>
  {:else}
    <div class="filter-bar">
      <input
        type="text"
        class="search-input"
        bind:value={searchQuery}
        placeholder="Search by domain, SAN, issuer or source..."
        aria-label="Search certificates"
      />
    </div>
    <CertificateList
      certificates={filteredCertificates}
      {routes}
      {streams}
      {warningDays}
      {criticalDays}
      {renewingId}
      {adcsRenewable}
      adcsRevertable={adcsOperable}
      onView={openDetail}
      onEdit={openEditForm}
      onRenew={handleRenew}
      onRevert={(cert) => (revertConfirm = cert)}
      onDelete={openDelete}
      onDownload={requestDownload}
    />
  {/if}
</div>

{#if showUploadForm}
  <CertificateUploadForm onClose={() => showUploadForm = false} onReload={loadData} />
{/if}

{#if showEditForm && editingCert}
  <CertificateEditForm
    {editingCert}
    {dnsProviders}
    onClose={() => { showEditForm = false; editingCert = null; }}
    onReload={loadData}
  />
{/if}

{#if showDetail}
  <CertificateDetail
    {detailCert}
    {detailLoading}
    {routes}
    {streams}
    {warningDays}
    {criticalDays}
    onClose={() => { showDetail = false; detailCert = null; }}
  />
{/if}

{#if deletingCert}
  <ConfirmDialog
    title="Delete Certificate"
    message={deleteMessage()}
    onconfirm={handleDelete}
    oncancel={() => { deletingCert = null; deleteUsers = { routes: [], streams: [] }; }}
  />
{/if}

{#if adcsRenewConfirm}
  <ConfirmDialog
    title="Renew from AD CS"
    message={adcsRenewMessage(adcsRenewConfirm)}
    confirmLabel="Renew now"
    confirmStyle="primary"
    onconfirm={renewFromAdcs}
    oncancel={() => (adcsRenewConfirm = null)}
  />
{/if}

{#if revertConfirm}
  <ConfirmDialog
    title="Revert to manual"
    message={revertMessage(revertConfirm)}
    confirmLabel="Revert to manual"
    confirmStyle="warning"
    onconfirm={revertToManual}
    oncancel={() => (revertConfirm = null)}
  />
{/if}

{#if pendingDownload}
  <ConfirmDialog
    title="Download private key"
    message={pendingDownload.part === 'bundle'
      ? `The bundle for ${pendingDownload.cert.domain} includes the private key in plain text. Store the downloaded file in a secure location (encrypted volume or password manager). The download is also audit-logged server-side.`
      : `The private key for ${pendingDownload.cert.domain} is about to leave Lorica in plain text. Store the downloaded file in a secure location (encrypted volume or password manager). The download is also audit-logged server-side.`}
    confirmLabel="Download"
    confirmStyle="danger"
    onconfirm={confirmPrivateKeyDownload}
    oncancel={() => { pendingDownload = null; }}
  />
{/if}

{#if showSelfSignedPrefPrompt}
  <CertificateSelfSignedPrefPrompt
    onChoice={handleSelfSignedPref}
    onDismiss={() => showSelfSignedPrefPrompt = false}
  />
{/if}

{#if showSelfSignedConfirm}
  <ConfirmDialog
    title="Generate Self-signed Certificate"
    message="Self-signed certificates should only be used for development and testing. Continue?"
    confirmLabel="Continue"
    confirmStyle="primary"
    onconfirm={confirmSelfSigned}
    oncancel={() => showSelfSignedConfirm = false}
  />
{/if}

{#if showSelfSigned}
  <CertificateSelfSignedForm
    onClose={() => showSelfSigned = false}
    onReload={onSelfSignedReloaded}
  />
{/if}

{#if showThresholdConfig}
  <CertificateThresholdsForm
    {warningDays}
    {criticalDays}
    onClose={() => showThresholdConfig = false}
    onSaved={onThresholdsSaved}
  />
{/if}

{#if showAcmeForm}
  <CertificateAcmeForm
    {dnsProviders}
    renewing={acmeRenewing}
    onClose={() => { showAcmeForm = false; acmeRenewing = null; }}
    onReload={loadData}
  />
{/if}

{#if showAdcsForm}
  <CertificateAdcsForm
    onClose={() => showAdcsForm = false}
    onReload={loadData}
    onView={viewIssuedCertificate}
  />
{/if}

<script lang="ts" module>
  const gearIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>';
</script>

<style>
  .certs-page {
    max-width: none;
  }

  .text-muted {
    color: var(--color-text-muted);
  }

  .adcs-adoption-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 0.625rem 0.75rem;
    margin-bottom: 1rem;
    border: 1px solid var(--color-primary);
    border-radius: 0.375rem;
    background: var(--color-primary-subtle);
    color: var(--color-text);
    font-size: 0.875rem;
    line-height: 1.5;
  }

  .adcs-renew-result {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 0.625rem 0.75rem;
    margin-bottom: 1rem;
    border: 1px solid var(--color-red);
    border-radius: 0.375rem;
    color: var(--color-red);
    font-size: 0.875rem;
    line-height: 1.5;
  }

  .adcs-renew-result.ok {
    border-color: var(--color-green);
    color: var(--color-green);
    background: var(--color-green-subtle);
  }

  .adcs-renew-result code {
    word-break: break-all;
  }

  .btn-dismiss {
    background: none;
    border: none;
    color: inherit;
    font-size: 1.125rem;
    line-height: 1;
    padding: 0;
  }

  .btn-acme {
    padding: 0.5rem 1rem;
    border-radius: var(--radius-md);
    font-weight: 500;
    border: 1px solid var(--color-green);
    background: var(--color-green-subtle);
    color: var(--color-green);
    font-size: var(--text-md);
    cursor: pointer;
    transition: background-color var(--transition-fast);
  }
  .btn-acme:hover {
    opacity: 0.85;
  }
</style>
