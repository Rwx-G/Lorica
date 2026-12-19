<script lang="ts">
  import { SvelteSet } from 'svelte/reactivity';
  import { api, type BackendResponse } from '../lib/api';
  import {
    parseNginxConfig,
    convertToLoricaRoutes,
    type NginxParseResult,
    type LoricaRouteImport,
  } from '../lib/nginx-parser';
  import {
    importNginxStreams,
    type ExistingConfig,
    type ImportCertificate,
    type NginxStreamImport,
  } from '../lib/nginx-stream-import';
  import { DEFAULT_STREAM_EDIT, editedDraft, excludedStreams, streamsReady, type StreamEdit } from './nginx-wizard/stream-preview';
  import Step1Paste from './nginx-wizard/Step1Paste.svelte';
  import Step2Analysis from './nginx-wizard/Step2Analysis.svelte';
  import Step3Preview from './nginx-wizard/Step3Preview.svelte';
  import Step4Results from './nginx-wizard/Step4Results.svelte';
  import { WIZARD_STEP_LABELS } from './nginx-wizard/maps';
  import type { ApplyResult, BackendCheck, CertEntry, IncludeEntry } from './nginx-wizard/types';
  import { httpImportPlan, importedBackendTls, runImport } from './nginx-wizard/import-pipeline';
  import { isSuperAdmin } from '../lib/auth';
  import './nginx-wizard/wizard.css';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  interface Props {
    open: boolean;
    onclose: () => void;
    onimported: () => void;
  }

  let { open, onclose, onimported }: Props = $props();

  // Wizard state
  let step = $state(1);
  let configText = $state('');
  let parseResult = $state<NginxParseResult | null>(null);
  let importRoutes = $state<LoricaRouteImport[]>([]);
  let existingBackends = $state<BackendResponse[]>([]);
  let backendChecks: BackendCheck[] = $state([]);
  let unresolvedIncludes: IncludeEntry[] = $state([]);
  let certEntries: CertEntry[] = $state([]);
  let previewTab = $state(0);
  let applyResults: ApplyResult[] = $state([]);
  let applying = $state(false);

  // Streams (Story 12.17)
  let streamImport = $state<NginxStreamImport | null>(null);
  let existingConfig = $state<ExistingConfig | null>(null);
  let existingStreamNames = $state<string[]>([]);
  let storedCertificates = $state<ImportCertificate[]>([]);
  let certificateChoices = $state<Record<string, string>>({});
  let streamEdits = $state<Record<string, StreamEdit>>({});
  // The configuration the operator's stream answers were given for: one
  // that parses differently starts them over, a certificate choice does not.
  let analyzedText = $state('');
  let streamDrafts = $derived((streamImport?.streams ?? []).map((d) => editedDraft(d, streamEdits[d.request.name])));
  let streamApplyBlocked = $derived(!streamsReady(streamDrafts, streamEdits));

  // Derived: blocking errors, the unresolved includes the HTTP side reads.
  // One inside stream {} holds back only the streams reading it.
  let hasBlockingErrors = $derived(
    (parseResult?.diagnostics ?? []).some(
      (d) =>
        d.directive === 'include' &&
        d.level === 'error' &&
        !(parseResult?.streamBlocks ?? []).some((b) => d.line >= b.first && d.line <= b.last),
    ),
  );

  // Derived: backend addresses reached over TLS, and those whose
  // certificate goes unchecked
  let backendTlsPreview = $derived(importedBackendTls(importRoutes));
  let tlsSkipVerifyAddressesPreview = $derived(backendTlsPreview.skipVerify);
  let tlsAddressesPreview = $derived(backendTlsPreview.tls);

  function escapeRegex(s: string): string {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function reset() {
    step = 1;
    configText = '';
    parseResult = null;
    importRoutes = [];
    existingBackends = [];
    backendChecks = [];
    unresolvedIncludes = [];
    certEntries = [];
    previewTab = 0;
    applyResults = [];
    applying = false;
    streamImport = null;
    existingConfig = null;
    existingStreamNames = [];
    storedCertificates = [];
    certificateChoices = {};
    streamEdits = {};
    analyzedText = '';
  }

  // A new configuration: the answers given for another one do not carry over.
  function startAnswersOver(text: string) {
    if (text === analyzedText) return;
    analyzedText = text;
    streamEdits = {};
    certificateChoices = {};
  }

  // Run the stream importer on the current parse, with what exists, what
  // the HTTP side of the import creates, and the certificates the
  // operator chose; their other answers are kept apart in streamEdits and
  // survive the new run.
  function importStreams() {
    if (!parseResult) return;
    streamImport = importNginxStreams(parseResult, {
      existingStreamNames,
      certificates: storedCertificates,
      certificateChoices,
      excludedStreams: excludedStreams(streamEdits),
      http: httpImportPlan(importRoutes, backendChecks),
      ...(existingConfig ? { existing: existingConfig } : {}),
    });
  }

  function editStream(name: string, patch: Partial<StreamEdit>) {
    streamEdits = { ...streamEdits, [name]: { ...(streamEdits[name] ?? DEFAULT_STREAM_EDIT), ...patch } };
    // A stream left out, or kept again, changes what the others are judged beside.
    if ('include' in patch) importStreams();
  }

  function chooseCertificate(path: string, certificateId: string) {
    certificateChoices = { ...certificateChoices, [path]: certificateId };
    importStreams();
  }

  function handleClose() {
    reset();
    onclose();
  }

  // Inline-replace include directives with their pasted content.
  function expandIncludes(text: string): string {
    let out = text;
    for (const inc of unresolvedIncludes) {
      if (inc.content.trim()) {
        const pattern = new RegExp(`^\\s*include\\s+${escapeRegex(inc.path)}\\s*;`, 'gm');
        out = out.replace(pattern, inc.content);
      }
    }
    return out;
  }

  // Extract unresolved include diagnostics, deduplicating by path.
  // Optionally preserves previously entered include content (for re-parse).
  function extractUnresolvedIncludes(
    diagnostics: NginxParseResult['diagnostics'],
    previous?: Map<string, string>,
  ): IncludeEntry[] {
    const seen = new SvelteSet<string>();
    return diagnostics
      .filter((d) => d.directive === 'include' && d.level === 'error')
      .filter((d) => {
        const path = d.message
          .replace('Unresolved include: ', '')
          .replace('. Paste file contents to resolve.', '');
        if (seen.has(path)) return false;
        seen.add(path);
        return true;
      })
      .map((d) => {
        const path = d.message
          .replace('Unresolved include: ', '')
          .replace('. Paste file contents to resolve.', '');
        return { line: d.line, path, content: previous?.get(path) ?? '' };
      });
  }

  // Recompute backend checks for all routes (including path rule backends).
  function recomputeBackendChecks() {
    const allAddresses = new SvelteSet<string>();
    for (const route of importRoutes) {
      for (const addr of route.backend_addresses) allAddresses.add(addr);
      for (const rule of route.path_rules ?? []) {
        for (const addr of rule.backend_addresses ?? []) allAddresses.add(addr);
      }
    }

    backendChecks = Array.from(allAddresses).map((addr) => {
      const existing = existingBackends.find((b) => b.address === addr);
      return {
        address: addr,
        exists: !!existing,
        willCreate: !existing,
        existingId: existing?.id,
      };
    });
  }

  // Step 1 -> Step 2: parse and analyze
  async function parseAndAnalyze() {
    const fullText = expandIncludes(configText);
    // The text shown is the text parsed, so each annotation stays on its line.
    configText = fullText;
    startAnswersOver(fullText);
    parseResult = parseNginxConfig(fullText);
    importRoutes = convertToLoricaRoutes(parseResult);

    unresolvedIncludes = extractUnresolvedIncludes(parseResult.diagnostics);

    // Extract TLS certificate paths (deduplicate by hostname; aliases used as SAN)
    const seenCertHosts = new SvelteSet<string>();
    certEntries = [];
    for (const route of importRoutes) {
      if (route._sslCertPath && route._sslKeyPath && !seenCertHosts.has(route.hostname)) {
        seenCertHosts.add(route.hostname);
        certEntries.push({
          hostname: route.hostname,
          aliases: route.hostname_aliases.filter(Boolean),
          certPath: route._sslCertPath,
          keyPath: route._sslKeyPath,
          mode: 'acme',
          certContent: '',
          keyContent: '',
        });
      }
    }

    // Fetch what exists, for the backend coherence check and the streams
    const [res, streamsRes, routesRes, certsRes] = await Promise.all([
      api.listBackends(),
      api.listStreams(),
      api.listRoutes(),
      api.listCertificates(),
    ]);
    if (res.data) {
      existingBackends = res.data.backends;
    }
    existingStreamNames = (streamsRes.data?.streams ?? []).map((s) => s.name);
    storedCertificates = certsRes.data?.certificates ?? [];
    existingConfig = {
      // Unread is not empty: the importer blocks what an unread list would decide.
      backends: res.data ? existingBackends : null,
      streams: streamsRes.data?.streams ?? null,
      routes: routesRes.data?.routes ?? null,
    };
    recomputeBackendChecks();
    importStreams();
    step = 2;
  }

  // Step 2: re-parse with includes
  function reparseWithIncludes() {
    const fullText = expandIncludes(configText);
    startAnswersOver(fullText);
    parseResult = parseNginxConfig(fullText);
    importRoutes = convertToLoricaRoutes(parseResult);

    // Update configText with resolved includes so the resolved config view stays accurate
    configText = fullText;

    const oldContentByPath = new Map(unresolvedIncludes.map((inc) => [inc.path, inc.content]));
    unresolvedIncludes = extractUnresolvedIncludes(parseResult.diagnostics, oldContentByPath);
    recomputeBackendChecks();
    importStreams();
  }

  function goToPreview() {
    previewTab = 0;
    step = 3;
  }

  // Step 3 -> Step 4: apply
  async function applyImport() {
    applying = true;
    applyResults = await runImport(
      importRoutes,
      backendChecks,
      certEntries,
      { canCreatePresets: $isSuperAdmin },
      {
        streams: streamDrafts.filter((d) => (streamEdits[d.request.name] ?? DEFAULT_STREAM_EDIT).include),
        backends: streamImport?.backends ?? [],
      },
    );
    applying = false;
    step = 4;
  }

  function handleFinish() {
    const anySuccess = applyResults.some((r) => r.success);
    if (anySuccess) {
      onimported();
    }
    handleClose();
  }
</script>

{#if open}
  <!-- Neither Escape nor the backdrop closes it: one stray press would
       throw away the pasted configuration and every choice made since. -->
  <Modal
    title="Import from Nginx"
    size="full"
    layout="sectioned"
    closeLabel="Close"
    closeOnEscape={false}
    closeOnBackdrop={false}
    onrequestclose={handleClose}
  >
    <!-- Stepper -->
    <div class="stepper">
      {#each WIZARD_STEP_LABELS as label, i (i)}
        {@const stepNum = i + 1}
        <div class="stepper-item" class:active={step === stepNum} class:completed={step > stepNum}>
          <div class="stepper-circle">
            {#if step > stepNum}
              <Icon name="check" size={14} strokeWidth={3} />
            {:else}
              {stepNum}
            {/if}
          </div>
          <span class="stepper-label">{label}</span>
        </div>
        {#if i < WIZARD_STEP_LABELS.length - 1}
          <div class="stepper-line" class:completed={step > stepNum}></div>
        {/if}
      {/each}
    </div>

    <!-- Step content -->
    <div class="wizard-body">
      {#if step === 1}
        <Step1Paste bind:configText onCancel={handleClose} onParse={parseAndAnalyze} />
      {:else if step === 2}
        <Step2Analysis
          {configText}
          {parseResult}
          {importRoutes}
          {streamImport}
          bind:unresolvedIncludes
          bind:certEntries
          bind:backendChecks
          {tlsSkipVerifyAddressesPreview}
          {tlsAddressesPreview}
          {hasBlockingErrors}
          onReparse={reparseWithIncludes}
          onBackendPlanChange={importStreams}
          onBack={() => { step = 1; }}
          onContinue={goToPreview}
        />
      {:else if step === 3}
        <Step3Preview
          {importRoutes}
          {streamDrafts}
          streamBackends={streamImport?.backends ?? []}
          {streamEdits}
          certificates={storedCertificates}
          attachmentsChecked={streamImport?.attachmentsChecked ?? true}
          applyBlocked={streamApplyBlocked}
          onEditStream={editStream}
          onChooseCertificate={chooseCertificate}
          bind:previewTab
          {applying}
          onBack={() => { step = 2; }}
          onApply={applyImport}
        />
      {:else if step === 4}
        <Step4Results
          {applyResults}
          {certEntries}
          {importRoutes}
          {backendChecks}
          {tlsSkipVerifyAddressesPreview}
          onFinish={handleFinish}
        />
      {/if}
    </div>
  </Modal>
{/if}
