<script lang="ts">
  import type { CertificateResponse, StreamProtocol } from '../../lib/api';
  import { emptyRule, scalarRows, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import ScalarSection from './ScalarSection.svelte';

  interface Props {
    draft: StreamDraft;
    fields: ReadonlySet<StreamField>;
    protocol: StreamProtocol;
    creating: boolean;
    certificates: CertificateResponse[];
  }

  let { draft = $bindable(), fields, protocol, creating, certificates }: Props = $props();

  function addRule() {
    draft.rules = [...draft.rules, emptyRule()];
  }

  function removeRule(index: number) {
    draft.rules = draft.rules.filter((_, i) => i !== index);
  }

  function toggleCertificate(id: string) {
    draft.certificateIds = draft.certificateIds.includes(id)
      ? draft.certificateIds.filter((c) => c !== id)
      : [...draft.certificateIds, id];
  }
</script>

<div class="tab-content">
  <ScalarSection
    title="TLS mode"
    description="Whether the stream forwards bytes as they come, routes on the ClientHello, or terminates TLS itself."
    accent="green"
    bind:draft
    rows={scalarRows('tls', 'tls_mode', fields, creating)}
    {protocol}
    {creating}
  />

  {#if fields.has('match_rules')}
    <ScalarSection
      title="Rules"
      description="A ClientHello is routed by the server name it carries and the protocols it offers; the backends of each rule are on the Backends tab. No rule matching closes the connection before any byte is forwarded."
      accent="purple"
      bind:draft
      rows={scalarRows('tls', 'rules', fields, creating)}
      {protocol}
      {creating}
    >
      {#each draft.rules as rule, i (i)}
        <section class="rule" aria-label="Rule {rule.name || i + 1}">
          <div class="form-row">
            <div class="form-group">
              <label for="stream-rule-{i}-name">Rule name</label>
              <input id="stream-rule-{i}-name" type="text" bind:value={draft.rules[i].name} />
            </div>
            <div class="form-group">
              <label for="stream-rule-{i}-kind">Matches</label>
              <select id="stream-rule-{i}-kind" bind:value={draft.rules[i].kind}>
                <option value="tls">Server names</option>
                <option value="no_sni">Clients naming no server</option>
              </select>
            </div>
          </div>
          {#if rule.kind === 'tls'}
            <div class="form-group">
              <label for="stream-rule-{i}-names">Server names</label>
              <textarea id="stream-rule-{i}-names" rows="2" placeholder="db.example.com" bind:value={draft.rules[i].server_names}></textarea>
              <span class="hint">One per line, exact or wildcard (*.example.com).</span>
            </div>
          {/if}
          <div class="form-group">
            <label for="stream-rule-{i}-alpn">ALPN</label>
            <textarea id="stream-rule-{i}-alpn" rows="1" placeholder="any offer" bind:value={draft.rules[i].alpn}></textarea>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => removeRule(i)}>Remove rule</button>
        </section>
      {/each}
      <div class="form-group">
        <button type="button" class="btn btn-secondary" onclick={addRule}>+ Add rule</button>
      </div>
    </ScalarSection>
  {/if}

  {#if fields.has('tls_terminate')}
    <section class="subsection">
      <SubsectionHeader
        title="Termination"
        description="The certificates the stream presents to its clients, and the client certificates it asks for."
        accent="blue"
      />
      <div class="subsection-body">
        <div class="form-group">
          <span class="group-label">Certificates</span>
          {#if certificates.length === 0}
            <p class="hint">No certificate is stored yet.</p>
          {/if}
          {#each certificates as cert (cert.id)}
            <label class="checkbox-item">
              <input type="checkbox" checked={draft.certificateIds.includes(cert.id)} onchange={() => toggleCertificate(cert.id)} />
              {cert.domain}
            </label>
          {/each}
          <span class="hint">Every exact server name of a rule must be served by one of them; the server names the rule it cannot serve.</span>
        </div>
        <div class="form-group">
          <label class="checkbox-item">
            <input type="checkbox" bind:checked={draft.clientAuth} />
            Verify client certificates
          </label>
        </div>
        {#if draft.clientAuth}
          <div class="form-group">
            <label for="stream-client-ca">Client CA bundle (PEM)</label>
            <textarea id="stream-client-ca" rows="4" bind:value={draft.clientAuthCaPem}></textarea>
          </div>
          <div class="form-group">
            <label class="checkbox-item">
              <input type="checkbox" bind:checked={draft.clientAuthRequired} />
              Require a client certificate
            </label>
          </div>
          <div class="form-group">
            <label for="stream-client-orgs">Allowed organizations (O=)</label>
            <textarea id="stream-client-orgs" rows="2" placeholder="any" bind:value={draft.clientAuthOrganizations}></textarea>
          </div>
        {/if}
      </div>
    </section>
  {/if}

  {#if fields.has('upstream_tls')}
    <section class="subsection">
      <SubsectionHeader
        title="TLS to the backends"
        description="Whether the stream opens TLS towards its backends, and how it verifies them."
        accent="cyan"
      />
      <div class="subsection-body">
        <div class="form-group">
          <label class="checkbox-item">
            <input type="checkbox" bind:checked={draft.upstreamTls} />
            Open TLS towards the backends
          </label>
        </div>
        {#if draft.upstreamTls}
          <div class="form-group">
            <label for="stream-upstream-sni">Server name sent and verified</label>
            <select id="stream-upstream-sni" bind:value={draft.upstreamServerName}>
              <option value="">Server default</option>
              <option value="backend_address">The backend's host</option>
              {#if fields.has('tls_terminate')}<option value="client">The client's server name</option>{/if}
              <option value="fixed">A fixed name</option>
            </select>
          </div>
          {#if draft.upstreamServerName === 'fixed'}
            <div class="form-group">
              <label for="stream-upstream-name">Fixed name</label>
              <input id="stream-upstream-name" type="text" bind:value={draft.upstreamFixedName} />
            </div>
          {/if}
          <div class="form-group">
            <label for="stream-upstream-ca">CA bundle (PEM)</label>
            <textarea id="stream-upstream-ca" rows="3" placeholder="public roots" bind:value={draft.upstreamCaPem}></textarea>
          </div>
          <div class="form-group">
            <label for="stream-upstream-cert">Client certificate presented</label>
            <select id="stream-upstream-cert" bind:value={draft.upstreamClientCertificateId}>
              <option value="">None</option>
              {#each certificates as cert (cert.id)}
                <option value={cert.id}>{cert.domain}</option>
              {/each}
            </select>
          </div>
          <div class="form-group">
            <label for="stream-upstream-alpn">ALPN offered</label>
            <textarea id="stream-upstream-alpn" rows="1" placeholder="none" bind:value={draft.upstreamAlpn}></textarea>
          </div>
          <div class="form-group">
            <label class="checkbox-item">
              <input type="checkbox" bind:checked={draft.upstreamSkipVerify} />
              Skip backend certificate verification
            </label>
            <span class="hint">Accepts any backend certificate, so anyone on the path to the backend can read and change the traffic.</span>
          </div>
        {/if}
      </div>
    </section>
  {/if}
</div>

<style>
  .rule {
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    padding: var(--space-3) var(--space-4);
    margin-bottom: var(--space-3);
  }
</style>
