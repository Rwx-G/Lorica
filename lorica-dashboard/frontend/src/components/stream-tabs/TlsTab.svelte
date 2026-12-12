<script lang="ts">
  import type { CertificateResponse, StreamMatcherKind, StreamProtocol } from '../../lib/api';
  import {
    MATCHER_KIND_LABELS,
    emptyRule,
    matcherKindsOf,
    scalarRows,
    shapeOf,
    silentClientConflict,
    type StreamDraft,
    type StreamField,
  } from '../../lib/stream-form';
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

  const tlsMode = $derived(shapeOf(draft).tlsMode);
  const conflict = $derived(silentClientConflict(draft.rules));

  /**
   * The kinds a rule's select offers: the ones the mode takes, and the
   * rule's own when the mode does not take it, so a rule kept across a
   * mode switch still reads as what it is until the server refuses it.
   */
  function kindChoices(current: StreamMatcherKind): readonly StreamMatcherKind[] {
    const kinds = matcherKindsOf(tlsMode);
    return kinds.includes(current) ? kinds : [...kinds, current];
  }

  const RULES_DESCRIPTION = {
    tls: 'A ClientHello is routed by the server name it carries and the protocols it offers; the backends of each rule are on the Backends tab. No rule matching closes the connection before any byte is forwarded.',
    detect:
      "The client's first bytes tell its protocol: a ClientHello is routed by its server name and the protocols it offers, any other protocol by the one rule of its kind, a client that sends nothing by the silent-client rule. Bytes no rule recognises close the connection, never reaching a default backend; the bytes read are forwarded unchanged. The backends of each rule are on the Backends tab.",
  };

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
    description="Whether the stream forwards bytes as they come, routes on the ClientHello, terminates TLS itself, or tells the protocol from the client's first bytes."
    accent="green"
    bind:draft
    rows={scalarRows('tls', 'tls_mode', fields, creating)}
    {protocol}
    {creating}
  />

  {#if fields.has('match_rules')}
    <ScalarSection
      title="Rules"
      description={tlsMode === 'detect' ? RULES_DESCRIPTION.detect : RULES_DESCRIPTION.tls}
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
                {#each kindChoices(rule.kind) as kind (kind)}
                  <option value={kind}>{MATCHER_KIND_LABELS[kind]}</option>
                {/each}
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
          {#if rule.kind === 'tls' || rule.kind === 'no_sni'}
            <div class="form-group">
              <label for="stream-rule-{i}-alpn">ALPN</label>
              <textarea id="stream-rule-{i}-alpn" rows="1" placeholder="any offer" bind:value={draft.rules[i].alpn}></textarea>
            </div>
          {/if}
          {#if rule.kind === 'silent_client'}
            <div class="form-group">
              <label for="stream-rule-{i}-after">Silent for (ms)</label>
              <input id="stream-rule-{i}-after" type="number" placeholder="server default" bind:value={draft.rules[i].after_ms} />
              <span class="hint">
                The rule matches a client that has sent no byte for this long, below the read deadline; it is served by exactly one backend, a primary.
              </span>
            </div>
          {/if}
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => removeRule(i)}>Remove rule</button>
        </section>
      {/each}
      {#if conflict}
        <p class="hint rule-conflict" role="note">{conflict}</p>
      {/if}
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
  .rule-conflict {
    color: var(--color-orange-text);
  }

  .rule {
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    padding: var(--space-3) var(--space-4);
    margin-bottom: var(--space-3);
  }
</style>
