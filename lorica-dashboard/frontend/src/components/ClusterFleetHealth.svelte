<script lang="ts">
  import { onMount } from 'svelte';

  import { api } from '../lib/api';
  import type { DriftReport, NodeOutcome, ReplicationStatus } from '../lib/cluster';

  interface Props {
    /** Node names by id, so the report names nodes the way the roster does. */
    names?: Record<string, string>;
  }

  let { names = {} }: Props = $props();

  /** How often the two reports refresh while the page is open. */
  const REFRESH_MS = 10_000;

  let replication = $state<ReplicationStatus | null>(null);
  let drift = $state<DriftReport | null>(null);
  let loadError = $state<string | null>(null);

  async function load() {
    const [rep, dr] = await Promise.all([api.getClusterReplication(), api.getClusterDrift()]);
    // A failed read must not read as "in sync"; say it failed instead.
    loadError = rep.error?.message ?? dr.error?.message ?? null;
    if (rep.data) replication = rep.data;
    if (dr.data) drift = dr.data;
  }

  onMount(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  });

  function nameOf(nodeId: string): string {
    return names[nodeId] ?? nodeId;
  }

  function shortHash(hash: string): string {
    return hash ? hash.slice(0, 12) : '-';
  }

  function age(seconds: number | null): string {
    if (seconds === null) return '-';
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
    return `${Math.floor(seconds / 3600)}h`;
  }

  /** The round's failures, each list with what it means for the node. */
  function failures(last: NonNullable<ReplicationStatus['last']>): { what: string; outcome: NodeOutcome }[] {
    return [
      ...last.rejected.map((outcome) => ({ what: 'refused it', outcome })),
      ...last.commit_failed.map((outcome) => ({ what: 'failed to commit', outcome })),
      ...last.evicted.map((outcome) => ({ what: 'evicted, converges by pull', outcome })),
    ];
  }
</script>

<section class="fleet-health" aria-label="Replication and drift">
  <h2>Replication and drift</h2>
  {#if loadError}
    <p class="error-text">Could not read the fleet's replication state: {loadError}</p>
  {/if}

  {#if replication}
    <p>
      The fleet's configuration is generation <strong>{replication.current_generation}</strong>
      <span class="mono">({shortHash(replication.current_hash)})</span>.
      {#if replication.in_flight !== null}
        <span class="badge badge-orange">replicating {replication.in_flight}</span>
      {/if}
    </p>
    {#if replication.last}
      {@const last = replication.last}
      <p>
        Last round: generation {last.generation},
        {last.committed.length} of {last.targets.length} node{last.targets.length === 1 ? '' : 's'} applied it.
        {#if last.aborted}
          <span class="badge badge-red" title="A node refused the configuration, so no node applied it">aborted</span>
        {/if}
        {#if last.split_fleet}
          <span class="badge badge-orange" title="Some nodes committed and others did not; the next heartbeat reconciles">split</span>
        {/if}
      </p>
      {#if failures(last).length > 0}
        <ul class="outcomes">
          {#each failures(last) as failure (failure.what + failure.outcome.node_id)}
            <li>
              <strong>{nameOf(failure.outcome.node_id)}</strong> {failure.what}:
              <span class="reason">{failure.outcome.reason}</span>
            </li>
          {/each}
        </ul>
      {/if}
      {#if last.skipped_quarantined.length > 0 || last.skipped_break_glass.length > 0}
        <p class="muted">
          Skipped:
          {[
            ...last.skipped_quarantined.map((id) => `${nameOf(id)} (quarantined)`),
            ...last.skipped_break_glass.map((id) => `${nameOf(id)} (break-glass)`),
          ].join(', ')}
        </p>
      {/if}
    {:else if replication.policy_state_reset_by_restart}
      <p class="muted">No round has run since this control plane started.</p>
    {/if}
  {/if}

  {#if drift}
    <p>
      {drift.in_sync} node{drift.in_sync === 1 ? '' : 's'} in sync,
      {drift.drifted.length} drifted.
    </p>
    {#if drift.drifted.length > 0}
      <table class="mini-table">
        <thead>
          <tr><th>Node</th><th>Applied</th><th>Connected</th><th>For</th><th></th></tr>
        </thead>
        <tbody>
          {#each drift.drifted as entry (entry.node_id)}
            <tr>
              <td>{entry.name}</td>
              <td class="mono">{entry.applied_generation} ({shortHash(entry.applied_hash)})</td>
              <td>{entry.connected ? 'yes' : 'no'}</td>
              <td>{age(entry.age_s)}</td>
              <td>
                {#if entry.break_glass}<span class="badge badge-orange">break-glass</span>{/if}
                {#if entry.quarantined}<span class="badge badge-red">quarantined</span>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  {/if}
</section>

<style>
  .fleet-health {
    margin-top: 1.5rem;
    padding: 1rem;
    border: 1px solid var(--color-border);
    border-radius: 0.5rem;
  }
  h2 {
    font-size: 1.05rem;
    margin: 0 0 0.5rem;
  }
  p {
    margin: 0 0 0.5rem;
  }
  .muted {
    color: var(--color-text-muted);
  }
  .error-text {
    color: var(--color-red);
  }
  .outcomes {
    margin: 0 0 0.5rem;
    padding-left: 1.1rem;
  }
  .reason {
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.85rem;
  }
  .mini-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.85rem;
  }
  .mini-table th {
    text-align: left;
    font-weight: 500;
    color: var(--color-text-muted);
  }
  .mini-table td {
    padding: 0.2rem 0.4rem 0.2rem 0;
    border-top: 1px solid var(--color-border);
  }
</style>
