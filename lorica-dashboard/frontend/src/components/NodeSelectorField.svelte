<script lang="ts" module>
  import { isClustered, type ClusterStatus } from '../lib/cluster';

  /**
   * The selector only means something in a fleet. It stays visible on an
   * item that carries one, so a selector is never held unseen.
   */
  export function nodeSelectorShown(value: string, status: ClusterStatus | null): boolean {
    return isClustered(status) || value.trim() !== '';
  }
</script>

<script lang="ts">
  import { api } from '../lib/api';
  import { canReadFleet } from '../lib/auth';
  import { clusterStatus } from '../lib/cluster';
  import FieldHelpButton from './FieldHelpButton.svelte';

  /**
   * The nodes a route or a stream is sent to: node names, comma-separated,
   * with the enrolled nodes offered as one-click entries. Shown only in a
   * fleet, or on an item that carries a selector.
   */
  interface Props {
    /** The input's id, for its label and a jump to the field. */
    id: string;
    /** Node names, comma-separated; empty for every node. */
    value: string;
    /** What the selector does to the edited item, under the field. */
    hint: string;
    /** A check run as the operator types; none leaves it to the server. */
    validate?: (text: string) => string | null;
    /** The value differs from the default: the field is marked. */
    modified?: boolean;
    onhelp?: () => void;
  }

  let { id, value = $bindable(), hint, validate, modified = false, onhelp }: Props = $props();

  let error = $state<string | null>(null);

  const shown = $derived(nodeSelectorShown(value, $clusterStatus));

  // The enrolled nodes, offered where this session can read the roster
  // (a control plane, Operator or above).
  let enrolledNodes = $state<string[]>([]);
  let nodesLoaded = false;
  $effect(() => {
    if (nodesLoaded || !$canReadFleet) return;
    nodesLoaded = true;
    void (async () => {
      const res = await api.listClusterNodes();
      if (!res.data) {
        nodesLoaded = false;
        return;
      }
      enrolledNodes = res.data.filter((n) => n.status !== 'revoked').map((n) => n.name);
    })();
  });

  const selected = $derived(value.split(/[,\n]/).map((n) => n.trim()).filter((n) => n !== ''));

  function toggle(name: string) {
    value = (selected.includes(name) ? selected.filter((n) => n !== name) : [...selected, name]).join(', ');
    check();
  }

  function check() {
    error = validate ? validate(value) : null;
  }
</script>

{#if shown}
  <div class="form-group" class:modified>
    <label for={id}>
      Nodes
      {#if onhelp}<FieldHelpButton fieldLabel="Nodes" {onhelp} />{/if}
    </label>
    <input {id} type="text" bind:value placeholder="Every node" onblur={check} oninput={check} />
    {#if error}<span class="field-error" role="alert">{error}</span>{/if}
    {#if enrolledNodes.length > 0}
      <div class="node-choices" role="group" aria-label="Enrolled nodes">
        {#each enrolledNodes as name (name)}
          <button
            type="button"
            class="node-choice"
            class:selected={selected.includes(name)}
            aria-pressed={selected.includes(name)}
            onclick={() => toggle(name)}
          >{name}</button>
        {/each}
      </div>
    {/if}
    <span class="hint">{hint}</span>
  </div>
{/if}

<style>
  .node-choices { display: flex; flex-wrap: wrap; gap: 0.375rem; margin: 0.375rem 0; }
  .node-choice {
    padding: 0.125rem 0.625rem;
    border: 1px solid var(--color-border);
    border-radius: 9999px;
    background: var(--color-bg);
    color: var(--color-text-muted);
    font-size: 0.75rem;
    cursor: pointer;
  }
  .node-choice.selected {
    border-color: var(--color-primary);
    background: var(--color-primary-subtle);
    color: var(--color-primary);
  }
</style>
