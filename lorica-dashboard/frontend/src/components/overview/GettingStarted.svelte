<script lang="ts" module>
  export interface SetupStep {
    key: string;
    label: string;
    summary: string;
    detail: string;
    /** The page where it is done. */
    route: string;
    /** `null` for a page to know about rather than a thing to do. */
    done: boolean | null;
  }
</script>

<script lang="ts">
  import { navigate } from '../../lib/router';
  import Icon from '../Icon.svelte';

  interface Props {
    steps: readonly SetupStep[];
    ondismiss: () => void;
  }

  let { steps, ondismiss }: Props = $props();

  let detailed = $state(false);

  const tasks = $derived(steps.filter((step) => step.done !== null));
  const done = $derived(tasks.filter((step) => step.done).length);
</script>

<section class="guide" aria-label="Getting started">
  <div class="top">
    <h2>Welcome to Lorica: {done} of {tasks.length} steps done</h2>
    <button type="button" class="link" aria-expanded={detailed} onclick={() => (detailed = !detailed)}>
      {detailed ? 'Hide details' : 'Show details'}
    </button>
    <button type="button" class="btn-icon" title="Do not show this again" aria-label="Dismiss guide" onclick={ondismiss}>
      <Icon name="x" size={18} />
    </button>
  </div>
  {#if detailed}
    <p>
      A reverse proxy sits between your users and your application servers. It handles TLS, load balancing, caching, rate
      limiting, and security - so your apps don't have to.
    </p>
    <ol class="detailed">
      {#each steps as step (step.key)}
        <li class={{ done: step.done }}>
          <button type="button" class="go" onclick={() => navigate(step.route)}>{step.label}</button>
          {#if step.done}<span class="check">✓ done</span>{/if}
          <span class="summary">{step.summary}</span>
          <p>{step.detail}</p>
        </li>
      {/each}
    </ol>
  {:else}
    <ol>
      {#each tasks as step (step.key)}
        <li class={{ done: step.done }}>
          {#if step.done}
            <span title={step.summary}><span aria-hidden="true">✓</span><span class="sr-only">Done:</span> {step.label}</span>
          {:else}
            <button type="button" class="go" title={step.summary} onclick={() => navigate(step.route)}>{step.label}</button>
          {/if}
        </li>
      {/each}
    </ol>
  {/if}
</section>

<style>
  .guide {
    margin-top: 12px;
    padding: 12px 16px;
    background: var(--color-primary-subtle);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    font-size: var(--text-md);
  }

  .top {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  h2 {
    flex: 1;
    margin: 0;
    font-size: 0.95rem;
  }

  p {
    margin: var(--space-1) 0 0;
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  ol {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 22px;
    margin: 8px 0 0;
    padding: 0;
    list-style: none;
  }

  ol.detailed {
    flex-direction: column;
    gap: var(--space-3);
  }

  .done,
  .summary,
  .check {
    color: var(--color-text-muted);
  }

  .summary,
  .check {
    margin-left: var(--space-2);
  }

  .check {
    color: var(--color-green-text);
  }

  .go,
  .link {
    border: 0;
    padding: 0;
    background: none;
    color: var(--color-primary-text);
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .go {
    font-weight: 600;
  }

  .go:focus-visible,
  .link:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }
</style>
