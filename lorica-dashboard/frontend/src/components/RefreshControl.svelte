<script lang="ts">
  import Icon from './Icon.svelte';

  interface Props {
    /** When the figures on screen were read; `null` before the first read. */
    lastRefresh: Date | null;
    /** The automatic refresh period. Absent on a page read on demand only. */
    everyMs?: number;
    /** Whether the automatic refresh runs. Bind it to let the operator pause it. */
    auto?: boolean;
    /** Show the pause toggle. */
    pausable?: boolean;
    /** Replaces the period in the toggle while rows are pushed rather than polled. */
    liveLabel?: string | null;
    /** Reads the page again now. Absent where the view refreshes itself only. */
    onrefresh?: () => void;
  }

  let {
    lastRefresh,
    everyMs,
    auto = $bindable(true),
    pausable = false,
    liveLabel = null,
    onrefresh,
  }: Props = $props();

  const period = $derived(everyMs === undefined ? null : `${everyMs / 1000}s`);
  const running = $derived(period !== null && auto);
</script>

<div class="refresh-control">
  {#if lastRefresh}
    <span class="refresh-status" title={running ? `Refreshed every ${period}` : 'Refreshed on demand'}>
      <span class="refresh-dot" class:running></span>
      Last update: {lastRefresh.toLocaleTimeString()}
    </span>
  {/if}
  {#if pausable}
    <label class="refresh-auto">
      <input type="checkbox" bind:checked={auto} />
      <span>{liveLabel ?? (period ? `Auto-refresh (${period})` : 'Auto-refresh')}</span>
    </label>
  {/if}
  {#if onrefresh}
    <button type="button" class="btn-icon" title="Refresh now" aria-label="Refresh" onclick={onrefresh}>
      <Icon name="rotate-cw" />
    </button>
  {/if}
</div>

<style>
  .refresh-control {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .refresh-status,
  .refresh-auto {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    white-space: nowrap;
  }

  .refresh-auto {
    cursor: pointer;
  }

  .refresh-auto input {
    accent-color: var(--color-primary);
  }

  .refresh-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--color-text-muted);
  }

  .refresh-dot.running {
    background: var(--color-green);
    animation: refresh-pulse 2s ease-in-out infinite;
  }

  @keyframes refresh-pulse {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.4;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .refresh-dot.running {
      animation: none;
    }
  }
</style>
