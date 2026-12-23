<script lang="ts">
  import { tick } from 'svelte';
  import type { TrafficInterval, TrafficNode } from '../../lib/api';
  import {
    isRecorded,
    METRICS,
    settledUntil,
    silentNodes,
    type MetricId,
    type TrafficView,
  } from '../../lib/traffic-figures';
  import { intervalText, isLive, zoomPeriod } from '../../lib/traffic-periods';
  import ChartCard from './ChartCard.svelte';

  export interface LogLink {
    label: string;
    href: string;
  }

  interface Props {
    view: TrafficView;
    targetPct: number;
    stale: boolean;
    /** Another reading is on its way: the figures shown are not the ones asked for. */
    loading: boolean;
    routeName: (id: string) => string;
    nodeName: (node: TrafficNode) => string;
    /** More on a part of a legend, by its name. */
    notes: Readonly<Record<string, string>>;
    onroute: (id: string) => void;
    onzoom: (interval: TrafficInterval) => void;
    /** Where the requests of an interval can be read, one link per log. */
    logLinks: (metric: MetricId, interval: TrafficInterval) => LogLink[];
    /** Whether the logs still go back to an interval. */
    logsKept: (interval: TrafficInterval) => Promise<boolean>;
  }

  let {
    view,
    targetPct,
    stale,
    loading,
    routeName,
    nodeName,
    notes,
    onroute,
    onzoom,
    logLinks,
    logsKept,
  }: Props = $props();

  interface Reading {
    metric: MetricId;
    /** The interval, by its start: a refresh moves the bars. */
    start: number;
    x: number;
    y: number;
    pinned: boolean;
  }

  let root: HTMLElement | undefined = $state();
  let tip: HTMLElement | undefined = $state();
  let reading = $state<Reading | null>(null);
  let place = $state({ left: 0, top: 0 });
  let kept = $state(true);
  let spoken = $state('');
  let opener: Element | null = null;

  const metrics = Object.values(METRICS);
  const index = $derived(reading ? view.history.intervals.findIndex((interval) => interval.start === reading?.start) : -1);
  const current = $derived(index < 0 ? null : view.history.intervals[index]);

  const silent = $derived.by(() => {
    const nodes = view.node === '' ? silentNodes(view.history) : [];
    if (nodes.length === 0) return null;
    return {
      at: Math.min(...nodes.map((node) => node.recorded_until ?? 0)) * 1000,
      label: nodes.length === 1 ? `${nodeName(nodes[0])} stops reporting` : `${nodes.length} nodes stop reporting`,
    };
  });

  /** What the tooltip says of an interval, line by line. */
  function linesOf(id: MetricId, index: number): { mark: string | null; value: string; name: string }[] {
    const metric = METRICS[id];
    const interval = view.history.intervals[index];
    const earlier = view.earlier?.intervals[index];
    const lines: { mark: string | null; value: string; name: string }[] = [];
    if (interval.start * 1000 >= view.now) {
      lines.push({ mark: null, value: '', name: 'Not reached yet' });
    } else if (!isRecorded(interval)) {
      const node = view.history.nodes.find((n) => n.node_id === view.node);
      const stopped = node?.recorded_until != null && interval.end > node.recorded_until;
      lines.push({
        mark: null,
        value: '',
        name: interval.start >= settledUntil(view) ? 'Not reported yet' : stopped ? `${nodeName(node)} has not reported` : 'Not recorded',
      });
    } else if (metric.lines) {
      if (!interval.latency) lines.push({ mark: null, value: '', name: 'No request was timed' });
      else for (const line of [...metric.lines].reverse()) lines.push({ mark: line.color, value: line.text(line.value(interval)), name: line.name });
    } else {
      const amount = metric.amount(interval) ?? 0;
      lines.push({ mark: metric.color, value: metric.text(amount), name: metric.title.toLowerCase() });
      if (amount > 0) {
        for (const column of metric.columns) {
          const value = column.value(interval);
          if (value > 0) lines.push({ mark: null, value: column.text(value), name: column.name });
        }
      }
    }
    const was = earlier && isRecorded(earlier) ? metric.amount(earlier) : null;
    if (was !== null) lines.push({ mark: '--chart-previous', value: metric.text(was), name: `${metric.lines ? 'p95, ' : ''}${view.period.legend}` });
    return lines;
  }

  function whenOf(interval: TrafficInterval): string {
    const inProgress = isLive(view.period, view.now) && interval.start * 1000 < view.now && interval.end * 1000 > view.now;
    return `${intervalText(view.period, interval.start * 1000, interval.end * 1000, view.now)}${inProgress ? ', in progress' : ''}`;
  }

  async function read(metric: MetricId, index: number, x: number, y: number, how: 'point' | 'click' | 'key' | 'enter') {
    if (reading?.pinned && how === 'point') return;
    const pinned = how === 'click' || how === 'enter';
    if (pinned) {
      opener = document.activeElement;
      kept = true;
    }
    const interval = view.history.intervals[index];
    reading = { metric, start: interval.start, x, y, pinned };
    if (how === 'key') {
      const lines = linesOf(metric, index).map((line) => `${line.value} ${line.name}`.trim());
      spoken = `${whenOf(interval)}: ${lines.join(', ')}`;
    }
    if (!pinned) return;
    await tick();
    if (how === 'enter') tip?.querySelector<HTMLElement>('a, button')?.focus();
    if (metric !== 'blocked' && isRecorded(interval) && logLinks(metric, interval).length > 0) {
      const answer = await logsKept(interval);
      if (reading?.pinned && reading.start === interval.start) kept = answer;
    }
  }

  function leave() {
    if (!reading?.pinned) reading = null;
  }

  function close(event?: KeyboardEvent) {
    const wasPinned = reading?.pinned;
    reading = null;
    if (event && wasPinned && opener instanceof SVGElement) opener.focus();
  }

  /** What is charted, apart from the time passing. */
  const charted = $derived(JSON.stringify([view.period.step, view.period.versus, view.route, view.node]));

  // An interval read belongs to what was charted then: a refresh of the
  // same leaves it open, until it runs off the start of the charts.
  $effect(() => {
    void charted;
    reading = null;
  });
  $effect(() => {
    if (index < 0) reading = null;
  });

  // Beside the pointer, on the side that has room, inside this section and the window.
  $effect(() => {
    if (!reading || !tip || !root) return;
    void kept;
    const box = root.getBoundingClientRect();
    const { width, height } = tip.getBoundingClientRect();
    const right = reading.x + 16;
    const left = right + width > Math.min(window.innerWidth, box.right + 16) ? reading.x - width - 16 : right;
    place = {
      left: Math.max(0, left - box.left),
      top: Math.max(8, Math.min(window.innerHeight - height - 8, reading.y - 20)) - box.top,
    };
  });

  function closeOutside(event: MouseEvent) {
    if (!reading?.pinned || !(event.target instanceof Element)) return;
    // A click on a chart moves the reading there by itself.
    if (tip?.contains(event.target) || (root?.contains(event.target) && event.target.closest('svg'))) return;
    close();
  }
</script>

<svelte:window onclick={closeOutside} onkeydown={(e) => { if (e.key === 'Escape' && reading) close(e); }} />

<section class="charts" class:loading-next={loading} aria-label="Traffic over time" aria-busy={loading} bind:this={root}>
  {#each metrics as metric (metric.id)}
    <ChartCard
      {metric}
      {view}
      {targetPct}
      {stale}
      {silent}
      {routeName}
      {nodeName}
      {notes}
      {onroute}
      cursor={index < 0 ? null : index}
      onread={(index, x, y, how) => void read(metric.id, index, x, y, how)}
      onleave={leave}
    />
  {/each}

  {#if reading && current}
    {@const links = logLinks(reading.metric, current)}
    {@const canZoom = zoomPeriod(view.period, current.start * 1000, current.end * 1000, view.now) !== null}
    <div
      class="tip"
      class:pinned={reading.pinned}
      role={reading.pinned ? 'dialog' : undefined}
      aria-label={reading.pinned ? 'Interval' : undefined}
      style:left="{place.left}px"
      style:top="{place.top}px"
      bind:this={tip}
    >
      <div class="when">{whenOf(current)}</div>
      {#each linesOf(reading.metric, index) as line, i (i)}
        <div class="row">
          <i style:background={line.mark ? `var(${line.mark})` : undefined}></i>
          {#if line.value}<b>{line.value}</b>{/if}
          <span>{line.name}</span>
        </div>
      {/each}
      {#if isRecorded(current)}
        {#if reading.pinned && (canZoom || links.length > 0 || reading.metric === 'blocked')}
          <div class="actions">
            {#if canZoom}
              <button type="button" class="btn btn-secondary btn-sm" onclick={() => onzoom(current)}>Zoom in here</button>
            {/if}
            {#if reading.metric === 'blocked'}
              <a class="btn btn-secondary btn-sm" href="#/security">Open Security</a>
            {:else if kept}
              {#each links as link (link.href)}
                <a class="btn btn-secondary btn-sm" href={link.href}>{link.label}</a>
              {/each}
            {:else}
              <span>Logs are no longer kept for this time</span>
            {/if}
          </div>
        {:else if !reading.pinned}
          {@const actions = [canZoom ? 'zoom' : '', reading.metric === 'blocked' ? 'Security' : links.length > 0 ? 'logs' : ''].filter((a) => a !== '')}
          {#if actions.length > 0}<div class="hint">Click for {actions.join(' and ')}</div>{/if}
        {/if}
      {/if}
    </div>
  {/if}
  <p class="sr-only" aria-live="polite">{spoken}</p>
</section>

<style>
  .charts {
    position: relative;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    transition: opacity var(--transition-fast);
  }

  .loading-next {
    opacity: 0.55;
  }

  .tip {
    position: absolute;
    z-index: 20;
    min-width: 165px;
    max-width: 330px;
    padding: 8px 11px;
    background: var(--color-bg-elevated);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    font-size: var(--text-base);
    pointer-events: none;
  }

  .tip.pinned {
    border-color: var(--color-primary);
    pointer-events: auto;
  }

  .when {
    margin-bottom: 4px;
    color: var(--color-text-muted);
  }

  .row {
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .row i {
    flex: none;
    width: 14px;
    height: 3px;
    border-radius: 1px;
  }

  .row b {
    font-weight: 650;
    color: var(--color-text-heading);
  }

  .row span {
    color: var(--color-text-muted);
  }

  .hint,
  .actions {
    margin-top: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--color-border);
    color: var(--color-text-muted);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  @container overview (max-width: 700px) {
    .charts {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
