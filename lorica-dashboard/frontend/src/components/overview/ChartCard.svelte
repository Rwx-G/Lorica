<script lang="ts">
  import type { TrafficInterval, TrafficNode } from '../../lib/api';
  import { gapsOf } from '../../lib/traffic-chart';
  import {
    compare,
    deltaOf,
    headlineOf,
    isRecorded,
    shownColumns,
    latencyText,
    mainErrorRoute,
    middleText,
    peakOf,
    peakTimeText,
    percentText,
    shareText,
    pulseOf,
    settledUntil,
    shortText,
    type Metric,
    type TrafficView,
  } from '../../lib/traffic-figures';
  import { intervalText, isLive, perStep, periodEnd } from '../../lib/traffic-periods';
  import TrafficChart from './TrafficChart.svelte';

  interface Props {
    metric: Metric;
    view: TrafficView;
    /** The SLA target the last minutes are read against, in percent. */
    targetPct: number;
    /** The last minutes are no longer the last ones. */
    stale: boolean;
    cursor: number | null;
    silent: { at: number; label: string } | null;
    routeName: (id: string) => string;
    nodeName: (node: TrafficNode) => string;
    /** More on a part of the legend, by its name. */
    notes: Readonly<Record<string, string>>;
    onroute: (id: string) => void;
    onread: (index: number, x: number, y: number, how: 'point' | 'click' | 'key' | 'enter') => void;
    onleave: () => void;
  }

  let {
    metric,
    view,
    targetPct,
    stale,
    cursor,
    silent,
    routeName,
    nodeName,
    notes,
    onroute,
    onread,
    onleave,
  }: Props = $props();

  let asTable = $state(false);

  const live = $derived(isLive(view.period, view.now));
  const headline = $derived(headlineOf(metric, view.history));
  const delta = $derived(
    view.earlier
      ? deltaOf(
          metric,
          compare(view.history, view.earlier, {
            node: view.node,
            untilS: Math.min(view.now, periodEnd(view.period)) / 1000,
            earlierUntilS: view.earlierUntilS,
            nameOf: nodeName,
          }),
          view.period.versus,
        )
      : null,
  );
  const pulse = $derived(live && !stale ? pulseOf(metric, view.history, targetPct) : null);
  const peak = $derived(peakOf(metric, view.history.intervals));
  const mainRoute = $derived(metric.id === 'errors' && view.route === '' ? mainErrorRoute(view.history) : null);
  const total = $derived(view.history.total);
  /** A gap too narrow to carry its own words is explained in the legend. */
  const unexplainedGap = $derived(gapsOf(view.history.intervals, settledUntil(view)).length > 0);
  const compared = $derived(view.earlier?.intervals.some(isRecorded) ?? false);

  const rows = $derived(
    view.history.intervals
      .map((interval, index) => ({ interval, earlier: view.earlier?.intervals[index] ?? null }))
      .filter(({ interval }) => interval.start * 1000 < view.now)
      .reverse(),
  );
  const when = (interval: TrafficInterval) => intervalText(view.period, interval.start * 1000, interval.end * 1000, view.now);

  function amountText(interval: TrafficInterval | null): string {
    const amount = interval && isRecorded(interval) ? metric.amount(interval) : null;
    return amount === null ? '-' : metric.text(amount);
  }
</script>

<article class="panel" aria-label={metric.title}>
  <div class="top">
    <h2>{metric.title}{#if !metric.lines} <small>{perStep(view.period.step)}</small>{/if}</h2>
    <button type="button" class="link" aria-pressed={asTable} onclick={() => (asTable = !asTable)}>
      {asTable ? 'Show chart' : 'Show table'}
    </button>
  </div>
  <div class="big">
    <span class="value">{headline.value}</span>
    <span class="unit">{headline.unit}</span>
    {#if delta?.text}
      <span class="delta">
        {#if delta.direction}<span aria-hidden="true">{delta.direction === 'up' ? '▲' : '▼'}</span>{/if}
        {delta.text}
      </span>
    {/if}
  </div>
  <div class="pulse">
    {#if pulse}
      <span class:bad={pulse.remark === 'high'} class:low={pulse.remark === 'well below yesterday'}>
        <span class="mark" aria-hidden="true"></span>Last 5 min <b>{pulse.text}</b>{pulse.remark ? `, ${pulse.remark}` : ''}
      </span>
    {/if}
    {#if peak}
      <span>Peak <b>{peak.text}</b> {peakTimeText(view.period, peak.interval)}</span>
    {/if}
  </div>

  {#if asTable}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div class="scroll" tabindex="0" role="region" aria-label="{metric.title}, as a table">
      <table>
        <thead>
          <tr>
            <th>Interval</th>
            {#if !metric.lines}<th>{metric.title}</th>{/if}
            {#each metric.columns as column (column.name)}<th>{column.name}</th>{/each}
            {#if view.earlier}<th>Compared</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each rows as { interval, earlier } (interval.start)}
            <tr>
              <td>{when(interval)}</td>
              {#if isRecorded(interval)}
                {#if !metric.lines}<td>{amountText(interval)}</td>{/if}
                {#each metric.columns as column (column.name)}
                  <td>{metric.lines && !interval.latency ? '-' : column.text(column.value(interval))}</td>
                {/each}
              {:else}
                <td colspan={metric.columns.length + (metric.lines ? 0 : 1)}>
                  {interval.start < settledUntil(view) ? 'Not recorded' : 'Not reported yet'}
                </td>
              {/if}
              {#if view.earlier}<td>{amountText(earlier)}</td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <TrafficChart {metric} {view} {cursor} {silent} {onread} {onleave} />
  {/if}

  <div class="foot">
    {#if metric.id === 'requests'}
      {#each metric.columns as column (column.name)}
        {@const value = column.value(total)}
        <span>{column.name} <b>{shortText(value)}</b> {shareText(total.requests > 0 ? value / total.requests : 0)}</span>
      {/each}
    {:else if metric.lines}
      {#if total.latency}
        {#each metric.lines as line (line.name)}
          <span><i style:background="var({line.color})"></i>{line.name} <b>{line.text(line.value(total))}</b></span>
        {/each}
        <span>average <b>{latencyText(total.latency.average_ms)}</b></span>
      {/if}
    {:else}
      {#if mainRoute}
        {@const name = routeName(mainRoute.routeId)}
        <span>
          Mostly <button type="button" class="pick" title="Show only {name}" onclick={() => onroute(mainRoute.routeId)}>{middleText(name)}</button>
          {percentText(mainRoute.share, 0)}
        </span>
      {/if}
      {#each shownColumns(metric, total) as column (column.name)}
        <span title={notes[column.name]}>{column.name} <b>{column.text}</b></span>
      {/each}
    {/if}
    {#if compared}
      <span><i class="previous"></i>{metric.lines ? 'p95, ' : ''}{view.period.legend}</span>
    {/if}
    {#if unexplainedGap && !asTable}
      <span><i class="gap"></i>not recorded</span>
    {/if}
  </div>
</article>

<style>
  .panel {
    min-width: 0;
    padding: 14px 16px 12px;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-sm);
  }

  .top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
  }

  h2 {
    margin: 0;
    font-size: var(--text-md);
  }

  h2 small {
    margin-left: 7px;
    font-size: var(--text-base);
    font-weight: 400;
    color: var(--color-text-muted);
  }

  .link {
    flex: none;
    border: 0;
    padding: 2px 4px;
    border-radius: var(--radius-sm);
    background: none;
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .link:hover {
    background: var(--color-bg-hover);
    color: var(--color-primary-text);
  }

  .link:focus-visible,
  .pick:focus-visible,
  .scroll:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  .big {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 10px;
    margin-top: 2px;
  }

  .value {
    font-size: 1.875rem;
    line-height: 1.2;
    font-weight: 650;
    letter-spacing: -0.02em;
    color: var(--color-text-heading);
  }

  .unit {
    font-size: var(--text-md);
    color: var(--color-text-muted);
  }

  .delta {
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .pulse {
    display: flex;
    flex-wrap: wrap;
    gap: 1px 14px;
    min-height: 18px;
    margin-top: 3px;
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .pulse b,
  .foot b {
    font-weight: 600;
    color: var(--color-text);
  }

  .mark {
    display: inline-block;
    width: 8px;
    height: 8px;
    margin-right: 6px;
    border-radius: 50%;
    background: var(--color-green);
  }

  .bad,
  .bad b {
    font-weight: 600;
    color: var(--color-red-text);
  }

  .bad .mark {
    border-radius: 0;
    background: var(--color-red);
    transform: rotate(45deg);
  }

  .low,
  .low b {
    font-weight: 600;
    color: var(--color-orange-text);
  }

  .low .mark {
    border-radius: 2px;
    background: var(--color-orange);
  }

  .foot {
    display: flex;
    flex-wrap: wrap;
    gap: 3px 18px;
    min-height: 27px;
    margin-top: var(--space-2);
    padding-top: var(--space-2);
    border-top: 1px solid var(--color-border);
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .foot i {
    display: inline-block;
    width: 14px;
    height: 3px;
    margin-right: 5px;
    border-radius: 1px;
    vertical-align: middle;
  }

  .foot .previous {
    background: var(--chart-previous);
  }

  .foot .gap {
    height: 10px;
    background: var(--chart-gap);
    outline: 1px solid var(--color-border);
  }

  .pick {
    border: 0;
    padding: 0;
    background: none;
    font-size: inherit;
    font-weight: 600;
    color: var(--color-primary-text);
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .scroll {
    height: 178px;
    margin-top: var(--space-2);
    overflow: auto;
  }

  th,
  td {
    padding: 5px 8px;
    border-bottom: 1px solid var(--color-border);
    font-size: var(--text-base);
    text-align: right;
    white-space: nowrap;
  }

  th {
    position: sticky;
    top: 0;
    background: var(--color-bg-card);
    font-weight: 500;
    letter-spacing: normal;
    text-transform: none;
  }

  th:first-child,
  td:first-child {
    padding-left: 0;
    text-align: left;
  }
</style>
