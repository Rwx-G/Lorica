<script lang="ts">
  import {
    axisLabels,
    barPath,
    gapsOf,
    gridLines,
    intervalUnder,
    linePath,
    plotOf,
    spreadLabels,
  } from '../../lib/traffic-chart';
  import { isRecorded, settledUntil, type Metric, type TrafficView } from '../../lib/traffic-figures';
  import { isLive, perStep } from '../../lib/traffic-periods';

  interface Props {
    metric: Metric;
    view: TrafficView;
    /** The interval read in any of the charts, highlighted in all of them. */
    cursor: number | null;
    /** From when some of the nodes no longer report, in milliseconds. */
    silent: { at: number; label: string } | null;
    /** An interval is pointed at (`pinned` false) or chosen, at a point of the window. */
    onread: (index: number, x: number, y: number, how: 'point' | 'click' | 'key' | 'enter') => void;
    onleave: () => void;
  }

  let { metric, view, cursor, silent, onread, onleave }: Props = $props();

  let clientWidth = $state(0);
  let svg: SVGSVGElement | undefined = $state();

  const intervals = $derived(view.history.intervals);
  const earlier = $derived(view.earlier?.intervals ?? []);
  const plot = $derived(plotOf(metric, view.period, intervals, earlier, Math.max(140, clientWidth)));
  const live = $derived(isLive(view.period, view.now));
  const nowX = $derived(live ? plot.at(view.now) : null);
  const gaps = $derived(gapsOf(intervals, settledUntil(view)));
  const silentX = $derived(silent ? plot.at(silent.at) : null);
  const hatch = $derived(`hatch-${metric.id}`);

  const earlierValues = $derived(earlier.map((interval) => (isRecorded(interval) ? metric.amount(interval) : null)));
  const earlierPath = $derived(linePath(plot, earlierValues));
  /** Over bars, the line needs an edge of the card's colour to read; along the axis it would only hide it. */
  const outlined = $derived(!metric.lines && Math.max(0, ...earlierValues.map((v) => v ?? 0)) > plot.axisTop * 0.08);

  const lines = $derived(
    (metric.lines ?? []).map((line) => ({
      ...line,
      path: linePath(plot, intervals.map((interval) => (interval.latency ? line.value(interval) : null))),
    })),
  );
  const newest = $derived(intervals.findLast((interval) => interval.latency !== null) ?? null);
  const lineLabels = $derived.by(() => {
    if (!newest) return [];
    const heights = spreadLabels(lines.map((line) => plot.y(line.value(newest)) + 4), plot.base + 4);
    return lines.map((line, i) => ({ name: line.name, y: heights[i] }));
  });

  function lastRecorded(): number {
    return Math.max(0, intervals.findLastIndex(isRecorded));
  }

  function indexAt(event: MouseEvent): number {
    const box = svg!.getBoundingClientRect();
    return intervalUnder(plot, ((event.clientX - box.left) / box.width) * plot.width, intervals.length);
  }

  function readWithKeys(event: KeyboardEvent) {
    const last = intervals.length - 1;
    const from = cursor ?? lastRecorded();
    const to = { ArrowLeft: Math.max(0, from - 1), ArrowRight: Math.min(last, from + 1), Home: 0, End: last, Enter: from }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    const box = svg!.getBoundingClientRect();
    const x = box.left + (plot.x(to + 1) / plot.width) * box.width;
    onread(to, x, box.top + 30, event.key === 'Enter' ? 'enter' : 'key');
  }
</script>

<div class="plot" bind:clientWidth>
  <!-- `application` hands the arrow keys to the chart, which reads out
       the interval they reach; `img` would leave them to the reader. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <svg
    bind:this={svg}
    viewBox="0 0 {plot.width} {plot.height}"
    role="application"
    tabindex="0"
    aria-roledescription="chart"
    aria-label="{metric.title}, {perStep(view.period.step)}. Left and right arrows read each interval, Enter shows its actions."
    onpointermove={(e) => { if (e.pointerType !== 'touch') onread(indexAt(e), e.clientX, e.clientY, 'point'); }}
    onpointerleave={onleave}
    onblur={onleave}
    onclick={(e) => onread(indexAt(e), e.clientX, e.clientY, 'click')}
    onkeydown={readWithKeys}
  >
    <defs>
      <pattern id={hatch} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" x2="0" y1="0" y2="7" stroke="var(--chart-axis)" stroke-width="2" />
      </pattern>
    </defs>

    {#each gaps as gap (gap.from)}
      {@const width = (gap.to - gap.from) * plot.bar}
      <rect class="gap" x={plot.x(gap.from)} y={plot.top} {width} height={plot.base - plot.top} />
      {#if width > 100}
        <text x={plot.x(gap.from) + width / 2} y={(plot.base + plot.top) / 2} text-anchor="middle">Not recorded</text>
      {/if}
    {/each}

    {#each gridLines(metric, plot) as line, i (i)}
      <line x1={plot.left} x2={plot.right} y1={line.y} y2={line.y} stroke={i === 0 ? 'var(--chart-axis)' : 'var(--chart-grid)'} />
      {#if line.label !== null}
        <text x={plot.left - 7} y={line.y + 4} text-anchor="end">{line.label}</text>
      {/if}
    {/each}

    {#each axisLabels(view.period, plot, nowX) as label (label.x)}
      <text x={label.x} y={plot.height - 5} text-anchor="middle">{label.text}</text>
    {/each}
    {#if nowX !== null}
      <text x={Math.max(plot.left + 22, Math.min(nowX, plot.right))} y={plot.height - 5} text-anchor="end">now</text>
    {/if}

    {#if silentX !== null}
      <rect
        x={silentX}
        y={plot.top}
        width={Math.max(3, (nowX ?? plot.right) - silentX)}
        height={plot.base - plot.top}
        fill="url(#{hatch})"
        opacity="0.7"
      />
    {/if}

    {#if cursor !== null && cursor < intervals.length}
      <rect class="cursor" x={plot.x(cursor)} y={plot.top} width={Math.max(plot.bar, 2)} height={plot.base - plot.top} />
    {/if}

    {#if !metric.lines}
      {#each intervals as interval, index (interval.start)}
        {@const bar = barPath(plot, index, metric.amount(interval) ?? 0)}
        {#if bar}<path class="bar" d={bar} fill="var({metric.color})" />{/if}
      {/each}
    {/if}

    {#if earlierPath}
      {#if outlined}<path class="previous-edge" d={earlierPath} />{/if}
      <path class="previous" d={earlierPath} />
    {/if}

    {#each [...lines].reverse() as line (line.name)}
      <path class="line" d={line.path} stroke="var({line.color})" />
    {/each}
    {#each lineLabels as label (label.name)}
      <text x={plot.right + 5} y={label.y}>{label.name}</text>
    {/each}

    {#if silent && silentX !== null}
      {@const before = silentX > plot.left + 150}
      <line x1={silentX} x2={silentX} y1={plot.top - 4} y2={plot.base} stroke="var(--color-text)" />
      {#if before || silentX < plot.right - 150}
        <text class="marker" x={silentX + (before ? -5 : 5)} y={plot.top + 5} text-anchor={before ? 'end' : 'start'}>{silent.label}</text>
      {/if}
    {/if}
  </svg>
</div>

<style>
  .plot {
    margin-top: var(--space-2);
  }

  svg {
    display: block;
    width: 100%;
    height: 178px;
    overflow: visible;
    cursor: pointer;
    border-radius: var(--radius-sm);
  }

  svg:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  text {
    font-size: 11px;
    fill: var(--color-text-muted);
    font-variant-numeric: tabular-nums;
  }

  .marker {
    fill: var(--color-text);
    font-weight: 600;
    paint-order: stroke;
    stroke: var(--color-bg-card);
    stroke-width: 3px;
  }

  .gap {
    fill: var(--chart-gap);
  }

  .cursor {
    fill: var(--color-bg-hover);
  }

  .line,
  .previous,
  .previous-edge {
    fill: none;
    stroke-width: 2;
    stroke-linejoin: round;
    stroke-linecap: round;
  }

  .previous {
    stroke: var(--chart-previous);
    stroke-width: 2.25;
  }

  .previous-edge {
    stroke: var(--color-bg-card);
    stroke-width: 5;
    opacity: 0.9;
  }
</style>
