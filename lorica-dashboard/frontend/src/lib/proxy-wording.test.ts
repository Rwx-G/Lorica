import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';

import { ROUTE_DEFAULTS } from './route-form';
import { choicesOf } from './stream-form';
import {
  LOAD_BALANCING_HELP,
  LOAD_BALANCING_LABELS,
  geoipChipLabel,
  loadBalancingLabel,
  type LoadBalancing,
} from './proxy-wording';
import { LOAD_BALANCING_DEFAULT, LOAD_BALANCING_VALUES } from './route-bounds.generated';
import RoutingTab from '../components/route-tabs/RoutingTab.svelte';

const LABELS = Object.values(LOAD_BALANCING_LABELS);

describe('one load-balancing wording', () => {
  it('labels and explains every algorithm Rust renders, in its order', () => {
    expect(Object.keys(LOAD_BALANCING_LABELS)).toEqual([...LOAD_BALANCING_VALUES]);
    expect(Object.keys(LOAD_BALANCING_HELP)).toEqual([...LOAD_BALANCING_VALUES]);
  });

  it('is what the route help lists, the default marked', async () => {
    render(RoutingTab, { props: { form: { ...ROUTE_DEFAULTS, backend_ids: [] }, backends: [], certificates: [] } });
    await fireEvent.click(screen.getByRole('button', { name: 'Help on Load Balancing' }));
    const items = [...document.querySelectorAll('.dialog-body li')];
    const listed = items.map((li) => li.querySelector('strong')?.textContent);
    expect(listed).toEqual(LABELS);
    for (const [n, value] of LOAD_BALANCING_VALUES.entries()) {
      expect(items[n].textContent).toContain(LOAD_BALANCING_HELP[value]);
      expect(items[n].textContent?.includes('(default)')).toBe(value === LOAD_BALANCING_DEFAULT);
    }
  });

  it('is what the route picker offers', () => {
    render(RoutingTab, { props: { form: { ...ROUTE_DEFAULTS, backend_ids: [] }, backends: [], certificates: [] } });
    const offered = [...(document.getElementById('lb') as HTMLSelectElement).options].map((o) => o.textContent);
    expect(offered).toEqual(LABELS);
  });

  it('is what the stream picker offers, Peak EWMA left out on UDP', () => {
    expect(choicesOf('load_balancing', 'tcp').map((c) => c.label)).toEqual(LABELS);
    expect(choicesOf('load_balancing', 'udp').map((c) => c.value)).toEqual(
      (Object.keys(LOAD_BALANCING_LABELS) as LoadBalancing[]).filter((v) => v !== 'peak_ewma'),
    );
    expect(choicesOf('load_balancing', 'udp').map((c) => c.value)).toContain('p2c');
  });

  it('reads a stored value as its label, an unknown one as itself', () => {
    expect(loadBalancingLabel('least_conn')).toBe(LOAD_BALANCING_LABELS.least_conn);
    expect(loadBalancingLabel('weighted_magic')).toBe('weighted_magic');
  });
});

describe('geoipChipLabel', () => {
  it('names the mode and the first two countries, then counts the rest', () => {
    expect(geoipChipLabel('denylist', ['FR'])).toBe('GeoIP deny FR');
    expect(geoipChipLabel('allowlist', ['FR', 'DE', 'IT', 'ES'])).toBe('GeoIP allow FR,DE+2');
  });
});
