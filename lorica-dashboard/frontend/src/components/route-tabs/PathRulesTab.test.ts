import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';

import { PATH_RULE_RATE_LIMIT_MAX, ROUTE_DEFAULTS, type RouteFormState } from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import PathRulesTab from './PathRulesTab.svelte';

function emptyForm(): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, path_rules: [] });
}

async function openNewRule(): Promise<{ rps: HTMLInputElement; burst: HTMLInputElement }> {
  render(PathRulesTab, { props: { form: emptyForm(), backends: [] } });
  await fireEvent.click(screen.getByRole('button', { name: '+ Add path rule' }));
  return {
    rps: screen.getByLabelText('RPS') as HTMLInputElement,
    burst: screen.getByLabelText('Burst') as HTMLInputElement,
  };
}

describe('PathRulesTab rate limit', () => {
  it('accepts 0 for RPS and burst, and says what each does', async () => {
    const { rps, burst } = await openNewRule();
    expect(rps.min).toBe('0');
    expect(rps.max).toBe(String(PATH_RULE_RATE_LIMIT_MAX));
    expect(burst.min).toBe('0');

    await fireEvent.input(rps, { target: { value: '0' } });
    await fireEvent.input(burst, { target: { value: '0' } });
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByText("Empty inherits the route's limit; 0 lifts it on these paths.")).toBeInTheDocument();
    expect(screen.getByText('0 sizes the bucket to the RPS, with no burst above the rate.')).toBeInTheDocument();
    expect(screen.getByText('no rate limit')).toBeInTheDocument();
  });

  it('refuses a negative RPS and a burst over the API ceiling', async () => {
    const { rps, burst } = await openNewRule();
    await fireEvent.input(rps, { target: { value: '-1' } });
    await fireEvent.input(burst, { target: { value: String(PATH_RULE_RATE_LIMIT_MAX + 1) } });
    const alerts = screen.getAllByRole('alert').map((a) => a.textContent);
    expect(alerts).toEqual([
      `must be an integer in 0..${PATH_RULE_RATE_LIMIT_MAX}`,
      `must be an integer in 0..${PATH_RULE_RATE_LIMIT_MAX}`,
    ]);
  });
});
