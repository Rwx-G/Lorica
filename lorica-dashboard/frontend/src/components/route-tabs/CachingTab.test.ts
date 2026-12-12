import { render, screen, fireEvent } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../../lib/api';
import { auth } from '../../lib/auth';
import { toasts } from '../../lib/toast';
import { ROUTE_DEFAULTS, type RouteFormState } from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import CachingTab from './CachingTab.svelte';

function routeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, hostname: 'a.example.com', ...overrides });
}

beforeEach(() => {
  vi.restoreAllMocks();
  toasts.set([]);
  auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
});

describe('CachingTab purge', () => {
  it('purges after a confirmation that says the whole cache goes', async () => {
    const purge = vi
      .spyOn(api, 'purgeRouteCache')
      .mockResolvedValue({ data: { message: 'cache purged', entries_cleared: 3 } });
    render(CachingTab, { props: { form: routeForm(), routeId: 'r1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Purge cache' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('every route');
    expect(purge).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Purge' }));
    expect(purge).toHaveBeenCalledWith('r1');
    await vi.waitFor(() => {
      expect(get(toasts).map((t) => t.message)).toContain('Cache purged: 3 entries cleared');
    });
  });

  it('toasts the refusal the API answers under --workers', async () => {
    vi.spyOn(api, 'purgeRouteCache').mockResolvedValue({
      error: { code: 'service_unavailable', message: 'the response cache is per worker' },
    });
    render(CachingTab, { props: { form: routeForm(), routeId: 'r1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Purge cache' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Purge' }));
    await vi.waitFor(() => {
      const failure = get(toasts).find((t) => t.type === 'error');
      expect(failure?.message).toContain('the response cache is per worker');
    });
  });

  it('offers no purge for a route not saved yet, nor to a Viewer', () => {
    const { unmount } = render(CachingTab, { props: { form: routeForm(), routeId: null } });
    expect(screen.queryByRole('button', { name: 'Purge cache' })).not.toBeInTheDocument();
    unmount();
    auth.set({ status: 'authenticated', username: 'v', role: 'viewer' });
    render(CachingTab, { props: { form: routeForm(), routeId: 'r1' } });
    expect(screen.queryByRole('button', { name: 'Purge cache' })).not.toBeInTheDocument();
  });
});

describe('CachingTab cache and rewrite', () => {
  it('says the requests the cache bypasses are still rewritten', () => {
    const form = routeForm({
      cache_enabled: true,
      response_rewrite_rules: [{ pattern: 'a', replacement: 'b', is_regex: false, max_replacements: '' }],
    });
    render(CachingTab, { props: { form, routeId: 'r1' } });
    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain('A request the cache bypasses is still rewritten');
    expect(text).not.toContain('mutually exclusive');
  });
});

describe('CachingTab max size', () => {
  it('describes a per-response cap, not a route total', () => {
    render(CachingTab, { props: { form: routeForm() } });
    expect(screen.getByText(/Largest single response cached/)).toBeInTheDocument();
    expect(screen.queryByText(/total cache footprint/)).not.toBeInTheDocument();
  });

  it('says a cleared TTL is required instead of reading it as "null"', async () => {
    render(CachingTab, { props: { form: routeForm() } });
    await fireEvent.input(document.getElementById('cache-ttl') as HTMLInputElement, { target: { value: '' } });
    expect(await screen.findByText('value is required')).toBeInTheDocument();
  });
});
