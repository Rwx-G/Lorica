import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api, type CaptureRuleResponse, type RouteResponse } from '../../lib/api';
import CaptureRuleForm from './CaptureRuleForm.svelte';

function route(id: string, hostname: string): RouteResponse {
  // Only the fields the form reads; the rest is the API's business.
  return { id, hostname, path_prefix: '/' } as RouteResponse;
}

function renderForm(routes: RouteResponse[]) {
  const onsaved = vi.fn();
  const oncancel = vi.fn();
  render(CaptureRuleForm, { props: { routes, editing: null, onsaved, oncancel } });
  return { onsaved, oncancel };
}

function checkbox(label: string): HTMLInputElement {
  return screen.getByLabelText(label) as HTMLInputElement;
}

beforeEach(() => {
  vi.restoreAllMocks();
});

describe('CaptureRuleForm refusals', () => {
  it('refuses to submit without a route', async () => {
    const create = vi.spyOn(api, 'createCaptureRule');
    renderForm([]);
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'checkout 5xx' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(screen.getByRole('alert').textContent).toMatch(/route/i);
    expect(create).not.toHaveBeenCalled();
  });

  it('refuses to submit without an emit condition', async () => {
    const create = vi.spyOn(api, 'createCaptureRule');
    renderForm([route('r1', 'shop.example.com')]);
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'everything' } });
    // 5xx is on by default; turning it off leaves no condition.
    await fireEvent.click(checkbox('Status 5xx'));
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(screen.getByRole('alert').textContent).toMatch(/acknowledge/i);
    expect(create).not.toHaveBeenCalled();
  });

  it('accepts a rule with no condition once "always" is acknowledged', async () => {
    const create = vi.spyOn(api, 'createCaptureRule').mockResolvedValue({
      data: { id: 'cap-1' } as never,
    });
    const { onsaved } = renderForm([route('r1', 'shop.example.com')]);
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'everything' } });
    await fireEvent.click(checkbox('Status 5xx'));
    const always = checkbox('Record every request on this route, unconditionally');
    expect(always.disabled).toBe(false);
    await fireEvent.click(always);
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    expect(create).toHaveBeenCalledTimes(1);
    const body = create.mock.calls[0][0];
    expect(body.route_id).toBe('r1');
    expect(body.emit).toEqual({ always: true, status: [], min_latency_ms: null, upstream_error: false });
  });

  it('keeps "always" out of reach while a condition is set', () => {
    renderForm([route('r1', 'shop.example.com')]);
    // 5xx is on, so the unbounded acknowledgement cannot be ticked by
    // accident; the two are exclusive server-side too.
    expect(checkbox('Record every request on this route, unconditionally').disabled).toBe(true);
  });

  it('shows the expiry the TTL produces as the operator types', async () => {
    renderForm([route('r1', 'shop.example.com')]);
    const before = new Date();
    const ttl = screen.getByLabelText(/^TTL/);
    await fireEvent.input(ttl, { target: { value: '7200' } });
    const preview = screen.getByTestId('expires-preview').textContent ?? '';
    expect(preview).toMatch(/Expires at/);
    // The preview is a locale string; the anchor is the open time, so
    // the shown instant is within a few seconds of before + 2 h.
    const shown = new Date(preview.replace(/^\s*Expires at\s*/, '').trim());
    if (!Number.isNaN(shown.getTime())) {
      const drift = Math.abs(shown.getTime() - (before.getTime() + 7200 * 1000));
      expect(drift).toBeLessThan(60_000);
    }
  });
});

describe('CaptureRuleForm numeric inputs', () => {
  it('takes a typed latency and directory budget and sends them as numbers', async () => {
    const create = vi.spyOn(api, 'createCaptureRule').mockResolvedValue({
      data: { id: 'cap-1' } as never,
    });
    const { onsaved } = renderForm([route('r1', 'shop.example.com')]);
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'slow checkout' } });
    await fireEvent.click(checkbox('Status 5xx'));
    await fireEvent.input(screen.getByLabelText(/Minimum latency/), { target: { value: '250' } });
    // The latency is a condition on its own, so "always" stays locked.
    expect(checkbox('Record every request on this route, unconditionally').disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText(/Directory size budget/), { target: { value: '1000000' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    const body = create.mock.calls[0][0];
    expect(body.emit?.min_latency_ms).toBe(250);
    expect(body.output?.max_dir_bytes).toBe(1_000_000);
  });

  it('reads a cleared latency and directory budget as unset', async () => {
    const create = vi.spyOn(api, 'createCaptureRule').mockResolvedValue({
      data: { id: 'cap-1' } as never,
    });
    const { onsaved } = renderForm([route('r1', 'shop.example.com')]);
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'checkout 5xx' } });
    const latency = screen.getByLabelText(/Minimum latency/);
    const dirBytes = screen.getByLabelText(/Directory size budget/);
    await fireEvent.input(latency, { target: { value: '250' } });
    await fireEvent.input(latency, { target: { value: '' } });
    await fireEvent.input(dirBytes, { target: { value: '1000' } });
    await fireEvent.input(dirBytes, { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    const body = create.mock.calls[0][0];
    expect(body.emit?.min_latency_ms).toBeNull();
    expect(body.output?.max_dir_bytes).toBeNull();
  });
});

describe('CaptureRuleForm edit', () => {
  function storedRule(): CaptureRuleResponse {
    return {
      id: 'cap-1',
      name: 'tenant 5xx',
      route_id: 'r1',
      enabled: true,
      match: {
        source_cidrs: [],
        methods: [],
        path_prefix: null,
        path_regex: null,
        headers: [{ name: 'X-Tenant', match_type: 'exact', value: 'acme' }],
      },
      emit: { always: false, status: ['server_error'], min_latency_ms: null, upstream_error: false },
      capture: { request_body: true, response_body: true, request_body_max_bytes: 1024, response_body_max_bytes: 1024 },
      limits: { max_captures: 100, rate_per_minute: 10, ttl_seconds: 3600 },
      output: { dir: null, max_dir_bytes: null },
      redact: { headers: [], query: [] },
      created_by: 'admin',
      created_at: '2026-01-01T00:00:00Z',
      expires_at: '2026-01-01T01:00:00Z',
      captures_emitted: 0,
      captures_dropped: 0,
    };
  }

  it('shows the header predicates and sends them back unchanged on save', async () => {
    const update = vi.spyOn(api, 'updateCaptureRule').mockResolvedValue({
      data: { id: 'cap-1' } as never,
    });
    const onsaved = vi.fn();
    render(CaptureRuleForm, {
      props: { routes: [route('r1', 'shop.example.com')], editing: storedRule(), onsaved, oncancel: vi.fn() },
    });
    const shown = screen.getByTestId('cap-header-predicates').textContent ?? '';
    expect(shown).toContain('X-Tenant');
    expect(shown).toContain('acme');
    await fireEvent.input(screen.getByLabelText(/^TTL/), { target: { value: '7200' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    const [id, body] = update.mock.calls[0];
    expect(id).toBe('cap-1');
    expect(body.match?.headers).toEqual([{ name: 'X-Tenant', match_type: 'exact', value: 'acme' }]);
    expect(body.limits?.ttl_seconds).toBe(7200);
  });

  it('hides the predicate list when the rule has none', () => {
    const rule = storedRule();
    rule.match.headers = [];
    render(CaptureRuleForm, {
      props: { routes: [route('r1', 'shop.example.com')], editing: rule, onsaved: vi.fn(), oncancel: vi.fn() },
    });
    expect(screen.queryByTestId('cap-header-predicates')).toBeNull();
  });
});
