import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';

import { ROUTE_DEFAULTS, formStateToUpdateRequest, type RouteFormState } from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import TransformTab from './TransformTab.svelte';

function routeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, compression_enabled: true, ...overrides });
}

function rowOrder(): (string | undefined)[] {
  return Array.from(
    screen.getByTestId('compression-encodings').querySelectorAll<HTMLElement>('li'),
  ).map((li) => li.dataset.token);
}

describe('TransformTab response header precedence', () => {
  it('says the route headers win over the preset and CORS, not last-write-wins', () => {
    render(TransformTab, {
      props: { form: routeForm({ cors_allowed_origins: 'https://app.example.com', response_headers: 'Access-Control-Allow-Origin=*' }) },
    });
    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain('A header listed here wins over the same header from the security preset or CORS');
    expect(text).toContain('The headers listed here win over the ones CORS computes');
    expect(text).not.toContain('last-write-wins');
  });

  it('gives the whole layer order in the help, rate-limit headers last', async () => {
    render(TransformTab, { props: { form: routeForm() } });
    await fireEvent.click(screen.getByRole('button', { name: 'Help on Response headers' }));
    const text = (screen.getByRole('dialog').textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain(
      'the security-header preset, then the CORS subsection, then the headers listed here, then the X-RateLimit-* headers',
    );
    expect(text).toContain('the rate-limit headers win over it');
  });
});

describe('TransformTab compression', () => {
  it('shows the encodings only while compression is on', () => {
    render(TransformTab, { props: { form: routeForm({ compression_enabled: false }) } });
    expect(screen.queryByTestId('compression-encodings')).not.toBeInTheDocument();
  });

  it('lists the route order first and moves an encoding up', async () => {
    const form = routeForm({ compression_encodings: ['gzip', 'br'] });
    render(TransformTab, { props: { form } });
    expect(rowOrder()).toEqual(['gzip', 'br', 'zstd']);
    expect(screen.getByRole('button', { name: 'Prefer gzip more' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Prefer Zstandard more' })).toBeDisabled();

    await fireEvent.click(screen.getByRole('button', { name: 'Prefer Brotli more' }));
    expect(form.compression_encodings).toEqual(['br', 'gzip']);
    expect(rowOrder()).toEqual(['br', 'gzip', 'zstd']);
    expect(formStateToUpdateRequest(form).compression_encodings).toEqual(['br', 'gzip']);
  });

  it('adds an encoding last and removes one with its checkbox', async () => {
    const form = routeForm({ compression_encodings: ['gzip'] });
    render(TransformTab, { props: { form } });
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Use Zstandard' }));
    expect(form.compression_encodings).toEqual(['gzip', 'zstd']);
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Use gzip' }));
    expect(form.compression_encodings).toEqual(['zstd']);
  });

  it('binds each level and shows an out-of-range one as an error', async () => {
    const form = routeForm();
    render(TransformTab, { props: { form } });
    const zstd = screen.getByRole('spinbutton', { name: 'Zstandard level' }) as HTMLInputElement;
    expect(zstd.min).toBe('1');
    expect(zstd.max).toBe('19');
    await fireEvent.input(zstd, { target: { value: '22' } });
    expect(form.compression_zstd_level).toBe(22);
    expect(await screen.findByRole('alert')).toHaveTextContent('zstd compression level');
  });

  it('shows an error when every encoding is removed', async () => {
    const form = routeForm({ compression_encodings: ['br'] });
    render(TransformTab, { props: { form } });
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Use Brotli' }));
    expect(form.compression_encodings).toEqual([]);
    expect(await screen.findByRole('alert')).toHaveTextContent('at least one encoding');
  });
});
