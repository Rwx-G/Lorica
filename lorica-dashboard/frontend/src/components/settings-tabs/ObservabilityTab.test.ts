import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ComponentProps } from 'svelte';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { REDACTED_SECRET } from '../../lib/settings-form';
import { reactive } from '../../test-reactive.svelte';
import ObservabilityTab from './ObservabilityTab.svelte';

type TabProps = ComponentProps<typeof ObservabilityTab>;
type FormShape = TabProps['settingsForm'];

function form(overrides: Partial<FormShape> = {}): FormShape {
  return reactive<FormShape>({
    otlp_endpoint: '',
    otlp_protocol: 'http-proto',
    otlp_service_name: 'lorica',
    otlp_sampling_ratio: 0.1,
    metrics_require_auth: true,
    prometheus_scrape_token: '',
    ...overrides,
  });
}

function props(overrides: Partial<TabProps> = {}): TabProps {
  return {
    settingsForm: form(),
    scrapeTokenStored: false,
    expanded: true,
    toggleSection: vi.fn(),
    onSave: vi.fn(),
    settingsSaving: false,
    settingsError: '',
    dirty: false,
    ...overrides,
  };
}

beforeEach(() => {
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('ObservabilityTab service name', () => {
  const schema = { otlp_service_name: { type: 'string' as const, default: 'edge-default', max_length: 12 } };
  const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');

  it('states the default and holds the length the schema publishes, in bytes', async () => {
    const settingsForm = form({ otlp_service_name: 'a'.repeat(12) });
    render(ObservabilityTab, { props: props({ settingsForm, schema, dirty: true }) });
    expect(screen.getByLabelText('Service name')).toHaveAttribute('placeholder', 'edge-default');
    expect(text()).toContain('Defaults to edge-default.');
    expect(screen.queryByText(/service name must be <=/)).toBeNull();
    await fireEvent.input(screen.getByLabelText('Service name'), { target: { value: '\u00e9'.repeat(7) } });
    expect(screen.getByText('service name must be <= 12 bytes')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled();
  });

  it('states no default and no bound of its own before the schema loads', () => {
    render(ObservabilityTab, { props: props({ settingsForm: form({ otlp_service_name: 'a'.repeat(300) }) }) });
    expect(screen.getByLabelText('Service name')).toHaveAttribute('placeholder', '');
    expect(text()).not.toContain('Defaults to');
    expect(screen.queryByText(/service name must be <=/)).toBeNull();
  });
});

describe('ObservabilityTab metrics settings', () => {
  it('edits the /metrics authentication switch', async () => {
    const settingsForm = form();
    render(ObservabilityTab, { props: props({ settingsForm }) });
    await fireEvent.click(screen.getByLabelText(/Require authentication on/));
    expect(settingsForm.metrics_require_auth).toBe(false);
  });

  it('never shows a stored scrape token, and leaves it alone until one is typed', async () => {
    const settingsForm = form({ prometheus_scrape_token: REDACTED_SECRET });
    render(ObservabilityTab, { props: props({ settingsForm, scrapeTokenStored: true }) });
    const field = screen.getByLabelText('Scrape token') as HTMLInputElement;
    expect(field.type).toBe('password');
    expect(field.value).toBe('');

    await fireEvent.input(field, { target: { value: 'new-token' } });
    expect(settingsForm.prometheus_scrape_token).toBe('new-token');
    await fireEvent.input(field, { target: { value: '' } });
    expect(settingsForm.prometheus_scrape_token).toBe(REDACTED_SECRET);
  });

  it('removes a stored token only through its own action, which can be undone', async () => {
    const settingsForm = form({ prometheus_scrape_token: REDACTED_SECRET });
    render(ObservabilityTab, { props: props({ settingsForm, scrapeTokenStored: true }) });
    await fireEvent.click(screen.getByRole('button', { name: 'Remove the stored token' }));
    expect(settingsForm.prometheus_scrape_token).toBe('');
    expect(screen.getByText('The stored token is removed when you save.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Keep the stored token' }));
    expect(settingsForm.prometheus_scrape_token).toBe(REDACTED_SECRET);
  });

  it('shows the token field to a SuperAdmin only', () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    render(ObservabilityTab, { props: props() });
    expect(screen.queryByLabelText('Scrape token')).not.toBeInTheDocument();
  });
});

describe('ObservabilityTab sampling ratio', () => {
  it('sets the ratio to the hundredth, as the server accepts any value in 0..1', async () => {
    const settingsForm = form();
    render(ObservabilityTab, { props: props({ settingsForm }) });
    const slider = screen.getByLabelText(/^Sampling ratio/) as HTMLInputElement;
    expect(slider.step).toBe('0.01');
    await fireEvent.input(slider, { target: { value: '0.01' } });
    expect(settingsForm.otlp_sampling_ratio).toBe(0.01);
  });
});

describe('ObservabilityTab default protocol', () => {
  it('marks the protocol the schema names as the default, and none before it loads', () => {
    const schema = { otlp_protocol: { type: 'enum' as const, choices: ['grpc', 'http-proto', 'http-json'], default: 'grpc' } };
    const marked = () =>
      Array.from((screen.getByLabelText('Protocol') as HTMLSelectElement).options)
        .filter((option) => option.textContent?.includes('(default)'))
        .map((option) => option.value);
    const { unmount } = render(ObservabilityTab, { props: props({ schema }) });
    expect(marked()).toEqual(['grpc']);
    unmount();
    render(ObservabilityTab, { props: props() });
    expect(marked()).toEqual([]);
  });
});
