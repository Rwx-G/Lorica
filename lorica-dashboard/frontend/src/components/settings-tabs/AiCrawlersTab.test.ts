import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { reactive } from '../../test-reactive.svelte';
import { RDNS_SUFFIX_PLACEHOLDER, emptyCrawlerEdit, verificationError } from '../../lib/ai-crawlers';
import AiCrawlersTab from './AiCrawlersTab.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  vi.spyOn(api, 'getAiCrawlersBuiltin').mockResolvedValue({ data: { entries: [] } });
  vi.spyOn(api, 'getAiCrawlersCustom').mockResolvedValue({
    data: { entries: [], built_in_count: 0, max_count: 64, max_cidrs: 256 },
  });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('AiCrawlersTab global policy', () => {
  it('offers the fallbacks the server publishes and edits the form', async () => {
    const settingsForm = reactive({ ai_bot_treat_spoofed_as: 'deny' as const, ai_bot_inject_headers: true });
    render(AiCrawlersTab, {
      props: {
        expanded: true,
        toggleSection: vi.fn(),
        settingsForm,
        schema: { ai_bot_treat_spoofed_as: { type: 'enum', choices: ['deny', 'log', 'allow'] } },
      },
    });

    const select = screen.getByLabelText('Spoofed crawler fallback') as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(['deny', 'log', 'allow']);
    await fireEvent.change(select, { target: { value: 'log' } });
    expect(settingsForm.ai_bot_treat_spoofed_as).toBe('log');
    await fireEvent.click(screen.getByLabelText('Tell backends about verified crawlers'));
    expect(settingsForm.ai_bot_inject_headers).toBe(false);
  });

  it('shows no policy form while the settings are not loaded', () => {
    render(AiCrawlersTab, { props: { expanded: true, toggleSection: vi.fn() } });
    expect(screen.queryByLabelText('Spoofed crawler fallback')).not.toBeInTheDocument();
  });
});

describe('AiCrawlersTab IP ranges', () => {
  it('states the CIDR cap the server answers with', async () => {
    vi.spyOn(api, 'getAiCrawlersCustom').mockResolvedValue({
      data: { entries: [], built_in_count: 0, max_count: 64, max_cidrs: 37 },
    });
    render(AiCrawlersTab, { props: { expanded: true, toggleSection: vi.fn() } });
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Crawler' }));
    await fireEvent.change(screen.getByLabelText('Verification'), { target: { value: 'ip_ranges' } });
    const hint = screen.getByLabelText('IP ranges (CIDR)').nextElementSibling;
    expect(hint).toHaveTextContent('One CIDR per line (or comma-separated), at most 37.');
  });
});

describe('AiCrawlersTab rDNS suffixes', () => {
  async function openRdnsForm() {
    render(AiCrawlersTab, { props: { expanded: true, toggleSection: vi.fn() } });
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Crawler' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'ExampleBot' } });
    await fireEvent.input(screen.getByLabelText(/^User-Agent pattern/), { target: { value: 'ExampleBot' } });
    await fireEvent.change(screen.getByLabelText('Verification'), { target: { value: 'rdns' } });
  }

  it('shows a placeholder the save check accepts', async () => {
    await openRdnsForm();
    const placeholder = screen.getByLabelText('rDNS suffixes').getAttribute('placeholder') ?? '';
    expect(placeholder).toBe(RDNS_SUFFIX_PLACEHOLDER);
    expect(verificationError({ ...emptyCrawlerEdit(), kind: 'rdns', suffixes: placeholder })).toBeNull();
  });

  it('refuses a suffix without the leading dot before sending', async () => {
    const create = vi.spyOn(api, 'createAiCrawlerCustom');
    await openRdnsForm();
    await fireEvent.input(screen.getByLabelText('rDNS suffixes'), { target: { value: 'googlebot.com' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/must start with a dot/)).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });
});
