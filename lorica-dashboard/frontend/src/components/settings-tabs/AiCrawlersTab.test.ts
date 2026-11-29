import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { reactive } from '../../test-reactive.svelte';
import AiCrawlersTab from './AiCrawlersTab.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  vi.spyOn(api, 'getAiCrawlersBuiltin').mockResolvedValue({ data: { entries: [] } });
  vi.spyOn(api, 'getAiCrawlersCustom').mockResolvedValue({
    data: { entries: [], built_in_count: 0, max_count: 64 },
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
