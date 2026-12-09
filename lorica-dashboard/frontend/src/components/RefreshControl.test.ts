import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi } from 'vitest';
import RefreshControl from './RefreshControl.svelte';

const AT = new Date(2026, 11, 9, 10, 42, 31);

describe('RefreshControl', () => {
  it('says when the page was read and how often it reads again', () => {
    const { container } = render(RefreshControl, { props: { lastRefresh: AT, everyMs: 30_000 } });
    const status = screen.getByText(`Last update: ${AT.toLocaleTimeString()}`);
    expect(status).toHaveAttribute('title', 'Refreshed every 30s');
    expect(container.querySelector('.refresh-dot')).toHaveClass('running');
  });

  it('says nothing before the first read', () => {
    render(RefreshControl, { props: { lastRefresh: null, everyMs: 30_000 } });
    expect(screen.queryByText(/Last update/)).toBeNull();
  });

  it('marks a page read on demand only as such', () => {
    const { container } = render(RefreshControl, { props: { lastRefresh: AT } });
    expect(screen.getByText(/Last update/)).toHaveAttribute('title', 'Refreshed on demand');
    expect(container.querySelector('.refresh-dot')).not.toHaveClass('running');
  });

  it('stops showing a running refresh once paused', async () => {
    const { container } = render(RefreshControl, {
      props: { lastRefresh: AT, everyMs: 5000, pausable: true, auto: true },
    });
    const toggle = screen.getByRole('checkbox', { name: 'Auto-refresh (5s)' });
    await fireEvent.click(toggle);
    expect(toggle).not.toBeChecked();
    expect(container.querySelector('.refresh-dot')).not.toHaveClass('running');
  });

  it('names a pushed feed in the toggle instead of the period', () => {
    render(RefreshControl, {
      props: { lastRefresh: AT, everyMs: 5000, pausable: true, liveLabel: 'Live (WebSocket)' },
    });
    expect(screen.getByRole('checkbox', { name: 'Live (WebSocket)' })).toBeInTheDocument();
  });

  it('reads again on demand', async () => {
    const onrefresh = vi.fn();
    render(RefreshControl, { props: { lastRefresh: AT, onrefresh } });
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(onrefresh).toHaveBeenCalledOnce();
  });

  it('offers no refresh button where the view refreshes itself', () => {
    render(RefreshControl, { props: { lastRefresh: null, everyMs: 5000, pausable: true } });
    expect(screen.queryByRole('button')).toBeNull();
  });
});
