import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { visibleInterval } from './visible-interval';

let visibility: DocumentVisibilityState = 'visible';

function setVisibility(state: DocumentVisibilityState) {
  visibility = state;
  document.dispatchEvent(new Event('visibilitychange'));
}

beforeEach(() => {
  vi.useFakeTimers();
  visibility = 'visible';
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('visibleInterval', () => {
  it('ticks every period while the tab is visible', () => {
    const tick = vi.fn();
    const stop = visibleInterval(tick, 1000);
    vi.advanceTimersByTime(3000);
    expect(tick).toHaveBeenCalledTimes(3);
    stop();
  });

  it('skips the ticks of a hidden tab and catches up once when it comes back', () => {
    const tick = vi.fn();
    const stop = visibleInterval(tick, 1000);
    setVisibility('hidden');
    vi.advanceTimersByTime(5000);
    expect(tick).not.toHaveBeenCalled();

    setVisibility('visible');
    expect(tick).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1000);
    expect(tick).toHaveBeenCalledTimes(2);
    stop();
  });

  it('does not tick on a return that skipped nothing', () => {
    const tick = vi.fn();
    const stop = visibleInterval(tick, 1000);
    setVisibility('hidden');
    setVisibility('visible');
    expect(tick).not.toHaveBeenCalled();
    stop();
  });

  it('stops ticking and stops listening once stopped', () => {
    const tick = vi.fn();
    const stop = visibleInterval(tick, 1000);
    setVisibility('hidden');
    vi.advanceTimersByTime(1000);
    stop();
    setVisibility('visible');
    vi.advanceTimersByTime(5000);
    expect(tick).not.toHaveBeenCalled();
  });
});
