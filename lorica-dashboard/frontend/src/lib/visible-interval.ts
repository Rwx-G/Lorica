/**
 * Polling that pauses while the tab is hidden.
 *
 * A dashboard left open in a background tab used to keep every page's
 * reads going at full rate, each one a store read on the node (and on a
 * control plane, sometimes a pull from a follower), for a screen nobody
 * was looking at.
 */

/**
 * Run `tick` every `ms` while the document is visible, and return the
 * function that stops it.
 *
 * A tick that falls while the tab is hidden is skipped, not queued.
 * When the tab comes back after at least one was skipped, `tick` runs
 * once at once, so the page does not show figures as old as the time it
 * spent hidden until the next period.
 */
export function visibleInterval(tick: () => void, ms: number): () => void {
  let missed = false;
  const timer = setInterval(() => {
    if (document.visibilityState === 'visible') tick();
    else missed = true;
  }, ms);
  const onVisibilityChange = () => {
    if (document.visibilityState !== 'visible' || !missed) return;
    missed = false;
    tick();
  };
  document.addEventListener('visibilitychange', onVisibilityChange);
  return () => {
    clearInterval(timer);
    document.removeEventListener('visibilitychange', onVisibilityChange);
  };
}
