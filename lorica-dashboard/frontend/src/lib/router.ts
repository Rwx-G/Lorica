import { get, writable, derived } from 'svelte/store';

export const hash = writable(window.location.hash.slice(1) || '/');

window.addEventListener('hashchange', () => {
  hash.set(window.location.hash.slice(1) || '/');
});

export function navigate(path: string) {
  window.location.hash = path;
}

/**
 * Split a hash into its page path and its query, so a link can carry a
 * filter (`/logs?view=streams&stream=<id>`) without becoming a page of
 * its own: the loader map and the sidebar key on the path alone.
 */
export function splitHash(value: string): { path: string; query: URLSearchParams } {
  const at = value.indexOf('?');
  const path = at === -1 ? value : value.slice(0, at);
  const query = new URLSearchParams(at === -1 ? '' : value.slice(at + 1));
  return { path: path || '/', query };
}

/**
 * Put `query` in the URL of the page on screen. The entry of the
 * browser's history is replaced rather than added to, so a page that
 * keeps its filters in its URL does not turn Back into an undo of each.
 */
export function replaceQuery(query: URLSearchParams) {
  const { path } = splitHash(get(hash));
  const text = query.toString();
  const next = text ? `${path}?${text}` : path;
  history.replaceState(history.state, '', `#${next}`);
  hash.set(next);
}

export const currentPath = derived(hash, ($hash) => splitHash($hash).path);

export const currentQuery = derived(hash, ($hash) => splitHash($hash).query);
