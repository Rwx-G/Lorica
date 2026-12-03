/**
 * A file download that reports a refusal instead of saving it.
 *
 * Opening an export URL in a new tab, or saving whatever body came
 * back, turns an error answer (a 403, a 400 on a bad window, a 500)
 * into a tab of raw JSON or a downloaded file that is that JSON under a
 * `.csv` name. Fetching first lets the page say what went wrong.
 */

import { sanitizeFilenameFromHeader } from './api';

export type DownloadOutcome = { ok: true } | { ok: false; message: string };

/**
 * Fetch `url` and hand its body to the browser as a download named by
 * the server's `Content-Disposition`, or `fallbackName`; on an error
 * answer, return the server's message and save nothing.
 */
export async function downloadFrom(url: string, fallbackName: string): Promise<DownloadOutcome> {
  let res: Response;
  try {
    res = await fetch(url, { credentials: 'same-origin' });
  } catch {
    return { ok: false, message: 'Unable to reach the server. Is Lorica running?' };
  }
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.error?.message) message = body.error.message;
    } catch { /* not JSON: the status says enough */ }
    return { ok: false, message };
  }
  const blob = await res.blob();
  const filename = sanitizeFilenameFromHeader(res.headers.get('Content-Disposition') ?? '', fallbackName);
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(objectUrl);
  return { ok: true };
}
