/**
 * Centralised byte-size formatter.
 *
 * Replaces the three drifted implementations that v1.5.2 audit M-20
 * caught (System.svelte: B/KB/MB/GB/TB log-2 with 1 decimal ;
 * Overview.svelte: KB/MB/GB threshold-based with 0-1 decimals ;
 * CertExportTab.svelte: B/KiB/MiB IEC with 1-2 decimals). Same
 * operator was seeing `1.4 MB`, `1 MB`, and `1.43 MiB` for the same
 * underlying number depending on the page they were on.
 *
 * One canonical formatter keeps the dashboard internally consistent
 * and lets ops triage tickets without "is the System page lying or
 * is the Overview page lying" friction.
 *
 * @param bytes - Non-negative byte count. Negative or NaN inputs
 *   collapse to `'0 B'` (operators don't want a thrown error in the
 *   middle of a stats panel).
 * @param opts.units - `'binary'` (default, IEC : KiB / MiB / GiB) or
 *   `'decimal'` (SI : KB / MB / GB). Both use base-1024 division for
 *   compatibility with the three sites we replaced ; the difference
 *   is purely the unit suffix. (`'decimal'` is technically a misnomer
 *   for that reason, but it matches what System.svelte / Overview.
 *   svelte were already producing - changing the divisor would make
 *   the migration a behavior change rather than a doc / unit fix.)
 * @param opts.precision - Number of digits after the decimal point.
 *   Default 1.
 */
export function formatBytes(
  bytes: number,
  opts: { units?: 'binary' | 'decimal'; precision?: number } = {},
): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';

  const units = opts.units ?? 'binary';
  const precision = opts.precision ?? 1;

  const suffixes =
    units === 'binary'
      ? ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
      : ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

  const exp = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    suffixes.length - 1,
  );
  const value = bytes / Math.pow(1024, exp);

  // Bytes are always integral - no decimal needed.
  if (exp === 0) return `${Math.round(value)} ${suffixes[0]}`;
  return `${value.toFixed(precision)} ${suffixes[exp]}`;
}

/**
 * A byte limit as a hint states it: in the largest IEC unit the value
 * is a whole number of (`4096` is `4 KiB`, `1048576` is `1 MiB`), in
 * bytes when no unit divides it. Never rounded, unlike
 * {@link formatBytes}, so a hint rendered from a server bound states
 * that bound exactly.
 */
export function formatByteLimit(bytes: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = bytes;
  let unit = 0;
  while (unit < units.length - 1 && value >= 1024 && value % 1024 === 0) {
    value /= 1024;
    unit += 1;
  }
  return `${value} ${units[unit]}`;
}

function parsedDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * A timestamp as the Settings page shows one: the viewer's locale date
 * and time. A missing one reads as `empty`, and one that does not parse
 * is shown as the server sent it rather than as "Invalid Date".
 */
export function formatDateTime(value: string | null | undefined, empty = 'never'): string {
  if (!value) return empty;
  return parsedDate(value)?.toLocaleString() ?? value;
}

/** The same, the date alone. */
export function formatDate(value: string | null | undefined, empty = '-'): string {
  if (!value) return empty;
  return parsedDate(value)?.toLocaleDateString() ?? value;
}
