/**
 * The colour of a host usage figure (CPU, memory, disk), one scale for
 * the System page's gauges and the Overview, which used to disagree on
 * when memory turns orange. The critical threshold is also where the
 * Overview starts listing a full disk as needing attention.
 */

/** At or above this percent a usage figure reads as a warning. */
export const USAGE_WARNING_PERCENT = 70;

/** At or above this percent a usage figure reads as critical. */
export const USAGE_CRITICAL_PERCENT = 90;

/** A usage figure's colour, named as the theme's `--color-*` variables are. */
export type UsageTone = 'green' | 'orange' | 'red';

/** The colour of a usage figure of `percent`. */
export function usageTone(percent: number): UsageTone {
  if (percent >= USAGE_CRITICAL_PERCENT) return 'red';
  if (percent >= USAGE_WARNING_PERCENT) return 'orange';
  return 'green';
}
