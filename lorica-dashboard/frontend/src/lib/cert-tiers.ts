/**
 * How close a certificate is to its end, by the two thresholds the
 * settings hold (`cert_warning_days`, `cert_critical_days`), the ones
 * the expiry alert reads. The per-certificate badge tiers through here;
 * the counts the Overview shows are the server's (`GET /status`). The
 * two implementations are held together by `cert-tier-vectors.generated.ts`,
 * rendered from the server's tiering and replayed in the tests.
 */

/** A certificate's expiry tier, worst first. */
export type CertExpiryTier = 'expired' | 'critical' | 'warning' | 'valid';

/** The settings' thresholds, in days before the end of validity. */
export interface CertThresholds {
  warningDays: number;
  criticalDays: number;
}

const DAY_MS = 86_400_000;

/** Whole days left before `notAfter`, negative once it has passed. */
export function daysLeft(notAfter: string, now: number = Date.now()): number {
  return Math.floor((Date.parse(notAfter) - now) / DAY_MS);
}

/**
 * The tier of a certificate ending at `notAfter`. A threshold day itself
 * counts inside the tier, as the expiry alert counts it.
 */
export function certExpiryTier(
  notAfter: string,
  thresholds: CertThresholds,
  now: number = Date.now(),
): CertExpiryTier {
  const days = daysLeft(notAfter, now);
  if (days < 0) return 'expired';
  if (days <= thresholds.criticalDays) return 'critical';
  if (days <= thresholds.warningDays) return 'warning';
  return 'valid';
}
