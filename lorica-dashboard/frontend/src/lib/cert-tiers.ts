/**
 * How close a certificate is to its end, by the two thresholds the
 * settings hold (`cert_warning_days`, `cert_critical_days`), the ones
 * the expiry alert reads. The Certificates page's badge and the Overview
 * both tier through here, so the two cannot disagree on which
 * certificate is critical.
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

/** How many of `certificates` fall in each tier. */
export function countByTier(
  certificates: readonly { not_after: string }[],
  thresholds: CertThresholds,
  now: number = Date.now(),
): Record<CertExpiryTier, number> {
  const counts: Record<CertExpiryTier, number> = { expired: 0, critical: 0, warning: 0, valid: 0 };
  for (const cert of certificates) counts[certExpiryTier(cert.not_after, thresholds, now)] += 1;
  return counts;
}
