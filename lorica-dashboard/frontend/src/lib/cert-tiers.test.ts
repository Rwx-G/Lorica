import { describe, it, expect } from 'vitest';

import { CERT_TIER_VECTORS } from './cert-tier-vectors.generated';
import { certExpiryTier, countByTier, daysLeft, type CertThresholds } from './cert-tiers';

const NOW = Date.parse('2026-12-11T12:00:00Z');
const DAY_MS = 86_400_000;
const thresholds: CertThresholds = { warningDays: 30, criticalDays: 7 };

/** An expiry `days` whole days and a few hours after `NOW`. */
function endingIn(days: number): string {
  return new Date(NOW + days * DAY_MS + 3_600_000).toISOString();
}

describe('daysLeft', () => {
  it('counts whole days, negative once the end has passed', () => {
    expect(daysLeft(endingIn(10), NOW)).toBe(10);
    expect(daysLeft(new Date(NOW - 3_600_000).toISOString(), NOW)).toBe(-1);
  });
});

describe('certExpiryTier', () => {
  it('reads an ended certificate as expired, whatever the thresholds', () => {
    expect(certExpiryTier(new Date(NOW - 1000).toISOString(), thresholds, NOW)).toBe('expired');
  });

  it('counts each threshold day inside its tier', () => {
    expect(certExpiryTier(endingIn(thresholds.criticalDays), thresholds, NOW)).toBe('critical');
    expect(certExpiryTier(endingIn(thresholds.criticalDays + 1), thresholds, NOW)).toBe('warning');
    expect(certExpiryTier(endingIn(thresholds.warningDays), thresholds, NOW)).toBe('warning');
    expect(certExpiryTier(endingIn(thresholds.warningDays + 1), thresholds, NOW)).toBe('valid');
  });

  it('follows the thresholds it is given, not a fixed window', () => {
    const wide: CertThresholds = { warningDays: 60, criticalDays: 20 };
    expect(certExpiryTier(endingIn(45), wide, NOW)).toBe('warning');
    expect(certExpiryTier(endingIn(15), wide, NOW)).toBe('critical');
  });
});

describe('countByTier', () => {
  it('counts every certificate once, in its own tier', () => {
    const certs = [-2, 3, 20, 25, 90].map((days) => ({ not_after: endingIn(days) }));
    expect(countByTier(certs, thresholds, NOW)).toEqual({ expired: 1, critical: 1, warning: 2, valid: 1 });
  });
});

describe('certExpiryTier against the server', () => {
  // Rendered from lorica-api's `expiry_tier`, the tiering `GET /status`
  // and the expiry reminders count with, so the badge cannot call a
  // certificate critical that the Overview counts as warning.
  it.each(CERT_TIER_VECTORS)('tiers $not_after seen at $now on $warning_days/$critical_days days as $tier', (vector) => {
    const thresholds: CertThresholds = { warningDays: vector.warning_days, criticalDays: vector.critical_days };
    expect(certExpiryTier(vector.not_after, thresholds, Date.parse(vector.now))).toBe(vector.tier);
  });
});
