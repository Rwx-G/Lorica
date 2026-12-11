// Rendered from lorica-api's `acme::expiry_tier` by
// lorica-api/tests/cert_tier_vectors.rs, which prints the whole file as it must
// read when the committed one differs. Replace the file with that output; never
// edit it by hand.

/** A certificate ending at `not_after`, seen at `now`, and the tier the server gives it. */
export interface CertTierVector {
  readonly now: string;
  readonly not_after: string;
  readonly warning_days: number;
  readonly critical_days: number;
  readonly tier: 'expired' | 'critical' | 'warning' | 'valid';
}

export const CERT_TIER_VECTORS: readonly CertTierVector[] = [
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-02-28T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'expired' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T11:59:59.999Z', warning_days: 30, critical_days: 7, tier: 'expired' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T12:00:00.001Z', warning_days: 30, critical_days: 7, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-08T11:59:59.999Z', warning_days: 30, critical_days: 7, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-08T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-09T11:59:59.999Z', warning_days: 30, critical_days: 7, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-09T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-31T11:59:59.999Z', warning_days: 30, critical_days: 7, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-31T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-04-01T11:59:59.999Z', warning_days: 30, critical_days: 7, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-04-01T12:00:00.000Z', warning_days: 30, critical_days: 7, tier: 'valid' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-02-28T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'expired' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T11:59:59.999Z', warning_days: 60, critical_days: 21, tier: 'expired' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-01T12:00:00.001Z', warning_days: 60, critical_days: 21, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-22T11:59:59.999Z', warning_days: 60, critical_days: 21, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-22T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-23T11:59:59.999Z', warning_days: 60, critical_days: 21, tier: 'critical' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-03-23T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-04-30T11:59:59.999Z', warning_days: 60, critical_days: 21, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-04-30T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-05-01T11:59:59.999Z', warning_days: 60, critical_days: 21, tier: 'warning' },
  { now: '2026-03-01T12:00:00.000Z', not_after: '2026-05-01T12:00:00.000Z', warning_days: 60, critical_days: 21, tier: 'valid' },
];
