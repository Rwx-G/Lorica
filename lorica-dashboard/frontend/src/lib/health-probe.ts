/**
 * The shortest pause, in seconds, between two health probes of one
 * backend, whatever its interval says: `MIN_PROBE_INTERVAL` in
 * `lorica/src/health.rs`, which `health-probe.test.ts` holds this to.
 * A shorter interval is accepted and stored, and probes at this pace.
 */
export const HEALTH_PROBE_MIN_INTERVAL_S = 5;
