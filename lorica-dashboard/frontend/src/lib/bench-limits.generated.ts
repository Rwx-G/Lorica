// Rendered from Rust by lorica-api/tests/bench_limits_fixture.rs, which
// prints the whole file as it must read when the committed one differs. Replace
// the file with that output; never edit it by hand.

// The bounds the management API holds backends, active probes and load tests
// to, by their Rust names (`lorica_config::models` and
// `lorica_config::validation::backend`).
/** The lowest load-balancing weight of a backend. */
export const BACKEND_WEIGHT_MIN = 1;
/** The highest load-balancing weight of a backend. */
export const BACKEND_WEIGHT_MAX = 1000;
/** The shortest health check interval of a backend (s). */
export const BACKEND_HEALTH_CHECK_INTERVAL_S_MIN = 1;
/** The longest health check interval of a backend (s). */
export const BACKEND_HEALTH_CHECK_INTERVAL_S_MAX = 3600;
/** The longest path of a backend's HTTP health check (bytes). */
export const HEALTH_CHECK_PATH_MAX_BYTES = 1024;
/** The shortest interval between two runs of an active probe (s). */
export const PROBE_INTERVAL_S_MIN = 5;
/** The longest interval between two runs of an active probe (s). */
export const PROBE_INTERVAL_S_MAX = 3600;
/** The shortest timeout of one active probe run (ms). */
export const PROBE_REQUEST_TIMEOUT_MS_MIN = 1000;
/** The longest timeout of one active probe run (ms). */
export const PROBE_REQUEST_TIMEOUT_MS_MAX = 60000;
/** The lowest status an active probe may expect. */
export const PROBE_EXPECTED_STATUS_MIN = 100;
/** The highest status an active probe may expect. */
export const PROBE_EXPECTED_STATUS_MAX = 599;
/** The longest request path of an active probe (bytes). */
export const PROBE_PATH_MAX_BYTES = 1024;
/** The fewest concurrent virtual users of a load test. */
export const LOAD_TEST_CONCURRENCY_MIN = 1;
/** The most concurrent virtual users of a load test. */
export const LOAD_TEST_CONCURRENCY_MAX = 10000;
/** The lowest target rate of a load test (requests per second). */
export const LOAD_TEST_RPS_MIN = 1;
/** The highest target rate of a load test (requests per second). */
export const LOAD_TEST_RPS_MAX = 100000;
/** The shortest load test (s). */
export const LOAD_TEST_DURATION_S_MIN = 1;
/** The longest load test (s). */
export const LOAD_TEST_DURATION_S_MAX = 3600;
/** The lowest auto-abort error rate of a load test (%). */
export const LOAD_TEST_ERROR_THRESHOLD_PCT_MIN = 0;
/** The highest auto-abort error rate of a load test (%). */
export const LOAD_TEST_ERROR_THRESHOLD_PCT_MAX = 100;
/** The HTTP methods an active probe may issue. */
export const PROBE_METHODS = ['GET', 'HEAD', 'POST'] as const;
/** The HTTP methods a load test may send. */
export const LOAD_TEST_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD'] as const;
