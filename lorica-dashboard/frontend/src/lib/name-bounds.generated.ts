// Rendered from Rust by lorica-api/tests/name_bounds_fixture.rs, which
// prints the whole file as it must read when the committed one differs. Replace
// the file with that output; never edit it by hand.

// The length bounds and patterns the management API holds names to outside
// the settings document, by their Rust names (`lorica_api::users` and
// `lorica_config::validation::settings::bounds`).
/** The shortest username of a new account. */
export const USERNAME_MIN_LEN = 3;
/** The longest username of a new account. */
export const USERNAME_MAX_LEN = 32;
/** The longest name of a custom security header preset. */
export const SECURITY_PRESET_NAME_MAX_LEN = 64;
/** The regular expression the whole username of a new account matches, as an input's `pattern` takes it. */
export const USERNAME_PATTERN = "[a-z0-9][a-z0-9._\\-]*";
/** The regular expression the whole name of a custom security header preset matches, as an input's `pattern` takes it. */
export const SECURITY_PRESET_NAME_PATTERN = "[A-Za-z0-9_\\-]+";

/** A name, and whether the API's own validator accepts it. */
export interface NameVector {
  readonly input: string;
  readonly accepted: boolean;
}

export const USERNAME_VECTORS: readonly NameVector[] = [
  { input: "admin", accepted: true },
  { input: "ops.team-1", accepted: true },
  { input: "a_b", accepted: true },
  { input: "1abc", accepted: true },
  { input: "abc-", accepted: true },
  { input: "api-strict", accepted: true },
  { input: "A_1", accepted: false },
  { input: "Admin", accepted: false },
  { input: ".dot", accepted: false },
  { input: "-dash", accepted: false },
  { input: "_under", accepted: false },
  { input: "has space", accepted: false },
  { input: " api", accepted: false },
  { input: "tab\t", accepted: false },
  { input: "abc\n", accepted: false },
  { input: "café", accepted: false },
  { input: "abc!", accepted: false },
  { input: "a/b", accepted: false },
  { input: "a\\b", accepted: false },
  { input: "a,b", accepted: false },
  { input: "aa", accepted: false },
  { input: "aaa", accepted: true },
  { input: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", accepted: true },
  { input: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", accepted: false },
];

export const SECURITY_PRESET_NAME_VECTORS: readonly NameVector[] = [
  { input: "admin", accepted: true },
  { input: "ops.team-1", accepted: false },
  { input: "a_b", accepted: true },
  { input: "1abc", accepted: true },
  { input: "abc-", accepted: true },
  { input: "api-strict", accepted: true },
  { input: "A_1", accepted: true },
  { input: "Admin", accepted: true },
  { input: ".dot", accepted: false },
  { input: "-dash", accepted: true },
  { input: "_under", accepted: true },
  { input: "has space", accepted: false },
  { input: " api", accepted: false },
  { input: "tab\t", accepted: false },
  { input: "abc\n", accepted: false },
  { input: "café", accepted: false },
  { input: "abc!", accepted: false },
  { input: "a/b", accepted: false },
  { input: "a\\b", accepted: false },
  { input: "a,b", accepted: false },
  { input: "", accepted: false },
  { input: "a", accepted: true },
  { input: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", accepted: true },
  { input: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", accepted: false },
];
