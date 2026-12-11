// Rendered from Rust by lorica-api/tests/name_bounds_fixture.rs, which
// prints the whole file as it must read when the committed one differs. Replace
// the file with that output; never edit it by hand.

// The length bounds the management API holds names to outside the settings
// document, by their Rust names (`lorica_api::users` and
// `lorica_config::validation::settings::bounds`).
/** The shortest username of a new account. */
export const USERNAME_MIN_LEN = 3;
/** The longest username of a new account. */
export const USERNAME_MAX_LEN = 32;
/** The longest name of a custom security header preset. */
export const SECURITY_PRESET_NAME_MAX_LEN = 64;
