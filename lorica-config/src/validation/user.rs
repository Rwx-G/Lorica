//! The rules an account is held to, by the users handlers and by the
//! TOML import.

use std::sync::LazyLock;

use regex::Regex;

/// Shortest username an account may be created with.
pub const USERNAME_MIN_LEN: usize = 3;

/// Longest username an account may be created with. Every character
/// [`USERNAME_PATTERN`] accepts is ASCII, so it is a count of bytes as
/// much as of characters.
pub const USERNAME_MAX_LEN: usize = 32;

/// The regular expression a whole username matches: a lowercase ASCII
/// letter or digit, then lowercase letters, digits, `.`, `_` and `-`.
/// The dashboard's username field takes the same text as its `pattern`,
/// which a browser compiles with the `v` flag (`-` escaped in a class),
/// so it is written in what both dialects read alike.
pub const USERNAME_PATTERN: &str = "[a-z0-9][a-z0-9._\\-]*";

/// What every hash `lorica-api` stores starts with: the PHC string of an
/// Argon2 variant.
const PASSWORD_HASH_PREFIX: &str = "$argon2";

/// Refuse a username a new account may not take: shorter than
/// [`USERNAME_MIN_LEN`], longer than [`USERNAME_MAX_LEN`], or not
/// matching [`USERNAME_PATTERN`] as a whole.
///
/// # Errors
///
/// The rule broken.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::user::validate_username;
/// assert!(validate_username("ops.team-1").is_ok());
/// assert!(validate_username("Admin").is_err());
/// ```
pub fn validate_username(username: &str) -> Result<(), String> {
    static WHOLE_USERNAME: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(&format!("^(?:{USERNAME_PATTERN})$")).ok());
    let len = username.chars().count();
    if !(USERNAME_MIN_LEN..=USERNAME_MAX_LEN).contains(&len) {
        return Err(format!(
            "username must be {USERNAME_MIN_LEN}-{USERNAME_MAX_LEN} characters"
        ));
    }
    if !WHOLE_USERNAME
        .as_ref()
        .is_some_and(|whole| whole.is_match(username))
    {
        return Err(
            "username must be lowercase alphanumeric plus '._-', starting alphanumeric".into(),
        );
    }
    Ok(())
}

/// Refuse a stored password hash no login could verify: anything but an
/// Argon2 PHC string. A password written there in clear, the likely
/// mistake in a file edited by hand, would be stored as it is and would
/// answer every login of the account with an internal error.
///
/// # Errors
///
/// The rule broken, never the value.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::user::validate_password_hash;
/// assert!(validate_password_hash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA").is_ok());
/// assert!(validate_password_hash("a password").is_err());
/// ```
pub fn validate_password_hash(hash: &str) -> Result<(), String> {
    if hash.starts_with(PASSWORD_HASH_PREFIX) {
        return Ok(());
    }
    Err(format!(
        "password_hash must be an Argon2 PHC string, starting with '{PASSWORD_HASH_PREFIX}'"
    ))
}
