//! The write rules every writer of a route, of the global settings or of
//! a certificate's domain is held to: the management API's handlers call them field by field, the
//! TOML import calls them on whole rows, so a file cannot store what the
//! API would refuse. Each refusal is the operator-facing reason, naming
//! the field.

pub mod certificate;
pub mod references;
pub mod route;
pub mod settings;
