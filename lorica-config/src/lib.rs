#![deny(clippy::all)]
#![deny(unsafe_code)]
#![warn(missing_docs)]

//! Configuration state and persistence for the Lorica reverse proxy.
//!
//! Hosts the SQLite-backed [`ConfigStore`], the serializable [`models`]
//! that describe routes / backends / certificates / notifications, the
//! typed [`ConfigError`], and the crypto primitives used to protect
//! sensitive fields at rest.

/// Cross-crate single source of truth for the AI / LLM crawler
/// built-in registry data and baseline-UA corpus (Story 8.2).
pub mod ai_crawler_registry;
/// Byte-stable canonical config encoder for cluster drift detection
/// and replication (Epic 9).
pub mod canonical;
/// The one definition of an operator-supplied CIDR entry, plus the
/// pure connection-filter policy built on it.
pub mod connection_filter;
/// AES-GCM encryption primitives for sensitive fields at rest.
pub mod crypto;
/// Typed diff between two configuration snapshots.
pub mod diff;
/// `ConfigError` and the crate-wide `Result` alias.
pub mod error;
/// TOML / JSON dump of the current config state.
pub mod export;
/// Whether a host name is an IP address, as a browser's URL parser
/// reads it: the one rule routes, grants and AD CS suffixes share.
pub mod host_shape;
/// Import path complementing `export` (schema-validated, round-trip).
pub mod import;
/// The reserved-port and listen-address rule shared by the CLI, the
/// control plane's stream conflict check and the stream bind.
pub mod listen_ports;
/// What a local stream backend is: loopback, unspecified, link-local
/// and `localhost` names (Story 12.3, D-m).
pub mod local_address;
/// Serialisable model types (routes, backends, certs, settings, ...).
pub mod models;
/// Which route serves a request's host and path: the proxy's selection,
/// shared with the automation plane's write guard.
pub mod route_selection;
/// SQLite-backed `ConfigStore` and its per-table helper modules.
pub mod store;
pub mod validation;

#[cfg(test)]
mod tests;

pub use canonical::{
    canonical_bytes, canonical_config, canonical_hash, decode_canonical, CanonicalCaptureRule,
    CanonicalConfig, CanonicalGlobalSettings, CanonicalWafRule, CANONICAL_FORMAT_VERSION,
};
pub use connection_filter::{
    parse_cidr, resolve_forwarded_client_ip, resolve_forwarded_client_ip_strings, validate_cidr,
    validate_cidr_list, ConnectionFilterPolicy,
};
pub use crypto::EncryptionKey;
pub use error::{ConfigError, Result};
pub use store::bot_stash::{BotStashEntry, BotStashInsertOutcome};
pub use store::{ConfigStore, HostnameClaim, ReplicaError, ReplicaOutcome, TelemetryCursor};
