#![deny(clippy::all)]
#![deny(unsafe_code)]
#![warn(missing_docs)]
// `settings::settings_schema` is one `serde_json::json!` literal, one
// entry per setting, and the macro recurses once per token tree: past
// the default limit of 128 adding a setting stops the crate compiling.
#![recursion_limit = "256"]

//! REST management API for the Lorica reverse proxy.
//!
//! Hosts the axum router, the [`AppState`] shared with handlers, the
//! ACME / mTLS provisioning logic, the forward-auth and WAF management
//! endpoints, and the Prometheus `/metrics` surface. The proxy hot
//! path lives in the top-level `lorica` crate; this crate is the
//! management plane only.
//!
//! [`AppState`]: crate::server::AppState

pub mod acme;
pub mod adcs;
pub mod ai_crawlers;
pub mod audit;
pub mod auth;
pub mod automation;
pub mod automation_tokens;
pub mod backends;
pub mod ban;
pub mod cache;
pub mod capture;
pub mod capture_ring;
pub mod cert_export;
pub mod cert_metadata;
pub mod certificates;
pub mod cluster;
pub mod config;
pub mod connections;
pub mod db;
pub mod dns_providers;
pub mod error;
pub mod extract;
pub mod granted_names;
pub mod loadtest;
pub mod log_sinks;
pub mod log_store;
pub mod log_writer;
pub mod logs;
pub mod management_tls;
pub mod metrics;
pub mod middleware;
pub mod notification_acknowledgement;
pub mod notification_deliveries;
pub mod oidc_issuers;
pub mod password_policy;
pub mod preview;
pub mod probes;
pub mod route_protection_records;
pub mod routes;
pub mod security_summary;
/// Axum router + shared `AppState` construction.
pub mod server;
pub mod settings;
pub mod shutdown;
pub mod sla;
pub mod status;
/// The stream plane as the API reads it: bind states, the fd budget
/// check of stream writes and its view (Story 12.2).
pub mod stream_budget;
pub mod stream_logs;
pub mod stream_metrics;
pub mod streams;
pub mod system;
pub mod target;
pub mod traffic_history;
/// Hot binary-upgrade verification + staging (Story 8.4).
pub mod upgrade;
pub mod users;
pub mod vocabulary;
pub mod waf;
pub mod workers;

#[cfg(test)]
mod tests;
