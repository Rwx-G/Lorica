// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use tracing::info;

const DEFAULT_DATA_DIR: &str = "/var/lib/lorica";

const DEFAULT_MANAGEMENT_PORT: u16 = 9443;
const DEFAULT_HTTP_PORT: u16 = 8080;
const DEFAULT_HTTPS_PORT: u16 = 8443;

/// How many worker processes to run.
///
/// Parsed from `--workers`: `0` (the dev default) keeps single-process
/// mode; `auto` (the packaged default, so the hot-upgrade handoff is a
/// real multi-process swap - audit H1) runs one worker per CPU core; a
/// positive integer runs exactly that many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Workers {
    /// Single-process mode (`--workers 0`).
    Single,
    /// One worker per CPU core (`--workers auto`).
    Auto,
    /// A fixed worker count (`--workers N`, N >= 1).
    Fixed(usize),
}

impl Workers {
    /// True when Lorica runs as a supervisor with separate worker
    /// processes (the only mode where a hot binary upgrade can hand off
    /// listening sockets to a new supervisor).
    pub(crate) fn is_multi_process(self) -> bool {
        !matches!(self, Workers::Single)
    }

    /// Concrete worker count: `0` for single-process, the CPU-core count
    /// for `auto`, or the fixed value.
    pub(crate) fn resolved(self) -> usize {
        match self {
            Workers::Single => 0,
            Workers::Auto => lorica_worker::manager::WorkerConfig::default_worker_count(),
            Workers::Fixed(n) => n,
        }
    }
}

/// `--workers` value parser: `auto`, `0`, or a positive integer.
fn parse_workers(s: &str) -> Result<Workers, String> {
    if s.eq_ignore_ascii_case("auto") {
        return Ok(Workers::Auto);
    }
    match s.parse::<usize>() {
        Ok(0) => Ok(Workers::Single),
        Ok(n) => Ok(Workers::Fixed(n)),
        Err(_) => Err(format!(
            "expected `auto`, `0`, or a positive integer, got `{s}`"
        )),
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "lorica",
    version,
    about = "A modern, secure, dashboard-first reverse proxy built in Rust."
)]
pub(crate) struct Cli {
    /// Data directory for configuration state and database
    #[arg(long, default_value = DEFAULT_DATA_DIR)]
    pub(crate) data_dir: String,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    pub(crate) log_level: String,

    /// Log format: "json" (default) or "text"
    #[arg(long, default_value = "json", value_parser = clap::builder::PossibleValuesParser::new(["json", "text"]))]
    pub(crate) log_format: String,

    /// Path to a log file. When set, logs are written to this file in
    /// addition to stdout. The file is appended to (not truncated).
    #[arg(long)]
    pub(crate) log_file: Option<String>,

    /// Management port (localhost only)
    #[arg(long, default_value_t = DEFAULT_MANAGEMENT_PORT)]
    pub(crate) management_port: u16,

    /// HTTP proxy listen port
    #[arg(long, default_value_t = DEFAULT_HTTP_PORT)]
    pub(crate) http_port: u16,

    /// HTTPS proxy listen port
    #[arg(long, default_value_t = DEFAULT_HTTPS_PORT)]
    pub(crate) https_port: u16,

    /// Path to a CRL (Certificate Revocation List) file in PEM or DER format.
    /// When set, upstream server certificates are checked against this CRL.
    /// An updated file is picked up without a restart: upstream TLS
    /// connections re-check its modification time periodically and reload
    /// it when it changed.
    #[arg(long)]
    pub(crate) upstream_crl_file: Option<String>,

    /// Number of worker processes: `auto` (one per CPU core), `0`
    /// (single-process mode, the default), or a positive integer.
    #[arg(long, default_value = "0", value_parser = parse_workers)]
    pub(crate) workers: Workers,

    /// Internal: set only when an outgoing supervisor exec's this process
    /// during a hot upgrade (Story 8.4). Adopts the inherited listening
    /// sockets from the upgrade transfer socket instead of binding fresh
    /// ones. Operators never pass this directly; it is hidden from help.
    #[arg(long, hide = true)]
    pub(crate) hot_upgrade: bool,

    /// Cluster-plane listen address as an explicit `host:port`
    /// (Story 9.2, opt-in; the plane is disabled when absent). A bare
    /// port is refused; a wildcard host (`0.0.0.0` / `::`) is refused
    /// unless `--cluster-listen-any` is also passed; the management
    /// port is refused. See docs/cluster.md.
    #[arg(long)]
    pub(crate) cluster_listen: Option<String>,

    /// Explicitly allow a wildcard host in `--cluster-listen` (and in
    /// `--cluster-enrollment-listen`). Without it a fleet listener
    /// can never be exposed on every interface by accident.
    #[arg(long)]
    pub(crate) cluster_listen_any: bool,

    /// Enrollment listener bind as an explicit `host:port`. Defaults
    /// to the `--cluster-listen` host on the next port; set it to put
    /// the only unauthenticated surface on a different interface
    /// (an admin VLAN) than the operational plane.
    #[arg(long)]
    pub(crate) cluster_enrollment_listen: Option<String>,

    /// Hostname or IP followers dial to reach this control plane
    /// (the SAN on its TLS certificate). Defaults to the
    /// `--cluster-listen` host; required whenever followers reach the
    /// control plane through DNS, NAT or a load balancer.
    #[arg(long)]
    pub(crate) cluster_advertise: Option<String>,

    /// Enrolled nodes become `Active` immediately instead of waiting
    /// for a SuperAdmin to activate them (Story 9.3 AC #5). Off by
    /// default: a redeemed token is a Pending node with no
    /// configuration until an operator looks at it.
    #[arg(long)]
    pub(crate) cluster_auto_activate: bool,

    /// Automation API listen address as an explicit `host:port`
    /// (Story 10.3, opt-in; the API is disabled when absent). A bare
    /// port is refused; a wildcard host (`0.0.0.0` / `::`) is refused
    /// unless `--automation-listen-any` is also passed; the management,
    /// proxy and cluster-plane ports are refused.
    #[arg(long)]
    pub(crate) automation_listen: Option<String>,

    /// Explicitly allow a wildcard host in `--automation-listen`.
    /// Without it the automation API can never be exposed on every
    /// interface by accident.
    #[arg(long)]
    pub(crate) automation_listen_any: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum Commands {
    /// Run as a worker process (internal - launched by supervisor)
    Worker {
        /// Worker ID assigned by the supervisor
        #[arg(long)]
        id: u32,

        /// File descriptor for the command socketpair (receives listen FDs)
        #[arg(long)]
        cmd_fd: i32,

        /// Data directory path
        #[arg(long)]
        data_dir: String,

        /// HTTPS port (0 = no TLS)
        #[arg(long, default_value = "0")]
        https_port: u16,

        /// Log level
        #[arg(long, default_value = "info")]
        log_level: String,

        /// Log format (json or text)
        #[arg(long, default_value = "json", value_parser = clap::builder::PossibleValuesParser::new(["json", "text"]))]
        log_format: String,

        /// Log file path
        #[arg(long)]
        log_file: Option<String>,

        /// Path to upstream CRL file (passed from supervisor)
        #[arg(long)]
        upstream_crl_file: Option<String>,

        /// The node's reserved listener ports (passed from supervisor),
        /// as `reserved_ports_arg` writes them: the stream engine never
        /// connects to them on this node (Story 12.3 D-m)
        #[arg(long, value_parser = parse_reserved_ports_arg)]
        reserved_ports: Option<ReservedPorts>,
    },
    /// Rotate the encryption key (re-encrypts all secrets in the database)
    RotateKey {
        /// Path to the new encryption key file (32 bytes, generated if missing)
        #[arg(long)]
        new_key_file: String,
    },
    /// Remove an IP from the auto-ban list
    Unban {
        /// IP address to unban
        ip: String,

        /// Admin username
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the admin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the admin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// Admin password on the command line (discouraged: argv is
        /// visible to every local process and lands in shell history;
        /// `LORICA_ADMIN_PASSWORD` is also read).
        #[arg(long)]
        password: Option<String>,
    },
    /// Upload a new signed `lorica` binary to the running instance and
    /// trigger a zero-downtime hot upgrade (Story 8.4). The node's
    /// upgrade preview is printed to stderr first (Story 12.11).
    Upgrade {
        /// Path to the new `lorica` executable to install.
        #[arg(long, required_unless_present = "preview")]
        binary: Option<String>,

        /// Print what an upgrade would do on this node (drain delay,
        /// streams and their open connections) and exit without
        /// uploading.
        #[arg(long)]
        preview: bool,

        /// Path to the detached Ed25519 signature (128 hex chars).
        /// Defaults to `<binary>.sig`.
        #[arg(long)]
        signature: Option<String>,

        /// Admin username
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the admin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the admin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// Admin password on the command line (discouraged; see `unban`).
        #[arg(long)]
        password: Option<String>,
    },
    /// Cluster-plane management commands (Story 9.2).
    Cluster {
        #[command(subcommand)]
        action: ClusterAction,
    },
    /// Automation-plane management commands (Story 10.3).
    Automation {
        #[command(subcommand)]
        action: AutomationAction,
    },
    /// Management MCP server commands (Epic 11).
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum McpAction {
    /// Tokens for the MCP server's tiers.
    Token {
        #[command(subcommand)]
        action: McpTokenAction,
    },
}

/// `--tier`'s accepted values, read from the MCP crate's tier table so
/// the help lists exactly the tiers the server knows.
pub(crate) fn tier_parser() -> impl clap::builder::TypedValueParser<Value = lorica_mcp::Tier> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(lorica_mcp::Tier::ALL.map(lorica_mcp::Tier::as_str))
        .try_map(|value| value.parse::<lorica_mcp::Tier>())
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum McpTokenAction {
    /// Mint a token carrying exactly one MCP tier's scopes, print it
    /// once on standard output, and print what the tier can do on
    /// standard error.
    ///
    /// A thin front end over `lorica automation token create`, not an
    /// alternative to it: the tier is resolved to its scope set from
    /// the MCP server's own tier table, and the token is minted through
    /// the same management request, audited the same way, as that
    /// command mints any other. The blast radius printed beside it is
    /// derived from the same table and the tool catalogue when it is
    /// printed.
    Create {
        /// The tier the token serves.
        #[arg(long, value_parser = tier_parser())]
        tier: lorica_mcp::Tier,

        /// Operator-facing label for the token. Defaults to
        /// `mcp-<tier>`.
        #[arg(long)]
        name: Option<String>,

        /// A hostname pattern the token may claim. Required, at least
        /// once, for the config tier, whose write tools are bounded by
        /// it; refused for a tier none of whose scopes it bounds.
        #[arg(long = "hostname")]
        hostnames: Vec<String>,

        /// A CIDR (or bare address) the token may point a hostname at.
        /// Same rule as `--hostname`.
        #[arg(long = "backend-cidr")]
        backend_cidrs: Vec<String>,

        /// The token's own lifetime in days. Defaults to the tier's own
        /// lifetime, which the tier table sets shorter the further a
        /// tier reaches and the command prints with the blast radius.
        /// The node refuses a settings:write token (the admin tier)
        /// past its ceiling whatever is asked here.
        #[arg(long)]
        lifetime_days: Option<i64>,

        /// SuperAdmin username on the local management API.
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the SuperAdmin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the SuperAdmin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// SuperAdmin password on the command line (discouraged; see
        /// `automation token create`).
        #[arg(long)]
        password: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum AutomationAction {
    /// Automation token management.
    Token {
        #[command(subcommand)]
        action: AutomationTokenAction,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum AutomationTokenAction {
    /// Mint a scoped automation token through the local management
    /// API (SuperAdmin). The token is printed once on standard
    /// output, alone, so the command can be piped straight into a
    /// file or a secret store.
    ///
    /// There is deliberately NO `--token` flag on this command, and
    /// none should be added. The secret is only ever an OUTPUT here:
    /// nothing about minting requires the operator to supply one, so
    /// there is nothing to keep off argv on the way in. The command
    /// that CONSUMES a token is the automation's own client, and that
    /// one reads it from a file, standard input or the environment.
    Create {
        /// Operator-facing label for the token.
        #[arg(long)]
        name: String,

        /// A scope the token carries. Repeat the flag for each one;
        /// at least one is required. The accepted spellings are the
        /// `AutomationScope` enum's, listed in `docs/automation.md`
        /// under "Static tokens"; the node refuses any other.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,

        /// A hostname pattern the token may claim. Repeat the flag
        /// for each one. An exact name or a single leading `*.`
        /// wildcard. At least one is required when a scope is bounded
        /// by the grants (the write scopes other than `settings:write`)
        /// and none is accepted otherwise: a grant on a token whose
        /// every path ignores it would only read as a blast radius.
        #[arg(long = "hostname")]
        hostnames: Vec<String>,

        /// A CIDR (or bare address) the token may point a hostname
        /// at. Repeat the flag for each one. Same rule as `--hostname`.
        #[arg(long = "backend-cidr")]
        backend_cidrs: Vec<String>,

        /// Ceiling, in seconds, on the lifetime any environment this
        /// token creates may request. Defaults to seven days.
        #[arg(long)]
        max_ttl_seconds: Option<u32>,

        /// The token's own lifetime in days. Defaults to the node's
        /// default token lifetime; a token carrying settings:write is
        /// refused past a much shorter ceiling, so name one for it.
        #[arg(long)]
        lifetime_days: Option<i64>,

        /// SuperAdmin username on the local management API.
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the SuperAdmin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the SuperAdmin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// SuperAdmin password on the command line (discouraged: it
        /// mints a credential, and argv is readable through /proc and
        /// lands in shell history; `LORICA_ADMIN_PASSWORD` is also
        /// read).
        #[arg(long)]
        password: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ClusterAction {
    /// Initialise this node as a cluster control plane: generate the
    /// cluster CA and persist it in the configuration database (the
    /// CA private key is encrypted at rest under the node master
    /// key; see docs/cluster.md for what that implies).
    Init {
        /// Common name recorded on the generated CA certificate.
        #[arg(long, default_value = "Lorica Cluster CA")]
        common_name: String,
    },
    /// Join a fleet (Story 9.3): redeem a join token on the control
    /// plane's enrollment listener and persist this node's fleet
    /// identity. The token is read from `--token-file`,
    /// `--token-stdin` or `LORICA_JOIN_TOKEN`, never from the command
    /// line. Restart lorica afterwards to start the cluster session.
    Join {
        /// The control plane's operational `host:port`
        /// (its `--cluster-listen` bind or the name it advertises).
        #[arg(long)]
        control_plane: String,

        /// The enrollment listener's `host:port`; defaults to the
        /// control-plane host on the next port.
        #[arg(long)]
        enrollment: Option<String>,

        /// Display name for this node; defaults to the hostname.
        #[arg(long)]
        name: Option<String>,

        /// Read the join token from this file.
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,

        /// Read the join token from standard input.
        #[arg(long)]
        token_stdin: bool,

        /// Name the control-plane certificate must carry in its SAN;
        /// defaults to the `--control-plane` host.
        #[arg(long)]
        server_name: Option<String>,
    },
    /// Leave the fleet (Story 9.3 AC #13): wipe this node's fleet
    /// identity. Authorised either by a SuperAdmin credential on the
    /// local management API (the running instance tells the control
    /// plane, wipes and audits) or, without credentials, by proof
    /// that the control plane already deregistered this node (it
    /// refuses the node's certificate).
    Leave {
        /// SuperAdmin username on the local management API.
        #[arg(long)]
        user: Option<String>,

        /// Read the SuperAdmin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the SuperAdmin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// SuperAdmin password on the command line (discouraged: argv
        /// is visible to every local process and lands in shell
        /// history; `LORICA_ADMIN_PASSWORD` is also read).
        #[arg(long)]
        password: Option<String>,
    },
    /// Print this node's fleet role (Story 9.3 AC #14): the persisted
    /// facts always, the live connection state and roster when
    /// management credentials are passed.
    Status {
        /// Username on the local management API (Viewer+).
        #[arg(long)]
        user: Option<String>,

        /// Read the password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// Password on the command line (discouraged; see `leave`).
        #[arg(long)]
        password: Option<String>,
    },
    /// Re-enable local configuration mutations on a follower for a
    /// bounded window (Story 9.4 AC #11). A follower normally refuses
    /// every configuration change: the control plane owns it. Use this
    /// when the control plane is unreachable and an edge needs an
    /// emergency change. Everything changed locally is reconciled away
    /// when the window ends.
    BreakGlass {
        /// Window length in seconds (max 86400). Ignored with --close.
        #[arg(long, default_value_t = 3600)]
        duration: u64,

        /// Close the window now instead of opening one.
        #[arg(long)]
        close: bool,

        /// SuperAdmin username on the local management API.
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the SuperAdmin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the SuperAdmin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// SuperAdmin password on the command line (discouraged; see
        /// `leave`).
        #[arg(long)]
        password: Option<String>,
    },
    /// Mint a join token on this control plane through the local
    /// management API (SuperAdmin). The token is printed once, apart
    /// from the command that consumes it.
    Token {
        /// Lifetime in seconds (default 3600, max 86400).
        #[arg(long)]
        ttl_seconds: Option<u64>,

        /// The node name this token may enrol. Required: route
        /// selectors resolve against this name to decide which node
        /// receives which private key, so the token, not the joining
        /// machine, decides which name may be claimed.
        #[arg(long)]
        node_name: String,

        /// Bind the token to this source CIDR.
        #[arg(long)]
        source_cidr: Option<String>,

        /// SuperAdmin username
        #[arg(long, default_value = "admin")]
        user: String,

        /// Read the SuperAdmin password from this file (preferred).
        #[arg(long, value_name = "PATH")]
        password_file: Option<PathBuf>,

        /// Read the SuperAdmin password from standard input.
        #[arg(long)]
        password_stdin: bool,

        /// SuperAdmin password on the command line (discouraged: it
        /// mints the credentials AC #6 keeps off argv; see `leave`).
        #[arg(long)]
        password: Option<String>,
    },
}

impl Cli {
    /// Reconstruct the argv for a hot-upgrade child supervisor from this
    /// process's live CLI (audit M2). Deriving it from `self` rather than
    /// a hand-copied subset of scalar fields means a new runtime-affecting
    /// flag is inherited by the child by editing this one method (co-located
    /// with the struct), not by remembering to touch a snapshot block in
    /// `supervisor.rs`. `staged_binary` becomes `argv[0]`; `resolved_workers`
    /// is the concrete worker count the parent already resolved (so the
    /// child does not re-resolve `auto` to a possibly different core count);
    /// `--hot-upgrade` is always set so the child adopts the inherited
    /// listening sockets.
    pub(crate) fn hot_upgrade_argv(
        &self,
        staged_binary: &str,
        resolved_workers: usize,
    ) -> Vec<String> {
        let mut argv: Vec<String> = vec![
            staged_binary.to_string(),
            "--data-dir".to_string(),
            self.data_dir.clone(),
            "--log-level".to_string(),
            self.log_level.clone(),
            "--log-format".to_string(),
            self.log_format.clone(),
            "--management-port".to_string(),
            self.management_port.to_string(),
            "--http-port".to_string(),
            self.http_port.to_string(),
            "--https-port".to_string(),
            self.https_port.to_string(),
            "--workers".to_string(),
            resolved_workers.to_string(),
            "--hot-upgrade".to_string(),
        ];
        if let Some(ref log_file) = self.log_file {
            argv.push("--log-file".to_string());
            argv.push(log_file.clone());
        }
        if let Some(ref crl) = self.upstream_crl_file {
            argv.push("--upstream-crl-file".to_string());
            argv.push(crl.clone());
        }
        if let Some(ref cluster_listen) = self.cluster_listen {
            argv.push("--cluster-listen".to_string());
            argv.push(cluster_listen.clone());
        }
        if self.cluster_listen_any {
            argv.push("--cluster-listen-any".to_string());
        }
        if let Some(ref enrollment) = self.cluster_enrollment_listen {
            argv.push("--cluster-enrollment-listen".to_string());
            argv.push(enrollment.clone());
        }
        if let Some(ref advertise) = self.cluster_advertise {
            argv.push("--cluster-advertise".to_string());
            argv.push(advertise.clone());
        }
        if self.cluster_auto_activate {
            argv.push("--cluster-auto-activate".to_string());
        }
        if let Some(ref automation_listen) = self.automation_listen {
            argv.push("--automation-listen".to_string());
            argv.push(automation_listen.clone());
        }
        if self.automation_listen_any {
            argv.push("--automation-listen-any".to_string());
        }
        argv
    }
}

/// The validated cluster-plane binds (Story 9.2 AC #11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClusterBinds {
    /// The mandatory-mTLS operational listener.
    pub operational: std::net::SocketAddr,
    /// The token-gated enrollment listener (explicit or derived as
    /// operational host, port + 1).
    pub enrollment: std::net::SocketAddr,
    /// The name followers dial, placed in the control-plane leaf's
    /// SAN (explicit `--cluster-advertise` or the operational host).
    pub advertise_host: String,
}

/// Ports a listener must never share. The type and its clash rule live
/// in `lorica-config` since Story 12.1, so the control plane checks a
/// stream's ports by the same rule this CLI checks a listener by.
pub(crate) use lorica_config::listen_ports::ReservedPorts;

/// The text of a port slot `reserved_ports_arg` leaves empty.
const NO_PORT: &str = "-";

/// `reserved` as the worker's `--reserved-ports` value: the management,
/// HTTP and HTTPS ports, then the cluster, enrollment and automation
/// ports or `-` for a listener that is off, comma-separated.
/// [`parse_reserved_ports_arg`] reads it back.
pub(crate) fn reserved_ports_arg(reserved: ReservedPorts) -> String {
    let optional = |port: Option<u16>| port.map_or_else(|| NO_PORT.to_string(), |p| p.to_string());
    [
        reserved.management.to_string(),
        reserved.http.to_string(),
        reserved.https.to_string(),
        optional(reserved.cluster),
        optional(reserved.enrollment),
        optional(reserved.automation),
    ]
    .join(",")
}

/// Read a `--reserved-ports` value [`reserved_ports_arg`] wrote.
pub(crate) fn parse_reserved_ports_arg(value: &str) -> Result<ReservedPorts, String> {
    let fields: Vec<&str> = value.split(',').collect();
    let [management, http, https, cluster, enrollment, automation] = fields[..] else {
        return Err(format!(
            "`{value}`: six comma-separated ports expected (management, http, https, \
             cluster, enrollment, automation; `{NO_PORT}` for a listener that is off)"
        ));
    };
    let port = |text: &str| {
        text.parse::<u16>()
            .map_err(|_| format!("`{value}`: `{text}` is not a port"))
    };
    let optional = |text: &str| {
        if text == NO_PORT {
            Ok(None)
        } else {
            port(text).map(Some)
        }
    };
    Ok(ReservedPorts {
        management: port(management)?,
        http: port(http)?,
        https: port(https)?,
        cluster: optional(cluster)?,
        enrollment: optional(enrollment)?,
        automation: optional(automation)?,
    })
}

/// How one listener family names itself in a refusal: the flag
/// carrying the bind, the flag that opts into a wildcard host, and the
/// name an operator knows the listener by.
///
/// `flag` and `any_flag` are separate fields rather than one derived
/// from the other because the cluster plane's enrollment bind has its
/// own flag but shares the cluster wildcard opt-in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ListenFlag<'a> {
    /// The flag whose value is being validated, e.g. `--cluster-listen`.
    pub flag: &'a str,
    /// The flag that deliberately allows a wildcard host here.
    pub any_flag: &'a str,
    /// What this listener is, for the body of the refusal.
    pub subject: &'a str,
}

const CLUSTER_LISTEN: ListenFlag<'static> = ListenFlag {
    flag: "--cluster-listen",
    any_flag: "--cluster-listen-any",
    subject: "the cluster plane",
};

const CLUSTER_ENROLLMENT_LISTEN: ListenFlag<'static> = ListenFlag {
    flag: "--cluster-enrollment-listen",
    any_flag: "--cluster-listen-any",
    subject: "the cluster plane",
};

const AUTOMATION_LISTEN: ListenFlag<'static> = ListenFlag {
    flag: "--automation-listen",
    any_flag: "--automation-listen-any",
    subject: "the automation API",
};

/// The one definition of a refused listener bind, shared by every
/// listener family Lorica exposes so the rule cannot drift between
/// them. A bare port, an unparseable address, port 0 and a wildcard
/// host without this family's opt-in are all refused, as is a port
/// another listener already holds - named, so the operator knows
/// which one.
pub(crate) fn validate_listen_bind(
    listen: ListenFlag<'_>,
    value: &str,
    reserved: ReservedPorts,
    allow_any: bool,
) -> Result<std::net::SocketAddr, String> {
    let flag = listen.flag;
    if !value.contains(':') {
        return Err(format!(
            "{flag} `{value}`: a bare port is refused; pass an explicit host:port \
             (e.g. 192.0.2.10:9444)"
        ));
    }
    let addr: std::net::SocketAddr = value.parse().map_err(|_| {
        format!(
            "{flag} `{value}`: not a valid host:port \
             (an IP address is required; IPv6 as [::1]:9444)"
        )
    })?;
    if addr.port() == 0 {
        return Err(format!(
            "{flag} `{value}`: an explicit non-zero port is required"
        ));
    }
    if addr.ip().is_unspecified() && !allow_any {
        let subject = listen.subject;
        let any_flag = listen.any_flag;
        return Err(format!(
            "{flag} `{value}`: a wildcard host exposes {subject} on every \
             interface; pass {any_flag} to do that deliberately"
        ));
    }
    refuse_reserved(listen, addr, reserved)?;
    Ok(addr)
}

fn refuse_reserved(
    listen: ListenFlag<'_>,
    addr: std::net::SocketAddr,
    reserved: ReservedPorts,
) -> Result<(), String> {
    let port = addr.port();
    match reserved.clash(port) {
        Some(listener) => {
            let flag = listen.flag;
            let subject = listen.subject;
            let what = listener.phrase();
            Err(format!(
                "{flag} `{addr}`: port {port} is {what}; {subject} must not share it"
            ))
        }
        None => Ok(()),
    }
}

/// Validate `--automation-listen` (Story 10.3). Same rules as every
/// other listener family: an explicit `host:port`, a non-zero port, a
/// wildcard host only under `--automation-listen-any`, and no port
/// another listener in this process already holds.
///
/// `reserved` describes the whole process; `reserved.automation` is
/// cleared here because a listener does not collide with itself, so a
/// caller can pass one `ReservedPorts` everywhere.
pub(crate) fn validate_automation_listen(
    value: &str,
    reserved: ReservedPorts,
    allow_any: bool,
) -> Result<std::net::SocketAddr, String> {
    let reserved = ReservedPorts {
        automation: None,
        ..reserved
    };
    validate_listen_bind(AUTOMATION_LISTEN, value, reserved, allow_any)
}

/// The port a `host:port` listen value asks for, read before the
/// listener validates and binds it, so the process can describe the
/// ports it reserves before every listener is up. `None` when the value
/// carries no parseable port, which that listener's own validation then
/// refuses at startup.
pub(crate) fn requested_port(value: &str) -> Option<u16> {
    value
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|addr| addr.port())
}

/// Validate the cluster-plane CLI per Story 9.2 AC #11. Both binds
/// need an explicit `host:port` (a bare port is refused), a wildcard
/// host needs the separate `--cluster-listen-any` opt-in, and neither
/// bind may land on the management or proxy ports - the DERIVED
/// enrollment bind included, so `host:65535` (overflow) and
/// `host:9442` (enrollment would sit on 9443) are refused rather
/// than silently misplacing the only unauthenticated surface. The
/// startup path logs the effective binds at WARN.
pub(crate) fn validate_cluster_listen(
    value: &str,
    enrollment_override: Option<&str>,
    advertise: Option<&str>,
    reserved: ReservedPorts,
    allow_any: bool,
) -> Result<ClusterBinds, String> {
    // `reserved.cluster` and `reserved.enrollment` are this family's own
    // binds, and a listener does not collide with itself. Clearing them
    // here lets a caller pass one `ReservedPorts` describing every
    // listener in the process without the cluster binds refusing
    // themselves.
    let reserved = ReservedPorts {
        cluster: None,
        enrollment: None,
        ..reserved
    };
    let operational = validate_listen_bind(CLUSTER_LISTEN, value, reserved, allow_any)?;

    let enrollment = match enrollment_override {
        Some(explicit) => {
            validate_listen_bind(CLUSTER_ENROLLMENT_LISTEN, explicit, reserved, allow_any)?
        }
        None => {
            let port = operational.port().checked_add(1).ok_or_else(|| {
                format!(
                    "--cluster-listen `{value}`: the derived enrollment port (port + 1) \
                     overflows; pass --cluster-enrollment-listen explicitly"
                )
            })?;
            let derived = std::net::SocketAddr::new(operational.ip(), port);
            refuse_reserved(CLUSTER_ENROLLMENT_LISTEN, derived, reserved)?;
            derived
        }
    };
    if enrollment == operational {
        return Err(format!(
            "--cluster-enrollment-listen `{enrollment}`: the enrollment and operational \
             listeners must not share a bind"
        ));
    }

    let advertise_host = match advertise {
        Some(name) => {
            let name = name.trim();
            if name.is_empty()
                || name.len() > 253
                || name
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '/')
            {
                return Err(format!(
                    "--cluster-advertise `{name}`: expected a hostname or IP address"
                ));
            }
            // A `host:port` here is the mistake worth catching, because
            // nothing downstream catches it: the value becomes the SAN
            // of the control-plane leaf, a joining node checks that SAN
            // against the host it dialled, and the two can never match.
            // The fleet then refuses every join with a TLS verification
            // failure that names neither the cause nor this flag.
            //
            // An IPv6 literal is full of colons, so the test is "does
            // it parse as an address" first, and only then "does it
            // look like someone appended a port".
            if name.parse::<std::net::IpAddr>().is_err() && name.contains(':') {
                return Err(format!(
                    "--cluster-advertise `{name}`: expected a host, without a port. This value becomes the control-plane certificate's SAN and is matched against the host a joining node dials"
                ));
            }
            name.to_string()
        }
        None => operational.ip().to_string(),
    };

    Ok(ClusterBinds {
        operational,
        enrollment,
        advertise_host,
    })
}

/// Guard that must be held alive for the non-blocking file appender to flush.
/// Stored in main() to keep it alive for the process lifetime.
#[allow(dead_code)]
static LOG_GUARD: std::sync::OnceLock<tracing_appender::non_blocking::WorkerGuard> =
    std::sync::OnceLock::new();

/// Whether the stdout text layer may emit ANSI colour escapes. Colour
/// is for interactive terminals only: when stdout is not a TTY
/// (containers, pipes, file redirects) escape sequences would end up
/// verbatim in the collected output, breaking line-oriented parsing of
/// the log stream. A non-empty `NO_COLOR` value (https://no-color.org)
/// disables colour explicitly, even on a TTY.
fn stdout_ansi(is_tty: bool, no_color: bool) -> bool {
    is_tty && !no_color
}

pub(crate) fn init_logging(log_level: &str, log_format: &str, log_file: Option<&str>) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::EnvFilter;

    let from_env = EnvFilter::try_from_default_env();
    let pinned_by_env = from_env.is_ok();
    let filter = from_env.unwrap_or_else(|_| EnvFilter::new(log_level));
    // The stored `log_level` replaces this filter once the store is
    // open, and on every reload after (`lorica::reload`), in this
    // process whatever its role.
    let (filter, reload) = lorica::reload::reloadable_log_filter(filter, pinned_by_env);
    let _ = lorica::reload::LOG_FILTER_RELOAD.set(reload);

    // Resolve the writer + ANSI combo once here so the subscriber
    // composition below has a single source of truth. The non-blocking
    // file path keeps its `WorkerGuard` alive in a process-wide
    // static so flushes continue until shutdown; the stdout path
    // colours only interactive terminals. Daily rotation with 14-file
    // retention bounds disk usage on unattended installs.
    let (writer, ansi): (tracing_subscriber::fmt::writer::BoxMakeWriter, bool) = if let Some(path) =
        log_file
    {
        let dir = std::path::Path::new(path)
            .parent()
            .unwrap_or(std::path::Path::new("."));
        let filename = std::path::Path::new(path)
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("lorica.log");
        let appender = tracing_appender::rolling::RollingFileAppender::builder()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix(filename)
            .max_log_files(14)
            .build(dir);
        let appender = match appender {
            Ok(a) => a,
            Err(e) => {
                eprintln!(
                        "warning: rolling log appender failed for {path}: {e}; falling back to non-rotating append"
                    );
                tracing_appender::rolling::never(dir, filename)
            }
        };
        let (non_blocking, guard) = tracing_appender::non_blocking(appender);
        let _ = LOG_GUARD.set(guard);
        (
            tracing_subscriber::fmt::writer::BoxMakeWriter::new(non_blocking),
            false,
        )
    } else {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        (
            tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stdout),
            stdout_ansi(std::io::stdout().is_terminal(), no_color),
        )
    };

    // JSON and text fmt layers have different concrete types, so
    // the whole subscriber must be built separately in each branch
    // (`Box<dyn Layer<S>>` does not satisfy the
    // `Layer<Layered<_, S>>` bound needed when the boxed layer is
    // then layered on top of another, which is the shape we would
    // need to lift the OTel bridge out of both branches). The
    // duplication is the price we pay for leaning on concrete
    // monomorphic types; each branch composes cleanly and
    // `init()` accepts the resulting `Layered` stack.
    //
    // Inside each branch, when the `otel` feature is on, we add a
    // `tracing_opentelemetry::layer` wrapped in a `reload::Layer`
    // so `otel::init` can swap the embedded `BoxedTracer` from its
    // startup-noop placeholder to a real tracer bound to the
    // freshly-installed global provider. The reload callback is
    // stored in `OTEL_RELOAD_HOOK` with its subscriber-chain type
    // parameters erased behind a `Box<dyn Fn(...)>` so the public
    // OTel API stays free of subscriber-generic plumbing.
    if log_format == "text" {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_thread_ids(true)
            .with_timer(tracing_subscriber::fmt::time::SystemTime)
            .with_ansi(ansi)
            .with_writer(writer);
        let subscriber = tracing_subscriber::Registry::default()
            .with(filter)
            .with(fmt_layer);
        #[cfg(feature = "otel")]
        {
            let noop_tracer = opentelemetry::global::tracer("lorica");
            let initial = tracing_opentelemetry::layer().with_tracer(noop_tracer);
            let (otel_bridge, handle) = tracing_subscriber::reload::Layer::new(initial);
            let hook: Box<dyn Fn(opentelemetry::global::BoxedTracer) + Send + Sync> =
                Box::new(move |tracer| {
                    let _ =
                        handle.modify(|l| *l = tracing_opentelemetry::layer().with_tracer(tracer));
                });
            let _ = lorica::otel::OTEL_RELOAD_HOOK.set(hook);
            subscriber.with(otel_bridge).init();
        }
        #[cfg(not(feature = "otel"))]
        subscriber.init();
    } else {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_target(true)
            .with_thread_ids(true)
            .with_timer(tracing_subscriber::fmt::time::SystemTime)
            .with_writer(writer);
        let subscriber = tracing_subscriber::Registry::default()
            .with(filter)
            .with(fmt_layer);
        #[cfg(feature = "otel")]
        {
            let noop_tracer = opentelemetry::global::tracer("lorica");
            let initial = tracing_opentelemetry::layer().with_tracer(noop_tracer);
            let (otel_bridge, handle) = tracing_subscriber::reload::Layer::new(initial);
            let hook: Box<dyn Fn(opentelemetry::global::BoxedTracer) + Send + Sync> =
                Box::new(move |tracer| {
                    let _ =
                        handle.modify(|l| *l = tracing_opentelemetry::layer().with_tracer(tracer));
                });
            let _ = lorica::otel::OTEL_RELOAD_HOOK.set(hook);
            subscriber.with(otel_bridge).init();
        }
        #[cfg(not(feature = "otel"))]
        subscriber.init();
    }
}

pub(crate) fn startup_banner(cli: &Cli) {
    info!(
        version = env!("CARGO_PKG_VERSION"),
        data_dir = %cli.data_dir,
        management_port = cli.management_port,
        http_port = cli.http_port,
        https_port = cli.https_port,
        workers = ?cli.workers,
        "Lorica reverse proxy starting"
    );
}

/// Implementation of the `rotate-key` subcommand: re-encrypts every
/// secret in the database under the new key file.
pub(crate) fn run_rotate_key(data_dir: &str, new_key_file: &str) {
    use lorica_config::crypto::EncryptionKey;
    use lorica_config::store::ConfigStore;

    let data_dir = PathBuf::from(data_dir);
    let key_path = data_dir.join("encryption.key");
    let old_key =
        EncryptionKey::load_or_create(&key_path).expect("failed to load current encryption key");

    let new_key_path = PathBuf::from(&new_key_file);
    let new_key = EncryptionKey::load_or_create(&new_key_path)
        .expect("failed to load/create new encryption key");

    let db_path = data_dir.join("lorica.db");
    let store = ConfigStore::open(&db_path, Some(old_key)).expect("failed to open database");

    let count = store
        .rotate_encryption_key(&new_key)
        .expect("key rotation failed");

    println!("Key rotation complete: {count} secrets re-encrypted");
    println!(
        "IMPORTANT: Replace {} with {}",
        key_path.display(),
        new_key_path.display()
    );
    println!("  mv {} {}.backup", key_path.display(), key_path.display());
    println!("  mv {} {}", new_key_path.display(), key_path.display());
}

/// Implementation of the `unban` subcommand: logs into the management
/// API on `port` and removes `ip` from the auto-ban list.
pub(crate) fn run_unban(data_dir: &str, port: u16, ip: String, user: String, password: String) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let client =
            crate::cli_client::management_session(Path::new(data_dir), port, &user, &password)
                .await;

        // Unban
        let unban_url = crate::cli_client::management_url(port, &format!("/api/v1/bans/{ip}"));
        match client.delete(&unban_url).send().await {
            Ok(r) if r.status().is_success() => {
                println!("IP {ip} unbanned successfully.");
            }
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                eprintln!("Unban failed: {body}");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Unban request failed: {e}");
                std::process::exit(1);
            }
        }
    });
}

/// Implementation of the `upgrade` subcommand: uploads a new signed
/// `lorica` binary plus its detached Ed25519 signature to the running
/// instance's management API, which verifies, stages, and (in supervisor
/// mode) triggers the zero-downtime hot upgrade (Story 8.4).
///
/// The multipart body is assembled by hand rather than via reqwest's
/// `multipart` feature so no extra cargo feature (and its transitive
/// deps) is pulled in just for one upload. The client and the login
/// are the shared `cli_client` ones (one loopback trust decision, one
/// login contract for every CLI command).
///
/// The node's upgrade preview (Story 12.11 D-f) goes to stderr first,
/// without a prompt, so a script's behaviour is unchanged. `binary` is
/// `None` for `--preview`, which prints the preview and uploads
/// nothing. A node that cannot answer the preview (one older than the
/// endpoint, which is the node a new binary's CLI usually meets) still
/// gets the upload; `--preview` then fails.
pub(crate) fn run_upgrade(
    data_dir: &str,
    port: u16,
    binary: Option<String>,
    signature: Option<String>,
    user: String,
    password: String,
) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let upload: Option<(String, Vec<u8>, String)> = binary.map(|binary| {
            let signature_path: String = signature.unwrap_or_else(|| format!("{binary}.sig"));
            let binary_bytes: Vec<u8> = std::fs::read(&binary)
                .unwrap_or_else(|e| crate::cli_client::fail(format!("Cannot read binary {binary}: {e}")));
            let signature_hex: String = std::fs::read_to_string(&signature_path)
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|e| {
                    crate::cli_client::fail(format!("Cannot read signature {signature_path}: {e}"))
                });
            (binary, binary_bytes, signature_hex)
        });

        // Login (the upgrade endpoints are behind require_auth).
        let client =
            crate::cli_client::management_session(Path::new(data_dir), port, &user, &password)
                .await;

        match fetch_upgrade_preview(&client, port).await {
            Ok(preview) => eprint!("{}", render_upgrade_preview(&preview)),
            Err(e) if upload.is_none() => {
                crate::cli_client::fail(format!("Upgrade preview failed: {e}"))
            }
            Err(e) => eprintln!("Upgrade preview unavailable ({e}); uploading anyway."),
        }
        if upload.is_none() {
            match fetch_upgrade_report(&client, port).await {
                Ok(report) => eprint!("{}", render_upgrade_report(&report)),
                Err(e) => eprintln!("Last upgrade report unavailable ({e})."),
            }
        }
        let Some((binary, binary_bytes, signature_hex)) = upload else {
            return;
        };

        // Hand-rolled multipart/form-data body: `binary` (raw bytes) +
        // `signature` (hex text), matching the axum Multipart extractor.
        let boundary = "----loricahotupgradeboundary7f3a";
        let mut body: Vec<u8> = Vec::with_capacity(binary_bytes.len() + 512);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"binary\"; \
                 filename=\"lorica\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&binary_bytes);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"signature\"\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(signature_hex.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        println!("Uploading {} ({} bytes) for hot upgrade...", binary, binary_bytes.len());
        let upgrade_url = crate::cli_client::management_url(port, "/api/v1/system/upgrade");
        match client
            .post(&upgrade_url)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                let body = r.text().await.unwrap_or_default();
                println!("Upgrade accepted: {body}");
                // Report honestly whether a live handoff actually started
                // or the binary was only staged (audit H1). The server
                // returns `data.handoff` = triggered | staged_only |
                // trigger_unavailable.
                let handoff = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("data")
                            .and_then(|d| d.get("handoff"))
                            .and_then(|h| h.as_str())
                            .map(str::to_string)
                    });
                match handoff.as_deref() {
                    Some("triggered") => println!(
                        "The binary is verified and staged; the supervisor is performing the \
                         zero-downtime handoff. Watch the journal for the drain/rollback result."
                    ),
                    Some("staged_only") => println!(
                        "NOTE: this instance runs in single-process mode, so no live handoff was \
                         performed. The binary is staged and will take effect on the next restart. \
                         Start Lorica with `--workers auto` (the packaged systemd unit does) to \
                         get a true zero-downtime upgrade."
                    ),
                    Some("trigger_unavailable") => println!(
                        "NOTE: the binary is staged but the handoff signal could not be delivered \
                         (an upgrade may already be in progress). Retry once it settles; the staged \
                         binary is in place."
                    ),
                    _ => println!(
                        "The binary is verified and staged. Watch the journal for the handoff result."
                    ),
                }
            }
            Ok(r) => {
                let status = r.status();
                let body = r.text().await.unwrap_or_default();
                eprintln!("Upgrade rejected ({status}): {body}");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Upgrade request failed: {e}");
                std::process::exit(1);
            }
        }
    });
}

/// `GET /api/v1/system/upgrade/preview` on the node at `port`, or why it
/// could not be read.
async fn fetch_upgrade_preview(
    client: &reqwest::Client,
    port: u16,
) -> Result<lorica_api::upgrade::UpgradePreview, String> {
    let url = crate::cli_client::management_url(port, "/api/v1/system/upgrade/preview");
    let response = client.get(&url).send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    let body = response.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("{status}: {body}"));
    }
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("data").cloned())
        .and_then(|data| serde_json::from_value(data).ok())
        .ok_or_else(|| format!("unexpected answer: {body}"))
}

/// `GET /api/v1/system/upgrade/report` on the node at `port`, or why it
/// could not be read.
async fn fetch_upgrade_report(
    client: &reqwest::Client,
    port: u16,
) -> Result<lorica_api::upgrade::UpgradeReport, String> {
    let url = crate::cli_client::management_url(port, "/api/v1/system/upgrade/report");
    let response = client.get(&url).send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    let body = response.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("{status}: {body}"));
    }
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("data").cloned())
        .and_then(|data| serde_json::from_value(data).ok())
        .ok_or_else(|| format!("unexpected answer: {body}"))
}

/// The last upgrade's report as `lorica upgrade --preview` prints it.
fn render_upgrade_report(report: &lorica_api::upgrade::UpgradeReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let Some(last) = &report.last else {
        let _ = writeln!(out, "No upgrade report on this node since it started.");
        return out;
    };
    let r = &last.report;
    let _ = writeln!(
        out,
        "Last upgrade (from pid {}, received {}): drained in {:.1} s, ended {}.",
        r.old_pid,
        last.received_at.format("%Y-%m-%d %H:%M:%S UTC"),
        r.drain_secs,
        r.end.as_str()
    );
    let transfer = match &r.transfer {
        None => "not available in the previous binary".to_string(),
        Some(t) if t.applied => {
            let mut ran = format!(
                "applied (timeout {} ms), {} of {} worker pairs committed",
                t.timeout_ms, t.pairs_committed, t.worker_pairs
            );
            if t.pairs_idle > 0 {
                let _ = write!(ran, ", {} with nothing to hand over", t.pairs_idle);
            }
            for aborts in &t.pair_aborts {
                let _ = write!(
                    ran,
                    ", {} aborted ({})",
                    aborts.pairs,
                    aborts.reason.as_str()
                );
            }
            ran
        }
        Some(t) => format!(
            "not applied ({})",
            t.skipped.map_or("unknown", |s| s.as_str())
        ),
    };
    let _ = writeln!(out, "  Live transfer: {transfer}");
    if r.streams.is_empty() {
        return out;
    }
    let id_width = r
        .streams
        .keys()
        .map(|id| id.chars().count())
        .chain(std::iter::once("STREAM ID".len()))
        .max()
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  {:<id_width$}  TRANSFERRED  CLOSED  FINISHED  SLOT OVERFLOW",
        "STREAM ID"
    );
    for (stream_id, counts) in &r.streams {
        let _ = writeln!(
            out,
            "  {:<id_width$}  {:<11}  {:<6}  {:<8}  {}",
            stream_id, counts.transferred, counts.closed, counts.finished, counts.slot_overflow
        );
    }
    out
}

/// The upgrade preview as `lorica upgrade` prints it.
fn render_upgrade_preview(preview: &lorica_api::upgrade::UpgradePreview) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Upgrade preview for this node (as of {}):",
        preview.as_of.format("%Y-%m-%d %H:%M:%S UTC")
    );
    let _ = writeln!(
        out,
        "  Drain delay: {} s (worker_drain_timeout_s); the old binary closes what is \
         still open then.",
        preview.drain_timeout_s
    );
    if let Some(previous) = preview.previous_generation {
        let _ = writeln!(
            out,
            "  WARNING: an earlier generation (pid {}) is still draining; it keeps its \
             connections until its own deadline.",
            previous.pid
        );
    }
    if !preview.handoff_available {
        let _ = writeln!(
            out,
            "  NOTE: single-process mode: the binary is staged for the next restart, \
             no live handoff."
        );
    }
    if preview.streams.is_empty() {
        let _ = writeln!(out, "  No stream is bound on this node.");
        return out;
    }
    let name_width = preview
        .streams
        .iter()
        .map(|s| s.name.chars().count())
        .chain(std::iter::once("STREAM".len()))
        .max()
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  {:<name_width$}  PROTOCOL  ESTABLISHED  ELIGIBLE  DRAINING  ON UPGRADE       DECIDED BY",
        "STREAM"
    );
    for stream in &preview.streams {
        let _ = writeln!(
            out,
            "  {:<name_width$}  {:<8}  {:<11}  {:<8}  {:<8}  {:<15}  {}",
            stream.name,
            stream.protocol.as_str(),
            stream.established,
            stream.transfer_eligible,
            stream.draining,
            stream.on_upgrade.as_str(),
            stream.transfer.as_str()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdout_ansi_requires_a_terminal_and_no_no_color() {
        assert!(stdout_ansi(true, false));
        assert!(!stdout_ansi(false, false));
        assert!(!stdout_ansi(true, true));
        assert!(!stdout_ansi(false, true));
    }

    #[test]
    fn parse_workers_accepts_auto_zero_and_positive() {
        assert_eq!(parse_workers("auto"), Ok(Workers::Auto));
        assert_eq!(parse_workers("AUTO"), Ok(Workers::Auto));
        assert_eq!(parse_workers("0"), Ok(Workers::Single));
        assert_eq!(parse_workers("4"), Ok(Workers::Fixed(4)));
        assert!(parse_workers("-1").is_err());
        assert!(parse_workers("many").is_err());
    }

    #[test]
    fn workers_multi_process_and_resolution() {
        assert!(!Workers::Single.is_multi_process());
        assert!(Workers::Auto.is_multi_process());
        assert!(Workers::Fixed(2).is_multi_process());
        assert_eq!(Workers::Single.resolved(), 0);
        assert_eq!(Workers::Fixed(3).resolved(), 3);
        assert!(Workers::Auto.resolved() >= 1);
    }

    #[test]
    fn hot_upgrade_argv_round_trips_through_clap() {
        // The reconstructed argv must parse back into an equivalent Cli
        // (the invariant that keeps the child config from drifting, M2).
        let original = Cli::parse_from([
            "lorica",
            "--data-dir",
            "/var/lib/lorica",
            "--log-level",
            "debug",
            "--log-format",
            "text",
            "--management-port",
            "9443",
            "--http-port",
            "8080",
            "--https-port",
            "8443",
            "--workers",
            "auto",
            "--log-file",
            "/var/log/lorica.log",
            "--upstream-crl-file",
            "/etc/lorica/crl.pem",
        ]);
        let argv = original.hot_upgrade_argv("/var/lib/lorica/upgrade/lorica.new", 8);
        assert_eq!(argv[0], "/var/lib/lorica/upgrade/lorica.new");
        assert!(argv.iter().any(|a| a == "--hot-upgrade"));

        let child = Cli::parse_from(argv);
        assert!(child.hot_upgrade);
        assert_eq!(child.data_dir, original.data_dir);
        assert_eq!(child.log_level, original.log_level);
        assert_eq!(child.log_format, original.log_format);
        assert_eq!(child.management_port, original.management_port);
        assert_eq!(child.http_port, original.http_port);
        assert_eq!(child.https_port, original.https_port);
        assert_eq!(child.log_file, original.log_file);
        assert_eq!(child.upstream_crl_file, original.upstream_crl_file);
        // `auto` is resolved to the concrete count for the child.
        assert_eq!(child.workers, Workers::Fixed(8));
    }

    #[test]
    fn hot_upgrade_argv_inherits_cluster_flags() {
        let original = Cli::parse_from([
            "lorica",
            "--cluster-listen",
            "192.0.2.10:9444",
            "--cluster-listen-any",
            "--cluster-auto-activate",
            "--cluster-enrollment-listen",
            "192.0.2.20:9500",
            "--cluster-advertise",
            "cp.example.com",
        ]);
        let child = Cli::parse_from(original.hot_upgrade_argv("/tmp/lorica.new", 1));
        assert_eq!(child.cluster_listen, original.cluster_listen);
        assert!(child.cluster_listen_any);
        assert!(child.cluster_auto_activate);
        assert_eq!(
            child.cluster_enrollment_listen,
            original.cluster_enrollment_listen
        );
        assert_eq!(child.cluster_advertise, original.cluster_advertise);
    }

    #[test]
    fn hot_upgrade_argv_inherits_the_automation_flags() {
        let original = Cli::parse_from([
            "lorica",
            "--automation-listen",
            "192.0.2.10:9600",
            "--automation-listen-any",
        ]);
        let child = Cli::parse_from(original.hot_upgrade_argv("/tmp/lorica.new", 1));
        assert_eq!(child.automation_listen, original.automation_listen);
        assert!(child.automation_listen_any);
    }

    #[test]
    fn minting_a_token_parses_without_grants_and_the_grant_rule_is_the_models() {
        // Typed absence: a read token carries no grant, so neither flag
        // is required at parse time any more. Whether a set of scopes
        // needs them is the model's rule, which the command runs before
        // it logs in (`cli_automation::grants_refusal`), so an
        // environment token without a CIDR still fails before any
        // request.
        let argv = [
            "lorica",
            "automation",
            "token",
            "create",
            "--name",
            "ci",
            "--scope",
            "environments:write",
            "--hostname",
            "*.review.example.com",
        ];
        assert!(Cli::try_parse_from(argv).is_ok());
        assert!(crate::cli_automation::grants_refusal(
            &["environments:write".to_string()],
            &["*.review.example.com".to_string()],
            &[],
        )
        .is_err());
        let read_only = [
            "lorica",
            "automation",
            "token",
            "create",
            "--name",
            "mcp",
            "--scope",
            "logs:read",
        ];
        assert!(Cli::try_parse_from(read_only).is_ok());
    }

    #[test]
    fn mcp_token_create_takes_a_tier_the_table_knows_and_nothing_else() {
        for tier in lorica_mcp::Tier::ALL {
            let parsed =
                Cli::try_parse_from(["lorica", "mcp", "token", "create", "--tier", tier.as_str()])
                    .expect("a tier the table names");
            match parsed.command {
                Some(Commands::Mcp {
                    action:
                        McpAction::Token {
                            action: McpTokenAction::Create { tier: parsed, .. },
                        },
                }) => assert_eq!(parsed, tier),
                other => panic!("{other:?}"),
            }
        }
        assert!(
            Cli::try_parse_from(["lorica", "mcp", "token", "create", "--tier", "everything"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["lorica", "mcp", "token", "create"]).is_err());
    }

    const RESERVED: ReservedPorts = ReservedPorts {
        management: 9443,
        http: 8080,
        https: 8443,
        cluster: None,
        enrollment: None,
        automation: None,
    };

    #[test]
    fn the_worker_parses_reserved_ports_back_to_the_supervisors_value() {
        let every_listener = ReservedPorts {
            cluster: Some(9444),
            enrollment: Some(9445),
            automation: Some(9600),
            ..RESERVED
        };
        for supervisor in [RESERVED, every_listener] {
            let arg = reserved_ports_arg(supervisor);
            let parsed = Cli::try_parse_from([
                "lorica",
                "worker",
                "--id",
                "1",
                "--cmd-fd",
                "3",
                "--data-dir",
                "/path/to/data",
                "--reserved-ports",
                arg.as_str(),
            ])
            .expect("the supervisor's value parses");
            match parsed.command {
                Some(Commands::Worker { reserved_ports, .. }) => {
                    assert_eq!(reserved_ports, Some(supervisor), "{arg}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_worker_started_without_reserved_ports_has_none() {
        let parsed = Cli::try_parse_from([
            "lorica",
            "worker",
            "--id",
            "1",
            "--cmd-fd",
            "3",
            "--data-dir",
            "/path/to/data",
        ])
        .expect("an older supervisor's argv still parses");
        match parsed.command {
            Some(Commands::Worker { reserved_ports, .. }) => assert_eq!(reserved_ports, None),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_malformed_reserved_ports_value_is_refused() {
        for bad in [
            "",
            "9443,8080,8443",
            "9443,8080,8443,-,-,-,-",
            "9443,x,8443,-,-,-",
        ] {
            assert!(parse_reserved_ports_arg(bad).is_err(), "{bad:?}");
        }
        let arity = parse_reserved_ports_arg("9443,8080,8443").expect_err("three fields");
        assert!(arity.contains("https, cluster,"), "{arity}");
    }

    #[test]
    fn the_automation_bind_is_refused_on_the_cluster_enrollment_port() {
        // Before ReservedPorts knew the enrollment port, an automation
        // bind on it passed validation and failed at bind time (or held
        // the port the enrollment listener rebinds on its next token).
        let reserved = ReservedPorts {
            cluster: Some(9444),
            enrollment: Some(9445),
            automation: Some(9600),
            ..RESERVED
        };
        let on_enrollment = validate_automation_listen("192.0.2.10:9445", reserved, false)
            .expect_err("the cluster enrollment listener holds 9445");
        assert!(
            on_enrollment.contains("the cluster enrollment port"),
            "{on_enrollment}"
        );
        // The cluster family itself is not refused on its own enrollment
        // port.
        let binds = validate_cluster_listen("192.0.2.10:9444", None, None, reserved, false)
            .expect("a listener does not collide with itself");
        assert_eq!(binds.enrollment.port(), 9445);
    }

    #[test]
    fn a_non_cluster_listener_is_refused_under_its_own_flag_names() {
        // The refusal matrix belongs to every listener family, and each
        // one must see its own flags in the message: an operator told
        // to pass --cluster-listen-any for an automation bind has been
        // told to do something impossible.
        let bare = validate_listen_bind(AUTOMATION_LISTEN, "9600", RESERVED, false)
            .expect_err("a bare port is refused");
        assert!(bare.contains("bare port"), "{bare}");
        assert!(bare.starts_with("--automation-listen "), "{bare}");

        let wildcard = validate_listen_bind(AUTOMATION_LISTEN, "0.0.0.0:9600", RESERVED, false)
            .expect_err("a wildcard host needs the opt-in");
        assert!(wildcard.contains("--automation-listen-any"), "{wildcard}");
        assert!(wildcard.contains("the automation API"), "{wildcard}");
        assert!(!wildcard.contains("--cluster"), "{wildcard}");

        let zero = validate_listen_bind(AUTOMATION_LISTEN, "192.0.2.10:0", RESERVED, false)
            .expect_err("port 0 is refused");
        assert!(zero.contains("non-zero"), "{zero}");

        assert!(validate_listen_bind(AUTOMATION_LISTEN, "0.0.0.0:9600", RESERVED, true).is_ok());
        assert!(
            validate_listen_bind(AUTOMATION_LISTEN, "192.0.2.10:9600", RESERVED, false).is_ok()
        );
    }

    #[test]
    fn a_bind_on_another_control_listener_port_is_refused_by_name() {
        // Before ReservedPorts knew about them, these two ports were
        // invisible to the validator and the collision only surfaced as
        // an EADDRINUSE at bind time.
        let reserved = ReservedPorts {
            cluster: Some(9444),
            automation: Some(9600),
            ..RESERVED
        };
        let on_cluster =
            validate_listen_bind(AUTOMATION_LISTEN, "192.0.2.10:9444", reserved, false)
                .expect_err("the cluster plane already holds 9444");
        assert!(
            on_cluster.contains("the cluster plane port"),
            "{on_cluster}"
        );

        let on_automation =
            validate_listen_bind(CLUSTER_LISTEN, "192.0.2.10:9600", reserved, false)
                .expect_err("the automation API already holds 9600");
        assert!(
            on_automation.contains("the automation API port"),
            "{on_automation}"
        );
    }

    #[test]
    fn the_automation_bind_refuses_every_port_but_its_own() {
        // The startup path hands `validate_automation_listen` one
        // ReservedPorts describing the whole process. The cluster and
        // management ports must be refused by name; the automation
        // port in that same struct is this listener's OWN bind, so it
        // must not refuse itself.
        let reserved = ReservedPorts {
            cluster: Some(9444),
            automation: Some(9600),
            ..RESERVED
        };

        let on_cluster = validate_automation_listen("192.0.2.10:9444", reserved, false)
            .expect_err("the cluster plane already holds 9444");
        assert!(
            on_cluster.contains("the cluster plane port"),
            "{on_cluster}"
        );

        let on_management = validate_automation_listen("192.0.2.10:9443", reserved, false)
            .expect_err("the management API already holds 9443");
        assert!(
            on_management.contains("the management API port"),
            "{on_management}"
        );

        let own = validate_automation_listen("192.0.2.10:9600", reserved, false)
            .expect("a listener does not collide with itself");
        assert_eq!(own.port(), 9600);
    }

    #[test]
    fn the_cluster_bind_is_never_refused_against_the_cluster_port() {
        // A caller may hand `validate_cluster_listen` one ReservedPorts
        // describing every listener in the process, this one included.
        let reserved = ReservedPorts {
            cluster: Some(9444),
            automation: Some(9600),
            ..RESERVED
        };
        let binds = validate_cluster_listen("192.0.2.10:9444", None, None, reserved, false)
            .expect("a listener does not collide with itself");
        assert_eq!(binds.operational.port(), 9444);
        assert_eq!(binds.enrollment.port(), 9445);
        // The automation port still applies to the derived enrollment
        // bind: only the cluster family's own port is exempt.
        assert!(
            validate_cluster_listen("192.0.2.10:9599", None, None, reserved, false)
                .expect_err("the derived enrollment bind would land on 9600")
                .contains("the automation API port")
        );
    }

    fn validate(value: &str, allow_any: bool) -> Result<ClusterBinds, String> {
        validate_cluster_listen(value, None, None, RESERVED, allow_any)
    }

    #[test]
    fn cluster_listen_requires_explicit_host_and_port() {
        // Story 9.2 AC #11 refusal matrix.
        assert!(validate("9444", false).unwrap_err().contains("bare port"));
        assert!(validate("192.0.2.10", false).is_err());
        assert!(validate("192.0.2.10:0", false)
            .unwrap_err()
            .contains("non-zero"));
        // Wildcards refused without the explicit opt-in, v4 and v6.
        assert!(validate("0.0.0.0:9444", false)
            .unwrap_err()
            .contains("--cluster-listen-any"));
        assert!(validate("[::]:9444", false).is_err());
        assert!(validate("0.0.0.0:9444", true).is_ok());
        // The management and proxy ports are refused regardless of host.
        assert!(validate("192.0.2.10:9443", false)
            .unwrap_err()
            .contains("management"));
        assert!(validate("192.0.2.10:8443", false)
            .unwrap_err()
            .contains("proxy"));
        // Nominal accepts, v4 and v6; enrollment derives as port + 1 on
        // the same host and the advertised name defaults to the host.
        let binds = validate("192.0.2.10:9444", false).expect("valid");
        assert_eq!(binds.operational.port(), 9444);
        assert_eq!(binds.enrollment, "192.0.2.10:9445".parse().expect("addr"));
        assert_eq!(binds.advertise_host, "192.0.2.10");
        assert!(validate("[2001:db8::10]:9444", false).is_ok());
    }

    #[test]
    fn derived_enrollment_bind_is_validated_too() {
        // port + 1 must not overflow or land on a reserved port: the
        // enrollment listener is the product's only unauthenticated
        // surface, it must never end up somewhere the operator did
        // not firewall.
        assert!(validate("192.0.2.10:65535", false)
            .unwrap_err()
            .contains("overflows"));
        assert!(validate("192.0.2.10:9442", false)
            .unwrap_err()
            .contains("--cluster-enrollment-listen"));
        assert!(validate("192.0.2.10:8079", false).is_err());

        // An explicit enrollment bind goes through the same matrix and
        // may sit on another interface.
        let binds = validate_cluster_listen(
            "192.0.2.10:9444",
            Some("192.0.2.20:9500"),
            None,
            RESERVED,
            false,
        )
        .expect("valid");
        assert_eq!(binds.enrollment, "192.0.2.20:9500".parse().expect("addr"));
        assert!(
            validate_cluster_listen("192.0.2.10:9444", Some("9500"), None, RESERVED, false)
                .is_err()
        );
        assert!(validate_cluster_listen(
            "192.0.2.10:9444",
            Some("192.0.2.10:9444"),
            None,
            RESERVED,
            false
        )
        .unwrap_err()
        .contains("must not share"));
        assert!(validate_cluster_listen(
            "192.0.2.10:9444",
            Some("0.0.0.0:9500"),
            None,
            RESERVED,
            false
        )
        .is_err());
    }

    #[test]
    fn advertise_name_is_shape_checked() {
        let binds = validate_cluster_listen(
            "192.0.2.10:9444",
            None,
            Some(" cp.example.com "),
            RESERVED,
            false,
        )
        .expect("valid");
        assert_eq!(binds.advertise_host, "cp.example.com");
        assert!(
            validate_cluster_listen("192.0.2.10:9444", None, Some(""), RESERVED, false).is_err()
        );
        assert!(validate_cluster_listen(
            "192.0.2.10:9444",
            None,
            Some("cp example"),
            RESERVED,
            false
        )
        .is_err());
    }

    /// The first run of the `cluster` e2e profile passed
    /// `--cluster-advertise lorica-cp:9444`. It was accepted, became the
    /// control-plane leaf's SAN, and every join then failed with a TLS
    /// verification error that named neither the cause nor the flag.
    #[test]
    fn advertise_name_refuses_a_port_but_not_an_ipv6_literal() {
        let err = validate_cluster_listen(
            "192.0.2.10:9444",
            None,
            Some("cp.example.com:9444"),
            RESERVED,
            false,
        )
        .unwrap_err();
        assert!(err.contains("without a port"), "{err}");
        assert!(
            err.contains("SAN"),
            "the message names the consequence: {err}"
        );

        // An IPv6 literal is full of colons and is a valid SAN.
        let binds = validate_cluster_listen(
            "192.0.2.10:9444",
            None,
            Some("2001:db8::10"),
            RESERVED,
            false,
        )
        .expect("an IPv6 literal is an address, not a host:port");
        assert_eq!(binds.advertise_host, "2001:db8::10");
    }

    #[test]
    fn upgrade_takes_a_binary_or_preview_alone() {
        let preview = Cli::try_parse_from(["lorica", "upgrade", "--preview"])
            .expect("--preview needs no binary");
        assert!(matches!(
            preview.command,
            Some(Commands::Upgrade {
                preview: true,
                binary: None,
                ..
            })
        ));
        assert!(
            Cli::try_parse_from(["lorica", "upgrade"]).is_err(),
            "an upload needs its binary"
        );
        let upload = Cli::try_parse_from(["lorica", "upgrade", "--binary", "/tmp/lorica.new"])
            .expect("an upload");
        assert!(matches!(
            upload.command,
            Some(Commands::Upgrade {
                preview: false,
                binary: Some(_),
                ..
            })
        ));
    }

    fn preview_from(answer: serde_json::Value) -> lorica_api::upgrade::UpgradePreview {
        serde_json::from_value(answer).expect("the API's preview")
    }

    #[test]
    fn the_upgrade_preview_prints_the_delay_and_every_stream() {
        let preview = preview_from(serde_json::json!({
            "drain_timeout_s": 120,
            "handoff_available": true,
            "previous_generation": null,
            "streams": [
                { "stream_id": "s-1", "name": "postgres-primary", "protocol": "tcp",
                  "established": 3, "on_upgrade": "transfer", "transfer": "transfer",
                  "transfer_eligible": 2, "draining": 1, "drains_on_upgrade": false },
                { "stream_id": "s-2", "name": "dns", "protocol": "udp",
                  "established": 0, "on_upgrade": "relay_in_flight", "transfer": "node_switch",
                  "transfer_eligible": 0, "draining": 0, "drains_on_upgrade": false },
            ],
            "as_of": "2026-11-18T10:00:00Z",
        }));
        let printed = render_upgrade_preview(&preview);
        assert!(
            printed.contains("as of 2026-11-18 10:00:00 UTC"),
            "{printed}"
        );
        assert!(printed.contains("Drain delay: 120 s"), "{printed}");
        assert!(!printed.contains("WARNING"), "{printed}");
        assert!(!printed.contains("single-process"), "{printed}");
        let rows: Vec<Vec<&str>> = printed
            .lines()
            .skip_while(|line| !line.trim_start().starts_with("STREAM"))
            .skip(1)
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            rows,
            vec![
                vec![
                    "postgres-primary",
                    "tcp",
                    "3",
                    "2",
                    "1",
                    "transfer",
                    "transfer"
                ],
                vec![
                    "dns",
                    "udp",
                    "0",
                    "0",
                    "0",
                    "relay_in_flight",
                    "node_switch"
                ],
            ]
        );
    }

    #[test]
    fn the_upgrade_preview_warns_of_a_draining_generation_and_a_staged_only_upload() {
        let preview = preview_from(serde_json::json!({
            "drain_timeout_s": 30,
            "handoff_available": false,
            "previous_generation": { "pid": 4242 },
            "streams": [],
            "as_of": "2026-11-18T10:00:00Z",
        }));
        let printed = render_upgrade_preview(&preview);
        assert!(printed.contains("WARNING"), "{printed}");
        assert!(printed.contains("pid 4242"), "{printed}");
        assert!(printed.contains("single-process"), "{printed}");
        assert!(printed.contains("No stream is bound"), "{printed}");
        assert!(!printed.contains("STREAM"), "{printed}");
    }

    #[test]
    fn the_last_upgrade_report_prints_whether_it_transferred_and_each_streams_counts() {
        let report: lorica_api::upgrade::UpgradeReport = serde_json::from_value(serde_json::json!({
            "last": {
                "received_at": "2026-12-17T10:00:00Z",
                "report": {
                    "old_pid": 100, "new_pid": 200, "drain_timeout_s": 30,
                    "drain_secs": 2.25, "end": "idle", "workers_unreported": 0,
                    "http_cut": 0,
                    "streams": {
                        "s-1": { "closed": 1, "finished": 2, "transferred": 5, "slot_overflow": 3 }
                    },
                    "transfer": { "applied": false, "skipped": "node_switch", "timeout_ms": 1000 }
                }
            }
        }))
        .expect("the API's report");
        let printed = render_upgrade_report(&report);
        assert!(printed.contains("from pid 100"), "{printed}");
        assert!(printed.contains("not applied (node_switch)"), "{printed}");

        let mut ran = report.clone();
        if let Some(last) = &mut ran.last {
            let mut transfer = lorica_api::upgrade::GenerationTransfer {
                applied: true,
                timeout_ms: 1000,
                ..Default::default()
            };
            transfer.record_pairs([
                lorica_api::upgrade::PairEnd::Committed,
                lorica_api::upgrade::PairEnd::Idle,
                lorica_api::upgrade::PairEnd::Aborted(lorica_api::upgrade::PairAbort::NoReady),
            ]);
            last.report.transfer = Some(transfer);
        }
        let printed_ran = render_upgrade_report(&ran);
        assert!(
            printed_ran.contains(
                "applied (timeout 1000 ms), 1 of 3 worker pairs committed, \
                 1 with nothing to hand over, 1 aborted (no_ready)"
            ),
            "{printed_ran}"
        );
        let rows: Vec<Vec<&str>> = printed
            .lines()
            .skip_while(|line| !line.trim_start().starts_with("STREAM ID"))
            .skip(1)
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(rows, vec![vec!["s-1", "5", "1", "2", "3"]]);

        let none = render_upgrade_report(&lorica_api::upgrade::UpgradeReport { last: None });
        assert!(none.contains("No upgrade report"), "{none}");
    }
}
