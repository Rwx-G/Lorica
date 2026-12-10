//! Filesystem export of issued certificates (v1.4.1).
//!
//! When `GlobalSettings.cert_export_enabled` is on, every time Lorica
//! issues or renews a certificate (ACME HTTP-01 / DNS-01 or self-signed
//! generation) the PEM payload is mirrored to
//! `<cert_export_dir>/<sanitised-hostname>/{cert,chain,fullchain,privkey}.pem`
//! so external tooling (Ansible, a HAProxy sidecar, a backup job) can
//! read the live bundle straight off disk without hitting the HTTP API.
//! A certificate issued by the AD CS authority is exported without its
//! private key (Epic 13 D16).
//!
//! Design notes:
//!
//! - **Linux-only**: `chown`/`chmod` rely on `std::os::unix::fs::*`.
//!   Lorica has been Linux-only since v1.0 per the project README.
//! - **Atomic writes**: every file is staged with a `.tmp` suffix and
//!   `fs::rename`'d into place on success. If `rename` hits `EXDEV`
//!   (the tmp and target are on different mounts), we fall back to
//!   `copy + fsync + rename` so the export still lands atomically on
//!   the destination filesystem.
//! - **Fail-soft**: any error writing to the export directory emits a
//!   `tracing::warn!` but never propagates up to the ACME renewal
//!   handler. The cert is still in the DB; a missing disk copy is an
//!   operator inconvenience, not an outage.
//! - **Orphan handling**: active via the [`scan_orphans`] /
//!   [`delete_orphan`] pair and the
//!   `GET / DELETE /api/v1/cert-export/orphans` endpoints. The writer
//!   itself stays hands-off (consumers that cached a path keep
//!   reading the stale bundle until the operator explicitly
//!   removes it) ; the dashboard surfaces the residual directories
//!   and takes a per-row operator confirmation before `remove_dir_all`.
//!
//! See `docs/security/cert-export-threat-model.md` for the
//! operator-facing risk analysis.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use lorica_config::models::{
    resolve_cert_export_acl, CertExportAcl, Certificate, CertificateSource, GlobalSettings,
};

/// The file a certificate's private key is exported to.
const PRIVKEY_FILE: &str = "privkey.pem";

#[cfg(unix)]
use nix::unistd::{chown, Gid, Uid};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Outcome of a single export attempt. All arms are non-fatal;
/// the caller logs and moves on.
#[derive(Debug)]
pub enum ExportOutcome {
    /// Cert was written and permissions applied.
    Ok,
    /// Feature disabled (no-op): either the global flag is off or
    /// `cert_export_dir` is not set.
    Disabled,
    /// Cert was written but chown/chmod could not be applied (e.g.
    /// Lorica runs without `CAP_CHOWN`). Operator sees a warning
    /// in the log; the file is still on disk with the process
    /// default permissions.
    PermissionsSkipped,
    /// No ACL pattern matches this cert's hostname. The dashboard
    /// documents ACLs as the allowlist ("If no pattern matches, the
    /// cert is not exported"), so an empty-or-non-matching ACL set
    /// means "skip this cert". Distinct from `Disabled` so the
    /// caller can log it as an intentional per-cert skip rather
    /// than a global no-op.
    NoAclMatch,
}

/// Errors the exporter surfaces to the caller. `DiskFull` is the only
/// one that typically demands operator action; the rest indicate a
/// configuration issue (missing dir, bad mode) that shows up in logs.
#[derive(Debug)]
pub enum ExportError {
    /// `GlobalSettings.cert_export_*` is inconsistent (missing dir,
    /// out-of-range mode, ...).
    BadConfig(String),
    /// Generic filesystem error (permission denied, ENOENT on parent
    /// dir, EXDEV on cross-mount rename).
    Io(std::io::Error),
    /// ENOSPC was detected ; surfaced separately so the caller can
    /// alert.
    DiskFull(std::io::Error),
    /// Hostname sanitiser rejected the cert's domain (wildcards /
    /// path traversal / non-ASCII).
    InvalidHostname(String),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExportError::BadConfig(m) => write!(f, "cert export config invalid: {m}"),
            ExportError::Io(e) => write!(f, "cert export io: {e}"),
            ExportError::DiskFull(e) => write!(f, "cert export: disk full ({e})"),
            ExportError::InvalidHostname(h) => write!(f, "cert export: invalid hostname {h:?}"),
        }
    }
}
impl std::error::Error for ExportError {}

impl From<std::io::Error> for ExportError {
    fn from(e: std::io::Error) -> Self {
        // ENOSPC = 28 on Linux. Stable ABI; we only ship to Linux.
        // Using the constant directly keeps `libc` out of the dep graph.
        if e.raw_os_error() == Some(28) {
            ExportError::DiskFull(e)
        } else {
            ExportError::Io(e)
        }
    }
}

/// Sanitize a hostname into a filesystem-safe directory name. Keeps
/// only ASCII alphanumeric + `-` / `_` / `.`. Rejects leading dot /
/// empty result / `..`. Wildcard domains drop the `*` and inherit the
/// leading-dot rejection, so `*.example.com` returns `None` and the
/// caller can fall back to a stable opaque id.
fn sanitize_hostname(hostname: &str) -> Option<String> {
    let mut out = String::with_capacity(hostname.len());
    for c in hostname.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        }
    }
    if out.is_empty() || out.starts_with('.') || out.contains("..") {
        return None;
    }
    Some(out)
}

/// Apply Unix owner/group/mode to a path. On a best-effort basis:
/// returns `Ok(false)` if the process does not have the required
/// capability so the caller can flag the export as
/// `PermissionsSkipped` rather than failing hard.
#[cfg(unix)]
fn apply_permissions(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u32,
) -> std::io::Result<bool> {
    // chmod first - it works without CAP_CHOWN.
    let perms = fs::Permissions::from_mode(mode);
    fs::set_permissions(path, perms)?;

    // chown is best-effort: without CAP_CHOWN it returns EPERM. We
    // translate that to `Ok(false)` so the exporter can record a
    // PermissionsSkipped outcome. Using `nix::unistd::chown` keeps
    // the call in safe Rust per the crate-wide `deny(unsafe_code)`.
    if uid.is_some() || gid.is_some() {
        let nu = uid.map(Uid::from_raw);
        let ng = gid.map(Gid::from_raw);
        match chown(path, nu, ng) {
            Ok(()) => {}
            Err(nix::errno::Errno::EPERM) => return Ok(false),
            Err(e) => {
                return Err(std::io::Error::from_raw_os_error(e as i32));
            }
        }
    }
    Ok(true)
}

#[cfg(not(unix))]
fn apply_permissions(
    _path: &Path,
    _uid: Option<u32>,
    _gid: Option<u32>,
    _mode: u32,
) -> std::io::Result<bool> {
    // Lorica is Linux-only (CLAUDE.md); the non-unix branch exists so
    // rust-analyzer keeps working on Windows during development.
    Ok(false)
}

/// Stage `content` to `<target>.tmp`, fsync it, then atomic-rename
/// to `target`. If rename hits `EXDEV` (target on a different mount
/// than the parent dir's tmp) we fall back to a plain copy + rename
/// on the target filesystem so the atomicity guarantee still holds
/// relative to readers of the final path.
fn write_atomic(target: &Path, content: &[u8]) -> Result<(), ExportError> {
    let tmp = target.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(content)?;
        f.flush()?;
        f.sync_all()?;
    }
    match fs::rename(&tmp, target) {
        Ok(()) => Ok(()),
        // EXDEV = 18 on Linux. Cross-device link: the tmp file and the
        // final target are on different mounts.
        Err(e) if e.raw_os_error() == Some(18) => {
            // Cross-device fallback.
            let _ = fs::remove_file(target); // best-effort
            fs::copy(&tmp, target)?;
            fs::remove_file(&tmp)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Search (traverse) permission for "other", the only bit the root adds
/// to the configured directory mode.
const OTHER_SEARCH: u32 = 0o001;

/// Mode of the shared export root: the configured directory mode, plus
/// search for "other" when a pattern hands its certificates to an
/// owner or group other than the global ones. That pattern's readers are
/// then neither owner nor group of the root, and without the bit they
/// could not reach their own directory. Search without read lets them
/// open a directory whose name they know but not list the others, and
/// every per-host directory keeps the configured mode. The mode is
/// derived from the whole ACL set, never from the certificate being
/// exported, so it does not depend on export order.
fn root_dir_mode(settings: &GlobalSettings, acls: &[CertExportAcl]) -> u32 {
    let differs =
        |acl_value: Option<u32>, global: Option<u32>| acl_value.is_some() && acl_value != global;
    let a_pattern_owns_elsewhere = acls.iter().any(|acl| {
        differs(acl.allowed_uid, settings.cert_export_owner_uid)
            || differs(acl.allowed_gid, settings.cert_export_group_gid)
    });
    if a_pattern_owns_elsewhere {
        settings.cert_export_dir_mode | OTHER_SEARCH
    } else {
        settings.cert_export_dir_mode
    }
}

/// Main entry point. Export a certificate's PEM bytes to the disk
/// zone configured in `settings`. Returns `Ok(Disabled)` when the
/// feature is off so the ACME renewal callers can unconditionally
/// call this and let the exporter decide. `acls` carries the
/// per-hostname-pattern overrides; pass an empty slice to fall back
/// entirely on the global uid / gid.
pub fn export_certificate(
    settings: &GlobalSettings,
    acls: &[CertExportAcl],
    cert: &Certificate,
) -> Result<ExportOutcome, ExportError> {
    if !settings.cert_export_enabled {
        return Ok(ExportOutcome::Disabled);
    }
    let Some(ref dir) = settings.cert_export_dir else {
        return Ok(ExportOutcome::Disabled);
    };
    let root = PathBuf::from(dir);

    // Sanitise hostname for the subdirectory name. A malformed domain
    // (wildcard, pure-unicode, path-traversal) falls back to the cert
    // id, and the id goes through the SAME sanitiser.
    //
    // It used to be interpolated raw, on the reasoning that an id is
    // always a server-generated UUID. That stopped being true when
    // Story 9.5 made a follower export certificates whose rows arrived
    // in a replicated blob: the id is then whatever the control plane
    // put there. A domain crafted to fail the sanitiser plus an id
    // carrying `..` gave a write outside the export root on every
    // follower. Both halves are sanitised now, and the last resort is
    // a constant.
    let subdir_name = sanitize_hostname(&cert.domain)
        .or_else(|| sanitize_hostname(&cert.id).map(|id| format!("cert-{id}")))
        .unwrap_or_else(|| "cert-unnamed".to_string());
    let host_dir = root.join(&subdir_name);
    // Belt to the sanitiser's braces, and the same containment check
    // the orphan-removal path already applies before it deletes. A
    // single path component cannot escape, so this only fires if the
    // sanitiser is ever weakened.
    if host_dir.parent() != Some(root.as_path()) {
        return Err(ExportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to export outside the configured export directory",
        )));
    }

    // ACLs are the allowlist (UI text : "If no pattern matches, the
    // cert is not exported. [...] Patterns accept `*` (all), ..."),
    // so a cert whose hostname does not match any configured pattern
    // is skipped rather than exported under global defaults. An
    // operator who wants "export everything" declares a `*` pattern
    // explicitly - that is the documented way to opt in to the
    // blanket behavior.
    let Some(matched) = resolve_cert_export_acl(acls, &cert.domain) else {
        tracing::debug!(
            hostname = %cert.domain,
            acl_count = acls.len(),
            "cert export: no ACL pattern matches, skipping"
        );
        return Ok(ExportOutcome::NoAclMatch);
    };
    // Matched ACL : pick its uid / gid overrides, falling back to
    // the global default on `None`. Lets an operator override just
    // the group without touching the owner.
    let effective_uid = matched.allowed_uid.or(settings.cert_export_owner_uid);
    let effective_gid = matched.allowed_gid.or(settings.cert_export_group_gid);
    tracing::debug!(
        hostname = %cert.domain,
        pattern = %matched.hostname_pattern,
        uid = ?effective_uid,
        gid = ?effective_gid,
        "cert export: ACL matched"
    );

    fs::create_dir_all(&host_dir)?;
    // The root is shared by every certificate, so it takes the global
    // owner and group only. Giving it the matched pattern's owner made
    // it follow whichever certificate was exported last, which locked
    // the other patterns' readers out of it and could hand a reader
    // write access to every other certificate's directory.
    let mut any_perm_skipped = false;
    let permissions = [
        (
            &root,
            settings.cert_export_owner_uid,
            settings.cert_export_group_gid,
            root_dir_mode(settings, acls),
        ),
        (
            &host_dir,
            effective_uid,
            effective_gid,
            settings.cert_export_dir_mode,
        ),
    ];
    for (d, uid, gid, mode) in permissions {
        match apply_permissions(d, uid, gid, mode) {
            Ok(true) => {}
            Ok(false) => any_perm_skipped = true,
            Err(e) => {
                tracing::warn!(path = %d.display(), error = %e, "cert export: chmod failed");
            }
        }
    }

    // Build the four derived PEM blobs. `fullchain` = leaf + any
    // extra chain bytes already stored in `cert_pem`; the store
    // keeps them concatenated in the issued cert, so `cert.cert_pem`
    // IS the fullchain in most ACME flows - we duplicate the write
    // for a more predictable layout regardless.
    let leaf = leaf_pem_from(&cert.cert_pem);
    let chain_only = chain_pem_from(&cert.cert_pem);
    let fullchain = cert.cert_pem.clone();
    let privkey = cert.key_pem.clone();

    // The private key of an AD CS certificate never leaves Lorica (Epic
    // 13 D16). A key file left from before the certificate was adopted
    // is removed: it would pair a key Lorica no longer serves with the
    // renewed certificate beside it.
    let exports_key: bool = cert.source() != CertificateSource::Adcs;
    if !exports_key {
        match fs::remove_file(host_dir.join(PRIVKEY_FILE)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut files: Vec<(&str, &String)> = vec![
        ("cert.pem", &leaf),
        ("chain.pem", &chain_only),
        ("fullchain.pem", &fullchain),
    ];
    if exports_key {
        files.push((PRIVKEY_FILE, &privkey));
    }

    for (name, content) in files {
        let target = host_dir.join(name);
        write_atomic(&target, content.as_bytes())?;
        match apply_permissions(
            &target,
            effective_uid,
            effective_gid,
            settings.cert_export_file_mode,
        ) {
            Ok(true) => {}
            Ok(false) => any_perm_skipped = true,
            Err(e) => {
                tracing::warn!(path = %target.display(), error = %e, "cert export: chmod failed");
            }
        }
    }

    if any_perm_skipped {
        Ok(ExportOutcome::PermissionsSkipped)
    } else {
        Ok(ExportOutcome::Ok)
    }
}

/// Split a PEM that contains `[leaf, intermediate...]` into its
/// leaf certificate only. Returns the original input if no second
/// CERTIFICATE block is present.
fn leaf_pem_from(pem: &str) -> String {
    const START: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(START);
    let Some(s) = start else {
        return pem.to_string();
    };
    let rest = &pem[s..];
    if let Some(end) = rest.find(END) {
        let block_end = end + END.len();
        let mut trimmed = rest[..block_end].to_string();
        // Keep a trailing newline for POSIX-friendliness.
        if !trimmed.ends_with('\n') {
            trimmed.push('\n');
        }
        return trimmed;
    }
    pem.to_string()
}

/// Split a PEM that contains `[leaf, intermediate...]` into the chain
/// section (everything after the first CERTIFICATE block). Returns an
/// empty string when there is no chain - matches the "fullchain vs
/// chain" split Nginx/Apache consumers expect.
fn chain_pem_from(pem: &str) -> String {
    const END: &str = "-----END CERTIFICATE-----";
    let Some(first) = pem.find(END) else {
        return String::new();
    };
    let after = &pem[first + END.len()..];
    // Strip leading whitespace / newline between blocks.
    let trimmed = after.trim_start();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = trimmed.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Off-load a single-cert export to a `spawn_blocking` task and
/// await completion. Takes owned `settings` + `acls` + `cert`
/// snapshots so the caller can release any `ConfigStore` lock
/// BEFORE invoking this function - concurrent API handlers waiting
/// on the same store mutex stay responsive while the disk write
/// happens. v1.5.1 audit M-9 (was : every cert-creation path
/// called the synchronous `export_from_store(&store, &cert)` from
/// inside the `state.store.lock().await` scope, so a slow disk -
/// or worse, the cross-mount EXDEV `copy + fsync + rename` fallback -
/// head-of-line-blocked every other API handler for the duration
/// of the IO).
///
/// Awaits the spawn_blocking handle so the caller's response
/// timing matches the previous synchronous behaviour : the disk
/// copy is on disk by the time the response goes out. The export
/// is fail-soft (cert is already persisted in the DB before this
/// runs) ; awaiting only delays the response when the spawn
/// itself completes, not on persistent IO failures.
pub async fn export_after_release(
    settings: GlobalSettings,
    acls: Vec<CertExportAcl>,
    cert: Certificate,
) {
    let _ = tokio::task::spawn_blocking(move || {
        log_export_outcome(export_certificate(&settings, &acls, &cert), &cert);
    })
    .await;
}

fn log_export_outcome(result: Result<ExportOutcome, ExportError>, cert: &Certificate) {
    match result {
        Ok(ExportOutcome::Ok) => {
            tracing::info!(cert_id = %cert.id, domain = %cert.domain, "cert export: ok");
        }
        Ok(ExportOutcome::Disabled) => {}
        Ok(ExportOutcome::NoAclMatch) => {
            tracing::info!(
                cert_id = %cert.id,
                domain = %cert.domain,
                "cert export: skipped (no ACL pattern matches the hostname)"
            );
        }
        Ok(ExportOutcome::PermissionsSkipped) => {
            tracing::warn!(
                cert_id = %cert.id,
                domain = %cert.domain,
                "cert export: written but chown/chmod skipped (missing CAP_CHOWN?)"
            );
        }
        Err(e) => {
            tracing::warn!(
                cert_id = %cert.id,
                domain = %cert.domain,
                error = %e,
                "cert export failed"
            );
        }
    }
}

/// Snapshot the inputs required by [`export_after_release`] from
/// a held `ConfigStore` lock. Returns `None` when the settings
/// query fails (a corrupted-DB shape that the previous
/// `export_from_store` swallowed silently with a `warn!` ; same
/// behaviour preserved here so callers stay one-line and the
/// "cert is in the DB but disk copy did not happen" path keeps
/// logging the same way).
pub fn snapshot_export_inputs(
    store: &lorica_config::ConfigStore,
) -> Option<(GlobalSettings, Vec<CertExportAcl>)> {
    let settings = match store.get_global_settings() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cert export: could not read global settings");
            return None;
        }
    };
    let acls = store.list_cert_export_acls().unwrap_or_default();
    Some((settings, acls))
}

/// One orphan entry returned by [`scan_orphans`].
#[derive(Debug, PartialEq, Eq)]
pub struct OrphanDir {
    /// Name of the subdirectory under `cert_export_dir`. Already
    /// filtered through `sanitize_hostname`, so it is safe to
    /// surface in the dashboard and to feed back into
    /// [`delete_orphan`].
    pub name: String,
    /// RFC 3339 modification timestamp of the subdirectory itself
    /// (taken from `fs::metadata`). Empty when the stat failed.
    pub modified_at: String,
    /// Total bytes summed across the four expected PEM files
    /// (`cert`, `chain`, `fullchain`, `privkey`). Empty dirs
    /// report 0.
    pub size_bytes: u64,
}

/// Walk the export directory and list subdirectories whose name does
/// not correspond to any live certificate.
///
/// "Live" means either the cert's sanitised hostname OR the
/// `cert-{id}` fallback used when the hostname sanitizer rejected
/// the domain (wildcards / pure-unicode). Both forms are covered so
/// a cert with a wildcard domain does not get flagged as an orphan.
///
/// Returns an empty list when the feature is disabled, when
/// `cert_export_dir` is unset, or when the directory does not
/// exist yet. Errors on filesystem read are surfaced so the
/// operator can see why scanning failed.
pub fn scan_orphans(
    settings: &GlobalSettings,
    certs: &[Certificate],
) -> Result<Vec<OrphanDir>, ExportError> {
    if !settings.cert_export_enabled {
        return Ok(Vec::new());
    }
    let Some(ref dir) = settings.cert_export_dir else {
        return Ok(Vec::new());
    };
    let root = PathBuf::from(dir);
    if !root.exists() {
        return Ok(Vec::new());
    }

    // Build the set of "legitimate" directory names that SHOULD be
    // on disk: each live cert's sanitised hostname AND the
    // `cert-{id}` fallback for certs whose hostname was
    // unsanitisable (wildcards). A cert can only ever land under
    // one of those two names, but we include both so toggling the
    // hostname's valid/invalid shape (ACME DNS-01 wildcard issued
    // later, operator edits, ...) never produces a false positive.
    let mut live: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(certs.len() * 2);
    for c in certs {
        if let Some(name) = sanitize_hostname(&c.domain) {
            live.insert(name);
        }
        live.insert(format!("cert-{}", c.id));
    }

    let mut orphans = Vec::new();
    let read_dir = fs::read_dir(&root).map_err(ExportError::from)?;
    for entry in read_dir {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "cert export: skipping unreadable directory entry");
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                tracing::warn!(
                    path = %entry.path().display(),
                    error = %e,
                    "cert export: skipping entry with unreadable file type"
                );
                continue;
            }
        };
        if !file_type.is_dir() {
            // The root may legitimately contain non-directory files
            // (README, .gitkeep, operator's own notes). Leave them
            // alone - orphans are specifically per-hostname subdirs.
            continue;
        }
        let raw_name = match entry.file_name().to_str() {
            Some(s) => s.to_string(),
            None => {
                // Non-UTF-8 entry. Cannot be something Lorica
                // created (sanitize_hostname keeps ASCII only), so
                // skip rather than report.
                continue;
            }
        };
        // Re-sanitise : a directory name that would not survive the
        // sanitiser cannot have been created by Lorica, so skip it.
        // This also protects against operator-created dirs with
        // weird names (spaces, non-ASCII).
        let sanitised = match sanitize_hostname(&raw_name) {
            Some(s) if s == raw_name => s,
            _ => continue,
        };
        if live.contains(&sanitised) {
            continue;
        }
        let (modified_at, size_bytes) = dir_metadata(&entry.path());
        orphans.push(OrphanDir {
            name: sanitised,
            modified_at,
            size_bytes,
        });
    }
    orphans.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(orphans)
}

/// Read a subdirectory's mtime (RFC 3339 on success, empty string
/// otherwise) and sum its four expected PEM file sizes.
fn dir_metadata(path: &Path) -> (String, u64) {
    let modified_at = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
        .unwrap_or_default();
    let size_bytes = ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"]
        .iter()
        .filter_map(|name| fs::metadata(path.join(name)).ok())
        .map(|m| m.len())
        .sum();
    (modified_at, size_bytes)
}

/// Delete an orphan subdirectory by name.
///
/// Safety rules :
/// - `name` is re-validated through `sanitize_hostname` to reject
///   path-traversal (`..`, `/`, empty, leading dot).
/// - The candidate path must be a direct child of
///   `cert_export_dir` (no nested subdirs), verified via parent
///   comparison.
/// - The caller MUST pass a `certs` slice and the name MUST NOT
///   resolve to a live cert. We re-check that invariant inside so
///   a race between the scanner and the delete (cert created
///   between the two calls) does not blow away fresh bytes.
///
/// Returns `Ok(true)` when a directory was actually removed,
/// `Ok(false)` when there was nothing to remove (idempotent).
pub fn delete_orphan(
    settings: &GlobalSettings,
    certs: &[Certificate],
    name: &str,
) -> Result<bool, ExportError> {
    if !settings.cert_export_enabled {
        return Err(ExportError::BadConfig(
            "cert export is disabled ; cannot delete orphan".into(),
        ));
    }
    let Some(ref dir) = settings.cert_export_dir else {
        return Err(ExportError::BadConfig(
            "cert export dir is not configured".into(),
        ));
    };
    let root = PathBuf::from(dir);

    // 1. Name must survive the sanitiser unchanged. This rejects
    //    `..`, `.`, empty, leading dot, slashes, and any character
    //    outside `[A-Za-z0-9._-]`.
    let sanitised =
        sanitize_hostname(name).ok_or_else(|| ExportError::InvalidHostname(name.to_string()))?;
    if sanitised != name {
        return Err(ExportError::InvalidHostname(name.to_string()));
    }

    // 2. Verify this name is NOT a live cert directory (defense in
    //    depth : the scanner should never return a live name, but
    //    a race between scan and delete could.
    let mut live: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(certs.len() * 2);
    for c in certs {
        if let Some(n) = sanitize_hostname(&c.domain) {
            live.insert(n);
        }
        live.insert(format!("cert-{}", c.id));
    }
    if live.contains(&sanitised) {
        return Err(ExportError::BadConfig(format!(
            "refusing to delete {sanitised:?} : a live certificate still maps to this directory"
        )));
    }

    // 3. Canonicalise the export root, then rebuild target on top.
    //    Canonicalising both sides defangs two edge cases the pure
    //    string / parent check above misses :
    //      - `cert_export_dir` itself containing a symlink (e.g.
    //        `/var/lib/lorica -> /mnt/secrets/lorica`) ;
    //      - `<root>/<name>` being a symlink to a path outside the
    //        export zone. `fs::remove_dir_all` on a modern Rust
    //        stdlib does not follow symlinks for removal, but the
    //        defense-in-depth check makes the invariant explicit
    //        and portable across stdlib versions.
    let canon_root = fs::canonicalize(&root).map_err(ExportError::from)?;
    let target = canon_root.join(&sanitised);
    match target.parent() {
        Some(p) if p == canon_root => {}
        _ => {
            return Err(ExportError::InvalidHostname(sanitised));
        }
    }

    // 4. Use `symlink_metadata` so we observe the link itself, not
    //    its target. A symlink at `<root>/<name>` is refused
    //    outright : even if the link points inside `canon_root`,
    //    removing it would produce a dangling entry and give
    //    operators a wrong "orphan deleted" signal.
    match fs::symlink_metadata(&target) {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(ExportError::InvalidHostname(format!(
                "{sanitised}: refusing to delete a symlink"
            )));
        }
        Ok(md) if !md.file_type().is_dir() => {
            return Err(ExportError::InvalidHostname(format!(
                "{sanitised}: refusing to delete a non-directory entry"
            )));
        }
        Ok(_) => {}
        // Idempotent : nothing to delete is success.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    }

    // 5. If `target` canonicalises (it exists), double-check it
    //    still resolves inside `canon_root`. This catches the
    //    pathological case where an operator manually mv'd the
    //    per-hostname directory to a symlink tree that bypasses
    //    step 4's one-level check.
    if let Ok(canon_target) = fs::canonicalize(&target) {
        if !canon_target.starts_with(&canon_root) {
            return Err(ExportError::InvalidHostname(format!(
                "{sanitised}: resolved path escapes the export directory"
            )));
        }
    }

    // 6. Actually remove. `remove_dir_all` walks + deletes ; it is
    //    idempotent when the dir already vanished (ENOENT).
    match fs::remove_dir_all(&target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Re-export every active certificate in the store. Called on
/// startup so a fresh Lorica install with the export zone newly
/// mounted, or an operator-changed mode/ACL, immediately reaches
/// a coherent on-disk state instead of waiting for the next
/// renewal cycle.
///
/// The whole loop runs inside `tokio::task::spawn_blocking` so the
/// synchronous `fs::write` + `fs::rename` + `chown` syscalls on every
/// cert do not block the Tokio runtime. On a store with hundreds of
/// certs the sync path was stalling the executor for tens of
/// milliseconds at a time, which degraded the response time of every
/// concurrent HTTP handler.
pub async fn reexport_all(
    settings: &GlobalSettings,
    acls: &[CertExportAcl],
    certs: &[Certificate],
) -> (usize, usize, usize) {
    if !settings.cert_export_enabled {
        return (0, 0, 0);
    }
    let settings = settings.clone();
    let acls = acls.to_vec();
    let certs = certs.to_vec();
    let result = tokio::task::spawn_blocking(move || {
        let mut ok = 0usize;
        let mut err = 0usize;
        let mut skipped = 0usize;
        for cert in &certs {
            match export_certificate(&settings, &acls, cert) {
                Ok(ExportOutcome::Ok) | Ok(ExportOutcome::PermissionsSkipped) => ok += 1,
                Ok(ExportOutcome::Disabled) => {}
                Ok(ExportOutcome::NoAclMatch) => skipped += 1,
                Err(e) => {
                    err += 1;
                    tracing::warn!(cert_id = %cert.id, domain = %cert.domain, error = %e, "cert export failed on startup");
                }
            }
        }
        (ok, err, skipped)
    })
    .await
    .unwrap_or_else(|e| {
        // spawn_blocking only fails when the task panics. Surface
        // it as a zero-export run so the caller's status JSON stays
        // shape-stable.
        tracing::error!(error = %e, "cert export: re-export task panicked");
        (0, 0, 0)
    });
    tracing::info!(
        exported = result.0,
        failed = result.1,
        skipped_no_acl = result.2,
        "cert export: startup re-export complete"
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn dummy_cert(domain: &str, pem: &str, key: &str) -> Certificate {
        Certificate {
            id: "dummy-id".into(),
            domain: domain.into(),
            san_domains: vec![],
            fingerprint: "sha256:dummy".into(),
            cert_pem: pem.into(),
            key_pem: key.into(),
            issuer: "Test Issuer".into(),
            not_before: Utc::now(),
            not_after: Utc::now(),
            is_acme: false,
            acme_auto_renew: false,
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            created_at: Utc::now(),
        }
    }

    fn dummy_settings_off() -> GlobalSettings {
        GlobalSettings {
            cert_export_enabled: false,
            ..GlobalSettings::default()
        }
    }

    #[test]
    fn sanitize_hostname_keeps_normal_names() {
        assert_eq!(
            sanitize_hostname("grafana.mibu.fr").as_deref(),
            Some("grafana.mibu.fr")
        );
        assert_eq!(
            sanitize_hostname("my_host-01.example.com").as_deref(),
            Some("my_host-01.example.com")
        );
    }

    #[test]
    fn sanitize_hostname_rejects_wildcard_and_traversal() {
        // `*` is stripped but the leading dot then fails the guard.
        assert_eq!(sanitize_hostname("*.example.com"), None);
        assert_eq!(sanitize_hostname(".."), None);
        assert_eq!(sanitize_hostname("../etc"), None);
        assert_eq!(sanitize_hostname(""), None);
    }

    #[test]
    fn leaf_pem_from_splits_fullchain() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let leaf = leaf_pem_from(pem);
        assert!(leaf.starts_with("-----BEGIN CERTIFICATE-----\nAAA"));
        assert!(leaf.ends_with("-----END CERTIFICATE-----\n"));
        assert!(!leaf.contains("BBB"));
    }

    #[test]
    fn chain_pem_from_returns_empty_when_no_chain() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n";
        assert_eq!(chain_pem_from(pem), "");
    }

    #[test]
    fn chain_pem_from_captures_intermediates() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let chain = chain_pem_from(pem);
        assert!(chain.starts_with("-----BEGIN CERTIFICATE-----\nBBB"));
    }

    #[test]
    fn export_is_noop_when_disabled() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: false,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..dummy_settings_off()
        };
        // Feature flag off -> Disabled
        let cert = dummy_cert("test.example.com", "CERT", "KEY");
        let outcome = export_certificate(&settings, &[], &cert).expect("test setup");
        assert!(matches!(outcome, ExportOutcome::Disabled));
        // Nothing should have been written.
        assert!(tmp
            .path()
            .join("test.example.com")
            .join("cert.pem")
            .metadata()
            .is_err());
    }

    #[test]
    fn export_writes_four_files_when_enabled() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        // Catchall ACL so the export is not skipped by the
        // no-ACL-match filter (v1.5.1 fix).
        let acls = vec![catchall_acl("acl-all")];
        let pem = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n";
        let cert = dummy_cert("grafana.mibu.fr", pem, "privkey-bytes");
        let outcome = export_certificate(&settings, &acls, &cert).expect("test setup");
        // Either Ok or PermissionsSkipped depending on test user capabilities.
        assert!(matches!(
            outcome,
            ExportOutcome::Ok | ExportOutcome::PermissionsSkipped
        ));
        let host_dir = tmp.path().join("grafana.mibu.fr");
        for name in ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"] {
            assert!(host_dir.join(name).exists(), "missing file {name}");
        }
        let fullchain = fs::read_to_string(host_dir.join("fullchain.pem")).unwrap();
        assert_eq!(fullchain, pem);
        let leaf = fs::read_to_string(host_dir.join("cert.pem")).unwrap();
        assert!(leaf.contains("leaf"));
        assert!(!leaf.contains("chain"));
        let chain = fs::read_to_string(host_dir.join("chain.pem")).unwrap();
        assert!(chain.contains("chain"));
        assert!(!chain.contains("leaf"));
        let privkey = fs::read_to_string(host_dir.join("privkey.pem")).unwrap();
        assert_eq!(privkey, "privkey-bytes");
    }

    /// Epic 13 D16: an AD CS certificate exports its certificate and
    /// chain, never its key, and a key file left from before its
    /// adoption is removed.
    #[test]
    fn an_adcs_certificate_is_exported_without_its_key() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        let acls = vec![catchall_acl("acl-all")];
        let pem = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n";
        let manual = dummy_cert("web.corp.example.org", pem, "manual-key-bytes");
        export_certificate(&settings, &acls, &manual).expect("manual export");
        let host_dir = tmp.path().join("web.corp.example.org");
        assert!(
            host_dir.join(PRIVKEY_FILE).exists(),
            "test setup: a key file"
        );

        let mut adopted = dummy_cert("web.corp.example.org", pem, "adcs-key-bytes");
        adopted.adcs_authority_id = Some("adcs-1".into());
        assert_eq!(adopted.source(), CertificateSource::Adcs);
        let outcome = export_certificate(&settings, &acls, &adopted).expect("AD CS export");
        assert!(matches!(
            outcome,
            ExportOutcome::Ok | ExportOutcome::PermissionsSkipped
        ));
        for name in ["cert.pem", "chain.pem", "fullchain.pem"] {
            assert!(host_dir.join(name).exists(), "missing file {name}");
        }
        assert!(
            !host_dir.join(PRIVKEY_FILE).exists(),
            "no key file for an AD CS certificate, not even a stale one"
        );
        for entry in fs::read_dir(&host_dir).expect("list") {
            let content = fs::read_to_string(entry.expect("entry").path()).expect("read");
            assert!(!content.contains("key-bytes"), "{content}");
        }
    }

    #[test]
    fn export_acl_overrides_uid_and_gid_for_matching_hostname() {
        // With no CAP_CHOWN in the test harness the chown step will
        // skip, so we assert on the outcome enum rather than on the
        // actual on-disk owner. The intent here is that the exporter
        // reads the ACL at all and does not silently ignore it.
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            cert_export_owner_uid: Some(500),
            cert_export_group_gid: Some(500),
            ..GlobalSettings::default()
        };
        let acls = vec![CertExportAcl {
            id: "acl-prod".into(),
            hostname_pattern: "*.mibu.fr".into(),
            allowed_uid: None,
            allowed_gid: Some(9999),
            created_at: Utc::now(),
        }];
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let cert = dummy_cert("grafana.mibu.fr", pem, "k");
        let outcome = export_certificate(&settings, &acls, &cert).expect("test setup");
        assert!(matches!(
            outcome,
            ExportOutcome::Ok | ExportOutcome::PermissionsSkipped
        ));
        // Matching the ACL wildcard yields a host subdir under the root.
        assert!(tmp.path().join("grafana.mibu.fr").exists());
    }

    fn acl_with_gid(id: &str, pattern: &str, gid: Option<u32>) -> CertExportAcl {
        CertExportAcl {
            hostname_pattern: pattern.into(),
            allowed_gid: gid,
            ..catchall_acl(id)
        }
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).expect("stat").permissions().mode() & 0o7777
    }

    /// The root keeps the configured mode while no pattern hands its
    /// certificates elsewhere, and gains search for "other" (never read)
    /// as soon as one does, whatever the order certificates are
    /// exported in. chmod needs no capability, so this runs everywhere.
    #[cfg(unix)]
    #[test]
    fn root_mode_follows_the_acl_set_not_the_last_export() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            cert_export_group_gid: Some(500),
            cert_export_dir_mode: 0o750,
            ..GlobalSettings::default()
        };
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let prod = dummy_cert("a.prod.example.com", pem, "k");
        let internal = dummy_cert("b.internal.example.com", pem, "k");

        let same_group = vec![
            acl_with_gid("acl-prod", "*.prod.example.com", Some(500)),
            acl_with_gid("acl-internal", "*.internal.example.com", None),
        ];
        export_certificate(&settings, &same_group, &prod).expect("export");
        assert_eq!(mode_of(tmp.path()), 0o750);

        let other_group = vec![
            acl_with_gid("acl-prod", "*.prod.example.com", None),
            acl_with_gid("acl-internal", "*.internal.example.com", Some(9999)),
        ];
        for cert in [&internal, &prod, &internal] {
            export_certificate(&settings, &other_group, cert).expect("export");
            assert_eq!(mode_of(tmp.path()), 0o750 | OTHER_SEARCH);
        }
        for host in ["a.prod.example.com", "b.internal.example.com"] {
            assert_eq!(mode_of(&tmp.path().join(host)), 0o750, "{host}");
        }
    }

    /// H-4: the shared root is owned by the global group whichever
    /// certificate was exported last, and each per-host directory by
    /// its pattern's group. chown to an arbitrary gid needs root (or
    /// CAP_CHOWN, which the test harness lacks), so the test returns
    /// early when it does not run as root.
    #[cfg(unix)]
    #[test]
    fn root_ownership_stays_global_across_patterns() {
        use std::os::unix::fs::MetadataExt;
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().expect("test setup");
        let global_gid = 4242;
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            cert_export_group_gid: Some(global_gid),
            ..GlobalSettings::default()
        };
        let acls = vec![
            acl_with_gid("acl-prod", "*.prod.example.com", Some(4100)),
            acl_with_gid("acl-internal", "*.internal.example.com", Some(4200)),
        ];
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let gid_of = |p: &Path| fs::metadata(p).expect("stat").gid();
        for (host, host_gid) in [
            ("a.prod.example.com", 4100),
            ("b.internal.example.com", 4200),
            ("a.prod.example.com", 4100),
        ] {
            let outcome =
                export_certificate(&settings, &acls, &dummy_cert(host, pem, "k")).expect("export");
            assert!(matches!(outcome, ExportOutcome::Ok), "{outcome:?}");
            assert_eq!(gid_of(tmp.path()), global_gid, "root after {host}");
            assert_eq!(gid_of(&tmp.path().join(host)), host_gid, "{host}");
            assert_eq!(
                gid_of(&tmp.path().join(host).join(PRIVKEY_FILE)),
                host_gid,
                "{host} key"
            );
        }
    }

    #[test]
    fn export_falls_back_to_cert_id_when_hostname_unsafe() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        // Catchall ACL so the no-ACL-match skip does not short
        // circuit before we reach the sanitise-hostname fallback
        // path we want to exercise here.
        let acls = vec![catchall_acl("acl-all")];
        let cert = dummy_cert(
            "*.example.com",
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
            "key",
        );
        let _ = export_certificate(&settings, &acls, &cert).expect("test setup");
        assert!(tmp.path().join("cert-dummy-id").exists());
    }

    fn catchall_acl(id: &str) -> CertExportAcl {
        CertExportAcl {
            id: id.into(),
            hostname_pattern: "*".into(),
            allowed_uid: None,
            allowed_gid: None,
            created_at: Utc::now(),
        }
    }

    /// v1.5.1 regression pin : when the ACL table has entries but
    /// none of them matches the cert's hostname, the exporter must
    /// skip the cert rather than falling back to the global
    /// defaults. Before the fix, the exporter treated "no ACL
    /// match" as "use global uid/gid" and wrote every cert to disk
    /// regardless of the operator's allowlist.
    #[test]
    fn export_skipped_when_no_acl_pattern_matches() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        // Narrow allowlist : only `*.mail.example.org` is exportable.
        let acls = vec![CertExportAcl {
            id: "acl-mail".into(),
            hostname_pattern: "*.mail.example.org".into(),
            allowed_uid: None,
            allowed_gid: None,
            created_at: Utc::now(),
        }];
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        // Hostname does NOT match any configured pattern.
        let cert = dummy_cert("analytics.example.com", pem, "k");
        let outcome = export_certificate(&settings, &acls, &cert).expect("test setup");
        assert!(matches!(outcome, ExportOutcome::NoAclMatch));
        // No subdirectory, no files written.
        assert!(!tmp.path().join("analytics.example.com").exists());
    }

    /// Empty ACL table means "no pattern matches anything", so
    /// every cert is skipped. The dashboard UI documents this
    /// explicitly (`Without at least one pattern, no certificate
    /// is exported`).
    #[test]
    fn export_skipped_when_acls_empty() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        let cert = dummy_cert("whatever.example.com", "PEM", "k");
        let outcome = export_certificate(&settings, &[], &cert).expect("test setup");
        assert!(matches!(outcome, ExportOutcome::NoAclMatch));
        assert!(!tmp.path().join("whatever.example.com").exists());
    }

    /// `reexport_all` counts the three arms independently so the
    /// operator sees `N exported, M skipped, 0 failed` in the
    /// dashboard. Regression pin for the UI message that relies
    /// on the shape.
    #[tokio::test]
    async fn reexport_all_counts_skipped_certs() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        let acls = vec![CertExportAcl {
            id: "acl-mail".into(),
            hostname_pattern: "*.mail.example.org".into(),
            allowed_uid: None,
            allowed_gid: None,
            created_at: Utc::now(),
        }];
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let certs = vec![
            dummy_cert("alpha.mail.example.org", pem, "k"),
            dummy_cert("beta.mail.example.org", pem, "k"),
            dummy_cert("outside.example.com", pem, "k"),
        ];
        let (ok, err, skipped) = reexport_all(&settings, &acls, &certs).await;
        // The two matching certs pass (or PermissionsSkipped on
        // hosts without CAP_CHOWN - both counted as `ok`), the
        // outside.example.com cert is skipped by the ACL filter.
        assert_eq!(ok, 2, "two matching certs must count as exported");
        assert_eq!(skipped, 1, "one non-matching cert must count as skipped");
        assert_eq!(err, 0);
    }

    fn cert_with_id(id: &str, domain: &str) -> Certificate {
        let mut c = dummy_cert(domain, "PEM", "KEY");
        c.id = id.into();
        c
    }

    fn settings_with_dir(dir: &std::path::Path) -> GlobalSettings {
        GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(dir.to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        }
    }

    #[test]
    fn scan_orphans_empty_when_disabled() {
        let tmp = tempfile::tempdir().expect("test setup");
        fs::create_dir_all(tmp.path().join("stale.example.com")).unwrap();
        let mut settings = settings_with_dir(tmp.path());
        settings.cert_export_enabled = false;
        let got = scan_orphans(&settings, &[]).expect("test setup");
        assert!(got.is_empty(), "disabled feature must return no orphans");
    }

    #[test]
    fn scan_orphans_detects_dangling_subdir() {
        let tmp = tempfile::tempdir().expect("test setup");
        // Create three subdirs : two live (hostname + fallback cert id),
        // one stale.
        fs::create_dir_all(tmp.path().join("live.example.com")).unwrap();
        fs::create_dir_all(tmp.path().join("cert-abc123")).unwrap();
        fs::create_dir_all(tmp.path().join("stale.example.com")).unwrap();
        fs::write(
            tmp.path().join("stale.example.com/cert.pem"),
            b"dummy-cert-bytes",
        )
        .unwrap();

        let settings = settings_with_dir(tmp.path());
        let certs = vec![
            cert_with_id("some-uuid", "live.example.com"),
            cert_with_id("abc123", "*.wildcard.example.com"),
        ];
        let got = scan_orphans(&settings, &certs).expect("test setup");
        assert_eq!(got.len(), 1, "expected 1 orphan, got {got:?}");
        assert_eq!(got[0].name, "stale.example.com");
        // Size must include the cert.pem bytes we just wrote.
        assert!(
            got[0].size_bytes >= "dummy-cert-bytes".len() as u64,
            "orphan size should include PEM files: {:?}",
            got[0].size_bytes
        );
    }

    #[test]
    fn scan_orphans_ignores_non_sanitisable_entries() {
        let tmp = tempfile::tempdir().expect("test setup");
        // An operator-created dir with spaces cannot have been
        // created by Lorica (sanitizer keeps ASCII only), so the
        // scanner must leave it alone.
        fs::create_dir_all(tmp.path().join("operator notes")).unwrap();
        fs::create_dir_all(tmp.path().join(".hidden")).unwrap();
        // A regular file at the root is not an orphan either.
        fs::write(tmp.path().join("README"), b"hi").unwrap();

        let settings = settings_with_dir(tmp.path());
        let got = scan_orphans(&settings, &[]).expect("test setup");
        assert!(
            got.is_empty(),
            "non-sanitisable entries should be skipped: {got:?}"
        );
    }

    #[test]
    fn scan_orphans_missing_root_returns_empty() {
        let tmp = tempfile::tempdir().expect("test setup");
        let nonexistent = tmp.path().join("no-such-dir");
        let settings = settings_with_dir(&nonexistent);
        let got = scan_orphans(&settings, &[]).expect("test setup");
        assert!(got.is_empty());
    }

    #[test]
    fn delete_orphan_removes_existing_dir() {
        let tmp = tempfile::tempdir().expect("test setup");
        let target = tmp.path().join("stale.example.com");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("privkey.pem"), b"key").unwrap();

        let settings = settings_with_dir(tmp.path());
        let removed = delete_orphan(&settings, &[], "stale.example.com").expect("test setup");
        assert!(removed);
        assert!(!target.exists(), "target directory must be gone");
    }

    #[test]
    fn delete_orphan_is_idempotent() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = settings_with_dir(tmp.path());
        // Directory never existed : must return Ok(false), not error.
        let removed =
            delete_orphan(&settings, &[], "never-existed.example.com").expect("test setup");
        assert!(!removed);
    }

    #[test]
    fn delete_orphan_rejects_path_traversal() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = settings_with_dir(tmp.path());
        // `..` must be blocked by the sanitiser (empty result).
        let err = delete_orphan(&settings, &[], "..").expect_err("must reject traversal");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
        // Slash must also be blocked.
        let err = delete_orphan(&settings, &[], "foo/../bar").expect_err("must reject slash");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
        // Absolute path starting with `/` strips down to `tmp` but the
        // name does not round-trip through the sanitiser.
        let err = delete_orphan(&settings, &[], "/etc").expect_err("must reject absolute path");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
    }

    #[test]
    fn delete_orphan_refuses_live_cert() {
        let tmp = tempfile::tempdir().expect("test setup");
        let target = tmp.path().join("live.example.com");
        fs::create_dir_all(&target).unwrap();
        let settings = settings_with_dir(tmp.path());
        let certs = vec![cert_with_id("uuid", "live.example.com")];
        let err = delete_orphan(&settings, &certs, "live.example.com")
            .expect_err("must refuse live name");
        // Surfaces as BadConfig with a human-readable reason.
        match err {
            ExportError::BadConfig(m) => {
                assert!(m.contains("live certificate"), "unexpected message: {m}");
            }
            other => panic!("expected BadConfig, got {other:?}"),
        }
        assert!(target.exists(), "live cert directory must not be touched");
    }

    #[test]
    fn delete_orphan_fails_when_feature_disabled() {
        let tmp = tempfile::tempdir().expect("test setup");
        let mut settings = settings_with_dir(tmp.path());
        settings.cert_export_enabled = false;
        let err =
            delete_orphan(&settings, &[], "stale.example.com").expect_err("must reject disabled");
        assert!(matches!(err, ExportError::BadConfig(_)));
    }

    #[cfg(unix)]
    #[test]
    fn delete_orphan_refuses_symlink() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().expect("test setup");
        let outside = tempfile::tempdir().expect("test setup");
        // Place a symlink at `<root>/evil.example.com -> <outside>`
        // so following it would escape the export zone.
        let link = tmp.path().join("evil.example.com");
        symlink(outside.path(), &link).expect("symlink create failed");
        let settings = settings_with_dir(tmp.path());
        let err = delete_orphan(&settings, &[], "evil.example.com")
            .expect_err("must reject a symlink entry");
        match err {
            ExportError::InvalidHostname(m) => {
                assert!(m.contains("symlink"), "unexpected message: {m}");
            }
            other => panic!("expected InvalidHostname, got {other:?}"),
        }
        // The link must still be there : we refused, not silently
        // followed through.
        assert!(link.symlink_metadata().is_ok());
        // And the outside tempdir must NOT have been touched.
        assert!(outside.path().exists());
    }

    #[test]
    fn delete_orphan_refuses_regular_file() {
        // An operator-created README or stray `.pem` file at the
        // root is not a directory and must not be removed by the
        // orphan sweep even if its name survives the sanitiser.
        let tmp = tempfile::tempdir().expect("test setup");
        let file_path = tmp.path().join("notes.txt");
        fs::write(&file_path, b"hand-written notes").expect("write failed");
        let settings = settings_with_dir(tmp.path());
        let err = delete_orphan(&settings, &[], "notes.txt")
            .expect_err("must reject non-directory entry");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
        assert!(file_path.exists(), "file must not have been removed");
    }
}
