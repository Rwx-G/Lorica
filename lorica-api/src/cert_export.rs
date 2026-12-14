//! Filesystem export of issued certificates (v1.4.1).
//!
//! When `GlobalSettings.cert_export_enabled` is on, every time Lorica
//! issues or renews a certificate (ACME HTTP-01 / DNS-01 or self-signed
//! generation) the PEM payload is mirrored to
//! `<cert_export_dir>/<domain>/{cert,chain,fullchain,privkey}.pem`
//! so external tooling (Ansible, a HAProxy sidecar, a backup job) can
//! read the live bundle straight off disk without hitting the HTTP API.
//! A certificate issued by the AD CS authority is exported without its
//! private key (Epic 13 D16).
//!
//! Design notes:
//!
//! - **Linux-only**: the writer works on file descriptors through
//!   `openat` / `renameat` / `fchmod` / `fchown`. Lorica has been
//!   Linux-only since v1.0 per the project README.
//! - **Atomic writes**: every file is staged with a `.tmp` suffix in
//!   its own directory and `renameat`'d into place on success, so a
//!   reader sees the old file or the new one, never a partial one.
//! - **A directory name is never rewritten**: a certificate exports into
//!   a directory named after its domain exactly, or, for a wildcard or
//!   an IPv6 domain, after its id ([`export_dir_name`]); any other
//!   domain is refused, never stripped down to a name another
//!   certificate's directory carries.
//! - **No symlink is ever followed**: a per-host directory belongs to
//!   the uid its pattern names, so that uid can plant links in it.
//!   The export root and each per-host directory are opened with
//!   `O_NOFOLLOW` and refused when they are not real directories,
//!   every file operation resolves relative to those descriptors, the
//!   staging file is created with `O_EXCL | O_NOFOLLOW`, and modes and
//!   owners are applied to open descriptors, never to paths. A per-host
//!   directory owned by anyone but Lorica or the reader its pattern
//!   names is refused.
//! - **The configured group comes before the configured mode**: a file
//!   or directory takes its group while still owner-only, so the mode
//!   never grants read to Lorica's own group on the way. When the group
//!   change is refused (the shipped unit denies the chown family), the
//!   group and other bits are dropped from the mode: they were meant for
//!   the configured group, not for the one the entry keeps.
//! - **No POSIX ACL survives**: the access and default ACLs of each
//!   per-host directory and the access ACL of each staged file are
//!   removed before the mode is applied ([`strip_acls`]), so the mode
//!   and the owner are the whole of who reads a key. On a network
//!   filesystem that keeps its ACLs elsewhere (NFSv4, SMB), where that
//!   cannot be checked, the export reports
//!   [`ExportOutcome::PermissionsSkipped`].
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
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{openat, renameat, OFlag};
use nix::sys::stat::{mkdirat, Mode};
use nix::unistd::{unlinkat, UnlinkatFlags};

use lorica_config::models::{
    resolve_cert_export_acl, CertExportAcl, Certificate, CertificateSource, GlobalSettings,
};
use lorica_config::route_selection::is_ip_literal;

/// The file a certificate's private key is exported to.
const PRIVKEY_FILE: &str = "privkey.pem";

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
    /// Lorica runs without `CAP_CHOWN`), or the directory sits on a
    /// network filesystem whose ACLs Lorica cannot see or remove
    /// ([`acls_kept_elsewhere`]), so the mode and owner may not be the
    /// whole of who reads the key. Operator sees a warning in the log;
    /// the files are still on disk, owner-only when the group was not
    /// applied.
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
    /// The certificate's domain (or, for a fallback name, its id)
    /// cannot name a directory as it is written ([`export_dir_name`]).
    InvalidHostname(String),
    /// The per-host directory exists and belongs to an account other
    /// than Lorica or the reader its pattern names
    /// ([`host_dir_owner_accepted`]); nothing was written into it.
    ForeignOwner {
        /// The directory's name under the export root.
        directory: String,
        /// Its owner's uid.
        owner: u32,
    },
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExportError::BadConfig(m) => write!(f, "cert export config invalid: {m}"),
            ExportError::Io(e) => write!(f, "cert export io: {e}"),
            ExportError::DiskFull(e) => write!(f, "cert export: disk full ({e})"),
            ExportError::InvalidHostname(h) => write!(f, "cert export: invalid hostname {h:?}"),
            ExportError::ForeignOwner { directory, owner } => write!(
                f,
                "refusing to export into {directory:?}: it is owned by uid {owner}, neither \
                 Lorica's nor the reader's its pattern names; remove it, or chown it to one of \
                 them"
            ),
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

/// Whether `name` can be a directory under the export root exactly as
/// written: ASCII alphanumerics, `-`, `_` and `.` only, not empty, no
/// leading dot, no `..`. Nothing is ever stripped to make a name fit:
/// two names reduced to the same one would share a directory under two
/// different ACL matches.
fn is_safe_dir_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The prefix of the directories named after a certificate's id.
const ID_DIR_PREFIX: &str = "cert-";

/// The directory `cert` exports into: its domain as written, or
/// `cert-<id>` for a domain that is valid but cannot name a directory
/// (a wildcard, an IPv6 address) or that has the shape of a `cert-<id>`
/// name itself (one label under the prefix), so no domain can take
/// another certificate's id directory. The export ACL is matched on the
/// domain, which is therefore the directory's own name whenever the
/// domain names it.
///
/// # Errors
///
/// [`ExportError::InvalidHostname`] for any other domain, and for an id
/// outside the certificate id rule
/// ([`lorica_config::validation::certificate::validate_certificate_id`]):
/// an id holding a dot gave a `cert-<id>` name that a domain names too,
/// and a follower's rows arrive in a replicated blob, so the id is
/// whatever the control plane put there, an older import included.
fn export_dir_name(cert: &Certificate) -> Result<String, ExportError> {
    let domain = cert.domain.as_str();
    let takes_an_id_name = domain.starts_with(ID_DIR_PREFIX) && !domain.contains('.');
    if is_safe_dir_name(domain) && !takes_an_id_name {
        return Ok(domain.to_string());
    }
    if !(domain.starts_with("*.") || is_ip_literal(domain) || takes_an_id_name) {
        return Err(ExportError::InvalidHostname(domain.to_string()));
    }
    match lorica_config::validation::certificate::validate_certificate_id(&cert.id) {
        Ok(()) => Ok(format!("{ID_DIR_PREFIX}{}", cert.id)),
        Err(_) => Err(ExportError::InvalidHostname(cert.id.clone())),
    }
}

/// The directory names the live `certs` may export into: the one
/// [`export_dir_name`] gives, and each one's `cert-<id>`, so a domain
/// that moves between the two forms never shows a live directory as an
/// orphan.
fn live_dir_names(certs: &[Certificate]) -> std::collections::HashSet<String> {
    let mut live = std::collections::HashSet::with_capacity(certs.len() * 2);
    for cert in certs {
        if let Ok(name) = export_dir_name(cert) {
            live.insert(name);
        }
        live.insert(format!("{ID_DIR_PREFIX}{}", cert.id));
    }
    live
}

/// `fchown` that reads `EPERM` as "not allowed here" (`Ok(false)`):
/// without CAP_CHOWN, or under the shipped unit's seccomp rule for the
/// chown family, the export goes on with the process's own owner.
fn try_fchown(file: &File, uid: Option<u32>, gid: Option<u32>) -> std::io::Result<bool> {
    if uid.is_none() && gid.is_none() {
        return Ok(true);
    }
    match fchown(file, uid, gid) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(Errno::EPERM as i32) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Apply Unix owner/group/mode to an open file or directory. On a
/// best-effort basis: returns `Ok(false)` if the process does not have
/// the capability to chown, so the caller can flag the export as
/// `PermissionsSkipped` rather than failing hard. Working on the
/// descriptor rather than a path is what keeps a symlink swapped in
/// after the open from redirecting the chmod or the chown.
///
/// The group goes first, while the entry is still owner-only (a staged
/// file is created `0600`, a new directory `0700`): the mode applied
/// before it granted read to Lorica's own group until the chown. The
/// owner goes last, because without CAP_FOWNER only the owner may
/// change the mode. A refused group change keeps the entry owner-only
/// ([`mode_for_group`]).
fn apply_permissions(
    file: &File,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u32,
) -> std::io::Result<bool> {
    let group_applied = try_fchown(file, None, gid)?;
    file.set_permissions(fs::Permissions::from_mode(mode_for_group(
        mode,
        group_applied,
    )))?;
    let owner_applied = try_fchown(file, uid, None)?;
    Ok(group_applied && owner_applied)
}

/// The mode to apply: `mode`, or its owner bits alone when the group it
/// was configured for was not applied. The entry then keeps the group
/// it was created with, Lorica's own, and a group-readable mode would
/// hand the key to every member of it.
fn mode_for_group(mode: u32, group_applied: bool) -> u32 {
    if group_applied {
        mode
    } else {
        mode & OWNER_BITS
    }
}

/// The permission bits of an entry's owner (with the special bits off).
const OWNER_BITS: u32 = 0o700;

/// Apply permissions to `file`, recording a skipped chown in
/// `any_perm_skipped` and logging any other failure against `path`.
fn settle_permissions(
    file: &File,
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u32,
    any_perm_skipped: &mut bool,
) {
    match apply_permissions(file, uid, gid, mode) {
        Ok(true) => {}
        Ok(false) => *any_perm_skipped = true,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cert export: chmod failed");
        }
    }
}

fn errno_error(e: Errno) -> ExportError {
    std::io::Error::from(e).into()
}

/// Map the error of an `O_DIRECTORY | O_NOFOLLOW` open: a symlink
/// (`ELOOP`) or a non-directory (`ENOTDIR`) at `path` is a refusal
/// worded as such, anything else stays the I/O error it is.
fn refuse_unless_real_directory(path: &Path, e: std::io::Error) -> ExportError {
    let not_a_real_directory = [Errno::ELOOP, Errno::ENOTDIR]
        .iter()
        .any(|n| e.raw_os_error() == Some(*n as i32));
    if not_a_real_directory {
        ExportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to export into {}: not a real directory (a symlink is never followed)",
                path.display()
            ),
        ))
    } else {
        e.into()
    }
}

/// Open the export root, refusing it when it is a symlink or not a
/// directory.
fn open_export_root(root: &Path) -> Result<File, ExportError> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits())
        .open(root)
        .map_err(|e| refuse_unless_real_directory(root, e))
}

/// Create `<root>/<name>` if missing and open it, refusing an entry
/// that is a symlink or not a directory. Both steps resolve `name`
/// against the root's descriptor, so a root replaced after it was
/// opened is not followed either. The directory is created owner-only;
/// its configured mode is applied through the returned descriptor.
fn open_host_dir(root: &File, name: &str, host_dir: &Path) -> Result<File, ExportError> {
    match mkdirat(root, name, Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(e) => return Err(errno_error(e)),
    }
    openat(
        root,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| refuse_unless_real_directory(host_dir, e.into()))
}

/// Whether a per-host directory owned by `owner` may be exported into:
/// only when it is Lorica's own (`euid`, the creator of every directory
/// it makes) or the reader's its pattern names (`reader_uid`, which the
/// export chowns it to). Anyone else who owns it, a former reader after
/// its pattern moved or an account that created the name first, keeps
/// control of its entries and attributes: a default ACL it sets is
/// inherited by the next key staged there, and it can swap the files
/// the current reader consumes.
fn host_dir_owner_accepted(owner: u32, euid: u32, reader_uid: Option<u32>) -> bool {
    owner == euid || reader_uid == Some(owner)
}

/// Refuse the open per-host directory `host` unless
/// [`host_dir_owner_accepted`].
fn check_host_dir_owner(
    host: &File,
    host_dir: &Path,
    reader_uid: Option<u32>,
) -> Result<(), ExportError> {
    let owner = host.metadata()?.uid();
    let euid = nix::unistd::geteuid().as_raw();
    if host_dir_owner_accepted(owner, euid, reader_uid) {
        return Ok(());
    }
    Err(ExportError::ForeignOwner {
        directory: host_dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        owner,
    })
}

/// Stage `content` to `<name>.tmp` inside `dir`, give it its final mode
/// and owner through the open descriptor, fsync it, then rename it over
/// `name`. Whoever owns `dir` can plant a symlink at the staging name:
/// it is unlinked (the link itself, never its target), the staging file
/// is created with `O_EXCL | O_NOFOLLOW`, so a link that reappears
/// between the two fails the create instead of being written through,
/// and `renameat` replaces a link at `name` rather than following it.
/// Before it, a planted `privkey.tmp` link made the export write the
/// key into its target and chown that target to the directory's owner.
fn write_atomic(
    dir: &File,
    dir_path: &Path,
    name: &str,
    content: &[u8],
    (uid, gid, mode): (Option<u32>, Option<u32>, u32),
    any_perm_skipped: &mut bool,
) -> Result<(), ExportError> {
    let tmp = Path::new(name).with_extension("tmp");
    match unlinkat(dir, &tmp, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(e) => return Err(errno_error(e)),
    }
    let fd = openat(
        dir,
        &tmp,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .map_err(errno_error)?;
    let mut f = File::from(fd);
    if let Some(filesystem) = strip_acls(&f, &[ACCESS_ACL])? {
        tracing::warn!(
            path = %dir_path.join(name).display(),
            filesystem,
            "cert export: written on a filesystem whose ACLs Lorica cannot see or remove; \
             the file mode and owner may not be the whole of who reads it"
        );
        *any_perm_skipped = true;
    }
    f.write_all(content)?;
    settle_permissions(&f, &dir_path.join(name), uid, gid, mode, any_perm_skipped);
    f.sync_all()?;
    drop(f);
    renameat(dir, &tmp, dir, name).map_err(errno_error)
}

/// The extended attribute an entry's access ACL is stored in.
const ACCESS_ACL: &str = "system.posix_acl_access";

/// The extended attribute a directory's default ACL is stored in: what
/// an entry created in it inherits as its own access ACL.
const DEFAULT_ACL: &str = "system.posix_acl_default";

/// Remove the POSIX ACLs `names` from `fd`. An entry carrying none
/// (`ENODATA`) is no error. A filesystem without POSIX ACL support
/// (`EOPNOTSUPP`) is no error either, unless it keeps ACLs of its own
/// out of reach of these attributes ([`acls_kept_elsewhere`]): its name
/// is then returned, since what the mode and the owner grant is no
/// longer the whole of who reads the file.
///
/// Without this, a default ACL on a per-host directory (left by its
/// former owner, or set by whoever created the name first) was
/// inherited by every staged key, and the `fchmod` that followed set
/// the ACL mask from the group bits, so `0640` made a named-user entry
/// effective: that user read the key whatever its owner and group.
fn strip_acls(fd: &File, names: &[&str]) -> std::io::Result<Option<&'static str>> {
    for name in names {
        match rustix::fs::fremovexattr(fd, *name) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::NODATA => {}
            Err(e) if e == rustix::io::Errno::NOTSUP => {
                // Truncating is the point: a filesystem magic is a 32-bit
                // value, which `f_type` holds sign-extended on some targets.
                let magic = rustix::fs::fstatfs(fd)?.f_type as u32;
                return Ok(acls_kept_elsewhere(magic));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(None)
}

/// The network filesystems whose ACLs are not POSIX ACLs, by `statfs`
/// magic: NFSv4 keeps them in `system.nfs4_acl`, SMB and CIFS on the
/// server. Both answer `EOPNOTSUPP` to the POSIX ACL attributes while an
/// ACL of their own can still grant read to anyone the server admits.
const ACL_KEEPING_NETWORK_FILESYSTEMS: [(u32, &str); 4] = [
    (0x6969, "NFS"),
    (0x517B, "SMB"),
    (0xFF53_4D42, "CIFS"),
    (0xFE53_4D42, "SMB2"),
];

/// The name of the filesystem of `statfs` magic `magic` when it keeps
/// ACLs out of reach of the POSIX ACL attributes, `None` otherwise.
fn acls_kept_elsewhere(magic: u32) -> Option<&'static str> {
    ACL_KEEPING_NETWORK_FILESYSTEMS
        .iter()
        .find(|(known, _)| *known == magic)
        .map(|(_, name)| *name)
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

    let subdir_name = export_dir_name(cert)?;
    let host_dir = root.join(&subdir_name);
    // Belt to the name rule's braces, and the same containment check
    // the orphan-removal path already applies before it deletes. A
    // single path component cannot escape, so this only fires if the
    // name rule is ever weakened.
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

    // The root is the operator's own path, so the components above it
    // are trusted and created as needed; the root itself and everything
    // under it are not, and are opened without following symlinks.
    fs::create_dir_all(&root)?;
    let root_dir = open_export_root(&root)?;
    let host = open_host_dir(&root_dir, &subdir_name, &host_dir)?;
    check_host_dir_owner(&host, &host_dir, effective_uid)?;
    // A directory its reader already owns (a previous export chowned it)
    // can refuse the removal to Lorica without CAP_FOWNER; its ACLs are
    // then that reader's own business, and every file written below
    // loses the one it inherits anyway.
    let mut any_perm_skipped = false;
    match strip_acls(&host, &[ACCESS_ACL, DEFAULT_ACL]) {
        Err(e) if e.raw_os_error() == Some(Errno::EPERM as i32) => {}
        Err(e) => return Err(e.into()),
        Ok(None) => {}
        Ok(Some(filesystem)) => {
            tracing::warn!(
                path = %host_dir.display(),
                filesystem,
                "cert export: the directory is on a filesystem whose ACLs Lorica cannot see or \
                 remove; the export goes on, its permissions not guaranteed"
            );
            any_perm_skipped = true;
        }
    }

    // The root is shared by every certificate, so it takes the global
    // owner and group only. Giving it the matched pattern's owner made
    // it follow whichever certificate was exported last, which locked
    // the other patterns' readers out of it and could hand a reader
    // write access to every other certificate's directory.
    settle_permissions(
        &root_dir,
        &root,
        settings.cert_export_owner_uid,
        settings.cert_export_group_gid,
        root_dir_mode(settings, acls),
        &mut any_perm_skipped,
    );
    settle_permissions(
        &host,
        &host_dir,
        effective_uid,
        effective_gid,
        settings.cert_export_dir_mode,
        &mut any_perm_skipped,
    );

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
        match unlinkat(&host, PRIVKEY_FILE, UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => return Err(errno_error(e)),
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
        write_atomic(
            &host,
            &host_dir,
            name,
            content.as_bytes(),
            (effective_uid, effective_gid, settings.cert_export_file_mode),
            &mut any_perm_skipped,
        )?;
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
    /// held to `is_safe_dir_name`, so it is safe to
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
/// "Live" means either the directory a cert exports into or its
/// `cert-{id}` form, both covered so a cert with a wildcard domain
/// does not get flagged as an orphan.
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

    let live = live_dir_names(certs);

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
        // A name Lorica could not have written (non-UTF-8, spaces,
        // non-ASCII, a leading dot) is the operator's, never an orphan.
        let Some(name) = entry
            .file_name()
            .to_str()
            .filter(|name| is_safe_dir_name(name))
            .map(str::to_string)
        else {
            continue;
        };
        if live.contains(&name) {
            continue;
        }
        let (modified_at, size_bytes) = dir_metadata(&entry.path());
        orphans.push(OrphanDir {
            name,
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
/// - `name` is re-validated through `is_safe_dir_name` to reject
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

    // 1. This rejects `..`, `.`, empty, leading dot, slashes, and any
    //    character outside `[A-Za-z0-9._-]`.
    if !is_safe_dir_name(name) {
        return Err(ExportError::InvalidHostname(name.to_string()));
    }

    // 2. Verify this name is NOT a live cert directory (defense in
    //    depth : the scanner should never return a live name, but
    //    a race between scan and delete could.
    if live_dir_names(certs).contains(name) {
        return Err(ExportError::BadConfig(format!(
            "refusing to delete {name:?} : a live certificate still maps to this directory"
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
    let target = canon_root.join(name);
    match target.parent() {
        Some(p) if p == canon_root => {}
        _ => {
            return Err(ExportError::InvalidHostname(name.to_string()));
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
                "{name}: refusing to delete a symlink"
            )));
        }
        Ok(md) if !md.file_type().is_dir() => {
            return Err(ExportError::InvalidHostname(format!(
                "{name}: refusing to delete a non-directory entry"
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
                "{name}: resolved path escapes the export directory"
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

/// What [`reexport_all`] did, certificate by certificate.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReexportSummary {
    /// Certificates written, their permissions applied or not.
    pub exported: usize,
    /// Of those, the ones whose owner, group or ACLs could not be made
    /// what the settings say ([`ExportOutcome::PermissionsSkipped`]).
    pub permissions_skipped: usize,
    /// Certificates not written: an error, a refused directory included.
    pub failed: usize,
    /// Certificates no ACL pattern matches.
    pub skipped: usize,
    /// The per-host directories refused because another account owns
    /// them ([`ExportError::ForeignOwner`]), by name, sorted. Each needs
    /// the operator: one left by a reader before 1.11.2, when the
    /// exporter wrote into any directory, keeps refusing until it is
    /// removed or chowned.
    pub refused_directories: Vec<RefusedDirectory>,
}

/// A per-host directory [`reexport_all`] refused for its owner.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RefusedDirectory {
    /// Its name under the export root.
    pub directory: String,
    /// The uid that owns it.
    pub owner_uid: u32,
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
) -> ReexportSummary {
    if !settings.cert_export_enabled {
        return ReexportSummary::default();
    }
    let settings = settings.clone();
    let acls = acls.to_vec();
    let certs = certs.to_vec();
    let result = tokio::task::spawn_blocking(move || {
        let mut summary = ReexportSummary::default();
        for cert in &certs {
            match export_certificate(&settings, &acls, cert) {
                Ok(ExportOutcome::Ok) => summary.exported += 1,
                Ok(ExportOutcome::PermissionsSkipped) => {
                    summary.exported += 1;
                    summary.permissions_skipped += 1;
                }
                Ok(ExportOutcome::Disabled) => {}
                Ok(ExportOutcome::NoAclMatch) => summary.skipped += 1,
                Err(e) => {
                    summary.failed += 1;
                    tracing::warn!(cert_id = %cert.id, domain = %cert.domain, error = %e, "cert export failed on startup");
                    if let ExportError::ForeignOwner { directory, owner } = e {
                        summary.refused_directories.push(RefusedDirectory {
                            directory,
                            owner_uid: owner,
                        });
                    }
                }
            }
        }
        summary.refused_directories.sort_by(|a, b| a.directory.cmp(&b.directory));
        summary
    })
    .await
    .unwrap_or_else(|e| {
        // spawn_blocking only fails when the task panics. Surface
        // it as a zero-export run so the caller's status JSON stays
        // shape-stable.
        tracing::error!(error = %e, "cert export: re-export task panicked");
        ReexportSummary::default()
    });
    tracing::info!(
        exported = result.exported,
        permissions_skipped = result.permissions_skipped,
        failed = result.failed,
        skipped_no_acl = result.skipped,
        refused_directories = result.refused_directories.len(),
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
            issuer_cert_pem: None,
            created_at: Utc::now(),
        }
    }

    fn dummy_settings_off() -> GlobalSettings {
        GlobalSettings {
            cert_export_enabled: false,
            ..GlobalSettings::default()
        }
    }

    fn dir_name_of(id: &str, domain: &str) -> Result<String, String> {
        export_dir_name(&cert_with_id(id, domain)).map_err(|e| e.to_string())
    }

    /// No certificate can name another's directory: a domain with a dot
    /// names its own, an id holds no dot, and a dotless domain under the
    /// id prefix takes its own id directory. An id holding a dot is
    /// refused, where `a.example.com` gave `cert-a.example.com`, the
    /// directory of a certificate for that domain.
    #[test]
    fn an_id_directory_never_meets_a_domain_directory() {
        assert!(dir_name_of("a.example.com", "*.example.com").is_err());
        let ids = ["id-1", "a_b", "3f2b6c1e-6a0d-4f7c-9d55-0c3c2a6f1b21"];
        let domains = [
            "cert-id-1",
            "cert-a_b",
            "cert-a.example.com",
            "cert-id-1.example.com",
            "intranet",
            "*.example.com",
        ];
        // Two certificates for one domain share its directory by design,
        // as they share its ACL match; anything else sharing one is a
        // collision.
        let mut named: Vec<(String, &str, &str)> = Vec::new();
        for id in ids {
            for domain in domains {
                if let Ok(dir) = dir_name_of(id, domain) {
                    named.push((dir, id, domain));
                }
            }
        }
        for (dir, id, domain) in &named {
            for (other_dir, other_id, other_domain) in &named {
                assert!(
                    other_dir != dir || other_id == id || other_domain == domain,
                    "{dir}: {id} for {domain} and {other_id} for {other_domain}"
                );
            }
        }
    }

    #[test]
    fn a_domain_names_its_directory_as_written() {
        for domain in [
            "grafana.mibu.fr",
            "my_host-01.example.com",
            "192.0.2.10",
            "cert-manager.example.com",
        ] {
            assert_eq!(dir_name_of("id-1", domain).as_deref(), Ok(domain));
        }
    }

    #[test]
    fn a_wildcard_an_ipv6_address_or_an_id_shaped_domain_names_the_id_directory() {
        for domain in ["*.example.com", "2001:db8::1", "[2001:db8::1]", "cert-id-2"] {
            assert_eq!(
                dir_name_of("id-1", domain).as_deref(),
                Ok("cert-id-1"),
                "{domain}"
            );
        }
    }

    /// A domain is never stripped to fit: `victim.example!` used to land
    /// in `victim.example/` under the ACL matched on `victim.example!`.
    #[test]
    fn any_other_domain_is_refused_rather_than_rewritten() {
        for domain in [
            "victim.example!",
            "victim example.com",
            "*victim.example",
            "../etc",
            "..",
            ".hidden",
            "",
            "caf\u{e9}.example",
        ] {
            assert!(dir_name_of("id-1", domain).is_err(), "{domain:?}");
        }
        assert!(
            dir_name_of("../escape", "*.example.com").is_err(),
            "an id that is not a safe name is refused too"
        );
    }

    /// A POSIX ACL in its extended-attribute form (version 2, then
    /// `tag, perm, id` per entry, sorted by tag): owner `rwx`, a named
    /// user `r--`, group `r-x`, mask `rwx`, other nothing.
    fn acl_granting_read_to(uid: u32) -> Vec<u8> {
        const UNDEFINED: u32 = u32::MAX;
        let entries: [(u16, u16, u32); 5] = [
            (0x01, 7, UNDEFINED),
            (0x02, 4, uid),
            (0x04, 5, UNDEFINED),
            (0x10, 7, UNDEFINED),
            (0x20, 0, UNDEFINED),
        ];
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend_from_slice(&tag.to_le_bytes());
            value.extend_from_slice(&perm.to_le_bytes());
            value.extend_from_slice(&id.to_le_bytes());
        }
        value
    }

    /// Give `dir` a default ACL granting read to a named user, or
    /// `false` when the filesystem the tests run on has no ACLs.
    fn set_default_acl(dir: &Path) -> bool {
        let fd = File::open(dir).expect("test setup: open the directory");
        match rustix::fs::fsetxattr(
            &fd,
            DEFAULT_ACL,
            &acl_granting_read_to(4242),
            rustix::fs::XattrFlags::empty(),
        ) {
            Ok(()) => true,
            Err(e) if e == rustix::io::Errno::NOTSUP => {
                eprintln!("skipped: no POSIX ACL support on {}", dir.display());
                false
            }
            Err(e) => panic!("test setup: set a default ACL: {e}"),
        }
    }

    fn carries(path: &Path, acl: &str) -> bool {
        let fd = File::open(path).expect("test setup: open");
        match rustix::fs::fgetxattr_query(&fd, acl) {
            Ok(_) => true,
            Err(e) if e == rustix::io::Errno::NODATA => false,
            Err(e) => panic!("read {acl} of {}: {e}", path.display()),
        }
    }

    #[test]
    fn strip_acls_removes_what_a_file_inherited() {
        let tmp = tempfile::tempdir().expect("test setup");
        if !set_default_acl(tmp.path()) {
            return;
        }
        let path = tmp.path().join("inherits");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("test setup: create");
        assert!(carries(&path, ACCESS_ACL), "test setup: inherited");
        strip_acls(&file, &[ACCESS_ACL]).expect("stripped");
        assert!(!carries(&path, ACCESS_ACL));
        strip_acls(&file, &[ACCESS_ACL]).expect("nothing left to strip is no error");
    }

    /// A default ACL on a per-host directory, as a former reader leaves
    /// one: the export removes it and no exported file carries an ACL.
    #[test]
    fn an_export_leaves_no_acl_on_the_directory_or_its_files() {
        let tmp = tempfile::tempdir().expect("test setup");
        let host_dir = tmp.path().join("acl.example.com");
        fs::create_dir(&host_dir).expect("test setup");
        if !set_default_acl(&host_dir) {
            return;
        }
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        export_certificate(
            &catchall_settings(tmp.path()),
            &[catchall_acl("acl-all")],
            &dummy_cert("acl.example.com", pem, "k"),
        )
        .expect("exported");
        assert!(!carries(&host_dir, DEFAULT_ACL));
        assert!(!carries(&host_dir, ACCESS_ACL));
        for name in ["cert.pem", "chain.pem", "fullchain.pem", PRIVKEY_FILE] {
            assert!(!carries(&host_dir.join(name), ACCESS_ACL), "{name}");
        }
    }

    #[test]
    fn a_host_directory_is_accepted_from_lorica_or_the_reader_only() {
        let (euid, reader, stranger) = (998, 1001, 1002);
        assert!(host_dir_owner_accepted(euid, euid, Some(reader)));
        assert!(host_dir_owner_accepted(reader, euid, Some(reader)));
        assert!(host_dir_owner_accepted(euid, euid, None));
        assert!(!host_dir_owner_accepted(stranger, euid, Some(reader)));
        assert!(
            !host_dir_owner_accepted(0, euid, None),
            "root's own directory"
        );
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
    /// exported in. The global group is the process's own, which any
    /// process may give a file it owns, so the root's group is always
    /// applied and this runs without CAP_CHOWN. A per-host directory
    /// whose group could not be applied keeps its owner bits alone
    /// ([`mode_for_group`]), which is what an unprivileged run sees for
    /// the other group's directory.
    #[cfg(unix)]
    #[test]
    fn root_mode_follows_the_acl_set_not_the_last_export() {
        let tmp = tempfile::tempdir().expect("test setup");
        let own_gid = fs::metadata(tmp.path()).expect("stat").gid();
        let other_gid = own_gid.wrapping_add(1);
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            cert_export_group_gid: Some(own_gid),
            cert_export_dir_mode: 0o750,
            ..GlobalSettings::default()
        };
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let prod = dummy_cert("a.prod.example.com", pem, "k");
        let internal = dummy_cert("b.internal.example.com", pem, "k");

        let same_group = vec![
            acl_with_gid("acl-prod", "*.prod.example.com", Some(own_gid)),
            acl_with_gid("acl-internal", "*.internal.example.com", None),
        ];
        export_certificate(&settings, &same_group, &prod).expect("export");
        assert_eq!(mode_of(tmp.path()), 0o750);

        let other_group = vec![
            acl_with_gid("acl-prod", "*.prod.example.com", None),
            acl_with_gid("acl-internal", "*.internal.example.com", Some(other_gid)),
        ];
        for cert in [&internal, &prod, &internal] {
            export_certificate(&settings, &other_group, cert).expect("export");
            assert_eq!(mode_of(tmp.path()), 0o750 | OTHER_SEARCH);
        }
        for (host, gid) in [
            ("a.prod.example.com", own_gid),
            ("b.internal.example.com", other_gid),
        ] {
            let dir = tmp.path().join(host);
            let group_applied = fs::metadata(&dir).expect("stat").gid() == gid;
            assert_eq!(
                mode_of(&dir),
                mode_for_group(0o750, group_applied),
                "{host}"
            );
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

    fn catchall_settings(root: &Path) -> GlobalSettings {
        GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(root.to_string_lossy().into_owned()),
            cert_export_file_mode: 0o640,
            ..GlobalSettings::default()
        }
    }

    /// A staging-name symlink planted in a per-host directory (which the
    /// pattern's uid owns) is replaced, never written through: its
    /// target keeps its content and mode, and the key lands in a regular
    /// file with the configured mode.
    #[cfg(unix)]
    #[test]
    fn a_planted_staging_symlink_is_not_followed() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().expect("test setup");
        let outside = tempfile::tempdir().expect("test setup");
        let settings = catchall_settings(tmp.path());
        let acls = vec![catchall_acl("acl-all")];
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let host = "victim.example.com";
        export_certificate(&settings, &acls, &dummy_cert(host, pem, "old-key")).expect("export");

        let target = outside.path().join("lorica.db");
        fs::write(&target, b"database bytes").expect("test setup");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("test setup");
        let host_dir = tmp.path().join(host);
        symlink(&target, host_dir.join("privkey.tmp")).expect("plant link");

        export_certificate(&settings, &acls, &dummy_cert(host, pem, "new-key")).expect("export");

        assert_eq!(fs::read(&target).expect("read target"), b"database bytes");
        assert_eq!(mode_of(&target), 0o600, "the link target was chmod'ed");
        let key = host_dir.join(PRIVKEY_FILE);
        let md = fs::symlink_metadata(&key).expect("stat key");
        assert!(md.file_type().is_file(), "the key must be a regular file");
        assert_eq!(fs::read_to_string(&key).expect("read key"), "new-key");
        assert_eq!(mode_of(&key), 0o640);
        assert!(
            fs::symlink_metadata(host_dir.join("privkey.tmp")).is_err(),
            "no staging entry is left behind"
        );
    }

    /// A per-host directory replaced by a symlink is refused: nothing is
    /// written through it and its target's mode is left alone.
    #[cfg(unix)]
    #[test]
    fn a_host_directory_that_is_a_symlink_is_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().expect("test setup");
        let outside = tempfile::tempdir().expect("test setup");
        fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o700)).expect("test setup");
        let host = "victim.example.com";
        let link = tmp.path().join(host);
        symlink(outside.path(), &link).expect("plant link");

        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let err = export_certificate(
            &catchall_settings(tmp.path()),
            &[catchall_acl("acl-all")],
            &dummy_cert(host, pem, "k"),
        )
        .expect_err("a symlinked host directory must be refused");
        assert!(err.to_string().contains("not a real directory"), "{err}");
        assert_eq!(
            fs::read_dir(outside.path()).expect("list").count(),
            0,
            "nothing may be written through the link"
        );
        assert_eq!(mode_of(outside.path()), 0o700);
        assert!(fs::symlink_metadata(&link)
            .expect("stat link")
            .file_type()
            .is_symlink());
    }

    /// An export root that is a symlink is refused the same way.
    #[cfg(unix)]
    #[test]
    fn an_export_root_that_is_a_symlink_is_refused() {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir().expect("test setup");
        let outside = tempfile::tempdir().expect("test setup");
        let root = parent.path().join("exported-certs");
        symlink(outside.path(), &root).expect("plant link");

        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let err = export_certificate(
            &catchall_settings(&root),
            &[catchall_acl("acl-all")],
            &dummy_cert("a.example.com", pem, "k"),
        )
        .expect_err("a symlinked root must be refused");
        assert!(err.to_string().contains("not a real directory"), "{err}");
        assert_eq!(fs::read_dir(outside.path()).expect("list").count(), 0);
    }

    #[test]
    fn a_wildcard_certificate_exports_into_its_id_directory() {
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = GlobalSettings {
            cert_export_enabled: true,
            cert_export_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..GlobalSettings::default()
        };
        // Catchall ACL so the no-ACL-match skip does not short
        // circuit before the directory name is chosen.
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
        let summary = reexport_all(&settings, &acls, &certs).await;
        // The two matching certs pass (or PermissionsSkipped on
        // hosts without CAP_CHOWN - both counted as exported), the
        // outside.example.com cert is skipped by the ACL filter.
        assert_eq!(
            summary.exported, 2,
            "two matching certs must count as exported"
        );
        assert_eq!(
            summary.skipped, 1,
            "one non-matching cert must count as skipped"
        );
        assert_eq!(summary.failed, 0);
        assert!(summary.refused_directories.is_empty());
    }

    /// A per-host directory another account owns is listed by the
    /// re-export, with its owner, beyond the log line: one a reader left
    /// before 1.11.2 keeps refusing every export until the operator acts.
    /// Needs root to give the directory away, which the CI container has.
    #[tokio::test]
    async fn the_reexport_lists_a_directory_another_account_owns() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().expect("test setup");
        let settings = catchall_settings(tmp.path());
        let stranger = 4242;
        let owned = tmp.path().join("owned.example.com");
        fs::create_dir(&owned).expect("test setup");
        std::os::unix::fs::chown(&owned, Some(stranger), None).expect("test setup: chown");
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n";
        let certs = vec![
            dummy_cert("owned.example.com", pem, "k"),
            cert_with_id("id-2", "free.example.com"),
        ];
        let summary = reexport_all(&settings, &[catchall_acl("acl-all")], &certs).await;
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.exported, 1);
        assert_eq!(
            summary.refused_directories,
            [RefusedDirectory {
                directory: "owned.example.com".to_string(),
                owner_uid: stranger,
            }]
        );
        assert!(!owned.join(PRIVKEY_FILE).exists());
    }

    /// A refused group change leaves an entry owner-only: the group bits
    /// were for the configured group, and the entry keeps Lorica's.
    #[test]
    fn a_refused_group_keeps_the_entry_owner_only() {
        assert_eq!(mode_for_group(0o640, true), 0o640);
        assert_eq!(mode_for_group(0o640, false), 0o600);
        assert_eq!(mode_for_group(0o751, false), 0o700);
    }

    /// The network filesystems whose ACLs live outside the POSIX ACL
    /// attributes are told apart from a local filesystem without ACLs.
    #[test]
    fn a_network_filesystem_keeping_its_own_acls_is_recognised() {
        for (magic, name) in ACL_KEEPING_NETWORK_FILESYSTEMS {
            assert_eq!(acls_kept_elsewhere(magic), Some(name));
        }
        const EXT4: u32 = 0xEF53;
        const TMPFS: u32 = 0x0102_1994;
        assert_eq!(acls_kept_elsewhere(EXT4), None);
        assert_eq!(acls_kept_elsewhere(TMPFS), None);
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
        // created by Lorica (its names are ASCII only), so the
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
        // `..` must be blocked by the name rule.
        let err = delete_orphan(&settings, &[], "..").expect_err("must reject traversal");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
        // Slash must also be blocked.
        let err = delete_orphan(&settings, &[], "foo/../bar").expect_err("must reject slash");
        assert!(matches!(err, ExportError::InvalidHostname(_)));
        // An absolute path is not a single safe name either.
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
        // orphan sweep even though its name is a safe one.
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
