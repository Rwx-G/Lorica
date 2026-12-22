# Certificate Filesystem Export - Threat Model

**Feature:** v1.5.0 `cert_export_*` + `cert_export_acls` + `GET /api/v1/certificates/:id/download` + orphan sweep
**Author:** Romain G.
**Status:** Shipped. Disabled by default. Operator opt-in.

## 1. Purpose

The certificate filesystem export zone mirrors issued certificates
(ACME or self-signed) as plain PEM files under a configurable
directory so external tooling (Ansible, HAProxy sidecar, backup
jobs, `monit`, anything that watches a filesystem path) can pick up
the live bundle without talking to the management API.

This document enumerates the trust boundaries, the threat actors,
and the mitigations the v1.5.0 implementation takes. It is scoped to
the export feature - the wider Lorica threat model lives in
`docs/security/threat-model.md`.

## 2. Assets at risk

| Asset                                  | Sensitivity      | Where it lives                                          |
|----------------------------------------|------------------|---------------------------------------------------------|
| Private-key material (`privkey.pem`)   | CRITICAL         | On disk once the feature is enabled                     |
| Full certificate chain (`fullchain.pem`) | Moderate       | On disk once the feature is enabled                     |
| Operator session cookie                | HIGH             | Only on the dashboard / management API path             |
| Cert-export ACL rows                   | Low (metadata)   | `cert_export_acls` SQLite table                         |

The private key is the highest-value secret in any TLS deployment.
Every mitigation below is geared at making sure the key never leaves
the disk footprint the operator explicitly configured.

## 3. Trust boundaries

```
+---------------------+    over HTTPS + session cookie    +------------------+
|  Operator browser   |  <---------------------------->   | Management API   |
+---------------------+                                   +--------+---------+
                                                                   |
                                                                   | in-process
                                                                   v
                                                          +--------+---------+
                                                          | Lorica process   |
                                                          |  (lorica user)   |
                                                          +--------+---------+
                                                                   |
                                                                   | write() + chown()
                                                                   v
                                                          +--------+---------+
                                                          | /var/lib/lorica/ |
                                                          |  exported-certs/ |
                                                          +--------+---------+
                                                                   |
                                                                   | read (unprivileged user)
                                                                   v
                                                          +--------+---------+
                                                          | External tools   |
                                                          |  (Ansible, ...)  |
                                                          +------------------+
```

Trust boundary 1 (browser ↔ API) is the same as every other
dashboard action and reuses the existing session / CSRF /
rate-limit plumbing.

Trust boundary 2 (Lorica ↔ disk) is the new boundary v1.5.0
introduces. Everything below documents how that boundary is kept
narrow.

Trust boundary 3 (disk ↔ external consumer) is where the operator
takes ownership of securing the bundle. The systemd unit already
ships with `ReadWritePaths=/var/lib/lorica`, so only the lorica
service user (and root) can write into the export dir.

## 4. Adversaries

- **A1 - Malicious local user.** A regular Unix user on the host
  who did not get read access to the export directory but can still
  access the filesystem. Goal: exfiltrate a private key.
- **A2 - Authenticated operator with limited intent.** A legitimate
  dashboard user who types a bogus export directory or a
  path-traversal pattern into the ACL editor.
- **A3 - Unauthenticated network attacker.** Can reach the
  management port. Goal: read a cert bundle over HTTP.
- **A4 - Compromised Lorica process.** RCE in Lorica itself. Goal:
  pivot by writing keys to arbitrary paths outside the export dir.
- **A5 - A consumer an ACL row names.** The Unix user a pattern's
  `allowed_uid` (or the global `cert_export_owner_uid`) designates
  owns the per-host directories its certificates land in, and can
  therefore create, delete and rename entries in them. Goal: turn
  Lorica's next export into a write, chmod or chown of a file
  outside the export zone (the configuration database, the at-rest
  encryption key).

## 5. Threats + mitigations

### T1 - Unintended world-readable key material (A1)

| | |
|-|-|
| **Scenario** | Operator enables the export but leaves the default file mode `0o644` or weaker. A colocated unprivileged user reads `privkey.pem`. |
| **Mitigation** | Default `cert_export_file_mode = 0o640` and `cert_export_dir_mode = 0o750`. Per-pattern ACL rows override the `chown` target of a certificate's own directory and files, so Ansible / HAProxy sidecars land in a dedicated Unix group without opening the dir. The shared export root never takes a pattern's owner: it is owned by the global `cert_export_owner_uid` / `cert_export_group_gid` and carries `cert_export_dir_mode`. When at least one pattern names a uid or gid other than the global ones, the root also gets search for "other" (`o+x`, never `o+r`), so that pattern's readers can reach their own directory by name without being able to list the root; each per-host directory keeps `cert_export_dir_mode`, so it is the per-host directory and the file mode that keep one pattern's readers out of another pattern's keys. Since v1.11.2: before it, the root took the owner and group of whichever certificate was exported last (with `CAP_CHOWN`). The dashboard surfaces a red warning banner at the top of the settings tab before the operator flips the enable toggle. |
| **Residual risk** | Operator deliberately weakens the modes (e.g. `0o666`). This is out of scope - the feature documents the safe default and the banner warns. A per-host directory someone else controls is T9. |

### T2 - Path traversal via ACL pattern or export dir (A2, A4)

| | |
|-|-|
| **Scenario** | Operator or attacker submits `cert_export_dir = /etc/../tmp/..` or an ACL pattern of `../etc/passwd` hoping the exporter writes outside the configured zone. |
| **Mitigation** | Backend `validate_pattern` + `validate_abs_path` (`lorica-config::validation::settings`) reject any `/..`, trailing `/..`, leading dot, `*`-in-the-middle wildcard, or non-DNS character BEFORE the value is stored. A certificate's directory is named by `lorica-api::cert_export::export_dir_name`: the domain exactly as stored when it is a safe name (ASCII letters, digits, `-`, `_`, `.`, no leading dot, no `..`), `cert-<id>` for a wildcard or IPv6 domain, and nothing at all for any other domain, which is refused and logged, so even a malformed row in the `certificates` table (e.g. one stored by an older release) cannot produce a disk path containing `..`. Since v1.11.2 the domain is never stripped down to a name that fits: before, `victim.example!` was exported into `victim.example/`, another certificate's directory, under the ACL that matched `victim.example!`, and the upload, replacement, self-signed and import paths now refuse a domain outside the hostname charset (`lorica-config::validation::certificate`). A domain shaped like an id directory (`cert-` and one label) takes its own `cert-<id>`, so no domain can name another certificate's id directory. Since v1.11.2 a certificate id is ASCII letters, digits, `-` and `_` (`validate_certificate_id`): an import refuses any other, and the exporter refuses to name a directory after one, a row an older import stored or a replicated blob carries included. An id holding a dot made `cert-<id>` a name a domain could carry too: the certificate whose id is `a.example.com` and the one for the domain `cert-a.example.com` shared a directory under two ACL matches. Matching front-end validators mirror both checks at blur time. |
| **Residual risk** | None identified for the write path. Read-side traversal on `GET /api/v1/certificates/:id/download` is prevented by `sanitize_filename` which rejects any filename starting with `.` or containing `..`. |

### T3 - Race between concurrent renewals + external readers (A2, A4)

| | |
|-|-|
| **Scenario** | An external tool reads `privkey.pem` while the ACME renewal path is mid-way through writing the new key. Half-written content leaks or the tool consumes a zero-byte file. |
| **Mitigation** | Atomic write via stage-to-`.tmp` → `fsync` → `rename`. The staging file sits in the same directory as the file it replaces, so POSIX `rename(2)` is atomic and an external reader always sees either the old full file or the new full file. Its mode and owner are applied before the rename, so the final name never carries a looser mode, even briefly. |
| **Residual risk** | Readers that do not tolerate mid-cycle `ENOENT` (the `.tmp` briefly exists). Typical tools retry on ENOENT; this is a documented caveat. |

### T3b - Symlinks planted in the export tree (A5)

| | |
|-|-|
| **Scenario** | A5 owns `<export>/<host>/` and plants `privkey.tmp -> /var/lib/lorica/lorica.db`. A writer that creates the staging file by path truncates the database and writes the PEM into it, renames the link onto `privkey.pem`, then chmods and chowns by path, which follows the link and hands the database to A5 when Lorica holds `CAP_CHOWN`. A global owner other than `lorica`, which owns the export root, can likewise replace a per-host directory with a link so that the directory creation and its chown land on the link's target. |
| **Mitigation** | Since v1.11.2 no symlink in the export tree is followed. The export root and each per-host directory are opened with `O_DIRECTORY` and `O_NOFOLLOW`, and an entry that is a symlink or not a directory is refused: the certificate is not exported and the refusal is logged. Every operation under the root resolves relative to those descriptors (`mkdirat`, `openat`, `unlinkat`, `renameat`), so a directory swapped after it was opened is not followed either. A stale staging entry is unlinked, which removes a link and never touches its target; the staging file is then created with `O_CREAT`, `O_EXCL` and `O_NOFOLLOW`, so a link that reappears in between fails the create. Modes and owners are applied with `fchmod` and `fchown` on the open descriptors, never by path, and the rename replaces whatever sits at the final name rather than following it. The configured export directory must therefore be a real directory, not a symlink; the components above it are the operator's and are resolved normally. |
| **Residual risk** | Without `CAP_CHOWN` (the shipped unit denies it) the chown half was never reachable, but the write through a planted link was, and that is what this closes. A5 can still delete or replace its own copies of the files, which it can already read; that does not reach anything outside its directory. |

### T4 - Feature leak when disabled (A2, A4)

| | |
|-|-|
| **Scenario** | Operator toggles `cert_export_enabled=false` but the exporter keeps writing because the code path forgot to re-read the setting. |
| **Mitigation** | `export_certificate` short-circuits as the first statement when `settings.cert_export_enabled == false` OR `cert_export_dir.is_none()`. Unit test `export_is_noop_when_disabled` pins both branches. E2E smoke `run-cert-export-smoke.sh` re-verifies after the settings flip: `POST /cert-export/reapply` returns `enabled=false` and `exported=0`. |
| **Residual risk** | None identified. |

### T5 - Unauthorised download (A3)

| | |
|-|-|
| **Scenario** | Network attacker reaches the management port and issues `GET /api/v1/certificates/:id/download?part=key` to exfiltrate every key. |
| **Mitigation** | The download route is gated by the same `protected_routes` session layer as every other `/api/v1/*` endpoint. A second layer of defense in depth: `RateLimiter` caps the endpoint at 5 downloads / 60s per client IP (bucket shape reused from the login flow). Every call writes a `tracing::warn!` audit line with the client IP, cert id, domain, and selected part. An operator can grep the journal for the audit line after-the-fact. Since v1.6.0 the route needs the Operator role, so a Viewer session cannot download (`lorica-api/src/middleware/authorize.rs`); since v1.10.0 the key of an AD CS certificate is never served (`part=key` and `bundle` refused); since v1.11.0 a session that still owes its forced password change is refused here as everywhere else (`403 password_change_required`). No automation token or MCP tool reaches the download: the automation plane maps no scope to it. |
| **Residual risk** | An attacker who already has a valid session cookie can exfiltrate keys. This is the same risk as every other state-mutating endpoint; it is covered by the wider hardening guide (rotate the admin password, restrict management port to localhost + proxy, etc.). |

### T6 - ACL rule bypass via wildcard collision (A2)

| | |
|-|-|
| **Scenario** | Two ACL rows match the same hostname (e.g. `*.mibu.fr` and `*.prod.mibu.fr`). The operator expected the more specific one to win but a naive implementation might apply the first-inserted rule. |
| **Mitigation** | `resolve_cert_export_acl` ranks matches by specificity: exact hostname > wildcard suffix length > catch-all. The logic lives in `lorica-config::models::cert_export_acl` and is covered by unit tests that explicitly assert the ordering with the two-pattern-one-host scenario. Two rows carrying the same pattern would tie, and the newest would win silently: since v1.11.2 `POST /api/v1/cert-export/acls` refuses a pattern an existing row already carries, compared case-insensitively, with `409 Conflict`. |
| **Residual risk** | None - the ordering is deterministic and tested. |

### T7 - Missing CAP_CHOWN silently downgrades permissions (A2)

| | |
|-|-|
| **Scenario** | Operator configures `cert_export_owner_uid = 1001` (Ansible user). Lorica runs without `CAP_CHOWN`, so `fchown` returns `EPERM` and the file silently stays owned by the lorica process user. Ansible cannot read the bundle. |
| **Mitigation** | `apply_permissions` detects `EPERM` and returns `ExportOutcome::PermissionsSkipped` which is logged at `warn!`. `POST /cert-export/reapply` counts those certificates in `permissions_skipped` (they are also in `exported`: their files are on disk). Since v1.11.2 a refused group change also drops the group and other bits from the mode, so the file stays owner-only: the shipped unit denies the chown family outright (`SystemCallFilter=~@chown:EPERM`), and `cert_export_file_mode = 0o640` applied anyway made the key readable by Lorica's own group, the group it was created with, instead of the configured one. The systemd unit documents the opt-in `CAP_CHOWN` in a comment block. |
| **Residual risk** | Operator ignores the warn line. This is documented in the settings tab hint text. |

### T8 - ENOSPC turns into a cascading renewal failure (A2)

| | |
|-|-|
| **Scenario** | The export filesystem fills up mid-renewal. An upstream ACME flow that depends on `export_certificate` returning `Ok` would otherwise fail and the operator loses the cert. |
| **Mitigation** | `export_certificate` is call-at-the-end-of-issuance and its failure is never propagated to the ACME caller. Every call path (`certificates::create_certificate`, `certificates::generate_self_signed`, `acme::http01`, `acme::dns01`, `acme::dns01_manual`) swallows the error into a `tracing::warn!` line. ENOSPC is surfaced as a dedicated `ExportError::DiskFull` variant so an operator grepping the journal can distinguish "quota ran out" from "unknown I/O error". |
| **Residual risk** | The in-DB certificate is still the source of truth; the disk copy can always be regenerated via `POST /cert-export/reapply` after clearing space. |

### T9 - A per-host directory someone else controls (A5, A1)

| | |
|-|-|
| **Scenario** | A per-host directory exists before Lorica exports into it and belongs to another account: a former reader whose pattern the operator moved to another uid, or any account with write access to the export root that created the name first, root included. Its owner keeps control of the directory's entries and attributes: it can give the directory a default ACL that the next staged key inherits, readable by whoever it names whatever `cert_export_file_mode` says, or swap the files the current reader consumes for a certificate and key of its own. Separately, the file mode used to be applied before the group change, so a staged key was readable by Lorica's own group between the two calls. |
| **Mitigation** | Since v1.11.2 the exporter refuses a per-host directory owned by anyone but Lorica's process user or the uid the certificate's pattern names (falling back to `cert_export_owner_uid`): the certificate is not exported and the refusal names the owner. A staged file (created `0600`) and a new per-host directory (created `0700`) take their group first, while still owner-only, then their mode, then their owner. |
| **Residual risk** | A directory left by a former reader must be removed or chowned by the operator before exports resume there; that is the intended outcome, since the former reader could otherwise keep reading the new key. `POST /cert-export/reapply` lists each refused directory and its owner in `refused_directories`, beyond the log line. |
| **Upgrade note** | Before v1.11.2 the exporter wrote into a per-host directory whoever owned it, so an install upgraded from an earlier release can hold directories a former reader, or an account that created the name first, still owns. After the upgrade, run a re-export (Settings, Cert export, or `POST /api/v1/cert-export/reapply`) and act on every entry of `refused_directories`: remove the directory, or chown it to Lorica's user or to the reader its pattern names. Until then the certificate is not exported there, and the files already in it are the last ones written before the upgrade. |

### T10 - A POSIX ACL widening who reads a key (A5, A1)

| | |
|-|-|
| **Scenario** | A per-host directory carries a default ACL naming a user, set by the account that owned it before (a former reader whose directory Lorica chowned to the new reader with `CAP_CHOWN`, or whoever created the name). Every staged file inherits it as its access ACL, and `fchmod(0640)` then sets the ACL mask from the group bits, which makes the named user's read entry effective: that user reads `privkey.pem` whatever its owner and group, and `ls -l` shows only a `+`. |
| **Mitigation** | Since v1.11.2 the exporter removes the access and default ACLs (`system.posix_acl_access`, `system.posix_acl_default`) of each per-host directory, and the access ACL of each staged file before anything is written to it, so the file mode and the owner are the whole of who reads a key. An entry with no ACL is no error, and neither is a local filesystem without ACL support. A network filesystem that answers the removal with `EOPNOTSUPP` while keeping ACLs of its own (NFS, whose NFSv4 ACLs live in `system.nfs4_acl`, and SMB or CIFS, whose ACLs live on the server; told apart by their `statfs` magic) cannot be checked: the export still writes the files, reports `PermissionsSkipped` (counted in `permissions_skipped` by `/reapply`) and logs a warning naming the filesystem. Writing anyway is deliberate: an operator who put the export zone on a share chose its server's access control, which Lorica could not enforce even on the mode bits, and refusing would silently stop a consumer that works. Together with T9, an ACL set by an owner other than Lorica or the reader cannot reach a new key on a local filesystem. |
| **Residual risk** | A per-host directory its reader already owns can refuse the directory's removal to Lorica without `CAP_FOWNER`; the directory's ACLs are then that reader's own, and the files still lose what they inherit. An ACL on the export root itself is the operator's, and is left alone. On an NFS or SMB share, who reads a key is decided by the server's ACLs: keep the export zone on a local filesystem, or audit the share's ACLs yourself. |

## 6. Explicit non-goals

- **No PKCS#12 output.** v1.5.0 ships PEM only. Operators who need
  a `.p12` bundle for a Java keystore can generate one from the PEM
  files with `openssl pkcs12 -export`.
- **No key encryption on disk.** The whole point of this feature is
  that the key lands in a form external tools can consume without
  first decrypting. If your threat model requires at-rest
  encryption, mount the export directory on an encrypted volume
  (LUKS, EBS-KMS) instead of adding application-level encryption
  that defeats the consumer-visibility goal.
- **No automated cleanup of orphaned hostnames.** If the operator
  deletes a cert in the dashboard, the on-disk directory is NOT
  removed. This is deliberate: a consumer that cached the path
  must see a stable filesystem layout. Removal is an explicit
  operator action, surfaced via the dashboard Settings → Cert
  export tab ("Orphan directories" section in v1.5.0) or via
  `rm -rf /var/lib/lorica/exported-certs/<host>` on the shell.
  The API endpoints `GET /api/v1/cert-export/orphans` and
  `DELETE /api/v1/cert-export/orphans/{name}` re-validate the name
  through the export's directory-name rule + the live-cert set before any
  filesystem write, so a stale or racy click cannot blow away a
  directory that still corresponds to an issued cert.
- **No mirror to remote storage.** v1.5.0 writes locally. S3 /
  remote-sync flavours are out of scope.

## 7. Deployment checklist

Operators enabling this feature should, in order:

1. Decide whether the bundle will be consumed by a specific Unix
   user. If yes, create the target group (`lorica-certs`), add the
   consumer's user to it, and plan to set `cert_export_group_gid`
   to its GID in the dashboard.
2. (If chown is required) Grant `CAP_CHOWN` to the systemd unit by
   editing `dist/lorica.service` (uncomment the `CAP_CHOWN` line on
   both `CapabilityBoundingSet` and `AmbientCapabilities`), or
   override via `systemctl edit lorica`.
3. If pointing `cert_export_dir` at a path OTHER than
   `/var/lib/lorica/exported-certs`, add the new path to
   `ReadWritePaths=` in the systemd unit (`ProtectSystem=strict`
   blocks writes everywhere else). The path itself must be a real
   directory: a symlink there is refused (T3b), so point the setting
   at the link's target instead.
4. Keep `cert_export_file_mode` at `0o640` or stricter and
   `cert_export_dir_mode` at `0o750` or stricter.
5. Add an ACL row per pattern you intend to export. The catch-all
   `*` is intentionally not a default - an empty ACL table means
   no cert is exported even when the feature is on. Start with
   narrow patterns and widen only if necessary.
6. After the first export, `ls -l /var/lib/lorica/exported-certs/`
   and confirm the modes + ownership match expectations. When an
   ACL row names a uid or gid other than the global ones, expect
   the root to carry `cert_export_dir_mode` plus `o+x` (T1).

## 8. Related docs

- `docs/security/hardening-guide.md` - baseline systemd + TLS hygiene.
- `docs/security/threat-model.md` - wider Lorica threat model.
- `tests-e2e-docker/test-runner/run-cert-export-smoke.sh` -
  end-to-end coverage on every `run.sh` invocation.
