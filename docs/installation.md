# Installation

Lorica ships as a binary plus a hardened systemd unit. The `.deb`
(Debian/Ubuntu) and `.rpm` (Fedora/RHEL) packages install the binary at
`/usr/bin/lorica` and, since v1.9.0, the management MCP server at
`/usr/bin/lorica-mcp`, which no unit starts: an MCP client launches it
over stdio for one session (`docs/mcp.md`). They install the unit at
`/lib/systemd/system/lorica.service` (`.rpm`:
`/usr/lib/systemd/system/lorica.service`), create a dedicated unprivileged
`lorica` user, and own the data directory `/var/lib/lorica`.

## Install from the package repository

From 1.10.6 on, each release is also published as a signed apt
repository and a signed dnf repository on GitHub Pages, so `apt upgrade`
and `dnf upgrade` see new versions:

```bash
# Debian / Ubuntu
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://rwx-g.github.io/Lorica/lorica-signing-key.asc -o /etc/apt/keyrings/lorica.asc
sudo curl -fsSL https://rwx-g.github.io/Lorica/apt/lorica.sources -o /etc/apt/sources.list.d/lorica.sources
sudo apt update && sudo apt install lorica

# Fedora / RHEL
sudo curl -fsSL https://rwx-g.github.io/Lorica/lorica-signing-key.asc -o /etc/pki/rpm-gpg/RPM-GPG-KEY-lorica
sudo curl -fsSL https://rwx-g.github.io/Lorica/rpm/lorica.repo -o /etc/yum.repos.d/lorica.repo
sudo dnf install lorica
```

The key at the site root is the project key, `docs/lorica-signing-key.asc`.
Check its fingerprint once, after downloading it:
`gpg --show-keys /etc/apt/keyrings/lorica.asc` (or
`/etc/pki/rpm-gpg/RPM-GPG-KEY-lorica`) must show
`A7AC4E3D0C999B6DFBA30059B6E37EA916841674`. From then on only that local
copy is trusted, never a key fetched again from the site: apt holds the
repository to it through `Signed-By`, and dnf checks both the repository
metadata and each package against it (`gpgkey=file://...`,
`repo_gpgcheck=1`, `gpgcheck=1`).

The repositories hold the latest release only. A fix released on an
older line, or any earlier version, is installed from its release page
as below.

## Install a downloaded package

Download `lorica_<version>_amd64.deb` or `lorica-<version>-1.x86_64.rpm`
from the [latest release](https://github.com/Rwx-G/Lorica/releases/latest),
then install it with `apt` or `dnf`.
[Verify a package signature](#verify-a-package-signature) below checks a
download's signature.

```bash
# Debian / Ubuntu
sudo apt install ./lorica_<version>_amd64.deb

# Fedora / RHEL
sudo dnf install ./lorica-<version>-1.x86_64.rpm
```

Since 1.10.1 the packages require the GSS-API runtime library
(`libgssapi-krb5-2`, `krb5-libs`), which `apt` and `dnf` install with
them, from either source. `dpkg -i` and `rpm -i` do not resolve
dependencies and refuse the package on a host that lacks it.

Releases after 1.10.3 need glibc 2.34 or later, and the packages
declare it: CI starts the binaries on Debian 12, Ubuntu 22.04 and
RHEL 9, the oldest systems supported. Up to 1.10.3 the binaries need
glibc 2.38 and refuse to start on those three, though the package
installs: use Debian 13, Ubuntu 24.04, RHEL 10 or a current Fedora.

On a first install the post-install hook enables and starts the service.
An upgrade keeps the state you left it in: it never enables the
service, and restarts it only if it was running. The one hop it cannot
read is from a `.deb` of 1.8.0 or earlier, whose removal script
stopped and disabled the service without recording anything: since
1.9.1 that upgrade enables and starts it, as every upgrade between
those releases did, unless the ownership repair below holds it. (The
`.rpm` reads the state before the old package's scripts run, so an
upgrade from any `.rpm` keeps it.) Lorica listens on
8080 (HTTP proxy), 8443 (HTTPS proxy), and 9443 (dashboard, localhost
only). The initial admin password is written to
`/var/lib/lorica/initial-admin-password` (mode 0600).

Two further listeners exist and neither opens unless you ask for it on
the command line. `--cluster-listen` (v1.7.0) serves the fleet's control
plane, 9444 and 9445 by convention, and only a control plane needs it:
followers dial out and expose nothing. `--automation-listen` (v1.8.0)
serves the CI automation API, 9446 by convention, and refuses to open
until `automation_allowed_cidrs` names the sources allowed to reach it.
See `docs/cluster.md` and `docs/automation.md`; both surfaces are
covered by `docs/security/hardening-guide.md`.

Since 1.11.0 a TCP or UDP stream (`docs/streams.md`) opens the ports it
names when it is created or enabled, on the running process and without
a restart, and closes them when it is disabled or deleted. A fresh
install has no stream, so nothing else listens until you create one.
Ports below 1024 work under the packaged unit, which keeps
`CAP_NET_BIND_SERVICE`. A transparent TCP stream (since 1.12.0) also
needs `CAP_NET_RAW`, which the packaged unit does not grant: the
[hardening guide](security/hardening-guide.md#transparent-streams-the-capability-drop-in)
has the opt-in drop-in and its cost.

The management plane on 9443 is served over TLS. On first boot Lorica
generates a self-signed certificate (SANs `localhost`, the machine
hostname, `127.0.0.1`, `::1`) under `/var/lib/lorica/management/` and
auto-rotates it 30 days before expiry, so browsers show a
self-signed-certificate warning that you accept once. To present your own
certificate instead (for example when fronting the dashboard behind a
reverse proxy that forwards TLS), set `management_cert_pem_path` and
`management_key_pem_path` in Settings; when both are set the self-signed
certificate is not used.

Outbound TLS (ACME, DNS providers, notifications, GeoIP and blocklist
downloads, OCSP, OIDC key sets, forward auth, mirroring, and backends
with no CA file of their own) trusts the bundled public roots plus the
host's trust store, which `SSL_CERT_FILE` and `SSL_CERT_DIR` can point
elsewhere, for example to add a private CA. A certificate in that store
that does not load is skipped and logged. Since 1.10.2, a store that
yields no certificate at all because of an error (a mistyped
`SSL_CERT_FILE`, an unreadable directory) is an error rather than a
silent fallback to the bundled roots: forward auth then refuses its
requests, mirroring is switched off and OCSP stapling is skipped, each
with an error in the log. An empty store with nothing wrong is not an
error. Check the log after changing either variable.

Customize ports, worker count, or log level via a drop-in override rather
than editing the packaged unit (the unit is owned by the package and is
replaced on upgrade):

```bash
sudo systemctl edit lorica
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/lorica --data-dir /var/lib/lorica \
  --http-port 80 --https-port 443 --management-port 9443 \
  --workers 4 --log-level info
```

```bash
sudo systemctl restart lorica
```

`--log-level` sets the level the process starts with. Once the
configuration store is open, the log level saved in Settings replaces
it in every Lorica process, the supervisor and each worker, and a
change saved there applies without a restart. `RUST_LOG`, when set,
takes precedence over both and is never replaced.

The command-line options and commands are listed in [cli.md](cli.md).

## Verify a package signature

Release packages are signed with the project key, published at
[docs/lorica-signing-key.asc](lorica-signing-key.asc): the `.deb` by a
detached signature (`lorica_<version>_amd64.deb.asc`, in the same release),
the `.rpm` by an embedded one.

```bash
curl -fsSL https://github.com/Rwx-G/Lorica/raw/main/docs/lorica-signing-key.asc -o lorica-signing-key.asc

# .deb, checked against that key alone
gpg --dearmor < lorica-signing-key.asc > lorica.gpg
gpgv --keyring ./lorica.gpg lorica_<version>_amd64.deb.asc lorica_<version>_amd64.deb

# .rpm; the define makes a package with no signature fail instead of
# passing on its digests alone
sudo rpm --import lorica-signing-key.asc
rpmkeys --define '_pkgverify_level signature' --checksig lorica-<version>-1.x86_64.rpm
```

The `.rpm` of 1.10.1 to 1.10.5 carries a signature only rpm 6 reads (a
current Fedora, `rpm --version`): on RHEL 9 the command above fails on them,
and a plain `rpm --checksig` reports their digests alone. Verify those on an
rpm 6 host. From 1.10.6 on, every `.rpm` carries a signature RHEL 9 reads as
well.

The package repositories need no manual step: apt checks the signed
`InRelease` against the key named by `Signed-By` in `lorica.sources`, and dnf
checks the signed `repomd.xml` and each package's own signature against the
local key file named by `gpgkey` in `lorica.repo` (`repo_gpgcheck=1`,
`gpgcheck=1`). A repository signed by any other key is refused.

From v1.7.4 on, the release tag is signed with the same key, so the chain runs
from the package back to the commit it was built from. Earlier tags are
unsigned; verify those releases by their package signature.

```bash
gpg --import lorica-signing-key.asc
git verify-tag v1.7.4
```

## Run with Docker

Lorica is Linux-only, and its management API (dashboard) binds to `127.0.0.1`
**inside** the container. Publishing the port with `-p 9443:9443` therefore
does **not** expose the dashboard to the host. The simplest fix on Linux is to
share the host network with the container:

```bash
docker build -t lorica .
docker run -d --name lorica --network host \
  -v lorica-data:/var/lib/lorica lorica
```

With `--network host` the dashboard is reachable at `https://127.0.0.1:9443`
(TLS with a self-signed certificate generated on first boot - accept the
browser warning) and the proxy listeners bind straight onto the host -
`:8080` (HTTP) and `:8443` (HTTPS) - so no `-p` flags are needed.

Get the first-run admin password (printed to stdout once and persisted to a
0600 file inside the container):

```bash
docker exec lorica cat /var/lib/lorica/initial-admin-password
# Fallback only if the file write failed (password printed to stdout instead):
docker logs lorica 2>&1 | grep 'Initial admin password:'
```

Open `https://127.0.0.1:9443` in your browser (accept the self-signed
certificate) and log in with `admin` + the password. You will be prompted
to change it on first login.

> **Why not `-p 9443:9443`?** The management server binds `127.0.0.1` only
> (see `lorica-api/src/server.rs`), so port publishing cannot reach it. Use
> `--network host` for local dev. For a remote server where host networking
> is not an option, expose the dashboard via an SSH tunnel or Lorica's own
> self-proxy - see [docs/self-proxy-dashboard.md](self-proxy-dashboard.md).

## Run directly

```bash
lorica --data-dir /var/lib/lorica
```

Open `https://127.0.0.1:9443` in your browser (loopback-only by design,
self-signed certificate - use an SSH tunnel on remote hosts; see
[Reaching the dashboard](#reaching-the-dashboard)). On first run, a random
admin password is written to `<data-dir>/initial-admin-password` (mode 0600).

## Reaching the dashboard

The dashboard and REST API bind to **`127.0.0.1` by design**, not by accident.
That keeps the management plane off the network so it cannot be exposed to the
web, even through misconfiguration. Binding to `0.0.0.0` is explicitly out of
scope - it would weaken this security boundary.

On a production host, reach the dashboard through an **SSH tunnel**:

```bash
ssh -L 9443:127.0.0.1:9443 user@host
```

Then open `https://127.0.0.1:9443` locally (accept the self-signed
certificate). For exposing the dashboard through the proxy itself (not
recommended for production), see
[docs/self-proxy-dashboard.md](self-proxy-dashboard.md).

## Upgrading a .deb from 1.8.0 or earlier

Every .deb up to 1.8.0 recorded the CI build account (`runner`, uid
1001) as the owner of its files, so on every host upgraded from one of
them some shipped paths, at least `/usr/share/doc/lorica`, are left
owned by that uid. The upgrade resets them to root. What it does next
depends on whether anyone could have written them:

- No local account has their previous owner's uid (the usual case: no
  `runner` account and nothing at uid 1001). Nobody could have changed
  them; the repair is silent, and the service is enabled and started.
- A local account has that uid, such as a `runner` account on a
  self-hosted CI machine. That account could have changed them or
  planted units, drop-ins or generators beside them, so Lorica is left
  stopped and the upgrade names the paths it repaired and the account.
  Run `dpkg --verify lorica`, inspect the listed directories and
  `/etc/systemd/system`, then
  `systemctl daemon-reload && systemctl enable --now lorica`.

The 1.9.0 package held the service in both cases, so every host
upgraded from 1.8.0 or earlier straight to 1.9.0 was left stopped and
disabled. On such a host, run `sudo dpkg --verify lorica` (no output:
the files are as shipped), then
`sudo systemctl daemon-reload && sudo systemctl enable --now lorica`.
Upgrading it to 1.9.1 first does not start it: 1.9.0 recorded the
service as stopped, and an upgrade from 1.9.0 keeps that state.

## When the access-log database will not open

`/var/lib/lorica/lorica.db` holds the configuration and Lorica does not
start without it. `/var/lib/lorica/access-log.db` holds the audit trail,
the access logs, the WAF events, the notification history and, since
1.11.0, the stream access log, and a
failure to open it is not fatal: the proxy keeps serving, because losing
the forensics trail is better than losing the traffic. What it does
instead, since 1.9.3, whatever the cause (a corrupt file, a full disk,
wrong ownership or permissions):

- Each process that cannot open it, the single process, the supervisor
  or any worker, logs at ERROR `the access-log database could not be
  opened` with the cause, and repeats it every quarter hour, or at once
  when the cause changes, while the failure lasts.
- `lorica_log_store_up` reads 0 for that process (labels `role` and
  `worker_id`; a worker's value reaches the supervisor's `/metrics`).
  Alert on `min(lorica_log_store_up) == 0`.
- The process serving the dashboard raises `log_store_unavailable`
  with the cause, re-sent until a channel accepts it and then as an
  hourly reminder while the outage lasts, and one `log_store_recovered`
  when it ends. A channel receives them when its alert types include
  them (the "Log persistence lost / restored" box in Settings >
  Notifications) or when it subscribes to every type. Channels saved
  before 1.9.3 with an explicit list were subscribed on upgrade; untick
  the box to opt out.
- Every dashboard page shows a red banner, `Audit trail, access logs and
  WAF events are not being persisted`, followed by the cause for
  Operator and above, and a generic cause for Viewer.
  `GET /api/v1/status` carries the same state in `log_store`.
- Each failed process retries the open every 60 s. Once the cause is
  fixed, persistence resumes without a restart, the gauge returns to 1
  and the banner goes away within two minutes.

A worker's cause is in that worker's log, not in the banner, which names
the worker. To find it:

```bash
sudo journalctl -u lorica | grep 'access-log database'
```

Then check the usual causes: free space on the filesystem holding
`/var/lib/lorica` (`df -h /var/lib/lorica`), ownership and mode
(`ls -l /var/lib/lorica/access-log.db*`, owned by `lorica`), and the
file's integrity (`sqlite3 /var/lib/lorica/access-log.db 'PRAGMA
integrity_check'` with Lorica stopped). A file that is beyond repair can
be moved aside together with its `-wal` and `-shm` companions; Lorica
creates an empty one at the next retry, and the moved files keep the
history they held.

Rows produced while the store was down are not recovered: the audit
trail has a gap for the duration of the outage, which the dashboard
banner and the two notifications bound.

## systemd unit

The packaged unit is hardened against the sandbox checklist in
`.claude/rules/lorica-systemd.md` (target `systemd-analyze security`
exposure score under 2.0). It runs as the `lorica` user with only
`CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`,
a `@system-service` syscall filter, and a narrow `RestrictAddressFamilies`
set, with `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictNamespaces=yes`
and `RestrictSUIDSGID=yes` among the rest (`dist/lorica.service` has the full
list, [security.md](security.md#systemd-production-deployment) the summary).
The single writable path is `/var/lib/lorica`, and the data directory is
preserved across upgrades. Since 1.12.0 every Lorica process also
installs a seccomp filter of its own at start, with or without the unit,
and exits with status 1 where it cannot install it, except on a kernel
without seccomp filters, where it logs a warning and runs unfiltered
(`docs/security/hardening-guide.md`).

## Hot binary upgrade

Lorica can replace its running binary with no dropped connections and no
unit restart (Story 8.4). The packaged unit is already configured for it;
the operator guide is [docs/hot-upgrade.md](hot-upgrade.md).

### Unit directives that make it work

- `--workers auto` (packaged default) runs Lorica as a multi-process
  supervisor, which the handoff **requires**: it hands listening sockets
  to a new supervisor, and that only exists in multi-process mode. If a
  drop-in overrides `ExecStart` to `--workers 0`, an upload is verified
  and staged but no live swap happens (it takes effect on the next
  restart); the API response's `handoff` field reports `staged_only`.
- `ExecStart` is otherwise **unchanged** by an upgrade. The upgrade does
  not alter the command line; the old supervisor fork+execv's the staged
  binary with the same arguments plus an internal `--hot-upgrade` flag.
- `Type=notify` lets systemd track the MainPID handover. When the new
  process is accepting it sends `sd_notify READY=1\nMAINPID=<newpid>` and
  systemd reassigns the unit's main PID to it.
- `NotifyAccess=all` is required because that notification comes from the
  **new** process, which is not the original MainPID; `NotifyAccess=main`
  would discard it and the handover would not register.
- `KillMode=mixed` sends `SIGTERM` to the main process only, so the
  supervisor orchestrates the worker drain itself instead of systemd
  killing the whole cgroup at once.
- `TimeoutStopSec=90` bounds a stop that makes no progress, not the
  drain. A stop drains HTTP requests and stream connections for
  `worker_drain_timeout_s` (global setting, default 30 s, 1 to
  3,600 s), ending as soon as nothing is in flight, and while it drains
  the supervisor sends systemd `EXTEND_TIMEOUT_USEC` every 10 s, each
  asking for 30 s more. A drain set above 90 s is therefore never cut
  short, and no drop-in is needed for it; a supervisor that hangs stops
  renewing and is killed 30 s after its last extension or at
  `TimeoutStopSec`, whichever is later. This needs systemd 236 or later
  (Debian 12, Ubuntu 22.04 and 24.04 and RHEL 9 all ship one).
- A hot upgrade involves no stop job: the old supervisor is no longer
  the unit's main PID once the new one has taken over, it sends no
  extension, and it bounds its own drain at `worker_drain_timeout_s`
  plus a 10 s kill margin ([docs/hot-upgrade.md](hot-upgrade.md#what-the-drain-does)).
- `LimitNOFILE=65536` sets the descriptors HTTP and streams share; half
  of them, plus a fixed reserve, are kept from streams. Raise it with a
  drop-in when streams need more capacity
  ([hardening guide](security/hardening-guide.md#stream-capacity-descriptors-and-source-ports)).
- `Restart=on-failure` is kept. A clean hot-upgrade exit is code 0 (the
  new process has already taken over the MainPID), which does not trigger
  a restart; a real crash exits non-zero and still restarts.

A drop-in override that changes `ExecStart` flags (ports, workers) is
honoured by the new process: the upgrade reuses the live supervisor's
arguments, so customizations survive the swap.

### Configure signing (opt-in)

The upgrade endpoint refuses unsigned binaries. It verifies a detached
Ed25519 signature over the uploaded binary against an operator-managed
public key. Set it up once:

```bash
# Generate an Ed25519 keypair OFFLINE (keep the private key off the host).
openssl genpkey -algorithm ed25519 -out lorica-release.key
openssl pkey -in lorica-release.key -pubout -outform DER 2>/dev/null \
  | tail -c 32 | xxd -p -c 32 > lorica-release.pub.hex

# Copy ONLY the 64-hex-char public key to the server.
sudo install -o lorica -g lorica -m 0640 \
  lorica-release.pub.hex /etc/lorica/upgrade-signing.pub
```

Then point Lorica at the public key file by setting
`upgrade_signing_pubkey_path` (Settings -> Binary upgrade in the
dashboard, or the global settings API) to
`/etc/lorica/upgrade-signing.pub`. The file holds the 32-byte Ed25519
verifying key as a single 64-hex-character line.

The private key never touches the server: it signs releases on an offline
or CI signing host. With **no** signing key configured the upgrade
endpoint returns `400 "no upgrade signing key configured"` and the running
binary is untouched. The feature is therefore opt-in.

This binary-upgrade key is separate from the GPG key used to sign the
`.deb` / `.rpm` packages themselves (see
[Verify a package signature](#verify-a-package-signature)); the two serve
different trust paths.

## Docker and the hot upgrade

The container image honours the same handoff (see
[docs/hot-upgrade.md](hot-upgrade.md#docker)). The typical Docker workflow
stays "rebuild the image and `docker compose up -d`", but an in-place
`docker exec lorica lorica upgrade --binary ...` swap works when the
container runs the supervisor.

A container has no systemd notify socket, so nothing extends a stop:
`docker stop` sends `SIGKILL` 10 s after `SIGTERM` by default, which
cuts any drain longer than that. Set `stop_grace_period` (Compose) or
`docker stop --time` above `worker_drain_timeout_s`; the hardening
guide, "The drain on a stop", has the figure.

## See also

- [docs/dashboard.md](dashboard.md) - a tour of the dashboard
- [docs/cli.md](cli.md) - command-line options and commands
- [docs/hot-upgrade.md](hot-upgrade.md) - hot binary upgrade operator guide
- [docs/worker-mode.md](worker-mode.md) - supervisor / worker operational notes
- [docs/tuning.md](tuning.md) - kernel, FD limits, production checklist
- [docs/security/hardening-guide.md](security/hardening-guide.md) - hardening reference
