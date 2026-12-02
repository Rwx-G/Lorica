# Infrastructure and Deployment

## Existing Infrastructure

**Current Deployment:** N/A - new product. Target: Linux servers managed by the author.
**Infrastructure Tools:** systemd for service management, apt for package management.
**Environments:** Production only (single-purpose tool, no staging needed for the proxy itself).

## Enhancement Deployment Strategy

**Deployment Approach:**
1. Primary: `.deb` package via apt repository
2. Secondary: `.rpm` package (Fedora/RHEL) and the binaries (`lorica`, `lorica-mcp`) on the GitHub release page
3. Also shipped: Docker image (`Dockerfile`)

**Infrastructure Changes:**
- systemd service file (`lorica.service`) with security hardening directives
- Data directory: `/var/lib/lorica/` (SQLite database, runtime state)
- Log output: stdout captured by systemd journal
- Second binary (v1.9.0): `lorica-mcp`, the management MCP server, installed at `/usr/bin/lorica-mcp` by the `.deb` and the `.rpm`, carried by the production Docker image and published as a standalone release binary. No systemd unit starts it: an operator's MCP client launches it per session over stdio, and CI fails a package that lacks it or a unit that starts it. Its remote transport needs no deployment of its own, being a path on the automation listener (`--automation-listen`, off by default). See `docs/mcp.md`

**Pipeline Integration:**
- GitHub Actions for CI (cargo test, cargo clippy, cargo fmt --check)
- GitHub Actions for release builds (x86_64 only)
- GitHub Actions for `.deb` and `.rpm` package building and signing, and, since v1.10.6, the signed apt and dnf repositories published on GitHub Pages (`docs/installation.md`)

## Rollback Strategy

**Rollback Method:** install the previous release's package from its GitHub release page (`apt install ./lorica_<version>_amd64.deb`, `dnf install ./lorica-<version>-1.x86_64.rpm`): the package repositories hold the latest release only. On a multi-process node a hot upgrade to the older binary also works, except on a node that binds a stream, which a pre-1.11.0 binary refuses to take over (`docs/hot-upgrade.md`, "Rollback"). Database migrations are forward-only; since 1.10.6 every one is additive by construction (new tables, nullable or defaulted columns, nothing an older binary writes made stricter), held to that by `migrations_after_1_10_6_are_additive`, so an older binary still opens a newer database; in the worst case, restore the configuration from a TOML export.

**Risk Mitigation:**
- No automatic backup runs before a migration or a package upgrade: take a configuration export (Settings, Configuration export / import) or copy `/var/lib/lorica/lorica.db` before upgrading
- The packages declare their shared-library dependencies (glibc 2.34 or later, the GSS-API runtime since v1.10.1), which `apt` and `dnf` resolve

**Monitoring:** Structured JSON logs to stdout -> journald -> SIEM/XDR. Prometheus endpoint for metrics scraping. Dashboard for visual monitoring.
