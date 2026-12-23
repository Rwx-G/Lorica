<p align="center">
  <img src="docs/assets/lorica-logo.png" alt="Lorica" width="128">
  <h1 align="center">Lorica</h1>
  <p align="center"><strong>A modern, secure, dashboard-first reverse proxy built in Rust</strong></p>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/version-1.12.3-brightgreen.svg" alt="Version">
  <img src="https://img.shields.io/badge/Rust-2024-orange.svg" alt="Rust">
  <img src="https://img.shields.io/badge/Platform-Linux-0078D6.svg" alt="Platform">
  <img src="https://img.shields.io/badge/Lorica%20Tests-6014-brightgreen.svg" alt="Lorica Tests">
  <img src="https://img.shields.io/badge/Pingora%20Tests-1067-blue.svg" alt="Inherited Tests">
</p>

---

Lorica is a production-ready reverse proxy with a built-in web dashboard, WAF, SLA monitoring, and HTTP caching. One binary, no external service to run. Install it, open your browser, and manage everything from the UI - routes, backends, certificates, security rules, and performance metrics. Since 1.7.0 the same binary runs as a fleet: one control plane pushes configuration and certificates to any number of followers over mutual TLS, and their logs, WAF events and audit trails fan back in. Since 1.8.0 a CI pipeline can bind a review app's hostname, backends and certificate in one call on a separate automation listener, and an operator can capture the full exchange for the one request in twenty that fails. Since 1.9.0 an operator can drive Lorica from an MCP client in three tiers, read, config and admin, each with the authority its task needs and no more: a token that spans two tiers cannot start a server. Since 1.11.0 it also proxies TCP and UDP at layer 4, with TLS passthrough or termination and PROXY protocol, on ports it opens and closes without a restart.

Built on [Cloudflare Pingora](https://github.com/cloudflare/pingora), the engine that powers a significant portion of Cloudflare's CDN traffic.

## Features

The full list, with versions and details, is in [docs/features.md](docs/features.md).

- **Proxy and routing** - host and path-prefix routing, path rules, header-based routing, canary traffic splits, response body rewriting, per-route response compression (gzip, Brotli, zstd), gRPC-Web bridge, maintenance mode and custom error pages, TLS termination via rustls with SNI and wildcard certificates, PROXY protocol on the HTTP listeners. [More](docs/features.md#proxy--routing)
- **Layer-4 streams** (v1.11.0, v1.12.0) - TCP and UDP proxying with the table stakes of nginx `stream {}` and HAProxy `mode tcp`: TLS passthrough and termination, PROXY protocol. Since v1.12.0, weighted power of two choices, transparent TCP streams, active UDP health checks, protocol detection on a shared port, established connections carried across a hot upgrade, and the import of nginx `stream {}` blocks. [docs/streams.md](docs/streams.md) maps each nginx and HAProxy directive and names what Lorica does not offer
- **Security** - WAF with OWASP CRS-inspired rules, AI crawler deny-list, mTLS client verification, forward authentication, connection pre-filter, rate limiting and auto-ban, IP blocklist, security headers, Basic Auth, and a tamper-evident audit log. [More](docs/features.md#security), [docs/security.md](docs/security.md)
- **Certificates** - ACME / Let's Encrypt over HTTP-01 and DNS-01, AD CS enrollment for internal certificates, hot-swap with zero downtime, private keys encrypted at rest, optional export to disk. [More](docs/features.md#management), [docs/adcs.md](docs/adcs.md)
- **Observability** - passive and active SLA, Prometheus metrics, real-time access logs, request mirroring, load testing, request capture, syslog and OTLP log export. [docs/observability.md](docs/observability.md), [docs/capture.md](docs/capture.md)
- **Fleet** (v1.7.0) - one control plane and any number of followers over mutual TLS, with configuration replication, need-to-know key distribution and telemetry fan-in. [docs/cluster.md](docs/cluster.md)
- **Automation and MCP** (v1.8.0, v1.9.0) - a CI automation API on its own listener, and a management MCP server in three tiers. [docs/automation.md](docs/automation.md), [docs/mcp.md](docs/mcp.md)
- **Management** - the embedded dashboard, a REST API, multi-user RBAC, TOML config export and import with diff preview, nginx config import, notification channels. [docs/dashboard.md](docs/dashboard.md), [docs/api.md](docs/api.md)
- **Performance and reliability** - the Pingora engine, an in-memory HTTP cache, latency-aware and power-of-two-choices load balancing, worker process isolation, configuration reload without traffic interruption, health checks that can speak the backend's protocol, hot binary upgrade with a configurable drain. [More](docs/features.md#performance), [docs/benchmarks.md](docs/benchmarks.md)

## Quick Start

### Install

From the signed apt and dnf repositories, on Debian or Ubuntu:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://rwx-g.github.io/Lorica/lorica-signing-key.asc -o /etc/apt/keyrings/lorica.asc
sudo curl -fsSL https://rwx-g.github.io/Lorica/apt/lorica.sources -o /etc/apt/sources.list.d/lorica.sources
sudo apt update && sudo apt install lorica
```

Fedora or RHEL:

```bash
sudo curl -fsSL https://rwx-g.github.io/Lorica/lorica-signing-key.asc -o /etc/pki/rpm-gpg/RPM-GPG-KEY-lorica
sudo curl -fsSL https://rwx-g.github.io/Lorica/rpm/lorica.repo -o /etc/yum.repos.d/lorica.repo
sudo dnf install lorica
```

Check the key's fingerprint once, after downloading it:
`gpg --show-keys /etc/apt/keyrings/lorica.asc` (or
`/etc/pki/rpm-gpg/RPM-GPG-KEY-lorica`) must show
`A7AC4E3D0C999B6DFBA30059B6E37EA916841674`.

The package creates a `lorica` user, installs a hardened systemd service and
starts Lorica on ports 8080 (HTTP), 8443 (HTTPS) and 9443 (dashboard,
localhost only). [docs/installation.md](docs/installation.md) covers
downloaded packages, the glibc floor, ports and workers, upgrades and
signature verification.

### Or run with Docker

The management API binds `127.0.0.1` inside the container, so `-p 9443:9443`
does not reach it; share the host network instead:

```bash
docker build -t lorica .
docker run -d --name lorica --network host \
  -v lorica-data:/var/lib/lorica lorica
```

See [Run with Docker](docs/installation.md#run-with-docker) for the details.

### First login

On first run, a random admin password is written to
`<data-dir>/initial-admin-password` (mode 0600):

```bash
sudo cat /var/lib/lorica/initial-admin-password               # package install
docker exec lorica cat /var/lib/lorica/initial-admin-password   # Docker
```

Open `https://127.0.0.1:9443`, accept the self-signed certificate, and log in
as `admin` with that password; you are prompted to change it. The dashboard is
loopback-only by design: on a remote host, open an SSH tunnel first
(`ssh -L 9443:127.0.0.1:9443 user@host`), as
[Reaching the dashboard](docs/installation.md#reaching-the-dashboard)
explains. Then add a backend and a route from the Routes page, or
[through the API](docs/api.md#a-first-backend-and-route).

## Documentation

| Page | What it covers |
|------|----------------|
| [Installation](docs/installation.md) | Packages, Docker, first boot, reaching the dashboard, the management plane's TLS certificate, the systemd unit, package signature verification |
| [Features](docs/features.md) | Every feature, by area, with the version that brought it |
| [Dashboard](docs/dashboard.md) | A tour of the dashboard, page by page |
| [Command line](docs/cli.md) | `lorica` options and commands, and how they take credentials |
| [REST API](docs/api.md) | Authentication, roles, conventions and areas of the management API; the endpoints are in [`openapi.yaml`](lorica-api/openapi.yaml) |
| [Observability](docs/observability.md) | SLA, Prometheus metrics, access logs, syslog and OTLP log export, with worked examples |
| [Traffic capture](docs/capture.md) | Capture rules, budgets, the record, redaction, sinks |
| [Layer-4 streams](docs/streams.md) | TCP and UDP streams: the nginx and HAProxy equivalence table and the nginx `stream {}` import, every field, the fd budget and UDP capacity, TLS passthrough and termination, transparent proxying, protocol detection on a shared port, protections, end reasons, observability, drains and live transfer |
| [Health checks](docs/health-checks.md) | Active health checks: HTTP, TCP connect, TCP and UDP templates and send/expect probes, the check port |
| [Security](docs/security.md), [hardening guide](docs/security/hardening-guide.md), [threat model](docs/security/threat-model.md) | What is protected, how, and what is not |
| [AI crawlers](docs/ai-crawlers.md) | The AI / LLM crawler deny-list |
| [AD CS](docs/adcs.md) | AD CS certificate enrollment: authority-side prerequisites, network and time, issuance, renewal, adoption, the failed state, troubleshooting by failing step |
| [Cluster](docs/cluster.md) | Multi-node operation, end to end |
| [Automation API](docs/automation.md) | The CI automation API: the listener, tokens and scopes, the environment resource, GitLab pipelines and OIDC |
| [MCP server](docs/mcp.md) | The management MCP server: the three tiers, minting a token, configuring a client over stdio or Streamable HTTP, what each tier cannot see or change, the audit |
| [Worker mode](docs/worker-mode.md), [tuning](docs/tuning.md) | `--workers`, kernel and file-descriptor tuning, a production readiness checklist |
| [Hot upgrade](docs/hot-upgrade.md) | Replacing the running binary with no dropped connections, and carrying established stream connections to the new one |
| [Benchmarks](docs/benchmarks.md) | Headline figures, microbenchmarks, the layer-4 parity harness |
| [Self-proxied dashboard](docs/self-proxy-dashboard.md) | Exposing the dashboard through Lorica itself, and why not to in production |
| [Source tree](docs/architecture/source-tree.md) | What each crate does |
| [Roadmap](docs/roadmap.md) | Shipped and planned milestones, and what is not supported |
| [CHANGELOG](CHANGELOG.md), [COMPARISON](COMPARISON.md), [FORK](FORK.md) | Release history, the comparison with Nginx, Traefik, HAProxy, Caddy, BunkerWeb, Sozu and Pingora, the fork lineage |

## Architecture

Lorica is a Rust workspace with 36 crates: 16 forked from Cloudflare Pingora and 20 product crates. See [FORK.md](FORK.md) for the full fork lineage and renaming rules, and [docs/architecture/source-tree.md](docs/architecture/source-tree.md) for what each crate does.

Data plane (proxy) and control plane (API/dashboard) are fully separated. API mutations trigger config reload via arc-swap - the proxy picks up changes without restarting.

## Not Supported

Linux x86_64 only: no Windows or macOS, and rustls is the sole TLS provider. HTTP/3 (QUIC) is planned and io_uring is not; [docs/roadmap.md](docs/roadmap.md#not-supported) gives the reasons.

## Contributing

Building from source, the test suites and the commit conventions are in [CONTRIBUTING.md](CONTRIBUTING.md). Report bugs on [GitHub Issues](https://github.com/Rwx-G/Lorica/issues).

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue. Release packages, and release tags from v1.7.4 on, are signed with the project key, [docs/lorica-signing-key.asc](docs/lorica-signing-key.asc); [docs/installation.md](docs/installation.md#verify-a-package-signature) shows how to verify them.

## License

Apache-2.0 - see [LICENSE](LICENSE).

## Credits

Built on [Pingora](https://github.com/cloudflare/pingora) by Cloudflare (Apache-2.0). See [NOTICE](NOTICE) and [FORK.md](FORK.md) for fork details.

Author: Rwx-G
