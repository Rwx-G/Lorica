# Stage 1: Build frontend
# Lorica's canonical package manager is pnpm (see CLAUDE.md); the
# npm package-lock.json drifts because dep bumps only refresh
# pnpm-lock.yaml. Using pnpm here keeps the e2e image in sync with
# the local dev build and the .deb build flow. pnpm itself comes from
# Node's corepack, at the version and tarball hash package.json's
# `packageManager` pins.
FROM node:22-slim AS frontend
WORKDIR /app/lorica-dashboard/frontend
COPY lorica-dashboard/frontend/package.json lorica-dashboard/frontend/pnpm-lock.yaml lorica-dashboard/frontend/pnpm-workspace.yaml ./
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable pnpm && pnpm install --frozen-lockfile
COPY lorica-dashboard/frontend/ ./
RUN pnpm run build

# Stage 2: Build Rust binary
FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y cmake pkg-config libssl-dev libkrb5-dev libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# The toolchain the release builds with (Story 12.12 D-g), not whatever
# stable rust:1-bookworm carries: rustup reads this file at the first
# cargo call and installs the pinned version.
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY lorica/ lorica/
COPY lorica-acme/ lorica-acme/
COPY lorica-api/ lorica-api/
COPY lorica-cache/ lorica-cache/
COPY lorica-config/ lorica-config/
COPY lorica-core/ lorica-core/
COPY lorica-dashboard/ lorica-dashboard/
COPY lorica-error/ lorica-error/
COPY lorica-header-serde/ lorica-header-serde/
COPY lorica-http/ lorica-http/
COPY lorica-ketama/ lorica-ketama/
COPY lorica-lb/ lorica-lb/
COPY lorica-limits/ lorica-limits/
COPY lorica-lru/ lorica-lru/
COPY lorica-memory-cache/ lorica-memory-cache/
COPY lorica-metrics/ lorica-metrics/
COPY lorica-notify/ lorica-notify/
COPY lorica-pool/ lorica-pool/
COPY lorica-proxy/ lorica-proxy/
COPY lorica-runtime/ lorica-runtime/
COPY lorica-timeout/ lorica-timeout/
COPY lorica-tls/ lorica-tls/
COPY lorica-cluster/ lorica-cluster/
COPY lorica-command/ lorica-command/
COPY lorica-shmem/ lorica-shmem/
COPY lorica-waf/ lorica-waf/
COPY lorica-worker/ lorica-worker/
COPY lorica-bench/ lorica-bench/
COPY lorica-geoip/ lorica-geoip/
COPY lorica-challenge/ lorica-challenge/
COPY lorica-mcp/ lorica-mcp/
COPY lorica-automation-policy/ lorica-automation-policy/
COPY lorica-adcs/ lorica-adcs/
COPY lorica-fleet/ lorica-fleet/
COPY lorica-stream/ lorica-stream/
COPY tinyufo/ tinyufo/

# Copy pre-built frontend into the dashboard crate
COPY --from=frontend /app/lorica-dashboard/frontend/dist/ lorica-dashboard/frontend/dist/

# Build with SKIP_FRONTEND_BUILD since we already built it. Cargo
# features can be toggled at build time via the `LORICA_FEATURES`
# build arg (e.g. `--build-arg LORICA_FEATURES=otel`); defaults to
# the crate's default feature set.
ARG LORICA_FEATURES=""
ENV SKIP_FRONTEND_BUILD=1
RUN if [ -n "$LORICA_FEATURES" ]; then \
        cargo build --release -p lorica --features "$LORICA_FEATURES"; \
    else \
        cargo build --release -p lorica; \
    fi
# The MCP server the `mcp` profile drives over stdio (Story 11.4). A
# separate build so LORICA_FEATURES, which names lorica's features, is
# never applied to a crate that does not have them.
RUN cargo build --release -p lorica-mcp

# Stage 3: Runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates libgssapi-krb5-2 socat curl sqlite3 && rm -rf /var/lib/apt/lists/*
RUN useradd -r -s /bin/false lorica
RUN mkdir -p /var/lib/lorica && chown lorica:lorica /var/lib/lorica

COPY --from=builder /app/target/release/lorica /usr/local/bin/lorica
COPY --from=builder /app/target/release/lorica-mcp /usr/local/bin/lorica-mcp
COPY tests-e2e-docker/entrypoint.sh /entrypoint.sh
COPY tests-e2e-docker/entrypoint-workers.sh /entrypoint-workers.sh
COPY tests-e2e-docker/entrypoint-geoip.sh /entrypoint-geoip.sh
COPY tests-e2e-docker/entrypoint-otel.sh /entrypoint-otel.sh
COPY tests-e2e-docker/entrypoint-otel-workers.sh /entrypoint-otel-workers.sh
COPY tests-e2e-docker/entrypoint-rdns.sh /entrypoint-rdns.sh
COPY tests-e2e-docker/entrypoint-hot-upgrade.sh /entrypoint-hot-upgrade.sh
COPY tests-e2e-docker/entrypoint-log-sinks.sh /entrypoint-log-sinks.sh
COPY tests-e2e-docker/entrypoint-log-sinks-workers.sh /entrypoint-log-sinks-workers.sh
COPY tests-e2e-docker/entrypoint-acme.sh /entrypoint-acme.sh
COPY tests-e2e-docker/entrypoint-cluster-cp.sh /entrypoint-cluster-cp.sh
COPY tests-e2e-docker/entrypoint-cluster-follower.sh /entrypoint-cluster-follower.sh
COPY tests-e2e-docker/entrypoint-capture.sh /entrypoint-capture.sh
COPY tests-e2e-docker/entrypoint-capture-workers.sh /entrypoint-capture-workers.sh
COPY tests-e2e-docker/entrypoint-mcp.sh /entrypoint-mcp.sh
COPY tests-e2e-docker/entrypoint-streams.sh /entrypoint-streams.sh
COPY tests-e2e-docker/entrypoint-streams-single.sh /entrypoint-streams-single.sh
COPY tests-e2e-docker/seed-automation-allowlist.sh /seed-automation-allowlist.sh
COPY tests-e2e-docker/rotate-bootstrap-password.sh /rotate-bootstrap-password.sh
RUN chmod +x /entrypoint.sh /entrypoint-workers.sh /entrypoint-geoip.sh /entrypoint-otel.sh /entrypoint-otel-workers.sh /entrypoint-rdns.sh /entrypoint-hot-upgrade.sh /entrypoint-log-sinks.sh /entrypoint-log-sinks-workers.sh /entrypoint-acme.sh /entrypoint-cluster-cp.sh /entrypoint-cluster-follower.sh /entrypoint-capture.sh /entrypoint-capture-workers.sh /entrypoint-mcp.sh /entrypoint-streams.sh /entrypoint-streams-single.sh

# Pre-create the `/shared` mount point owned by the non-root lorica
# user so the entrypoint can write `/shared/admin_password` after the
# volume is mounted over it. Without this, a freshly-created Docker
# named volume inherits the parent directory's owner (root), and the
# subsequent write silently fails because the lorica user cannot
# write to a root-owned directory.
RUN mkdir -p /shared && chown lorica:lorica /shared

EXPOSE 9443 8080 8443

# Drop root for defense-in-depth. The exposed ports (9443/8080/8443)
# are all above 1024 so binding does not need CAP_NET_BIND_SERVICE,
# and the entrypoints no longer rely on `su` to switch users.
USER lorica
ENTRYPOINT ["/entrypoint.sh"]
