# Production multi-stage Dockerfile for Lorica.
# Produces a minimal Debian-slim image with the lorica and lorica-mcp
# binaries. Only lorica runs: lorica-mcp is there for an operator's MCP
# client to launch per session, e.g. `docker exec -i lorica lorica-mcp`
# with LORICA_MCP_ENDPOINT and LORICA_MCP_TOKEN passed by `-e`, so the
# server and the image it drives never drift apart in version.
#
# Build:
#   docker build -t lorica .
#
# Run (Linux; management API binds 127.0.0.1 - use host networking):
#   docker run -d --name lorica --network host \
#     -v lorica-data:/var/lib/lorica lorica

# Stage 1: Build frontend
FROM node:22-slim AS frontend
WORKDIR /app/lorica-dashboard/frontend
# pnpm and its lock file only, with no fallback: package-lock.json
# resolves without the security overrides in pnpm-workspace.yaml, and a
# silent fallback to it shipped exactly what they exist to keep out.
# pnpm itself comes from Node's corepack, at the version and tarball hash
# package.json's `packageManager` pins.
COPY lorica-dashboard/frontend/package.json lorica-dashboard/frontend/pnpm-lock.yaml lorica-dashboard/frontend/pnpm-workspace.yaml ./
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable pnpm && pnpm install --frozen-lockfile
COPY lorica-dashboard/frontend/ ./
RUN pnpm run build

# Stage 2: Build Rust binary
FROM rust:1-bookworm AS builder
RUN apt-get update && \
    apt-get install -y cmake pkg-config protobuf-compiler libkrb5-dev libclang-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app

# Copy workspace root files
COPY Cargo.toml Cargo.lock ./

# Copy all workspace crates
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
COPY lorica-pool/ lorica-pool/
COPY lorica-proxy/ lorica-proxy/
COPY lorica-runtime/ lorica-runtime/
COPY lorica-timeout/ lorica-timeout/
COPY lorica-tls/ lorica-tls/
COPY lorica-worker/ lorica-worker/
COPY lorica-cluster/ lorica-cluster/
COPY lorica-command/ lorica-command/
COPY lorica-bench/ lorica-bench/
COPY lorica-notify/ lorica-notify/
COPY lorica-waf/ lorica-waf/
COPY lorica-challenge/ lorica-challenge/
COPY lorica-geoip/ lorica-geoip/
COPY lorica-shmem/ lorica-shmem/
COPY lorica-mcp/ lorica-mcp/
COPY lorica-automation-policy/ lorica-automation-policy/
COPY lorica-adcs/ lorica-adcs/
COPY lorica-fleet/ lorica-fleet/
COPY lorica-stream/ lorica-stream/
COPY tinyufo/ tinyufo/

# Copy pre-built frontend
COPY --from=frontend /app/lorica-dashboard/frontend/dist/ lorica-dashboard/frontend/dist/
ENV SKIP_FRONTEND_BUILD=1

RUN cargo build --release --bin lorica --bin lorica-mcp

# Stage 3: Minimal runtime image
FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libgssapi-krb5-2 && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -r -s /usr/sbin/nologin -d /var/lib/lorica lorica && \
    mkdir -p /var/lib/lorica && \
    chown lorica:lorica /var/lib/lorica

COPY --from=builder /app/target/release/lorica /usr/bin/lorica
COPY --from=builder /app/target/release/lorica-mcp /usr/bin/lorica-mcp

USER lorica
VOLUME /var/lib/lorica

EXPOSE 8080 8443 9443

ENTRYPOINT ["lorica"]
CMD ["--data-dir", "/var/lib/lorica"]
