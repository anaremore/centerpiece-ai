# Stateless zero-knowledge PQ E2EE WebSocket relay (`relayd`).
# Build from the repository root:
#   docker build -f deploy/relayd/Dockerfile -t relayd .
#
# Runtime:
#   - Listens on 0.0.0.0:8787 (override with RELAYD_LISTEN)
#   - Health check: GET /healthz -> 204 No Content
#   - Place behind a TLS reverse proxy (Caddy / Clank ingress) for wss://
#   - Set RELAYD_TRUSTED_PROXIES to your reverse proxy's IP (e.g. 127.0.0.1 or Docker bridge IP)

FROM rust:1.87-bookworm AS builder

WORKDIR /src

# Copy workspace manifest, lockfile, and crate sources (apps/ and target/ are excluded via .dockerignore).
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p relayd \
    && strip /src/target/release/relayd

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/relayd /usr/local/bin/relayd

ENV RELAYD_LISTEN=0.0.0.0:8787 \
    RELAYD_LOG=info

EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/relayd"]
