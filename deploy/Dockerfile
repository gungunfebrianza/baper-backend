# Multi-stage Dockerfile for baper-backend (VPS deployment)
# Pinned to a concrete stable minor so rebuilds are reproducible (locked deps need rustc >= 1.89).
FROM rust:1.100-slim-bookworm AS builder

WORKDIR /src
# build-essential: C toolchain for bundled SQLite, zstd and mimalloc.
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config build-essential && rm -rf /var/lib/apt/lists/*

# Layer 1: compile external Cargo dependencies with stub crate sources so 1-line edits in
# `crates/` reuse the cached dependency layer (~20 s rebuilds instead of full recompiles).
COPY Cargo.toml Cargo.lock ./
COPY crates/baper-sync-proto/Cargo.toml crates/baper-sync-proto/Cargo.toml
COPY crates/baper-server/Cargo.toml crates/baper-server/Cargo.toml
RUN mkdir -p crates/baper-sync-proto/src crates/baper-server/src && \
    printf 'pub fn _stub() {}\n' > crates/baper-sync-proto/src/lib.rs && \
    printf 'pub fn _stub() {}\n' > crates/baper-server/src/lib.rs && \
    printf 'fn main() {}\n' > crates/baper-server/src/main.rs && \
    cargo build --release --locked --bin baper-backend && \
    rm -rf crates/baper-sync-proto/src crates/baper-server/src

# Layer 2: compile the real workspace crates on top of the cached dependency artifacts.
COPY crates ./crates
RUN touch crates/baper-sync-proto/src/lib.rs crates/baper-server/src/lib.rs crates/baper-server/src/main.rs && \
    cargo build --release --locked --bin baper-backend

FROM debian:bookworm-slim
# Links the image on GHCR to its repository (release workflow also sets it).
LABEL org.opencontainers.image.title="baper-backend" \
      org.opencontainers.image.description="Self-hosted cloud sync server for Baper"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --home-dir /var/lib/baper-backend --shell /usr/sbin/nologin baper

COPY --from=builder /src/target/release/baper-backend /usr/local/bin/baper-backend
# Bundle ops scripts & compose templates inside the image so GHCR deployments can keep
# `/opt/baper/src/deploy/` in sync without transferring source archives.
COPY deploy /usr/local/share/baper/deploy
RUN mkdir -p /var/lib/baper-backend /backups && chown -R baper:baper /var/lib/baper-backend /backups

USER baper
WORKDIR /var/lib/baper-backend
VOLUME ["/var/lib/baper-backend"]

ENV BAPER_BIND=0.0.0.0:8787
ENV BAPER_DATA_DIR=/var/lib/baper-backend
ENV BAPER_LOG_JSON=true
# The binary uses mimalloc; this only limits glibc arenas if built without it.
ENV MALLOC_ARENA_MAX=2

EXPOSE 8787
# Port from BAPER_BIND, so a deployment that binds e.g. 0.0.0.0:4100 is not reported unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${BAPER_BIND##*:}/readyz" || exit 1

ENTRYPOINT ["/usr/local/bin/baper-backend"]
CMD ["serve"]
