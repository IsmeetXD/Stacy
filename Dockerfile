# syntax=docker/dockerfile:1.7

FROM rust:1-alpine AS chef
RUN apk add --no-cache build-base cmake perl linux-headers pkgconfig
RUN cargo install cargo-chef --locked
WORKDIR /app

# 1. Compute dependency recipe
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

# 2. Build & cache dependencies + compile static musl binary
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bin stacy && strip target/release/stacy

# 3. Minimal non-root runtime with CA certificates
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="stacy" \
      org.opencontainers.image.description="Fast, memory-safe multi-protocol CLI downloader and JSON-RPC 2.0 daemon" \
      org.opencontainers.image.source="https://github.com/IsmeetXD/Stacy" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder /app/target/release/stacy /usr/local/bin/stacy

ENV XDG_CONFIG_HOME=/config \
    XDG_CACHE_HOME=/cache

WORKDIR /downloads
VOLUME ["/downloads", "/config", "/cache"]

# JSON-RPC (6800/tcp), BitTorrent Peer Wire (6881/tcp), DHT (6881/udp)
EXPOSE 6800/tcp 6881/tcp 6881/udp

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/stacy", "--healthcheck"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/stacy"]
CMD ["--help"]
