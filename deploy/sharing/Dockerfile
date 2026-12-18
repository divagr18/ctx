# Reproducible multi-stage build for ctx-share-server (Phase 6)
FROM rust:1.87-slim-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps ./apps
COPY relay ./relay

RUN cargo build --release --locked -p ctx-transfer --bin ctx-share-server

FROM debian:bookworm-slim AS runtime
RUN useradd --system --uid 10001 --no-create-home ctxshare \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/ctx-share-server /usr/local/bin/ctx-share-server

USER ctxshare
EXPOSE 8787

ENV CTX_SHARE_BIND=0.0.0.0:8787
ENV CTX_SHARE_MAX_SLOTS=4096
ENV CTX_SHARE_MAX_PER_IP=64
ENV CTX_SHARE_MAX_BYTES=25165824

ENTRYPOINT ["/usr/local/bin/ctx-share-server"]
