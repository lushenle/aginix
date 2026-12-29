# syntax=docker/dockerfile:1.7

FROM rust:1.88-slim-bookworm AS builder

WORKDIR /app

# Optional crates.io mirror for faster local builds (e.g., --build-arg CARGO_MIRROR=ustc)
ARG CARGO_MIRROR=""
RUN if [ "$CARGO_MIRROR" = "ustc" ]; then \
      mkdir -p /usr/local/cargo && \
      printf '[source.crates-io]\nreplace-with = "ustc"\n[source.ustc]\nregistry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"\n' \
        > /usr/local/cargo/config.toml; \
    elif [ "$CARGO_MIRROR" = "rsproxy" ]; then \
      mkdir -p /usr/local/cargo && \
      printf '[source.crates-io]\nreplace-with = "rsproxy-sparse"\n[source.rsproxy-sparse]\nregistry = "sparse+https://rsproxy.cn/index/"\n' \
        > /usr/local/cargo/config.toml; \
    fi

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY examples ./examples

RUN cargo build --release --locked --bin aginix-server --example mint_local_session

# Minimal non-root production runtime image containing only aginix-server.
FROM debian:bookworm-slim AS runtime-base

ARG APT_MIRROR=""
RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|http://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 aginix && \
    useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/aginix --shell /usr/sbin/nologin aginix && \
    mkdir -p /var/lib/aginix /etc/aginix && \
    chown -R aginix:aginix /var/lib/aginix /etc/aginix

FROM runtime-base AS runtime

COPY --from=builder /app/target/release/aginix-server /usr/local/bin/aginix-server

USER aginix
WORKDIR /var/lib/aginix
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/aginix-server"]
CMD ["--config", "/etc/aginix/server.toml"]

# Local Docker Compose development image adding curl (for healthchecks) and mint_local_session.
FROM runtime-base AS local-dev

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/aginix-server /usr/local/bin/aginix-server
COPY --from=builder /app/target/release/examples/mint_local_session /usr/local/bin/mint_local_session
USER aginix
WORKDIR /var/lib/aginix
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/aginix-server"]
CMD ["--config", "/etc/aginix/server.toml"]
