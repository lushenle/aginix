# syntax=docker/dockerfile:1.7

FROM golang:1.27.5-bookworm AS builder

WORKDIR /src

ARG GOPROXY=""
ENV CGO_ENABLED=0

COPY go.mod go.sum ./
RUN if [ -n "$GOPROXY" ]; then export GOPROXY="$GOPROXY"; fi && go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations

RUN go build -trimpath -ldflags="-s -w" -o /out/search-gateway ./cmd/search-gateway

FROM debian:bookworm-slim AS runtime

ARG APT_MIRROR=""
RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|http://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 gateway && \
    useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin gateway

COPY --from=builder /out/search-gateway /usr/local/bin/search-gateway

USER gateway
EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/search-gateway"]
