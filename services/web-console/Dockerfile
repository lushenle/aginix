# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS web-builder

WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27.5-bookworm AS bff-builder

WORKDIR /src/bff

ARG GOPROXY=""
ENV CGO_ENABLED=0

COPY bff/go.mod bff/go.sum ./
RUN if [ -n "$GOPROXY" ]; then export GOPROXY="$GOPROXY"; fi && go mod download

COPY bff/cmd ./cmd
COPY bff/internal ./internal
COPY --from=web-builder /src/web/dist ./internal/server/dist

RUN go build -tags embed_web -trimpath -ldflags="-s -w" -o /out/web-console ./cmd/web-console

FROM debian:bookworm-slim AS runtime

ARG APT_MIRROR=""
RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|http://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 console && \
    useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin console

COPY --from=bff-builder /out/web-console /usr/local/bin/web-console

USER console
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/web-console"]
