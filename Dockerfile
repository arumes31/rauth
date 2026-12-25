# The build stages run on the build machine's own architecture and Go compiles for
# the target, which is much faster than emulating the target.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS base

# Add dependencies for build
RUN apk add --no-cache ca-certificates tzdata git

# Leave symbol tables, DWARF and build paths out of every binary; panic traces stay complete.
ENV GOFLAGS="-trimpath -ldflags=-s"

# Build geoipupdate from source with the current Go toolchain (upstream's
# binaries keep the standard library of their release day).
FROM base AS geoipupdate
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    git clone --depth 1 --branch v8.0.0 https://github.com/maxmind/geoipupdate /tmp/geoipupdate \
    && test "$(git -C /tmp/geoipupdate rev-parse HEAD)" = "07618e0e7cacbe7aaebbc26cafb54c2a9f2f3bc3" \
    && cd /tmp/geoipupdate \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o /usr/bin/geoipupdate ./cmd/geoipupdate

FROM base AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
# Minify before the build: embed.go embeds static/*. The minifier is pinned.
RUN --mount=type=cache,target=/root/.cache/go-build \
    find static/js -type f -name '*.js' ! -name '*.min.js' -print0 \
      | xargs -0 -r go run github.com/tdewolff/minify/v2/cmd/minify@v2.24.17 --inplace \
    && test -z "$(find static/js -type f -name '*.js' -empty)"
# Only from here on do the steps differ per target; the ones above run once.
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -v -o rauth ./cmd/rauth \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o rauth-feed-bootstrap ./cmd/rauth-feed-bootstrap \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o rauth-authstate-cutover ./cmd/rauth-authstate-cutover \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o rauth-node-profile ./cmd/rauth-node-profile \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o rauth-event-store ./cmd/rauth-event-store

# Runtime stage
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime

LABEL org.opencontainers.image.source=https://github.com/arumes31/rauth

# Install runtime dependencies. CI builds this stage with no-cache-filters:
# runtime so the upgrade pulls current Alpine fixes instead of a cached layer.
RUN apk --no-cache upgrade \
    && apk --no-cache add ca-certificates tzdata \
    && addgroup -S -g 10001 rauth \
    && adduser -S -D -H -u 10001 -G rauth rauth

# Copy geoipupdate binary built from source in its own stage
COPY --from=geoipupdate /usr/bin/geoipupdate /usr/bin/geoipupdate

WORKDIR /app

COPY --from=builder --chown=10001:10001 /app/rauth ./rauth
COPY --from=builder --chown=10001:10001 /app/rauth-feed-bootstrap ./rauth-feed-bootstrap
COPY --from=builder --chown=10001:10001 /app/rauth-authstate-cutover ./rauth-authstate-cutover
COPY --from=builder --chown=10001:10001 /app/rauth-node-profile ./rauth-node-profile
COPY --from=builder --chown=10001:10001 /app/rauth-event-store ./rauth-event-store
COPY --chown=10001:10001 cmd/rauth/entrypoint.sh ./entrypoint.sh
RUN chmod 0555 entrypoint.sh

# Create directory for GeoIP database
RUN install -d -o 10001 -g 10001 -m 0750 /app/geoip

ENV LISTEN_ADDR=:8080

USER 10001:10001

EXPOSE 8080

# Standalone binds LISTEN_ADDR; a cluster node ignores it and binds public_listen from its node file.
# wget tries only one address of a name, so localhost and wildcards become 127.0.0.1.
# The first start downloads the GeoIP databases before it listens, hence the long start period.
HEALTHCHECK --start-period=5m CMD a=${LISTEN_ADDR:-:80}; \
    [ -z "$CLUSTER_CONFIG_FILE" ] || a=$(tr -d '\n' < "$CLUSTER_CONFIG_FILE" | sed -n 's/.*"public_listen"[^"]*"\([^"]*\)".*/\1/p'); \
    case $a in :*|localhost:*|'[::]':*) a=127.0.0.1:${a##*:};; esac; \
    wget -q -Y off -O /dev/null "http://$a/health"

ENTRYPOINT ["/app/entrypoint.sh"]
