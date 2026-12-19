# The builder runs on the machine doing the building, and the compiler is told what to
# emit, so building for another architecture does not put the toolchain under emulation.
#
# Each base is named by its digest, so that a tag moved to something else changes nothing
# here.  It no longer moves to a fix either: take the tag's new digest, which
# `docker buildx imagetools inspect <image>:<tag>` prints, when the image scan asks for it.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download
COPY . .

# VERSION is the version the binary reports.  The context carries no repository, so the
# Makefile passes the version the working tree reports.  A builder that cannot pass an
# argument may write it to .version in the context instead, as the Makefile also does; a
# build with neither stamps dev.
ARG VERSION
# TAGS holds the Go build tags.  docker-compose.dev.yml sets dev, which adds -watch.
ARG TAGS
ARG TARGETOS
ARG TARGETARCH
# The compiled packages outlive the layer, so a rebuild recompiles what changed rather
# than every dependency.  Any file in the context invalidates the layer above, and the
# version changes with every commit, so this layer runs most times the image is built.
RUN --mount=type=cache,target=/root/.cache/go-build \
    VERSION="${VERSION:-$(cat .version 2>/dev/null || echo dev)}" \
 && CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -tags "$TAGS" \
      -ldflags="-s -w -X github.com/canarytech-io/saarbar/internal/logging.Version=$VERSION" \
      -o /out/saarbar ./cmd/saarbar

# osv-scanner is pinned: its version sets which manifests are read, how findings are
# grouped and what its output looks like, all of which the parser depends on.  The
# advisories themselves are queried from OSV as a scan runs, so they are never pinned.
#
# It is built from the release's source rather than copied from the release image: that
# binary carries the Go release and the modules of its day, whose fixes since reach it
# only through a rebuild, and it reads every repository's untrusted manifests.  The source
# pins what the scanner does; the toolchain and the modules moved up below, each past the
# advisories the image scan reported, only what it is built with.
#
# 2.7.0 is not taken yet: it no longer looks up an npm package whose lockfile entry has no
# "resolved" address, which is every package of a lockfile written with npm's
# omit-lockfile-registry-resolved, so such a repository would lose all its npm findings.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS scanner

ARG OSV_SCANNER_VERSION=v2.5.1
# The commit the tag names, which the two move together with: a tag moved to another commit
# fails the build.
ARG OSV_SCANNER_COMMIT=c84fa4568f2526d0333e9a914ea8a0a5f74ad68b
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache git
WORKDIR /src
RUN git clone --quiet --depth 1 --branch "$OSV_SCANNER_VERSION" https://github.com/google/osv-scanner . \
 && test "$(git rev-parse HEAD)" = "$OSV_SCANNER_COMMIT"
# A repository's pom.xml names registries the scanner asks, so its connections are held to
# the outside by the server's own rule.  Every client it makes uses the default transport.
COPY internal/fetch/outward.go internal/fetch/scanner.go ./internal/saarbar/fetch/
RUN printf '%s\n' 'package main' \
      'import ("net/http"; "os"; "github.com/google/osv-scanner/v2/internal/saarbar/fetch")' \
      'func init() { http.DefaultTransport = fetch.ScannerTransport(os.Getenv) }' \
      > cmd/osv-scanner/outward.go
RUN --mount=type=cache,target=/root/.cache/go-build \
    go get github.com/klauspost/compress@v1.20.2 go.opentelemetry.io/otel@v1.47.0 \
      go.opentelemetry.io/otel/trace@v1.47.0 golang.org/x/crypto@v0.60.0 \
      golang.org/x/mod@v0.42.0 golang.org/x/net@v0.64.0 golang.org/x/text@v0.44.0 \
      google.golang.org/grpc@v1.83.2 \
 && CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" \
      -o /out/osv-scanner ./cmd/osv-scanner

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

# The tag is rebuilt some time after Alpine fixes a package, so what the base holds is
# brought up to the repository's own versions here, rather than waiting for the tag.
RUN apk upgrade --no-cache \
 && apk add --no-cache git openssh-client ca-certificates \
 && adduser -D -u 10001 saarbar

RUN mkdir -p /etc/saarbar /var/lib/saarbar /var/log/saarbar \
 && chown saarbar /var/lib/saarbar /var/log/saarbar

COPY --from=scanner /out/osv-scanner /usr/local/bin/osv-scanner
COPY --from=build /out/saarbar /usr/local/bin/saarbar

# The labels let a registry and an image scanner name the image and lead back to its source.
# They come last: a build argument used before a step makes a new version rebuild that step,
# and the packages above would be upgraded again at every commit.
# The version is the build argument alone: a stage cannot read the .version the build stage
# falls back on, so an image built without the argument carries an empty version label.
ARG VERSION
LABEL org.opencontainers.image.title="Saarbar" \
      org.opencontainers.image.description="Checks the branches of repositories with osv-scanner and tells which threats reach them" \
      org.opencontainers.image.source="https://github.com/canarytech-io/saarbar" \
      org.opencontainers.image.url="https://github.com/canarytech-io/saarbar" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="CanaryTech" \
      org.opencontainers.image.version="${VERSION}"

USER saarbar

VOLUME ["/etc/saarbar", "/var/lib/saarbar", "/var/log/saarbar"]

EXPOSE 8080 8443

# The certificate names the server, not the loopback address the probe dials, so the probe
# does not check it.  A starting container is probed every second: it serves about a second
# after it starts, and the steady interval would otherwise hold it unhealthy for the whole
# of that interval.
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --start-interval=1s CMD \
  wget -qO- http://127.0.0.1:8080/healthz \
  || wget -qO- --no-check-certificate https://127.0.0.1:8443/healthz \
  || exit 1

ENTRYPOINT ["saarbar", "-config", "/etc/saarbar/config.yaml"]
