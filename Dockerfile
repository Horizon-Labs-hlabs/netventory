# syntax=docker/dockerfile:1
# Netventory – multi-stage build: web (Vite) → Go binary (static, embeds the SPA) → distroless.
# Base images are pinned by digest; Renovate keeps them current.
# Build stages run natively on the build host ($BUILDPLATFORM): the SPA is platform-independent
# and Go cross-compiles, so multi-arch builds need no emulation.

FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS web
WORKDIR /src/web
RUN npm install --global --ignore-scripts --no-fund --no-audit pnpm@12.25.1
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml web/.npmrc ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY web/ ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS go
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY connector ./connector
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
ARG TARGETOS=linux TARGETARCH
RUN go vet ./... \
 && go test ./... \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" -o /out/netventory ./cmd/netventory

# Runtime: no shell, no package manager, non-root (65532).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
LABEL org.opencontainers.image.title="Netventory" \
      org.opencontainers.image.description="Security observability: attack surface, vulnerabilities, monitoring, assets and IPAM" \
      org.opencontainers.image.vendor="Horizon Labs" \
      org.opencontainers.image.url="https://hlabs.biz" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=go /out/netventory /netventory
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["/netventory", "healthcheck"]
ENTRYPOINT ["/netventory"]
CMD ["serve"]
