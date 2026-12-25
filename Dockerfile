FROM --platform=$BUILDPLATFORM node:20-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0 AS console
WORKDIR /build/console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
# vite.config.ts reads tokens and fonts through the @rf alias at ../deceptionfield/static/rf
COPY deceptionfield/static/rf /build/deceptionfield/static/rf
RUN npm run build
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS agent
ARG AGENT_VERSION=dev
# The image's Go may be older than agent/go.mod's toolchain line (security fixes): fetch that one.
ENV GOTOOLCHAIN=auto
WORKDIR /build/agent
COPY agent/ ./
COPY keys/ /build/keys/
# VERSION is what agentupdate.py offers agents (a dev build offers nothing).
# Same targets and flags as the agent job in .github/workflows/release.yml.
RUN set -eu; mkdir -p /build/agent-dist; \
    for t in windows/amd64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do \
      os=${t%/*}; arch=${t#*/}; ext=""; if [ "$os" = windows ]; then ext=".exe"; fi; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$AGENT_VERSION" \
        -o "/build/agent-dist/deceptionfield-agent-$os-$arch$ext" ./cmd/deceptionfield-agent; \
    done; \
    cd /build/agent-dist && sha256sum deceptionfield-agent-* > SHA256SUMS && printf '%s\n' "$AGENT_VERSION" > VERSION; \
    # The signature made offline (scripts/release-key.sh) goes along when these are the very binaries it is for.
    if cmp -s SHA256SUMS /build/keys/agent-SHA256SUMS && [ -s /build/keys/agent-SHA256SUMS.sig ]; then \
      cp /build/keys/agent-SHA256SUMS.sig SHA256SUMS.sig; \
    fi
FROM ghcr.io/astral-sh/uv:0.9.13@sha256:f07d1bf7b1fb4b983eed2b31320e25a2a76625bdf83d5ff0208fe105d4d8d2f5 AS tooling
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
LABEL org.opencontainers.image.source="https://github.com/ahmadjehad2000/deceptionfield" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=tooling /uv /usr/local/bin/uv
WORKDIR /opt/app
COPY pyproject.toml uv.lock ./
COPY deceptionfield ./deceptionfield
COPY --from=console /build/deceptionfield/static/console ./deceptionfield/static/console
COPY --from=agent /build/agent-dist ./deceptionfield/static/agent
COPY examples ./examples
COPY LICENSE /opt/app/LICENSE
RUN uv sync --locked --no-dev --no-editable && useradd --uid 10001 --create-home rf
ARG DF_BUILD=""
ENV PATH="/opt/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 DF_BUILD=$DF_BUILD
USER rf
WORKDIR /home/rf
ENTRYPOINT ["deceptionfield"]

