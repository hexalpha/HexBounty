# syntax=docker/dockerfile:1.4

# ========================================
# Stage 1: Frontend Application Build
# ========================================
FROM node:24.17.0-slim AS frontend-compiler

# Production build configuration
ENV NODE_ENV=production
ENV VITE_BUILD_MEMORY_LIMIT=4096
ENV NODE_OPTIONS="--max-old-space-size=4096"
ENV PNPM_HOME="/usr/local/share/pnpm"
ENV PATH="$PNPM_HOME/bin:$PNPM_HOME:$PATH"

WORKDIR /app/ui

# Install build essentials and enable pnpm via corepack
RUN apt-get update && apt-get install -y \
    ca-certificates \
    tzdata \
    gcc \
    g++ \
    make \
    git \
    && corepack enable

# GraphQL schema for code generation
COPY ./backend/pkg/graph/schema.graphqls ../backend/pkg/graph/

# Application source code
COPY frontend/ .

# Install dependencies
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile

# Generate license report for frontend dependencies
ARG LICENSE_CHECKER_VERSION=25.0.1
RUN pnpm add -g license-checker@${LICENSE_CHECKER_VERSION} && \
    mkdir -p /licenses/frontend && \
    license-checker --production --json > /licenses/frontend/licenses.json && \
    license-checker --production --csv > /licenses/frontend/licenses.csv

# Build frontend with optimizations and parallel processing
RUN pnpm run build -- \
    --mode production \
    --minify esbuild \
    --outDir dist \
    --emptyOutDir \
    --sourcemap false \
    --target es2020

# ========================================
# Stage 2: Backend Services Compilation
# ========================================
FROM golang:1.26-bookworm AS api-builder

# Version injection arguments
# "ce" is not a release number, so GetBinaryVersion reads it as "no release" and reports
# the edition alone. The default is a word rather than the empty string because
# scripts/check-version-rule.sh requires the builder to stamp something: an empty
# PackageVer reaching the binary is the one case it must never mistake for a release.
ARG PACKAGE_VER=ce
ARG PACKAGE_REV=
ARG PACKAGE_EDITION=ce
ARG NUCLEI_VERSION=v3.9.0
ARG HTTPX_VERSION=v1.9.0
ARG SUBFINDER_VERSION=v2.9.0
ARG GO_LICENSES_VERSION=v1.6.0

# Static binary compilation settings
ENV CGO_ENABLED=0
ENV GO111MODULE=on

# Install compilation toolchain and dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    tzdata \
    gcc \
    g++ \
    make \
    git \
    musl-dev

WORKDIR /app/backend

COPY backend/ .
COPY LICENSE ./LICENSE

# Fetch Go module dependencies (cached for faster rebuilds)
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# Install go-licenses tool for license extraction
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/google/go-licenses@${GO_LICENSES_VERSION}

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION} && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION} && \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}

# Generate license reports for backend dependencies
# Cache mounts are per RUN: reuse modules here and in every compilation step
# rather than downloading the same verified dependencies into image layers.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /licenses/backend && \
    go list -m all > /licenses/backend/dependencies.txt && \
    GOROOT=$(go env GOROOT) GOTOOLCHAIN=auto go-licenses csv ./cmd/hexbounty > /licenses/backend/licenses.csv

# Validate the compiled-in context fallback before packaging the runtime.
# This check uses only local fixtures, never model/tokenizer downloads.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go test -p 1 ./pkg/providers/provider -run 'TestContextTransport|TestConservative' && \
    go build -trimpath \
    -ldflags "\
        -X hexbounty/pkg/version.PackageName=hexbounty \
        -X hexbounty/pkg/version.PackageVer=${PACKAGE_VER} \
        -X hexbounty/pkg/version.PackageRev=${PACKAGE_REV} \
        -X hexbounty/pkg/version.Edition=${PACKAGE_EDITION}" \
    -o /hexbounty ./cmd/hexbounty

# Build ctester utility
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
    -ldflags "\
        -X hexbounty/pkg/version.PackageName=ctester \
        -X hexbounty/pkg/version.PackageVer=${PACKAGE_VER} \
        -X hexbounty/pkg/version.PackageRev=${PACKAGE_REV} \
        -X hexbounty/pkg/version.Edition=${PACKAGE_EDITION}" \
    -o /ctester ./cmd/ctester

# Build ftester utility
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
    -ldflags "\
        -X hexbounty/pkg/version.PackageName=ftester \
        -X hexbounty/pkg/version.PackageVer=${PACKAGE_VER} \
        -X hexbounty/pkg/version.PackageRev=${PACKAGE_REV} \
        -X hexbounty/pkg/version.Edition=${PACKAGE_EDITION}" \
    -o /ftester ./cmd/ftester

# Build etester utility
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
    -ldflags "\
        -X hexbounty/pkg/version.PackageName=etester \
        -X hexbounty/pkg/version.PackageVer=${PACKAGE_VER} \
        -X hexbounty/pkg/version.PackageRev=${PACKAGE_REV} \
        -X hexbounty/pkg/version.Edition=${PACKAGE_EDITION}" \
    -o /etester ./cmd/etester

# ========================================
# Stage 3: Production Runtime Environment
# ========================================
FROM alpine:3.23.5

# Establish non-privileged execution context with docker socket access
RUN addgroup -g 998 docker && \
    addgroup -S hexbounty && \
    adduser -S hexbounty -G hexbounty && \
    addgroup hexbounty docker

# Install required packages
RUN apk --no-cache add ca-certificates openssl openssh-keygen shadow nmap curl bind-tools ruby
RUN gem install --no-document getoptlong -v 0.2.1
RUN gem install --no-document resolv-replace -v 0.2.0
RUN gem install --no-document addressable -v 2.9.2

ARG WHATWEB_VERSION=v0.6.4
RUN mkdir -p /opt/hexbounty/whatweb && \
    curl -fsSL "https://github.com/urbanadventurer/WhatWeb/archive/refs/tags/${WHATWEB_VERSION}.tar.gz" | \
    tar -xz --strip-components=1 -C /opt/hexbounty/whatweb && \
    ln -s /opt/hexbounty/whatweb/whatweb /usr/local/bin/whatweb && \
    chmod +x /opt/hexbounty/whatweb/whatweb

ADD scripts/entrypoint.sh /opt/hexbounty/bin/

RUN sed -i 's/\r//' /opt/hexbounty/bin/entrypoint.sh && \
    chmod +x /opt/hexbounty/bin/entrypoint.sh

RUN mkdir -p \
    /root/.ollama \
    /opt/hexbounty/bin \
    /opt/hexbounty/ssl \
    /opt/hexbounty/fe \
    /opt/hexbounty/logs \
    /opt/hexbounty/data \
    /opt/hexbounty/ollama \
    /opt/hexbounty/conf && \
    chmod 777 /root/.ollama

COPY --from=api-builder /hexbounty /opt/hexbounty/bin/hexbounty
COPY --from=api-builder /ctester /opt/hexbounty/bin/ctester
COPY --from=api-builder /ftester /opt/hexbounty/bin/ftester
COPY --from=api-builder /etester /opt/hexbounty/bin/etester
COPY --from=api-builder /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=api-builder /go/bin/httpx /usr/local/bin/httpx
COPY --from=api-builder /go/bin/subfinder /usr/local/bin/subfinder
COPY backend/pkg/tools/testdata/nuclei-health.yaml /opt/hexbounty/nuclei-templates/hexbounty-health.yaml
COPY --from=frontend-compiler /app/ui/dist /opt/hexbounty/fe
COPY --from=api-builder /licenses/backend /opt/hexbounty/licenses/backend
COPY --from=frontend-compiler /licenses/frontend /opt/hexbounty/licenses/frontend

# Copy provider configuration files
COPY examples/configs/atlas.provider.yml /opt/hexbounty/conf/
COPY examples/configs/azure-openai.provider.yml /opt/hexbounty/conf/
COPY examples/configs/bedrock-glm-flash.provider.yml /opt/hexbounty/conf/
COPY examples/configs/custom-openai.provider.yml /opt/hexbounty/conf/
COPY examples/configs/deepinfra.provider.yml /opt/hexbounty/conf/
COPY examples/configs/deepseek.provider.yml /opt/hexbounty/conf/
COPY examples/configs/glm-47-flash.provider.yml /opt/hexbounty/conf/
COPY examples/configs/hcnsec.provider.yml /opt/hexbounty/conf/
COPY examples/configs/moonshot.provider.yml /opt/hexbounty/conf/
COPY examples/configs/novita.provider.yml /opt/hexbounty/conf/
COPY examples/configs/nvidia-glm-5.1.provider.yml /opt/hexbounty/conf/
COPY examples/configs/ollama-cloud.provider.yml /opt/hexbounty/conf/
COPY examples/configs/ollama-llama318b-instruct.provider.yml /opt/hexbounty/conf/
COPY examples/configs/ollama-llama318b.provider.yml /opt/hexbounty/conf/
COPY examples/configs/ollama-qwen332b-fp16-tc.provider.yml /opt/hexbounty/conf/
COPY examples/configs/ollama-qwq32b-fp16-tc.provider.yml /opt/hexbounty/conf/
COPY examples/configs/opencode.provider.yml /opt/hexbounty/conf/
COPY examples/configs/openrouter.provider.yml /opt/hexbounty/conf/
COPY examples/configs/orcarouter.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-mixed.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.5-27b-fp8-no-think.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.5-27b-fp8.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.6-27b-fp8-no-think.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.6-27b-fp8.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.8-27b-fp8-no-think.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.8-27b-fp8.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.6-35b-a3b-fp8-no-think.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen3.6-35b-a3b-fp8.provider.yml /opt/hexbounty/conf/
COPY examples/configs/vllm-qwen332b-fp16.provider.yml /opt/hexbounty/conf/
COPY examples/configs/windows-airllm.provider.yml /opt/hexbounty/conf/
COPY examples/configs/xai.provider.yml /opt/hexbounty/conf/

COPY LICENSE /opt/hexbounty/LICENSE
COPY NOTICE /opt/hexbounty/NOTICE
COPY EULA.md /opt/hexbounty/EULA
COPY EULA.md /opt/hexbounty/fe/EULA.md

RUN chown -R hexbounty:hexbounty /opt/hexbounty

WORKDIR /opt/hexbounty

USER hexbounty

ENTRYPOINT ["/opt/hexbounty/bin/entrypoint.sh", "/opt/hexbounty/bin/hexbounty"]

# Mirrors GetBinaryVersion in backend/pkg/version: "<edition>", "<edition>.h<rev>",
# "<ver>-<edition>" or "<ver>-<edition>.h<rev>". The "h" keeps the revision an
# alphanumeric semver identifier. The binary is stamped from the same args in
# the builder stage, so pass them and nothing else: PACKAGE_VERSION_FULL is where this
# expression puts its result, and overriding it labels the image with a string the binary
# never says.
#
# PACKAGE_VER is a release number. The words "develop", "ce" and "ee" are not valid values
# for it: an ARG default can branch on empty but cannot compare strings, so this expression
# would read one as a release and label the image ce-ce where the binary reports ce. Leave
# PACKAGE_VER empty for a build with no release behind it — scripts/version.sh and
# scripts/version.ps1 clear a tag of that name, the CI jobs do not, and
# scripts/check-version-rule.sh measures the agreement for a release tag or no tag.
ARG PACKAGE_VER
ARG PACKAGE_REV
ARG PACKAGE_EDITION=ce
ARG SOURCE_HASH
ARG VER_PART=${PACKAGE_VER:+${PACKAGE_VER}-}${PACKAGE_EDITION}
ARG PACKAGE_VERSION_FULL=${VER_PART}${PACKAGE_REV:+.h${PACKAGE_REV}}
LABEL com.hexbounty.version="${PACKAGE_VERSION_FULL}"
LABEL com.hexbounty.source-hash="${SOURCE_HASH}"

# Image Metadata
LABEL org.opencontainers.image.source="https://github.com/hexalpha/HexBounty"
LABEL org.opencontainers.image.description="Fully autonomous AI Agents system capable of performing complex penetration testing tasks"
LABEL org.opencontainers.image.authors="HexBounty Development Team"
LABEL org.opencontainers.image.licenses="MIT License"
