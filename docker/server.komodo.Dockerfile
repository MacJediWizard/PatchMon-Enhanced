# Self-contained PatchMon server image for builders that only run `docker build`
# (for example a Komodo Build). docker/server.Dockerfile expects CI or
# docker/build.sh to have compiled agents-prebuilt/ and server-prebuilt/ on the
# host first; this file compiles both inside the build instead, and uses a public
# Alpine runtime because dhi.io needs registry credentials.
#
#   docker build -f docker/server.komodo.Dockerfile --build-arg PATCHMON_VERSION=2.1.12 .
#
# PATCHMON_VERSION must be bare MAJOR.MINOR.PATCH. It is stamped into the server
# and the agents it serves, so match it to the agents already on your hosts
# unless you mean to roll out an agent update.

FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend
WORKDIR /src
COPY package.json package-lock.json ./
COPY frontend/package.json frontend/
RUN npm ci --workspace=frontend --include=dev --include-workspace-root --ignore-scripts
COPY frontend/ frontend/
RUN npm run build --workspace=frontend

FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine3.24 AS gobuild
ARG PATCHMON_VERSION
ARG TARGETARCH
RUN apk add --no-cache make \
    && printf '%s' "${PATCHMON_VERSION}" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' \
    || { echo "PATCHMON_VERSION must be MAJOR.MINOR.PATCH, got '${PATCHMON_VERSION}'" >&2; exit 1; }
WORKDIR /src/agent-source-code
COPY agent-source-code/go.mod agent-source-code/go.sum ./
RUN go mod download
COPY agent-source-code/ ./
RUN make build-linux build-freebsd build-windows VERSION="${PATCHMON_VERSION}"
WORKDIR /src/server-source-code
COPY server-source-code/go.mod server-source-code/go.sum ./
RUN go mod download
COPY server-source-code/ ./
COPY --from=frontend /src/frontend/dist cmd/server/static/frontend/dist
RUN GOOS=linux GOARCH="${TARGETARCH}" CGO_ENABLED=0 go build -buildvcs=false \
      -ldflags="-s -w -X github.com/PatchMon/PatchMon/server-source-code/internal/config.DefaultVersion=${PATCHMON_VERSION}" \
      -o /out/patchmon-server ./cmd/server

# Same as the ssg-content stage in docker/server.Dockerfile.
FROM --platform=$BUILDPLATFORM alpine:3.24 AS ssg-content
ARG SSG_VERSION=""
RUN apk add --no-cache wget unzip jq \
    && VER="${SSG_VERSION}" \
    && if [ -z "${VER}" ]; then \
         VER=$(wget -qO- https://api.github.com/repos/ComplianceAsCode/content/releases/latest | jq -r '.tag_name' | sed 's/^v//'); \
       fi \
    && if [ -z "${VER}" ] || [ "${VER}" = "null" ]; then \
         echo "ERROR: Could not resolve SSG version (GitHub API may be rate-limited). Pass --build-arg SSG_VERSION=x.y.z to pin." >&2; exit 1; \
       fi \
    && wget -q "https://github.com/ComplianceAsCode/content/releases/download/v${VER}/scap-security-guide-${VER}.zip" -O /tmp/ssg.zip \
    && mkdir -p /tmp/ssg-extract /ssg-content \
    && unzip -q /tmp/ssg.zip -d /tmp/ssg-extract \
    && find /tmp/ssg-extract -name 'ssg-*-ds.xml' -exec cp {} /ssg-content/ \; \
    && echo "${VER}" > /ssg-content/.ssg-version \
    && rm -rf /tmp/ssg.zip /tmp/ssg-extract

FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=gobuild --chmod=755 /out/patchmon-server ./patchmon-server
COPY --from=ssg-content /ssg-content ./ssg-content/
COPY --from=gobuild --chmod=755 /src/agent-source-code/build/patchmon-agent-* ./agents/
COPY --chmod=755 docker/backend.docker-entrypoint.sh ./entrypoint.sh

ENV PORT=3000
ENV AGENTS_DIR=/app/agents
ENV SSG_CONTENT_DIR=/app/ssg-content
ENV GOMEMLIMIT=256MiB
# Same non-root UID as the dhi.io release image.
USER 65532:65532

EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=5 \
  CMD wget -q -O /dev/null http://localhost:${PORT:-3000}/health || exit 1

ENTRYPOINT ["./entrypoint.sh"]
