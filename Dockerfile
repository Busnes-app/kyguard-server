# Multi-stage build for kyguard-server

# Stage 1: Build React PWA Frontend
# Builders run on the build host and cross-compile, so an arm64 image needs no emulation.
FROM --platform=$BUILDPLATFORM node:26.13.1-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS frontend-builder
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Build Go Standalone Binary
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS backend-builder
ARG TARGETOS=linux TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
COPY --from=frontend-builder /app/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o kyguard-server ./cmd/server
# The directories the runtime image needs; it has no shell to make them with.
RUN mkdir -p /out/app/data /out/app/backups && chmod -R 755 /out/app

# Stage 3: Minimal Production Container. Distroless static: CA certificates, tzdata, no shell.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# /app/backups is the optional mount for sealed local capsules; KY_BACKUP_DIR is set by the
# operator (compose does), so an image run bare keeps no local copies.
COPY --from=backend-builder --chown=0:0 /out/app /app
COPY --from=backend-builder --chown=0:0 /app/kyguard-server /app/kyguard-server
WORKDIR /app
# Root, as the Alpine image ran: existing data volumes stay owned by 0:0. The nonroot tag's
# default user (65532) would not be able to write them.
USER 0:0

ENV KY_PORT=8080
ENV KY_HOST=0.0.0.0
ENV KY_DATA_DIR=/app/data

EXPOSE 8080
VOLUME ["/app/data", "/app/backups"]

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 CMD ["/app/kyguard-server", "healthcheck"]
ENTRYPOINT ["/app/kyguard-server"]
