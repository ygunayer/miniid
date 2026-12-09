# syntax=docker/dockerfile:1

# Base images are pinned by digest (multi-arch index) for reproducible,
# tamper-evident builds. To update: docker buildx imagetools inspect <tag>
# The build stage runs on the builder's own platform and cross-compiles, so
# multi-platform images build without emulation.
FROM --platform=$BUILDPLATFORM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Fetch the pinned, checksum-verified Tailwind CLI in its own layer.
COPY tools/tailwind ./tools/tailwind
RUN go run ./tools/tailwind
COPY . .
# Generate the templ code and the stylesheet (build outputs are not in the
# repository; see internal/ui/assets/assets.go).
RUN go generate ./...
# modernc.org/sqlite is pure Go, so the binary is fully static.
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/miniid ./cmd/miniid \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/miniid /usr/local/bin/miniid
# A named volume mounted here starts with this directory's ownership, so the
# nonroot user (65532) can write the database.
COPY --from=build --chown=65532:65532 /out/data /data
WORKDIR /data
ENV MINIID_DB_PATH=/data/miniid.db \
    MINIID_HTTP_HOST=0.0.0.0 \
    MINIID_HTTP_PORT=8080
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["miniid", "healthcheck"]
ENTRYPOINT ["miniid"]
CMD ["serve"]
