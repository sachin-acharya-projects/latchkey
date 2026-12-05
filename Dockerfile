# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev COMMIT=none DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
      -X github.com/sachin-acharya-projects/latchkey/internal/version.Version=${VERSION} \
      -X github.com/sachin-acharya-projects/latchkey/internal/version.Commit=${COMMIT} \
      -X github.com/sachin-acharya-projects/latchkey/internal/version.Date=${DATE}" \
    -o /out/latch ./cmd/latch
# Data directory for the SQLite fallback (mount a volume here, or configure Postgres).
RUN mkdir -p /out/data
# Data directory for the SQLite fallback (mount a volume here, or configure Postgres).
RUN mkdir -p /out/data

# distroless/static: no shell, no package manager, non-root (65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/latch /latch
COPY --from=build --chown=65532:65532 /out/data /var/lib/latchkey
ENV LATCH_DATA_DIR=/var/lib/latchkey
VOLUME /var/lib/latchkey
COPY --from=build --chown=65532:65532 /out/data /var/lib/latchkey
ENV LATCH_DATA_DIR=/var/lib/latchkey
VOLUME /var/lib/latchkey
EXPOSE 9000
USER 65532:65532
ENTRYPOINT ["/latch"]
CMD ["serve"]
HEALTHCHECK --interval=30s --timeout=5s --retries=5 CMD ["/latch", "health"]
