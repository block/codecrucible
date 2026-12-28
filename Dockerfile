# Stage 1: Build
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

RUN apk add --no-cache git

WORKDIR /build

# Cache module downloads.
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build.
COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags "-X 'github.com/block/codecrucible/internal/cli.version=${VERSION}' \
              -X 'github.com/block/codecrucible/internal/cli.commit=${COMMIT}' \
              -X 'github.com/block/codecrucible/internal/cli.date=${DATE}'" \
    -o codecrucible ./cmd/codecrucible

# Stage 2: Runtime
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /build/codecrucible /usr/local/bin/codecrucible
COPY --from=builder /build/prompts /prompts

ENTRYPOINT ["codecrucible"]
CMD ["scan", "--prompts-dir", "/prompts/default"]
