# syntax=docker/dockerfile:1
#
# Builds the single static CHAFF binary and ships it on a minimal base.
#   docker build -t chaff .
#   docker run --rm chaff --help
FROM golang:1.24-alpine AS build
WORKDIR /src/agent
# Resolve modules first so the dependency layer caches independently of source.
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /chaff .

FROM alpine:3.20
RUN adduser -D -u 10001 chaff
COPY --from=build /chaff /usr/local/bin/chaff
USER chaff
ENTRYPOINT ["chaff"]
