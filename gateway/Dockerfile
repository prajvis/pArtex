# Partex gateway image. Multi-stage build.
# GO_IMAGE is overridable so CI can use a mirrored golang base image.
ARG GO_IMAGE=golang:1.27-alpine
FROM ${GO_IMAGE} AS build
WORKDIR /src
RUN apk add --no-cache git
ENV GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/gateway .

FROM alpine:3.21
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="github.com/prajvis/pArtex"
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 partex
COPY --from=build /out/gateway /usr/local/bin/gateway
USER 65532
EXPOSE 9400 9500
ENTRYPOINT ["/usr/local/bin/gateway"]
