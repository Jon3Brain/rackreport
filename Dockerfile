# syntax=docker/dockerfile:1
# RackReport — homelab health digest.
# Multi-stage: build the static Go binary, ship it on a minimal alpine base.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# VERSION is injected by CI: release tags stamp the binary, the docker-edge job
# stamps edge-<short-sha>. Plain local builds default to the honest "dev".
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/rackreport .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 rackreport
WORKDIR /config
COPY --from=build /out/rackreport /usr/local/bin/rackreport
USER rackreport
VOLUME /config
# Default: scheduled digest sender. Override args for one-shot use, e.g.
#   docker run --rm -v ./config:/config rackreport check -config rackreport.yaml
ENTRYPOINT ["rackreport"]
CMD ["loop", "-config", "rackreport.yaml", "-out", "rackreport-digest.html"]