# syntax=docker/dockerfile:1

FROM node:26-alpine3.25 AS web-builder
WORKDIR /src/web

COPY web/.npmrc web/package.json web/package-lock.json ./
RUN npm ci

COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine3.25 AS go-builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=web-builder /src/web/dist ./web/dist

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wicket ./cmd/wicket

FROM alpine:3.25
RUN apk upgrade --no-cache \
	&& apk add --no-cache ca-certificates su-exec \
	&& addgroup -S wicket \
	&& adduser -S -G wicket -H -D wicket \
	&& mkdir -p /data \
	&& chown wicket:wicket /data

COPY --from=go-builder /out/wicket /usr/local/bin/wicket
COPY --chmod=755 <<'EOF' /usr/local/bin/docker-entrypoint.sh
#!/bin/sh
set -eu
data_dir="${WICKET_DATA_DIR:-/data}"
mkdir -p "$data_dir"
chown -R wicket:wicket "$data_dir"
exec su-exec wicket:wicket /usr/local/bin/wicket "$@"
EOF

EXPOSE 8080
VOLUME ["/data"]

ENV WICKET_DATA_DIR=/data
ENV WICKET_LISTEN=:8080

# healthcheck reads WICKET_* env only, not CMD flags: configure containers with env.
HEALTHCHECK CMD ["/usr/local/bin/wicket", "healthcheck"]

# No USER wicket: the entrypoint must run as root to chown a new Fly volume
# (see .trivyignore).
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve"]
