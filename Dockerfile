# syntax=docker/dockerfile:1

FROM rust:1.100-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS rust-builder
WORKDIR /src/crypto-core

COPY crypto-core/rust-toolchain.toml ./
COPY scripts/install-wasm-tools.sh /tmp/install-wasm-tools.sh
RUN set -eu \
	&& apk add --no-cache curl \
	&& rustup target add wasm32-unknown-unknown \
	&& sh /tmp/install-wasm-tools.sh \
	&& rm -f /tmp/install-wasm-tools.sh

COPY crypto-core/ ./
RUN wasm-pack build crates/wasm --target web --out-dir /src/web/src/lib/e2ee/wasm --out-name wicket_crypto_core --no-opt --mode no-install -- --locked

FROM node:26-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web-builder
WORKDIR /src/web

COPY web/.npmrc web/package.json web/package-lock.json ./
RUN npm ci

COPY web/ ./
COPY --from=rust-builder /src/web/src/lib/e2ee/wasm ./src/lib/e2ee/wasm
RUN npm run build

FROM golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=web-builder /src/web/dist ./web/dist

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 go build -trimpath \
	-ldflags="-s -w -X github.com/wicketorg/wicket/internal/version.Version=${VERSION} -X github.com/wicketorg/wicket/internal/version.Commit=${COMMIT} -X github.com/wicketorg/wicket/internal/version.Date=${BUILD_DATE}" \
	-o /out/wicket ./cmd/wicket

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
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
stage_kek_file() {
	var_name="$1"
	src_path="$2"
	dst_path="$3"
	if [ -n "$src_path" ] && [ "$src_path" != "$dst_path" ] && [ -f "$src_path" ] && [ -r "$src_path" ]; then
		mkdir -p /dev/shm/wicket
		chmod 700 /dev/shm/wicket
		chown wicket:wicket /dev/shm/wicket
		(
			umask 077
			cp "$src_path" "$dst_path"
		)
		chmod 600 "$dst_path"
		chown wicket:wicket "$dst_path"
		export "$var_name=$dst_path"
	fi
}
stage_kek_file WICKET_KEY_ENCRYPTION_KEY_FILE "${WICKET_KEY_ENCRYPTION_KEY_FILE:-}" /dev/shm/wicket/kek
stage_kek_file WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE "${WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE:-}" /dev/shm/wicket/prev-kek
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
