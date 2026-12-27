.PHONY: gen wasm hax proverif lint test test-e2e build site-lint site-build site-dev audit audit-code audit-image dev-certs dev-backend dev-frontend dev-instance dev-reset

HAX_OUT_DIR := formal/proverif/generated

gen:
	go tool buf generate
	@if [ -f sqlc.yaml ]; then go tool sqlc generate; fi

wasm:
	cd crypto-core/crates/wasm && wasm-pack build --target web --out-dir ../../../web/src/lib/e2ee/wasm --out-name wicket_crypto_core --no-opt --mode no-install -- --locked

hax:
	@mkdir -p $(HAX_OUT_DIR)
	PATH="$$PATH:$$HOME/.opam/default/bin" sh -c 'cd crypto-core/crates/proto && cargo hax into proverif --keep-trait-calls "crypto_core_proto::**"'
	rm -f $(HAX_OUT_DIR)/*.pvl
	cp crypto-core/crates/proto/proofs/proverif/extraction/*.pvl $(HAX_OUT_DIR)/

proverif:
	@sh formal/proverif/check.sh

lint: wasm
	cd crypto-core && cargo clippy --workspace --all-targets --locked -- -D warnings
	go tool buf lint
	go tool golangci-lint run --build-tags=e2e ./...
	cd web && node --run lint

test: wasm
	cd crypto-core && cargo test --workspace --locked
	go test -race -shuffle=on ./...
	cd web && node --run test

test-e2e: wasm
	cd web && node --run build
	go test -race -timeout 5m -tags=e2e -v ./e2e/...

VERSION_PKG := github.com/wicketorg/wicket/internal/version
VERSION ?=
COMMIT ?=
BUILD_DATE ?=
BUILD_LDFLAGS = $(strip \
	$(if $(VERSION),-X $(VERSION_PKG).Version=$(VERSION)) \
	$(if $(COMMIT),-X $(VERSION_PKG).Commit=$(COMMIT)) \
	$(if $(BUILD_DATE),-X $(VERSION_PKG).Date=$(BUILD_DATE)))

build: wasm
	cd web && node --run build
	CGO_ENABLED=0 go build $(if $(BUILD_LDFLAGS),-ldflags '$(BUILD_LDFLAGS)') -o bin/wicket ./cmd/wicket

site-lint:
	cd site && ASTRO_TELEMETRY_DISABLED=1 node --run lint

site-build:
	cd site && ASTRO_TELEMETRY_DISABLED=1 node --run build

site-dev:
	cd site && ASTRO_TELEMETRY_DISABLED=1 node --run dev

audit: audit-code audit-image

# Fails on any finding. osv-scanner covers npm (no npm audit); govulncheck
# covers Go (reachable code only; go.mod tool deps do not ship); trivy config
# covers the Dockerfile (no hadolint).
audit-code:
	go tool govulncheck ./...
	go tool osv-scanner scan -L web/package-lock.json
	go tool osv-scanner scan -L site/package-lock.json
	go tool osv-scanner scan -L crypto-core/Cargo.lock
	go tool gitleaks git --log-opts="HEAD"
	trivy config --exit-code 1 --skip-dirs site/node_modules .

audit-image:
# linux/amd64 because Fly deploys amd64 (arm64 busybox lacked the CVE-2026-124747 fix when added).
	docker build --platform linux/amd64 -t wicket:audit .
	trivy image --severity HIGH,CRITICAL --exit-code 1 wicket:audit

DEV_CERT_DIR := data/dev-certs
DEV_CERT := $(DEV_CERT_DIR)/wildcard-wicket-localhost.pem
DEV_KEY := $(DEV_CERT_DIR)/wildcard-wicket-localhost-key.pem
WICKET_PUBLIC_URL ?= https://localhost:5173
NAME =
PORT =

# Use a two-label wildcard (*.wicket.localhost) because Chromium rejects
# single-label wildcard SANs like *.localhost.
dev-certs:
	@if [ ! -f "$(DEV_CERT)" ] || [ ! -f "$(DEV_KEY)" ]; then \
		command -v mkcert >/dev/null 2>&1 || { echo "mkcert is required for local dev HTTPS (run 'mise install' or install mkcert, then 'mkcert -install')" >&2; exit 1; }; \
		mkdir -p "$(DEV_CERT_DIR)"; \
		mkcert -cert-file "$(DEV_CERT)" -key-file "$(DEV_KEY)" localhost "*.wicket.localhost" 127.0.0.1 ::1; \
	fi

dev-backend:
	@if [ -z "$$WICKET_KEY_ENCRYPTION_KEY" ] && [ -z "$$WICKET_KEY_ENCRYPTION_KEY_FILE" ]; then \
		WICKET_KEY_ENCRYPTION_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; \
		export WICKET_KEY_ENCRYPTION_KEY; \
	fi; \
	WICKET_PUBLIC_URL="$(WICKET_PUBLIC_URL)" WICKET_ALLOW_PRIVATE_PEERS="$${WICKET_ALLOW_PRIVATE_PEERS:-true}" go run ./cmd/wicket

dev-frontend: dev-certs
	cd web && VITE_TLS_CERT="../$(DEV_CERT)" VITE_TLS_KEY="../$(DEV_KEY)" node --run dev

dev-instance: export WICKET_DEV_NAME := $(value NAME)
dev-instance: export WICKET_DEV_PORT := $(value PORT)
dev-instance: dev-certs
	@sh scripts/dev-instance.sh start "$(DEV_CERT)" "$(DEV_KEY)"

dev-reset: export WICKET_DEV_NAME := $(value NAME)
dev-reset:
	@sh scripts/dev-instance.sh reset
