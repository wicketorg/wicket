.PHONY: gen lint test test-e2e build dev-backend dev-frontend

gen:
	go tool buf generate
	@if [ -f sqlc.yaml ]; then go tool sqlc generate; fi

lint:
	go tool buf lint
	go tool golangci-lint run --build-tags=e2e ./...
	cd web && node --run lint

test:
	go test ./...
	cd web && node --run test

test-e2e:
	cd web && node --run build
	go test -tags=e2e -v ./e2e/...

build:
	cd web && node --run build
	CGO_ENABLED=0 go build -o bin/wicket ./cmd/wicket

DEV_CERT_DIR := data/dev-certs
DEV_CERT := $(DEV_CERT_DIR)/localhost.pem
DEV_KEY := $(DEV_CERT_DIR)/localhost-key.pem
WICKET_PUBLIC_URL ?= https://localhost:5173

dev-backend:
	WICKET_PUBLIC_URL="$(WICKET_PUBLIC_URL)" WICKET_ALLOW_PRIVATE_PEERS="$${WICKET_ALLOW_PRIVATE_PEERS:-true}" go run ./cmd/wicket

dev-frontend:
	@if [ ! -f "$(DEV_CERT)" ] || [ ! -f "$(DEV_KEY)" ]; then \
		command -v mkcert >/dev/null 2>&1 || { echo "mkcert is required for make dev-frontend (run 'mise install' or install mkcert, then 'mkcert -install')" >&2; exit 1; }; \
		mkdir -p "$(DEV_CERT_DIR)"; \
		mkcert -cert-file "$(DEV_CERT)" -key-file "$(DEV_KEY)" localhost 127.0.0.1 ::1; \
	fi
	cd web && VITE_TLS_CERT="../$(DEV_CERT)" VITE_TLS_KEY="../$(DEV_KEY)" node --run dev
