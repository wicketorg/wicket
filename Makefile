.PHONY: gen lint test test-e2e build dev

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

dev:
	@trap 'trap - INT TERM EXIT; kill 0' INT TERM EXIT; \
	go run ./cmd/wicket & \
	(cd web && node --run dev) & \
	wait
