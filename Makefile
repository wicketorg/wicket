.PHONY: gen lint test test-e2e build dev

gen:
	buf generate
	@if [ -f sqlc.yaml ]; then go tool sqlc generate; fi

lint:
	buf lint
	golangci-lint run ./...
	cd web && node --run lint

test:
	go test ./...
	cd web && node --run test

test-e2e:
	@if [ -d e2e ]; then go test -tags=e2e ./e2e/...; else echo "No e2e tests yet."; fi

build:
	cd web && node --run build
	CGO_ENABLED=0 go build -o bin/wicket ./cmd/wicket

dev:
	@trap 'trap - INT TERM EXIT; kill 0' INT TERM EXIT; \
	go run ./cmd/wicket & \
	(cd web && node --run dev) & \
	wait
