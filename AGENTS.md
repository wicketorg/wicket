# AGENTS.md

Wicket is a self-hosted, decentralized 1-on-1 chat application with passkey login, out-of-band contact linking, hybrid post-quantum peer authentication, and an installable React 19 PWA embedded in a single Go binary.

## Architecture and tooling

- Backend: Go 1.27 (`github.com/wicketorg/wicket`), Connect/gRPC (`connectrpc.com/connect`), pure-Go SQLite (`modernc.org/sqlite`, zero CGO).
- Frontend: React 19, strict TypeScript, Vite, Biome, and Vitest in `web/`. Built assets live in `web/dist/` and are embedded into the Go binary via `web/embed.go`.
- Website: Astro (static output), strict TypeScript, and Biome in `site/` for `https://wicket.chat`. Built output lives in `site/dist/`.
- Contracts: Protobuf schemas live in `proto/wicket/v1/`. Generated Go code lives in `gen/wicket/v1/` and generated TypeScript code lives in `web/src/gen/wicket/v1/`. Never edit generated files by hand.

## Makefile workflow

Run all common tasks through `Makefile`:

- `make gen` - runs `buf generate` (and `sqlc generate` when `sqlc.yaml` exists).
- `make lint` - runs `buf lint`, `golangci-lint run ./...`, and frontend Biome + TypeScript checks (`cd web && node --run lint`).
- `make test` - runs Go unit/integration tests (`go test -race -shuffle=on ./...`) and frontend Vitest tests (`cd web && node --run test`).
- `make test-e2e` - runs Go-level E2E tests (`-tags=e2e`).
- `make build` - builds the frontend SPA and compiles `bin/wicket` with `CGO_ENABLED=0`.
- `make site-lint` - runs website Biome and Astro type checks (`cd site && node --run lint`).
- `make site-build` - builds the static website into `site/dist/` (`cd site && node --run build`).
- `make site-dev` - runs the local Astro dev server (`cd site && node --run dev`).
- `make dev-backend` - runs the Go backend for local development (defaults `WICKET_PUBLIC_URL=https://localhost:5173`).
- `make dev-frontend` - runs the HTTPS Vite dev server using `mkcert` certificates.

## Repository rules

- Strict linting: keep `golangci-lint` (v2, configured in `.golangci.yml`), `buf lint`, and Biome (`web/biome.json` and `site/biome.json`) passing with zero warnings.
- Deterministic tests: never use bare `time.Sleep` or real timers to wait for async work in tests (`forbidigo` enforces this in Go). In Go unit tests of retries, backoff, rate limits, or worker loops, use `testing/synctest` (Go 1.27 stdlib). In multi-node integration and E2E tests, wait on explicit preconditions or drained outboxes on every node involved in the next step. In frontend tests, inject `wait`/clock functions (as in `web/src/lib/events.ts`) or use `vi.useFakeTimers()`, keep one owner per state/route transition, and stress-test modified test files (`go test -race -shuffle=on -count=10` or repeated parallel Vitest runs) before committing.
- No-CGO SQLite: always use pure-Go `modernc.org/sqlite` with WAL mode, `busy_timeout=5000`, `foreign_keys=ON`, a single-writer pool (`BEGIN IMMEDIATE`), and a multi-reader pool (`query_only=ON`). Keep `CGO_ENABLED=0` builds working.
- Codegen: after changing any `.proto` file or SQL query, run `make gen` and commit the regenerated output in the same change.
- npm security: keep `min-release-age=7` and `ignore-scripts=true` in `web/.npmrc` and `site/.npmrc`. Do not bypass these settings when adding packages.
- Commit-per-step workflow: deliver each delta-plan step as one commit on the feature branch. Run `make gen && make lint && make test` (plus `make build` / `make test-e2e` as required by the step) before committing.
- Releases: follow [CONTRIBUTING.md](CONTRIBUTING.md) for versioning, updating `CHANGELOG.md`, cutting `v*` tags on `main`, verifying attestations, and rollback policy.
- Documentation: structure user documentation in `docs/` per [Diataxis](https://diataxis.fr/). Put each document in exactly one of `docs/tutorials/`, `docs/how-to/`, `docs/reference/`, or `docs/explanation/`, and do not mix types in one document. Keep `README.md` short and link to `docs/README.md`, which indexes all documents. Update the affected documents in the same change as the code. `docs/deltas/` holds delta plans and is not part of Diataxis.
