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

- Strict linting: keep `golangci-lint` (v2, configured in `.golangci.yml`), `buf lint`, `cargo clippy -- -D warnings`, and Biome (`web/biome.json` and `site/biome.json`) passing with zero warnings. Pin every compiler and linter to an exact version behind a zero-warning CI gate: runtimes and CLI tools in `mise.toml`, Go tools as `tool` directives in `go.mod`, Rust in `crypto-core/rust-toolchain.toml`, and npm tools (Biome, TypeScript) in `web/package-lock.json` and `site/package-lock.json`.
- Deterministic tests:
  - Never use bare `time.Sleep` or short hardcoded wall-clock deadlines (`2s`-`5s`) to wait for async work (`forbidigo` enforces `time.Sleep` in Go). Bound any wait helper by `t.Context().Done()`.
  - Wait on the exact post-condition you assert, never an earlier proxy: do not wait for an RPC mock call, `Broker.SubscriberCount()`, `keyCache.save()`, or one `useEffect` and then synchronously assert state produced by a later step (`onSuccess`, `StreamReady`, `setStatus("unlocked")`, or a sibling `useEffect`).
  - In Go tests, prefer synchronous draining (`DrainDue(ctx)`) or `testing/synctest` over real background retry loops, and drain all involved nodes' outboxes before asserting.
  - When a Go async component or background worker must run in tests, expose a strongly typed, infallible synchronous `Observer` interface with producer-prefixed methods (defaulting to a no-op observer, composable via a `FanoutObserver`, as in `internal/controloutbox/observer.go`). Tests can attach an observer to synchronize directly on exact internal state transitions instead of polling SQLite, racing retry tickers, or abusing the external SSE broker.
  - In frontend tests, start harnesses pre-unlocked (`createUnlockedTestE2EE`) unless testing boot or unlock itself; when testing unlock, assert a positive post-unlock signal before asserting that `UnlockBanner` is absent. When using `vi.useFakeTimers()` alongside real async work (WASM/WebCrypto/`findBy*`), scope it to `{ toFake: ["setInterval", "clearInterval"] }`.
  - In frontend tests, inject `wait`/clock functions (as in `web/src/lib/events.ts`) instead of relying on real timers, and keep one owner per state/route transition.
  - Use seeded PRNGs (`makeSeededRng`, `FC_SEED`, `mrand.NewPCG`) in unit tests instead of OS randomness when asserting inequalities or specific error messages, and tamper at the layer under test (flip raw checksum bytes rather than encoded Base32/Base64 characters).
  - Stress-test modified test files (`go test -race -shuffle=on -count=10` or repeated parallel Vitest runs) before committing.
- No-CGO SQLite: always use pure-Go `modernc.org/sqlite` with WAL mode, `busy_timeout=5000`, `foreign_keys=ON`, a single-writer pool (`BEGIN IMMEDIATE`), and a multi-reader pool (`query_only=ON`). Keep `CGO_ENABLED=0` builds working.
- Codegen: after changing any `.proto` file or SQL query, run `make gen` and commit the regenerated output in the same change.
- npm security: keep `min-release-age=7` and `ignore-scripts=true` in `web/.npmrc` and `site/.npmrc`. Do not bypass these settings when adding packages.
- Commit-per-step workflow: deliver each delta-plan step as one commit on the feature branch. Run `make gen && make lint && make test` (plus `make build` / `make test-e2e` as required by the step) before committing.
- Pull requests: follow [.github/pull_request_template.md](.github/pull_request_template.md) for pull request descriptions.
- Releases: follow [CONTRIBUTING.md](CONTRIBUTING.md) for versioning, updating `CHANGELOG.md`, cutting `v*` tags on `main`, verifying attestations, and rollback policy.
- Documentation: structure user documentation in `docs/` per [Diataxis](https://diataxis.fr/). Put each document in exactly one of `docs/tutorials/`, `docs/how-to/`, `docs/reference/`, or `docs/explanation/`, and do not mix types in one document. Keep `README.md` short and link to `docs/README.md`, which indexes all documents. Update the affected documents in the same change as the code. `docs/deltas/` holds delta plans and is not part of Diataxis.
