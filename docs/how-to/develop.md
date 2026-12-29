---
title: Develop Wicket
description: Set up a local development environment, run checks, and test chat between local servers.
order: 5
---

## Set up

1. Install Go 1.27 or later and Node.js 26 or later, or run `mise install`.
2. Install Rust (`rustup`), add the `wasm32-unknown-unknown` target, and install `wasm-pack` and `wasm-bindgen-cli` 0.2.130 (for example, `cargo install wasm-bindgen-cli --version 0.2.130 --locked`, used by `make wasm`). See `scripts/install-wasm-tools.sh` for the pinned versions used in CI (note: the script downloads Linux `musl` binaries and works on Linux only).
3. Install [mkcert](https://github.com/FiloSottile/mkcert) and run `mkcert -install` one time.
4. Optional, for local formal verification:
   - ProVerif 2.05 via `opam` (for `make proverif`).
   - `cargo-hax` and `hax-engine` from `pereq-dev/hax` commit `9eb0656b8b` (for `make hax`).

Go tools (`buf`, `golangci-lint`, `sqlc`, and protobuf plugins) come from the `tool` directives in `go.mod`. You do not install them.

## Common tasks

```sh
make gen           # Generate code from .proto files and SQL queries
make wasm          # Build crypto-core WebAssembly module into web/src/lib/e2ee/wasm/
make lint          # Build WASM, then run cargo clippy, buf lint, golangci-lint, Biome, and tsc
make test          # Build WASM, then run Rust, Go, and frontend unit tests
make test-e2e      # Build WASM and the PWA, then run the Go E2E suite (-race -timeout 5m)
make build         # Build WASM, the PWA, and bin/wicket
make site-lint     # Run website Biome and Astro type checks
make site-build    # Build the static website in site/dist/
make site-dev      # Run the local Astro website dev server
```

Website dependencies live in `site/` and use `site/.npmrc` (`min-release-age=7` and `ignore-scripts=true`), matching `web/.npmrc`.

## Run with hot reload

Run each command in a different terminal:

```sh
make dev-backend   # Go backend, WICKET_PUBLIC_URL defaults to https://localhost:5173
make dev-frontend  # HTTPS Vite dev server at https://localhost:5173
```

`make dev-backend` sets a fixed local development `WICKET_KEY_ENCRYPTION_KEY` automatically if neither `WICKET_KEY_ENCRYPTION_KEY` nor `WICKET_KEY_ENCRYPTION_KEY_FILE` is already set. Do not use this default key for production.

## Test chat between servers

Start isolated servers, each in its own terminal:

```sh
make dev-instance NAME=alice
make dev-instance NAME=bob
make dev-instance NAME=carol PORT=8449
```

- Each server runs at `https://<name>.wicket.localhost:<port>`.
- Ports start at 8441 if you do not set `PORT`. A server uses the same port again when it restarts.
- Data, the port, and an auto-generated mode-`0600` KEK (`kek.key`) go in `data/dev/<name>/`. `scripts/dev-instance.sh` generates `kek.key` via `wicket keygen` on first start and passes it through `WICKET_KEY_ENCRYPTION_KEY_FILE`.
- Each server has its own origin, so cookies and passkeys stay separate in one browser.

For a step-by-step example, see [Your first chat](../tutorials/first-chat.md).

To test the Vite server with `dev-instance` peers, run `make dev-frontend` with:

```sh
WICKET_PUBLIC_URL=https://dev.wicket.localhost:5173 make dev-backend
```

## Run E2EE and formal verification checks

- Go and TypeScript E2EE tests (known-answer tests, differential tests, property tests, and stateful model-based property tests) run as part of `make test`.
- Full-stack E2EE and untrusted-server assertions run as part of `make test-e2e`.
- To run the ProVerif symbolic and `hax`-extracted protocol models locally (requires ProVerif 2.05 installed; runs automatically in CI):

  ```sh
  make proverif
  ```

  To regenerate `formal/proverif/generated/*.pvl` after changing `crypto-core/crates/proto/` (requires `cargo-hax` and `hax-engine` from `pereq-dev/hax` commit `9eb0656b8b`):

  ```sh
  make hax
  ```

For expected results and CI details, see [Continuous integration](../reference/ci.md) and [Encryption protocol](../reference/encryption-protocol.md).

## Reset local data

```sh
make dev-reset NAME=bob   # Remove one server
make dev-reset            # Remove all servers
```

Both keep the certificates in `data/dev-certs/`.

`make dev-frontend` and `make dev-instance` use `mkcert` to create a wildcard certificate for `*.wicket.localhost` in `data/dev-certs/`.
