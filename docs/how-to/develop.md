---
title: Develop Wicket
description: Set up a local development environment, run checks, and test chat between local servers.
order: 5
---

## Set up

1. Install Go 1.27 or later and Node.js 26 or later, or run `mise install`.
2. Install [mkcert](https://github.com/FiloSottile/mkcert) and run `mkcert -install` one time.

Go tools (`buf`, `golangci-lint`, `sqlc`, and protobuf plugins) come from the `tool` directives in `go.mod`. You do not install them.

## Common tasks

```sh
make gen           # Generate code from .proto files and SQL queries
make lint          # Run buf lint, golangci-lint, Biome, and tsc
make test          # Run Go and frontend unit tests
make test-e2e      # Build the PWA and run the two-server Go E2E suite
make build         # Build the PWA and bin/wicket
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

## Test chat between servers

Start isolated servers, each in its own terminal:

```sh
make dev-instance NAME=alice
make dev-instance NAME=bob
make dev-instance NAME=carol PORT=8449
```

- Each server runs at `https://<name>.wicket.localhost:<port>`.
- Ports start at 8441 if you do not set `PORT`. A server uses the same port again when it restarts.
- Data and the port go in `data/dev/<name>/`.
- Each server has its own origin, so cookies and passkeys stay separate in one browser.

For a step-by-step example, see [Your first chat](../tutorials/first-chat.md).

To test the Vite server with `dev-instance` peers, run `make dev-frontend` with:

```sh
WICKET_PUBLIC_URL=https://dev.wicket.localhost:5173 make dev-backend
```

## Reset local data

```sh
make dev-reset NAME=bob   # Remove one server
make dev-reset            # Remove all servers
```

Both keep the certificates in `data/dev-certs/`.

`make dev-frontend` and `make dev-instance` use `mkcert` to create a wildcard certificate for `*.wicket.localhost` in `data/dev-certs/`.
