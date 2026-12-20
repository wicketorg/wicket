<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wicket-lockup-light.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/wicket-lockup-ink.svg">
    <img alt="Wicket" src="docs/assets/wicket-lockup-ink.svg" width="222">
  </picture>
</h1>

Wicket is a self-hosted, decentralized 1-on-1 chat application with passkey login, out-of-band contact linking, hybrid post-quantum peer authentication (`mldsa65-ed25519-v1`), and an installable React 19 PWA embedded in a single static Go binary.

There is no central directory or discovery mechanism. Participants exchange single-use invite links out of band to connect their personal servers.

## Local build and run

Requirements: Go 1.27+ and Node.js 26+ (or run `mise install` with `mise.toml`). Go dev tools (`buf`, `golangci-lint`, `sqlc`, and protobuf plugins) are managed via `go.mod` `tool` directives.

Build the frontend and static Go binary:

```sh
make build
```

Run behind a TLS reverse proxy (or with local `mkcert` certificates via `--tls-cert` and `--tls-key`):

```sh
./bin/wicket serve \
  --data-dir ./data \
  --listen :8080 \
  --public-url https://chat.example.com
```

Or serve directly with automatic Let's Encrypt ACME TLS on `:443` and `:80`:

```sh
./bin/wicket serve \
  --data-dir ./data \
  --domain chat.example.com
```

On first boot, Wicket prints a one-time setup token (or reads `WICKET_SETUP_TOKEN`). Open your instance URL in a browser to set your display name and register a passkey.

If you lose all passkeys, generate a one-time 15-minute recovery token:

```sh
./bin/wicket recover --data-dir ./data
```

### Development and tests

```sh
make dev-backend   # Run Go backend (defaults WICKET_PUBLIC_URL=https://localhost:5173)
make dev-frontend  # Run HTTPS Vite dev server (https://localhost:5173)
make lint          # Run buf lint, golangci-lint, Biome, and tsc
make test          # Run Go and frontend unit tests
make test-e2e      # Build the PWA and run the two-server Go E2E suite
```

`make dev-frontend` and `make dev-instance` use `mkcert` to generate a shared wildcard TLS certificate for `*.wicket.localhost` in `data/dev-certs/`. Run `mkcert -install` once if your browser does not yet trust the local `mkcert` CA.

### Local multi-instance chat testing

Run multiple isolated Wicket instances in separate terminals to test real invites, passkeys, and 1-on-1 chat in one browser window:

```sh
make dev-instance NAME=alice
make dev-instance NAME=bob
make dev-instance NAME=carol PORT=8449
```

Each instance runs over HTTPS at `https://<name>.wicket.localhost:<port>` using the shared wildcard `mkcert` certificate in `data/dev-certs/`, stores its database and assigned port in `data/dev/<name>/`, and reuses that port on restart (starting at `8441` when `PORT` is omitted). Because each instance uses its own `*.wicket.localhost` origin, session cookies and WebAuthn passkeys stay isolated across browser tabs.

Reset one instance or all local dev instances (preserving `data/dev-certs/`):

```sh
make dev-reset NAME=bob
make dev-reset
```

To pair a Vite HMR instance with `dev-instance` peers, run `make dev-frontend` alongside `WICKET_PUBLIC_URL=https://dev.wicket.localhost:5173 make dev-backend` (or the default `https://localhost:5173`). Both use the shared wildcard `mkcert` certificate.

## Docker

Set your public HTTPS URL and start Wicket with persistent state in the `wicket_data` volume:

```sh
WICKET_PUBLIC_URL=https://chat.example.com docker compose up -d --build
```

Check logs for the first-run setup token:

```sh
docker compose logs wicket
```

To generate a recovery token in a running container:

```sh
docker compose exec -u wicket wicket wicket recover --data-dir /data
```

## Fly.io

1. Create the app without deploying yet:

```sh
fly launch --no-deploy --copy-config
```

2. Create the persistent volume for `/data` and set your external HTTPS URL:

```sh
fly volumes create wicket_data --size 1 --region iad
fly secrets set WICKET_PUBLIC_URL=https://<your-app>.fly.dev
```

3. Deploy and read the first-run setup token from logs:

```sh
fly deploy
fly logs
```

To generate a recovery token on Fly.io:

```sh
fly ssh console -C "su-exec wicket /usr/local/bin/wicket recover --data-dir /data"
```

## Configuration

Every CLI flag can be set via a `WICKET_*` environment variable (flags override environment variables):

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--data-dir` | `WICKET_DATA_DIR` | `./data` | Directory for `wicket.db` and `certs/`. Wicket sets it to mode 0700 and `wicket.db` to 0600 |
| `--domain` | `WICKET_DOMAIN` | | Hostname for direct ACME TLS on `:443` and `:80` |
| `--listen` | `WICKET_LISTEN` | `:8080` | Listen address when `--domain` is unset |
| `--public-url` | `WICKET_PUBLIC_URL` | | External HTTPS origin (required when `--domain` is unset) |
| `--tls-cert` | `WICKET_TLS_CERT` | | Path to TLS certificate PEM |
| `--tls-key` | `WICKET_TLS_KEY` | | Path to TLS private key PEM |
| `--client-ip-header` | `WICKET_CLIENT_IP_HEADER` | | Request header that holds the client IP for rate limits. The header must hold exactly one IP (for example `Fly-Client-IP`, `X-Real-IP`, or `CF-Connecting-IP`; `fly.toml` sets `Fly-Client-IP`). Do not use `X-Forwarded-For`. Set it only when your proxy always overwrites this header; otherwise clients can set their own IP. Empty means use the connection address |
| `--allow-private-peers` | `WICKET_ALLOW_PRIVATE_PEERS` | `false` | Allow loopback and private network HTTPS peers |
| | `WICKET_SETUP_TOKEN` | | Optional one-time first-run setup token (ignored once initialized). At least 32 characters. Expires 24 h after first start; set a new value to replace an expired token |
| | `WICKET_RECOVERY_TOKEN` | | Optional one-time recovery token (ignored once consumed). At least 32 characters. Expires 24 h after first start; set a new value to replace an expired token |
