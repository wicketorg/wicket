---
status: active
---
# Local multi-instance chat testing

## Goal
Enable developers to run an arbitrary number (2, 3, 4+) of full, isolated local Wicket instances simultaneously to test real 1-on-1 chat, invites, passkeys, and offline message delivery locally.

Out of scope: mock or bot peers, dev-only auth bypasses, Docker Compose multi-instance orchestration, Windows-specific shell support.

## Users

### Jobs to be done
- Developer: spin up 2, 3, 4+ full local Wicket instances in separate terminals without port, cookie, or passkey collisions.
- Developer: link local instances via real invites and exchange live messages in one browser window.
- Developer: stop and restart one instance while keeping its port and state stable to test offline queuing and outbox retries.
- Developer: wipe one or all local dev instances cleanly without regenerating TLS certificates.
- Developer: optionally run one instance with Vite HMR while chatting with other local instances.

### User stories
1. As a developer, I want to start named local instances with a single command, so that I can run 2, 3, 4+ peers in separate terminals without manual port bookkeeping.
2. As a developer, I want each local instance on its own `*.localhost` origin, so that browser session cookies and WebAuthn passkeys do not collide across tabs in one browser window.
3. As a developer, I want local instances to connect to each other over HTTPS using `*.localhost` URLs, so that real invites and live messaging work on macOS and Linux without OS DNS configuration.
4. As a developer, I want restarting a named instance to reuse its port and SQLite state, so that stored peer URLs, passkey login, and offline message delivery continue working.
5. As a developer, I want to reset a single named instance or all dev instances in one command, so that I can start fresh without deleting my shared `mkcert` certificates.
6. As a developer, I want Vite HMR (`dev-frontend` + `dev-backend`) to share the wildcard certificate, so that I can develop frontend changes live against other local peer instances.

### Experience
Start instances in separate terminals:
```sh
make dev-instance NAME=alice
make dev-instance NAME=bob
make dev-instance NAME=carol PORT=8449
```

Expected startup output includes the instance URL and (on first run) the setup token:
```text
Instance: alice
URL:      https://alice.wicket.localhost:8441
...
First-run setup token: <token>
```

Reset one instance or all instances (preserving `data/dev-certs/`):
```sh
make dev-reset NAME=bob
make dev-reset
```

## Decisions

### Interfaces
RFC 6761 `*.localhost` loopback resolution in peer dialing (gated by `AllowPrivatePeers`):
```go
// isLocalhostName reports whether host is "localhost" or a subdomain of
// ".localhost" (case-insensitive, ignoring a single trailing dot).
func isLocalhostName(host string) bool

// Inside newSSRFDialContext (checked before lookupIP):
// When host is not an IP literal and isLocalhostName(host) is true:
// - if allowPrivatePeers is true: resolve directly to loopback in order
//   127.0.0.1, ::1 without OS DNS lookup, then run ValidateAddr as usual.
// - if allowPrivatePeers is false: return ErrBlockedAddress without OS DNS lookup.
```

Local multi-instance Makefile targets and shared wildcard TLS cert:
```makefile
DEV_CERT_DIR := data/dev-certs
DEV_CERT     := $(DEV_CERT_DIR)/wildcard-wicket-localhost.pem
DEV_KEY      := $(DEV_CERT_DIR)/wildcard-wicket-localhost-key.pem

dev-certs:         # Ensures mkcert cert for "localhost *.wicket.localhost 127.0.0.1 ::1"
dev-instance:      # make dev-instance NAME=<name> [PORT=<port>] (binds 127.0.0.1:<port>)
dev-reset:         # make dev-reset [NAME=<name>]
dev-frontend:      # Uses $(DEV_CERT) and $(DEV_KEY)
```

Validation rules:
- `NAME` is required for `dev-instance` and validated in both `dev-instance` and `dev-reset` as a single lowercase DNS label (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`), preventing path traversal in `data/dev/` and ensuring wildcard `*.wicket.localhost` TLS SAN matching.
- `PORT`, when provided, must be an integer in `1..65535` and updates `data/dev/<name>/port`. When omitted, an existing `data/dev/<name>/port` is reused as-is (failing on bind if that instance is already running); otherwise the next free port starting at `8441` (not in `data/dev/*/port` and not bound on `127.0.0.1`) is allocated and saved.

- Rejected: separate local test peer or mock bot, because developers need to run an arbitrary number of full Wicket instances exercising real passkeys, invites, and peer RPCs.
- Rejected: single combined multi-instance cluster launcher, because separate terminals per instance give independent logs, clean stop/restart of individual peers for offline testing, and ad-hoc addition of a 3rd or 4th instance.
- Rejected: requiring `PORT=` on every invocation, because auto-assigning and persisting a port per instance name avoids manual port bookkeeping while keeping WebAuthn origins and peer `base_url` values stable across restarts.

### Data model
No database schema changes or migrations. Each named instance uses an isolated local directory under the gitignored `data/` tree:
- `data/dev/<name>/wicket.db` - standard Wicket SQLite database owned by that instance.
- `data/dev/<name>/port` - single-line text file storing the instance's assigned TCP port (allocated sequentially starting at `8441`, skipping ports in use or already claimed by other `data/dev/*/port` files, or recording an explicit `PORT=<port>` override).
- `data/dev-certs/wildcard-wicket-localhost.pem` and `wildcard-wicket-localhost-key.pem` - shared `mkcert` certificate and key for `localhost`, `*.wicket.localhost`, `127.0.0.1`, and `::1` (two labels after `*.` are required because Chromium rejects single-label wildcards like `*.localhost`).

`make dev-reset NAME=<name>` removes `data/dev/<name>/`. `make dev-reset` removes `data/dev/` while preserving `data/dev-certs/`.

### Data flow
1. Browser opens `https://<name>.wicket.localhost:<port>`. The browser resolves `*.wicket.localhost` to loopback per RFC 6761 and trusts the shared `mkcert` wildcard certificate.
2. Each `dev-instance` runs `wicket serve` directly over HTTPS on `127.0.0.1:<port>` with the embedded SPA (`web/dist`), `--allow-private-peers` enabled, `RPID=<name>.wicket.localhost`, and a host-only session cookie isolated to `<name>.wicket.localhost`.
3. When Alice redeems Bob's invite or sends a message to `https://bob.wicket.localhost:<port>`, the peer client recognizes `*.localhost`, resolves it directly to loopback (`127.0.0.1`, then `::1`) without OS DNS (since `AllowPrivatePeers` is true), validates loopback against the SSRF policy, verifies TLS against system roots (`mkcert` CA), and performs standard signed peer RPCs.
4. Stopping an instance leaves its `data/dev/<name>/` directory intact; outbound messages from other peers queue in their outbox and retry normally until the stopped instance restarts on its persisted port.

### Technology
- Go stdlib (`net/netip` and `strings`) for RFC 6761 `*.localhost` handling in peer dialing.
- Existing `wicket` server (`go run ./cmd/wicket`) serving embedded frontend assets directly over TLS.
- `Makefile` and POSIX shell (macOS and Linux).
- `mkcert` for locally trusted wildcard `*.localhost` TLS certificates.

### Performance
Not relevant: local-only developer testing workflow for manual 1-on-1 chat, with no production scale or latency targets.

### Delivery
- Deploy order: Not relevant: single binary and local developer tooling, with no multi-service rollout coordination.
- Flag: Not relevant: dev targets are developer-only, and RFC 6761 `*.localhost` loopback resolution is gated behind the existing `--allow-private-peers` / `WICKET_ALLOW_PRIVATE_PEERS` flag (default false).
- Rollback: standard `git revert` (no schema migrations or wire-protocol changes).
- Repo rules: `AGENTS.md` (per the commit-per-step workflow, each `(MR)` step below is delivered as one commit on the feature branch rather than a separate merge request).

## Steps
- [x] 1. Resolve `*.localhost` peers to loopback when `--allow-private-peers` is enabled (MR)
  - Done when: peer dialing resolves `localhost` and `*.localhost` (case-insensitive, with or without a trailing dot) directly to `127.0.0.1`, `::1` before `lookupIP` when `AllowPrivatePeers` is true, rejects them with `ErrBlockedAddress` when `AllowPrivatePeers` is false, and unit tests cover all cases (story 3).
  - Checks: `make gen && make lint && make test`
- [x] 2. Add multi-instance local dev targets, wildcard `*.localhost` certs, and docs (MR)
  - Needs: 1
  - Done when: `make dev-instance NAME=<name> [PORT=<port>]` validates `NAME` and `PORT`, binds `127.0.0.1:<port>`, starts an isolated HTTPS Wicket server on `https://<name>.localhost:<port>` using the shared `mkcert` wildcard cert, auto-assigns and persists a stable port in `data/dev/<name>/port` (starting at `8441`, avoiding ports in use on `127.0.0.1` or claimed by other instances), builds the SPA when `web/dist/index.html` is missing, persists state in `data/dev/<name>/`, and prints the instance URL and first-run setup token; `make dev-reset [NAME=<name>]` validates `NAME` and wipes one or all dev instances while keeping certs; `make dev-frontend` uses the shared wildcard cert so a Vite HMR instance (`https://localhost:5173` or `https://<name>.localhost:5173` via `WICKET_PUBLIC_URL`) can talk to `dev-instance` peers; `README.md` documents the workflow (stories 1, 2, 4, 5, 6).
  - Checks: `make gen && make lint && make test && make build`
  - Note: Switched wildcard cert and instance URLs from `*.localhost` to `*.wicket.localhost` after Step 3 smoke testing hit Chromium's rejection of single-label wildcard SANs (`*.localhost`).
- [ ] 3. Smoke-test 3 local instances in a browser (manual)
  - Needs: 2
  - Done when: 3 simultaneous instances (`alice`, `bob`, `carol`) run in tabs of one browser window without cookie or passkey collisions, contacts link via invites and exchange live messages, and stopping and restarting `bob` preserves its port, passkey login, and delivers queued offline messages (stories 1-5).
- [ ] 4. Remove delta plan (MR)
  - Needs: 1, 2, 3
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make lint && make test`
