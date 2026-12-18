---
status: active
---
# Wicket v0.1

## Goal

Ship Wicket v0.1 (Apache 2.0): a self-hosted, decentralized 1-on-1 chat application with passkey login, out-of-band contact linking, hybrid post-quantum peer authentication, and an installable mobile-first PWA. Breaking changes are allowed until v1.0.

Out of scope: group chats, media or file attachments, reactions, read receipts, typing indicators, message search/edit/delete, end-to-end encryption beyond transport TLS, in-app QR camera scanning, Web Push (VAPID) background notifications, and CI/CD pipelines (GitHub/Forgejo Actions). Design remains extensible for these.

## Users

### Jobs to be done
- Server owner (chat participant): Run a personal Wicket instance, sign in with a passkey, invite contacts out of band, and chat 1-on-1 from a mobile-first home-screen PWA.
- Remote peer: Connect to another Wicket server via an out-of-band invite link or code and exchange 1-on-1 messages reliably.

### User stories
1. As a server owner, I want to initialize my server with a one-time bootstrap token, set my display name, and register a passkey, so that only I can access my instance without passwords.
2. As a server owner, I want to recover access using a CLI or environment recovery token if I lose all passkeys, so that I am not permanently locked out of my instance.
3. As a server owner, I want to update my display name and add, list, or delete passkeys, so that I can use multiple devices and keep my profile current.
4. As a server owner, I want to create single-use, 24-hour invite links (with an optional label), share or copy them, view pending invites, and revoke unused ones, so that I control who connects to my server.
5. As a remote peer, I want to open an invite link in any browser to copy the code, or paste the full link or raw code into my own Wicket app, so that I can link with a contact without central discovery.
6. As a server owner, I want redeemed contacts to appear live in my open app, open straight into a chat for the joiner, show clear plain-English errors on failure, and let me remove a contact, so that managing contacts feels immediate and predictable.
7. As a server owner, I want to send and receive 1-on-1 text messages with delivery status (`pending`, `sent`, `failed`), manual retry on failures, and live updates while the app is open, so that I can chat reliably even when a peer is briefly offline.
8. As a server owner, I want to install Wicket to my phone home screen as a PWA and deploy my instance as a single binary, container, or one-click PaaS app with all state in one data directory, so that hosting and daily use stay simple.

### Experience
- First-run setup: Server prints a one-time bootstrap token on boot (or reads `WICKET_SETUP_TOKEN`). The owner submits the token, sets a display name, registers a passkey, and gets a persistent `HttpOnly`/`Secure` session cookie. Recovery uses a CLI/env recovery token through the same setup flow if all passkeys are lost, invalidating prior sessions once the new passkey is registered.
- Contact linking: Alice taps "Invite" (optional label) to generate `https://alice.example.com/invite#<token>:<fingerprint>` (single-use, 24h expiry), then shares via Web Share or copies it. Pending invites appear in a list with Revoke. Opening the link directly loads a lightweight static copy-code page on Alice's server. Bob pastes the full URL or raw code into "Add Contact", sees "Connecting to ...", and opens directly into the chat on success while the contact appears live on Alice's open app. Invalid, expired, revoked, or unreachable invites show plain-English error messages.
- Chat UI: Mobile-first installable PWA with a conversation list and 1-on-1 threads. Outgoing messages show `pending`, `sent`, or `failed` (with a manual Retry button). Incoming messages and contact updates arrive live while the app is open.

## Decisions

### Interfaces

Connect/gRPC over Protobuf (`wicket.v1`), generated for Go and TypeScript with `buf`. Three services separate auth boundaries, alongside plain HTTP routes `GET /invite` (static copy-friendly landing page) and `/` (embedded React SPA).

```protobuf
service AuthService {
  rpc GetAuthStatus(GetAuthStatusRequest) returns (GetAuthStatusResponse);
  rpc BeginSetup(BeginSetupRequest) returns (BeginSetupResponse);
  rpc FinishSetup(FinishSetupRequest) returns (FinishSetupResponse);
  rpc BeginLogin(BeginLoginRequest) returns (BeginLoginResponse);
  rpc FinishLogin(FinishLoginRequest) returns (FinishLoginResponse);
  rpc Logout(LogoutRequest) returns (LogoutResponse);
}

service ClientService { // guarded by owner session cookie interceptor
  rpc GetProfile(GetProfileRequest) returns (GetProfileResponse);
  rpc UpdateDisplayName(UpdateDisplayNameRequest) returns (UpdateDisplayNameResponse);
  rpc ListPasskeys(ListPasskeysRequest) returns (ListPasskeysResponse);
  rpc BeginAddPasskey(BeginAddPasskeyRequest) returns (BeginAddPasskeyResponse);
  rpc FinishAddPasskey(FinishAddPasskeyRequest) returns (FinishAddPasskeyResponse);
  rpc DeletePasskey(DeletePasskeyRequest) returns (DeletePasskeyResponse);
  rpc CreateInvite(CreateInviteRequest) returns (CreateInviteResponse);
  rpc ListInvites(ListInvitesRequest) returns (ListInvitesResponse);
  rpc RevokeInvite(RevokeInviteRequest) returns (RevokeInviteResponse);
  rpc RedeemInvite(RedeemInviteRequest) returns (RedeemInviteResponse);
  rpc ListContacts(ListContactsRequest) returns (ListContactsResponse);
  rpc RemoveContact(RemoveContactRequest) returns (RemoveContactResponse);
  rpc ListConversations(ListConversationsRequest) returns (ListConversationsResponse);
  rpc ListMessages(ListMessagesRequest) returns (ListMessagesResponse);
  rpc SendMessage(SendMessageRequest) returns (SendMessageResponse);
  rpc RetryMessage(RetryMessageRequest) returns (RetryMessageResponse);
  rpc SubscribeEvents(SubscribeEventsRequest) returns (stream SubscribeEventsResponse); // after_event_id cursor
}

service PeerService { // server-to-server, authenticated via SignedEnvelope
  rpc AcceptInvite(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverMessage(SignedEnvelope) returns (SignedEnvelope);
}

message SignedEnvelope {
  string suite_id = 1;       // e.g. "mldsa65-ed25519-v1"
  string key_id = 2;
  int64 timestamp_unix = 3;  // checked against ~5 min replay window
  bytes payload = 4;         // serialized inner request or response
  bytes signature = 5;       // opaque suite signature bytes
}
```

- `BeginSetup` / `FinishSetup` accept either the first-run bootstrap token or a one-time recovery token (`wicket recover --data-dir <dir>` writes a hashed 15-minute token to SQLite and prints plaintext; `WICKET_RECOVERY_TOKEN` loads a one-time token on startup). `WICKET_SETUP_TOKEN` is ignored once initialized, and an already-consumed `WICKET_RECOVERY_TOKEN` is ignored across restarts. Completing recovery keeps `display_name`, deletes old passkeys and sessions, registers the new passkey, and consumes the token. `DeletePasskey` refuses deleting the last remaining passkey.
- `GetAuthStatus` reports `needs_setup`, `recovery_available`, and `authenticated` so the UI routes cleanly between setup, recovery, login, and the app.
- WebAuthn ceremony RPCs (`BeginSetup`/`FinishSetup`, `BeginLogin`/`FinishLogin`, `BeginAddPasskey`/`FinishAddPasskey`) carry WebAuthn creation/request options and credential responses as opaque JSON `bytes` or `string` fields so `go-webauthn/webauthn` and `@simplewebauthn/browser` interoperate directly without mirrored Protobuf structs.
- `ListMessages` paginates newest-first with a `before_id` cursor; `ListConversations` orders by latest message timestamp descending.
- `SubscribeEventsResponse` carries a monotonic event cursor and four event variants (`after_event_id == 0` starts at the current tail without replaying history; a pruned cursor returns `FailedPrecondition` so the client refetches):

```protobuf
message SubscribeEventsResponse {
  int64 event_id = 1;
  oneof event {
    MessageCreated message_created = 2;
    MessageStatusChanged message_status_changed = 3;
    ContactAdded contact_added = 4;
    ContactRemoved contact_removed = 5;
  }
}
```

- Invite format: canonical shareable link is `https://<host[:port]>/invite#<token>:<fingerprint>` (unpadded base64url token and SHA-256 key fingerprint). The parser trims whitespace and accepts either the full HTTPS URL or the raw code `<host[:port]>#<token>:<fingerprint>` (assuming `https://`).
- `AcceptInvite` exchanges peer identity, full hybrid public key, and `supported_suites`; `RedeemInvite` and `AcceptInvite` eagerly create the DM conversation and return `conversation_id`.
- `DeliverMessage` carries a UUIDv7 message ID, `content_type`, `body`, and timestamp.
- `SignedEnvelope` signs a domain-separated canonical byte sequence covering `(connect_procedure_path, direction_req_or_resp, suite_id, key_id, timestamp_unix, payload)`. `key_id` is unpadded base64url `SHA-256(canonical_pubkey)` (same value as invite `<fingerprint>`), with `mldsa65-ed25519-v1` canonical public key layout `uint32be(len(mldsa65_pub)) || mldsa65_pub || ed25519_pub`. `DeliverMessage` resolves the sender's pinned key via indexed `key_id` in `peer_keys` before parsing `payload`; `AcceptInvite` parses `payload` to extract the sender key, checks `key_id == SHA-256(key)`, then verifies the signature.
- Cryptographic agility uses a Go `Suite` interface and registry, with opaque `{suite_id, key_id, raw_bytes}` on the wire. v0.1 ships `mldsa65-ed25519-v1` (Go stdlib `crypto/mldsa` ML-DSA-65 + `crypto/ed25519` AND-combiner) with a ~5 minute timestamp replay window.

```go
type Suite interface {
	ID() string
	GenerateKey() (pub, priv []byte, err error)
	Sign(priv, message []byte) ([]byte, error)
	Verify(pub, message, sig []byte) error
}
```

- Rejected: Standalone Ed25519, because post-quantum and AI-assisted cryptanalysis timelines justify hybrid PQ signatures from v0.1.
- Rejected: Putting ~3.3 KB ML-DSA-65 signatures in HTTP headers, because reverse proxies enforce header size limits that drop large headers.
- Rejected: Password authentication for v0.1, because passkeys resist phishing and credential stuffing from day one.

### Data model

- SQLite via pure-Go `modernc.org/sqlite` (zero CGO) in WAL mode, with `busy_timeout=5000` and `foreign_keys=ON`.
- Separate pools: single-writer pool (`MaxOpenConns=1`, `BEGIN IMMEDIATE`) and multi-reader pool (`query_only=ON`).
- Embedded migrations via `github.com/pressly/goose/v3`, applied automatically on startup.
- Type-safe SQL codegen via `sqlc`, binding read queries to the reader pool and write queries/transactions to the writer pool.
- ID convention: `id INTEGER PRIMARY KEY` on all tables for internal joins; `public_id TEXT NOT NULL UNIQUE` (UUIDv7) on all publicly exposed entities (`passkeys`, `peers`, `invites`, `conversations`, `messages`). Internal-only tables (`server_identity`, `server_keys`, `peer_keys`, `sessions`, `auth_tokens`, `conversation_members`, `outbox`, `events`) omit `public_id`.
- Timestamps: `INTEGER` Unix milliseconds (`created_at`, `updated_at`, `expires_at`, `next_attempt_at`) across all tables for fast indexing and consistent comparisons.
- Core tables:
  - `server_identity`, `server_keys`: local server metadata and signing keys (indexed by `key_id`).
  - `passkeys`, `sessions`, `auth_tokens`: WebAuthn credentials, owner sessions (`token_hash`), and one-time bootstrap/recovery tokens (`kind`: `'setup'|'recovery'`, `token_hash`, `expires_at`, `used_at`). Short-lived WebAuthn ceremony challenges (5-min TTL) stay in memory.
  - `peers`, `peer_keys`: linked remote servers and their pinned hybrid public keys (indexed by `key_id`). Deleting a peer cascades to `peer_keys`, `conversation_members`, and `outbox`, and `RemoveContact` deletes the DM `conversations` row (cascading to its `messages`).
  - `invites`: single-use `token_hash` (plaintext shown once at creation; `ListInvites` returns label, expiry, and Revoke), optional labels, expiry, and consumed/revoked state.
  - `conversations` (`kind`: `'dm'` now, `'group'` later), `conversation_members`.
  - `messages` (`content_type`: `'text/plain'` now, delivery status; enforces `UNIQUE (public_id)` for owner-sent messages and `UNIQUE (sender_peer_id, public_id)` for received messages via partial indexes to avoid SQLite `NULL != NULL` semantics).
  - `outbox`: pending outbound peer deliveries with retry schedule.
  - `events`: append-only cursor log for live client updates, pruned periodically.

### Data flow

- Browser <-> Server: Connect/gRPC over HTTPS (with `h2c` support behind TLS-terminating proxies for streaming). Cookie-authenticated `ClientService` RPCs and `Logout` use `SameSite=Lax` plus Go stdlib `http.CrossOriginProtection` for CSRF protection. Unary RPCs handle commands and queries; `SubscribeEvents` server-stream pushes live updates via a small in-process `EventBroker` wake-up interface (backed by `events`) with auto-reconnect and `after_event_id` cursor catch-up.
- Server <-> Server: Push-on-message Connect/gRPC over HTTPS (`PeerService`), wrapped in `SignedEnvelope`, with a 128 KB inbound request body cap before envelope parsing/verification. Peer URLs always require `https://` (no insecure HTTP peer mode) with a 128 KB response body cap. Outbound dialing blocks loopback, private (RFC 1918 / ULA), and link-local/metadata IPs by default (SSRF protection, including redirects and IPv4-mapped IPv6); `--allow-private-peers` (`WICKET_ALLOW_PRIVATE_PEERS=true`) opts into loopback/private HTTPS peers for `mkcert` local dev and LAN/Tailscale setups, and Go tests inject custom test transports/CAs.
- Messaging: Sending a message atomically inserts into `messages` and `outbox` in one SQLite write transaction, emits `MessageCreated`, then triggers delivery. The receiver deduplicates by `(sender_peer_id, public_id)` and emits `MessageCreated`. Transient failures retry via the bounded outbox worker with exponential backoff and jitter up to 24 hours; permanent rejections (`Unauthenticated`, `PermissionDenied`, `InvalidArgument`) fail immediately without retrying. Status transitions (`sent`, `failed`) emit `MessageStatusChanged`.
- Invite handshake: Self-invites are rejected. Bob's server parses the invite URL or raw code and calls Alice's `AcceptInvite` with signed joiner info and the one-time token. Alice validates and consumes the token, upserts Bob in `peers` and `peer_keys` (allowing re-linking if previously removed), eagerly creates the DM conversation, emits `ContactAdded`, and returns signed host info plus her full hybrid public key. Bob verifies `SHA-256(host_pubkey) == invite_fingerprint` before upserting Alice and creating/returning the DM `conversation_id`.
- Contact removal: `RemoveContact` deletes the peer's `peer_keys` (so future deliveries from that peer are rejected), removes the local contact and DM conversation without notifying the remote peer, and emits `ContactRemoved`.

### Technology

- Backend: Go 1.27, Connect (`connectrpc.com/connect`), Go stdlib `crypto/mldsa` and `crypto/ed25519`, `go-webauthn/webauthn`, `modernc.org/sqlite`, `pressly/goose/v3`, `sqlc`, `buf`, `golangci-lint` v2 (strict `.golangci.yml`).
- Frontend: React 19, TypeScript (strict), Vite, `npm` (`.npmrc` with `min-release-age=7` and `ignore-scripts=true`), `@connectrpc/connect-web`, `@connectrpc/connect-query`, `@tanstack/react-query`, React Router, Tailwind CSS v4, `vite-plugin-pwa`, `@simplewebauthn/browser`, Vitest + React Testing Library, Biome.
- Packaging and runtime: Single static Go binary embedding the built SPA via `go:embed`, using Go stdlib `flag` plus an env helper (no `cobra`/`viper`). Subcommands: `wicket serve` (default) and `wicket recover --data-dir <dir>`. All persistent state lives in `--data-dir` / `WICKET_DATA_DIR` (default `./data`), holding `wicket.db` (plus `-wal`/`-shm`) and `certs/` (ACME cache). Flags (each mirrored by `WICKET_*`, flag overrides env): `--data-dir`, `--domain` (direct ACME TLS on `:443` + `:80`), `--listen` (default `:8080`), `--public-url` (required when `--domain` is unset), `--tls-cert`/`--tls-key` (for `mkcert` local HTTPS), and `--allow-private-peers` (default `false`). Bootstrap/recovery tokens (`WICKET_SETUP_TOKEN`, `WICKET_RECOVERY_TOKEN`) are env-only. Ships `Dockerfile`, `docker-compose.yml`, and `fly.toml`.
- Testing: Go unit/integration tests, Vitest + React Testing Library for UI, and deterministic Go-level two-server E2E tests (`make test-e2e`) using Connect clients, a virtual WebAuthn authenticator, and embedded SPA/PWA HTTP checks (Playwright deferred).
- Rejected: `cobra` + `viper` for CLI config, because 2 subcommands and 7 flags need no config file or heavy dependency tree.
- Rejected: `--allow-insecure-peers` (plain HTTP peer mode), because `mkcert` and `httptest.NewTLSServer` keep peer-to-peer traffic HTTPS-only everywhere.
- Repo tooling: `Makefile` (`gen`, `lint`, `test`, `test-e2e`, `build`, `dev`), `AGENTS.md`, and Apache 2.0 `LICENSE`.

### Performance

- Zero idle per-peer overhead: push-on-message only, with no background peer polling or persistent idle peer streams; hundreds of contacts only add SQLite rows.
- Bounded outbound HTTP/2 transport (`MaxIdleConns: 64`, `MaxIdleConnsPerHost: 2`, `IdleConnTimeout: 60s`), 10s per-delivery timeout, and at most 8 concurrent outbox workers.
- SQLite WAL single-writer/multi-reader pools, composite indexes on `(conversation_id, id DESC)` and `outbox(next_attempt_at)`, cursor pagination, periodic `events` pruning, and a 64 KB maximum message body cap.
- Target: under 50 MB idle RSS, fast cold start, comfortable on 256 MB RAM / shared vCPU hobbyist hardware.

### Delivery

- Deploy order: Not relevant: greenfield v0.1 with no live users or dependent services.
- Flag: Not relevant: greenfield v0.1; breaking changes are allowed until v1.0.
- Rollback: Not relevant: greenfield v0.1; standard `git revert` on `main`.
- Repo rules: No CI/Actions yet; run local linting (`golangci-lint` strict and Biome) and unit/E2E tests via `Makefile` before committing. Work happens on a feature branch where each `(MR)` step below is delivered as one separate commit; each step ticks its own checkbox in its commit on the feature branch, and prior steps ticked on the feature branch satisfy `Needs:`. Step 1 initializes `AGENTS.md` and `Makefile`.

## Steps

- [x] 1. Project scaffolding, tooling, and Protobuf/Connect contracts (MR)
  - Done when: Go module, Apache 2.0 `LICENSE`, `AGENTS.md`, `Makefile` (`gen`, `lint`, `test`, `test-e2e`, `build`, `dev`), strict `.golangci.yml`, `.npmrc` (`min-release-age=7`, `ignore-scripts=true`), minimal frontend workspace (`package.json`, TypeScript/Vite/Biome config, placeholder build output for `go:embed`), and `buf` Protobuf schemas for `AuthService`, `ClientService`, `PeerService`, and `SignedEnvelope` are in place; Go and TypeScript codegen succeeds cleanly.
  - Checks: `make gen && make lint && make test`

- [x] 2. SQLite store, embedded Goose migrations, and sqlc queries (MR)
  - Needs: 1
  - Done when: Pure-Go SQLite store runs in WAL mode (`busy_timeout=5000`, `foreign_keys=ON`) with single-writer (`BEGIN IMMEDIATE`) and multi-reader (`query_only=ON`) pools; embedded Goose migrations apply on startup for all core tables and indexes (including `auth_tokens` and indexed `key_id` on `peer_keys`); `EventBroker` interface (with no-op default), `sqlc` queries, and periodic `events` pruning pass unit tests covering concurrency and message idempotency.
  - Checks: `make gen && make lint && make test`

- [x] 3. Cryptographic agility package and signed peer envelopes (MR)
  - Needs: 1
  - Done when: `Suite` interface and registry ship `mldsa65-ed25519-v1` (ML-DSA-65 + Ed25519 AND-combiner with canonical public key layout); `SignedEnvelope` signs and verifies the domain-separated canonical sequence `(connect_procedure_path, direction, suite_id, key_id, timestamp_unix, payload)`, enforces the ~5 minute replay window, rejects tampered fields/cross-RPC replays/unknown suites, derives unpadded base64url `key_id` = `SHA-256(canonical_pubkey)`, and parses/formats invite links and raw codes; unit tests cover valid and failure paths.
  - Checks: `make lint && make test`

- [x] 4. Passkey authentication, bootstrap setup, and session middleware (MR)
  - Needs: 2
  - Done when: First-run bootstrap token (auto-generated on boot or `WICKET_SETUP_TOKEN`, ignored once initialized) and recovery token store/service logic (`WICKET_RECOVERY_TOKEN` ignored if already consumed; recovery keeps `display_name` and deletes old passkeys/sessions) work through `BeginSetup`/`FinishSetup`; `AuthService` handles WebAuthn passkey setup, login, and logout with persistent `HttpOnly`/`Secure`/`SameSite=Lax` session cookies and `http.CrossOriginProtection`; session interceptor guards `ClientService`; profile and passkey management RPCs (refusing deletion of last passkey) pass tests (user stories 1, 2, 3).
  - Checks: `make lint && make test`

- [x] 5. Peer invites, handshake, and contact management (MR)
  - Needs: 2, 3, 4
  - Done when: Idempotent `EnsureServerKeys` generates and persists the local `mldsa65-ed25519-v1` keypair; shared SSRF-checked HTTPS-only peer client (bounded HTTP/2 transport, 128 KB response cap, `--allow-private-peers` override, injectable test transport) and 128 KB inbound `PeerService` body cap are in place; invite lifecycle (`CreateInvite` storing `token_hash`, `ListInvites`, `RevokeInvite`, `RedeemInvite`, `AcceptInvite`) and contacts (`ListContacts`, `RemoveContact`) work across two instances in tests; self-invites are rejected; invite redemption verifies `SHA-256(host_pubkey) == invite_fingerprint`, consumes tokens atomically, upserts re-linked peers, eagerly creates DM conversations returning `conversation_id`, and emits `ContactAdded`; `RemoveContact` deletes `peer_keys` and the DM conversation and emits `ContactRemoved` (user stories 4, 5, 6).
  - Checks: `make lint && make test`

- [x] 6. Messaging and SQLite outbox delivery worker (MR)
  - Needs: 5
  - Done when: Messaging (`SendMessage`, `RetryMessage`, `DeliverMessage`, `ListConversations`, `ListMessages`) works across two instances in tests using the shared peer client; `DeliverMessage` resolves sender keys via indexed `key_id` before parsing `payload`; sends write `messages` and `outbox` atomically with a 64 KB body cap and emit `MessageCreated`; receiver deduplicates by `(sender_peer_id, public_id)` and emits `MessageCreated`; bounded outbox worker (max 8 workers, 10s timeout, exponential backoff + jitter up to 24h) fails immediately on permanent `PeerService` errors (`Unauthenticated`, `PermissionDenied`, `InvalidArgument`), retries transient failures, emits `MessageStatusChanged`, and marks failed deliveries for manual retry (user story 7).
  - Checks: `make lint && make test`

- [x] 7. Real-time event stream and Go server runtime (MR)
  - Needs: 6
  - Done when: In-memory `EventBroker` and `SubscribeEvents` stream live contact and message events (`after_event_id == 0` at tail; pruned cursor returns `FailedPrecondition`); `GET /invite` serves the static copy-friendly invite landing page and `/` serves the embedded SPA; stdlib-flag CLI (`wicket serve` calling `EnsureServerKeys`, `wicket recover --data-dir`) supports `--data-dir` (`wicket.db`, `certs/`), direct ACME TLS (`--domain`), behind-proxy/`h2c`/local TLS (`--listen`, `--public-url`, `--tls-cert`/`--tls-key`), `--allow-private-peers`, and graceful shutdown (user stories 2, 5, 6, 7, 8).
  - Checks: `make lint && make test && make build`

- [ ] 8. React PWA shell, Passkey setup/login, and Contact Linking UI (MR)
  - Needs: 7
  - Done when: Installable mobile-first React 19 PWA renders first-run setup and recovery token flow, passkey login, profile/passkey settings, invite creation (Web Share / Copy), pending invites with Revoke, "Add Contact" (full URL or raw code, "Connecting to ..." state, plain-English error messages, immediate chat open on success), and Remove Contact; component tests and Biome lint pass (user stories 1, 2, 3, 4, 5, 6, 8).
  - Checks: `make lint && make test && make build`

- [ ] 9. Chat list, 1-on-1 message thread, and live updates UI (MR)
  - Needs: 8
  - Done when: Conversation list and 1-on-1 message thread support cursor pagination, delivery status indicators (`pending`, `sent`, `failed`), manual Retry on failed messages, and auto-reconnecting `SubscribeEvents` live updates for incoming messages and newly linked contacts; component tests and Biome lint pass (user stories 6, 7, 8).
  - Checks: `make lint && make test && make build`

- [ ] 10. One-click packaging, E2E test suite, and plan cleanup (MR)
  - Needs: 1, 2, 3, 4, 5, 6, 7, 8, 9
  - Done when: `Dockerfile`, `docker-compose.yml`, and `fly.toml` build and run cleanly with persistent state in `--data-dir`; Go-level two-server E2E test suite (`make test-e2e` with virtual WebAuthn authenticator and embedded SPA/PWA HTTP checks) verifies setup, recovery, invite linking, 1-on-1 messaging, offline retry, and live delivery (user stories 1-8); useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make lint && make test && make test-e2e && make build`
