# Architecture

This document records Wicket's architectural goals, constraints, prioritized stressors, and core structural boundaries.

## Goals and constraints

- **Personal self-hosted server:** One user per server, deployed as a single static Go binary (`CGO_ENABLED=0`) with an embedded React 19 PWA and pure-Go SQLite (`modernc.org/sqlite`, WAL mode, single-writer pool, multi-reader pool). No central directory, relay, or external database.
- **Passkey-only identity and pinned peer trust:** Browser login uses WebAuthn passkeys and same-origin `HttpOnly` session cookies, with step-up re-authentication for sensitive actions. Server-to-server links use out-of-band invite fingerprints and hybrid post-quantum signatures (`mldsa65-ed25519-v1`) with pinned peer keys.
- **Resilient federated messaging and groups:** Outbound delivery uses durable SQLite queues (`outbox` for 24h message delivery, `control_outbox` for 7d control delivery) with bounded per-peer concurrency. Groups use a full-mesh topology (up to 50 members), three-stage peer verification (`group_pending_peers` -> group-only `peers` -> 1-on-1 contacts), deterministic event-log folding with snapshot compaction, and consent-based invites and DM requests.

## Prioritized stressors

Architectural changes are evaluated against these stressor categories, in priority order:

### 1. Product and feature evolution (highest priority)

- Adding new message content types (such as attachments or media) without breaking transport size limits, CSP, or plain-text assumptions.
- Adding push notifications, offline PWA support, and new real-time event types without fanning changes across unrelated layers.
- Evolving cryptographic suites, supporting key rotation or domain migration, and adding new peer RPCs while preserving trust guarantees.
- Scaling to longer-lived or busier groups and richer client workflows without monolithic page or service growth.

### 2. Security and trust boundaries

- Public peer and auth endpoint abuse: IP floods, CPU DoS on unauthenticated signing endpoints (`GetServerKey`), spoofed proxy headers, and pre-auth outbound requests.
- Replay, SSRF, and untrusted peer input across all `PeerService` handlers and UI rendering paths.
- Compromised or rogue group admins/peers, peer key compromise, and session/step-up revocation edge cases.

### 3. Operational and runtime stress

- Slow, unreachable, or misbehaving remote peers and network partitions causing out-of-order group events.
- SQLite single-writer lock contention and unbounded table or snapshot growth on small VPS / Fly.io instances.
- Graceful server restarts and upgrades during active deliveries or open event streams.
- Mobile PWA disconnects, idle proxy timeouts, and reconnect storms.

## Core subsystem boundaries

| Subsystem | Packages / Paths | Primary responsibility |
| --- | --- | --- |
| Edge & HTTP | `internal/edge/`, `internal/server/` | TLS/ACME, security headers, rate limiting, read deadlines, SPA and Connect RPC routing, composition root. |
| Auth & Sessions | `internal/auth/` | WebAuthn passkeys, setup/recovery tokens, SQLite sessions, step-up checks, CSRF protection. |
| Peer Crypto & Transport | `internal/peercrypto/`, `internal/peerclient/`, `internal/peer/` | Hybrid PQ signing/verification, signed envelopes, SSRF-protected HTTPS client, `GetServerKey` PoP, contact invites, key pinning. |
| Messaging & Outbox | `internal/messaging/` | 1-on-1 and group message persistence, delivery status tracking, 24h `outbox` delivery worker. |
| Groups & Control Outbox | `internal/group/`, `internal/controloutbox/` | Deterministic group state fold, snapshot compaction, group invites, DM requests, 7d `control_outbox` worker, pending-peer verification. |
| Storage & Events | `internal/store/`, `internal/events/` | SQLite pools, Goose migrations, sqlc queries, `events` table, in-memory wake broker, `SubscribeEvents` stream, periodic pruning. |
| Frontend PWA | `web/src/` | React 19 SPA, Connect-Web RPC client, TanStack Query state, `useEventStream` live sync, Workbox precaching. |

## Intentional trade-offs

- **Immutable peer key pinning:** A pinned peer key is never silently replaced when a remote server changes its key or URL; contacts must re-link out of band.
- **Full-mesh groups capped at 50:** Avoids a central relay at the cost of linear fan-out per member.
- **Single-writer SQLite:** Keeps deployment to one binary and one file, requiring short write transactions and bounded background writes.
