# Architecture

This document records Wicket's architectural goals, constraints, prioritized stressors, and core structural boundaries.

## Goals and constraints

- **Personal self-hosted server:** One user per server, deployed as a single static Go binary (`CGO_ENABLED=0`) with an embedded React 19 PWA and pure-Go SQLite (`modernc.org/sqlite`, WAL mode, single-writer pool, multi-reader pool). No central directory, relay, or external database.
- **Browser-to-browser E2EE trust boundary:** Message decryption keys live only on the owner's devices. The server and TLS-terminating proxies handle ciphertext and routing metadata only. Server signing keys (`mldsa65-ed25519-v1`) serve as the initial root of identity trust until out-of-band safety numbers are added.
- **Server-side at-rest encryption (KEK/DEK):** Operators supply a 32-byte Key Encryption Key (`WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE`) that wraps an internal Data Encryption Key (`server_dek`) protecting server private keys, peer URLs, remote display names, invite labels, and embedded-URL blobs in SQLite without CGO or SQLCipher.
- **Passkey-only identity and verifiable key rotation:** Browser login uses WebAuthn passkeys and same-origin `HttpOnly` session cookies, with step-up re-authentication for sensitive actions. Server-to-server links use out-of-band invite fingerprints and hybrid post-quantum signatures (`mldsa65-ed25519-v1`) with pinned peer keys that update only via verified dual-signed `KeyRotationStatement` chains.
- **Resilient federated messaging and groups:** Outbound delivery uses durable SQLite queues (`outbox` for 24h message delivery, `control_outbox` for 7d control delivery) with bounded per-peer concurrency. Groups use a full-mesh topology (up to 50 members), three-stage peer verification (`group_pending_peers` -> group-only `peers` -> 1-on-1 contacts), deterministic event-log folding with snapshot compaction, and consent-based invites and DM requests.

## Prioritized stressors

Architectural changes are evaluated against these stressor categories, in priority order:

### 1. Product and feature evolution (highest priority)

- Adding new encrypted message content types (such as attachments or media) without breaking transport size limits, CSP (`'wasm-unsafe-eval'`), or E2EE envelope invariants.
- Adding push notifications, offline PWA support, and new real-time event types without fanning changes across unrelated layers.
- Evolving cryptographic suites, supporting domain migration, adding out-of-band safety numbers, and adding new peer RPCs while preserving trust guarantees.
- Scaling to longer-lived or busier groups and richer client workflows without monolithic page or service growth.

### 2. Security and trust boundaries

- Untrusted-server and TLS-proxy threats: preventing plaintext message content, group names, contact nicknames, or pairing secrets from touching server memory or storage.
- Compromised-server threats: browser verification of `OwnerE2EEBinding`, signed one-time prekeys (`opk_sig`), incoming DM `SignedEnvelope`s, TOFU key pinning with rollback guards, and ephemeral v2 device pairing with out-of-band SAS confirmation.
- Public peer and auth endpoint abuse: IP floods, CPU DoS on unauthenticated signing endpoints (`GetServerKey`), spoofed proxy headers, and pre-auth outbound requests.
- Replay, SSRF, and untrusted peer input across all `PeerService` handlers and UI rendering paths.
- Compromised or rogue group admins/peers, peer key compromise, and session/step-up revocation edge cases.

### 3. Operational and runtime stress

- Slow, unreachable, or misbehaving remote peers and network partitions causing out-of-order group events or cross-rotation message delivery.
- SQLite single-writer lock contention and unbounded table or snapshot growth on small VPS / Fly.io instances.
- Graceful server restarts, key rotations (`rotate-kek`, `rotate-key`), and upgrades during active deliveries or open event streams.
- Mobile PWA disconnects, idle proxy timeouts, and reconnect storms.

## Core subsystem boundaries

| Subsystem | Packages / Paths | Primary responsibility |
| --- | --- | --- |
| Edge & HTTP | `internal/edge/`, `internal/server/` | TLS/ACME, CSP (including `'wasm-unsafe-eval'`), security headers, rate limiting, read deadlines, SPA and Connect RPC routing, composition root. |
| Auth & Sessions | `internal/auth/` | WebAuthn passkeys, setup/recovery tokens, SQLite sessions, step-up checks, CSRF protection. |
| At-Rest Encryption | `internal/atrest/` | KEK loading/validation, DEK wrapping (`server_dek`), row-bound AES-256-GCM helpers, HMAC-SHA256 blind indexes. |
| Peer Crypto & Transport | `internal/peercrypto/`, `internal/peerclient/`, `internal/peer/`, `internal/peertransport/` | Hybrid PQ signing/verification, signed envelopes, SSRF-protected HTTPS client, `GetServerKey` PoP, contact invites, key pinning, dual-signed key rotation and offline catch-up. |
| E2EE Protocol & Server Relay | `internal/e2ee/`, `internal/e2eeserver/`, `crypto-core/` | Go E2EE reference/oracle (`internal/e2ee/`), Rust/WASM cryptographic core (`crypto-core-proto` + `crypto-core-wasm`), opaque server vault/prekey/CAS ratchet/Sender Key distribution/ephemeral pairing RPCs (`internal/e2eeserver/`). |
| Messaging & Outbox | `internal/messaging/` | 1-on-1 and group opaque ciphertext persistence, delivery status tracking, 24h `outbox` delivery worker. |
| Groups & Control Outbox | `internal/group/`, `internal/controloutbox/` | Deterministic group state fold, snapshot compaction, group invites, DM requests, 7d `control_outbox` worker, pending-peer verification. |
| Storage & Events | `internal/store/`, `internal/events/` | SQLite pools, Goose migrations, sqlc queries, encrypted `events` table, in-memory wake broker, `SubscribeEvents` stream, periodic pruning. |
| Frontend PWA | `web/src/`, `web/src/lib/e2ee/` | React 19 SPA, Connect-Web RPC client, TanStack Query state, `useEventStream` live sync, WASM E2EE manager (PQXDH, Double Ratchet, Sender Keys, TOFU pinning, pairing), Workbox precaching (including `.wasm`). |
| Formal Verification | `formal/proverif/` | `hax`-extracted and symbolic ProVerif 2.05 models (10 models, 74 checks), complemented by native Go and TypeScript stateful model-based property tests in `make test`. |

## Intentional trade-offs

- **Verified peer key pinning:** A pinned peer key is replaced only by a verified dual-signed `KeyRotationStatement` chain; unverified key changes or URL changes remain refused and require out-of-band re-linking.
- **Server signing keys as initial E2EE root of trust:** Clients verify `OwnerE2EEBinding` against pinned peer server keys and pin contacts' E2EE identities with TOFU; out-of-band safety numbers are deferred to a follow-up.
- **Full-mesh groups capped at 50:** Avoids a central relay at the cost of linear fan-out per member.
- **Single-writer SQLite:** Keeps deployment to one binary and one file, requiring short write transactions and bounded background writes.
