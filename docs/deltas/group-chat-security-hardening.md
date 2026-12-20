---
status: active
---
# Group chat security hardening

## Goal
Harden the unreleased group chat implementation on `feat/group-chat` against membership spoofing, event forgery, replay, denial-of-service, and UI impersonation before merging to `main`.

Scope covers findings H1-H5, M1-M11, L1-L9, plus I1 (`CHECK` constraints), I5 (`KeyID` binds `suite_id`), and I6 (`DiscardUnknown`) from `/tmp/wicket-group-chat-security-review.md` (this plan wins on any conflict).

Out of scope: long-term membership protocol replacement via MLS vs Matrix-style auth DAG (deferred to a separate plan), end-to-end message encryption (`docs/deltas/message-encryption.md`), group deletion, and remaining Info items (I2, I3, I4, I7).

## Users

### Jobs to be done
- Group member: tell who sent a message or invite without being tricked by lookalike names, fake hosts, or forged system notices, and block abusive group-only peers.
- Group owner / admin: control who can join, promote, demote, or remove members without a rogue or removed admin hijacking the group or stranding it without an admin.
- Self-hosted server owner: protect the local database, contact book, and delivery workers from unverified peers, replayed events, invite floods, and slow or hostile remote servers.

### User stories
1. As a server owner, I want remote servers to prove possession of their signing key and bind their URL when fetched, so that an attacker cannot hijack a peer's identity or pollute my peer table with unverified roster claims.
2. As a group member, I want every group event and snapshot to be cryptographically signed, freshness-bounded, and verified against current roles, so that removed or non-admin peers cannot forge or replay membership changes.
3. As a group owner, I want an explicit owner role above admins with demote and invite-revocation controls, so that an admin cannot remove the owner or let a removed member rejoin with an old invite.
4. As a group member, I want non-contact and lookalike display names disambiguated with their verified host and system notices rendered locally from structured data, so that peers cannot impersonate contacts or spoof notices.
5. As a group member, I want to block abusive group-only peers, cancel outgoing DM requests, and see clean local delivery errors, so that hostile peers cannot spam my server or inject misleading error text.
6. As a server owner, I want bounded snapshots, per-peer rate limits, and per-peer outbox concurrency caps, so that one noisy or stalled peer cannot degrade delivery to other peers or exceed wire size limits.

### Experience
- Identity disambiguation: show verified host inline next to non-contact senders and whenever two peers' display names collide under NFKC + case-fold + combining-mark stripping; wrap remote names in `<bdi>` and build URLs with `encodeURIComponent`.
- Group clarity: show a group badge and member count in headers and lists, warn when a group rename collides with an existing contact or group name, and match invite roster entries against existing contacts.
- Structured system notices: render all group system notices locally in the client from structured event data rather than trusting remote or stored prose.
- Role and safety controls: display an Owner badge; allow only the owner to demote or remove admins; require confirmation before promoting a member; always prompt for a successor when an admin or owner leaves a group with remaining members; add Revoke on pending group invites, Block/Unblock on group-only peers, and Cancel on outgoing DM requests (with 30-day expiry shown).
- Delivery errors: display fixed local error strings mapped from transport status codes instead of raw remote error text.

## Decisions

### Interfaces

`PeerService` wire changes (breaking changes on `feat/group-chat` and `main` are accepted pre-release):

```proto
message GetServerKeyRequest {
  bytes nonce = 1; // required, 32 random bytes
}

message GetServerKeyResponse {
  string suite_id = 1;
  bytes public_key = 2;
  string base_url = 3;
  bytes signature = 4; // over "wicket-server-key-v1\x00" || len(base_url) || base_url || nonce
}

message GroupMemberRef {
  string base_url = 1;
  string display_name = 2;
  string key_id = 3;
  string role = 4; // "owner" | "admin" | "member"
}

message GroupSnapshot {
  string group_id = 1;
  string group_name = 2;
  int64 snapshot_at_unix_ms = 3;
  string suite_id = 4;
  string signer_key_id = 5;
  repeated GroupMemberRef roster = 6;
  repeated string included_event_ids = 7; // bounded to at most 200 recent events
  repeated string consumed_invite_ids = 8;
  bytes signature = 9;
  string prev_snapshot_hash = 10;
  string snapshot_hash = 11;
}

message GroupInviteProof {
  string invite_id = 1;
  string group_id = 2;
  string suite_id = 3;
  string inviter_key_id = 4;
  string invitee_base_url = 5;
  string invitee_key_id = 6;
  int64 expires_at_unix_ms = 7;
  bytes signature = 8;
  int64 issued_at_unix_ms = 9;
}

message DeliverGroupEventRequest {
  string event_id = 1; // base64url(SHA-256(canonical signed event))
  string group_id = 2;
  string event_type = 3; // adds INVITE_REVOKED, ADMIN_DEMOTED
  string actor_key_id = 4;
  string target_key_id = 5;
  string target_base_url = 6;
  string target_display_name = 7;
  string group_name = 8;
  string successor_key_id = 9;
  GroupInviteProof invite_proof = 10;
  int64 timestamp_unix_ms = 11;
  bytes event_signature = 12;
  string invite_id = 13; // populated for INVITE_REVOKED
}
```

Key ID derivation binds the algorithm suite:

```go
// KeyID = base64url(SHA-256(suiteID || "\x00" || publicKey))
func KeyID(suiteID string, publicKey []byte) string
```

`ClientService` additions:

```proto
service ClientService {
  rpc RevokeGroupInvite(RevokeGroupInviteRequest) returns (RevokeGroupInviteResponse);
  rpc DemoteGroupAdmin(DemoteGroupAdminRequest) returns (DemoteGroupAdminResponse);
  rpc CancelDMRequest(CancelDMRequestRequest) returns (CancelDMRequestResponse);
  rpc SetPeerBlocked(SetPeerBlockedRequest) returns (SetPeerBlockedResponse);
}

message SystemEvent {
  string type = 1;
  string actor_peer_id = 2;
  bool actor_is_self = 3;
  string target_peer_id = 4;
  bool target_is_self = 5;
  string new_name = 6;
}

message Message {
  // ... existing fields 1-15 ...
  SystemEvent system_event = 16;
}

message GroupMember {
  // ... existing fields 1-10 ...
  bool is_blocked = 11;
}

message DMRequest {
  // ... existing fields 1-10 ...
  int64 expires_at_unix_ms = 11;
}
```

- Rejected: keeping a legacy unsigned `GetServerKey` fallback for `main`, because the project is pre-release and a downgrade path reopens H4.
- Rejected: replacing the fold/snapshot membership protocol with MLS or an auth DAG now, because Go MLS libraries are immature and hardening this branch unblocks safe merging while keeping long-term protocol replacement in a dedicated plan.

### Data model
Edit the unreleased group-chat migration (`00002_group_chat.sql`) in place:
- Unverified roster isolation: add `group_pending_peers (conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at)` with primary key `(conversation_id, expected_key_id)`, polled by the background worker for key verification retries. Promote a row into `peers` only after `GetServerKey` succeeds with valid proof-of-possession and matching key ID and URL; delete on permanent failure. Remove `verify_peer_key` from `control_outbox` and remove `peers.key_verified` and `peers.expected_key_id` (every row in `peers` is verified).
- Self-asserted display names: track whether `peers.display_name` was set by the peer itself (via 1-on-1 link, signed `MEMBER_JOINED`, or signed DM request); never overwrite a self-asserted name with a third-party snapshot claim, keeping snapshot names as placeholders until verified.
- Message uniqueness and structured notices: add `CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id)` and `system_event_json TEXT` on `messages`.
- Event integrity: add `event_signature BLOB NOT NULL` on `group_events`; populate `invite_id` only on `MEMBER_JOINED` rows.
- Strict constraints: update `CHECK` constraints for `conversations.own_role` (`('', 'owner', 'admin', 'member')`), `conversation_members.role` (`('owner', 'admin', 'member')`), `group_events.event_type` (adding `INVITE_REVOKED` and `ADMIN_DEMOTED`), `group_invites.status` (adding `'revoked'`), `dm_requests.status` (adding `'cancelled'` and `'expired'`), and `control_outbox.rpc_type`.
- Snapshots and invites: add `base_snapshot_hash TEXT` on `conversations`; add partial unique index on `group_invites (group_id, invitee_key_id) WHERE status = 'pending'`.
- Blocking and DM expiry: add `peers.is_blocked INTEGER NOT NULL DEFAULT 0` and `dm_requests.expires_at INTEGER` (30-day TTL).

- Rejected: storing unverified group roster entries directly in `peers`, because a malicious inviter could poison the local peer table with arbitrary URLs and names before any key is verified.

### Data flow
- `GetServerKey` verification: every caller generates a 32-byte nonce, dials `targetURL`, verifies `signature` over `"wicket-server-key-v1\x00" || len(base_url) || base_url || nonce`, and checks `response.base_url == targetURL` and derived `KeyID` matches `expected_key_id`.
- Ingress validation: parse all remote UUID fields with `uuid.Parse`; recompute content-addressed `event_id` from the canonical signed event; unmarshal with `DiscardUnknown`; normalize display and group names to NFC, strip Unicode `Cc`/`Cf` characters, and enforce a 120-rune maximum; verify inner `event_signature` before persistence; reject unauthorized events before inserting into `group_events`.
- Event freshness and ordering: reject events with `timestamp_unix_ms > now + 5 min`, `< env.TimestampUnix*1000 - 7 days`, `<= lastEventTsByActor(group, actor)`, or `< base_snapshot.snapshot_at_unix_ms`.
- Role hierarchy and fold authorization: enforce `owner > admin > member` both at ingress (against current folded state) and in `Fold`. Only `owner` can demote or remove an `admin`; `owner` cannot be removed.
- Snapshots and rejoin guard: reject snapshots with `snapshot_at_unix_ms > now + 5 min`; accept a replacement snapshot only if it chains via `prev_snapshot_hash` to the current `base_snapshot_hash` (or is signed by a known admin/owner); on rejoin, require the inviter to be an admin/owner in the last known folded state or in a valid descendant snapshot.
- Invites and leave: `RemoveGroupMember` revokes any pending invites for the removed peer and emits `INVITE_REVOKED`; `Fold` rejects `MEMBER_JOINED` whose invite `issued_at_unix_ms` precedes the peer's latest removal. `MEMBER_LEFT` always applies; if no admin/owner remains, promote deterministically (named successor -> earliest joined active member -> lowest key ID). Leaving admins/owners always send a successor when other active members exist.
- Rate limits, blocking, and invite caps: enforce a per-verified-key-ID limiter (30/min, burst 15) and a per-(group, actor) event limiter (10/min, burst 5) with idle eviction; check `peers.is_blocked` in all peer handlers before processing; cap pending group invites per inviter at 10 and prune expired or declined invites; update the stale peer rate-limiter comment to match actual limits.
- Outbox hardening: reload the outbox row inside `deliverOne`; verify active group membership and `left_at` before sending; guard status transitions with `AND status = 'pending'`; filter departed peers on `RetryMessage`; delete pending outbox rows for departed peers on leave or removal; cap in-flight deliveries at 2 per `peer_id` in both message and control outboxes; map remote transport errors to fixed local strings by Connect status code and log the raw remote error server-side.
- DM requests: enforce 30-day expiry, support `CancelDMRequest`, and re-check `HasActiveSharedGroup` when accepting a request.

### Technology
- Backend: promote existing indirect Go dependencies (`golang.org/x/text` and `golang.org/x/sync` for `singleflight`) to direct dependencies in `go.mod`; use Go 1.27 stdlib `"uuid"` (`uuid.Parse`).
- Frontend: zero new npm dependencies. Use native HTML `<bdi>`, `encodeURIComponent`, and `String.prototype.normalize("NFKC")` with case-folding and combining-mark stripping for name collision detection.

- Rejected: bundling a full UTS #39 confusables table in the frontend, because it adds bundle weight and dependency risk under `web/.npmrc` rules when NFKC + case-fold + combining-mark stripping plus inline verified host already prevents spoofing.

### Performance
- Compact `GroupSnapshot` when post-snapshot events reach 200 (carrying at most 200 recent `included_event_ids` and using `snapshot_at_unix_ms` as the single cutoff below which older events are pruned and rejected), keeping snapshot payloads well under `peerclient.MaxBodyBytes` (128 KB) and bounding `Fold` time under the single-writer SQLite lock.
- Cap both message and control outboxes at 2 in-flight deliveries per `peer_id` so one slow peer cannot starve workers.
- Deduplicate concurrent `GetServerKey` lookups with `singleflight` and a 30-second negative cache for failed fetches.
- Evict idle entries from per-key-ID and per-(group, actor) rate limiters to bound memory growth.

### Delivery
- Deploy order: single-binary deploy, delivered as commits on `feat/group-chat` before merging to `main`. Breaking wire and schema changes are accepted pre-release.
- Flag: not relevant (pre-release feature branch; no feature flag needed).
- Rollback: `git revert` on `feat/group-chat` or restore the prior SQLite backup if tested against an existing local database.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Steps
- [x] 1. Identity, `GetServerKey` proof-of-possession, and unverified roster isolation (MR)
  - Done when: `KeyID` binds `suite_id`, `GetServerKey` requires a 32-byte nonce and verified signature matching the dialed URL everywhere, `singleflight` + 30 s negative cache deduplicate lookups, and unverified group roster entries live in `group_pending_peers` until verified (stories 1, 6).
  - Checks: `make gen && make lint && make test`
- [x] 2. Event integrity, fold authorization, ranked roles, and snapshot compaction (MR)
  - Needs: 1
  - Done when: `DeliverGroupEventRequest` carries verified `event_signature` and content-addressed `event_id`; `DiscardUnknown` and UUID/timestamp/freshness bounds reject invalid or replayed events before insert; `owner > admin > member` hierarchy, `ADMIN_DEMOTED`, `DemoteGroupAdmin`, `INVITE_REVOKED`, `CHECK` constraints, snapshot descendant checks, and 200-event compaction pass unit and integration tests (stories 2, 3, 6).
  - Checks: `make gen && make lint && make test`
- [x] 3. Name hygiene, invite revocation, rejoin guard, DM expiry, and peer rate limits / blocking (MR)
  - Needs: 2
  - Done when: NFC normalization + `Cc`/`Cf` stripping + 120-rune cap and self-asserted name rules hold; `RevokeGroupInvite` and `RemoveGroupMember` revoke pending invites and fold rejects pre-removal invites; rejoin requires a known admin/owner or valid descendant snapshot; `MEMBER_LEFT` uses deterministic fallback promotion; 30-day DM expiry, `CancelDMRequest`, `HasActiveSharedGroup` re-check, per-key-ID and per-(group, actor) limiters with idle eviction, invite cap/pruning, and `SetPeerBlocked` pass tests (stories 2, 3, 5, 6).
  - Checks: `make gen && make lint && make test`
- [x] 4. Messaging uniqueness, structured system notices, and outbox hardening (MR)
  - Needs: 2, 3
  - Done when: `UNIQUE(conversation_id, public_id)` prevents cross-group/duplicate message collisions; system notices persist `system_event_json` and return `SystemEvent` on `Message`; both outboxes reload rows, verify active membership and `left_at`, guard `pending` updates, prune departed peers on leave/removal/retry, cap 2 in-flight per peer, and map remote errors to fixed local strings (stories 4, 5, 6).
  - Checks: `make gen && make lint && make test`
- [ ] 5. Frontend identity disambiguation, structured notices, and safety controls (MR)
  - Needs: 3, 4
  - Done when: UI renders inline verified host for non-contacts and NFKC-normalized name collisions, `<bdi>` + `encodeURIComponent`, group badge/member count/rename collision warning, invite roster contact matching, locally formatted `SystemEvent` notices, Owner badge + Demote/Remove admin, promote confirmation, successor selection on leave, Revoke invite, Block/Unblock toggle, Cancel DM request, and local delivery errors with Vitest coverage (stories 3, 4, 5).
  - Checks: `make gen && make lint && make test && make build`
- [ ] 6. Docs, full E2E verification, and plan cleanup (MR)
  - Needs: 1, 2, 3, 4, 5
  - Done when: multi-server E2E tests cover key proof-of-possession, event/snapshot forgery rejection, owner/admin roles, invite revocation, blocking, and structured notices; affected Diataxis docs updated; useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test && make test-e2e && make build`

## Overlaps
- `group-sync`: `GroupSnapshot` compaction/hash chaining, `group_events.event_signature`, and content-addressed `event_id`. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `key-rotation`: `GetServerKeyResponse` fields, `KeyID` binding `suite_id`, `group_events.actor_key_id`, and `control_outbox.rpc_type` CHECK constraint. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `domain-migration`: `GetServerKey` URL binding, `peers.base_url`, `group_pending_peers`, and `control_outbox.rpc_type` CHECK constraint. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `message-encryption`: `messages` unique index and `system_event_json`, plus `PeerService` envelope validation (`DiscardUnknown`). Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `pinned-notes`: `group_events.event_type` CHECK constraint, signed event validation, and `GroupSnapshot` fields. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
