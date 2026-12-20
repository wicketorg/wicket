---
status: draft
---
# Group sync

## Goal
Add a catch-up protocol (`SyncGroupEvents`) so a member server that stays offline longer than the 7-day `control_outbox` retry window can recover missed group membership events and converge on current group state.

Out of scope: message history backfill (messages missed during long downtime are not synced here), server signing key rotation (`docs/deltas/key-rotation.md`), and domain migration (`docs/deltas/domain-migration.md`).

## Users

### Jobs to be done
- Group member (owner): stay in sync with a group after server downtime longer than 7 days without leaving and getting re-invited.
- Remote peer server: serve signed group state or missing events to verified members without exceeding `peerclient.MaxBodyBytes` (128 KB).

### User stories
1. As a group member, I want my server to catch up on missed membership events after coming back online following a >7-day outage, so that my roster, roles, and group name match active members.
2. As a group member, I want my server to detect when it was removed during its outage and mark the group read-only, so that I stop sending messages to a group I left or was removed from.
3. As a remote peer server, I want to verify that only verified members of a group can request sync data, so that non-members cannot enumerate group membership or history.

### Experience
- Background sync runs automatically on startup and after detecting an unknown/stale membership state, without interrupting modals.
- Optional quiet status hint in the group Members panel while sync is in progress or if no peer is reachable.

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service PeerService {
  rpc SyncGroupEvents(SignedEnvelope) returns (SignedEnvelope);
}

message SyncGroupEventsRequest {
  string group_id = 1;
  repeated string known_event_ids = 2; // or cursor / snapshot timestamp
}

message SyncGroupEventsResponse {
  GroupSnapshot snapshot = 1;
  repeated DeliverGroupEventRequest events = 2; // bounded delta after snapshot
  bool has_more = 3;
}
```

### Data model
Proposed:
- Reuse existing `conversations.base_snapshot`, `group_events`, `group_consumed_invites`, and `control_outbox`.
- Open question: whether `group_events` needs original sender envelope signatures stored so peers can forward verifiable events from third-party actors during catch-up, or whether an admin-signed `GroupSnapshot` replaces replaying raw events.
- Open question: retention policy for expired `group_consumed_invites` and old `group_events`.

### Data flow

Proposed:

```
returning server --SyncGroupEvents(group_id, known_state)--> known verified member (prefer admin)
responder: verify requester is verified member of group_id (or was removed)
responder: return latest admin-signed GroupSnapshot (+ bounded post-snapshot events)
returning server: verify snapshot/event signatures, merge via Fold, enqueue GetServerKey for new peers
```

- Retry trigger: startup, periodic interval, or on receiving a `DeliverGroupMessage` / `DeliverGroupEvent` referencing unknown members or unexpected state.

### Technology
Proposed: reuse `internal/peercrypto`, `internal/group` (`Fold`), `control_outbox`, and Connect/gRPC. Zero new dependencies planned.

### Performance
Proposed: keep each `SyncGroupEvents` response within `peerclient.MaxBodyBytes` (128 KB); paginate or return a compact admin-signed `GroupSnapshot` (~10 KB for 50 members) when event logs grow large.

### Delivery
- Deploy order: mixed-version safe. Older servers return `Unimplemented` on `SyncGroupEvents`, so the requester falls back to trying another verified member.
- Flag: proposed none.
- Rollback: `git revert` for code. Any schema additions should be additive.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "Commit-per-step workflow", "Documentation".

## Open questions
- Event authenticity on relay: `DeliverGroupEvent` currently relies on the outer `SignedEnvelope` without storing an inner `event_signature`. Should `SyncGroupEvents` return only admin-signed `GroupSnapshot`s, or store per-event signatures so any member can relay raw events? (blocks 1, 2)
- Sync when all admins are offline: can a non-admin member answer `SyncGroupEvents` with its latest cached admin-signed snapshot? (blocks 1, 2)
- Catch-up after removal: if a member was removed while offline, should the responder still return a snapshot/event proving the removal, or refuse with `PermissionDenied`? (blocks 2)
- Pagination and `known_event_ids` wire size for long-lived groups within `peerclient.MaxBodyBytes` (128 KB). (blocks 1, 2)
- Retention/pruning policy for `group_events` and expired `group_consumed_invites` (required to block replay of unexpired invites without unbounded growth). (blocks 1, 2)
- Trigger policy: startup only, periodic background poll, event-driven on unknown sender/stale state, or manual "Refresh group" action? (blocks 2)

## Steps
- [ ] 1. Protobuf contracts, schema changes (if any), and snapshot/event verification rules (MR)
  - Done when: `buf generate` and unit tests cover `SyncGroupEvents` request/response shapes, size bounds, and authorization checks (stories 1, 3).
  - Checks: `make gen && make lint && make test`
- [ ] 2. `SyncGroupEvents` handler, client catch-up worker, and multi-server E2E test (MR)
  - Needs: 1
  - Done when: Go unit and E2E tests verify a member offline past the 7-day retry window converges on renamed title, role changes, new members, and removal; affected Diataxis docs updated (stories 1-3).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `group-chat-security-hardening`: `GroupSnapshot` compaction/hash chaining, `group_events.event_signature`, and content-addressed `event_id`. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `key-rotation`: `group_events.actor_key_id` and snapshot signer verification when catching up across rotated keys. Agreed: to be settled during grilling.
- `domain-migration`: `peers.base_url` resolution when a peer moved domains while the local server was offline. Agreed: to be settled during grilling.
- `pinned-notes`: if pinned notes use `group_events`, `GroupSnapshot` and `SyncGroupEvents` must carry them. Agreed: to be settled during grilling.
