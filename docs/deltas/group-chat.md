---
status: active
---
# Group chat

## Goal
Implement federated, authenticated group chat and in-app Signal-style 1-on-1 DM requests for group-only peers on Wicket's single-owner-per-server model.

Out of scope: multi-user servers (never supported; Wicket stays single-owner-per-server), file attachments, search, unread count badges, pinned note banners (deferred), >7-day `SyncGroupEvents` catch-up (deferred), and application-layer E2EE / encryption at rest (`docs/deltas/message-encryption.md`, ordered after this plan).

## Users

### Jobs to be done
- Group admin (owner): create groups from 1-on-1 contacts, manage membership and roles, rename groups, and hand off admin authority before leaving.
- Group member (owner): review and accept or decline group invites, exchange messages with clear sender and server attribution, monitor delivery status, manage 1-on-1 DM requests with group-only peers, and leave groups cleanly.
- Remote peer server: authenticate signed group invites, membership events, messages, and DM requests against verified peer keys and converge deterministically on group state.

### User stories
1. As a group admin, I want to create a named group by selecting one or more 1-on-1 contacts, so that we can chat together across our servers.
2. As a group member, I want to review a pending group invite (group name, inviter, server domain, and current roster) and accept or decline it, so that I am never added to a group without consent.
3. As a group member, I want to send and receive group messages showing each sender's name and server domain, and retry failed deliveries per recipient, so that one offline server does not block the conversation.
4. As a group member, I want to inspect the group's member list with roles, server domains, and unreachable status, so that I always know who is in the group.
5. As a group admin, I want to invite 1-on-1 contacts, rename the group, promote members to admin, remove non-admin members, and step down from admin, so that I can maintain the group.
6. As a group member, I want to leave a group at any time (and nominate a successor if I am the last admin with remaining members), so that the group stays manageable after I leave.
7. As a group member, I want to send a 1-on-1 DM request to a group-only peer and accept or silently decline incoming DM requests showing shared group(s), so that I can start a private chat without out-of-band invites or unsolicited DMs.
8. As a remote peer server, I want to verify all signed group invites, events, messages, and DM requests and fold group events deterministically, so that every member server converges on the same roster and roles.

### Experience
Calm Technology adaptation of the group mockups:
- Chat list: rounded-square group avatars (`12px` radius) and sender-prefixed previews (`Priya: ...`). A collapsible pending group invites and DM requests section sits at the top of the chat list (peripheral until opened; no interrupting modals or toast spam). Each pending item shows the inviter or requester, server domain, shared group(s) (for DM requests), and Accept/Decline actions.
- Header and Members panel: group header shows `N members` (not `M servers`). A flat collapsible Members panel (collapsed by default on desktop; drawer/view on mobile) lists the local owner ("Your server") first without multi-user sub-grouping. Each row shows avatar, display name, monospace server domain, `You`/`Admin` badge, a quiet `Unreachable` hint after consecutive delivery failures, and on-demand actions ("Message directly" for group-only peers, admin invite/rename/promote/remove/step-down, and Leave group with a successor picker when the owner is the last admin).
- Thread: sender display name and monospace server domain once per consecutive message run; quiet centered system events (`Priya Nair joined`, `Priya Nair left`, etc.); non-blocking inline partial delivery status (`Sending to 2 of 5` / `Failed for 1 member - Retry`) with on-demand per-member failure details.
- New group flow: enter a group name and select one or more existing 1-on-1 contacts.

## Decisions

### Interfaces

`PeerService` adds dedicated RPCs wrapped in `SignedEnvelope` and keeps `DeliverMessage` DM-only:

```proto
service PeerService {
  rpc DeliverGroupInvite(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverGroupEvent(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverGroupMessage(SignedEnvelope) returns (SignedEnvelope);
  rpc RequestDirectMessage(SignedEnvelope) returns (SignedEnvelope);
  rpc RespondDirectMessage(SignedEnvelope) returns (SignedEnvelope);
}

message GroupMemberRef {
  string base_url = 1;
  string display_name = 2;
  string key_id = 3;
  string role = 4; // "admin" | "member"
}

message GroupSnapshot {
  string group_id = 1;
  string group_name = 2;
  int64 snapshot_at_unix_ms = 3;
  string suite_id = 4;
  string signer_key_id = 5;
  repeated GroupMemberRef roster = 6;
  repeated string included_event_ids = 7;
  repeated string consumed_invite_ids = 8; // unexpired consumed invite IDs
  bytes signature = 9; // domain-separated admin signature over canonical snapshot fields
}

message GroupInviteProof {
  string invite_id = 1;
  string group_id = 2;
  string suite_id = 3;
  string inviter_key_id = 4;
  string invitee_base_url = 5;
  string invitee_key_id = 6;
  int64 expires_at_unix_ms = 7;
  bytes signature = 8; // domain-separated admin signature over canonical proof fields
}

message DeliverGroupInviteRequest {
  GroupInviteProof proof = 1;
  string inviter_base_url = 2;
  string inviter_display_name = 3;
  GroupSnapshot snapshot = 4;
}

message DeliverGroupInviteResponse {
  string invite_id = 1;
  int64 received_at_unix_ms = 2;
}

message DeliverGroupEventRequest {
  string event_id = 1;
  string group_id = 2;
  string event_type = 3; // MEMBER_JOINED, MEMBER_REMOVED, MEMBER_LEFT, MEMBER_PROMOTED, ADMIN_STEPPED_DOWN, GROUP_RENAMED
  string actor_key_id = 4;
  string target_key_id = 5;
  string target_base_url = 6;
  string target_display_name = 7;
  string group_name = 8;
  string successor_key_id = 9;
  GroupInviteProof invite_proof = 10; // required for MEMBER_JOINED
  int64 timestamp_unix_ms = 11;
}

message DeliverGroupEventResponse {
  // Optional: populated by an admin (such as the inviter) to reconcile join-time races.
  GroupSnapshot snapshot = 1;
}

message DeliverGroupMessageRequest {
  string group_id = 1;
  string message_id = 2;
  string content_type = 3;
  string body = 4;
  int64 sent_at_unix_ms = 5;
}

message DeliverGroupMessageResponse {
  string message_id = 1;
  int64 received_at_unix_ms = 2;
}

message RequestDirectMessageRequest {
  string request_id = 1;
  string shared_group_id = 2;
  string requester_base_url = 3;
  string requester_display_name = 4;
}

message RequestDirectMessageResponse {
  string request_id = 1;
  int64 received_at_unix_ms = 2;
}

message RespondDirectMessageRequest {
  string request_id = 1;
  bool accepted = 2;
}

message RespondDirectMessageResponse {
  string request_id = 1;
  int64 received_at_unix_ms = 2;
}
```

Rejected: overloading `DeliverMessage` for group messages, because older servers would misroute group messages into 1-on-1 DMs instead of returning `Unimplemented`.

`ClientService` extends `Conversation`, `Message`, and `SubscribeEventsResponse`, and adds group and DM-request RPCs:

```proto
service ClientService {
  rpc CreateGroup(CreateGroupRequest) returns (CreateGroupResponse);
  rpc ListGroupMembers(ListGroupMembersRequest) returns (ListGroupMembersResponse);
  rpc RenameGroup(RenameGroupRequest) returns (RenameGroupResponse);
  rpc InviteToGroup(InviteToGroupRequest) returns (InviteToGroupResponse);
  rpc ListGroupInvites(ListGroupInvitesRequest) returns (ListGroupInvitesResponse);
  rpc RespondGroupInvite(RespondGroupInviteRequest) returns (RespondGroupInviteResponse);
  rpc PromoteGroupMember(PromoteGroupMemberRequest) returns (PromoteGroupMemberResponse);
  rpc StepDownGroupAdmin(StepDownGroupAdminRequest) returns (StepDownGroupAdminResponse);
  rpc RemoveGroupMember(RemoveGroupMemberRequest) returns (RemoveGroupMemberResponse);
  rpc LeaveGroup(LeaveGroupRequest) returns (LeaveGroupResponse);
  rpc GetMessageDeliveries(GetMessageDeliveriesRequest) returns (GetMessageDeliveriesResponse);
  rpc SendDMRequest(SendDMRequestRequest) returns (SendDMRequestResponse);
  rpc ListDMRequests(ListDMRequestsRequest) returns (ListDMRequestsResponse);
  rpc RespondDMRequest(RespondDMRequestRequest) returns (RespondDMRequestResponse);
}
```

Extensions to existing client messages:
- `Conversation`: add `name`, `own_role`, `member_count`, `left_at_unix_ms`.
- `Message`: add `sender_peer_id`, `sender_display_name`, `sender_base_url`, `is_system`, `delivered_count`, `pending_count`, `failed_count`.
- `SubscribeEventsResponse`: add `group_updated`, `group_invite_received`, `group_invite_updated`, `dm_request_received`, `dm_request_updated`, and `message_delivery_changed` events.

### Data model
Additive Goose migration (`00002_group_chat.sql`):
- `peers`: add `is_contact INTEGER NOT NULL DEFAULT 1 CHECK (is_contact IN (0, 1))`, `key_verified INTEGER NOT NULL DEFAULT 1 CHECK (key_verified IN (0, 1))`, `expected_key_id TEXT NOT NULL DEFAULT ''`, and `consecutive_failures INTEGER NOT NULL DEFAULT 0`.
  - Three-stage peer trust lifecycle:
    1. Referenced: `key_verified = 0`, `is_contact = 0`, `expected_key_id` set, no `peer_keys` row yet (keeps `peer_keys` invariant that every row holds a verified public key).
    2. Verified group-only peer: `peer_keys` populated once `GetServerKey` confirms `KeyID(public_key) == expected_key_id`; `key_verified = 1`, `is_contact = 0`.
    3. 1-on-1 contact: `key_verified = 1`, `is_contact = 1`.
  - `ListContacts` filters `is_contact = 1`.
  - `DeliverMessage` requires `is_contact = 1`.
  - `AcceptInvite` and `RedeemInvite` promote an existing group-only peer to `is_contact = 1` (clearing `expected_key_id`) when they link out-of-band.
  - Snapshot ingestion never overwrites an existing `key_verified = 1` peer (rejects or ignores mismatched `key_id` for a pinned `base_url`).
  - `RemoveContact` returns `NotFound` if `is_contact = 0`. When the peer belongs to any group conversation (active or `left_at IS NOT NULL`), `RemoveContact` sets `is_contact = 0`, preserves `peer_keys`, and deletes only the DM conversation so read-only group history keeps sender attribution; otherwise it deletes the peer as before.
  - A group snapshot never overwrites the local `display_name` of an existing `is_contact = 1` peer.
- `conversations`: add `name TEXT NOT NULL DEFAULT ''`, `own_role TEXT NOT NULL DEFAULT ''`, `base_snapshot BLOB`, and `left_at INTEGER`.
- `conversation_members`: add `role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member'))`.
- `messages`: add `is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1))`. System messages store `direction = 'incoming'`, `status = 'received'`, and `sender_peer_id = NULL` so they satisfy the existing `messages` `CHECK` constraint and avoid both partial unique indexes.
- New tables:
  - `group_invites`: inbound and outbound pending/accepted/declined/expired group invites, tracking unique `invite_id`, `group_id`, `group_name`, inviter/invitee info, serialized `proof`, serialized `snapshot`, `expires_at`, and `status`.
  - `group_events`: append-only log of verified group events (`event_id` unique, `group_id`, `event_type`, `actor_key_id`, `target_key_id`, payload fields, `timestamp_unix_ms`, `received_at`). Also tracks consumed `invite_id` values (seeded from `base_snapshot.consumed_invite_ids`) so removed members cannot replay unexpired invites.
  - `dm_requests`: inbound and outbound DM requests (`request_id` unique, `peer_id`, `shared_group_id`, `direction`, `status` in `pending`/`accepted`/`declined`, timestamps).
  - `message_deliveries`: per-recipient delivery status for outgoing messages (`message_id`, `peer_id`, `status` in `pending`/`sent`/`failed`, `error_message`, `updated_at`, unique `(message_id, peer_id)`).
  - `control_outbox`: generic durable retry queue for outbound signed peer control RPCs and background `GetServerKey` verification tasks (`id`, `rpc_type`, `peer_id`, `dedupe_key`, `payload`, `attempts`, `next_attempt_at`, `max_retry_until`, `last_error`, `created_at`, `updated_at`).

### Data flow
- Security model: TLS + hybrid PQ `SignedEnvelope` (`mldsa65-ed25519-v1`) + admin-signed `GroupSnapshot` + signed `group_events`.
  - Rejected: MLS or Sender Keys in this plan, because decentralized MLS without a central Delivery Service adds high split-brain and library complexity, and payload E2EE should be unified across DMs and groups in `docs/deltas/message-encryption.md`.
  - Rejected: shipping the full signed event log in `DeliverGroupInvite`, because ML-DSA-65 signatures are ~3.3 KB each and ~40 events would exceed `peerclient.MaxBodyBytes` (128 KB). One admin-signed `GroupSnapshot` is ~10 KB for 50 members.
- Topology: full-mesh fan-out from the sender's server directly to every other active member's server.
  - Rejected: host-relayed (hub-and-spoke) fan-out, because creator downtime halts the entire group and leaving requires host migration.
- Roles and authorization:
  - Multiple admins are allowed.
  - Admins can invite their 1-on-1 contacts, rename the group, promote members to admin, remove non-admin members, and step down from admin.
  - Admins cannot remove or demote other admins.
  - Any member can leave at any time. If the last admin leaves while other members remain, they must nominate a successor in `MEMBER_LEFT`; the nominee becomes admin automatically without consent.
- Join consent, peer verification, and bootstrap:
  - An admin invites a 1-on-1 contact by sending `DeliverGroupInvite` with a signed `GroupInviteProof` (7-day TTL, single-use `invite_id`) and an admin-signed `GroupSnapshot` (carrying `included_event_ids` and unexpired `consumed_invite_ids`).
  - Inbound `DeliverGroupInvite` requires `is_contact = 1` and `key_verified = 1`, and verifies both `proof` and `snapshot` signatures before storing the invite.
  - When the invitee accepts, their server verifies the inviter's signature on `GroupSnapshot`, creates the local group conversation seeded with that `base_snapshot` (and its `consumed_invite_ids`), inserts unknown roster members as referenced peers (`is_contact = 0`, `key_verified = 0`, `expected_key_id`), queues background `GetServerKey` verification via `control_outbox` (promoting each to `key_verified = 1` + `peer_keys` once `KeyID(public_key) == expected_key_id`), and fans out `MEMBER_JOINED` (embedding `GroupInviteProof`) via `control_outbox`.
  - Inbound `DeliverGroupEvent` always requires `env.key_id == actor_key_id` (authenticated by `SignedEnvelope`; no redundant inner `event_signature`). For `MEMBER_JOINED` from an unknown `env.key_id`, the receiver bootstraps trust by validating `invite_proof` against a known admin (`inviter_key_id`) in `group_id` (signature, expiry, unused `invite_id`, and `invitee_key_id == env.key_id == actor_key_id`), verifying the joiner's public key via `GetServerKey(invitee_base_url)` against `invitee_key_id`, and then verifying the outer `SignedEnvelope`.
  - If an inbound `DeliverGroupEvent` or `DeliverGroupMessage` arrives from a referenced peer still at `key_verified = 0`, the receiver attempts on-demand `GetServerKey` (or returns `CodeUnavailable` so the sender retries).
  - `DeliverGroupEventResponse` from a known admin (such as the inviter) may include a fresh signed `GroupSnapshot` so the joiner reconciles join-time races without trusting any unsigned roster data. When reconciliation reveals members not present in the joiner's initial invite snapshot, the joiner enqueues `DeliverGroupEvent(MEMBER_JOINED)` to those newly discovered members via `control_outbox`.
  - New members see messages from join onward (no history backfill).
- Deterministic state fold:
  - Every server uses one uniform fold: start from `conversations.base_snapshot` (the creator's initial 1-member snapshot at creation, or the newest verified admin-signed `GroupSnapshot` received on invite/join), then fold all valid `group_events` whose `event_id` is not in `base_snapshot.included_event_ids`, ordered by `(timestamp_unix_ms, event_id)`, re-checking `actor_key_id` authorization at each step (no timestamp cutoff, avoiding clock-skew or delayed-event drops).
  - `GROUP_RENAMED` uses last-writer-wins; `MEMBER_LEFT` wins over concurrent role edits; once a member is admin, any later `MEMBER_REMOVED` targeting them is ignored; a single-use `invite_id` cannot re-add a previously removed member (re-joining requires a fresh `invite_id`).
  - Receiving `MEMBER_REMOVED` targeting self sets `conversations.left_at` (read-only local history).
- Group messaging, retries, and failure handling:
  - `SendMessage` rejects groups with `left_at IS NOT NULL`. `DeliverGroupMessage` verifies the sender is a verified (`key_verified = 1`) active member of `group_id` and local `left_at IS NULL`.
  - Group chat messages fan out through `outbox` (24-hour window, 2s to 15m exponential backoff) with per-recipient rows in `message_deliveries`. Overall message status aggregates across recipients (`sent` when all sent, `pending` while any pending, `failed` when none pending and at least one failed). `RetryMessage` is allowed whenever `failed_count > 0` (even if other recipients are still `pending`) and re-enqueues only `failed` recipients.
  - Membership events, group invites, DM requests, and offline `GetServerKey` checks use `control_outbox` (7-day window, 2s to 15m exponential backoff).
  - When delivering to a Stage 1 peer (`key_verified = 0`, `expected_key_id != ""`), both `outbox` and `control_outbox` run inline `GetServerKey` (promoting on match) or treat the missing key as transient (`CodeUnavailable` / retry with backoff) rather than failing permanently.
  - Both `outbox` and `control_outbox` share one `isPermanentPeerError` classifier that treats `connect.CodeUnimplemented` and `connect.CodeFailedPrecondition` as permanent (while transient states use `CodeUnavailable`) so calls to older servers or rejected invites fail immediately instead of retrying.
  - Consecutive delivery failures increment `peers.consecutive_failures` (reset on any successful delivery) to drive the quiet `Unreachable` hint in the Members panel.
- DM requests for group-only peers:
  - Both servers verify that the two peers share an active `shared_group_id` and are verified (`key_verified = 1`).
  - Accepting calls `RespondDirectMessage(accepted=true)` via `control_outbox`, promotes `peers.is_contact = 1`, and creates the 1-on-1 DM conversation on both sides.
  - If a server receives `RequestDirectMessage` from a peer to whom it already has a pending outbound DM request, it auto-accepts and promotes both sides cleanly.
  - Declining marks the request `declined` locally with no network response and silently ignores repeat requests from that peer.
- Identity display:
  - Group snapshots never overwrite a local 1-on-1 contact's display name.
  - The UI always shows each member's server domain alongside their display name to prevent impersonation.

### Technology
Zero new Go or npm dependencies. Reuse `internal/peercrypto`, Connect/gRPC, pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`), Goose migrations, sqlc, React 19, Tailwind CSS v4 (`--wk-*` tokens), TanStack Query, and inline SVG icons.

### Performance
- 50-member hard cap per group, enforced on both send (invite/join) and receive.
- Compact rosters carry `key_id` fingerprints (~43 bytes each, ~7 KB total for 50 members) instead of raw ~2 KB ML-DSA-65 public keys, staying well below `peerclient.MaxBodyBytes` (128 KB). Full public keys are fetched and verified against `key_id` via `GetServerKey`.
- Bounded 8-worker concurrency pools for both `outbox` and `control_outbox`.

### Delivery
- Deploy order: mixed-version safe. Older servers return `Unimplemented` on `DeliverGroupInvite` and other new `PeerService` RPCs, which the sender surfaces as a permanent error rather than retrying.
- Flag: Not relevant: single self-hosted binary per owner.
- Rollback: `git revert` for code. The database migration is additive; however, rolling back a server that already joined groups requires down-migrating or deleting `peers` where `is_contact = 0` so an older binary does not expose group-only peers as 1-on-1 contacts.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow" (one commit per step on the feature branch), "Documentation".

## Steps
- [x] 1. Schema migration, sqlc queries, protobuf contracts, and 3-stage peer trust boundary (MR)
  - Done when: Goose migration `00002_group_chat.sql` migrates up and down cleanly with pure-Go SQLite; sqlc and buf codegen succeed; `clientServiceAdapter` and `peerServiceAdapter` embed `Unimplemented*` for new RPCs until implemented; peer trust boundary is enforced (`ListContacts` filters `is_contact = 1`, `DeliverMessage` rejects `is_contact = 0`, `AcceptInvite`/`RedeemInvite` promote `is_contact = 1` and clear `expected_key_id`, `RemoveContact` returns `NotFound` for `is_contact = 0` and preserves `peer_keys` when downgrading a peer in any group conversation); existing DM tests pass.
  - Checks: `make gen && make lint && make test`
- [x] 2. `control_outbox` worker and signed group membership engine (MR)
  - Needs: 1
  - Done when: unit and integration tests cover `control_outbox` retries/backoff (7-day window, 8-worker pool, Stage 1 `key_verified = 0` inline/transient handling, shared `isPermanentPeerError` treating `CodeUnimplemented` and `CodeFailedPrecondition` as permanent), group creation, signed `GroupInviteProof` (7-day TTL, single-use `invite_id`, domain-separated `suite_id` signing), admin-signed `GroupSnapshot` (carrying `included_event_ids` and unexpired `consumed_invite_ids`, ~10 KB for 50 members), inbound `DeliverGroupInvite` `is_contact = 1` + signature verification, invite accept/decline, `MEMBER_JOINED` unknown-key bootstrap + async `GetServerKey` verification (promoting `key_verified = 0` -> `1` and populating `peer_keys`), uniform `base_snapshot + group_events` fold excluding `included_event_ids` (including out-of-order/clock-skewed events, admin non-removal, step-down, self-removal setting `left_at`, re-join with fresh `invite_id`, and last-admin successor handoff), 50-member cap on send and receive, `DeliverGroupEventResponse` admin-signed snapshot reconciliation + fan-out of `MEMBER_JOINED` to newly discovered concurrent joiners, `SendMessage` guarding `kind = 'group'` with `CodeUnimplemented` until Step 3, `ListConversationsWithDetails` populating `Conversation.peer` only for `kind = 'dm'`, `ClientService` membership RPCs, and `SubscribeEvents` (`group_updated`, `group_invite_received`, `group_invite_updated`) (stories 1, 2, 4, 5, 6, 8).
  - Checks: `make gen && make lint && make test`
- [x] 3. Group messaging fan-out, per-recipient deliveries, and `RetryMessage` (MR)
  - Needs: 2
  - Done when: tests cover full-mesh `DeliverGroupMessage` fan-out via `outbox` (using shared `isPermanentPeerError` with `CodeUnimplemented`/`CodeFailedPrecondition` permanent and Stage 1 `key_verified = 0` transient handling), active-member + `key_verified = 1` + `left_at IS NULL` checks on send and receive, `message_deliveries` status aggregation (`pending`/`sent`/`failed`), `GetMessageDeliveries`, `RetryMessage` retrying failed recipients whenever `failed_count > 0`, `peers.consecutive_failures` tracking, system event messages (`direction = 'incoming'`, `sender_peer_id = NULL`, `is_system = 1`), and `SubscribeEvents` (`message_delivery_changed`) (stories 3, 8).
  - Checks: `make gen && make lint && make test`
- [x] 4. In-app Signal-style DM requests for group-only peers (MR)
  - Needs: 2
  - Done when: tests cover `RequestDirectMessage`, `RespondDirectMessage`, `SendDMRequest`, `ListDMRequests`, `RespondDMRequest`, and `SubscribeEvents` (`dm_request_received`, `dm_request_updated`); both servers enforce verified shared group membership; accept promotes `is_contact = 1` and creates DM conversations on both sides; simultaneous mutual requests auto-accept cleanly; decline is silent locally and blocks repeat requests; local contact display names are never overwritten by group snapshots (story 7).
  - Checks: `make gen && make lint && make test`
- [x] 5. Calm PWA UI for groups, Members panel, and pending invites/DM requests (MR)
  - Needs: 3, 4
  - Done when: Vitest tests and production build pass for group chat list items (rounded-square avatars, sender-prefixed previews), collapsible pending group invites and DM requests section, new group dialog, `N members` header, collapsible flat Members panel (Your server first, badges, `Unreachable` hint, on-demand member/admin/leave/DM-request actions), thread sender+domain headers, quiet system events, and inline partial delivery status with retry and per-member details (stories 1-7).
  - Checks: `make gen && make lint && make test && make build`
- [ ] 6. Multi-server E2E tests and Diataxis documentation (MR)
  - Needs: 5
  - Done when: Go E2E tests verify 3+ server group lifecycle (create, invite, accept, message fan-out, partial offline delivery and retry, promote, remove, step-down, last-admin leave with successor, group-only DM request accept and silent decline); affected Diataxis docs in `docs/` and `docs/README.md` are updated (stories 1-8).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 7. Delete this plan (MR)
  - Needs: 1, 2, 3, 4, 5, 6
  - Done when: useful decisions moved to code comments or the MR description; deferred work (pinned notes, >7-day `SyncGroupEvents` catch-up, attachments, search, unread badges) has issues or delta plans; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `domain-migration`: `PeerService`, `peers.base_url`, and outbound control queue. Agreed: accepted with a note (`group-chat` adds `control_outbox`, which `domain-migration` can reuse; `domain-migration` must cover `is_contact = 0` peers).
- `key-rotation`: `PeerService`, `peers`/`peer_keys`, `group_events.actor_key_id`, and outbound control queue. Agreed: accepted with a note (`group-chat` adds `control_outbox`, which `key-rotation` can reuse; `key-rotation` must fan out to `is_contact = 0` peers and resolve rotated keys in `group_events.actor_key_id`).
- `message-encryption`: `PeerService` message delivery and `messages` storage. Agreed: ordered (`message-encryption` comes after `group-chat`).
