---
status: draft
---
# Unread badges

## Goal
Track the owner's read position per conversation on the server and display calm unread count badges in the chat list and optional tab/app indicator.

Out of scope: sending read receipts to remote peers (privacy-first default; never expose read state over `PeerService` unless requested separately) and push notifications.

## Users

### Jobs to be done
- Owner: see which conversations have new incoming messages since last reading, across multiple devices and sessions.
- Owner: open a conversation and see the unread indicator clear quietly without jarring animations or forced scroll jumps.

### User stories
1. As an owner, I want each conversation in the chat list to show a quiet unread count when new messages arrive while it is not open, so that I can prioritize replies at a glance.
2. As an owner, I want my read state stored on my server, so that reading a conversation on my phone clears the badge on my laptop too.
3. As an owner, I want an optional "Mark as unread" action (open question), so that I can leave a conversation flagged to return to later.

### Experience
Calm Technology principles:
- Quiet, low-contrast pill badge with numeric count (or dot when muted/high count, e.g. `99+`) in the chat list row.
- Subtle "New messages" divider inside the thread when opening a conversation with unread messages.
- No flashing badges, no loud color saturation, and no sound/modal interruptions.

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service ClientService {
  rpc MarkConversationRead(MarkConversationReadRequest) returns (MarkConversationReadResponse);
}

message MarkConversationReadRequest {
  string conversation_id = 1;
  string last_read_message_id = 2; // optional: defaults to latest message
}

message MarkConversationReadResponse {
  Conversation conversation = 1;
}
```

- `Conversation`: add `unread_count` and `last_read_message_id`.
- `SubscribeEventsResponse`: add `conversation_read_updated` (or reuse `conversation_updated`) so other open tabs/devices clear badges immediately.

### Data model
Proposed:
- `conversations`: add `last_read_message_id INTEGER REFERENCES messages (id) ON DELETE SET NULL` (nullable; `NULL` means none read yet, or initialize existing conversations to latest message on migration so upgrading owners do not suddenly see every old message as unread).
- Compute `unread_count` from `messages` where `conversation_id = ?`, `id > COALESCE(last_read_message_id, 0)`, `direction = 'incoming'`, and `is_system = 0` (open question whether system events count as unread).

### Data flow

Proposed:

```
incoming message stored -> unread_count increments on Conversation list + SSE event
owner views conversation at bottom (tab focused) --MarkConversationRead--> local server
local server: advance last_read_message_id monotonically (never move backward unless explicit mark-unread)
local server --> SSE event -> all owner sessions clear badge
```

### Technology
Proposed: reuse SQLite schema, `events` SSE broker, Connect/gRPC, React 19, and Tailwind CSS v4 (`--wk-*` tokens). Zero new dependencies planned.

### Performance
Proposed: index `(conversation_id, id)` already exists (`idx_messages_conversation_id_desc`), so counting unread messages per conversation is a bounded index scan; verify query cost for owners with many conversations and long histories.

### Delivery
- Deploy order: local owner feature only; no `PeerService` changes required.
- Flag: proposed none.
- Rollback: `git revert` for code; additive column `last_read_message_id` is safe to leave or drop.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "Commit-per-step workflow", "Documentation".

## Open questions
- Migration default for existing conversations: mark all existing messages read on upgrade so badges start at zero? (blocks 1)
- Do quiet system events (`is_system = 1`, e.g. member joined/left) increment unread count? (blocks 1)
- When does a conversation auto-mark read: immediately on open, only when scrolled to bottom, and only when the browser tab is visible/focused? (blocks 2)
- Include a "Mark as unread" action in v1? (blocks 1, 2)
- Update browser document title (`(2) Wicket`) or PWA App Badging API (`navigator.setAppBadge`), or keep counts inside the chat list only? (blocks 2)
- Should pending group invites and DM requests contribute to any top-level badge? (blocks 2)

## Steps
- [ ] 1. Schema migration, unread count queries, `MarkConversationRead` RPC, and SSE event (MR)
  - Done when: unit and integration tests cover monotonic read cursor updates, existing-conversation migration default, outgoing/system message exclusion rules, and multi-session SSE sync (stories 1, 2).
  - Checks: `make gen && make lint && make test`
- [ ] 2. Calm unread badge UI, auto-read trigger, unread divider, and Diataxis documentation (MR)
  - Needs: 1
  - Done when: Vitest tests verify chat list badges, clearing on view/focus, multi-tab sync via SSE, and the optional unread divider; affected Diataxis docs updated (stories 1-3).
  - Checks: `make gen && make lint && make test && make build`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`
