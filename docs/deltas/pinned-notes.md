---
status: draft
---
# Pinned notes

## Goal
Add a single shared pinned note banner per group chat (deferred from the group chat UI mockups) using a calm, non-intrusive design.

Out of scope: pinning individual chat messages, multiple pinned notes per group, pinned notes in 1-on-1 DMs (unless expanded during grilling), and rich Markdown/file content in notes.

## Users

### Jobs to be done
- Group admin (owner): keep one short reference note (links, rules, meeting time) visible at the top of a group chat and clear or update it when needed.
- Group member (owner): read the current pinned note at a glance or collapse it so it stays out of the way of messages.

### User stories
1. As a group admin, I want to set, edit, or clear a group's pinned note, so that members have key context without scrolling through old messages.
2. As a group member, I want to see the pinned note as a quiet banner at the top of the group thread and collapse or dismiss it locally, so that it never interrupts reading or composing messages.
3. As a group member, I want pinned note changes to sync to all active member servers and converge deterministically when edited concurrently.

### Experience
Calm Technology adaptation of the group mockups:
- Quiet single-line banner under the group header showing the note preview; clicking expands full text or opens edit controls for authorized roles.
- Collapsing/dismissing stores preference locally and resets quietly only when the note content changes (open question).
- Optional subtle system event in the thread when a note changes (open question; no toast or modal popups).

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service ClientService {
  rpc SetGroupPinnedNote(SetGroupPinnedNoteRequest) returns (SetGroupPinnedNoteResponse);
}

message SetGroupPinnedNoteRequest {
  string conversation_id = 1;
  string pinned_note = 2; // empty string clears the note
}

message SetGroupPinnedNoteResponse {
  Conversation conversation = 1;
}
```

- `Conversation`: add `pinned_note` (and optional `pinned_note_updated_at_unix_ms` / author attribution).
- `PeerService`: either extend `DeliverGroupEvent` with a new `event_type` (`GROUP_PINNED_NOTE_UPDATED`) or add a dedicated RPC.

### Data model
Proposed:
- `conversations`: add `pinned_note TEXT NOT NULL DEFAULT ''` (and optional updated timestamp/author fields).
- If reusing `group_events`: update the `CHECK` constraint on `group_events.event_type` (note SQLite table rebuild required in Goose migration) and store the note payload on `group_events`.
- Optional local UI state (client storage or DB column) for collapsed/dismissed state.

### Data flow

Proposed:

```
admin PWA --SetGroupPinnedNote--> local server
local server: validate length + role, update conversation, persist signed event
local server --control_outbox--> all active group members
remote server: verify sender role, fold event (LWW by timestamp_unix_ms, event_id), emit group_updated
```

### Technology
Proposed: reuse `control_outbox`, `internal/group` (`Fold`), Connect/gRPC, React 19, and Tailwind CSS v4 (`--wk-*` tokens). Zero new dependencies planned.

### Performance
Proposed: cap pinned note length (e.g. 500-2000 bytes) so event payloads stay small and well below `peerclient.MaxBodyBytes` (128 KB).

### Delivery
- Deploy order: mixed-version safe if older servers reject unknown `event_type` cleanly; requires checking `isPermanentPeerError` behavior so updates to older servers do not stall `control_outbox`.
- Flag: proposed none.
- Rollback: `git revert` for code; additive columns or down-migration remove pinned note fields.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Open questions
- Authorization: admins only, or any group member? (blocks 1, 2)
- Scope: group chats only, or 1-on-1 DMs as well? (blocks 1, 2)
- Transport: reuse `DeliverGroupEvent` (requires `group_events.event_type` CHECK constraint migration and careful mixed-version handling) vs a dedicated `PeerService` RPC? (blocks 1)
- Length limit and formatting: plain text only vs limited links/newlines? (blocks 1, 2)
- System event in thread: emit a quiet centered event on change or update only the banner? (blocks 2)
- Dismiss/collapse behavior: persist per conversation locally, and re-show on edit or stay collapsed? (blocks 2)
- Encryption: should pinned note content be encrypted alongside message bodies in `message-encryption`? (blocks 1)

## Steps
- [ ] 1. Schema migration, protobuf contracts, and signed pinned note sync (MR)
  - Done when: unit and integration tests cover permission checks, length validation, concurrent LWW convergence, and clearing the note (stories 1, 3).
  - Checks: `make gen && make lint && make test`
- [ ] 2. Calm pinned note banner UI, E2E test, and Diataxis documentation (MR)
  - Needs: 1
  - Done when: Vitest and Go E2E tests verify setting, editing, collapsing, clearing, and cross-server syncing of a group pinned note; affected Diataxis docs updated (stories 1-3).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `group-chat-security-hardening`: `group_events.event_type` CHECK constraint, signed event validation, and `GroupSnapshot` fields. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `message-encryption`: pinned note content stored in SQLite and sent across `PeerService` / `ClientService`. Agreed: to be settled during grilling.
- `group-sync`: if pinned note uses `group_events`, `GroupSnapshot` and `SyncGroupEvents` must carry it. Agreed: to be settled during grilling.
