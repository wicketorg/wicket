---
status: draft
---
# Message search

## Goal
Let the owner search conversations, contacts, group members, and message history quickly inside the Wicket PWA.

Out of scope: cross-server federated search (search is strictly local to the owner's own history), full-text indexing of binary attachment contents (`docs/deltas/file-attachments.md`), and semantic/AI search.

## Users

### Jobs to be done
- Owner: find a past message, link, contact, or group quickly without scrolling through long threads.
- Operator: keep search index storage and query latency bounded on a low-resource self-hosted server.

### User stories
1. As an owner, I want to search message text across all conversations or inside the current conversation, so that I can jump directly to a matching message.
2. As an owner, I want to filter the chat list by contact name, group name, or server domain, so that I can open the right conversation with minimal typing.
3. As an owner, I want search results to show conversation context, sender attribution, timestamp, and a highlighted snippet, so that I can recognize the right result before clicking.

### Experience
- Quiet search entry in the chat list header (and optional keyboard shortcut) plus an in-conversation search bar.
- Results jump to the matching message inside the thread and highlight it briefly without jarring animations.
- Empty and loading states are calm and clear; no search request runs on empty input.

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service ClientService {
  rpc SearchMessages(SearchMessagesRequest) returns (SearchMessagesResponse);
}

message SearchMessagesRequest {
  string query = 1;
  string conversation_id = 2; // optional: scope to one conversation
  int32 limit = 3;
  string page_token = 4;
}

message SearchMessagesResponse {
  repeated SearchMessageResult results = 1;
  string next_page_token = 2;
}

message SearchMessageResult {
  Message message = 1;
  string conversation_name = 2;
  string snippet = 3;
}
```

### Data model
Proposed (depends on `message-encryption` threat model):
- If plaintext stays readable by the server: SQLite FTS5 virtual table (`messages_fts`) kept in sync via triggers on `messages` (excluding `is_system = 1` or configurable).
- If `message-encryption` adopts true client-side E2EE: server cannot index plaintext; search must move to client-side indexing (in-memory or encrypted IndexedDB) after browser decryption.

### Data flow

Proposed (server-side FTS5 option):

```
PWA (debounced query) --SearchMessages--> local server
local server: query messages_fts (scoped by conversation_id if set), paginate
local server --> PWA: snippets + message metadata
PWA: jump to selected message_id in thread
```

### Technology
Proposed: pure-Go `modernc.org/sqlite` (verify FTS5 availability with `CGO_ENABLED=0`) if server-side; browser Web Worker / IndexedDB if client-side E2EE is chosen.

### Performance
Proposed: debounce input (e.g. 150-250 ms), cap result page size (e.g. 50), avoid full-table `LIKE` scans on large histories, and keep indexing incremental so message delivery latency is unaffected.

### Delivery
- Deploy order: local owner feature only; no `PeerService` changes required.
- Flag: proposed none.
- Rollback: `git revert` for code; an FTS5 index table is derived data and can be dropped cleanly.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Open questions
- Dependency on `message-encryption`: will message bodies remain plaintext to the server (allowing SQLite FTS5) or become client-side E2EE (requiring browser-side search)? (blocks 1, 2)
- Does `modernc.org/sqlite` build with FTS5 enabled under `CGO_ENABLED=0` in this repo's pinned version? (blocks 1)
- Ranking and matching semantics: exact phrase, prefix matching, case/diacritic folding, and inclusion of system events? (blocks 1)
- Filters: conversation scope, sender, date range, or only plain query text in v1? (blocks 1, 2)
- Thread jump-to-message: does `ListMessages` need an "around message ID" cursor so clicking an old search result loads surrounding context? (blocks 1, 2)

## Steps
- [ ] 1. Search index design, query RPC, and around-message loading (MR)
  - Done when: unit and integration tests cover search matching, conversation scoping, pagination, escaping special query syntax, and deletion cleanup (stories 1, 3).
  - Checks: `make gen && make lint && make test`
- [ ] 2. PWA search UI, jump-to-message flow, and Diataxis documentation (MR)
  - Needs: 1
  - Done when: Vitest tests verify chat list filtering, message search results, jump-to-message highlighting, and empty states; affected Diataxis docs updated (stories 1-3).
  - Checks: `make gen && make lint && make test && make build`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `message-encryption`: encrypted message bodies prevent plaintext server-side FTS5 indexing and may require client-side search instead. Agreed: to be settled during grilling.
