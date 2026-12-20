---
status: draft
---
# Domain migration

## Goal
Move a server from `old.example` to `new.example` with the same key, without contacts linking again.

Out of scope: key rotation (`docs/deltas/key-rotation.md`).

## Users

### Jobs to be done
- Owner: keep all contacts, conversations, and history after the server moves to a new domain.
- Operator: move one instance to a new domain and keep it reachable during the move.
- Contact: a remote Wicket instance that must update the address of a known contact only when the contact's key signs the move.

### User stories
1. As an operator, I want to announce a move from the old URL to the new URL, so that all contacts update the address.
2. As a contact, I want to accept a new URL only from a statement signed by the known key and only when the new URL serves the same key, so that nobody can redirect a contact.
3. As a contact, I want history and conversations to stay after the address changes.
4. As an owner, I want my server to accept envelopes addressed to the old URL for a grace period, so that messages in transit are not lost.
5. As an owner, I want to sign in on the new domain (see open questions).

### Experience
- Operator trigger: open question.
- Agreed (from security hardening): until a signed migration exists, AcceptInvite and RedeemInvite refuse the same key at another URL: "Already a contact at another URL".

## Decisions

Agreed (from security hardening): the key is the peer identity. `base_url` is only an address. Hooks already in place:
- `peer.Service.IsOwnAudience` is the one place that decides accepted audiences (today `== publicURL`). Peer and messaging use it, also for response audience checks.
- AcceptInvite and RedeemInvite refuse a known key at another URL.

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service PeerService {
  rpc MigrateDomain(SignedEnvelope) returns (SignedEnvelope);
}

message DomainMigration {
  string old_base_url = 1;
  string new_base_url = 2;
}
```

```go
// During the grace period: audience == publicURL || audience == previousURL.
func (s *Service) IsOwnAudience(audience string) bool
```

### Data model
Proposed:
- Contact side: update `peers.base_url` in place, so that history and conversations stay. No schema change.
- Server side: the previous URL, the end of the grace period, and the signed statement. Storage (config or DB): open question.
- Delivery queue for MigrateDomain: `control_outbox` now exists from `group-chat` and can be reused for outbound signed control RPCs (7-day retry window).

### Data flow

Proposed:

```
server: sign "old.example -> new.example" with its key
control_outbox --MigrateDomain(statement)--> each contact, with retries
contact: verify signature with the pinned key
contact --GetServerKey--> new.example: same key? else refuse
contact: update peers.base_url in place
server: accept audience = old OR new URL until the grace period ends
```

### Technology
Not relevant: uses the existing peercrypto envelope and GetServerKey.

### Performance
Not relevant: one outbound request per contact per migration.

### Delivery
- Deploy order: both sides need the new RPC. The operator must keep the old domain reachable during the grace period.
- Flag: proposed none.
- Rollback: `git revert`. A migration that contacts already applied cannot be rolled back without a second migration.
- Repo rules (AGENTS.md): "Commit-per-step workflow", "Codegen", "Strict linting".

## Open questions
- WebAuthn RP ID: passkeys are bound to the domain, so the owner's passkeys do not work on the new domain. How does the owner sign in after the move (register again through `wicket recover`, WebAuthn related origins, other)? (blocks 1, 2)
- RPC and message names, and the statement shape. (blocks 1, 2)
- Delivery queue: reuse `control_outbox` (added by `group-chat`), or change its retry window/behavior for migrations? (blocks 2)
- Grace period length. (blocks 1)
- Operator trigger: a CLI command, or config with the previous URL? Where the server stores the previous URL and statement. (blocks 1)
- TLS and ACME for both names during the grace period. (blocks 2)
- Contacts that are offline for the whole grace period: refuse, or let them catch up (for example a statement served on the old URL)? (blocks 2)
- Contacts on old versions that do not know MigrateDomain. (blocks 2)

## Steps
- [ ] 1. Operator trigger and signed migration statement; IsOwnAudience accepts the previous URL during the grace period (MR)
  - Done when: tests show the trigger stores a statement that verifies with the server key and names the old and new URL; the server accepts envelopes addressed to the old or new URL during the grace period and refuses the old URL after it (stories 1, 4).
  - Checks: `make gen && make lint && make test`
- [ ] 2. MigrateDomain delivery; contact checks the key on the new URL and updates base_url (MR)
  - Needs: 1
  - Done when: tests show a contact updates `base_url` and keeps its conversations for a valid statement, refuses a bad signature, and refuses when the new URL serves another key; e2e messaging works after a migration (stories 2, 3).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the commit description; deferred work has a delta plan; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `group-chat-security-hardening`: `GetServerKey` URL binding, `peers.base_url`, `group_pending_peers`, and `control_outbox.rpc_type` CHECK constraint. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `group-chat`: `PeerService`, `peers.base_url`, and outbound control queue. Agreed: accepted with a note (`group-chat` adds `control_outbox`, which this plan can reuse; this plan must also cover `peers.is_contact = 0` group-only peers).
- `group-sync`: `peers.base_url` resolution when a peer moved domains while the local server was offline. Agreed: to be settled during grilling.
