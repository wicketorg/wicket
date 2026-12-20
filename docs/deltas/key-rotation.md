---
status: draft
---
# Key rotation

## Goal
Rotate a server's peer signing key without contacts linking again.

Out of scope: domain migration (`docs/deltas/domain-migration.md`).

## Users

### Jobs to be done
- Owner: keep chatting with all contacts after the server key changes.
- Operator: replace the server key (routine, or after a suspected leak) with one action.
- Contact: a remote Wicket instance that must accept the new key only when the change is proven to come from the old key holder.

### User stories
1. As an operator, I want to trigger a rotation, so that the server gets a new signing key and all contacts learn it.
2. As a contact, I want to accept a new key only from a statement that the old key and the new key both sign, so that nobody can replace a known contact's key.
3. As a contact, I want messages signed by the old key to verify for a grace period, so that messages in transit are not lost.
4. As a contact that was offline during the rotation, I want to catch up, so that I do not need to link again.
5. As an owner, I want to see that a contact's key changed and was verified, so that I know about the change.

### Experience
- Rotation trigger: open question (CLI or PWA).
- Proposed chat event: "<contact>'s server key changed (verified)".
- Agreed (from security hardening): a key change without a signed rotation stays refused: "Contact key changed; remove the contact and link again".

## Decisions

Agreed: the key is the peer identity. A key change that a signed rotation does not announce is refused.

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
service PeerService {
  rpc RotateKey(SignedEnvelope) returns (SignedEnvelope);
}

message KeyRotation {
  string suite_id = 1;
  string old_key_id = 2;
  bytes new_public_key = 3;
  bytes old_signature = 4; // over the statement, by K1 (continuity)
  bytes new_signature = 5; // over the statement, by K2 (possession)
}

message GetServerKeyResponse {
  string suite_id = 1;
  bytes public_key = 2;
  string base_url = 3;
  bytes signature = 4;
  KeyRotation rotation = 5; // last rotation, for catch-up
}
```

The outer SignedEnvelope (signed by K1) plus two inner signatures may be redundant. Pick one design.

Pre-rotation (if accepted): each key commits now to the hash of the next key, and `KeyRotation` must reveal a key that matches the commitment.

### Data model
Existing: `server_keys.is_active` marks the active key; `peer_keys` can hold several keys per peer.
Proposed additions:
- `server_keys.retired_at` (nullable): when the old key stops signing.
- `peer_keys.valid_until` (nullable): end of the grace period for a contact's old key.
- Storage of the signed rotation statement (server side, for catch-up): open question.
- Delivery queue for RotateKey: `control_outbox` now exists from `group-chat` and can be reused for outbound signed control RPCs (7-day retry window).
- Pre-rotation (if accepted): a next-key hash column on both tables.

### Data flow

Proposed:

```
operator: trigger rotation
server: make K2; sign "K1 -> K2" with K1 and K2; K2 active, K1 retired_at = now
control_outbox --RotateKey(statement)--> each contact, with retries
contact: verify both signatures and K1 == pinned key; pin K2; K1 valid_until = now + grace
contact: emit chat event
contact (missed it) --GetServerKey--> server: K2 + statement -> same checks
```

### Technology
Not relevant: uses the existing peercrypto suites. KEK encryption (if accepted): stdlib AES-GCM.

### Performance
Not relevant: one outbound request per contact per rotation.

### Delivery
- Deploy order: both sides need the new RPC. Contacts on old versions: open question.
- Flag: proposed none.
- Rollback: `git revert`; the proposed migration only adds nullable columns and a queue.
- Repo rules (AGENTS.md): "Commit-per-step workflow", "Codegen", "Strict linting", "No-CGO SQLite".

## Open questions
- Rotation trigger: CLI on the DB (like `wicket recover`) or an owner action in the PWA? (blocks 1)
- Statement design: outer envelope plus two inner signatures, or one of them? RPC and message names. (blocks 1, 2)
- Where the server stores the signed statement for catch-up. (blocks 1)
- Delivery queue: reuse `control_outbox` (added by `group-chat`), or change its retry window/behavior for rotations? (blocks 2)
- Grace period length: 7 days proposed. (blocks 2)
- What makes an offline contact learn K2? Today a K2-signed DeliverMessage with an unknown key_id is refused. Should that refusal make the contact call GetServerKey? (blocks 2)
- K2-signed messages that a contact refuses before it learns K2: does the sender retry them, and for how long? (blocks 2)
- Message order against the rotation statement: what if K2 messages arrive before RotateKey? (blocks 2)
- Contacts on old versions that do not know RotateKey: refuse, retry later, or require them to link again? (blocks 2)
- Two rotations before a contact catches up: send the chain of statements, or refuse? (blocks 2)
- Stolen key limit: an attacker with K1 can also sign "K1 -> attacker key". Add pre-rotation now or later? (blocks 1, 2)
- KEK encryption of `server_keys.private_key` (an env key, for example `WICKET_KEY_ENCRYPTION_KEY`): it protects backups and volume snapshots, but a lost KEK loses the server identity. Do it, and in this plan? (blocks 1)
- Chat event text. (blocks 2)

## Steps
- [ ] 1. Schema change and rotation trigger: new key, signed statement, old key retired (MR)
  - Done when: tests show a triggered rotation makes K2 active and stores a statement that verifies as the chosen design requires (story 1).
  - Checks: `make gen && make lint && make test`
- [ ] 2. RotateKey delivery, contact pins K2 with a grace period for K1, catch-up, chat event (MR)
  - Needs: 1
  - Done when: tests show a contact accepts a valid statement and refuses one with a bad signature; a K1 message verifies during the grace period and fails after it; a contact that missed RotateKey catches up; e2e messaging works after a rotation; the chat event shows (stories 2-5).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: useful decisions moved to code comments or the commit description; deferred work has a delta plan; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `group-chat-security-hardening`: `GetServerKeyResponse` fields (`base_url = 3`, `signature = 4`), `KeyID` binding `suite_id`, `group_events.actor_key_id`, and `control_outbox.rpc_type` CHECK constraint. Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `group-chat`: `PeerService`, `peers`/`peer_keys`, `group_events.actor_key_id`, and outbound control queue. Agreed: accepted with a note (`group-chat` adds `control_outbox`, which this plan can reuse; this plan must fan out rotations to `peers.is_contact = 0` group-only peers and resolve rotated keys for `group_events.actor_key_id`).
- `message-encryption`: server signing/encryption key lifecycle and `server_keys` / `WICKET_KEY_ENCRYPTION_KEY` storage. Agreed: to be settled when `message-encryption` is grilled.
- `group-sync`: `group_events.actor_key_id` and snapshot signer verification when catching up across rotated keys. Agreed: to be settled during grilling.
