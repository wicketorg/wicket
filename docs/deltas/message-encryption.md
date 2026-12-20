---
status: draft
---
# Message encryption

## Goal
Add encryption at rest and proxy-opaque encryption for 1-on-1 DMs and group messages so that storage snapshots and TLS-terminating intermediaries (such as Cloudflare) cannot read message content or conversation metadata between clients and servers.

Out of scope: group chat membership and delivery (`docs/deltas/group-chat.md`, which runs first), server signing key rotation (`docs/deltas/key-rotation.md`), and domain migration (`docs/deltas/domain-migration.md`).

## Users

### Jobs to be done
- Owner: read and send encrypted DMs and group messages from authorized devices without trusting reverse proxies, CDNs, or disk backups with plaintext.
- Operator: run a Wicket server behind a TLS-terminating proxy or on untrusted disk storage without exposing message bodies or metadata in plaintext.
- Remote peer server: exchange opaque ciphertext envelopes for DMs and groups without leaking plaintext to network intermediaries.

### User stories
1. As an owner, I want message bodies and conversation metadata stored encrypted at rest, so that a leaked database backup or volume snapshot does not expose my chat history.
2. As an owner, I want messages in transit between clients and servers (and between servers) to stay encrypted inside TLS, so that a TLS-terminating proxy such as Cloudflare cannot inspect message content or metadata.
3. As an owner, I want both 1-on-1 DMs and group chats to use a unified encryption model, so that security guarantees do not weaken in groups.
4. As an owner, I want to add a new device or recover access with a documented key-backup or device-enrollment flow, so that I do not permanently lose access to my history.

### Experience
- Key unlock / device enrollment UX: open question (passkey PRF extension, passphrase, recovery key, or server-side KEK).
- Proposed indicator: quiet lock/encryption status in conversation info without modal prompts on every send.

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
message EncryptedPayload {
  string cipher_suite = 1; // e.g. "x25519-mlkem768-aes256gcm-v1" or MLS ciphertext
  bytes key_material = 2;  // encapsulated key / epoch header
  bytes nonce = 3;
  bytes ciphertext = 4;    // encrypted body + metadata
}
```

- `PeerService.DeliverMessage` and `PeerService.DeliverGroupMessage`: carry `EncryptedPayload` inside `SignedEnvelope` so reverse proxies between servers see only outer authenticated routing envelopes and opaque ciphertext.
- `ClientService`: carry `EncryptedPayload` (or client-encrypted blobs) for `SendMessage`, `ListMessages`, and `SubscribeEvents` so reverse proxies between browser and server cannot read message bodies or metadata.

### Data model
Proposed:
- `messages`: store `ciphertext` (and encryption header/key version) instead of plaintext `body`, or encrypt `body` and sensitive metadata columns at rest.
- Key management tables (exact schema is an open question): device/owner encryption keys, per-conversation or per-group ratchet/epoch state, and wrapped key backups.
- Metadata minimization: decide which fields remain plaintext for routing/indexing (`conversation_id`, `created_at`) versus encrypted inside the payload (`body`, `content_type`, sender/group names).

### Data flow

Proposed (exact trust boundary is an open question):

```
sender browser (or server) -> encrypt payload + metadata -> ciphertext
client -> proxy (e.g. Cloudflare) -> sender server: opaque ciphertext
sender server --SignedEnvelope(ciphertext)--> proxy -> recipient server: opaque ciphertext
recipient server -> SQLite: stores ciphertext at rest
recipient server -> proxy -> recipient browser: opaque ciphertext -> decrypt
```

### Technology
Proposed: prefer Go stdlib (`crypto/aes`, `crypto/cipher`, `crypto/mlkem`, `crypto/ecdh`) and Web Crypto API in the browser; evaluate MLS or Sender Keys library only if true client-side group E2EE with forward secrecy and post-compromise security is chosen.

### Performance
Proposed: keep per-message overhead within `peerclient.MaxBodyBytes` (128 KB) and avoid blocking the browser main thread during bulk history decryption.

### Delivery
- Deploy order: requires protocol negotiation or capability flags so upgraded peers can detect whether a remote peer supports encrypted payloads.
- Flag: proposed none (or per-conversation encryption version negotiated on send).
- Rollback: `git revert` for code; encrypted rows written to SQLite cannot be read by an older binary without a migration or decryption step.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Open questions
- Threat model boundary: true client-to-client E2EE (browser holds decryption keys; server only stores/routes ciphertext) vs server-to-server proxy-opaque encryption + server-side encryption at rest? (blocks 1, 2, 3)
- Metadata protection scope: which metadata must be hidden from proxies like Cloudflare (message bodies only, or also conversation IDs, group names, sender IDs, message sizes/padding, and RPC paths)? (blocks 1, 2)
- Key derivation and multi-device UX: WebAuthn PRF extension (browser support limits), passphrase/recovery key, or device-to-device key transfer? (blocks 1, 3)
- Group E2EE protocol: MLS, Sender Keys, or pairwise hybrid-PQ encapsulation for <=50-member groups? (blocks 1, 2)
- Forward secrecy and post-compromise security requirements for DMs and groups (e.g. Double Ratchet / MLS epochs vs static hybrid-PQ keys). (blocks 1, 2)
- Encryption at rest for SQLite: application-layer column encryption with a KEK (`WICKET_KEY_ENCRYPTION_KEY`) vs full-DB encryption (note `AGENTS.md` requires pure-Go `modernc.org/sqlite`, `CGO_ENABLED=0`). (blocks 1)
- Migration of existing plaintext messages and backward compatibility with peers on older versions. (blocks 2, 3)

## Steps
- [ ] 1. Crypto design, key storage schema, and protobuf contracts for encrypted payloads (MR)
  - Needs: group-chat 7
  - Done when: schema migration, sqlc queries, protobuf definitions, and unit tests cover key management and authenticated encryption/decryption of payloads (stories 1, 3).
  - Checks: `make gen && make lint && make test`
- [ ] 2. Proxy-opaque DM and group message encryption in transit and at rest (MR)
  - Needs: 1
  - Done when: tests verify DM and group messages are stored encrypted at rest and transmitted as opaque ciphertext across `PeerService` and `ClientService` (stories 1, 2, 3).
  - Checks: `make gen && make lint && make test`
- [ ] 3. Client key unlock / recovery UX, E2E tests, and Diataxis documentation (MR)
  - Needs: 2
  - Done when: Vitest and Go E2E tests verify end-to-end encrypted DMs and groups, device unlock/recovery flow, and updated Diataxis docs (stories 1-4).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 4. Delete this plan (MR)
  - Needs: 1, 2, 3
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `group-chat-security-hardening`: `messages` unique index and `system_event_json`, plus `PeerService` envelope validation (`DiscardUnknown`). Agreed: ordered (`group-chat-security-hardening` ships first on `feat/group-chat`).
- `group-chat`: `PeerService` message delivery and `messages` storage. Agreed: ordered (this plan comes after `group-chat`).
- `key-rotation`: server signing/encryption key lifecycle and `server_keys` storage. Agreed: to be settled during grilling.
- `file-attachments`: attachment blobs, metadata (`filename`, `content_type`), and per-file encryption keys at rest and in transit. Agreed: to be settled during grilling.
- `message-search`: encrypted message bodies determine whether indexing runs server-side (SQLite FTS5) or client-side in the browser. Agreed: to be settled during grilling.
- `pinned-notes`: pinned note content stored in SQLite and sent across `PeerService` / `ClientService`. Agreed: to be settled during grilling.
