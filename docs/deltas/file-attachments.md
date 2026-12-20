---
status: draft
---
# File attachments

## Goal
Support sending, receiving, storing, and previewing file attachments in both 1-on-1 DMs and group chats without breaking single-binary self-hosting or `peerclient.MaxBodyBytes` limits.

Out of scope: voice/video calls, live media streaming, cloud object storage integration (unless requested during grilling), and server-side malware scanning services.

## Users

### Jobs to be done
- Owner: attach images and files to DM and group messages, preview safe media inline, download other files on demand, and manage local disk usage.
- Operator: bound upload sizes and disk consumption on a single self-hosted Wicket instance.
- Remote peer server: authenticate, rate-limit, fetch, and store attachments from verified contacts and group members.

### User stories
1. As an owner, I want to attach a file or image to a DM or group message, so that I can share documents and photos without leaving Wicket.
2. As an owner, I want safe image previews inline and explicit download links for other files, so that I can inspect attachments without risking unsafe script execution.
3. As an operator, I want configurable attachment size and storage limits, so that a peer cannot exhaust disk space or memory.
4. As a remote peer server, I want to verify sender authorization and content integrity (SHA-256 digest) before accepting or serving an attachment, so that unauthorized or corrupted blobs are rejected.

### Experience
- Composer: quiet attach button and drag-and-drop with inline pending preview and remove button before send.
- Thread: rounded image thumbnails with click-to-enlarge view; compact file card with filename, MIME type, human size, and download action.
- Clear inline error states for unsupported size, quota exceeded, or failed download with retry.

## Decisions

Proposed, not agreed (needs grilling with the user): everything below.

### Interfaces

Proposed names and shapes:

```proto
message AttachmentRef {
  string attachment_id = 1;
  string filename = 2;
  string content_type = 3;
  int64 size_bytes = 4;
  bytes sha256 = 5;
}

service PeerService {
  rpc FetchAttachment(SignedEnvelope) returns (SignedEnvelope); // or authenticated HTTP streaming endpoint
}

service ClientService {
  // Upload/download via authenticated HTTP endpoints or streaming RPCs to avoid large unary JSON/proto buffers.
}
```

### Data model
Proposed:
- New `attachments` table (`id`, `public_id`, `message_id`, `filename`, `content_type`, `size_bytes`, `sha256`, `storage_path`, `status`, `created_at`).
- Store blob bytes on the local filesystem under the Wicket data directory rather than inside SQLite, to keep WAL checkpoints and database backups small (open question).
- Track per-recipient delivery/fetch state for group messages when attachments are pulled lazily.

### Data flow

Proposed (pull model to respect `peerclient.MaxBodyBytes` = 128 KB):

```
sender PWA --upload--> sender server (validate size, compute sha256, store blob)
sender server --DeliverMessage / DeliverGroupMessage (with AttachmentRef metadata)--> recipient server(s)
recipient server: store message + AttachmentRef metadata
recipient server --authenticated pull (chunked or HTTP GET)--> sender server: verify sha256, store blob
recipient PWA --download/preview--> recipient server (with strict CSP / Content-Disposition headers)
```

### Technology
Proposed: pure-Go stdlib HTTP streaming / hashing (`crypto/sha256`), filesystem storage beside the SQLite DB, strict `Content-Security-Policy` and `X-Content-Type-Options: nosniff`. Avoid CGO image libraries unless thumbnailing is explicitly required.

### Performance
Proposed: keep message RPC payloads within `peerclient.MaxBodyBytes` (128 KB) by transferring only metadata in `DeliverMessage` / `DeliverGroupMessage`; stream blob bytes with bounded memory and configurable max file size and concurrency.

### Delivery
- Deploy order: mixed-version safe if older peers reject messages carrying attachments or show a fallback notice when `AttachmentRef` is unknown.
- Flag: proposed none (or operator config for max attachment size / total quota).
- Rollback: `git revert` for code; blob directory and additive `attachments` table remain safe to ignore or delete.
- Repo rules (`AGENTS.md`): "Strict linting", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Open questions
- Transfer model: push chunks during delivery vs recipient pull on arrival vs on-demand pull when the owner clicks download? (blocks 1, 2)
- Storage backend: local filesystem directory beside SQLite vs SQLite BLOBs? Retention/cleanup policy on message/contact/group deletion and disk quotas. (blocks 1, 2)
- Max file size, allowed/blocked MIME types, and whether inline previews are limited to raster images (excluding SVG/HTML to avoid XSS). (blocks 1, 2, 3)
- Interaction with `message-encryption`: encrypt attachment blobs at rest and in transit (per-attachment symmetric key carried inside `EncryptedPayload`)? (blocks 1, 2)
- Group fan-out load: in a 50-member group, does the sender serve 49 concurrent downloads, and what happens if the sender goes offline before all members fetch the blob? (blocks 2)
- Image stripping/thumbnails: strip EXIF metadata or generate server-side/client-side thumbnails? (blocks 2, 3)

## Steps
- [ ] 1. Attachment schema, filesystem storage, limits, and protobuf metadata contracts (MR)
  - Done when: unit tests cover size limits, SHA-256 verification, safe filename handling, and orphan cleanup on delete (stories 3, 4).
  - Checks: `make gen && make lint && make test`
- [ ] 2. Authenticated upload, peer transfer, and safe download endpoints for DMs and groups (MR)
  - Needs: 1
  - Done when: integration tests cover DM and group attachment transfer, authorization checks, digest mismatch rejection, and `Content-Disposition`/`nosniff` headers (stories 1, 3, 4).
  - Checks: `make gen && make lint && make test`
- [ ] 3. PWA attach/preview/download UI, E2E tests, and Diataxis documentation (MR)
  - Needs: 2
  - Done when: Vitest and Go E2E tests verify attaching, previewing images, downloading files, and error/retry states; affected Diataxis docs updated (stories 1-4).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 4. Delete this plan (MR)
  - Needs: 1, 2, 3
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`

## Overlaps
- `message-encryption`: attachment blobs and metadata (`filename`, `content_type`, per-file keys) must align with the encryption threat model and storage format. Agreed: to be settled during grilling.
