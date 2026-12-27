# Delta Plan Roadmap

Ordered sequence of architectural delta plans derived from [ARCHITECTURE.md](../../ARCHITECTURE.md). Delete entries as their delta plans ship and are deleted.

## Architecture sequence

| Order | Plan | Status | Focus | Depends on / Notes |
| --- | --- | --- | --- | --- |
| 4 | [group-sync.md](group-sync.md) | draft (existing) | Fold in non-admin snapshot compaction, `group_consumed_invites` expiry/pruning, and moving PQ signing/pruning out of `WithTx` alongside `SyncGroupEvents`. | - |
| 5 | [file-attachments.md](file-attachments.md) | draft (existing) | Fold in per-procedure `ReadDeadline`/body-size policies and message content-type registry alongside attachment transfer and storage. | - |

## Other existing draft plans

These drafts in `docs/deltas/` are tracked outside the initial 5-item architecture sequence and should reference the plans above in their `Overlaps` / `Needs` sections when activated:

- [domain-migration.md](domain-migration.md) (draft)
- [group-membership-protocol.md](group-membership-protocol.md) (draft) - long-term evaluation after #4
- [message-encryption.md](message-encryption.md) (implemented on `feat/encryption` for v0.2.0; ready to delete in Step 7) - holistic v0.2.0 E2E, at-rest KEK/DEK, and server signing-key rotation (absorbed `key-rotation.md`)
- [message-search.md](message-search.md) (draft)
- [pinned-notes.md](pinned-notes.md) (draft)
- [unread-badges.md](unread-badges.md) (draft)
- [website.md](website.md) (active)
