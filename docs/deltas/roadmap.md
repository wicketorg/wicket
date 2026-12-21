# Delta Plan Roadmap

Ordered sequence of architectural delta plans derived from [ARCHITECTURE.md](../../ARCHITECTURE.md). Delete entries as their delta plans ship and are deleted.

## Architecture sequence

| Order | Plan | Status | Focus | Depends on / Notes |
| --- | --- | --- | --- | --- |
| 1 | [edge-hardening-and-shutdown.md](edge-hardening-and-shutdown.md) | active | Bound `edge.Limiter` memory, optional trusted-proxy CIDR for `ClientIPHeader`, bounded `StopBackground` and HTTP drain ordering. | None. Zero protocol changes. |
| 2 | [peer-transport-boundary.md](peer-transport-boundary.md) | active | Consolidate inbound peer auth (`PeerAuthenticator`), peer key selection, and shared outbox delivery engine; remove `peer`/`controloutbox` circular wiring. | None. Prerequisite for `key-rotation.md`, `domain-migration.md`, and `file-attachments.md`. |
| 3 | [event-stream-resilience.md](event-stream-resilience.md) | active | Stream connection state and `StreamReady` frame, backoff jitter + `online`/`visibilitychange` reconnect, immediate logout stream drop, transient-error resilience. | Independent of #2; can run in parallel. |
| 4 | [group-sync.md](group-sync.md) | draft (existing) | Fold in non-admin snapshot compaction, `group_consumed_invites` expiry/pruning, and moving PQ signing/pruning out of `WithTx` alongside `SyncGroupEvents`. | Benefits from #2 (`peer-transport-boundary.md`). |
| 5 | [file-attachments.md](file-attachments.md) | draft (existing) | Fold in per-procedure `ReadDeadline`/body-size policies and message content-type registry alongside attachment transfer and storage. | Benefits from #2 and #3. |

## Other existing draft plans

These drafts in `docs/deltas/` are tracked outside the initial 5-item architecture sequence and should reference the plans above in their `Overlaps` / `Needs` sections when activated:

- [key-rotation.md](key-rotation.md) (draft) - benefits from #2 (`peer-transport-boundary.md`)
- [domain-migration.md](domain-migration.md) (draft) - benefits from #2 (`peer-transport-boundary.md`)
- [group-membership-protocol.md](group-membership-protocol.md) (draft) - long-term evaluation after #4
- [message-encryption.md](message-encryption.md) (draft)
- [message-search.md](message-search.md) (draft)
- [pinned-notes.md](pinned-notes.md) (draft)
- [unread-badges.md](unread-badges.md) (draft)
- [website.md](website.md) (active)
