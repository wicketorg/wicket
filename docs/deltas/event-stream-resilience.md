---
status: active
---
# Event stream resilience

## Goal
Make live event streaming resilient across mobile sleep, offline periods, and idle proxy closes, display accurate connection status in the PWA, preserve cached state during transient network errors, and drop revoked `SubscribeEvents` streams immediately on logout or session replacement.

Out of scope: Web Push implementation (durable consumers already work via `Broker.Subscribe()` and `ListEventsAfter(cursor)`), offline query cache persistence, and new domain event types (`unread-badges`, `pinned-notes`, `file-attachments`).

## Users

### Jobs to be done
- Owner: use the Wicket PWA reliably on mobile and desktop across network drops, device sleep, and sign-out-everywhere without stale connection indicators, unexpected logouts, or lingering revoked streams.
- Developer: maintain clear, testable event-streaming, session-revocation, and reconnection boundaries across `SubscribeEvents`, `events.Broker`, and `useEventStream`.

### User stories
1. As an owner, I want the PWA to show accurate connection status (`Connected`, `Reconnecting`, `Offline`) and recover quickly when my device wakes or regains network without firing failing refetch storms, so that I trust what I see on screen.
2. As an owner, I want a transient network blip not to log me out and wipe my cached chats, so that brief offline periods feel calm rather than disruptive.
3. As an owner, I want `Logout` and `SignOutEverywhere` to close revoked live event streams immediately rather than waiting up to 30 seconds, so that revoked devices stop receiving live updates right away.

### Experience
- Connection indicator: desktop sidebar footer and mobile chats footer show the live stream status (`Connecting`, `Connected`, `Reconnecting`, `Offline`) with a matching status dot instead of a static "Connected" indicator.
- Transient network loss: cached conversations and messages remain visible while offline or reconnecting; the client does not redirect to login unless the server confirms the session is invalid.
- Wake and network recovery: returning to the tab or regaining connectivity interrupts backoff sleep and reconnects immediately.

## Decisions

### Interfaces

```protobuf
// proto/wicket/v1/client.proto
message SubscribeEventsResponse {
  int64 event_id = 1;
  oneof event {
    // ...existing variants 2..11...
    StreamReady stream_ready = 12;
  }
}

message StreamReady {
  int64 cursor = 1;
}
```

```go
// internal/events/broker.go
func (b *Broker) NotifySessionChange()
func (b *Broker) SubscribeSessionChange() (<-chan struct{}, func())

// internal/auth/service.go
type Config struct {
    // ...existing fields...
    SessionChangeNotifier func() // invoked after commit in all 6 session-deletion paths: Logout, SignOutEverywhere, FinishLogin replacement, FinishSetup (recovery), FinishAddPasskey, DeletePasskey
}
```

```ts
// web/src/lib/events.ts
export type EventStreamStatus =
  | "connecting"
  | "connected"
  | "reconnecting"
  | "offline";

export function useEventStream(
  options?: EventStreamOptions,
): EventStreamStatus;
```

- `SubscribeEvents` emits `StreamReady` once immediately after `stream.SendHeaders()` with `event_id = 0` and `cursor` set to the resolved starting cursor (`bounds.MaxID` when `after_event_id == 0`, otherwise `after_event_id`).
- `useEventStream` exposes `EventStreamStatus` to the authenticated shell and chats view (via context or prop, with a sensible default so standalone component tests stay simple and `createMockClients()` emits `StreamReady`). It initializes status to `"offline"` when `navigator.onLine === false`. On `StreamReady`, it transitions to `connected`, resets retry backoff, advances `afterEventId` to `cursor` (when `cursor > afterEventId`), and runs the deferred 7-query resync invalidation if `needsResync` is set.
- Retry backoff uses equal jitter. `online` and `visibilitychange` (visible) listeners cancel only the per-sleep `AbortSignal` passed to `wait` (never tearing down an active healthy stream); `offline` transitions status to `offline`.
- `handleUnauthenticated` calls `auth.getAuthStatus({})` directly (not `qc.fetchQuery`, which would set `authStatusQuery.isError = true` and cause `AuthGate` to unmount `<AuthenticatedApp>`). It updates `queryKeys.authStatus` and forces logout + cache clear only when the server returns `authenticated: false` or fails with `Code.Unauthenticated`; on transient network or unavailable errors, it preserves `<AuthenticatedApp>` and cached queries and returns `true` so `useEventStream` retries with backoff.

Rejected: storing session IDs inside `events.Broker`, because a broadcast `NotifySessionChange()` wake-up keeps auth state out of `Broker` and has negligible cost for a single-user server.

Rejected: adding an in-memory `eventID` listener channel to `events.Broker` for future Web Push, because in-memory channels can drop IDs on restart or overflow; future durable consumers should use `Broker.Subscribe()` with `ListEventsAfter(cursor)`.

### Data model
Not relevant: existing `events` and `sessions` SQLite tables stay unchanged; no schema migrations.

### Data flow

Stream open and steady state:
```
SubscribeEvents(after_event_id)
  -> validate cursor against event bounds
  -> stream.SendHeaders()
  -> stream.Send(SubscribeEventsResponse{EventId: 0, Event: StreamReady{Cursor: cursor}})
  -> loop:
       drainEvents(cursor)
       wait on: ctx.Done() | broker.Done() | notifyCh | sessionChangeCh | 30s recheck ticker
         on sessionChangeCh or recheck -> check(ctx); return error if revoked/expired
```

Immediate session revocation:
```
auth.Service (Logout / SignOutEverywhere / FinishLogin replacement / FinishSetup recovery / FinishAddPasskey / DeletePasskey)
  -> commit session deletion
  -> SessionChangeNotifier() -> broker.NotifySessionChange()
  -> active SubscribeEvents streams wake on sessionChangeCh
  -> check(ctx) -> revoked stream ends immediately with CodeUnauthenticated
```

Frontend reconnect and resync:
```
useEventStream opens SubscribeEvents(afterEventId)
  -> waits for StreamReady before:
       1. setting status = "connected"
       2. resetting equal-jitter backoff
       3. advancing afterEventId = max(afterEventId, cursor)
       4. running deferred 7-query resync invalidation if needsResync
  -> on disconnect / error:
       if Unauthenticated: check auth.getAuthStatus({})
         if authenticated == false or Code.Unauthenticated -> clear cache and sign out
         if transient network/unavailable error -> preserve cache and retry
       set status = "offline" (if navigator offline) or "reconnecting"
       sleep equal-jitter backoff (interrupted immediately by online or visibilitychange visible)
  -> AppShell and ChatsPage render live EventStreamStatus
```

### Technology
Not relevant: uses existing Go stdlib, Connect, Protobuf, React 19, and TanStack Query with no new dependencies.

### Performance
- Eliminates 7-query failing refetch storms on every failed reconnect attempt while offline.
- Quiet streams closed by idle proxies resume at `StreamReady.cursor` without triggering a full 7-query resync.
- `NotifySessionChange()` wakes only the small number of active browser tabs for the single server owner.

### Delivery
- Deploy order: Not relevant: single static Go binary with embedded React PWA; additive `StreamReady` oneof field is ignored safely by older cached clients.
- Flag: Not relevant: always-on resilience and security improvements.
- Rollback: revert to the previous binary (no database schema changes).
- Repo rules (`AGENTS.md`): "Strict linting", "Codegen", and "Commit-per-step workflow" (independent commits on the feature branch rather than separate MRs/PRs; `(MR)` tags kept for delta-plan format compatibility).

## Steps
- [x] 1. Add `StreamReady` to `SubscribeEventsResponse` (`make gen`), emit it immediately after `SendHeaders()`, add `NotifySessionChange()` on `events.Broker` wired into all 6 session-deletion paths in `auth.Service`, and update/add Go tests (MR)
  - Done when: Go unit and integration tests (including existing stream tests in `internal/events/broker_test.go` and `internal/server/server_test.go`) verify `StreamReady` emits immediately with the resolved cursor and `SubscribeEvents` terminates immediately on session revocation without waiting 30 seconds (story 3).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 2. Update `useEventStream` to return `EventStreamStatus` (initializing to `"offline"` if `navigator.onLine === false`), advance `afterEventId` and run deferred resync on `StreamReady`, add equal-jitter backoff with per-sleep `AbortSignal` for `online`/`visibilitychange`, wire status into `AppShell` and `ChatsPage` (updating `createMockClients()` as needed), call `auth.getAuthStatus({})` directly in `handleUnauthenticated` to keep `<AuthenticatedApp>` mounted on transient errors, update `docs/deltas/roadmap.md`, and delete this plan (MR)
  - Needs: 1
  - Done when: Vitest tests verify connection status transitions, `StreamReady` backoff reset and deferred resync without offline refetch storms, `online`/`visibilitychange` fast-reconnect, and `handleUnauthenticated` keeping cached queries on transient network errors (stories 1, 2); useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make lint && make test && make build`

## Overlaps
- `unread-badges`: adds read-position events to `SubscribeEventsResponse` and updates sidebar badges via `useEventStream`. Agreed: ordered after `event-stream-resilience`.
- `pinned-notes`: adds pinned-note update events to `SubscribeEventsResponse`. Agreed: ordered after `event-stream-resilience`.
- `file-attachments`: adds attachment delivery events and UI consumers. Agreed: ordered after `event-stream-resilience`.
