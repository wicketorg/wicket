---
status: active
---
# Peer transport boundary

## Goal
Consolidate inbound peer authentication, active peer-key selection, and outbound fair-scheduled signed delivery into a single `internal/peertransport/` boundary, eliminating duplicated auth and outbox code, pre-auth outbound `GetServerKey` amplification, O(N^2) fair-queue SQL, and circular wiring in `internal/server/app.go`.

Out of scope: wire or protocol changes, SQLite schema migrations, key rotation protocol (`docs/deltas/key-rotation.md`), domain migration protocol (`docs/deltas/domain-migration.md`), and group sync (`docs/deltas/group-sync.md`).

## Users

### Jobs to be done
- Developer: add and maintain peer RPCs, key rotation, domain migration, and attachments without duplicating peer authentication, key selection, or outbox scheduling logic.
- Operator: run a self-hosted server exposed to remote peers without unauthenticated outbound `GetServerKey` amplification or quadratic outbox query overhead.

### User stories
1. As a developer, I want one inbound peer authentication boundary across all 6 known-peer signed `PeerService` RPCs, so that adding new RPCs cannot drift on rate limiting, block checks, or signature verification order.
2. As an operator, I want unauthenticated requests naming a pending peer key to be rate-limited before triggering outbound `GetServerKey` calls (with concurrent promotions deduplicated), without letting unauthenticated callers exhaust known peers' rate-limit buckets.
3. As a developer, I want Go active peer-key selection centralized in one helper, so that future key rotation and crypto suite upgrades do not fan out across both outboxes.
4. As a developer and operator, I want one shared fair-scheduled outbound delivery engine (backed by O(N) window-function queries instead of O(N^2) subqueries) and non-circular server wiring, so that message and control outboxes share retry and fairness fixes without duplication.

## Decisions

### Interfaces

```go
package peertransport

// VerifiedPeer carries the authenticated sender metadata returned by Authenticator.Verify.
type VerifiedPeer struct {
	PeerID       int64
	KeyID        string
	SuiteID      string
	PublicKey    []byte
	BaseURL      string
	IsContact    bool
	Bootstrapped bool // true when verified via OnUnknownKey (skipping duplicate signature verification)
}

// AudienceMatcher reports whether an envelope audience matches this server.
// Constructed from publicURL before peer.Service and controloutbox.Worker so
// neither depends on the other.
type AudienceMatcher func(audience string) bool

// PendingPeerPromoter promotes a group_pending_peers entry on demand via GetServerKey.
type PendingPeerPromoter interface {
	PromotePendingPeerByKeyID(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error)
}

// PendingPeerMaterializer materializes matching group_pending_peers rows into
// conversation_members inside an active transaction when a peer is verified,
// and wakes the control outbox worker when follow-up fan-out is enqueued.
type PendingPeerMaterializer interface {
	MaterializePendingPeersTx(
		ctx context.Context,
		q *sqlcgen.Queries,
		peerID int64,
		keyID string,
		baseURL string,
		nowMs int64,
	) (brokerEventIDs []int64, wakeOutbox bool, err error)
	Wake()
}

// VerifyOptions customizes unknown-key handling for a single RPC.
type VerifyOptions struct {
	AllowPendingPromotion bool
	// OnUnknownKey verifies and unmarshals an unknown sender's envelope (used
	// only by DeliverGroupEvent for bootstrapUnknownJoiner). A non-nil result
	// is treated as already signature-verified so Verify skips duplicate PQ
	// verification.
	OnUnknownKey func(ctx context.Context, env *wicketv1.SignedEnvelope, dst proto.Message) (*VerifiedPeer, error)
}

// Authenticator enforces audience, key lookup/deduped pending promotion (with
// pre-dial rate limiting before unauthenticated outbound GetServerKey calls),
// suite match, signature verification, block status, and post-signature
// peerKeyLimiter for the 6 known-peer signed PeerService RPCs.
// GetServerKey (unauthenticated) and AcceptInvite (invite-token bootstrap)
// remain in internal/peer.
type Authenticator struct { /* store, coder, peerKeyLimiter, preDialLimiter, promoter, isOwnAudience, now, singleflight */ }

func (a *Authenticator) Verify(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	procedure string,
	opts VerifyOptions,
	dst proto.Message,
) (VerifiedPeer, error)

// ResolveActivePeerKey selects the active verified signing key for peerID,
// replacing scattered peerKeys[len-1] lookups across both outboxes.
// Multi-key SQL query changes are deferred to docs/deltas/key-rotation.md.
func ResolveActivePeerKey(ctx context.Context, q *sqlcgen.Queries, peerID int64) (sqlcgen.PeerKey, error)

// ErrPermanent wraps delivery errors that must fail immediately without retry.
var ErrPermanent = errors.New("permanent peer delivery failure")

func Permanent(err error) error

// DeliveryEngine runs the shared fair-scheduled outbound worker loop (8 workers,
// 2 in-flight per peer, equal-jitter exponential backoff, wake/done signaling).
// controloutbox.Worker runs background group_pending_peers polling in its own
// small dedicated loop (2 workers) so control deliveries cannot starve pending
// peer verification.
type DeliveryEngine[Row any] struct { /* queue adapter, backoff, concurrency, wake/done */ }

func (e *DeliveryEngine[Row]) Wake()
func (e *DeliveryEngine[Row]) Run(ctx context.Context)

// SignedPeerCall signs reqPayload, invokes call against a PeerServiceClient for
// peerBaseURL, and verifies the signed response into respDst.
func SignedPeerCall(
	ctx context.Context,
	pc *peerclient.Client,
	coder *peercrypto.EnvelopeCoder,
	isOwnAudience AudienceMatcher,
	peerBaseURL string,
	peerKey sqlcgen.PeerKey,
	localKey sqlcgen.ServerKey,
	procedure string,
	reqPayload proto.Message,
	respDst proto.Message,
	call func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
) error
```

`OnUnknownKey` is used only by `DeliverGroupEvent` to invoke `bootstrapUnknownJoiner`. Decoupling `AudienceMatcher` from `peer.Service` and passing `PendingPeerMaterializer` (with `Wake()`) to `peer.NewService` eliminates `peerSvc.SetPendingPeerMaterializer(...)` in `internal/server/app.go`. `group.NewService` keeps its existing registration onto `controloutbox.Worker` (`Register` and materializer callback).

Rejected: putting `bootstrapUnknownJoiner` inside `internal/peertransport/`, because it depends on group tables, admin roles, and invite proofs and would pull group domain logic into the transport layer.
Rejected: running `peerKeyLimiter` before signature verification for known peers, because an unauthenticated caller knowing a peer's public `key_id` could exhaust that peer's 30/min bucket with forged envelopes.

### Data model
Not relevant: no SQLite schema or table migrations; existing `outbox`, `control_outbox`, `peers`, `peer_keys`, and `group_pending_peers` tables stay unchanged (only sqlc query improvements).

### Data flow

Inbound known-peer signed `PeerService` RPC (`DeliverMessage`, `DeliverGroupMessage`, `DeliverGroupInvite`, `DeliverGroupEvent`, `RequestDirectMessage`, `RespondDirectMessage`):
```
SignedEnvelope
  -> Authenticator.Verify:
       1. validate envelope non-nil, key_id != "", isOwnAudience(env.Audience)
       2. lookup peer_keys:
            if missing and opts.AllowPendingPromotion:
              preDialLimiter.Allow(env.KeyId, now)   // blocks unauthenticated dial amplification
              deduplicated pending-peer promotion (singleflight per key_id)
            if still missing and opts.OnUnknownKey != nil:
              preDialLimiter.Allow(env.KeyId, now)
              invoke OnUnknownKey (DeliverGroupEvent bootstrap; returns Bootstrapped: true)
       3. if not Bootstrapped:
            verify senderSuiteID == env.SuiteId and coder.VerifyAndUnmarshal
       4. reject if senderBlocked
       5. peerKeyLimiter.Allow(env.KeyId, now)       // post-signature so forged envelopes cannot drain known peers
  -> RPC handler domain logic
```

Outbound delivery (shared by message outbox with 24h retry window and control outbox with 7d retry window):
```
DeliveryEngine.Run:
  poll ListDue*Fair (ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY next_attempt_at ASC, id ASC) <= per_peer_limit)
  -> dispatch up to 8 workers / 2 in-flight per peer
  -> ResolveActivePeerKey(ctx, q, peerID)
  -> SignedPeerCall(...)
  -> finalize on success or schedule equal-jitter backoff within queue retry window (24h vs 7d)
```

### Technology
Not relevant: pure Go refactor using existing stdlib, sqlc, Connect, and peercrypto, with no new dependencies.

### Performance
- `ListDueOutboxFair` and `ListDueControlOutboxFair` move from O(N^2) correlated `COUNT(*)` subqueries to window-function queries using `ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY next_attempt_at ASC, id ASC) <= per_peer_limit`.
- Concurrent on-demand pending-peer promotions for the same `key_id` deduplicate in-flight instead of firing redundant outbound `GetServerKey` calls.
- Enforcing a pre-dial rate limit before pending-peer promotion and `OnUnknownKey` prevents unauthenticated callers from triggering 5s outbound HTTPS dials per request while keeping `peerKeyLimiter` post-signature for known peers.

### Delivery
- Deploy order: Not relevant: single static Go binary with no wire/protocol or SQLite schema changes.
- Flag: Not relevant: internal boundary refactor preserving existing wire contracts and retry windows.
- Rollback: revert to the previous binary (database tables are unchanged).
- Repo rules (`AGENTS.md`): "Strict linting", "Codegen" (`make gen` after editing `outbox.sql` and `control_outbox.sql`), and "Commit-per-step workflow" (each step is delivered as one independent commit on the feature branch rather than a separate MR/PR; `(MR)` tags are kept for delta-plan format compatibility).

## Steps
- [x] 1. Introduce `internal/peertransport/` with inbound `Authenticator` (pre-dial rate limit before pending promotion / `OnUnknownKey`, deduplicated on-demand pending-peer promotion, post-signature `peerKeyLimiter`, no double verification on `Bootstrapped`) and centralized `ResolveActivePeerKey`, and migrate the 6 known-peer signed RPC handlers in `messaging` and `group` onto it (MR)
  - Done when: behavioral tests verify pre-dial rate-limiting before `GetServerKey` on pending peers and unknown joiners, forged envelopes cannot drain a known peer's `peerKeyLimiter` bucket, concurrent promotions deduplicate, `OnUnknownKey` bootstrap runs once without duplicate signature verification, block-check runs after signature verification, and all 6 known-peer signed RPCs use `Authenticator` while both outboxes use `ResolveActivePeerKey` (stories 1, 2, 3).
  - Checks: `make lint && make test && make test-e2e`
- [ ] 2. Add the shared outbound `DeliveryEngine`, `SignedPeerCall`, and `ErrPermanent` in `internal/peertransport/`, migrate `messaging.OutboxWorker` and `controloutbox.Worker` onto it (with a dedicated 2-worker `group_pending_peers` loop), optimize `ListDueOutboxFair` and `ListDueControlOutboxFair` with `ROW_NUMBER()`, decouple `AudienceMatcher` and remove `SetPendingPeerMaterializer` in `internal/server/app.go`, update `docs/deltas/roadmap.md`, and delete this plan (MR)
  - Needs: 1
  - Done when: tests verify shared engine fairness and retry windows (24h message, 7d control), `ROW_NUMBER()` fair-queue parity, and non-circular `NewApp` wiring (story 4); useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test && make test-e2e && make build`

## Overlaps
- `key-rotation`: selects and verifies peer keys across multiple keys during grace periods. Agreed: ordered after `peer-transport-boundary`.
- `domain-migration`: updates peer `base_url` and accepted audiences on peer RPCs. Agreed: ordered after `peer-transport-boundary`.
- `file-attachments`: adds authenticated peer attachment transfer RPCs. Agreed: ordered after `peer-transport-boundary`.
- `group-sync`: adds `SyncGroupEvents` peer RPC using the same inbound peer authentication. Agreed: ordered after `peer-transport-boundary`.
