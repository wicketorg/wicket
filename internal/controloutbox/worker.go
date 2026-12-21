// Package controloutbox provides a durable retry worker for outbound signed
// peer control RPCs and background group_pending_peers key verification.
package controloutbox

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
	"uuid"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	// DefaultMaxWorkers bounds concurrent outbound control RPC deliveries.
	DefaultMaxWorkers = peertransport.DefaultMaxWorkers

	// DefaultDeliveryTimeout bounds each individual outbound peer RPC.
	DefaultDeliveryTimeout = 10 * time.Second

	// DefaultBaseBackoff is the initial retry delay after a transient failure.
	DefaultBaseBackoff = peertransport.DefaultBaseBackoff

	// DefaultMaxBackoff caps the exponential retry delay.
	DefaultMaxBackoff = peertransport.DefaultMaxBackoff

	// DefaultMaxRetryWindow is the maximum time window over which transient
	// failures are retried (7 days).
	DefaultMaxRetryWindow = 7 * 24 * time.Hour

	// DefaultPollInterval is the upper bound between idle outbox checks.
	DefaultPollInterval = peertransport.DefaultPollInterval

	// DefaultMaxPendingPeerAttempts bounds retries for a group_pending_peers row
	// before it is deleted.
	DefaultMaxPendingPeerAttempts = 10

	// RPCTypeDeliverGroupInvite sends PeerService.DeliverGroupInvite.
	RPCTypeDeliverGroupInvite = "deliver_group_invite"

	// RPCTypeDeliverGroupEvent sends PeerService.DeliverGroupEvent.
	RPCTypeDeliverGroupEvent = "deliver_group_event"

	// RPCTypeRequestDirectMessage sends PeerService.RequestDirectMessage.
	RPCTypeRequestDirectMessage = "request_direct_message"

	// RPCTypeRespondDirectMessage sends PeerService.RespondDirectMessage.
	RPCTypeRespondDirectMessage = "respond_direct_message"

	finalizeDBTimeout     = 5 * time.Second
	maxInFlightPerPeer    = peertransport.DefaultMaxInFlightPerPeer
	maxPendingPeerWorkers = 2
)

// ErrPermanent wraps an error that must not be retried by the control_outbox worker.
var ErrPermanent = peertransport.ErrPermanent

// Permanent wraps err so the control_outbox worker treats it as a permanent failure.
func Permanent(err error) error {
	return peertransport.Permanent(err)
}

// Config configures a control_outbox Worker.
type Config struct {
	// PeerClient performs outbound SSRF-checked HTTPS PeerService calls.
	PeerClient *peerclient.Client

	// Registry provides supported cryptographic suites. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Coder signs outbound requests and verifies signed responses.
	Coder *peercrypto.EnvelopeCoder

	// IsOwnAudience reports whether a signed envelope audience is this server. Required.
	IsOwnAudience func(audience string) bool

	// MaxWorkers bounds concurrent deliveries. Defaults to DefaultMaxWorkers (8).
	MaxWorkers int

	// DeliveryTimeout bounds each delivery RPC. Defaults to DefaultDeliveryTimeout (10s).
	DeliveryTimeout time.Duration

	// BaseBackoff sets the initial exponential backoff delay. Defaults to DefaultBaseBackoff (2s).
	BaseBackoff time.Duration

	// MaxBackoff caps exponential backoff. Defaults to DefaultMaxBackoff (15m).
	MaxBackoff time.Duration

	// MaxRetryWindow bounds total retry duration when enqueuing tasks.
	// Defaults to DefaultMaxRetryWindow (7d).
	MaxRetryWindow time.Duration

	// PollInterval caps how long the worker sleeps between idle checks.
	// Defaults to DefaultPollInterval (5s).
	PollInterval time.Duration

	// MaxPendingPeerAttempts caps transient verification retries for a
	// group_pending_peers row before deletion. Defaults to DefaultMaxPendingPeerAttempts (10).
	MaxPendingPeerAttempts int

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	// Backoff optionally overrides retry delay calculation for deterministic tests.
	// attempt is 1-indexed (1 after the first failed attempt).
	Backoff func(attempt int64) time.Duration

	// Logger records unexpected internal/DB errors. Defaults to slog.Default().
	Logger *slog.Logger
}

// DeliveryContext carries the resolved peer, verified peer key (when required),
// local signing key, and outbox row into a registered Handler.
type DeliveryContext struct {
	Row      sqlcgen.ControlOutbox
	Peer     sqlcgen.Peer
	PeerKey  sqlcgen.PeerKey
	LocalKey sqlcgen.ServerKey
}

// PendingPeerMaterializer materializes a newly verified peer into convID's
// conversation_members using the group's authoritative folded state.
// It returns broker event IDs to notify after commit and whether to wake the
// control_outbox worker.
type PendingPeerMaterializer func(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	peerID int64,
	keyID string,
	nowMs int64,
) (brokerEventIDs []int64, wakeOutbox bool, err error)

// Handler executes one outbound control_outbox task type.
type Handler struct {
	// RequiresPeerKey specifies whether the target peer's signing key and the
	// local server key must be loaded before Deliver is called.
	RequiresPeerKey bool

	// Deliver executes one delivery attempt. Returning nil deletes the task and
	// resets peers.consecutive_failures to 0.
	Deliver func(ctx context.Context, dc DeliveryContext) error

	// OnPermanentFailure is optionally called when a task fails permanently or
	// exceeds its retry window.
	OnPermanentFailure func(ctx context.Context, row sqlcgen.ControlOutbox, errMsg string)
}

type pendingInFlightKey struct {
	expectedKeyID string
	baseURL       string
}

func makePendingInFlightKey(expectedKeyID, rawBaseURL string) pendingInFlightKey {
	normURL, err := peerclient.NormalizeBaseURL(rawBaseURL)
	if err != nil {
		normURL = rawBaseURL
	}
	return pendingInFlightKey{
		expectedKeyID: expectedKeyID,
		baseURL:       normURL,
	}
}

// Worker asynchronously processes SQLite control_outbox rows and
// group_pending_peers verification rows with bounded concurrency, per-delivery
// timeouts, and 7-day exponential backoff with equal jitter.
type Worker struct {
	store                  *store.Store
	peerClient             *peerclient.Client
	registry               *peercrypto.Registry
	coder                  *peercrypto.EnvelopeCoder
	isOwnAudience          peertransport.AudienceMatcher
	logger                 *slog.Logger
	deliveryTimeout        time.Duration
	maxRetryWindow         time.Duration
	pollInterval           time.Duration
	maxPendingPeerAttempts int
	now                    func() time.Time
	engine                 *peertransport.DeliveryEngine[sqlcgen.ControlOutbox]

	pendingWakeCh chan struct{}
	pendingDoneCh chan struct{}

	handlersMu   sync.RWMutex
	handlers     map[string]Handler
	materializer PendingPeerMaterializer

	pendingMu       sync.Mutex
	pendingInFlight map[pendingInFlightKey]struct{}
}

// NewWorker constructs a control_outbox Worker backed by st.
func NewWorker(st *store.Store, cfg Config) (*Worker, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if cfg.IsOwnAudience == nil {
		return nil, errors.New("IsOwnAudience is required")
	}

	registry := cfg.Registry
	if registry == nil {
		registry = peercrypto.DefaultRegistry()
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(registry),
			peercrypto.WithClock(nowFn),
		)
	}

	pc := cfg.PeerClient
	if pc == nil {
		pc = peerclient.New(peerclient.Config{})
	}

	deliveryTimeout := cfg.DeliveryTimeout
	if deliveryTimeout <= 0 {
		deliveryTimeout = DefaultDeliveryTimeout
	}

	maxRetryWindow := cfg.MaxRetryWindow
	if maxRetryWindow <= 0 {
		maxRetryWindow = DefaultMaxRetryWindow
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}

	maxPendingAttempts := cfg.MaxPendingPeerAttempts
	if maxPendingAttempts <= 0 {
		maxPendingAttempts = DefaultMaxPendingPeerAttempts
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	w := &Worker{
		store:                  st,
		peerClient:             pc,
		registry:               registry,
		coder:                  coder,
		isOwnAudience:          cfg.IsOwnAudience,
		logger:                 logger,
		deliveryTimeout:        deliveryTimeout,
		maxRetryWindow:         maxRetryWindow,
		pollInterval:           pollInterval,
		maxPendingPeerAttempts: maxPendingAttempts,
		now:                    nowFn,
		pendingWakeCh:          make(chan struct{}, 1),
		pendingDoneCh:          make(chan struct{}, 1),
		handlers:               make(map[string]Handler),
		pendingInFlight:        make(map[pendingInFlightKey]struct{}),
	}
	engine, err := peertransport.NewDeliveryEngine(peertransport.DeliveryEngineConfig[sqlcgen.ControlOutbox]{
		Name:               "control_outbox",
		MaxWorkers:         cfg.MaxWorkers,
		MaxInFlightPerPeer: maxInFlightPerPeer,
		BaseBackoff:        cfg.BaseBackoff,
		MaxBackoff:         cfg.MaxBackoff,
		PollInterval:       pollInterval,
		Now:                nowFn,
		Backoff:            cfg.Backoff,
		Logger:             logger,
		ListDue: func(ctx context.Context, nowMs, perPeerLimit, rowLimit int64) ([]sqlcgen.ControlOutbox, error) {
			return st.ListDueControlOutboxFair(ctx, nowMs, perPeerLimit, rowLimit)
		},
		NextAttemptAt: func(ctx context.Context) (int64, bool) {
			nextAttemptMs, lookupErr := st.Reader().GetNextControlOutboxAttemptAt(ctx)
			return nextAttemptMs, lookupErr == nil
		},
		RowID:   func(row sqlcgen.ControlOutbox) int64 { return row.ID },
		PeerID:  func(row sqlcgen.ControlOutbox) int64 { return row.PeerID },
		Deliver: w.deliverOne,
	})
	if err != nil {
		return nil, err
	}
	w.engine = engine

	return w, nil
}

// SetPendingPeerMaterializer registers fn to materialize promoted
// group_pending_peers rows into conversation_members using folded group state.
func (w *Worker) SetPendingPeerMaterializer(fn PendingPeerMaterializer) {
	w.handlersMu.Lock()
	w.materializer = fn
	w.handlersMu.Unlock()
}

// Register binds rpcType to h. It may be called during application setup before Run.
func (w *Worker) Register(rpcType string, h Handler) {
	w.handlersMu.Lock()
	w.handlers[rpcType] = h
	w.handlersMu.Unlock()
}

// MaxRetryWindow returns the configured default retry window for enqueued tasks.
func (w *Worker) MaxRetryWindow() time.Duration {
	return w.maxRetryWindow
}

// EnqueueTx inserts or updates a control_outbox task inside an active DB transaction.
// Callers should call Wake() after the transaction commits.
func EnqueueTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	rpcType string,
	peerID int64,
	dedupeKey string,
	payload []byte,
	nowMs int64,
	maxRetryWindow time.Duration,
) (sqlcgen.ControlOutbox, error) {
	if maxRetryWindow <= 0 {
		maxRetryWindow = DefaultMaxRetryWindow
	}
	if payload == nil {
		payload = []byte{}
	}
	return q.UpsertControlOutbox(ctx, sqlcgen.UpsertControlOutboxParams{
		RpcType:       rpcType,
		PeerID:        peerID,
		DedupeKey:     dedupeKey,
		Payload:       payload,
		Attempts:      0,
		NextAttemptAt: nowMs,
		MaxRetryUntil: nowMs + maxRetryWindow.Milliseconds(),
		LastError:     "",
		CreatedAt:     nowMs,
		UpdatedAt:     nowMs,
	})
}

// Wake signals both the control_outbox delivery engine and the pending-peer
// verification loop to inspect their queues immediately.
func (w *Worker) Wake() {
	w.engine.Wake()
	select {
	case w.pendingWakeCh <- struct{}{}:
	default:
	}
}

// Run executes the control_outbox delivery engine and the dedicated pending-peer
// verification loop until ctx is cancelled, then waits for all in-flight work
// to finish before returning.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	wg.Go(func() {
		w.engine.Run(ctx)
	})
	wg.Go(func() {
		w.runPendingPeers(ctx)
	})
}

func (w *Worker) runPendingPeers(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return
		}

		w.dispatchDuePendingPeers(ctx, &wg)

		delay := w.nextPendingSleepDelay(ctx)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-w.pendingWakeCh:
			timer.Stop()
		case <-w.pendingDoneCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// PromotePendingPeerByKeyID verifies a pending group peer's server key via
// proof-of-possession GetServerKey and promotes all matching pending rows into
// peers, peer_keys, and conversation_members. It tries candidate rows
// deduplicated by normalized base_url until one succeeds, and falls back to an
// already-promoted peer when no pending row remains.
func (w *Worker) PromotePendingPeerByKeyID(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	rows, err := w.store.Reader().ListGroupPendingPeersByKeyID(ctx, expectedKeyID)
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}

	seenURLs := make(map[string]struct{}, len(rows))
	var lastTransientErr error
	var lastPermErr error
	for _, row := range rows {
		urlKey := makePendingInFlightKey(row.ExpectedKeyID, row.BaseUrl).baseURL
		if _, dup := seenURLs[urlKey]; dup {
			continue
		}
		seenURLs[urlKey] = struct{}{}

		peerRow, pk, promErr := w.promotePendingPeerRow(ctx, row)
		if promErr == nil {
			return peerRow, pk, nil
		}
		if errors.Is(promErr, sql.ErrNoRows) {
			continue
		}
		if errors.Is(promErr, ErrPermanent) || peerclient.IsPermanentPeerError(promErr) {
			lastPermErr = promErr
		} else {
			lastTransientErr = promErr
		}
	}

	if peerRow, pk, lookupErr := w.lookupPromotedPeer(ctx, expectedKeyID); lookupErr == nil {
		return peerRow, pk, nil
	} else if !errors.Is(lookupErr, sql.ErrNoRows) {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, lookupErr
	}
	if lastTransientErr != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, lastTransientErr
	}
	if lastPermErr != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, lastPermErr
	}
	return sqlcgen.Peer{}, sqlcgen.PeerKey{}, sql.ErrNoRows
}

// PromotePendingPeerForConversation verifies the pending peer row scoped to
// convID and expectedKeyID, falling back to an already-promoted peer when the
// pending row has already been cleared.
func (w *Worker) PromotePendingPeerForConversation(ctx context.Context, convID int64, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	row, err := w.store.Reader().GetGroupPendingPeer(ctx, sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convID,
		ExpectedKeyID:  expectedKeyID,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.lookupPromotedPeer(ctx, expectedKeyID)
		}
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}

	peerRow, pk, promErr := w.promotePendingPeerRow(ctx, row)
	if errors.Is(promErr, sql.ErrNoRows) {
		return w.lookupPromotedPeer(ctx, expectedKeyID)
	}
	return peerRow, pk, promErr
}

// MaterializePendingPeersTx materializes any group_pending_peers rows matching
// keyID and baseURL inside an active transaction using the registered
// materializer, then deletes those pending rows.
func (w *Worker) MaterializePendingPeersTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	keyID string,
	baseURL string,
	nowMs int64,
) ([]int64, bool, error) {
	w.handlersMu.RLock()
	materializer := w.materializer
	w.handlersMu.RUnlock()
	if materializer == nil {
		return nil, false, nil
	}

	normURL, err := peerclient.NormalizeBaseURL(baseURL)
	if err != nil {
		return nil, false, nil //nolint:nilerr // invalid base URL cannot match pending rows
	}
	pendingRows, err := q.ListGroupPendingPeersByKeyID(ctx, keyID)
	if err != nil {
		return nil, false, err
	}
	matching := filterPendingByBaseURL(pendingRows, normURL)
	if len(matching) == 0 {
		return nil, false, nil
	}
	return w.materializeMatchingPendingRowsTx(ctx, q, materializer, matching, peerID, keyID, nowMs)
}

func (w *Worker) lookupPromotedPeer(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	existing, err := w.store.Reader().GetPeerWithKeyByKeyID(ctx, expectedKeyID)
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}
	peerRow, err := w.store.Reader().GetPeerByID(ctx, existing.PeerID)
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}
	pk, err := w.store.Reader().GetPeerKeyByKeyID(ctx, expectedKeyID)
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}
	return peerRow, pk, nil
}

func filterPendingByBaseURL(rows []sqlcgen.GroupPendingPeer, normBaseURL string) []sqlcgen.GroupPendingPeer {
	matching := make([]sqlcgen.GroupPendingPeer, 0, len(rows))
	for _, pRow := range rows {
		normURL, normErr := peerclient.NormalizeBaseURL(pRow.BaseUrl)
		if normErr == nil && normURL == normBaseURL {
			matching = append(matching, pRow)
		}
	}
	return matching
}

func (w *Worker) materializeMatchingPendingRowsTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	materializer PendingPeerMaterializer,
	matching []sqlcgen.GroupPendingPeer,
	peerID int64,
	keyID string,
	nowMs int64,
) ([]int64, bool, error) {
	var brokerEventIDs []int64
	wakeOutbox := false
	for _, pRow := range matching {
		if materializer != nil {
			evIDs, woke, matErr := materializer(ctx, q, pRow.ConversationID, peerID, keyID, nowMs)
			if matErr != nil {
				return nil, false, matErr
			}
			brokerEventIDs = append(brokerEventIDs, evIDs...)
			if woke {
				wakeOutbox = true
			}
		} else {
			if upErr := q.UpsertConversationMemberRole(ctx, sqlcgen.UpsertConversationMemberRoleParams{
				ConversationID: pRow.ConversationID,
				PeerID:         peerID,
				Role:           "member",
				CreatedAt:      nowMs,
			}); upErr != nil {
				return nil, false, fmt.Errorf("upsert conversation member: %w", upErr)
			}
		}
		if delErr := q.DeleteGroupPendingPeer(ctx, sqlcgen.DeleteGroupPendingPeerParams{
			ConversationID: pRow.ConversationID,
			ExpectedKeyID:  pRow.ExpectedKeyID,
		}); delErr != nil {
			return nil, false, fmt.Errorf("delete promoted pending peer: %w", delErr)
		}
	}
	return brokerEventIDs, wakeOutbox, nil
}

func (w *Worker) promotePendingPeerRow(ctx context.Context, row sqlcgen.GroupPendingPeer) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if row.ExpectedKeyID == "" {
		w.deletePendingPeerRow(ctx, row)
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(errors.New("pending peer has empty expected_key_id"))
	}

	verified, err := w.peerClient.FetchVerifiedServerKey(ctx, row.BaseUrl, row.ExpectedKeyID)
	if err != nil {
		if errors.Is(err, ErrPermanent) || peerclient.IsPermanentPeerError(err) {
			w.deletePendingPeerRow(ctx, row)
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(err)
		}
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeDBTimeout)
	defer cancel()

	w.handlersMu.RLock()
	materializer := w.materializer
	w.handlersMu.RUnlock()

	nowMs := w.now().UnixMilli()
	var promotedPeer sqlcgen.Peer
	var promotedKey sqlcgen.PeerKey
	var brokerEventIDs []int64
	wakeOutbox := false
	var conflictMsg string

	txErr := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		pendingRows, listErr := q.ListGroupPendingPeersByKeyID(dbCtx, verified.KeyID)
		if listErr != nil {
			return listErr
		}
		matching := filterPendingByBaseURL(pendingRows, verified.BaseURL)

		existingKey, keyErr := q.GetPeerWithKeyByKeyID(dbCtx, verified.KeyID)
		switch {
		case keyErr == nil:
			if existingKey.BaseUrl != verified.BaseURL {
				for _, pRow := range matching {
					if delErr := q.DeleteGroupPendingPeer(dbCtx, sqlcgen.DeleteGroupPendingPeerParams{
						ConversationID: pRow.ConversationID,
						ExpectedKeyID:  pRow.ExpectedKeyID,
					}); delErr != nil {
						return fmt.Errorf("delete conflicting pending peer: %w", delErr)
					}
				}
				conflictMsg = "key_id is already pinned to a different base_url"
				return nil
			}
			peerRow, pErr := q.GetPeerByID(dbCtx, existingKey.PeerID)
			if pErr != nil {
				return pErr
			}
			pk, pkErr := q.GetPeerKeyByKeyID(dbCtx, verified.KeyID)
			if pkErr != nil {
				return pkErr
			}
			promotedPeer = peerRow
			promotedKey = pk

		case errors.Is(keyErr, sql.ErrNoRows):
			if len(matching) == 0 {
				return sql.ErrNoRows
			}
			if _, urlErr := q.GetPeerByBaseURL(dbCtx, verified.BaseURL); urlErr == nil {
				for _, pRow := range matching {
					if delErr := q.DeleteGroupPendingPeer(dbCtx, sqlcgen.DeleteGroupPendingPeerParams{
						ConversationID: pRow.ConversationID,
						ExpectedKeyID:  pRow.ExpectedKeyID,
					}); delErr != nil {
						return fmt.Errorf("delete conflicting pending peer: %w", delErr)
					}
				}
				conflictMsg = "base_url is already pinned to a different key"
				return nil
			} else if !errors.Is(urlErr, sql.ErrNoRows) {
				return urlErr
			}

			displayName := nameutil.SanitizeTruncate(row.DisplayName)
			if displayName == "" {
				for _, pRow := range matching {
					if name := nameutil.SanitizeTruncate(pRow.DisplayName); name != "" {
						displayName = name
						break
					}
				}
			}

			createdPeer, insErr := q.InsertVerifiedGroupPeer(dbCtx, sqlcgen.InsertVerifiedGroupPeerParams{
				PublicID:                uuid.NewV7().String(),
				BaseUrl:                 verified.BaseURL,
				DisplayName:             cmp.Or(displayName, verified.BaseURL),
				SupportedSuites:         verified.SuiteID,
				DisplayNameSelfAsserted: 0,
				CreatedAt:               nowMs,
				UpdatedAt:               nowMs,
			})
			if insErr != nil {
				return fmt.Errorf("insert verified group peer: %w", insErr)
			}
			pk, pkErr := q.UpsertPeerKey(dbCtx, sqlcgen.UpsertPeerKeyParams{
				PeerID:    createdPeer.ID,
				SuiteID:   verified.SuiteID,
				KeyID:     verified.KeyID,
				PublicKey: verified.PublicKey,
				CreatedAt: nowMs,
			})
			if pkErr != nil {
				return fmt.Errorf("insert verified peer key: %w", pkErr)
			}
			promotedPeer = createdPeer
			promotedKey = pk

		default:
			return keyErr
		}

		evIDs, woke, matErr := w.materializeMatchingPendingRowsTx(dbCtx, q, materializer, matching, promotedPeer.ID, verified.KeyID, nowMs)
		if matErr != nil {
			return matErr
		}
		brokerEventIDs = append(brokerEventIDs, evIDs...)
		if woke {
			wakeOutbox = true
		}
		return nil
	})
	if txErr != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, txErr
	}
	if conflictMsg != "" {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(errors.New(conflictMsg))
	}

	for _, id := range brokerEventIDs {
		w.store.Broker().Notify(id)
	}
	if wakeOutbox {
		w.Wake()
	}

	return promotedPeer, promotedKey, nil
}

// SignedPeerCall signs reqMsg into a SignedEnvelope, invokes call, and verifies
// and unmarshals the peer's SignedEnvelope response into respMsg.
func (w *Worker) SignedPeerCall(
	ctx context.Context,
	dc DeliveryContext,
	procedure string,
	reqMsg proto.Message,
	respMsg proto.Message,
	call func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
) error {
	return peertransport.SignedPeerCall(
		ctx,
		w.peerClient,
		w.coder,
		w.isOwnAudience,
		dc.Peer.BaseUrl,
		dc.PeerKey,
		dc.LocalKey,
		procedure,
		reqMsg,
		respMsg,
		call,
	)
}

func (w *Worker) dispatchDuePendingPeers(ctx context.Context, wg *sync.WaitGroup) {
	w.pendingMu.Lock()
	inFlightCount := len(w.pendingInFlight)
	w.pendingMu.Unlock()

	if inFlightCount >= maxPendingPeerWorkers {
		return
	}

	limit := int64(maxPendingPeerWorkers + inFlightCount)
	rows, err := w.store.Reader().ListDueGroupPendingPeers(ctx, sqlcgen.ListDueGroupPendingPeersParams{
		NextAttemptAt: w.now().UnixMilli(),
		Limit:         limit,
	})
	if err != nil {
		if ctx.Err() == nil {
			w.logger.Error("control_outbox: list due group_pending_peers failed", "error", err)
		}
		return
	}

	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}

		key := makePendingInFlightKey(row.ExpectedKeyID, row.BaseUrl)
		w.pendingMu.Lock()
		if len(w.pendingInFlight) >= maxPendingPeerWorkers {
			w.pendingMu.Unlock()
			return
		}
		if _, busy := w.pendingInFlight[key]; busy {
			w.pendingMu.Unlock()
			continue
		}
		w.pendingInFlight[key] = struct{}{}
		w.pendingMu.Unlock()

		wg.Go(func() {
			progressed := false
			defer func() {
				w.pendingMu.Lock()
				delete(w.pendingInFlight, key)
				w.pendingMu.Unlock()
				if progressed {
					select {
					case w.pendingDoneCh <- struct{}{}:
					default:
					}
				}
			}()
			progressed = w.processPendingPeer(ctx, row)
		})
	}
}

func (w *Worker) processPendingPeer(parentCtx context.Context, row sqlcgen.ListDueGroupPendingPeersRow) bool {
	currentRow, reloadErr := w.store.Reader().GetGroupPendingPeer(parentCtx, sqlcgen.GetGroupPendingPeerParams{
		ConversationID: row.ConversationID,
		ExpectedKeyID:  row.ExpectedKeyID,
	})
	if reloadErr != nil {
		if errors.Is(reloadErr, sql.ErrNoRows) {
			return false
		}
		if parentCtx.Err() == nil {
			w.logger.Error("control_outbox: reload group_pending_peers failed", "conversation_id", row.ConversationID, "expected_key_id", row.ExpectedKeyID, "error", reloadErr)
		}
		return false
	}
	if currentRow.NextAttemptAt > w.now().UnixMilli() {
		return false
	}

	callCtx, cancel := context.WithTimeout(parentCtx, w.deliveryTimeout)
	defer cancel()

	_, _, err := w.promotePendingPeerRow(callCtx, currentRow)
	if err == nil {
		return true
	}
	if parentCtx.Err() != nil || errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if errors.Is(err, ErrPermanent) || peerclient.IsPermanentPeerError(err) {
		return true
	}

	nowMs := w.now().UnixMilli()
	negTTL := max(w.peerClient.NegativeCacheTTL(), 0)
	maxRetryUntil := currentRow.CreatedAt + w.maxRetryWindow.Milliseconds()

	if errors.Is(err, peerclient.ErrServerKeyCached) {
		nextAttemptMs := nowMs + negTTL.Milliseconds()
		if nextAttemptMs > maxRetryUntil {
			w.deletePendingPeerRow(parentCtx, currentRow)
			return true
		}
		dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
		defer dbCancel()
		if updErr := w.store.Writer().UpdateGroupPendingPeerRetry(dbCtx, sqlcgen.UpdateGroupPendingPeerRetryParams{
			Attempts:       currentRow.Attempts,
			NextAttemptAt:  nextAttemptMs,
			ConversationID: currentRow.ConversationID,
			ExpectedKeyID:  currentRow.ExpectedKeyID,
		}); updErr != nil {
			w.logger.Error("control_outbox: reschedule cached group_pending_peers failed", "conversation_id", currentRow.ConversationID, "expected_key_id", currentRow.ExpectedKeyID, "error", updErr)
			return false
		}
		return true
	}

	nextAttempts := currentRow.Attempts + 1
	delay := max(w.engine.Backoff(nextAttempts), negTTL)
	nextAttemptMs := nowMs + delay.Milliseconds()

	if nextAttempts >= int64(w.maxPendingPeerAttempts) || nextAttemptMs > maxRetryUntil {
		w.deletePendingPeerRow(parentCtx, currentRow)
		return true
	}

	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer dbCancel()
	if updErr := w.store.Writer().UpdateGroupPendingPeerRetry(dbCtx, sqlcgen.UpdateGroupPendingPeerRetryParams{
		Attempts:       nextAttempts,
		NextAttemptAt:  nextAttemptMs,
		ConversationID: currentRow.ConversationID,
		ExpectedKeyID:  currentRow.ExpectedKeyID,
	}); updErr != nil {
		w.logger.Error("control_outbox: update group_pending_peers retry failed", "conversation_id", currentRow.ConversationID, "expected_key_id", currentRow.ExpectedKeyID, "error", updErr)
		return false
	}
	return true
}

func (w *Worker) deletePendingPeerRow(parentCtx context.Context, row sqlcgen.GroupPendingPeer) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()
	if err := w.store.Writer().DeleteGroupPendingPeer(dbCtx, sqlcgen.DeleteGroupPendingPeerParams{
		ConversationID: row.ConversationID,
		ExpectedKeyID:  row.ExpectedKeyID,
	}); err != nil {
		w.logger.Error("control_outbox: delete group_pending_peers row failed", "conversation_id", row.ConversationID, "expected_key_id", row.ExpectedKeyID, "error", err)
	}
}

func (w *Worker) nextPendingSleepDelay(ctx context.Context) time.Duration {
	pendingNext, err := w.store.Reader().GetNextGroupPendingPeerAttemptAt(ctx)
	if err != nil {
		return w.pollInterval
	}

	diffMs := pendingNext - w.now().UnixMilli()
	if diffMs <= 0 {
		return w.pollInterval
	}

	return min(time.Duration(diffMs)*time.Millisecond, w.pollInterval)
}

func (w *Worker) deliverOne(parentCtx context.Context, row sqlcgen.ControlOutbox) bool {
	// Re-verify the row still exists and is due to guard against a stale
	// ListDueControlOutbox snapshot racing with a just-finished worker.
	currentRow, reloadErr := w.store.Reader().GetControlOutboxByID(parentCtx, row.ID)
	if reloadErr != nil {
		if errors.Is(reloadErr, sql.ErrNoRows) {
			return false
		}
		if parentCtx.Err() == nil {
			w.logger.Error("control_outbox: reload row failed", "outbox_id", row.ID, "error", reloadErr)
		}
		return false
	}
	if currentRow.NextAttemptAt > w.now().UnixMilli() {
		return false
	}
	row = currentRow

	w.handlersMu.RLock()
	handler, ok := w.handlers[row.RpcType]
	w.handlersMu.RUnlock()
	if !ok || handler.Deliver == nil {
		w.logger.Error("control_outbox: unregistered rpc_type", "outbox_id", row.ID, "rpc_type", row.RpcType)
		return w.failPermanent(parentCtx, row, nil, fmt.Sprintf("unregistered rpc_type %q", row.RpcType))
	}

	peerRow, err := w.store.Reader().GetPeerByID(parentCtx, row.PeerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.deleteOrphan(parentCtx, row.ID)
		}
		if parentCtx.Err() == nil {
			w.logger.Error("control_outbox: load peer failed", "outbox_id", row.ID, "peer_id", row.PeerID, "error", err)
		}
		return false
	}

	callCtx, cancel := context.WithTimeout(parentCtx, w.deliveryTimeout)
	defer cancel()

	dc := DeliveryContext{
		Row:  row,
		Peer: peerRow,
	}

	if handler.RequiresPeerKey {
		peerKey, keysErr := peertransport.ResolveActivePeerKey(parentCtx, w.store.Reader(), peerRow.ID)
		if keysErr != nil {
			if errors.Is(keysErr, sql.ErrNoRows) {
				return w.handleFailure(parentCtx, row, handler, Permanent(errors.New("peer has no verified signing key")))
			}
			if parentCtx.Err() == nil {
				w.logger.Error("control_outbox: resolve active peer key failed", "outbox_id", row.ID, "peer_id", peerRow.ID, "error", keysErr)
			}
			return false
		}
		dc.PeerKey = peerKey

		localKey, keyErr := w.store.Reader().GetActiveServerKey(parentCtx)
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return w.handleFailure(parentCtx, row, handler, Permanent(errors.New("server signing key is not initialized")))
			}
			if parentCtx.Err() == nil {
				w.logger.Error("control_outbox: load active server key failed", "outbox_id", row.ID, "error", keyErr)
			}
			return false
		}
		dc.LocalKey = localKey
	}

	deliverErr := handler.Deliver(callCtx, dc)
	if deliverErr == nil {
		return w.markSucceeded(parentCtx, row)
	}

	if parentCtx.Err() != nil {
		return false
	}
	return w.handleFailure(parentCtx, row, handler, deliverErr)
}

func (w *Worker) handleFailure(parentCtx context.Context, row sqlcgen.ControlOutbox, handler Handler, deliverErr error) bool {
	permanent := errors.Is(deliverErr, ErrPermanent) || peerclient.IsPermanentPeerError(deliverErr)
	w.logger.Warn("control_outbox: delivery attempt failed",
		"outbox_id", row.ID,
		"rpc_type", row.RpcType,
		"peer_id", row.PeerID,
		"permanent", permanent,
		"error", deliverErr,
	)
	errMsg := peerclient.LocalErrorMessage(deliverErr)
	if permanent {
		return w.failPermanent(parentCtx, row, handler.OnPermanentFailure, errMsg)
	}

	nowMs := w.now().UnixMilli()
	nextAttempts := row.Attempts + 1
	delay := max(w.engine.Backoff(nextAttempts), 0)
	nextAttemptMs := nowMs + delay.Milliseconds()

	if nowMs >= row.MaxRetryUntil || nextAttemptMs > row.MaxRetryUntil {
		return w.failPermanent(parentCtx, row, handler.OnPermanentFailure, errMsg)
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if updErr := q.UpdateControlOutboxRetry(dbCtx, sqlcgen.UpdateControlOutboxRetryParams{
			Attempts:      nextAttempts,
			NextAttemptAt: nextAttemptMs,
			LastError:     errMsg,
			UpdatedAt:     nowMs,
			ID:            row.ID,
		}); updErr != nil {
			return fmt.Errorf("update control_outbox retry: %w", updErr)
		}
		if incErr := q.IncrementPeerConsecutiveFailures(dbCtx, sqlcgen.IncrementPeerConsecutiveFailuresParams{
			UpdatedAt: nowMs,
			ID:        row.PeerID,
		}); incErr != nil {
			return fmt.Errorf("increment peer consecutive_failures: %w", incErr)
		}
		return nil
	})
	if err != nil {
		w.logger.Error("control_outbox: schedule retry failed", "outbox_id", row.ID, "rpc_type", row.RpcType, "error", err)
		return false
	}
	return true
}

func (w *Worker) markSucceeded(parentCtx context.Context, row sqlcgen.ControlOutbox) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	nowMs := w.now().UnixMilli()
	err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if delErr := q.DeleteControlOutboxByID(dbCtx, row.ID); delErr != nil {
			return fmt.Errorf("delete control_outbox row: %w", delErr)
		}
		if resetErr := q.ResetPeerConsecutiveFailures(dbCtx, sqlcgen.ResetPeerConsecutiveFailuresParams{
			UpdatedAt: nowMs,
			ID:        row.PeerID,
		}); resetErr != nil {
			return fmt.Errorf("reset peer consecutive_failures: %w", resetErr)
		}
		return nil
	})
	if err != nil {
		w.logger.Error("control_outbox: mark succeeded failed", "outbox_id", row.ID, "rpc_type", row.RpcType, "error", err)
		return false
	}
	return true
}

func (w *Worker) failPermanent(
	parentCtx context.Context,
	row sqlcgen.ControlOutbox,
	onFail func(ctx context.Context, row sqlcgen.ControlOutbox, errMsg string),
	errMsg string,
) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	nowMs := w.now().UnixMilli()
	err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if delErr := q.DeleteControlOutboxByID(dbCtx, row.ID); delErr != nil {
			return fmt.Errorf("delete control_outbox row: %w", delErr)
		}
		if incErr := q.IncrementPeerConsecutiveFailures(dbCtx, sqlcgen.IncrementPeerConsecutiveFailuresParams{
			UpdatedAt: nowMs,
			ID:        row.PeerID,
		}); incErr != nil {
			return fmt.Errorf("increment peer consecutive_failures: %w", incErr)
		}
		return nil
	})
	if err != nil {
		w.logger.Error("control_outbox: permanent failure cleanup failed", "outbox_id", row.ID, "rpc_type", row.RpcType, "error", err)
		return false
	}
	if onFail != nil {
		onFail(dbCtx, row, errMsg)
	}
	return true
}

func (w *Worker) deleteOrphan(parentCtx context.Context, outboxID int64) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()
	if err := w.store.Writer().DeleteControlOutboxByID(dbCtx, outboxID); err != nil {
		w.logger.Error("control_outbox: delete orphan row failed", "outbox_id", outboxID, "error", err)
		return false
	}
	return true
}
