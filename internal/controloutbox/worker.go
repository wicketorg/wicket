// Package controloutbox provides a durable retry worker for outbound signed
// peer control RPCs and background GetServerKey verification tasks.
package controloutbox

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// DefaultMaxWorkers bounds concurrent outbound control RPC deliveries.
	DefaultMaxWorkers = 8

	// DefaultDeliveryTimeout bounds each individual outbound peer RPC.
	DefaultDeliveryTimeout = 10 * time.Second

	// DefaultBaseBackoff is the initial retry delay after a transient failure.
	DefaultBaseBackoff = 2 * time.Second

	// DefaultMaxBackoff caps the exponential retry delay.
	DefaultMaxBackoff = 15 * time.Minute

	// DefaultMaxRetryWindow is the maximum time window over which transient
	// failures are retried (7 days).
	DefaultMaxRetryWindow = 7 * 24 * time.Hour

	// DefaultPollInterval is the upper bound between idle outbox checks.
	DefaultPollInterval = 5 * time.Second

	// RPCTypeVerifyPeerKey verifies a Stage 1 referenced peer's key via GetServerKey.
	RPCTypeVerifyPeerKey = "verify_peer_key"

	// RPCTypeDeliverGroupInvite sends PeerService.DeliverGroupInvite.
	RPCTypeDeliverGroupInvite = "deliver_group_invite"

	// RPCTypeDeliverGroupEvent sends PeerService.DeliverGroupEvent.
	RPCTypeDeliverGroupEvent = "deliver_group_event"

	// RPCTypeRequestDirectMessage sends PeerService.RequestDirectMessage.
	RPCTypeRequestDirectMessage = "request_direct_message"

	// RPCTypeRespondDirectMessage sends PeerService.RespondDirectMessage.
	RPCTypeRespondDirectMessage = "respond_direct_message"

	finalizeDBTimeout   = 5 * time.Second
	maxErrorMessageLen  = 512
	maxBackoffShiftBits = 30
)

// ErrPermanent wraps an error that must not be retried by the control_outbox worker.
var ErrPermanent = errors.New("permanent control delivery error")

// Permanent wraps err so the control_outbox worker treats it as a permanent failure.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrPermanent, err)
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

// Handler executes one outbound control_outbox task type.
type Handler struct {
	// RequiresPeerKey specifies whether the target peer must be key_verified = 1
	// before Deliver is called. When true and the peer is Stage 1 (key_verified = 0),
	// the worker runs inline GetServerKey verification first.
	RequiresPeerKey bool

	// Deliver executes one delivery attempt. Returning nil deletes the task and
	// resets peers.consecutive_failures to 0.
	Deliver func(ctx context.Context, dc DeliveryContext) error

	// OnPermanentFailure is optionally called when a task fails permanently or
	// exceeds its retry window.
	OnPermanentFailure func(ctx context.Context, row sqlcgen.ControlOutbox, errMsg string)
}

// Worker asynchronously processes SQLite control_outbox rows with bounded
// concurrency, per-delivery timeouts, Stage 1 inline key verification, and
// 7-day exponential backoff with equal jitter.
type Worker struct {
	store           *store.Store
	peerClient      *peerclient.Client
	registry        *peercrypto.Registry
	coder           *peercrypto.EnvelopeCoder
	isOwnAudience   func(string) bool
	logger          *slog.Logger
	maxWorkers      int
	deliveryTimeout time.Duration
	baseBackoff     time.Duration
	maxBackoff      time.Duration
	maxRetryWindow  time.Duration
	pollInterval    time.Duration
	now             func() time.Time
	backoffFn       func(attempt int64) time.Duration

	wakeCh chan struct{}
	doneCh chan struct{}

	handlersMu sync.RWMutex
	handlers   map[string]Handler

	mu       sync.Mutex
	inFlight map[int64]struct{}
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

	maxWorkers := cfg.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}

	deliveryTimeout := cfg.DeliveryTimeout
	if deliveryTimeout <= 0 {
		deliveryTimeout = DefaultDeliveryTimeout
	}

	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}

	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = DefaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	maxRetryWindow := cfg.MaxRetryWindow
	if maxRetryWindow <= 0 {
		maxRetryWindow = DefaultMaxRetryWindow
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	w := &Worker{
		store:           st,
		peerClient:      pc,
		registry:        registry,
		coder:           coder,
		isOwnAudience:   cfg.IsOwnAudience,
		logger:          logger,
		maxWorkers:      maxWorkers,
		deliveryTimeout: deliveryTimeout,
		baseBackoff:     baseBackoff,
		maxBackoff:      maxBackoff,
		maxRetryWindow:  maxRetryWindow,
		pollInterval:    pollInterval,
		now:             nowFn,
		wakeCh:          make(chan struct{}, 1),
		doneCh:          make(chan struct{}, 1),
		handlers:        make(map[string]Handler),
		inFlight:        make(map[int64]struct{}, maxWorkers),
	}
	if cfg.Backoff != nil {
		w.backoffFn = cfg.Backoff
	} else {
		w.backoffFn = w.defaultBackoff
	}

	w.Register(RPCTypeVerifyPeerKey, Handler{
		RequiresPeerKey: false,
		Deliver: func(ctx context.Context, dc DeliveryContext) error {
			if dc.Peer.KeyVerified == 1 {
				return nil
			}
			_, _, err := w.VerifyAndPromotePeerKey(ctx, dc.Peer)
			return err
		},
	})

	return w, nil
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

// Wake signals the worker loop to inspect control_outbox immediately.
func (w *Worker) Wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

// Run executes the control_outbox delivery loop until ctx is cancelled, then
// waits for all in-flight deliveries to finish before returning.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return
		}

		w.dispatchDue(ctx, &wg)

		delay := w.nextSleepDelay(ctx)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-w.wakeCh:
			timer.Stop()
		case <-w.doneCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// VerifyAndPromotePeerKey fetches GetServerKey from peerRow.BaseUrl, verifies
// KeyID(public_key) == peerRow.ExpectedKeyID, and promotes the peer to
// key_verified = 1 with a populated peer_keys row.
// Unreachable or transient errors are returned as retryable; key mismatches and
// invalid/blocked URLs are returned as permanent errors.
func (w *Worker) VerifyAndPromotePeerKey(ctx context.Context, peerRow sqlcgen.Peer) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if peerRow.ExpectedKeyID == "" {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(errors.New("referenced peer has empty expected_key_id"))
	}

	remoteClient, err := w.peerClient.PeerServiceClient(peerRow.BaseUrl)
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, fmt.Errorf("create peer client: %w", err)
	}

	resp, err := remoteClient.GetServerKey(ctx, connect.NewRequest(&wicketv1.GetServerKeyRequest{}))
	if err != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, err
	}

	suiteID := resp.Msg.GetSuiteId()
	pubKey := resp.Msg.GetPublicKey()
	if suiteID == "" || len(pubKey) == 0 {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(errors.New("peer returned empty server key"))
	}
	if _, suiteErr := w.registry.Get(suiteID); suiteErr != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(fmt.Errorf("peer returned unsupported suite %q: %w", suiteID, suiteErr))
	}

	gotKeyID := peercrypto.KeyID(pubKey)
	if subtle.ConstantTimeCompare([]byte(gotKeyID), []byte(peerRow.ExpectedKeyID)) != 1 {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(fmt.Errorf("peer server key mismatch: got %q, want %q", gotKeyID, peerRow.ExpectedKeyID))
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeDBTimeout)
	defer cancel()

	nowMs := w.now().UnixMilli()
	var promotedPeer sqlcgen.Peer
	var promotedKey sqlcgen.PeerKey

	txErr := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		current, lookupErr := q.GetPeerByID(dbCtx, peerRow.ID)
		if lookupErr != nil {
			return lookupErr
		}
		if current.KeyVerified == 1 {
			keys, keysErr := q.ListPeerKeysByPeerID(dbCtx, current.ID)
			if keysErr != nil {
				return keysErr
			}
			if len(keys) == 0 {
				return Permanent(errors.New("verified peer has no peer_keys row"))
			}
			promotedPeer = current
			promotedKey = keys[len(keys)-1]
			return nil
		}
		if current.ExpectedKeyID != gotKeyID {
			return Permanent(errors.New("peer expected_key_id changed during verification"))
		}

		pk, pkErr := q.UpsertPeerKey(dbCtx, sqlcgen.UpsertPeerKeyParams{
			PeerID:    current.ID,
			SuiteID:   suiteID,
			KeyID:     gotKeyID,
			PublicKey: pubKey,
			CreatedAt: nowMs,
		})
		if pkErr != nil {
			return fmt.Errorf("insert verified peer key: %w", pkErr)
		}
		if promErr := q.PromoteReferencedPeer(dbCtx, sqlcgen.PromoteReferencedPeerParams{
			SupportedSuites: suiteID,
			UpdatedAt:       nowMs,
			ID:              current.ID,
		}); promErr != nil {
			return fmt.Errorf("promote referenced peer: %w", promErr)
		}

		updated, reloadErr := q.GetPeerByID(dbCtx, current.ID)
		if reloadErr != nil {
			return reloadErr
		}
		promotedPeer = updated
		promotedKey = pk
		return nil
	})
	if txErr != nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, txErr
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
	call func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*connect.Response[wicketv1.SignedEnvelope], error),
) error {
	signedReq, err := w.coder.SignMessage(
		procedure,
		peercrypto.DirectionRequest,
		dc.LocalKey.SuiteID,
		dc.LocalKey.KeyID,
		dc.LocalKey.PrivateKey,
		dc.Peer.BaseUrl,
		nil,
		reqMsg,
	)
	if err != nil {
		return Permanent(fmt.Errorf("sign %s request: %w", procedure, err))
	}
	reqHash, err := peercrypto.RequestHash(signedReq, procedure)
	if err != nil {
		return Permanent(fmt.Errorf("hash %s request: %w", procedure, err))
	}

	remoteClient, err := w.peerClient.PeerServiceClient(dc.Peer.BaseUrl)
	if err != nil {
		return fmt.Errorf("create peer client: %w", err)
	}

	rpcResp, err := call(remoteClient, signedReq)
	if err != nil {
		return err
	}

	respEnv := rpcResp.Msg
	if respEnv == nil {
		return Permanent(errors.New("peer returned empty signed response"))
	}
	if respEnv.GetSuiteId() != dc.PeerKey.SuiteID ||
		subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(dc.PeerKey.KeyID)) != 1 {
		return Permanent(errors.New("peer response key did not match pinned peer key"))
	}
	if !w.isOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return Permanent(errors.New("peer response does not match request"))
	}

	if err := w.coder.VerifyAndUnmarshal(
		respEnv,
		procedure,
		peercrypto.DirectionResponse,
		dc.PeerKey.PublicKey,
		respMsg,
	); err != nil {
		if errors.Is(err, peercrypto.ErrTimestampOutOfWindow) {
			return fmt.Errorf("verify peer response timestamp: %w", err)
		}
		return Permanent(fmt.Errorf("verify peer response: %w", err))
	}

	return nil
}

func (w *Worker) dispatchDue(ctx context.Context, wg *sync.WaitGroup) {
	w.mu.Lock()
	inFlightCount := len(w.inFlight)
	w.mu.Unlock()

	if inFlightCount >= w.maxWorkers {
		return
	}

	limit := int64(w.maxWorkers + inFlightCount)
	rows, err := w.store.Reader().ListDueControlOutbox(ctx, sqlcgen.ListDueControlOutboxParams{
		NextAttemptAt: w.now().UnixMilli(),
		Limit:         limit,
	})
	if err != nil {
		if ctx.Err() == nil {
			w.logger.Error("control_outbox: list due rows failed", "error", err)
		}
		return
	}

	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}

		w.mu.Lock()
		if len(w.inFlight) >= w.maxWorkers {
			w.mu.Unlock()
			return
		}
		if _, busy := w.inFlight[row.ID]; busy {
			w.mu.Unlock()
			continue
		}
		w.inFlight[row.ID] = struct{}{}
		w.mu.Unlock()

		wg.Go(func() {
			progressed := false
			defer func() {
				w.mu.Lock()
				delete(w.inFlight, row.ID)
				w.mu.Unlock()
				if progressed {
					select {
					case w.doneCh <- struct{}{}:
					default:
					}
				}
			}()
			progressed = w.deliverOne(ctx, row)
		})
	}
}

func (w *Worker) nextSleepDelay(ctx context.Context) time.Duration {
	nextAttemptMs, err := w.store.Reader().GetNextControlOutboxAttemptAt(ctx)
	if err != nil {
		return w.pollInterval
	}

	nowMs := w.now().UnixMilli()
	diffMs := nextAttemptMs - nowMs
	if diffMs <= 0 {
		return w.pollInterval
	}

	delay := time.Duration(diffMs) * time.Millisecond
	return min(delay, w.pollInterval)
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
		if peerRow.KeyVerified == 0 {
			promotedPeer, promotedKey, verifyErr := w.VerifyAndPromotePeerKey(callCtx, peerRow)
			if verifyErr != nil {
				if parentCtx.Err() != nil {
					return false
				}
				return w.handleFailure(parentCtx, row, handler, verifyErr)
			}
			dc.Peer = promotedPeer
			dc.PeerKey = promotedKey
		} else {
			peerKeys, keysErr := w.store.Reader().ListPeerKeysByPeerID(parentCtx, peerRow.ID)
			if keysErr != nil {
				if parentCtx.Err() == nil {
					w.logger.Error("control_outbox: list peer keys failed", "outbox_id", row.ID, "peer_id", peerRow.ID, "error", keysErr)
				}
				return false
			}
			if len(peerKeys) == 0 {
				return w.handleFailure(parentCtx, row, handler, Permanent(errors.New("peer has no verified signing key")))
			}
			dc.PeerKey = peerKeys[len(peerKeys)-1]
		}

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
	errMsg := truncateErrorMessage(deliverErr.Error())
	permanent := errors.Is(deliverErr, ErrPermanent) || peerclient.IsPermanentPeerError(deliverErr)
	if permanent {
		return w.failPermanent(parentCtx, row, handler.OnPermanentFailure, errMsg)
	}

	nowMs := w.now().UnixMilli()
	nextAttempts := row.Attempts + 1
	delay := max(w.backoffFn(nextAttempts), 0)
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

func (w *Worker) defaultBackoff(attempt int64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	shift := min(attempt-1, maxBackoffShiftBits)

	delay := w.baseBackoff
	for range shift {
		if delay >= w.maxBackoff/2 {
			delay = w.maxBackoff
			break
		}
		delay *= 2
	}
	delay = min(delay, w.maxBackoff)

	half := delay / 2
	if half <= 0 {
		return delay
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(half)))
	if err != nil {
		return delay
	}
	return half + time.Duration(n.Int64())
}

func truncateErrorMessage(msg string) string {
	clean := strings.ToValidUTF8(strings.TrimSpace(msg), "")
	if len(clean) <= maxErrorMessageLen {
		return clean
	}
	cut := maxErrorMessageLen
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut]
}
