package messaging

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

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/events"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// DefaultMaxWorkers bounds concurrent outbound message deliveries.
	DefaultMaxWorkers = 8

	// DefaultDeliveryTimeout bounds each individual PeerService.DeliverMessage RPC.
	DefaultDeliveryTimeout = 10 * time.Second

	// DefaultBaseBackoff is the initial retry delay after a transient failure.
	DefaultBaseBackoff = 2 * time.Second

	// DefaultMaxBackoff caps the exponential retry delay.
	DefaultMaxBackoff = 15 * time.Minute

	// DefaultMaxRetryWindow is the maximum time window over which transient
	// failures are retried before marking a message failed.
	DefaultMaxRetryWindow = 24 * time.Hour

	// DefaultPollInterval is the upper bound between idle outbox checks.
	DefaultPollInterval = 5 * time.Second

	finalizeDBTimeout   = 5 * time.Second
	maxErrorMessageLen  = 512
	maxBackoffShiftBits = 30
)

// OutboxConfig configures OutboxWorker.
type OutboxConfig struct {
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

	// MaxRetryWindow bounds total retry duration from outbox.created_at.
	// Defaults to DefaultMaxRetryWindow (24h).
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

// OutboxWorker asynchronously delivers pending SQLite outbox rows with bounded
// concurrency, per-delivery timeouts, and exponential backoff with jitter.
type OutboxWorker struct {
	store           *store.Store
	peerClient      *peerclient.Client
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

	mu       sync.Mutex
	inFlight map[int64]struct{}
}

// NewOutboxWorker constructs an OutboxWorker backed by st.
func NewOutboxWorker(st *store.Store, cfg OutboxConfig) (*OutboxWorker, error) {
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

	w := &OutboxWorker{
		store:           st,
		peerClient:      pc,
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
		inFlight:        make(map[int64]struct{}, maxWorkers),
	}
	if cfg.Backoff != nil {
		w.backoffFn = cfg.Backoff
	} else {
		w.backoffFn = w.defaultBackoff
	}
	return w, nil
}

// Wake signals the worker loop to inspect the outbox immediately.
func (w *OutboxWorker) Wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

// Run executes the outbox delivery loop until ctx is cancelled, then waits for
// all in-flight deliveries to finish before returning.
func (w *OutboxWorker) Run(ctx context.Context) {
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

func (w *OutboxWorker) dispatchDue(ctx context.Context, wg *sync.WaitGroup) {
	w.mu.Lock()
	inFlightCount := len(w.inFlight)
	w.mu.Unlock()

	if inFlightCount >= w.maxWorkers {
		return
	}

	limit := int64(w.maxWorkers + inFlightCount)
	rows, err := w.store.Reader().ListDueOutbox(ctx, sqlcgen.ListDueOutboxParams{
		NextAttemptAt: w.now().UnixMilli(),
		Limit:         limit,
	})
	if err != nil {
		if ctx.Err() == nil {
			w.logger.Error("outbox: list due rows failed", "error", err)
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

func (w *OutboxWorker) nextSleepDelay(ctx context.Context) time.Duration {
	nextAttemptMs, err := w.store.Reader().GetNextOutboxAttemptAt(ctx)
	if err != nil {
		return w.pollInterval
	}

	nowMs := w.now().UnixMilli()
	diffMs := nextAttemptMs - nowMs
	if diffMs <= 0 {
		// Any due rows are either currently in-flight or waiting on worker slots.
		// Wait for doneCh/wakeCh or pollInterval rather than busy-spinning.
		return w.pollInterval
	}

	delay := time.Duration(diffMs) * time.Millisecond
	return min(delay, w.pollInterval)
}

func (w *OutboxWorker) deliverOne(parentCtx context.Context, row sqlcgen.Outbox) bool {
	msg, err := w.store.Reader().GetMessageByID(parentCtx, row.MessageID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.deleteOrphanOutbox(parentCtx, row.ID)
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: load message failed", "outbox_id", row.ID, "message_id", row.MessageID, "error", err)
		}
		return false
	}
	if msg.Direction != directionOutgoing || msg.Status != statusPending {
		return w.deleteOrphanOutbox(parentCtx, row.ID)
	}

	conv, err := w.store.Reader().GetConversationByID(parentCtx, msg.ConversationID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.deleteOrphanOutbox(parentCtx, row.ID)
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: load conversation failed", "outbox_id", row.ID, "conversation_id", msg.ConversationID, "error", err)
		}
		return false
	}

	peerRow, err := w.store.Reader().GetPeerByID(parentCtx, row.PeerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.markFailed(parentCtx, row, msg, conv, "contact no longer exists")
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: load peer failed", "outbox_id", row.ID, "peer_id", row.PeerID, "error", err)
		}
		return false
	}

	peerKeys, err := w.store.Reader().ListPeerKeysByPeerID(parentCtx, row.PeerID)
	if err != nil {
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: list peer keys failed", "outbox_id", row.ID, "peer_id", row.PeerID, "error", err)
		}
		return false
	}
	if len(peerKeys) == 0 {
		return w.markFailed(parentCtx, row, msg, conv, "contact has no pinned signing key")
	}
	peerKey := peerKeys[len(peerKeys)-1]

	localKey, err := w.store.Reader().GetActiveServerKey(parentCtx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.markFailed(parentCtx, row, msg, conv, "server signing key is not initialized")
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: load active server key failed", "outbox_id", row.ID, "error", err)
		}
		return false
	}

	callCtx, cancel := context.WithTimeout(parentCtx, w.deliveryTimeout)
	defer cancel()

	permanent, deliverErr := w.sendSignedDelivery(callCtx, peerRow.BaseUrl, peerKey, localKey, msg)
	if deliverErr == nil {
		return w.markSent(parentCtx, row, msg, conv)
	}

	// If the worker itself is shutting down, leave the outbox row untouched for next startup.
	if parentCtx.Err() != nil {
		return false
	}

	errMsg := truncateErrorMessage(deliverErr.Error())
	if permanent {
		return w.markFailed(parentCtx, row, msg, conv, errMsg)
	}

	return w.scheduleRetryOrFail(parentCtx, row, msg, conv, errMsg)
}

func (w *OutboxWorker) sendSignedDelivery(
	ctx context.Context,
	peerBaseURL string,
	peerKey sqlcgen.PeerKey,
	localKey sqlcgen.ServerKey,
	msg sqlcgen.Message,
) (permanent bool, err error) {
	deliverReq := &wicketv1.DeliverMessageRequest{
		MessageId:    msg.PublicID,
		ContentType:  msg.ContentType,
		Body:         msg.Body,
		SentAtUnixMs: msg.CreatedAt,
	}

	signedReq, err := w.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		peerBaseURL,
		nil,
		deliverReq,
	)
	if err != nil {
		return true, fmt.Errorf("sign message request: %w", err)
	}
	reqHash, err := peercrypto.RequestHash(signedReq, wicketv1connect.PeerServiceDeliverMessageProcedure)
	if err != nil {
		return true, fmt.Errorf("hash message request: %w", err)
	}

	remoteClient, err := w.peerClient.PeerServiceClient(peerBaseURL)
	if err != nil {
		return isPermanentDeliveryError(err), fmt.Errorf("create peer client: %w", err)
	}

	rpcResp, err := remoteClient.DeliverMessage(ctx, connect.NewRequest(signedReq))
	if err != nil {
		return isPermanentDeliveryError(err), err
	}

	respEnv := rpcResp.Msg
	if respEnv == nil {
		return true, errors.New("peer returned empty signed response")
	}
	if respEnv.GetSuiteId() != peerKey.SuiteID ||
		subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(peerKey.KeyID)) != 1 {
		return true, errors.New("peer response key did not match pinned contact key")
	}
	if !w.isOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return true, errors.New("peer response does not match the delivery request")
	}

	var deliverResp wicketv1.DeliverMessageResponse
	if err := w.coder.VerifyAndUnmarshal(
		respEnv,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionResponse,
		peerKey.PublicKey,
		&deliverResp,
	); err != nil {
		if errors.Is(err, peercrypto.ErrTimestampOutOfWindow) {
			return false, fmt.Errorf("verify peer response timestamp: %w", err)
		}
		return true, fmt.Errorf("verify peer response: %w", err)
	}

	if deliverResp.GetMessageId() != msg.PublicID {
		return true, errors.New("peer acknowledged unexpected message_id")
	}
	return false, nil
}

func (w *OutboxWorker) markSent(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation) bool {
	return w.finalizeDelivery(parentCtx, row, msg, conv, statusSent, wicketv1.MessageStatus_MESSAGE_STATUS_SENT, "")
}

func (w *OutboxWorker) markFailed(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) bool {
	return w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, errMsg)
}

func (w *OutboxWorker) finalizeDelivery(
	parentCtx context.Context,
	row sqlcgen.Outbox,
	msg sqlcgen.Message,
	conv sqlcgen.Conversation,
	dbStatus string,
	protoStatus wicketv1.MessageStatus,
	errMsg string,
) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	nowMs := w.now().UnixMilli()
	var eventID int64
	var notified bool

	err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if delErr := q.DeleteOutboxByID(dbCtx, row.ID); delErr != nil {
			return fmt.Errorf("delete outbox row: %w", delErr)
		}

		current, lookupErr := q.GetMessageByID(dbCtx, msg.ID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("reload message: %w", lookupErr)
		}
		if current.Status != statusPending {
			return nil
		}

		if _, updErr := q.UpdateMessageStatus(dbCtx, sqlcgen.UpdateMessageStatusParams{
			Status:       dbStatus,
			ErrorMessage: errMsg,
			UpdatedAt:    nowMs,
			ID:           msg.ID,
		}); updErr != nil {
			return fmt.Errorf("mark message %s: %w", dbStatus, updErr)
		}

		ev, evErr := events.InsertTx(
			dbCtx,
			q,
			events.MessageStatusChanged(msg.PublicID, conv.PublicID, protoStatus, errMsg),
			nowMs,
		)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		notified = true
		return nil
	})
	if err != nil {
		w.logger.Error("outbox: finalize delivery failed", "outbox_id", row.ID, "message_id", msg.PublicID, "status", dbStatus, "error", err)
		return false
	}
	if notified {
		w.store.Broker().Notify(eventID)
	}
	return true
}

func (w *OutboxWorker) scheduleRetryOrFail(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) bool {
	nowMs := w.now().UnixMilli()
	deadlineMs := row.CreatedAt + w.maxRetryWindow.Milliseconds()
	nextAttempts := row.Attempts + 1
	delay := max(w.backoffFn(nextAttempts), 0)
	nextAttemptMs := nowMs + delay.Milliseconds()

	if nowMs >= deadlineMs || nextAttemptMs > deadlineMs {
		return w.markFailed(parentCtx, row, msg, conv, errMsg)
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	if err := w.store.Writer().UpdateOutboxRetry(dbCtx, sqlcgen.UpdateOutboxRetryParams{
		Attempts:      nextAttempts,
		NextAttemptAt: nextAttemptMs,
		LastError:     errMsg,
		UpdatedAt:     nowMs,
		ID:            row.ID,
	}); err != nil {
		w.logger.Error("outbox: update retry schedule failed", "outbox_id", row.ID, "message_id", msg.PublicID, "error", err)
		return false
	}
	return true
}

func (w *OutboxWorker) deleteOrphanOutbox(parentCtx context.Context, outboxID int64) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()
	if err := w.store.Writer().DeleteOutboxByID(dbCtx, outboxID); err != nil {
		w.logger.Error("outbox: delete orphan row failed", "outbox_id", outboxID, "error", err)
		return false
	}
	return true
}

func (w *OutboxWorker) defaultBackoff(attempt int64) time.Duration {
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

	// Equal jitter: [delay/2, delay) so retries spread out without exceeding maxBackoff.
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

func isPermanentDeliveryError(err error) bool {
	if errors.Is(err, peerclient.ErrInsecureScheme) ||
		errors.Is(err, peerclient.ErrInvalidPeerURL) ||
		errors.Is(err, peerclient.ErrBlockedAddress) {
		return true
	}

	if cErr, ok := errors.AsType[*connect.Error](err); ok {
		switch cErr.Code() {
		case connect.CodeUnauthenticated,
			connect.CodePermissionDenied,
			connect.CodeInvalidArgument:
			return true
		case connect.CodeCanceled,
			connect.CodeUnknown,
			connect.CodeDeadlineExceeded,
			connect.CodeNotFound,
			connect.CodeAlreadyExists,
			connect.CodeResourceExhausted,
			connect.CodeFailedPrecondition,
			connect.CodeAborted,
			connect.CodeOutOfRange,
			connect.CodeUnimplemented,
			connect.CodeInternal,
			connect.CodeUnavailable,
			connect.CodeDataLoss:
			return false
		}
	}
	return false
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
