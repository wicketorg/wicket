package messaging

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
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
	maxInFlightPerPeer  = 2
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

	mu              sync.Mutex
	inFlight        map[int64]struct{}
	inFlightPerPeer map[int64]int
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
		inFlightPerPeer: make(map[int64]int, maxWorkers),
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
	rows, err := w.store.Reader().ListDueOutboxFair(ctx, sqlcgen.ListDueOutboxFairParams{
		NextAttemptAt: w.now().UnixMilli(),
		PerPeerLimit:  maxInFlightPerPeer,
		RowLimit:      limit,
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
		if w.inFlightPerPeer[row.PeerID] >= maxInFlightPerPeer {
			w.mu.Unlock()
			continue
		}
		w.inFlight[row.ID] = struct{}{}
		w.inFlightPerPeer[row.PeerID]++
		w.mu.Unlock()

		wg.Go(func() {
			progressed := false
			defer func() {
				w.mu.Lock()
				delete(w.inFlight, row.ID)
				if w.inFlightPerPeer[row.PeerID] <= 1 {
					delete(w.inFlightPerPeer, row.PeerID)
				} else {
					w.inFlightPerPeer[row.PeerID]--
				}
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
	currentRow, reloadErr := w.store.Reader().GetOutboxByID(parentCtx, row.ID)
	if reloadErr != nil {
		if errors.Is(reloadErr, sql.ErrNoRows) {
			return false
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: reload row failed", "outbox_id", row.ID, "error", reloadErr)
		}
		return false
	}
	if currentRow.NextAttemptAt > w.now().UnixMilli() {
		return false
	}
	row = currentRow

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
	if conv.Kind == "group" {
		if conv.LeftAt.Valid {
			return w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, "You are no longer a member of this group.", false)
		}
		isMember, memErr := w.store.Reader().IsConversationMember(parentCtx, sqlcgen.IsConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         row.PeerID,
		})
		if memErr != nil {
			if parentCtx.Err() == nil {
				w.logger.Error("outbox: check group membership failed", "outbox_id", row.ID, "conversation_id", conv.ID, "peer_id", row.PeerID, "error", memErr)
			}
			return false
		}
		if !isMember {
			return w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, "Recipient is no longer a member of this group.", false)
		}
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

	callCtx, cancel := context.WithTimeout(parentCtx, w.deliveryTimeout)
	defer cancel()

	peerKeys, keysErr := w.store.Reader().ListPeerKeysByPeerID(parentCtx, row.PeerID)
	if keysErr != nil {
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: list peer keys failed", "outbox_id", row.ID, "peer_id", row.PeerID, "error", keysErr)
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

	permanent, deliverErr := w.sendSignedDelivery(callCtx, peerRow.BaseUrl, peerKey, localKey, msg, conv)
	if deliverErr == nil {
		return w.markSent(parentCtx, row, msg, conv)
	}

	// If the worker itself is shutting down, leave the outbox row untouched for next startup.
	if parentCtx.Err() != nil {
		return false
	}

	w.logger.Warn("outbox: delivery attempt failed",
		"outbox_id", row.ID,
		"message_id", msg.PublicID,
		"peer_id", row.PeerID,
		"permanent", permanent,
		"error", deliverErr,
	)
	errMsg := peerclient.LocalErrorMessage(deliverErr)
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
	conv sqlcgen.Conversation,
) (permanent bool, err error) {
	var procedure string
	var reqPayload proto.Message
	if conv.Kind == "group" {
		procedure = wicketv1connect.PeerServiceDeliverGroupMessageProcedure
		reqPayload = &wicketv1.DeliverGroupMessageRequest{
			GroupId:      conv.PublicID,
			MessageId:    msg.PublicID,
			ContentType:  msg.ContentType,
			Body:         msg.Body,
			SentAtUnixMs: msg.CreatedAt,
		}
	} else {
		procedure = wicketv1connect.PeerServiceDeliverMessageProcedure
		reqPayload = &wicketv1.DeliverMessageRequest{
			MessageId:    msg.PublicID,
			ContentType:  msg.ContentType,
			Body:         msg.Body,
			SentAtUnixMs: msg.CreatedAt,
		}
	}

	signedReq, err := w.coder.SignMessage(
		procedure,
		peercrypto.DirectionRequest,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		peerBaseURL,
		nil,
		reqPayload,
	)
	if err != nil {
		return true, fmt.Errorf("sign message request: %w", err)
	}
	reqHash, err := peercrypto.RequestHash(signedReq, procedure)
	if err != nil {
		return true, fmt.Errorf("hash message request: %w", err)
	}

	remoteClient, err := w.peerClient.PeerServiceClient(peerBaseURL)
	if err != nil {
		return peerclient.IsPermanentPeerError(err), fmt.Errorf("create peer client: %w", err)
	}

	var rpcResp *connect.Response[wicketv1.SignedEnvelope]
	if conv.Kind == "group" {
		rpcResp, err = remoteClient.DeliverGroupMessage(ctx, connect.NewRequest(signedReq))
	} else {
		rpcResp, err = remoteClient.DeliverMessage(ctx, connect.NewRequest(signedReq))
	}
	if err != nil {
		return peerclient.IsPermanentPeerError(err), err
	}

	respEnv := rpcResp.Msg
	if respEnv == nil {
		return true, fmt.Errorf("%w: peer returned empty signed response", peerclient.ErrInvalidResponse)
	}
	if respEnv.GetSuiteId() != peerKey.SuiteID ||
		subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(peerKey.KeyID)) != 1 {
		return true, fmt.Errorf("%w: peer response key did not match pinned contact key", peerclient.ErrInvalidResponse)
	}
	if !w.isOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return true, fmt.Errorf("%w: peer response does not match the delivery request", peerclient.ErrInvalidResponse)
	}

	var ackMessageID string
	if conv.Kind == "group" {
		var deliverResp wicketv1.DeliverGroupMessageResponse
		if err := w.coder.VerifyAndUnmarshal(
			respEnv,
			procedure,
			peercrypto.DirectionResponse,
			peerKey.PublicKey,
			&deliverResp,
		); err != nil {
			if errors.Is(err, peercrypto.ErrTimestampOutOfWindow) {
				return false, fmt.Errorf("verify peer response timestamp: %w", err)
			}
			return true, fmt.Errorf("%w: verify peer response: %w", peerclient.ErrInvalidResponse, err)
		}
		ackMessageID = deliverResp.GetMessageId()
	} else {
		var deliverResp wicketv1.DeliverMessageResponse
		if err := w.coder.VerifyAndUnmarshal(
			respEnv,
			procedure,
			peercrypto.DirectionResponse,
			peerKey.PublicKey,
			&deliverResp,
		); err != nil {
			if errors.Is(err, peercrypto.ErrTimestampOutOfWindow) {
				return false, fmt.Errorf("verify peer response timestamp: %w", err)
			}
			return true, fmt.Errorf("%w: verify peer response: %w", peerclient.ErrInvalidResponse, err)
		}
		ackMessageID = deliverResp.GetMessageId()
	}

	if ackMessageID != msg.PublicID {
		return true, fmt.Errorf("%w: peer acknowledged unexpected message_id", peerclient.ErrInvalidResponse)
	}
	return false, nil
}

func (w *OutboxWorker) markSent(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation) bool {
	return w.finalizeDelivery(parentCtx, row, msg, conv, statusSent, wicketv1.MessageStatus_MESSAGE_STATUS_SENT, "", true)
}

func (w *OutboxWorker) markFailed(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) bool {
	return w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, errMsg, true)
}

func (w *OutboxWorker) finalizeDelivery(
	parentCtx context.Context,
	row sqlcgen.Outbox,
	msg sqlcgen.Message,
	conv sqlcgen.Conversation,
	dbStatus string,
	protoStatus wicketv1.MessageStatus,
	errMsg string,
	updatePeerFailures bool,
) bool {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()

	nowMs := w.now().UnixMilli()
	var eventIDs []int64

	err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if delErr := q.DeleteOutboxByID(dbCtx, row.ID); delErr != nil {
			return fmt.Errorf("delete outbox row: %w", delErr)
		}

		if updatePeerFailures {
			if dbStatus == statusSent {
				if resetErr := q.ResetPeerConsecutiveFailures(dbCtx, sqlcgen.ResetPeerConsecutiveFailuresParams{
					UpdatedAt: nowMs,
					ID:        row.PeerID,
				}); resetErr != nil {
					return fmt.Errorf("reset peer consecutive failures: %w", resetErr)
				}
			} else {
				if incErr := q.IncrementPeerConsecutiveFailures(dbCtx, sqlcgen.IncrementPeerConsecutiveFailuresParams{
					UpdatedAt: nowMs,
					ID:        row.PeerID,
				}); incErr != nil {
					return fmt.Errorf("increment peer consecutive failures: %w", incErr)
				}
			}
		}

		current, lookupErr := q.GetMessageByID(dbCtx, msg.ID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("reload message: %w", lookupErr)
		}

		if conv.Kind == "group" {
			if updDelivErr := q.UpdateMessageDeliveryStatus(dbCtx, sqlcgen.UpdateMessageDeliveryStatusParams{
				Status:       dbStatus,
				ErrorMessage: errMsg,
				UpdatedAt:    nowMs,
				MessageID:    msg.ID,
				PeerID:       row.PeerID,
			}); updDelivErr != nil {
				return fmt.Errorf("update message delivery status: %w", updDelivErr)
			}

			counts, countErr := q.CountMessageDeliveriesByStatus(dbCtx, msg.ID)
			if countErr != nil {
				return fmt.Errorf("count message deliveries: %w", countErr)
			}

			var aggStatus string
			var aggProto wicketv1.MessageStatus
			var aggErr string
			switch {
			case counts.PendingCount > 0:
				aggStatus = statusPending
				aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_PENDING
				aggErr = ""
			case counts.FailedCount > 0 || counts.DeliveredCount == 0:
				aggStatus = statusFailed
				aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
				aggErr = cmp.Or(errMsg, current.ErrorMessage, "Delivery failed.")
			default:
				aggStatus = statusSent
				aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_SENT
				aggErr = ""
			}

			statusChanged := current.Status == statusPending && current.Status != aggStatus
			if current.Status == statusPending && (statusChanged || (aggStatus == statusFailed && current.ErrorMessage != aggErr)) {
				if _, updErr := q.UpdatePendingMessageStatus(dbCtx, sqlcgen.UpdatePendingMessageStatusParams{
					Status:       aggStatus,
					ErrorMessage: aggErr,
					UpdatedAt:    nowMs,
					ID:           msg.ID,
				}); updErr != nil {
					if errors.Is(updErr, sql.ErrNoRows) {
						statusChanged = false
					} else {
						return fmt.Errorf("update aggregated group message status: %w", updErr)
					}
				}
			}

			evDeliv, evErr := events.InsertTx(
				dbCtx,
				q,
				events.MessageDeliveryChanged(
					msg.PublicID,
					conv.PublicID,
					aggProto,
					int32(counts.DeliveredCount), //nolint:gosec // group member count is bounded by 50
					int32(counts.PendingCount),   //nolint:gosec // group member count is bounded by 50
					int32(counts.FailedCount),    //nolint:gosec // group member count is bounded by 50
				),
				nowMs,
			)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, evDeliv.ID)

			if statusChanged {
				evStatus, stErr := events.InsertTx(
					dbCtx,
					q,
					events.MessageStatusChanged(msg.PublicID, conv.PublicID, aggProto, aggErr),
					nowMs,
				)
				if stErr != nil {
					return stErr
				}
				eventIDs = append(eventIDs, evStatus.ID)
			}
			return nil
		}

		if current.Status != statusPending {
			return nil
		}

		if _, updErr := q.UpdatePendingMessageStatus(dbCtx, sqlcgen.UpdatePendingMessageStatusParams{
			Status:       dbStatus,
			ErrorMessage: errMsg,
			UpdatedAt:    nowMs,
			ID:           msg.ID,
		}); updErr != nil {
			if errors.Is(updErr, sql.ErrNoRows) {
				return nil
			}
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
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		w.logger.Error("outbox: finalize delivery failed", "outbox_id", row.ID, "message_id", msg.PublicID, "status", dbStatus, "error", err)
		return false
	}
	for _, id := range eventIDs {
		w.store.Broker().Notify(id)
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

	if err := w.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		if updErr := q.UpdateOutboxRetry(dbCtx, sqlcgen.UpdateOutboxRetryParams{
			Attempts:      nextAttempts,
			NextAttemptAt: nextAttemptMs,
			LastError:     errMsg,
			UpdatedAt:     nowMs,
			ID:            row.ID,
		}); updErr != nil {
			return fmt.Errorf("update outbox retry: %w", updErr)
		}
		if incErr := q.IncrementPeerConsecutiveFailures(dbCtx, sqlcgen.IncrementPeerConsecutiveFailuresParams{
			UpdatedAt: nowMs,
			ID:        row.PeerID,
		}); incErr != nil {
			return fmt.Errorf("increment peer consecutive failures: %w", incErr)
		}
		return nil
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
