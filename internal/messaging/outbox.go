package messaging

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	// DefaultMaxWorkers bounds concurrent outbound message deliveries.
	DefaultMaxWorkers = peertransport.DefaultMaxWorkers

	// DefaultDeliveryTimeout bounds each individual PeerService.DeliverMessage RPC.
	DefaultDeliveryTimeout = 10 * time.Second

	// DefaultBaseBackoff is the initial retry delay after a transient failure.
	DefaultBaseBackoff = peertransport.DefaultBaseBackoff

	// DefaultMaxBackoff caps the exponential retry delay.
	DefaultMaxBackoff = peertransport.DefaultMaxBackoff

	// DefaultMaxRetryWindow is the maximum time window over which transient
	// failures are retried before marking a message failed.
	DefaultMaxRetryWindow = 24 * time.Hour

	// DefaultPollInterval is the upper bound between idle outbox checks.
	DefaultPollInterval = peertransport.DefaultPollInterval

	finalizeDBTimeout  = 5 * time.Second
	maxInFlightPerPeer = peertransport.DefaultMaxInFlightPerPeer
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

	// PeerAuth optionally overrides the peer authenticator used to catch up
	// rotated peer response keys in SignedPeerCall. When nil, NewOutboxWorker
	// constructs a default authenticator from Store, Coder, Registry,
	// PeerClient, IsOwnAudience, Now, and Logger.
	PeerAuth *peertransport.Authenticator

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
	isOwnAudience   peertransport.AudienceMatcher
	logger          *slog.Logger
	deliveryTimeout time.Duration
	maxRetryWindow  time.Duration
	now             func() time.Time
	peerAuth        *peertransport.Authenticator
	engine          *peertransport.DeliveryEngine[sqlcgen.Outbox, int64]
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

	deliveryTimeout := cfg.DeliveryTimeout
	if deliveryTimeout <= 0 {
		deliveryTimeout = DefaultDeliveryTimeout
	}

	maxRetryWindow := cfg.MaxRetryWindow
	if maxRetryWindow <= 0 {
		maxRetryWindow = DefaultMaxRetryWindow
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	peerAuth := cfg.PeerAuth
	if peerAuth == nil {
		auth, authErr := peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
			Store:         st,
			Coder:         coder,
			Registry:      registry,
			PeerClient:    pc,
			IsOwnAudience: cfg.IsOwnAudience,
			Now:           nowFn,
			Logger:        logger,
		})
		if authErr != nil {
			return nil, authErr
		}
		peerAuth = auth
	}

	w := &OutboxWorker{
		store:           st,
		peerClient:      pc,
		coder:           coder,
		isOwnAudience:   cfg.IsOwnAudience,
		logger:          logger,
		deliveryTimeout: deliveryTimeout,
		maxRetryWindow:  maxRetryWindow,
		now:             nowFn,
		peerAuth:        peerAuth,
	}
	engine, err := peertransport.NewDeliveryEngine(peertransport.DeliveryEngineConfig[sqlcgen.Outbox, int64]{
		Name:               "outbox",
		MaxWorkers:         cfg.MaxWorkers,
		MaxInFlightPerPeer: maxInFlightPerPeer,
		BaseBackoff:        cfg.BaseBackoff,
		MaxBackoff:         cfg.MaxBackoff,
		PollInterval:       cfg.PollInterval,
		Now:                nowFn,
		Backoff:            cfg.Backoff,
		Logger:             logger,
		ListDue: func(ctx context.Context, nowMs, perPeerLimit, rowLimit int64) ([]sqlcgen.Outbox, error) {
			return st.ListDueOutboxFair(ctx, nowMs, perPeerLimit, rowLimit)
		},
		NextAttemptAt: func(ctx context.Context) (int64, bool) {
			nextAttemptMs, lookupErr := st.Reader().GetNextOutboxAttemptAt(ctx)
			return nextAttemptMs, lookupErr == nil
		},
		RowKey:  func(row sqlcgen.Outbox) int64 { return row.ID },
		PeerID:  func(row sqlcgen.Outbox) int64 { return row.PeerID },
		Deliver: w.deliverOne,
	})
	if err != nil {
		return nil, err
	}
	w.engine = engine
	return w, nil
}

// Wake signals the worker loop to inspect the outbox immediately.
func (w *OutboxWorker) Wake() {
	w.engine.Wake()
}

// DrainDue synchronously drains all currently due outbox rows until none remain
// or ctx is canceled. Intended for deterministic tests.
func (w *OutboxWorker) DrainDue(ctx context.Context) int {
	return w.engine.DrainDue(ctx)
}

// Run executes the outbox delivery loop until ctx is cancelled, then waits for
// all in-flight deliveries to finish before returning.
func (w *OutboxWorker) Run(ctx context.Context) {
	w.engine.Run(ctx)
}

func (w *OutboxWorker) deliverOne(parentCtx context.Context, row sqlcgen.Outbox) peertransport.DeliveryOutcome {
	currentRow, reloadErr := w.store.Reader().GetOutboxByID(parentCtx, row.ID)
	if reloadErr != nil {
		if errors.Is(reloadErr, sql.ErrNoRows) {
			return peertransport.DeliveryNoOp
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: reload row failed", "outbox_id", row.ID, "error", reloadErr)
		}
		return peertransport.DeliveryNoOp
	}
	if currentRow.NextAttemptAt > w.now().UnixMilli() {
		return peertransport.DeliveryNoOp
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
		return peertransport.DeliveryNoOp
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
		return peertransport.DeliveryNoOp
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
			return peertransport.DeliveryNoOp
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
		return peertransport.DeliveryNoOp
	}

	callCtx, cancel := context.WithTimeout(parentCtx, w.deliveryTimeout)
	defer cancel()

	peerKey, keysErr := peertransport.ResolveActivePeerKey(parentCtx, w.store.Reader(), row.PeerID)
	if keysErr != nil {
		if errors.Is(keysErr, sql.ErrNoRows) {
			return w.markFailed(parentCtx, row, msg, conv, "contact has no pinned signing key")
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: resolve active peer key failed", "outbox_id", row.ID, "peer_id", row.PeerID, "error", keysErr)
		}
		return peertransport.DeliveryNoOp
	}

	localKeyRow, err := w.store.Reader().GetActiveServerKey(parentCtx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return w.markFailed(parentCtx, row, msg, conv, "server signing key is not initialized")
		}
		if parentCtx.Err() == nil {
			w.logger.Error("outbox: load active server key failed", "outbox_id", row.ID, "error", err)
		}
		return peertransport.DeliveryNoOp
	}
	localKey, err := w.store.DecryptServerKey(localKeyRow)
	if err != nil {
		w.logger.Error("outbox: decrypt active server key failed",
			"table", "server_keys",
			"row_id", localKeyRow.KeyID,
			"atrest_decrypt_error_total", 1,
			"outbox_id", row.ID,
			"error", err,
		)
		if errors.Is(err, atrest.ErrDecryptFailed) {
			return w.backoffServerKeyDecrypt(parentCtx, row, msg, conv, "decrypt active server key failed")
		}
		return peertransport.DeliveryNoOp
	}
	peerBaseURL, err := w.store.DecryptPeerBaseURL(peerRow.BaseUrlBlindIndex, peerRow.BaseUrlCiphertext, peerRow.BaseUrlNonce)
	if err != nil {
		w.logger.Error("outbox: decrypt peer base_url failed",
			"table", "peers",
			"row_id", peerRow.PublicID,
			"atrest_decrypt_error_total", 1,
			"outbox_id", row.ID,
			"peer_id", row.PeerID,
			"error", err,
		)
		if errors.Is(err, atrest.ErrDecryptFailed) {
			return w.markFailed(parentCtx, row, msg, conv, "decrypt peer base_url failed")
		}
		return peertransport.DeliveryNoOp
	}

	permanent, deliverErr := w.sendSignedDelivery(callCtx, peerBaseURL, peerKey, localKey, msg, conv)
	if deliverErr == nil {
		return w.markSent(parentCtx, row, msg, conv)
	}

	// If the worker itself is shutting down, leave the outbox row untouched for next startup.
	if parentCtx.Err() != nil {
		return peertransport.DeliveryNoOp
	}

	errMsg := peerclient.LocalErrorMessage(deliverErr)
	w.logger.Warn("outbox: delivery attempt failed",
		"outbox_id", row.ID,
		"message_id", msg.PublicID,
		"peer_id", row.PeerID,
		"permanent", permanent,
		"error", errMsg,
	)
	if permanent {
		return w.markFailed(parentCtx, row, msg, conv, errMsg)
	}

	return w.scheduleRetryOrFail(parentCtx, row, msg, conv, errMsg)
}

func (w *OutboxWorker) sendSignedDelivery(
	ctx context.Context,
	peerBaseURL string,
	peerKey sqlcgen.PeerKey,
	localKey store.ServerKey,
	msg sqlcgen.Message,
	conv sqlcgen.Conversation,
) (permanent bool, err error) {
	var ackMessageID string
	var resolveKey peertransport.ResponseKeyResolver
	if w.peerAuth != nil {
		resolveKey = w.peerAuth.ResolveResponseKey
	}
	if conv.Kind == "group" {
		reqPayload := &wicketv1.DeliverGroupMessageRequest{
			GroupId:      conv.PublicID,
			MessageId:    msg.PublicID,
			SentAtUnixMs: msg.CreatedAt,
			Payload:      transitPayloadFromColumns(msg.CipherSuite, msg.TransitHeader, msg.TransitNonce, msg.TransitCiphertext),
		}
		var deliverResp wicketv1.DeliverGroupMessageResponse
		err = peertransport.SignedPeerCallWithResolver(
			ctx,
			w.peerClient,
			w.coder,
			w.isOwnAudience,
			peerBaseURL,
			peerKey,
			localKey,
			wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
			reqPayload,
			&deliverResp,
			func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return client.DeliverGroupMessage(ctx, env)
			},
			resolveKey,
		)
		ackMessageID = deliverResp.GetMessageId()
	} else {
		reqPayload := &wicketv1.DeliverMessageRequest{
			MessageId:    msg.PublicID,
			SentAtUnixMs: msg.CreatedAt,
			Payload:      transitPayloadFromColumns(msg.CipherSuite, msg.TransitHeader, msg.TransitNonce, msg.TransitCiphertext),
		}
		var deliverResp wicketv1.DeliverMessageResponse
		err = peertransport.SignedPeerCallWithResolver(
			ctx,
			w.peerClient,
			w.coder,
			w.isOwnAudience,
			peerBaseURL,
			peerKey,
			localKey,
			wicketv1connect.PeerServiceDeliverMessageProcedure,
			reqPayload,
			&deliverResp,
			func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return client.DeliverMessage(ctx, env)
			},
			resolveKey,
		)
		ackMessageID = deliverResp.GetMessageId()
	}
	if err != nil {
		return errors.Is(err, peertransport.ErrPermanent) || peerclient.IsPermanentPeerError(err), err
	}
	if ackMessageID != msg.PublicID {
		return true, fmt.Errorf("%w: peer acknowledged unexpected message_id", peerclient.ErrInvalidResponse)
	}
	return false, nil
}

func (w *OutboxWorker) markSent(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation) peertransport.DeliveryOutcome {
	return w.finalizeDelivery(parentCtx, row, msg, conv, statusSent, wicketv1.MessageStatus_MESSAGE_STATUS_SENT, "", true)
}

func (w *OutboxWorker) markFailed(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) peertransport.DeliveryOutcome {
	outcome := w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, errMsg, true)
	if outcome == peertransport.DeliveryPermanentFailure {
		w.logger.Warn("outbox_permanent_failure_total",
			"outbox_id", row.ID,
			"message_id", msg.PublicID,
			"conversation_id", conv.PublicID,
			"peer_id", row.PeerID,
			"error", errMsg,
		)
	}
	return outcome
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
) peertransport.DeliveryOutcome {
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
			affected, updDelivErr := q.UpdateMessageDeliveryStatus(dbCtx, sqlcgen.UpdateMessageDeliveryStatusParams{
				Status:       dbStatus,
				ErrorMessage: errMsg,
				UpdatedAt:    nowMs,
				MessageID:    msg.ID,
				PeerID:       row.PeerID,
			})
			if updDelivErr != nil {
				return fmt.Errorf("update message delivery status: %w", updDelivErr)
			}
			if affected == 0 {
				w.logger.Warn("outbox: delivery status transition rejected",
					"message_id", msg.PublicID,
					"peer_id", row.PeerID,
					"target_status", dbStatus,
				)
			}

			counts, countErr := q.CountMessageDeliveriesByStatus(dbCtx, msg.ID)
			if countErr != nil {
				return fmt.Errorf("count message deliveries: %w", countErr)
			}

			agg := ComputeAggregateGroupStatus(counts, errMsg, current.ErrorMessage)

			statusVersion := current.StatusVersion
			statusChanged := current.Status == statusPending && current.Status != agg.DBStatus
			statusUpdated := false
			if current.Status == statusPending && (statusChanged || (agg.DBStatus == statusFailed && current.ErrorMessage != agg.ErrorMessage)) {
				updated, updErr := q.UpdatePendingMessageStatus(dbCtx, sqlcgen.UpdatePendingMessageStatusParams{
					Status:       agg.DBStatus,
					ErrorMessage: agg.ErrorMessage,
					UpdatedAt:    nowMs,
					ID:           msg.ID,
				})
				if updErr != nil {
					if errors.Is(updErr, sql.ErrNoRows) {
						statusChanged = false
						w.logger.Warn("outbox: aggregate group message status transition rejected",
							"message_id", msg.PublicID,
							"target_status", agg.DBStatus,
						)
					} else {
						return fmt.Errorf("update aggregated group message status: %w", updErr)
					}
				} else {
					statusVersion = updated.StatusVersion
					statusUpdated = true
				}
			}
			if !statusUpdated && affected > 0 {
				bumped, bumpErr := q.BumpMessageStatusVersion(dbCtx, sqlcgen.BumpMessageStatusVersionParams{
					UpdatedAt: nowMs,
					ID:        msg.ID,
				})
				if bumpErr != nil {
					return fmt.Errorf("bump group message status version: %w", bumpErr)
				}
				statusVersion = bumped
			}

			evDeliv, evErr := events.InsertTx(
				dbCtx,
				w.store,
				q,
				events.MessageDeliveryChanged(
					msg.PublicID,
					conv.PublicID,
					agg.ProtoStatus,
					int32(counts.DeliveredCount), //nolint:gosec // group member count is bounded by 50
					int32(counts.PendingCount),   //nolint:gosec // group member count is bounded by 50
					int32(counts.FailedCount),    //nolint:gosec // group member count is bounded by 50
					uint64(statusVersion),        //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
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
					w.store,
					q,
					events.MessageStatusChanged(
						msg.PublicID,
						conv.PublicID,
						agg.ProtoStatus,
						agg.ErrorMessage,
						uint64(statusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
					),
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
			w.logger.Warn("outbox: dm message status transition skipped",
				"message_id", msg.PublicID,
				"current_status", current.Status,
				"target_status", dbStatus,
			)
			return nil
		}

		updated, updErr := q.UpdatePendingMessageStatus(dbCtx, sqlcgen.UpdatePendingMessageStatusParams{
			Status:       dbStatus,
			ErrorMessage: errMsg,
			UpdatedAt:    nowMs,
			ID:           msg.ID,
		})
		if updErr != nil {
			if errors.Is(updErr, sql.ErrNoRows) {
				w.logger.Warn("outbox: dm message status transition rejected",
					"message_id", msg.PublicID,
					"target_status", dbStatus,
				)
				return nil
			}
			return fmt.Errorf("mark message %s: %w", dbStatus, updErr)
		}

		ev, evErr := events.InsertTx(
			dbCtx,
			w.store,
			q,
			events.MessageStatusChanged(
				msg.PublicID,
				conv.PublicID,
				protoStatus,
				errMsg,
				uint64(updated.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
			),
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
		return peertransport.DeliveryNoOp
	}
	for _, id := range eventIDs {
		w.store.Broker().Notify(id)
	}
	if dbStatus == statusSent {
		return peertransport.DeliverySucceeded
	}
	return peertransport.DeliveryPermanentFailure
}

func (w *OutboxWorker) scheduleRetryOrFail(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) peertransport.DeliveryOutcome {
	nowMs := w.now().UnixMilli()
	deadlineMs := row.CreatedAt + w.maxRetryWindow.Milliseconds()
	nextAttemptMs, nextAttempts, exhausted := w.engine.NextRetry(nowMs, deadlineMs, row.Attempts, 0)
	if exhausted {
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
		return peertransport.DeliveryNoOp
	}
	return peertransport.DeliveryRetry
}

func (w *OutboxWorker) backoffServerKeyDecrypt(parentCtx context.Context, row sqlcgen.Outbox, msg sqlcgen.Message, conv sqlcgen.Conversation, errMsg string) peertransport.DeliveryOutcome {
	nowMs := w.now().UnixMilli()
	deadlineMs := row.CreatedAt + w.maxRetryWindow.Milliseconds()
	nextAttemptMs, nextAttempts, exhausted := w.engine.NextRetry(nowMs, deadlineMs, row.Attempts, time.Second)
	if exhausted {
		w.logger.Warn("outbox: server key decrypt retry window exhausted",
			"outbox_id", row.ID,
			"message_id", msg.PublicID,
			"attempts", nextAttempts,
			"error", errMsg,
		)
		return w.finalizeDelivery(parentCtx, row, msg, conv, statusFailed, wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, errMsg, false)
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
		w.logger.Error("outbox: backoff after server key decrypt failure failed", "outbox_id", row.ID, "error", err)
		return peertransport.DeliveryNoOp
	}
	return peertransport.DeliveryServerKeyBackoff
}

func (w *OutboxWorker) deleteOrphanOutbox(parentCtx context.Context, outboxID int64) peertransport.DeliveryOutcome {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), finalizeDBTimeout)
	defer cancel()
	if err := w.store.Writer().DeleteOutboxByID(dbCtx, outboxID); err != nil {
		w.logger.Error("outbox: delete orphan row failed", "outbox_id", outboxID, "error", err)
		return peertransport.DeliveryNoOp
	}
	return peertransport.DeliveryOrphaned
}
