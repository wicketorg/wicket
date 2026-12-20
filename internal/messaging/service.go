package messaging

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	// MaxMessageBodyBytes is the maximum allowed message body size in bytes (64 KB).
	MaxMessageBodyBytes = 64 * 1024

	// ContentTypeTextPlain is the only supported content_type in v0.1.
	ContentTypeTextPlain = "text/plain"

	// DefaultListMessagesLimit is the default page size for ListMessages.
	DefaultListMessagesLimit = 50

	// MaxListMessagesLimit is the maximum allowed page size for ListMessages.
	MaxListMessagesLimit = 100

	maxRemoteMessageIDLen = 128
	serverKeyFetchTimeout = 5 * time.Second

	directionOutgoing = "outgoing"
	directionIncoming = "incoming"

	statusPending  = "pending"
	statusSent     = "sent"
	statusFailed   = "failed"
	statusReceived = "received"
)

// OutboxWaker wakes the outbox delivery worker when new outbound work is committed.
type OutboxWaker interface {
	Wake()
}

// PeerKeyVerifier verifies and promotes a pending group peer via GetServerKey.
type PeerKeyVerifier interface {
	PromotePendingPeerByKeyID(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error)
}

// Config configures the messaging Service.
type Config struct {
	// Registry provides supported cryptographic suites. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Coder signs and verifies PeerService SignedEnvelopes. Defaults to a coder using Registry and Now.
	Coder *peercrypto.EnvelopeCoder

	// Waker is notified after SendMessage or RetryMessage commits an outbox row.
	Waker OutboxWaker

	// PeerKeyVerifier verifies and promotes pending group peers on demand.
	PeerKeyVerifier PeerKeyVerifier

	// PeerKeyLimiter optionally rate-limits verified peer requests by key_id.
	PeerKeyLimiter *edge.Limiter

	// IsOwnAudience reports whether a signed envelope audience is this server. Required.
	IsOwnAudience func(audience string) bool

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time
}

// Service implements messaging ClientService RPCs (SendMessage, RetryMessage,
// GetMessageDeliveries, ListConversations, ListMessages) and PeerService RPCs
// (DeliverMessage, DeliverGroupMessage).
type Service struct {
	store           *store.Store
	coder           *peercrypto.EnvelopeCoder
	waker           OutboxWaker
	peerKeyVerifier PeerKeyVerifier
	peerKeyLimiter  *edge.Limiter
	isOwnAudience   func(string) bool
	now             func() time.Time
}

// NewService constructs a messaging Service backed by st.
func NewService(st *store.Store, cfg Config) (*Service, error) {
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

	return &Service{
		store:           st,
		coder:           coder,
		waker:           cfg.Waker,
		peerKeyVerifier: cfg.PeerKeyVerifier,
		peerKeyLimiter:  cfg.PeerKeyLimiter,
		isOwnAudience:   cfg.IsOwnAudience,
		now:             nowFn,
	}, nil
}

// SendMessage validates and atomically persists an outgoing message, its outbox
// row, conversation activity timestamp, and MessageCreated event, then wakes
// the outbox worker for immediate delivery.
func (s *Service) SendMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.SendMessageRequest],
) (*connect.Response[wicketv1.SendMessageResponse], error) {
	convPublicID := strings.TrimSpace(req.Msg.GetConversationId())
	if convPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}

	contentType, err := normalizeSendContentType(req.Msg.GetContentType())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	body := req.Msg.GetBody()
	if bodyErr := validateMessageBody(body); bodyErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, bodyErr)
	}

	nowMs := s.now().UnixMilli()
	msgPublicID := uuid.NewV7().String()

	var protoMsg *wicketv1.Message
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, convErr := q.GetConversationByPublicID(ctx, convPublicID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("conversation not found"))
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
		}
		if conv.Kind == "group" && conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("you are no longer a member of this group"))
		}

		peerIDs, peersErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if peersErr != nil {
			return fmt.Errorf("list conversation members: %w", peersErr)
		}
		if len(peerIDs) == 0 {
			if conv.Kind == "group" {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("group has no other active members"))
			}
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("conversation has no linked contact"))
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:       msgPublicID,
			ConversationID: conv.ID,
			SenderPeerID:   sql.NullInt64{},
			Direction:      directionOutgoing,
			ContentType:    contentType,
			Body:           body,
			Status:         statusPending,
			ErrorMessage:   "",
			CreatedAt:      nowMs,
			UpdatedAt:      nowMs,
		})
		if insertErr != nil {
			return fmt.Errorf("insert outgoing message: %w", insertErr)
		}

		for _, peerID := range peerIDs {
			if conv.Kind == "group" {
				if delivErr := q.UpsertMessageDelivery(ctx, sqlcgen.UpsertMessageDeliveryParams{
					MessageID:    msgRow.ID,
					PeerID:       peerID,
					Status:       statusPending,
					ErrorMessage: "",
					UpdatedAt:    nowMs,
				}); delivErr != nil {
					return fmt.Errorf("insert message delivery: %w", delivErr)
				}
			}
			if _, outboxErr := q.InsertOutbox(ctx, sqlcgen.InsertOutboxParams{
				MessageID:     msgRow.ID,
				PeerID:        peerID,
				Attempts:      0,
				NextAttemptAt: nowMs,
				LastError:     "",
				CreatedAt:     nowMs,
				UpdatedAt:     nowMs,
			}); outboxErr != nil {
				return fmt.Errorf("enqueue outbox delivery: %w", outboxErr)
			}
		}

		if touchErr := q.TouchConversation(ctx, sqlcgen.TouchConversationParams{
			UpdatedAt: nowMs,
			ID:        conv.ID,
		}); touchErr != nil {
			return fmt.Errorf("touch conversation: %w", touchErr)
		}

		protoMsg = messageToProto(msgRow, conv.PublicID)
		if conv.Kind == "group" {
			protoMsg.PendingCount = int32(len(peerIDs)) //nolint:gosec // group member count is bounded by 50
		}
		ev, evErr := events.InsertTx(ctx, q, events.MessageCreated(protoMsg), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	s.store.Broker().Notify(eventID)
	s.wakeOutbox()

	return connect.NewResponse(&wicketv1.SendMessageResponse{
		Message: protoMsg,
	}), nil
}

// GetMessageDeliveries returns per-recipient delivery status for an outgoing message.
func (s *Service) GetMessageDeliveries(
	ctx context.Context,
	req *connect.Request[wicketv1.GetMessageDeliveriesRequest],
) (*connect.Response[wicketv1.GetMessageDeliveriesResponse], error) {
	msgPublicID := strings.TrimSpace(req.Msg.GetMessageId())
	if msgPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("message_id is required"))
	}

	msgRow, err := s.store.Reader().GetOwnerMessageByPublicID(ctx, msgPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("message not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup outgoing message: %w", err))
	}

	rows, err := s.store.Reader().ListMessageDeliveriesByMessageID(ctx, msgRow.ID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list message deliveries: %w", err))
	}

	deliveries := make([]*wicketv1.MessageDelivery, 0, len(rows))
	for _, r := range rows {
		deliveries = append(deliveries, &wicketv1.MessageDelivery{
			PeerId:          r.PeerPublicID,
			DisplayName:     r.DisplayName,
			BaseUrl:         r.BaseUrl,
			Status:          statusToProto(r.Status),
			ErrorMessage:    r.ErrorMessage,
			UpdatedAtUnixMs: r.UpdatedAt,
		})
	}

	return connect.NewResponse(&wicketv1.GetMessageDeliveriesResponse{
		Deliveries: deliveries,
	}), nil
}

// RetryMessage resets failed deliveries for an outgoing message back to pending,
// re-enqueues them in the outbox for immediate delivery, emits delivery/status
// events, and wakes the outbox worker. For group messages, retry is allowed
// whenever failed_count > 0 (even while other recipients are still pending) and
// re-enqueues only failed recipients.
func (s *Service) RetryMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.RetryMessageRequest],
) (*connect.Response[wicketv1.RetryMessageResponse], error) {
	msgPublicID := strings.TrimSpace(req.Msg.GetMessageId())
	if msgPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("message_id is required"))
	}

	nowMs := s.now().UnixMilli()
	var protoMsg *wicketv1.Message
	var eventIDs []int64
	noActiveFailed := false

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		msgRow, lookupErr := q.GetOwnerMessageByPublicID(ctx, msgPublicID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				count, countErr := q.CountMessagesByPublicID(ctx, msgPublicID)
				if countErr != nil {
					return fmt.Errorf("check message existence: %w", countErr)
				}
				if count > 0 {
					return connect.NewError(connect.CodeFailedPrecondition, errors.New("only outgoing messages can be retried"))
				}
				return connect.NewError(connect.CodeNotFound, errors.New("message not found"))
			}
			return fmt.Errorf("lookup outgoing message: %w", lookupErr)
		}

		conv, convErr := q.GetConversationByID(ctx, msgRow.ConversationID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("conversation not found"))
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
		}

		if conv.Kind == "group" {
			if conv.LeftAt.Valid {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("you are no longer a member of this group"))
			}

			allFailedPeerIDs, failErr := q.ListFailedDeliveryPeerIDs(ctx, msgRow.ID)
			if failErr != nil {
				return fmt.Errorf("list failed deliveries: %w", failErr)
			}
			if len(allFailedPeerIDs) == 0 {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("message has no failed deliveries to retry"))
			}

			failedPeerIDs, activeErr := q.ListFailedActiveGroupDeliveryPeerIDs(ctx, sqlcgen.ListFailedActiveGroupDeliveryPeerIDsParams{
				ConversationID: conv.ID,
				MessageID:      msgRow.ID,
			})
			if activeErr != nil {
				return fmt.Errorf("list active failed deliveries: %w", activeErr)
			}
			if len(failedPeerIDs) == 0 {
				noActiveFailed = true
				counts, countErr := q.CountMessageDeliveriesByStatus(ctx, msgRow.ID)
				if countErr != nil {
					return fmt.Errorf("count message deliveries: %w", countErr)
				}
				aggStatus := statusFailed
				aggProto := wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
				aggErr := "No active recipients remain for retry."
				if counts.PendingCount > 0 {
					aggStatus = statusPending
					aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_PENDING
					aggErr = ""
				}
				statusChanged := msgRow.Status != aggStatus
				if statusChanged || (aggStatus == statusFailed && msgRow.ErrorMessage != aggErr) {
					if _, updErr := q.UpdateMessageStatus(ctx, sqlcgen.UpdateMessageStatusParams{
						Status:       aggStatus,
						ErrorMessage: aggErr,
						UpdatedAt:    nowMs,
						ID:           msgRow.ID,
					}); updErr != nil {
						return fmt.Errorf("update group message status: %w", updErr)
					}
				}
				if statusChanged {
					evStatus, stErr := events.InsertTx(
						ctx,
						q,
						events.MessageStatusChanged(msgRow.PublicID, conv.PublicID, aggProto, aggErr),
						nowMs,
					)
					if stErr != nil {
						return stErr
					}
					eventIDs = append(eventIDs, evStatus.ID)
				}
				return nil
			}

			if resetErr := q.ResetFailedGroupMessageDeliveries(ctx, sqlcgen.ResetFailedGroupMessageDeliveriesParams{
				UpdatedAt:      nowMs,
				MessageID:      msgRow.ID,
				ConversationID: conv.ID,
			}); resetErr != nil {
				return fmt.Errorf("reset failed active deliveries: %w", resetErr)
			}

			for _, peerID := range failedPeerIDs {
				if _, outboxErr := q.UpsertOutbox(ctx, sqlcgen.UpsertOutboxParams{
					MessageID:     msgRow.ID,
					PeerID:        peerID,
					Attempts:      0,
					NextAttemptAt: nowMs,
					LastError:     "",
					CreatedAt:     nowMs,
					UpdatedAt:     nowMs,
				}); outboxErr != nil {
					return fmt.Errorf("re-enqueue group outbox delivery: %w", outboxErr)
				}
			}

			prevStatus := msgRow.Status
			updated, updateErr := q.UpdateMessageStatus(ctx, sqlcgen.UpdateMessageStatusParams{
				Status:       statusPending,
				ErrorMessage: "",
				UpdatedAt:    nowMs,
				ID:           msgRow.ID,
			})
			if updateErr != nil {
				return fmt.Errorf("update group message status: %w", updateErr)
			}

			counts, countErr := q.CountMessageDeliveriesByStatus(ctx, updated.ID)
			if countErr != nil {
				return fmt.Errorf("count message deliveries: %w", countErr)
			}

			deliveredCount := int32(counts.DeliveredCount) //nolint:gosec // group member count is bounded by 50
			pendingCount := int32(counts.PendingCount)     //nolint:gosec // group member count is bounded by 50
			failedCount := int32(counts.FailedCount)       //nolint:gosec // group member count is bounded by 50

			protoMsg = messageToProto(updated, conv.PublicID)
			protoMsg.DeliveredCount = deliveredCount
			protoMsg.PendingCount = pendingCount
			protoMsg.FailedCount = failedCount

			evDeliv, evErr := events.InsertTx(
				ctx,
				q,
				events.MessageDeliveryChanged(
					updated.PublicID,
					conv.PublicID,
					wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
					deliveredCount,
					pendingCount,
					failedCount,
				),
				nowMs,
			)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, evDeliv.ID)

			if prevStatus != statusPending {
				evStatus, stErr := events.InsertTx(
					ctx,
					q,
					events.MessageStatusChanged(updated.PublicID, conv.PublicID, wicketv1.MessageStatus_MESSAGE_STATUS_PENDING, ""),
					nowMs,
				)
				if stErr != nil {
					return stErr
				}
				eventIDs = append(eventIDs, evStatus.ID)
			}
			return nil
		}

		if msgRow.Status != statusFailed {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only failed messages can be retried"))
		}

		peerIDs, peersErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if peersErr != nil {
			return fmt.Errorf("list conversation members: %w", peersErr)
		}
		if len(peerIDs) == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("conversation has no linked contact"))
		}

		updated, updateErr := q.UpdateMessageStatus(ctx, sqlcgen.UpdateMessageStatusParams{
			Status:       statusPending,
			ErrorMessage: "",
			UpdatedAt:    nowMs,
			ID:           msgRow.ID,
		})
		if updateErr != nil {
			return fmt.Errorf("update message status: %w", updateErr)
		}

		for _, peerID := range peerIDs {
			if _, outboxErr := q.UpsertOutbox(ctx, sqlcgen.UpsertOutboxParams{
				MessageID:     updated.ID,
				PeerID:        peerID,
				Attempts:      0,
				NextAttemptAt: nowMs,
				LastError:     "",
				CreatedAt:     nowMs,
				UpdatedAt:     nowMs,
			}); outboxErr != nil {
				return fmt.Errorf("re-enqueue outbox delivery: %w", outboxErr)
			}
		}

		protoMsg = messageToProto(updated, conv.PublicID)
		ev, evErr := events.InsertTx(
			ctx,
			q,
			events.MessageStatusChanged(updated.PublicID, conv.PublicID, wicketv1.MessageStatus_MESSAGE_STATUS_PENDING, ""),
			nowMs,
		)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	for _, id := range eventIDs {
		s.store.Broker().Notify(id)
	}
	if noActiveFailed {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no active failed recipients remain to retry"))
	}
	s.wakeOutbox()

	return connect.NewResponse(&wicketv1.RetryMessageResponse{
		Message: protoMsg,
	}), nil
}

// DeliverMessage implements PeerService.DeliverMessage. It resolves the
// sender's pinned public key via indexed key_id before parsing payload,
// verifies the SignedEnvelope, deduplicates by (sender_peer_id, public_id),
// persists the message and MessageCreated event, and returns a signed response.
func (s *Service) DeliverMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("message is for another server"))
	}

	// Resolve sender's pinned public key by indexed key_id BEFORE parsing payload.
	peerKey, err := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup sender key: %w", err))
	}
	if peerKey.SuiteID != env.GetSuiteId() {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
	}

	var deliverReq wicketv1.DeliverMessageRequest
	if verifyErr := s.coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		peerKey.PublicKey,
		&deliverReq,
	); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed message payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid message signature"))
	}
	if peerKey.IsBlocked != 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}
	if peerKey.IsContact == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("sender is not a linked contact"))
	}

	messageID := strings.TrimSpace(deliverReq.GetMessageId())
	if messageID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("message_id is required"))
	}
	if len(messageID) > maxRemoteMessageIDLen {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("message_id must be at most %d bytes", maxRemoteMessageIDLen))
	}
	if deliverReq.GetContentType() != ContentTypeTextPlain {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported content_type"))
	}
	body := deliverReq.GetBody()
	if bodyErr := validateMessageBody(body); bodyErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, bodyErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	receivedAtMs := nowMs
	var inserted bool
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		// Re-check pinned sender key and contact trust state inside the write
		// transaction so a concurrent RemoveContact cannot race with message insertion.
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
		}
		if activeKey.IsContact == 0 {
			return connect.NewError(connect.CodePermissionDenied, errors.New("sender is not a linked contact"))
		}

		conv, convErr := ensureDMConversationTx(ctx, q, activeKey.PeerID, nowMs)
		if convErr != nil {
			return convErr
		}

		existing, lookupErr := q.GetPeerMessageByPublicID(ctx, sqlcgen.GetPeerMessageByPublicIDParams{
			SenderPeerID: sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			PublicID:     messageID,
		})
		if lookupErr == nil {
			if existing.ConversationID != conv.ID {
				return connect.NewError(connect.CodePermissionDenied, errors.New("message_id belongs to a different conversation"))
			}
			receivedAtMs = existing.CreatedAt
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate incoming message: %w", lookupErr)
		}

		_, convLookupErr := q.GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
			ConversationID: conv.ID,
			PublicID:       messageID,
		})
		if convLookupErr == nil {
			return connect.NewError(connect.CodePermissionDenied, errors.New("message_id conflicts with an existing message in this conversation"))
		}
		if !errors.Is(convLookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check conversation message_id uniqueness: %w", convLookupErr)
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:       messageID,
			ConversationID: conv.ID,
			SenderPeerID:   sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			Direction:      directionIncoming,
			ContentType:    ContentTypeTextPlain,
			Body:           body,
			Status:         statusReceived,
			ErrorMessage:   "",
			CreatedAt:      nowMs,
			UpdatedAt:      nowMs,
		})
		if insertErr != nil {
			return fmt.Errorf("insert incoming message: %w", insertErr)
		}

		if touchErr := q.TouchConversation(ctx, sqlcgen.TouchConversationParams{
			UpdatedAt: nowMs,
			ID:        conv.ID,
		}); touchErr != nil {
			return fmt.Errorf("touch conversation: %w", touchErr)
		}

		ev, evErr := events.InsertTx(ctx, q, events.MessageCreated(messageToProto(msgRow, conv.PublicID)), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		inserted = true
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	if inserted {
		s.store.Broker().Notify(eventID)
	}

	deliverResp := &wicketv1.DeliverMessageResponse{
		MessageId:        messageID,
		ReceivedAtUnixMs: receivedAtMs,
	}
	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceDeliverMessageProcedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("hash deliver request: %w", err))
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		peerKey.BaseUrl,
		reqHash,
		deliverResp,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign deliver response: %w", err))
	}

	return connect.NewResponse(signedResp), nil
}

// DeliverGroupMessage implements PeerService.DeliverGroupMessage. It verifies
// the sender's verified key (promoting a pending group peer from
// group_pending_peers on demand if needed), verifies the SignedEnvelope,
// requires the sender to be an active member of an active group conversation,
// deduplicates by (sender_peer_id, public_id), persists the message and
// MessageCreated event, and returns a signed response.
//
// DeliverGroupMessage is separate from DeliverMessage so older servers return
// Unimplemented instead of misrouting group messages into 1-on-1 DMs. Group
// messages use full-mesh fan-out from the sender to each active member so
// creator downtime does not halt the group or require host migration on leave.
func (s *Service) DeliverGroupMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("group message is for another server"))
	}

	var senderSuiteID string
	var senderPubKey []byte
	var senderBaseURL string
	var senderBlocked bool

	peerKey, err := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	switch {
	case err == nil:
		senderSuiteID = peerKey.SuiteID
		senderPubKey = peerKey.PublicKey
		senderBaseURL = peerKey.BaseUrl
		senderBlocked = peerKey.IsBlocked != 0

	case errors.Is(err, sql.ErrNoRows):
		_, pendErr := s.store.Reader().GetGroupPendingPeerByKeyID(ctx, env.GetKeyId())
		switch {
		case pendErr == nil:
			promotedPeer, promotedKey, promErr := s.promotePendingPeerOnDemand(ctx, env.GetKeyId())
			if promErr != nil {
				return nil, promErr
			}
			senderSuiteID = promotedKey.SuiteID
			senderPubKey = promotedKey.PublicKey
			senderBaseURL = promotedPeer.BaseUrl
			senderBlocked = promotedPeer.IsBlocked != 0
		case errors.Is(pendErr, sql.ErrNoRows):
			// Re-check peer_keys once in case a concurrent promotion completed
			// between the two reader queries.
			recheckKey, recheckErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
			switch {
			case recheckErr == nil:
				senderSuiteID = recheckKey.SuiteID
				senderPubKey = recheckKey.PublicKey
				senderBaseURL = recheckKey.BaseUrl
				senderBlocked = recheckKey.IsBlocked != 0
			case errors.Is(recheckErr, sql.ErrNoRows):
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
			default:
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("recheck sender key: %w", recheckErr))
			}
		default:
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup pending sender peer: %w", pendErr))
		}

	default:
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup sender key: %w", err))
	}

	if senderSuiteID != env.GetSuiteId() {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
	}

	var deliverReq wicketv1.DeliverGroupMessageRequest
	if verifyErr := s.coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peercrypto.DirectionRequest,
		senderPubKey,
		&deliverReq,
	); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group message payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group message signature"))
	}
	if senderBlocked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}

	groupID := strings.TrimSpace(deliverReq.GetGroupId())
	if groupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("group_id is required"))
	}
	messageID := strings.TrimSpace(deliverReq.GetMessageId())
	if messageID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("message_id is required"))
	}
	if len(messageID) > maxRemoteMessageIDLen {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("message_id must be at most %d bytes", maxRemoteMessageIDLen))
	}
	if deliverReq.GetContentType() != ContentTypeTextPlain {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported content_type"))
	}
	body := deliverReq.GetBody()
	if bodyErr := validateMessageBody(body); bodyErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, bodyErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	receivedAtMs := nowMs
	var inserted bool
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
		}

		conv, convErr := q.GetConversationByPublicID(ctx, groupID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodePermissionDenied, errors.New("group conversation not found"))
			}
			return fmt.Errorf("lookup group conversation: %w", convErr)
		}
		if conv.Kind != "group" {
			return connect.NewError(connect.CodePermissionDenied, errors.New("conversation is not a group"))
		}
		if conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("this server is no longer a member of the group"))
		}

		isMember, memErr := q.IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         activeKey.PeerID,
		})
		if memErr != nil {
			return fmt.Errorf("check group membership: %w", memErr)
		}
		if !isMember {
			return connect.NewError(connect.CodePermissionDenied, errors.New("sender is not an active member of this group"))
		}

		existing, lookupErr := q.GetPeerMessageByPublicID(ctx, sqlcgen.GetPeerMessageByPublicIDParams{
			SenderPeerID: sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			PublicID:     messageID,
		})
		if lookupErr == nil {
			if existing.ConversationID != conv.ID {
				return connect.NewError(connect.CodePermissionDenied, errors.New("message_id belongs to a different conversation"))
			}
			receivedAtMs = existing.CreatedAt
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate incoming group message: %w", lookupErr)
		}

		_, convLookupErr := q.GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
			ConversationID: conv.ID,
			PublicID:       messageID,
		})
		if convLookupErr == nil {
			return connect.NewError(connect.CodePermissionDenied, errors.New("message_id conflicts with an existing message in this conversation"))
		}
		if !errors.Is(convLookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check group conversation message_id uniqueness: %w", convLookupErr)
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:       messageID,
			ConversationID: conv.ID,
			SenderPeerID:   sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			Direction:      directionIncoming,
			ContentType:    ContentTypeTextPlain,
			Body:           body,
			Status:         statusReceived,
			ErrorMessage:   "",
			CreatedAt:      nowMs,
			UpdatedAt:      nowMs,
		})
		if insertErr != nil {
			return fmt.Errorf("insert incoming group message: %w", insertErr)
		}

		if touchErr := q.TouchConversation(ctx, sqlcgen.TouchConversationParams{
			UpdatedAt: nowMs,
			ID:        conv.ID,
		}); touchErr != nil {
			return fmt.Errorf("touch group conversation: %w", touchErr)
		}

		protoMsg := messageToProto(msgRow, conv.PublicID)
		protoMsg.SenderPeerId = activeKey.PeerPublicID
		protoMsg.SenderDisplayName = activeKey.DisplayName
		protoMsg.SenderBaseUrl = activeKey.BaseUrl

		ev, evErr := events.InsertTx(ctx, q, events.MessageCreated(protoMsg), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		inserted = true
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	if inserted {
		s.store.Broker().Notify(eventID)
	}

	deliverResp := &wicketv1.DeliverGroupMessageResponse{
		MessageId:        messageID,
		ReceivedAtUnixMs: receivedAtMs,
	}
	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceDeliverGroupMessageProcedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("hash deliver group message request: %w", err))
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		senderBaseURL,
		reqHash,
		deliverResp,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign deliver group message response: %w", err))
	}

	return connect.NewResponse(signedResp), nil
}

func (s *Service) promotePendingPeerOnDemand(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if s.peerKeyVerifier == nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnavailable, errors.New("peer key verification unavailable"))
	}
	fetchCtx, cancel := context.WithTimeout(ctx, serverKeyFetchTimeout)
	defer cancel()

	promotedPeer, promotedKey, err := s.peerKeyVerifier.PromotePendingPeerByKeyID(fetchCtx, expectedKeyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if existing, lookupErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, expectedKeyID); lookupErr == nil {
				peerRow, pErr := s.store.Reader().GetPeerByID(ctx, existing.PeerID)
				if pErr == nil {
					pk, pkErr := s.store.Reader().GetPeerKeyByKeyID(ctx, expectedKeyID)
					if pkErr == nil {
						return peerRow, pk, nil
					}
				}
			}
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
		}
		if errors.Is(err, controloutbox.ErrPermanent) || peerclient.IsPermanentPeerError(err) {
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("peer server key verification failed: %w", err))
		}
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnavailable, fmt.Errorf("peer server key temporarily unreachable: %w", err))
	}
	return promotedPeer, promotedKey, nil
}

// ListConversations returns all conversations ordered by latest message
// timestamp descending (falling back to conversation updated_at/created_at).
func (s *Service) ListConversations(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListConversationsRequest],
) (*connect.Response[wicketv1.ListConversationsResponse], error) {
	rows, err := s.store.Reader().ListConversationsWithDetails(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list conversations: %w", err))
	}

	conversations := make([]*wicketv1.Conversation, 0, len(rows))
	for _, row := range rows {
		conversations = append(conversations, conversationRowToProto(row))
	}

	return connect.NewResponse(&wicketv1.ListConversationsResponse{
		Conversations: conversations,
	}), nil
}

// ListMessages paginates messages newest-first using an optional before_id cursor.
func (s *Service) ListMessages(
	ctx context.Context,
	req *connect.Request[wicketv1.ListMessagesRequest],
) (*connect.Response[wicketv1.ListMessagesResponse], error) {
	convPublicID := strings.TrimSpace(req.Msg.GetConversationId())
	if convPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}

	rawLimit := req.Msg.GetLimit()
	if rawLimit < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("limit must be non-negative"))
	}
	limit := int(rawLimit)
	if limit == 0 {
		limit = DefaultListMessagesLimit
	}
	limit = min(limit, MaxListMessagesLimit)

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, convPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("conversation not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup conversation: %w", err))
	}

	beforeID := strings.TrimSpace(req.Msg.GetBeforeId())
	var messages []*wicketv1.Message
	hasMore := false

	if beforeID == "" {
		rows, listErr := s.store.Reader().ListMessages(ctx, sqlcgen.ListMessagesParams{
			ConversationID: conv.ID,
			Limit:          int64(limit + 1),
		})
		if listErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list messages: %w", listErr))
		}
		if len(rows) > limit {
			hasMore = true
			rows = rows[:limit]
		}
		messages = make([]*wicketv1.Message, 0, len(rows))
		for _, row := range rows {
			messages = append(messages, listMessageRowToProto(row, conv.PublicID))
		}
	} else {
		cursorMsg, cursorErr := s.store.Reader().GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
			ConversationID: conv.ID,
			PublicID:       beforeID,
		})
		if cursorErr != nil {
			if errors.Is(cursorErr, sql.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("before_id message not found in conversation"))
			}
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup before_id cursor: %w", cursorErr))
		}
		rows, listErr := s.store.Reader().ListMessagesBeforeID(ctx, sqlcgen.ListMessagesBeforeIDParams{
			ConversationID: conv.ID,
			ID:             cursorMsg.ID,
			Limit:          int64(limit + 1),
		})
		if listErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list messages: %w", listErr))
		}
		if len(rows) > limit {
			hasMore = true
			rows = rows[:limit]
		}
		messages = make([]*wicketv1.Message, 0, len(rows))
		for _, row := range rows {
			messages = append(messages, listMessageRowToProto(sqlcgen.ListMessagesRow(row), conv.PublicID))
		}
	}

	return connect.NewResponse(&wicketv1.ListMessagesResponse{
		Messages: messages,
		HasMore:  hasMore,
	}), nil
}

func (s *Service) wakeOutbox() {
	if s.waker != nil {
		s.waker.Wake()
	}
}

func (s *Service) loadActiveServerKey(ctx context.Context) (sqlcgen.ServerKey, error) {
	key, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("server signing key is not initialized"))
		}
		return sqlcgen.ServerKey{}, connect.NewError(connect.CodeInternal, fmt.Errorf("load active server key: %w", err))
	}
	return key, nil
}

func ensureDMConversationTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	nowMs int64,
) (sqlcgen.Conversation, error) {
	conv, err := q.GetDMConversationByPeerID(ctx, peerID)
	if err == nil {
		return conv, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.Conversation{}, fmt.Errorf("lookup DM conversation: %w", err)
	}

	conv, err = q.InsertConversation(ctx, sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		return sqlcgen.Conversation{}, fmt.Errorf("insert DM conversation: %w", err)
	}

	if err := q.InsertConversationMember(ctx, sqlcgen.InsertConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         peerID,
		CreatedAt:      nowMs,
	}); err != nil {
		return sqlcgen.Conversation{}, fmt.Errorf("insert DM conversation member: %w", err)
	}

	return conv, nil
}

func normalizeSendContentType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ContentTypeTextPlain, nil
	}
	if trimmed != ContentTypeTextPlain {
		return "", fmt.Errorf("unsupported content_type %q; only %q is supported", trimmed, ContentTypeTextPlain)
	}
	return trimmed, nil
}

func validateMessageBody(body string) error {
	if len(body) == 0 {
		return errors.New("message body is required")
	}
	if len(body) > MaxMessageBodyBytes {
		return fmt.Errorf("message body exceeds maximum size of %d bytes", MaxMessageBodyBytes)
	}
	if !utf8.ValidString(body) {
		return errors.New("message body must be valid UTF-8")
	}
	return nil
}

func messageToProto(row sqlcgen.Message, conversationPublicID string) *wicketv1.Message {
	return &wicketv1.Message{
		Id:              row.PublicID,
		ConversationId:  conversationPublicID,
		Direction:       directionToProto(row.Direction),
		ContentType:     row.ContentType,
		Body:            row.Body,
		Status:          statusToProto(row.Status),
		ErrorMessage:    row.ErrorMessage,
		CreatedAtUnixMs: row.CreatedAt,
		IsSystem:        row.IsSystem == 1,
		SystemEvent:     events.DecodeSystemEvent(row.SystemEventJson),
	}
}

func listMessageRowToProto(row sqlcgen.ListMessagesRow, conversationPublicID string) *wicketv1.Message {
	return &wicketv1.Message{
		Id:                row.PublicID,
		ConversationId:    conversationPublicID,
		Direction:         directionToProto(row.Direction),
		ContentType:       row.ContentType,
		Body:              row.Body,
		Status:            statusToProto(row.Status),
		ErrorMessage:      row.ErrorMessage,
		CreatedAtUnixMs:   row.CreatedAt,
		SenderPeerId:      row.SenderPeerPublicID,
		SenderDisplayName: row.SenderDisplayName,
		SenderBaseUrl:     row.SenderBaseUrl,
		IsSystem:          row.IsSystem == 1,
		DeliveredCount:    int32(row.DeliveredCount), //nolint:gosec // group member count is bounded by 50
		PendingCount:      int32(row.PendingCount),   //nolint:gosec // group member count is bounded by 50
		FailedCount:       int32(row.FailedCount),    //nolint:gosec // group member count is bounded by 50
		SystemEvent:       events.DecodeSystemEvent(row.SystemEventJson),
	}
}

func conversationRowToProto(row sqlcgen.ListConversationsWithDetailsRow) *wicketv1.Conversation {
	conv := &wicketv1.Conversation{
		Id:              row.PublicID,
		Kind:            row.Kind,
		Name:            row.Name,
		OwnRole:         row.OwnRole,
		MemberCount:     int32(row.MemberCount), //nolint:gosec // group member count is bounded by 50
		UpdatedAtUnixMs: row.LatestActivityAt,
	}
	if row.LeftAt.Valid {
		conv.LeftAtUnixMs = row.LeftAt.Int64
	}
	if row.Kind == "dm" && row.PeerPublicID.Valid {
		conv.Peer = &wicketv1.Contact{
			Id:              row.PeerPublicID.String,
			DisplayName:     row.PeerDisplayName.String,
			BaseUrl:         row.PeerBaseUrl.String,
			KeyId:           row.PeerKeyID,
			ConversationId:  row.PublicID,
			CreatedAtUnixMs: row.PeerCreatedAt.Int64,
		}
	}
	if row.LastMessagePublicID.Valid {
		conv.LastMessage = &wicketv1.Message{
			Id:                row.LastMessagePublicID.String,
			ConversationId:    row.PublicID,
			Direction:         directionToProto(row.LastMessageDirection.String),
			ContentType:       row.LastMessageContentType.String,
			Body:              row.LastMessageBody.String,
			Status:            statusToProto(row.LastMessageStatus.String),
			ErrorMessage:      row.LastMessageErrorMessage.String,
			CreatedAtUnixMs:   row.LastMessageCreatedAt.Int64,
			SenderPeerId:      row.LastMessageSenderPeerPublicID,
			SenderDisplayName: row.LastMessageSenderDisplayName,
			SenderBaseUrl:     row.LastMessageSenderBaseUrl,
			IsSystem:          row.LastMessageIsSystem == 1,
			DeliveredCount:    int32(row.LastMessageDeliveredCount), //nolint:gosec // group member count is bounded by 50
			PendingCount:      int32(row.LastMessagePendingCount),   //nolint:gosec // group member count is bounded by 50
			FailedCount:       int32(row.LastMessageFailedCount),    //nolint:gosec // group member count is bounded by 50
			SystemEvent:       events.DecodeSystemEvent(row.LastMessageSystemEventJson),
		}
	}
	return conv
}

func directionToProto(dir string) wicketv1.MessageDirection {
	switch dir {
	case directionOutgoing:
		return wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING
	case directionIncoming:
		return wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING
	default:
		return wicketv1.MessageDirection_MESSAGE_DIRECTION_UNSPECIFIED
	}
}

func statusToProto(status string) wicketv1.MessageStatus {
	switch status {
	case statusPending:
		return wicketv1.MessageStatus_MESSAGE_STATUS_PENDING
	case statusSent:
		return wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	case statusFailed:
		return wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
	case statusReceived:
		return wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED
	default:
		return wicketv1.MessageStatus_MESSAGE_STATUS_UNSPECIFIED
	}
}
