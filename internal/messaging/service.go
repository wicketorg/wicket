package messaging

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	// DefaultListMessagesLimit is the default page size for ListMessages.
	DefaultListMessagesLimit = 50

	// MaxListMessagesLimit is the maximum allowed page size for ListMessages.
	MaxListMessagesLimit = 100

	maxRemoteMessageIDLen = 128
	maxClientMessageIDLen = 64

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

	// PeerAuth optionally overrides the inbound peer authentication boundary.
	// When nil, NewService constructs one from Coder, PeerKeyVerifier,
	// PeerKeyLimiter, IsOwnAudience, and Now.
	PeerAuth *peertransport.Authenticator

	// IsOwnAudience reports whether a signed envelope audience is this server.
	// Required when PeerAuth is nil.
	IsOwnAudience func(audience string) bool

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time
}

// Service implements messaging ClientService RPCs (SendMessage, RetryMessage,
// GetMessageDeliveries, ListConversations, ListMessages) and PeerService RPCs
// (DeliverMessage, DeliverGroupMessage).
type Service struct {
	store    *store.Store
	coder    *peercrypto.EnvelopeCoder
	waker    OutboxWaker
	peerAuth *peertransport.Authenticator
	now      func() time.Time
}

// NewService constructs a messaging Service backed by st.
func NewService(st *store.Store, cfg Config) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if cfg.PeerAuth == nil && cfg.IsOwnAudience == nil {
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

	peerAuth := cfg.PeerAuth
	if peerAuth == nil {
		var err error
		peerAuth, err = peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
			Store:          st,
			Coder:          coder,
			PeerKeyLimiter: cfg.PeerKeyLimiter,
			Promoter:       cfg.PeerKeyVerifier,
			IsOwnAudience:  cfg.IsOwnAudience,
			Now:            nowFn,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize peer authenticator: %w", err)
		}
	}

	return &Service{
		store:    st,
		coder:    coder,
		waker:    cfg.Waker,
		peerAuth: peerAuth,
		now:      nowFn,
	}, nil
}

// SendMessage validates and atomically persists an outgoing message, its outbox
// row, conversation activity timestamp, and MessageCreated event, then wakes
// the outbox worker for immediate delivery.
func (s *Service) SendMessage(
	ctx context.Context,
	req *wicketv1.SendMessageRequest,
) (*wicketv1.SendMessageResponse, error) {
	convPublicID := strings.TrimSpace(req.GetConversationId())
	if convPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
	}

	msgPublicID, err := parseClientMessageID(req.GetMessageId())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}

	if valErr := validateOptionalVault(req.GetVaultNonce(), req.GetVaultCiphertext()); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error())
	}

	transit := req.GetTransitPayload()
	if transit == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "transit_payload is required")
	}
	if valErr := validateTransitPayload(transit, ""); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error())
	}

	localKey, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load active server key: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()

	var protoMsg *wicketv1.Message
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, convErr := q.GetConversationByPublicID(ctx, convPublicID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "conversation not found")
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
		}
		if conv.Kind == "group" && conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, "you are no longer a member of this group")
		}
		if transit != nil {
			expectedSuite := peercrypto.CipherSuitePQXDHDR
			if conv.Kind == "group" {
				expectedSuite = peercrypto.CipherSuiteSenderKey
			}
			if valErr := validateTransitPayload(transit, expectedSuite); valErr != nil {
				return connect.NewError(connect.CodeInvalidArgument, valErr.Error())
			}
		}

		if _, dupErr := q.GetOwnerMessageByPublicID(ctx, msgPublicID); dupErr == nil {
			return connect.NewError(connect.CodeAlreadyExists, "message_id already exists")
		} else if !errors.Is(dupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate outgoing message_id: %w", dupErr)
		}
		if _, dupErr := q.GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
			ConversationID: conv.ID,
			PublicID:       msgPublicID,
		}); dupErr == nil {
			return connect.NewError(connect.CodeAlreadyExists, "message_id already exists in this conversation")
		} else if !errors.Is(dupErr, sql.ErrNoRows) {
			return fmt.Errorf("check conversation message_id uniqueness: %w", dupErr)
		}

		peerIDs, peersErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if peersErr != nil {
			return fmt.Errorf("list conversation members: %w", peersErr)
		}
		if len(peerIDs) == 0 {
			if conv.Kind == "group" {
				return connect.NewError(connect.CodeFailedPrecondition, "group has no other active members")
			}
			return connect.NewError(connect.CodeFailedPrecondition, "conversation has no linked contact")
		}

		var vaultNonce, vaultCiphertext []byte
		if len(req.GetVaultNonce()) > 0 && len(req.GetVaultCiphertext()) > 0 {
			vaultNonce = req.GetVaultNonce()
			vaultCiphertext = req.GetVaultCiphertext()
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:          msgPublicID,
			ConversationID:    conv.ID,
			SenderPeerID:      sql.NullInt64{},
			Direction:         directionOutgoing,
			CipherSuite:       transit.GetCipherSuite(),
			SenderKeyID:       localKey.KeyID,
			TransitHeader:     transit.GetHeader(),
			TransitNonce:      transit.GetNonce(),
			TransitCiphertext: transit.GetCiphertext(),
			VaultNonce:        vaultNonce,
			VaultCiphertext:   vaultCiphertext,
			Status:            statusPending,
			ErrorMessage:      "",
			CreatedAt:         nowMs,
			UpdatedAt:         nowMs,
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
		ev, evErr := events.InsertTx(ctx, s.store, q, events.MessageCreated(protoMsg), nowMs)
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
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.store.Broker().Notify(eventID)
	s.wakeOutbox()

	return &wicketv1.SendMessageResponse{
		Message: protoMsg,
	}, nil
}

// GetMessageDeliveries returns per-recipient delivery status for an outgoing message.
func (s *Service) GetMessageDeliveries(
	ctx context.Context,
	req *wicketv1.GetMessageDeliveriesRequest,
) (*wicketv1.GetMessageDeliveriesResponse, error) {
	msgPublicID := strings.TrimSpace(req.GetMessageId())
	if msgPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "message_id is required")
	}

	msgRow, err := s.store.Reader().GetOwnerMessageByPublicID(ctx, msgPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "message not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup outgoing message: %v", err).WithCause(err)
	}

	rows, err := s.store.Reader().ListMessageDeliveriesByMessageID(ctx, msgRow.ID)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list message deliveries: %v", err).WithCause(err)
	}

	deliveries := make([]*wicketv1.MessageDelivery, 0, len(rows))
	for _, r := range rows {
		displayName, decErr := s.store.DecryptPeerDisplayName(r.BaseUrlBlindIndex, r.DisplayNameCiphertext, r.DisplayNameNonce)
		if decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt delivery display_name: %v", decErr).WithCause(decErr)
		}
		baseURL, decErr := s.store.DecryptPeerBaseURL(r.BaseUrlBlindIndex, r.BaseUrlCiphertext, r.BaseUrlNonce)
		if decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt delivery base_url: %v", decErr).WithCause(decErr)
		}
		deliveries = append(deliveries, &wicketv1.MessageDelivery{
			PeerId:          r.PeerPublicID,
			DisplayName:     displayName,
			BaseUrl:         baseURL,
			Status:          statusToProto(r.Status),
			ErrorMessage:    r.ErrorMessage,
			UpdatedAtUnixMs: r.UpdatedAt,
		})
	}

	return &wicketv1.GetMessageDeliveriesResponse{
		Deliveries: deliveries,
	}, nil
}

// RetryMessage resets failed deliveries for an outgoing message back to pending,
// re-enqueues them in the outbox for immediate delivery, emits delivery/status
// events, and wakes the outbox worker. For group messages, retry is allowed
// whenever failed_count > 0 (even while other recipients are still pending) and
// re-enqueues only failed recipients.
func (s *Service) RetryMessage(
	ctx context.Context,
	req *wicketv1.RetryMessageRequest,
) (*wicketv1.RetryMessageResponse, error) {
	msgPublicID := strings.TrimSpace(req.GetMessageId())
	if msgPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "message_id is required")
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
					return connect.NewError(connect.CodeFailedPrecondition, "only outgoing messages can be retried")
				}
				return connect.NewError(connect.CodeNotFound, "message not found")
			}
			return fmt.Errorf("lookup outgoing message: %w", lookupErr)
		}

		conv, convErr := q.GetConversationByID(ctx, msgRow.ConversationID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "conversation not found")
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
		}

		if conv.Kind == "group" {
			if conv.LeftAt.Valid {
				return connect.NewError(connect.CodeFailedPrecondition, "you are no longer a member of this group")
			}

			allFailedPeerIDs, failErr := q.ListFailedDeliveryPeerIDs(ctx, msgRow.ID)
			if failErr != nil {
				return fmt.Errorf("list failed deliveries: %w", failErr)
			}
			if len(allFailedPeerIDs) == 0 {
				return connect.NewError(connect.CodeFailedPrecondition, "message has no failed deliveries to retry")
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
				agg := ComputeAggregateGroupStatus(counts, "No active recipients remain for retry.")
				statusVersion := msgRow.StatusVersion
				statusChanged := msgRow.Status != agg.DBStatus
				if statusChanged || (agg.DBStatus == statusFailed && msgRow.ErrorMessage != agg.ErrorMessage) {
					updated, updErr := q.UpdateMessageStatus(ctx, sqlcgen.UpdateMessageStatusParams{
						Status:       agg.DBStatus,
						ErrorMessage: agg.ErrorMessage,
						UpdatedAt:    nowMs,
						ID:           msgRow.ID,
						FromStatus:   msgRow.Status,
					})
					if updErr != nil {
						if errors.Is(updErr, sql.ErrNoRows) {
							slog.Warn("messaging: guarded retry status update rejected",
								"message_id", msgRow.PublicID,
								"from_status", msgRow.Status,
								"target_status", agg.DBStatus,
							)
							statusChanged = false
						} else {
							return fmt.Errorf("update group message status: %w", updErr)
						}
					} else {
						statusVersion = updated.StatusVersion
					}
				}
				if statusChanged {
					evStatus, stErr := events.InsertTx(
						ctx,
						s.store,
						q,
						events.MessageStatusChanged(
							msgRow.PublicID,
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
				FromStatus:   prevStatus,
			})
			if updateErr != nil {
				if errors.Is(updateErr, sql.ErrNoRows) {
					slog.Warn("messaging: guarded group retry status transition rejected",
						"message_id", msgRow.PublicID,
						"from_status", prevStatus,
					)
					return connect.NewError(connect.CodeFailedPrecondition, "message status changed concurrently")
				}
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
				s.store,
				q,
				events.MessageDeliveryChanged(
					updated.PublicID,
					conv.PublicID,
					wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
					deliveredCount,
					pendingCount,
					failedCount,
					uint64(updated.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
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
					s.store,
					q,
					events.MessageStatusChanged(
						updated.PublicID,
						conv.PublicID,
						wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
						"",
						uint64(updated.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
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

		if msgRow.Status != statusFailed {
			return connect.NewError(connect.CodeFailedPrecondition, "only failed messages can be retried")
		}

		peerIDs, peersErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if peersErr != nil {
			return fmt.Errorf("list conversation members: %w", peersErr)
		}
		if len(peerIDs) == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, "conversation has no linked contact")
		}

		updated, updateErr := q.UpdateMessageStatus(ctx, sqlcgen.UpdateMessageStatusParams{
			Status:       statusPending,
			ErrorMessage: "",
			UpdatedAt:    nowMs,
			ID:           msgRow.ID,
			FromStatus:   statusFailed,
		})
		if updateErr != nil {
			if errors.Is(updateErr, sql.ErrNoRows) {
				slog.Warn("messaging: guarded dm retry status transition rejected",
					"message_id", msgRow.PublicID,
					"from_status", statusFailed,
				)
				return connect.NewError(connect.CodeFailedPrecondition, "only failed messages can be retried")
			}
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
			s.store,
			q,
			events.MessageStatusChanged(
				updated.PublicID,
				conv.PublicID,
				wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
				"",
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
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	for _, id := range eventIDs {
		s.store.Broker().Notify(id)
	}
	if noActiveFailed {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "no active failed recipients remain to retry")
	}
	s.wakeOutbox()

	return &wicketv1.RetryMessageResponse{
		Message: protoMsg,
	}, nil
}

// DeliverMessage implements PeerService.DeliverMessage. It resolves the
// sender's pinned public key via indexed key_id before parsing payload,
// verifies the SignedEnvelope, deduplicates by (sender_peer_id, public_id),
// persists the message and MessageCreated event, and returns a signed response.
func (s *Service) DeliverMessage(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	var deliverReq wicketv1.DeliverMessageRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peertransport.VerifyOptions{},
		&deliverReq,
	)
	if err != nil {
		return nil, err
	}
	if !sender.IsContact {
		return nil, connect.NewError(connect.CodePermissionDenied, "sender is not a linked contact")
	}

	messageID := strings.TrimSpace(deliverReq.GetMessageId())
	if messageID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "message_id is required")
	}
	if len(messageID) > maxRemoteMessageIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "message_id must be at most %d bytes", maxRemoteMessageIDLen)
	}
	transit := deliverReq.GetPayload()
	if transit == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "payload is required")
	}
	if valErr := validateTransitPayload(transit, peercrypto.CipherSuitePQXDHDR); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error())
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	senderRow, err := s.store.Reader().GetPeerByID(ctx, sender.PeerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load sender peer: %v", err).WithCause(err)
	}
	senderDisplayName, err := s.store.DecryptPeerDisplayName(senderRow.BaseUrlBlindIndex, senderRow.DisplayNameCiphertext, senderRow.DisplayNameNonce)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt sender display_name: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	receivedAtMs := nowMs
	signedEnvBytes, marshalErr := proto.Marshal(env)
	if marshalErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal signed envelope: %v", marshalErr).WithCause(marshalErr)
	}
	var inserted bool
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		// Re-check pinned sender key and contact trust state inside the write
		// transaction so a concurrent RemoveContact cannot race with message insertion.
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}
		if activeKey.IsContact == 0 {
			return connect.NewError(connect.CodePermissionDenied, "sender is not a linked contact")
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
				return connect.NewError(connect.CodePermissionDenied, "message_id belongs to a different conversation")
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
			return connect.NewError(connect.CodePermissionDenied, "message_id conflicts with an existing message in this conversation")
		}
		if !errors.Is(convLookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check conversation message_id uniqueness: %w", convLookupErr)
		}

		signedEnvCT, signedEnvNonce, encErr := s.store.EncryptMessageSignedEnvelope(conv.PublicID, messageID, signedEnvBytes)
		if encErr != nil {
			return fmt.Errorf("encrypt signed envelope: %w", encErr)
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:                 messageID,
			ConversationID:           conv.ID,
			SenderPeerID:             sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			Direction:                directionIncoming,
			CipherSuite:              transit.GetCipherSuite(),
			SenderKeyID:              env.GetKeyId(),
			TransitHeader:            transit.GetHeader(),
			TransitNonce:             transit.GetNonce(),
			TransitCiphertext:        transit.GetCiphertext(),
			SignedEnvelopeCiphertext: signedEnvCT,
			SignedEnvelopeNonce:      signedEnvNonce,
			Status:                   statusReceived,
			ErrorMessage:             "",
			CreatedAt:                nowMs,
			UpdatedAt:                nowMs,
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

		protoMsg := messageToProto(msgRow, conv.PublicID)
		protoMsg.SenderPeerId = activeKey.PeerPublicID
		protoMsg.SenderDisplayName = senderDisplayName
		protoMsg.SenderBaseUrl = sender.BaseURL
		protoMsg.SignedEnvelope = proto.CloneOf(env)
		ev, evErr := events.InsertTx(ctx, s.store, q, events.MessageCreated(protoMsg), nowMs)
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
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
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
		return nil, connect.Errorf(connect.CodeInternal, "hash deliver request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		sender.BaseURL,
		reqHash,
		deliverResp,
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign deliver response: %v", err).WithCause(err)
	}

	return signedResp, nil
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
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	var deliverReq wicketv1.DeliverGroupMessageRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peertransport.VerifyOptions{AllowPendingPromotion: true},
		&deliverReq,
	)
	if err != nil {
		return nil, err
	}

	groupID := strings.TrimSpace(deliverReq.GetGroupId())
	if groupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "group_id is required")
	}
	messageID := strings.TrimSpace(deliverReq.GetMessageId())
	if messageID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "message_id is required")
	}
	if len(messageID) > maxRemoteMessageIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "message_id must be at most %d bytes", maxRemoteMessageIDLen)
	}
	groupTransit := deliverReq.GetPayload()
	if groupTransit == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "payload is required")
	}
	if valErr := validateTransitPayload(groupTransit, peercrypto.CipherSuiteSenderKey); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error())
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	senderRow, err := s.store.Reader().GetPeerByID(ctx, sender.PeerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load sender peer: %v", err).WithCause(err)
	}
	senderDisplayName, err := s.store.DecryptPeerDisplayName(senderRow.BaseUrlBlindIndex, senderRow.DisplayNameCiphertext, senderRow.DisplayNameNonce)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt sender display_name: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	receivedAtMs := nowMs
	var inserted bool
	var eventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}

		conv, convErr := q.GetConversationByPublicID(ctx, groupID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodePermissionDenied, "group conversation not found")
			}
			return fmt.Errorf("lookup group conversation: %w", convErr)
		}
		if conv.Kind != "group" {
			return connect.NewError(connect.CodePermissionDenied, "conversation is not a group")
		}
		if conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, "this server is no longer a member of the group")
		}

		isMember, memErr := q.IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         activeKey.PeerID,
		})
		if memErr != nil {
			return fmt.Errorf("check group membership: %w", memErr)
		}
		if !isMember {
			return connect.NewError(connect.CodePermissionDenied, "sender is not an active member of this group")
		}

		existing, lookupErr := q.GetPeerMessageByPublicID(ctx, sqlcgen.GetPeerMessageByPublicIDParams{
			SenderPeerID: sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			PublicID:     messageID,
		})
		if lookupErr == nil {
			if existing.ConversationID != conv.ID {
				return connect.NewError(connect.CodePermissionDenied, "message_id belongs to a different conversation")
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
			return connect.NewError(connect.CodePermissionDenied, "message_id conflicts with an existing message in this conversation")
		}
		if !errors.Is(convLookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check group conversation message_id uniqueness: %w", convLookupErr)
		}

		msgRow, insertErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:          messageID,
			ConversationID:    conv.ID,
			SenderPeerID:      sql.NullInt64{Int64: activeKey.PeerID, Valid: true},
			Direction:         directionIncoming,
			CipherSuite:       groupTransit.GetCipherSuite(),
			SenderKeyID:       env.GetKeyId(),
			TransitHeader:     groupTransit.GetHeader(),
			TransitNonce:      groupTransit.GetNonce(),
			TransitCiphertext: groupTransit.GetCiphertext(),
			Status:            statusReceived,
			ErrorMessage:      "",
			CreatedAt:         nowMs,
			UpdatedAt:         nowMs,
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
		protoMsg.SenderDisplayName = senderDisplayName
		protoMsg.SenderBaseUrl = sender.BaseURL

		ev, evErr := events.InsertTx(ctx, s.store, q, events.MessageCreated(protoMsg), nowMs)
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
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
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
		return nil, connect.Errorf(connect.CodeInternal, "hash deliver group message request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		sender.BaseURL,
		reqHash,
		deliverResp,
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign deliver group message response: %v", err).WithCause(err)
	}

	return signedResp, nil
}

// ListConversations returns all conversations ordered by latest message
// timestamp descending (falling back to conversation updated_at/created_at).
func (s *Service) ListConversations(
	ctx context.Context,
	_ *wicketv1.ListConversationsRequest,
) (*wicketv1.ListConversationsResponse, error) {
	rows, err := s.store.Reader().ListConversationsWithDetails(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list conversations: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	peerKeysByPeer, err := peertransport.LoadAllValidPeerServerKeys(ctx, s.store.Reader(), nowMs)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "load peer keys: %v", err).WithCause(err)
	}

	conversations := make([]*wicketv1.Conversation, 0, len(rows))
	for _, row := range rows {
		conv, convErr := s.conversationRowToProto(row, peerKeysByPeer)
		if convErr != nil {
			if errors.Is(convErr, atrest.ErrDecryptFailed) {
				slog.Default().Error("at-rest decrypt failed; skipping conversation row",
					"table", "conversations",
					"row_id", row.PublicID,
					"atrest_decrypt_error_total", 1,
					"error", convErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt conversation: %v", convErr).WithCause(convErr)
		}
		conversations = append(conversations, conv)
	}

	return &wicketv1.ListConversationsResponse{
		Conversations: conversations,
	}, nil
}

// ListMessages paginates messages newest-first using an optional before_id cursor.
func (s *Service) ListMessages(
	ctx context.Context,
	req *wicketv1.ListMessagesRequest,
) (*wicketv1.ListMessagesResponse, error) {
	convPublicID := strings.TrimSpace(req.GetConversationId())
	if convPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
	}

	rawLimit := req.GetLimit()
	if rawLimit < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "limit must be non-negative")
	}
	limit := int(rawLimit)
	if limit == 0 {
		limit = DefaultListMessagesLimit
	}
	limit = min(limit, MaxListMessagesLimit)

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, convPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "conversation not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup conversation: %v", err).WithCause(err)
	}

	beforeID := strings.TrimSpace(req.GetBeforeId())
	var messages []*wicketv1.Message
	hasMore := false

	if beforeID == "" {
		rows, listErr := s.store.Reader().ListMessages(ctx, sqlcgen.ListMessagesParams{
			ConversationID: conv.ID,
			Limit:          int64(limit + 1),
		})
		if listErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "list messages: %v", listErr).WithCause(listErr)
		}
		if len(rows) > limit {
			hasMore = true
			rows = rows[:limit]
		}
		messages = make([]*wicketv1.Message, 0, len(rows))
		for _, row := range rows {
			msg, msgErr := s.listMessageRowToProto(row, conv.PublicID)
			if msgErr != nil {
				if errors.Is(msgErr, atrest.ErrDecryptFailed) {
					slog.Default().Error("at-rest decrypt failed; skipping message row",
						"table", "messages",
						"row_id", row.PublicID,
						"atrest_decrypt_error_total", 1,
						"error", msgErr,
					)
					continue
				}
				return nil, connect.Errorf(connect.CodeInternal, "decrypt message sender: %v", msgErr).WithCause(msgErr)
			}
			messages = append(messages, msg)
		}
	} else {
		cursorMsg, cursorErr := s.store.Reader().GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
			ConversationID: conv.ID,
			PublicID:       beforeID,
		})
		if cursorErr != nil {
			if errors.Is(cursorErr, sql.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, "before_id message not found in conversation")
			}
			return nil, connect.Errorf(connect.CodeInternal, "lookup before_id cursor: %v", cursorErr).WithCause(cursorErr)
		}
		rows, listErr := s.store.Reader().ListMessagesBeforeID(ctx, sqlcgen.ListMessagesBeforeIDParams{
			ConversationID: conv.ID,
			ID:             cursorMsg.ID,
			Limit:          int64(limit + 1),
		})
		if listErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "list messages: %v", listErr).WithCause(listErr)
		}
		if len(rows) > limit {
			hasMore = true
			rows = rows[:limit]
		}
		messages = make([]*wicketv1.Message, 0, len(rows))
		for _, row := range rows {
			msg, msgErr := s.listMessageRowToProto(sqlcgen.ListMessagesRow(row), conv.PublicID)
			if msgErr != nil {
				if errors.Is(msgErr, atrest.ErrDecryptFailed) {
					slog.Default().Error("at-rest decrypt failed; skipping message row",
						"table", "messages",
						"row_id", row.PublicID,
						"atrest_decrypt_error_total", 1,
						"error", msgErr,
					)
					continue
				}
				return nil, connect.Errorf(connect.CodeInternal, "decrypt message sender: %v", msgErr).WithCause(msgErr)
			}
			messages = append(messages, msg)
		}
	}

	return &wicketv1.ListMessagesResponse{
		Messages: messages,
		HasMore:  hasMore,
	}, nil
}

func (s *Service) wakeOutbox() {
	if s.waker != nil {
		s.waker.Wake()
	}
}

func (s *Service) loadActiveServerKey(ctx context.Context) (store.ServerKey, error) {
	row, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "load active server key: %v", err).WithCause(err)
	}
	key, decErr := s.store.DecryptServerKey(row)
	if decErr != nil {
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "decrypt active server key: %v", decErr).WithCause(decErr)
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

func parseClientMessageID(raw string) (string, error) {
	if raw == "" {
		return uuid.NewV7().String(), nil
	}
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > maxClientMessageIDLen {
		return "", fmt.Errorf("message_id must be 1..%d printable ASCII characters", maxClientMessageIDLen)
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return "", errors.New("message_id must contain only printable non-space ASCII characters")
		}
	}
	return id, nil
}

func validateTransitPayload(p *wicketv1.EncryptedPayload, expectedSuite string) error {
	if err := peercrypto.ValidateEncryptedPayload(p, expectedSuite); err != nil {
		return err
	}
	suite := p.GetCipherSuite()
	if suite != peercrypto.CipherSuitePQXDHDR && suite != peercrypto.CipherSuiteSenderKey {
		return fmt.Errorf("unsupported cipher_suite %q", suite)
	}
	return nil
}

func validateOptionalVault(nonce, ct []byte) error {
	if len(nonce) == 0 && len(ct) == 0 {
		return nil
	}
	if len(nonce) != peercrypto.AEADNonceSize {
		return fmt.Errorf("vault_nonce must be %d bytes", peercrypto.AEADNonceSize)
	}
	if len(ct) < peercrypto.AEADTagSize || len(ct) > peercrypto.MaxVaultCiphertextBytes {
		return fmt.Errorf("vault_ciphertext must be %d..%d bytes", peercrypto.AEADTagSize, peercrypto.MaxVaultCiphertextBytes)
	}
	return nil
}

func transitPayloadFromColumns(suite string, header, nonce, ct []byte) *wicketv1.EncryptedPayload {
	if suite == "" {
		return nil
	}
	return &wicketv1.EncryptedPayload{
		CipherSuite: suite,
		Header:      header,
		Nonce:       nonce,
		Ciphertext:  ct,
	}
}

func decodeSignedEnvelope(raw []byte) (*wicketv1.SignedEnvelope, error) {
	var env wicketv1.SignedEnvelope
	if err := proto.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("unmarshal signed envelope: %w", err)
	}
	return &env, nil
}

func messageToProto(row sqlcgen.Message, conversationPublicID string) *wicketv1.Message {
	return &wicketv1.Message{
		Id:              row.PublicID,
		ConversationId:  conversationPublicID,
		Direction:       directionToProto(row.Direction),
		Status:          statusToProto(row.Status),
		ErrorMessage:    row.ErrorMessage,
		CreatedAtUnixMs: row.CreatedAt,
		IsSystem:        row.IsSystem == 1,
		SystemEvent:     events.DecodeSystemEvent(row.SystemEventJson),
		TransitPayload:  transitPayloadFromColumns(row.CipherSuite, row.TransitHeader, row.TransitNonce, row.TransitCiphertext),
		VaultNonce:      row.VaultNonce,
		VaultCiphertext: row.VaultCiphertext,
		SenderKeyId:     row.SenderKeyID,
		StatusVersion:   uint64(row.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
	}
}

func (s *Service) listMessageRowToProto(row sqlcgen.ListMessagesRow, conversationPublicID string) (*wicketv1.Message, error) {
	var senderDisplayName, senderBaseURL string
	var err error
	if row.SenderPeerPublicID != "" {
		senderDisplayName, err = s.store.DecryptPeerDisplayName(row.SenderBaseUrlBlindIndex, row.SenderDisplayNameCiphertext, row.SenderDisplayNameNonce)
		if err != nil {
			return nil, err
		}
		senderBaseURL, err = s.store.DecryptPeerBaseURL(row.SenderBaseUrlBlindIndex, row.SenderBaseUrlCiphertext, row.SenderBaseUrlNonce)
		if err != nil {
			return nil, err
		}
	}
	var signedEnv *wicketv1.SignedEnvelope
	if len(row.SignedEnvelopeCiphertext) > 0 {
		rawEnv, decErr := s.store.DecryptMessageSignedEnvelope(conversationPublicID, row.PublicID, row.SignedEnvelopeCiphertext, row.SignedEnvelopeNonce)
		if decErr != nil {
			return nil, decErr
		}
		signedEnv, err = decodeSignedEnvelope(rawEnv)
		if err != nil {
			return nil, err
		}
	}
	return &wicketv1.Message{
		Id:                row.PublicID,
		ConversationId:    conversationPublicID,
		Direction:         directionToProto(row.Direction),
		Status:            statusToProto(row.Status),
		ErrorMessage:      row.ErrorMessage,
		CreatedAtUnixMs:   row.CreatedAt,
		SenderPeerId:      row.SenderPeerPublicID,
		SenderDisplayName: senderDisplayName,
		SenderBaseUrl:     senderBaseURL,
		IsSystem:          row.IsSystem == 1,
		DeliveredCount:    int32(row.DeliveredCount), //nolint:gosec // group member count is bounded by 50
		PendingCount:      int32(row.PendingCount),   //nolint:gosec // group member count is bounded by 50
		FailedCount:       int32(row.FailedCount),    //nolint:gosec // group member count is bounded by 50
		SystemEvent:       events.DecodeSystemEvent(row.SystemEventJson),
		TransitPayload:    transitPayloadFromColumns(row.CipherSuite, row.TransitHeader, row.TransitNonce, row.TransitCiphertext),
		VaultNonce:        row.VaultNonce,
		VaultCiphertext:   row.VaultCiphertext,
		SenderKeyId:       row.SenderKeyID,
		SignedEnvelope:    signedEnv,
		StatusVersion:     uint64(row.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
	}, nil
}

func (s *Service) conversationRowToProto(row sqlcgen.ListConversationsWithDetailsRow, peerKeysByPeer map[int64][]*wicketv1.PeerServerKey) (*wicketv1.Conversation, error) {
	conv := &wicketv1.Conversation{
		Id:              row.PublicID,
		Kind:            row.Kind,
		EncryptedName:   row.EncryptedName,
		OwnRole:         row.OwnRole,
		MemberCount:     int32(row.MemberCount), //nolint:gosec // group member count is bounded by 50
		UpdatedAtUnixMs: row.LatestActivityAt,
	}
	if row.LeftAt.Valid {
		conv.LeftAtUnixMs = row.LeftAt.Int64
	}
	if row.Kind == "dm" && row.PeerPublicID.Valid {
		peerDisplayName, err := s.store.DecryptPeerDisplayName(row.PeerBaseUrlBlindIndex, row.PeerDisplayNameCiphertext, row.PeerDisplayNameNonce)
		if err != nil {
			return nil, err
		}
		peerBaseURL, err := s.store.DecryptPeerBaseURL(row.PeerBaseUrlBlindIndex, row.PeerBaseUrlCiphertext, row.PeerBaseUrlNonce)
		if err != nil {
			return nil, err
		}
		var serverKeys []*wicketv1.PeerServerKey
		if row.PeerID.Valid {
			serverKeys = peerKeysByPeer[row.PeerID.Int64]
		}
		conv.Peer = &wicketv1.Contact{
			Id:                row.PeerPublicID.String,
			DisplayName:       peerDisplayName,
			BaseUrl:           peerBaseURL,
			KeyId:             row.PeerKeyID,
			ConversationId:    row.PublicID,
			CreatedAtUnixMs:   row.PeerCreatedAt.Int64,
			EncryptedNickname: row.PeerEncryptedNickname,
			PublicKey:         row.PeerPublicKey,
			SuiteId:           row.PeerSuiteID,
			ServerKeys:        serverKeys,
		}
	}
	if row.LastMessagePublicID.Valid {
		var senderDisplayName, senderBaseURL string
		var err error
		if row.LastMessageSenderPeerPublicID != "" {
			senderDisplayName, err = s.store.DecryptPeerDisplayName(row.LastMessageSenderBaseUrlBlindIndex, row.LastMessageSenderDisplayNameCiphertext, row.LastMessageSenderDisplayNameNonce)
			if err != nil {
				return nil, err
			}
			senderBaseURL, err = s.store.DecryptPeerBaseURL(row.LastMessageSenderBaseUrlBlindIndex, row.LastMessageSenderBaseUrlCiphertext, row.LastMessageSenderBaseUrlNonce)
			if err != nil {
				return nil, err
			}
		}
		var lastSignedEnv *wicketv1.SignedEnvelope
		if len(row.LastMessageSignedEnvelopeCiphertext) > 0 {
			rawEnv, decErr := s.store.DecryptMessageSignedEnvelope(row.PublicID, row.LastMessagePublicID.String, row.LastMessageSignedEnvelopeCiphertext, row.LastMessageSignedEnvelopeNonce)
			if decErr != nil {
				return nil, decErr
			}
			var envErr error
			lastSignedEnv, envErr = decodeSignedEnvelope(rawEnv)
			if envErr != nil {
				return nil, envErr
			}
		}
		conv.LastMessage = &wicketv1.Message{
			Id:                row.LastMessagePublicID.String,
			ConversationId:    row.PublicID,
			Direction:         directionToProto(row.LastMessageDirection.String),
			Status:            statusToProto(row.LastMessageStatus.String),
			ErrorMessage:      row.LastMessageErrorMessage.String,
			CreatedAtUnixMs:   row.LastMessageCreatedAt.Int64,
			SenderPeerId:      row.LastMessageSenderPeerPublicID,
			SenderDisplayName: senderDisplayName,
			SenderBaseUrl:     senderBaseURL,
			IsSystem:          row.LastMessageIsSystem == 1,
			DeliveredCount:    int32(row.LastMessageDeliveredCount), //nolint:gosec // group member count is bounded by 50
			PendingCount:      int32(row.LastMessagePendingCount),   //nolint:gosec // group member count is bounded by 50
			FailedCount:       int32(row.LastMessageFailedCount),    //nolint:gosec // group member count is bounded by 50
			SystemEvent:       events.DecodeSystemEvent(row.LastMessageSystemEventJson),
			TransitPayload:    transitPayloadFromColumns(row.LastMessageCipherSuite.String, row.LastMessageTransitHeader, row.LastMessageTransitNonce, row.LastMessageTransitCiphertext),
			VaultNonce:        row.LastMessageVaultNonce,
			VaultCiphertext:   row.LastMessageVaultCiphertext,
			SenderKeyId:       row.LastMessageSenderKeyID.String,
			SignedEnvelope:    lastSignedEnv,
			StatusVersion:     uint64(row.LastMessageStatusVersion), //nolint:gosec // status_version is guaranteed >= 1 (or 0 via COALESCE)
		}
	}
	return conv, nil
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
