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
	"github.com/wicketorg/wicket/internal/events"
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

// Config configures the messaging Service.
type Config struct {
	// Registry provides supported cryptographic suites. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Coder signs and verifies PeerService SignedEnvelopes. Defaults to a coder using Registry and Now.
	Coder *peercrypto.EnvelopeCoder

	// Waker is notified after SendMessage or RetryMessage commits an outbox row.
	Waker OutboxWaker

	// IsOwnAudience reports whether a signed envelope audience is this server. Required.
	IsOwnAudience func(audience string) bool

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time
}

// Service implements messaging ClientService RPCs (SendMessage, RetryMessage,
// ListConversations, ListMessages) and PeerService.DeliverMessage.
type Service struct {
	store         *store.Store
	coder         *peercrypto.EnvelopeCoder
	waker         OutboxWaker
	isOwnAudience func(string) bool
	now           func() time.Time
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
		store:         st,
		coder:         coder,
		waker:         cfg.Waker,
		isOwnAudience: cfg.IsOwnAudience,
		now:           nowFn,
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
		if conv.Kind == "group" {
			return connect.NewError(connect.CodeUnimplemented, errors.New("group messaging is not implemented yet"))
		}

		peerIDs, peersErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if peersErr != nil {
			return fmt.Errorf("list conversation members: %w", peersErr)
		}
		if len(peerIDs) == 0 {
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

// RetryMessage resets a failed outgoing message back to pending, re-enqueues it
// in the outbox for immediate delivery, emits MessageStatusChanged(pending),
// and wakes the outbox worker.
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
	var eventID int64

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

		if msgRow.Status != statusFailed {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only failed messages can be retried"))
		}

		conv, convErr := q.GetConversationByID(ctx, msgRow.ConversationID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("conversation not found"))
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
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
	if peerKey.KeyVerified == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("sender is not a linked contact"))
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
		if activeKey.IsContact == 0 || activeKey.KeyVerified == 0 {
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
			receivedAtMs = existing.CreatedAt
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate incoming message: %w", lookupErr)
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
	var rows []sqlcgen.Message
	if beforeID == "" {
		rows, err = s.store.Reader().ListMessages(ctx, sqlcgen.ListMessagesParams{
			ConversationID: conv.ID,
			Limit:          int64(limit + 1),
		})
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
		rows, err = s.store.Reader().ListMessagesBeforeID(ctx, sqlcgen.ListMessagesBeforeIDParams{
			ConversationID: conv.ID,
			ID:             cursorMsg.ID,
			Limit:          int64(limit + 1),
		})
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list messages: %w", err))
	}

	hasMore := false
	if len(rows) > limit {
		hasMore = true
		rows = rows[:limit]
	}

	messages := make([]*wicketv1.Message, 0, len(rows))
	for _, row := range rows {
		messages = append(messages, messageToProto(row, conv.PublicID))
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
			Id:              row.LastMessagePublicID.String,
			ConversationId:  row.PublicID,
			Direction:       directionToProto(row.LastMessageDirection.String),
			ContentType:     row.LastMessageContentType.String,
			Body:            row.LastMessageBody.String,
			Status:          statusToProto(row.LastMessageStatus.String),
			ErrorMessage:    row.LastMessageErrorMessage.String,
			CreatedAtUnixMs: row.LastMessageCreatedAt.Int64,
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
