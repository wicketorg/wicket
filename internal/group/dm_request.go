package group

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/controloutbox"
	"github.com/wicketchat/wicket/internal/events"
	"github.com/wicketchat/wicket/internal/nameutil"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// DMRequestTTL is the lifetime of a pending DM request (30 days).
	DMRequestTTL = 30 * 24 * time.Hour

	dmRequestDirectionIncoming = "incoming"
	dmRequestDirectionOutgoing = "outgoing"

	DMRequestStatusPending   = "pending"
	DMRequestStatusAccepted  = "accepted"
	DMRequestStatusDeclined  = "declined"
	DMRequestStatusCancelled = "cancelled"
	DMRequestStatusExpired   = "expired"
)

func isDMRequestExpired(expiresAt, nowMs int64) bool {
	return expiresAt > 0 && expiresAt <= nowMs
}

func expirePendingDMRequestsTx(ctx context.Context, q *sqlcgen.Queries, nowMs int64) ([]int64, error) {
	expiredRows, err := q.ListExpiredPendingDMRequests(ctx, nowMs)
	if err != nil {
		return nil, fmt.Errorf("list expired pending DM requests: %w", err)
	}
	if len(expiredRows) == 0 {
		return nil, nil
	}
	if err := q.ExpirePendingDMRequests(ctx, sqlcgen.ExpirePendingDMRequestsParams{
		UpdatedAt: nowMs,
		ExpiresAt: nowMs,
	}); err != nil {
		return nil, fmt.Errorf("expire pending DM requests: %w", err)
	}
	eventIDs := make([]int64, 0, len(expiredRows))
	for _, row := range expiredRows {
		peerRow, peerErr := q.GetPeerByID(ctx, row.PeerID)
		if peerErr != nil {
			continue
		}
		row.Status = DMRequestStatusExpired
		row.UpdatedAt = nowMs
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, row, peerRow)
		if protoErr != nil {
			return nil, protoErr
		}
		ev, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return nil, evErr
		}
		eventIDs = append(eventIDs, ev.ID)
	}
	return eventIDs, nil
}

// SendDMRequest implements ClientService.SendDMRequest.
func (s *Service) SendDMRequest(
	ctx context.Context,
	req *connect.Request[wicketv1.SendDMRequestRequest],
) (*connect.Response[wicketv1.SendDMRequestResponse], error) {
	peerPublicID := strings.TrimSpace(req.Msg.GetPeerId())
	sharedGroupID := strings.TrimSpace(req.Msg.GetSharedGroupId())
	if peerPublicID == "" || sharedGroupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer_id and shared_group_id are required"))
	}

	peerRow, err := s.store.Reader().GetPeerByPublicID(ctx, peerPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("peer not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup peer: %w", err))
	}

	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var respReq *wicketv1.DMRequest
	var respContact *wicketv1.Contact
	var respConvID string
	var brokerEventIDs []int64
	wakeOutbox := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		expEvIDs, expErr := expirePendingDMRequestsTx(ctx, q, nowMs)
		if expErr != nil {
			return expErr
		}
		brokerEventIDs = append(brokerEventIDs, expEvIDs...)

		currentPeer, lookupErr := q.GetPeerByID(ctx, peerRow.ID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("peer not found"))
			}
			return fmt.Errorf("reload peer: %w", lookupErr)
		}

		shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
			PublicID: sharedGroupID,
			PeerID:   currentPeer.ID,
		})
		if sharedErr != nil {
			return fmt.Errorf("check shared group membership: %w", sharedErr)
		}
		if !shared {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("no active shared group with this peer"))
		}

		if currentPeer.IsContact == 1 {
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, q, currentPeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			respContact = contact
			respConvID = convID
			return nil
		}

		// If an incoming pending DM request already exists from this peer, auto-accept it.
		incoming, inErr := q.GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
			PeerID:    currentPeer.ID,
			Direction: dmRequestDirectionIncoming,
			Status:    DMRequestStatusPending,
		})
		switch {
		case inErr == nil:
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, q, currentPeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusAccepted,
				UpdatedAt: nowMs,
				RequestID: incoming.RequestID,
			})
			if updErr != nil {
				return fmt.Errorf("accept incoming DM request: %w", updErr)
			}
			if enqErr := s.enqueueAcceptDirectMessageTx(ctx, q, currentPeer.ID, incoming.RequestID, nowMs); enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, currentPeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evContact.ID, evReq.ID)
			wakeOutbox = true
			respReq = reqProto
			respContact = contact
			respConvID = convID
			return nil
		case !errors.Is(inErr, sql.ErrNoRows):
			return fmt.Errorf("check incoming pending DM request: %w", inErr)
		}

		// Return an existing outgoing pending DM request idempotently.
		outgoing, outErr := q.GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
			PeerID:    currentPeer.ID,
			Direction: dmRequestDirectionOutgoing,
			Status:    DMRequestStatusPending,
		})
		switch {
		case outErr == nil:
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, outgoing, currentPeer)
			if protoErr != nil {
				return protoErr
			}
			respReq = reqProto
			return nil
		case !errors.Is(outErr, sql.ErrNoRows):
			return fmt.Errorf("check outgoing pending DM request: %w", outErr)
		}

		requestID := uuid.NewV7().String()
		expiresAtMs := nowMs + DMRequestTTL.Milliseconds()
		inserted, insErr := q.InsertDMRequest(ctx, sqlcgen.InsertDMRequestParams{
			RequestID:     requestID,
			PeerID:        currentPeer.ID,
			SharedGroupID: sharedGroupID,
			Direction:     dmRequestDirectionOutgoing,
			Status:        DMRequestStatusPending,
			ExpiresAt:     expiresAtMs,
			CreatedAt:     nowMs,
			UpdatedAt:     nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert outgoing DM request: %w", insErr)
		}

		payload, marshalErr := proto.Marshal(&wicketv1.RequestDirectMessageRequest{
			RequestId:            requestID,
			SharedGroupId:        sharedGroupID,
			RequesterBaseUrl:     s.publicURL,
			RequesterDisplayName: localDisplayName,
		})
		if marshalErr != nil {
			return fmt.Errorf("marshal RequestDirectMessageRequest: %w", marshalErr)
		}
		if _, enqErr := controloutbox.EnqueueTx(
			ctx,
			q,
			controloutbox.RPCTypeRequestDirectMessage,
			currentPeer.ID,
			requestID,
			payload,
			nowMs,
			s.controlRetryWindow(),
		); enqErr != nil {
			return fmt.Errorf("enqueue RequestDirectMessage: %w", enqErr)
		}

		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, inserted, currentPeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, evReq.ID)
		wakeOutbox = true
		respReq = reqProto
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if wakeOutbox {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.SendDMRequestResponse{
		Request:        respReq,
		Contact:        respContact,
		ConversationId: respConvID,
	}), nil
}

// ListDMRequests implements ClientService.ListDMRequests.
func (s *Service) ListDMRequests(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListDMRequestsRequest],
) (*connect.Response[wicketv1.ListDMRequestsResponse], error) {
	nowMs := s.now().UnixMilli()
	rows, err := s.store.Reader().ListDMRequests(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list DM requests: %w", err))
	}

	hasExpired := false
	for _, row := range rows {
		if row.Status == DMRequestStatusPending && isDMRequestExpired(row.ExpiresAt, nowMs) {
			hasExpired = true
			break
		}
	}
	if hasExpired {
		var expEventIDs []int64
		if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
			var expErr error
			expEventIDs, expErr = expirePendingDMRequestsTx(ctx, q, nowMs)
			return expErr
		}); txErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("expire DM requests: %w", txErr))
		}
		s.notifyEvents(expEventIDs)
		rows, err = s.store.Reader().ListDMRequests(ctx)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("reload DM requests: %w", err))
		}
	}

	sharedNamesByPeer := make(map[int64][]string, len(rows))
	out := make([]*wicketv1.DMRequest, 0, len(rows))
	for _, row := range rows {
		names, ok := sharedNamesByPeer[row.PeerID]
		if !ok {
			names, err = s.store.Reader().ListActiveSharedGroupNamesByPeerID(ctx, row.PeerID)
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list shared group names: %w", err))
			}
			sharedNamesByPeer[row.PeerID] = names
		}
		out = append(out, &wicketv1.DMRequest{
			RequestId:        row.RequestID,
			PeerId:           row.PeerPublicID,
			PeerDisplayName:  row.PeerDisplayName,
			PeerBaseUrl:      row.PeerBaseUrl,
			SharedGroupId:    row.SharedGroupID,
			SharedGroupNames: names,
			Direction:        row.Direction,
			Status:           row.Status,
			CreatedAtUnixMs:  row.CreatedAt,
			UpdatedAtUnixMs:  row.UpdatedAt,
			ExpiresAtUnixMs:  row.ExpiresAt,
		})
	}

	return connect.NewResponse(&wicketv1.ListDMRequestsResponse{
		Requests: out,
	}), nil
}

// RespondDMRequest implements ClientService.RespondDMRequest.
func (s *Service) RespondDMRequest(
	ctx context.Context,
	req *connect.Request[wicketv1.RespondDMRequestRequest],
) (*connect.Response[wicketv1.RespondDMRequestResponse], error) {
	requestID := strings.TrimSpace(req.Msg.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request_id is required"))
	}

	nowMs := s.now().UnixMilli()
	var respReq *wicketv1.DMRequest
	var respContact *wicketv1.Contact
	var respConvID string
	var brokerEventIDs []int64
	expired := false
	wakeOutbox := false

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("DM request not found"))
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionIncoming {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only incoming DM requests can be responded to"))
		}
		if dmRow.Status != DMRequestStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("DM request is no longer pending"))
		}

		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("peer not found"))
			}
			return fmt.Errorf("lookup DM request peer: %w", peerErr)
		}

		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusExpired,
				UpdatedAt: nowMs,
				RequestID: requestID,
			})
			if updErr != nil {
				return fmt.Errorf("expire DM request: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, peerRow)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evReq.ID)
			expired = true
			return nil
		}

		if req.Msg.GetAccept() {
			shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
				PublicID: dmRow.SharedGroupID,
				PeerID:   peerRow.ID,
			})
			if sharedErr != nil {
				return fmt.Errorf("check shared group membership: %w", sharedErr)
			}
			if !shared {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("no active shared group with this peer"))
			}
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, q, peerRow, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusAccepted,
				UpdatedAt: nowMs,
				RequestID: requestID,
			})
			if updErr != nil {
				return fmt.Errorf("accept DM request: %w", updErr)
			}
			if enqErr := s.enqueueAcceptDirectMessageTx(ctx, q, peerRow.ID, requestID, nowMs); enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, peerRow)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evContact.ID, evReq.ID)
			wakeOutbox = true
			respReq = reqProto
			respContact = contact
			respConvID = convID
			return nil
		}

		// Silent local decline: no network RPC is sent.
		updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
			Status:    DMRequestStatusDeclined,
			UpdatedAt: nowMs,
			RequestID: requestID,
		})
		if updErr != nil {
			return fmt.Errorf("decline DM request: %w", updErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, peerRow)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, evReq.ID)
		respReq = reqProto
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if expired {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("DM request has expired"))
	}
	if wakeOutbox {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.RespondDMRequestResponse{
		Request:        respReq,
		Contact:        respContact,
		ConversationId: respConvID,
	}), nil
}

// CancelDMRequest cancels a pending outgoing DM request locally.
func (s *Service) CancelDMRequest(
	ctx context.Context,
	req *connect.Request[wicketv1.CancelDMRequestRequest],
) (*connect.Response[wicketv1.CancelDMRequestResponse], error) {
	requestID := strings.TrimSpace(req.Msg.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request_id is required"))
	}

	nowMs := s.now().UnixMilli()
	var respReq *wicketv1.DMRequest
	var brokerEventIDs []int64
	expired := false

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("DM request not found"))
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionOutgoing {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only outgoing DM requests can be cancelled"))
		}
		if dmRow.Status != DMRequestStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("DM request is no longer pending"))
		}

		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("peer not found"))
			}
			return fmt.Errorf("lookup DM request peer: %w", peerErr)
		}

		nextStatus := DMRequestStatusCancelled
		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			nextStatus = DMRequestStatusExpired
			expired = true
		}

		updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
			Status:    nextStatus,
			UpdatedAt: nowMs,
			RequestID: requestID,
		})
		if updErr != nil {
			return fmt.Errorf("update DM request status: %w", updErr)
		}
		if delErr := q.DeleteControlOutboxByRPCTypeAndDedupeKey(ctx, sqlcgen.DeleteControlOutboxByRPCTypeAndDedupeKeyParams{
			RpcType:   controloutbox.RPCTypeRequestDirectMessage,
			DedupeKey: requestID,
		}); delErr != nil {
			return fmt.Errorf("delete queued DM request outbox row: %w", delErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, peerRow)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, evReq.ID)
		respReq = reqProto
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if expired {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("DM request has expired"))
	}

	return connect.NewResponse(&wicketv1.CancelDMRequestResponse{
		Request: respReq,
	}), nil
}

// RequestDirectMessage implements PeerService.RequestDirectMessage.
func (s *Service) RequestDirectMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("DM request is for another server"))
	}

	sender, err := s.resolveVerifiedPeerSender(ctx, env)
	if err != nil {
		return nil, err
	}

	var dmReq wicketv1.RequestDirectMessageRequest
	if verifyErr := s.coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		sender.publicKey,
		&dmReq,
	); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed DM request payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid DM request signature"))
	}

	if sender.blocked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}

	requestID := strings.TrimSpace(dmReq.GetRequestId())
	sharedGroupID := strings.TrimSpace(dmReq.GetSharedGroupId())
	if requestID == "" || sharedGroupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request_id and shared_group_id are required"))
	}
	requesterDisplayName, nameErr := nameutil.Validate(dmReq.GetRequesterDisplayName(), "requester_display_name")
	if nameErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, nameErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	receivedAtMs := nowMs
	var brokerEventIDs []int64
	wakeOutbox := false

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

		expEvIDs, expErr := expirePendingDMRequestsTx(ctx, q, nowMs)
		if expErr != nil {
			return expErr
		}
		brokerEventIDs = append(brokerEventIDs, expEvIDs...)

		senderPeer, peerErr := q.GetPeerByID(ctx, activeKey.PeerID)
		if peerErr != nil {
			return fmt.Errorf("load sender peer: %w", peerErr)
		}

		shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
			PublicID: sharedGroupID,
			PeerID:   senderPeer.ID,
		})
		if sharedErr != nil {
			return fmt.Errorf("check shared group membership: %w", sharedErr)
		}
		if !shared {
			return connect.NewError(connect.CodePermissionDenied, errors.New("sender does not share an active group"))
		}

		// Never overwrite the local display_name of an existing 1-on-1 contact.
		if senderPeer.IsContact == 0 && requesterDisplayName != "" {
			if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
				DisplayName: requesterDisplayName,
				UpdatedAt:   nowMs,
				ID:          senderPeer.ID,
			}); updErr != nil {
				return fmt.Errorf("update group peer self-asserted display name: %w", updErr)
			}
			senderPeer.DisplayName = requesterDisplayName
			senderPeer.DisplayNameSelfAsserted = 1
		}

		// Simultaneous mutual DM request: auto-accept cleanly even if an older
		// incoming request from this peer was previously declined.
		outgoing, outErr := q.GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
			PeerID:    senderPeer.ID,
			Direction: dmRequestDirectionOutgoing,
			Status:    DMRequestStatusPending,
		})
		switch {
		case outErr == nil:
			contact, _, dmErr := promotePeerAndEnsureDMTx(ctx, q, senderPeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusAccepted,
				UpdatedAt: nowMs,
				RequestID: outgoing.RequestID,
			})
			if updErr != nil {
				return fmt.Errorf("accept mutual DM request: %w", updErr)
			}
			if enqErr := s.enqueueAcceptDirectMessageTx(ctx, q, senderPeer.ID, requestID, nowMs); enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, senderPeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evContact.ID, evReq.ID)
			wakeOutbox = true
			return nil
		case !errors.Is(outErr, sql.ErrNoRows):
			return fmt.Errorf("check outgoing pending DM request: %w", outErr)
		}

		// Already a 1-on-1 contact: ensure DM conversation and confirm acceptance.
		if senderPeer.IsContact == 1 {
			if _, _, dmErr := promotePeerAndEnsureDMTx(ctx, q, senderPeer, nowMs); dmErr != nil {
				return dmErr
			}
			if enqErr := s.enqueueAcceptDirectMessageTx(ctx, q, senderPeer.ID, requestID, nowMs); enqErr != nil {
				return enqErr
			}
			wakeOutbox = true
			return nil
		}

		// Silently ignore repeat requests after a local decline.
		_, declErr := q.GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
			PeerID:    senderPeer.ID,
			Direction: dmRequestDirectionIncoming,
			Status:    DMRequestStatusDeclined,
		})
		if declErr == nil {
			return nil
		}
		if !errors.Is(declErr, sql.ErrNoRows) {
			return fmt.Errorf("check declined DM request: %w", declErr)
		}

		// Idempotent on duplicate request_id; reject cross-peer collisions.
		existing, dupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if dupErr == nil {
			if existing.PeerID != senderPeer.ID || existing.Direction != dmRequestDirectionIncoming {
				return connect.NewError(connect.CodePermissionDenied, errors.New("request_id conflicts with an existing request"))
			}
			receivedAtMs = existing.CreatedAt
			return nil
		}
		if !errors.Is(dupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate DM request: %w", dupErr)
		}

		// Refresh an existing pending incoming request from this peer to the latest
		// request_id so accepting sends back the sender's current request_id.
		existingPending, pendErr := q.GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
			PeerID:    senderPeer.ID,
			Direction: dmRequestDirectionIncoming,
			Status:    DMRequestStatusPending,
		})
		if pendErr == nil {
			updated, updErr := q.RefreshPendingDMRequest(ctx, sqlcgen.RefreshPendingDMRequestParams{
				RequestID:     requestID,
				SharedGroupID: sharedGroupID,
				ExpiresAt:     nowMs + DMRequestTTL.Milliseconds(),
				UpdatedAt:     nowMs,
				ID:            existingPending.ID,
			})
			if updErr != nil {
				return fmt.Errorf("refresh pending incoming DM request: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, senderPeer)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evReq.ID)
			receivedAtMs = updated.UpdatedAt
			return nil
		}
		if !errors.Is(pendErr, sql.ErrNoRows) {
			return fmt.Errorf("check existing pending DM request: %w", pendErr)
		}

		inserted, insErr := q.InsertDMRequest(ctx, sqlcgen.InsertDMRequestParams{
			RequestID:     requestID,
			PeerID:        senderPeer.ID,
			SharedGroupID: sharedGroupID,
			Direction:     dmRequestDirectionIncoming,
			Status:        DMRequestStatusPending,
			ExpiresAt:     nowMs + DMRequestTTL.Milliseconds(),
			CreatedAt:     nowMs,
			UpdatedAt:     nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert incoming DM request: %w", insErr)
		}

		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, inserted, senderPeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, q, events.DMRequestReceived(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, evReq.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if wakeOutbox {
		s.wakeControlOutbox()
	}

	respMsg := &wicketv1.RequestDirectMessageResponse{
		RequestId:        requestID,
		ReceivedAtUnixMs: receivedAtMs,
	}
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceRequestDirectMessageProcedure, localKey, sender.baseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(signedResp), nil
}

// RespondDirectMessage implements PeerService.RespondDirectMessage.
func (s *Service) RespondDirectMessage(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("DM response is for another server"))
	}

	sender, err := s.resolveVerifiedPeerSender(ctx, env)
	if err != nil {
		return nil, err
	}

	var respReq wicketv1.RespondDirectMessageRequest
	if verifyErr := s.coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		sender.publicKey,
		&respReq,
	); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed DM response payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid DM response signature"))
	}

	if sender.blocked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}

	requestID := strings.TrimSpace(respReq.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request_id is required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var brokerEventIDs []int64
	expired := false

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

		senderPeer, peerErr := q.GetPeerByID(ctx, activeKey.PeerID)
		if peerErr != nil {
			return fmt.Errorf("load sender peer: %w", peerErr)
		}

		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("DM request not found"))
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionOutgoing || dmRow.PeerID != senderPeer.ID {
			return connect.NewError(connect.CodePermissionDenied, errors.New("DM request does not belong to sender"))
		}
		if dmRow.Status == DMRequestStatusExpired || dmRow.Status == DMRequestStatusCancelled {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("DM request is %s", dmRow.Status))
		}
		if dmRow.Status != DMRequestStatusPending {
			return nil
		}
		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusExpired,
				UpdatedAt: nowMs,
				RequestID: requestID,
			})
			if updErr != nil {
				return fmt.Errorf("expire outgoing DM request: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, senderPeer)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evReq.ID)
			expired = true
			return nil
		}

		if respReq.GetAccepted() {
			shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
				PublicID: dmRow.SharedGroupID,
				PeerID:   senderPeer.ID,
			})
			if sharedErr != nil {
				return fmt.Errorf("check shared group membership: %w", sharedErr)
			}
			if !shared {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("no active shared group with this peer"))
			}
			contact, _, dmErr := promotePeerAndEnsureDMTx(ctx, q, senderPeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
				Status:    DMRequestStatusAccepted,
				UpdatedAt: nowMs,
				RequestID: requestID,
			})
			if updErr != nil {
				return fmt.Errorf("mark outgoing DM request accepted: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, senderPeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evContact.ID, evReq.ID)
			return nil
		}

		updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
			Status:    DMRequestStatusDeclined,
			UpdatedAt: nowMs,
			RequestID: requestID,
		})
		if updErr != nil {
			return fmt.Errorf("mark outgoing DM request declined: %w", updErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, senderPeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, evReq.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if expired {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("DM request has expired"))
	}

	respMsg := &wicketv1.RespondDirectMessageResponse{
		RequestId:        requestID,
		ReceivedAtUnixMs: nowMs,
	}
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceRespondDirectMessageProcedure, localKey, sender.baseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(signedResp), nil
}

type verifiedPeerSender struct {
	suiteID   string
	publicKey []byte
	baseURL   string
	blocked   bool
}

func (s *Service) resolveVerifiedPeerSender(ctx context.Context, env *wicketv1.SignedEnvelope) (verifiedPeerSender, error) {
	var sender verifiedPeerSender

	peerKey, err := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	switch {
	case err == nil:
		sender = verifiedPeerSender{
			suiteID:   peerKey.SuiteID,
			publicKey: peerKey.PublicKey,
			baseURL:   peerKey.BaseUrl,
			blocked:   peerKey.IsBlocked != 0,
		}

	case errors.Is(err, sql.ErrNoRows):
		_, pendErr := s.store.Reader().GetGroupPendingPeerByKeyID(ctx, env.GetKeyId())
		switch {
		case pendErr == nil:
			promotedPeer, promotedKey, promErr := s.promotePendingPeerOnDemand(ctx, env.GetKeyId())
			if promErr != nil {
				return verifiedPeerSender{}, promErr
			}
			sender = verifiedPeerSender{
				suiteID:   promotedKey.SuiteID,
				publicKey: promotedKey.PublicKey,
				baseURL:   promotedPeer.BaseUrl,
				blocked:   promotedPeer.IsBlocked != 0,
			}
		case errors.Is(pendErr, sql.ErrNoRows):
			// Re-check peer_keys once in case a concurrent promotion completed
			// between the two reader queries.
			recheckKey, recheckErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
			switch {
			case recheckErr == nil:
				sender = verifiedPeerSender{
					suiteID:   recheckKey.SuiteID,
					publicKey: recheckKey.PublicKey,
					baseURL:   recheckKey.BaseUrl,
					blocked:   recheckKey.IsBlocked != 0,
				}
			case errors.Is(recheckErr, sql.ErrNoRows):
				return verifiedPeerSender{}, connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
			default:
				return verifiedPeerSender{}, connect.NewError(connect.CodeInternal, fmt.Errorf("recheck sender key: %w", recheckErr))
			}
		default:
			return verifiedPeerSender{}, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup pending sender peer: %w", pendErr))
		}

	default:
		return verifiedPeerSender{}, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup sender key: %w", err))
	}

	if sender.suiteID != env.GetSuiteId() {
		return verifiedPeerSender{}, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
	}
	return sender, nil
}

func (s *Service) deliverRequestDirectMessageTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var dmReq wicketv1.RequestDirectMessageRequest
	if err := unmarshalDiscardUnknown(dc.Row.Payload, &dmReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal RequestDirectMessageRequest: %w", err))
	}

	var dmResp wicketv1.RequestDirectMessageResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		&dmReq,
		&dmResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*connect.Response[wicketv1.SignedEnvelope], error) {
			return client.RequestDirectMessage(ctx, connect.NewRequest(env))
		},
	); err != nil {
		return err
	}

	if dmResp.GetRequestId() != dmReq.GetRequestId() {
		return controloutbox.Permanent(errors.New("peer acknowledged unexpected request_id"))
	}
	return nil
}

func (s *Service) onRequestDirectMessagePermanentFailure(ctx context.Context, row sqlcgen.ControlOutbox, errMsg string) {
	requestID := row.DedupeKey
	s.logger.Warn("group: outbound RequestDirectMessage permanently failed", "request_id", requestID, "peer_id", row.PeerID, "error", errMsg)

	nowMs := s.now().UnixMilli()
	var brokerEventID int64
	notify := false

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return nil
			}
			return lookupErr
		}
		if dmRow.Direction != dmRequestDirectionOutgoing || dmRow.Status != DMRequestStatusPending {
			return nil
		}
		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return nil
			}
			return peerErr
		}
		updated, updErr := q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
			Status:    DMRequestStatusDeclined,
			UpdatedAt: nowMs,
			RequestID: requestID,
		})
		if updErr != nil {
			return updErr
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, q, updated, peerRow)
		if protoErr != nil {
			return protoErr
		}
		ev, evErr := events.InsertTx(ctx, q, events.DMRequestUpdated(reqProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventID = ev.ID
		notify = true
		return nil
	})
	if txErr != nil {
		s.logger.Error("group: update failed outgoing DM request status", "request_id", requestID, "error", txErr)
		return
	}
	if notify {
		s.store.Broker().Notify(brokerEventID)
	}
}

func (s *Service) deliverRespondDirectMessageTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var respReq wicketv1.RespondDirectMessageRequest
	if err := unmarshalDiscardUnknown(dc.Row.Payload, &respReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal RespondDirectMessageRequest: %w", err))
	}

	var respResp wicketv1.RespondDirectMessageResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		&respReq,
		&respResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*connect.Response[wicketv1.SignedEnvelope], error) {
			return client.RespondDirectMessage(ctx, connect.NewRequest(env))
		},
	); err != nil {
		return err
	}

	if respResp.GetRequestId() != respReq.GetRequestId() {
		return controloutbox.Permanent(errors.New("peer acknowledged unexpected request_id"))
	}
	return nil
}

func (s *Service) enqueueAcceptDirectMessageTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	requestID string,
	nowMs int64,
) error {
	payload, err := proto.Marshal(&wicketv1.RespondDirectMessageRequest{
		RequestId: requestID,
		Accepted:  true,
	})
	if err != nil {
		return fmt.Errorf("marshal RespondDirectMessageRequest: %w", err)
	}
	if _, err := controloutbox.EnqueueTx(
		ctx,
		q,
		controloutbox.RPCTypeRespondDirectMessage,
		peerID,
		requestID,
		payload,
		nowMs,
		s.controlRetryWindow(),
	); err != nil {
		return fmt.Errorf("enqueue RespondDirectMessage: %w", err)
	}
	return nil
}

func promotePeerAndEnsureDMTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerRow sqlcgen.Peer,
	nowMs int64,
) (*wicketv1.Contact, string, error) {
	keys, err := q.ListPeerKeysByPeerID(ctx, peerRow.ID)
	if err != nil {
		return nil, "", fmt.Errorf("list peer keys: %w", err)
	}
	if len(keys) == 0 {
		return nil, "", connect.NewError(connect.CodeFailedPrecondition, errors.New("peer has no verified signing key"))
	}

	if peerRow.IsContact == 0 {
		if promErr := q.PromotePeerToContact(ctx, sqlcgen.PromotePeerToContactParams{
			UpdatedAt: nowMs,
			ID:        peerRow.ID,
		}); promErr != nil {
			return nil, "", fmt.Errorf("promote peer to contact: %w", promErr)
		}
	}

	conv, err := q.GetDMConversationByPeerID(ctx, peerRow.ID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, "", fmt.Errorf("lookup DM conversation: %w", err)
		}
		conv, err = q.InsertConversation(ctx, sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if err != nil {
			return nil, "", fmt.Errorf("insert DM conversation: %w", err)
		}
		if memErr := q.InsertConversationMember(ctx, sqlcgen.InsertConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         peerRow.ID,
			CreatedAt:      nowMs,
		}); memErr != nil {
			return nil, "", fmt.Errorf("insert DM conversation member: %w", memErr)
		}
	}

	contact := &wicketv1.Contact{
		Id:              peerRow.PublicID,
		DisplayName:     peerRow.DisplayName,
		BaseUrl:         peerRow.BaseUrl,
		KeyId:           keys[len(keys)-1].KeyID,
		ConversationId:  conv.PublicID,
		CreatedAtUnixMs: peerRow.CreatedAt,
	}
	return contact, conv.PublicID, nil
}

func dmRequestRowToProtoTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	row sqlcgen.DmRequest,
	peerRow sqlcgen.Peer,
) (*wicketv1.DMRequest, error) {
	sharedNames, err := q.ListActiveSharedGroupNamesByPeerID(ctx, peerRow.ID)
	if err != nil {
		return nil, fmt.Errorf("list shared group names: %w", err)
	}
	return &wicketv1.DMRequest{
		RequestId:        row.RequestID,
		PeerId:           peerRow.PublicID,
		PeerDisplayName:  peerRow.DisplayName,
		PeerBaseUrl:      peerRow.BaseUrl,
		SharedGroupId:    row.SharedGroupID,
		SharedGroupNames: sharedNames,
		Direction:        row.Direction,
		Status:           row.Status,
		CreatedAtUnixMs:  row.CreatedAt,
		UpdatedAtUnixMs:  row.UpdatedAt,
		ExpiresAtUnixMs:  row.ExpiresAt,
	}, nil
}
