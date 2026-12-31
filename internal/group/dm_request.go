package group

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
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
	DMRequestStatusFailed    = "failed"
)

// CanTransitionDMRequest reports whether a dm_requests row with direction may
// transition from fromStatus to toStatus.
func CanTransitionDMRequest(direction, fromStatus, toStatus string) bool {
	if fromStatus != DMRequestStatusPending {
		return false
	}
	switch direction {
	case dmRequestDirectionOutgoing:
		switch toStatus {
		case DMRequestStatusAccepted, DMRequestStatusDeclined, DMRequestStatusCancelled, DMRequestStatusExpired, DMRequestStatusFailed:
			return true
		}
	case dmRequestDirectionIncoming:
		switch toStatus {
		case DMRequestStatusAccepted, DMRequestStatusDeclined, DMRequestStatusExpired:
			return true
		}
	}
	return false
}

func isDMRequestExpired(expiresAt, nowMs int64) bool {
	return expiresAt > 0 && expiresAt <= nowMs
}

func transitionDMRequestTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	row sqlcgen.DmRequest,
	toStatus string,
	nowMs int64,
) (sqlcgen.DmRequest, error) {
	if !CanTransitionDMRequest(row.Direction, row.Status, toStatus) {
		return sqlcgen.DmRequest{}, connect.Errorf(
			connect.CodeFailedPrecondition,
			"invalid DM request transition %s -> %s for %s request",
			row.Status,
			toStatus,
			row.Direction,
		)
	}
	return q.UpdateDMRequestStatus(ctx, sqlcgen.UpdateDMRequestStatusParams{
		Status:    toStatus,
		UpdatedAt: nowMs,
		RequestID: row.RequestID,
	})
}

func expirePendingDMRequestsTx(ctx context.Context, st *store.Store, q *sqlcgen.Queries, nowMs int64) ([]int64, error) {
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
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, st, q, row, peerRow, nil)
		if protoErr != nil {
			return nil, protoErr
		}
		ev, evErr := events.InsertTx(ctx, st, q, events.DMRequestUpdated(reqProto), nowMs)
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
	req *wicketv1.SendDMRequestRequest,
) (*wicketv1.SendDMRequestResponse, error) {
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	sharedGroupID := strings.TrimSpace(req.GetSharedGroupId())
	if peerPublicID == "" || sharedGroupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "peer_id and shared_group_id are required")
	}

	peerRow, err := s.store.Reader().GetPeerByPublicID(ctx, peerPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "peer not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup peer: %v", err).WithCause(err)
	}
	if peerRow.IsBlocked != 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}

	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}
	prePeer, err := preDecryptPeer(s.store, peerRow)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "%v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	requestID := uuid.NewV7().String()
	reqPayload, marshalErr := proto.Marshal(&wicketv1.RequestDirectMessageRequest{
		RequestId:            requestID,
		SharedGroupId:        sharedGroupID,
		RequesterBaseUrl:     s.publicURL,
		RequesterDisplayName: localDisplayName,
	})
	if marshalErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal RequestDirectMessageRequest: %v", marshalErr).WithCause(marshalErr)
	}
	encReqPayload, encErr := controloutbox.EncryptPayload(s.store, controloutbox.RPCTypeRequestDirectMessage, peerRow.ID, requestID, reqPayload)
	if encErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt RequestDirectMessageRequest: %v", encErr).WithCause(encErr)
	}
	var preIncomingID string
	var preEncAccept controloutbox.EncryptedPayload
	var hasPreAccept bool
	if preIn, preErr := s.store.Reader().GetDMRequestByPeerDirectionStatus(ctx, sqlcgen.GetDMRequestByPeerDirectionStatusParams{
		PeerID:    peerRow.ID,
		Direction: dmRequestDirectionIncoming,
		Status:    DMRequestStatusPending,
	}); preErr == nil {
		enc, aErr := encryptAcceptDirectMessagePayload(s.store, peerRow.ID, preIn.RequestID)
		if aErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "%v", aErr).WithCause(aErr)
		}
		preIncomingID = preIn.RequestID
		preEncAccept = enc
		hasPreAccept = true
	} else if !errors.Is(preErr, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "check incoming pending DM request: %v", preErr).WithCause(preErr)
	}

	var respReq *wicketv1.DMRequest
	var respContact *wicketv1.Contact
	var respConvID string
	var brokerEventIDs []int64
	wakeOutbox := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		expEvIDs, expErr := expirePendingDMRequestsTx(ctx, s.store, q, nowMs)
		if expErr != nil {
			return expErr
		}
		brokerEventIDs = append(brokerEventIDs, expEvIDs...)

		currentPeer, lookupErr := q.GetPeerByID(ctx, peerRow.ID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "peer not found")
			}
			return fmt.Errorf("reload peer: %w", lookupErr)
		}
		if currentPeer.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}

		shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
			PublicID: sharedGroupID,
			PeerID:   currentPeer.ID,
		})
		if sharedErr != nil {
			return fmt.Errorf("check shared group membership: %w", sharedErr)
		}
		if !shared {
			return connect.NewError(connect.CodeFailedPrecondition, "no active shared group with this peer")
		}

		if currentPeer.IsContact == 1 {
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, currentPeer, prePeer, nowMs)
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
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, currentPeer, prePeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := transitionDMRequestTx(ctx, q, incoming, DMRequestStatusAccepted, nowMs)
			if updErr != nil {
				return fmt.Errorf("accept incoming DM request: %w", updErr)
			}
			var enqErr error
			if hasPreAccept && incoming.RequestID == preIncomingID {
				enqErr = s.enqueueEncryptedAcceptDirectMessageTx(ctx, q, currentPeer.ID, incoming.RequestID, preEncAccept, nowMs)
			} else {
				enqErr = s.enqueueAcceptDirectMessageTx(ctx, q, currentPeer.ID, incoming.RequestID, nowMs)
			}
			if enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, currentPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, s.store, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, outgoing, currentPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			respReq = reqProto
			return nil
		case !errors.Is(outErr, sql.ErrNoRows):
			return fmt.Errorf("check outgoing pending DM request: %w", outErr)
		}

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

		if _, enqErr := controloutbox.EnqueueEncryptedTx(
			ctx,
			q,
			controloutbox.RPCTypeRequestDirectMessage,
			currentPeer.ID,
			requestID,
			encReqPayload,
			nowMs,
			s.controlRetryWindow(),
		); enqErr != nil {
			return fmt.Errorf("enqueue RequestDirectMessage: %w", enqErr)
		}

		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, inserted, currentPeer, prePeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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

	return &wicketv1.SendDMRequestResponse{
		Request:        respReq,
		Contact:        respContact,
		ConversationId: respConvID,
	}, nil
}

// ListDMRequests implements ClientService.ListDMRequests.
func (s *Service) ListDMRequests(
	ctx context.Context,
	_ *wicketv1.ListDMRequestsRequest,
) (*wicketv1.ListDMRequestsResponse, error) {
	nowMs := s.now().UnixMilli()
	rows, err := s.store.Reader().ListDMRequests(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list DM requests: %v", err).WithCause(err)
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
			expEventIDs, expErr = expirePendingDMRequestsTx(ctx, s.store, q, nowMs)
			return expErr
		}); txErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "expire DM requests: %v", txErr).WithCause(txErr)
		}
		s.notifyEvents(expEventIDs)
		rows, err = s.store.Reader().ListDMRequests(ctx)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "reload DM requests: %v", err).WithCause(err)
		}
	}

	sharedIDsByPeer := make(map[int64][]string, len(rows))
	out := make([]*wicketv1.DMRequest, 0, len(rows))
	for _, row := range rows {
		groupIDs, ok := sharedIDsByPeer[row.PeerID]
		if !ok {
			groupIDs, err = s.store.Reader().ListActiveSharedGroupIDsByPeerID(ctx, row.PeerID)
			if err != nil {
				return nil, connect.Errorf(connect.CodeInternal, "list shared group IDs: %v", err).WithCause(err)
			}
			sharedIDsByPeer[row.PeerID] = groupIDs
		}
		peerDisplayName, decErr := s.store.DecryptPeerDisplayName(row.PeerBaseUrlBlindIndex, row.PeerDisplayNameCiphertext, row.PeerDisplayNameNonce)
		if decErr != nil {
			if errors.Is(decErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping DM request row",
					"table", "peers",
					"row_id", row.PeerPublicID,
					"atrest_decrypt_error_total", 1,
					"error", decErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt DM request peer display_name: %v", decErr).WithCause(decErr)
		}
		peerBaseURL, decErr := s.store.DecryptPeerBaseURL(row.PeerBaseUrlBlindIndex, row.PeerBaseUrlCiphertext, row.PeerBaseUrlNonce)
		if decErr != nil {
			if errors.Is(decErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping DM request row",
					"table", "peers",
					"row_id", row.PeerPublicID,
					"atrest_decrypt_error_total", 1,
					"error", decErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt DM request peer base_url: %v", decErr).WithCause(decErr)
		}
		out = append(out, &wicketv1.DMRequest{
			RequestId:       row.RequestID,
			PeerId:          row.PeerPublicID,
			PeerDisplayName: peerDisplayName,
			PeerBaseUrl:     peerBaseURL,
			SharedGroupId:   row.SharedGroupID,
			SharedGroupIds:  groupIDs,
			Direction:       row.Direction,
			Status:          row.Status,
			CreatedAtUnixMs: row.CreatedAt,
			UpdatedAtUnixMs: row.UpdatedAt,
			ExpiresAtUnixMs: row.ExpiresAt,
		})
	}

	return &wicketv1.ListDMRequestsResponse{
		Requests: out,
	}, nil
}

// RespondDMRequest implements ClientService.RespondDMRequest.
func (s *Service) RespondDMRequest(
	ctx context.Context,
	req *wicketv1.RespondDMRequestRequest,
) (*wicketv1.RespondDMRequestResponse, error) {
	requestID := strings.TrimSpace(req.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "request_id is required")
	}

	nowMs := s.now().UnixMilli()
	var encAccept controloutbox.EncryptedPayload
	if req.GetAccept() {
		if preDM, preErr := s.store.Reader().GetDMRequestByRequestID(ctx, requestID); preErr == nil {
			var encErr error
			encAccept, encErr = encryptAcceptDirectMessagePayload(s.store, preDM.PeerID, requestID)
			if encErr != nil {
				return nil, connect.Errorf(connect.CodeInternal, "%v", encErr).WithCause(encErr)
			}
		} else if !errors.Is(preErr, sql.ErrNoRows) {
			return nil, connect.Errorf(connect.CodeInternal, "lookup DM request: %v", preErr).WithCause(preErr)
		}
	}
	prePeer := s.preDecryptDMRequestPeer(ctx, requestID)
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
				return connect.NewError(connect.CodeNotFound, "DM request not found")
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionIncoming {
			return connect.NewError(connect.CodeFailedPrecondition, "only incoming DM requests can be responded to")
		}
		if dmRow.Status != DMRequestStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, "DM request is no longer pending")
		}

		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "peer not found")
			}
			return fmt.Errorf("lookup DM request peer: %w", peerErr)
		}

		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusExpired, nowMs)
			if updErr != nil {
				return fmt.Errorf("expire DM request: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, peerRow, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evReq.ID)
			expired = true
			return nil
		}

		if req.GetAccept() {
			if peerRow.IsBlocked != 0 {
				return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
			}
			shared, sharedErr := q.HasActiveSharedGroup(ctx, sqlcgen.HasActiveSharedGroupParams{
				PublicID: dmRow.SharedGroupID,
				PeerID:   peerRow.ID,
			})
			if sharedErr != nil {
				return fmt.Errorf("check shared group membership: %w", sharedErr)
			}
			if !shared {
				return connect.NewError(connect.CodeFailedPrecondition, "no active shared group with this peer")
			}
			contact, convID, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, peerRow, prePeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusAccepted, nowMs)
			if updErr != nil {
				return fmt.Errorf("accept DM request: %w", updErr)
			}
			if enqErr := s.enqueueEncryptedAcceptDirectMessageTx(ctx, q, peerRow.ID, requestID, encAccept, nowMs); enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, peerRow, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, s.store, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
		updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusDeclined, nowMs)
		if updErr != nil {
			return fmt.Errorf("decline DM request: %w", updErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, peerRow, prePeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
		return nil, connect.NewError(connect.CodeFailedPrecondition, "DM request has expired")
	}
	if wakeOutbox {
		s.wakeControlOutbox()
	}

	return &wicketv1.RespondDMRequestResponse{
		Request:        respReq,
		Contact:        respContact,
		ConversationId: respConvID,
	}, nil
}

// CancelDMRequest cancels a pending outgoing DM request locally.
func (s *Service) CancelDMRequest(
	ctx context.Context,
	req *wicketv1.CancelDMRequestRequest,
) (*wicketv1.CancelDMRequestResponse, error) {
	requestID := strings.TrimSpace(req.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "request_id is required")
	}

	nowMs := s.now().UnixMilli()
	prePeer := s.preDecryptDMRequestPeer(ctx, requestID)
	var respReq *wicketv1.DMRequest
	var brokerEventIDs []int64
	expired := false

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "DM request not found")
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionOutgoing {
			return connect.NewError(connect.CodeFailedPrecondition, "only outgoing DM requests can be cancelled")
		}
		if dmRow.Status != DMRequestStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, "DM request is no longer pending")
		}

		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "peer not found")
			}
			return fmt.Errorf("lookup DM request peer: %w", peerErr)
		}

		nextStatus := DMRequestStatusCancelled
		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			nextStatus = DMRequestStatusExpired
			expired = true
		}

		updated, updErr := transitionDMRequestTx(ctx, q, dmRow, nextStatus, nowMs)
		if updErr != nil {
			return fmt.Errorf("update DM request status: %w", updErr)
		}
		if delErr := q.DeleteControlOutboxByRPCTypeAndDedupeKey(ctx, sqlcgen.DeleteControlOutboxByRPCTypeAndDedupeKeyParams{
			RpcType:   controloutbox.RPCTypeRequestDirectMessage,
			DedupeKey: requestID,
		}); delErr != nil {
			return fmt.Errorf("delete queued DM request outbox row: %w", delErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, peerRow, prePeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
		return nil, connect.NewError(connect.CodeFailedPrecondition, "DM request has expired")
	}

	return &wicketv1.CancelDMRequestResponse{
		Request: respReq,
	}, nil
}

// RequestDirectMessage implements PeerService.RequestDirectMessage.
func (s *Service) RequestDirectMessage(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	var dmReq wicketv1.RequestDirectMessageRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peertransport.VerifyOptions{AllowPendingPromotion: true},
		&dmReq,
	)
	if err != nil {
		return nil, err
	}

	requestID := strings.TrimSpace(dmReq.GetRequestId())
	sharedGroupID := strings.TrimSpace(dmReq.GetSharedGroupId())
	if requestID == "" || sharedGroupID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "request_id and shared_group_id are required")
	}
	requesterDisplayName, nameErr := nameutil.Validate(dmReq.GetRequesterDisplayName(), "requester_display_name")
	if nameErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, nameErr.Error()).WithCause(nameErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var reqNameCT, reqNameNonce []byte
	var sp sqlcgen.Peer
	var hasSP bool
	if spRow, spErr := s.store.Reader().GetPeerByID(ctx, sender.PeerID); spErr == nil {
		sp = spRow
		hasSP = true
	}
	if requesterDisplayName != "" && hasSP {
		var encErr error
		reqNameCT, reqNameNonce, encErr = s.store.EncryptPeerDisplayName(sp.BaseUrlBlindIndex, requesterDisplayName)
		if encErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "encrypt group peer self-asserted display name: %v", encErr).WithCause(encErr)
		}
	}
	encAccept, encErr := encryptAcceptDirectMessagePayload(s.store, sender.PeerID, requestID)
	if encErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "%v", encErr).WithCause(encErr)
	}
	var prePeer *preDecryptedPeer
	if hasSP {
		if dn, decErr := s.store.DecryptPeerDisplayName(sp.BaseUrlBlindIndex, sp.DisplayNameCiphertext, sp.DisplayNameNonce); decErr == nil {
			prePeer = &preDecryptedPeer{
				peerID:      sp.ID,
				nameCT:      sp.DisplayNameCiphertext,
				nameNonce:   sp.DisplayNameNonce,
				urlCT:       sp.BaseUrlCiphertext,
				urlNonce:    sp.BaseUrlNonce,
				displayName: dn,
				baseURL:     sender.BaseURL,
			}
		}
	}
	receivedAtMs := nowMs
	var brokerEventIDs []int64
	wakeOutbox := false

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

		expEvIDs, expErr := expirePendingDMRequestsTx(ctx, s.store, q, nowMs)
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
			return connect.NewError(connect.CodePermissionDenied, "sender does not share an active group")
		}

		// Never overwrite the local display_name of an existing 1-on-1 contact.
		if senderPeer.IsContact == 0 && len(reqNameCT) > 0 {
			if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
				DisplayNameCiphertext: reqNameCT,
				DisplayNameNonce:      reqNameNonce,
				UpdatedAt:             nowMs,
				ID:                    senderPeer.ID,
			}); updErr != nil {
				return fmt.Errorf("update group peer self-asserted display name: %w", updErr)
			}
			senderPeer.DisplayNameCiphertext = reqNameCT
			senderPeer.DisplayNameNonce = reqNameNonce
			senderPeer.DisplayNameSelfAsserted = 1
			if prePeer != nil && prePeer.peerID == senderPeer.ID {
				prePeer.nameCT = reqNameCT
				prePeer.nameNonce = reqNameNonce
				prePeer.displayName = requesterDisplayName
			}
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
			contact, _, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, senderPeer, prePeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := transitionDMRequestTx(ctx, q, outgoing, DMRequestStatusAccepted, nowMs)
			if updErr != nil {
				return fmt.Errorf("accept mutual DM request: %w", updErr)
			}
			if enqErr := s.enqueueEncryptedAcceptDirectMessageTx(ctx, q, senderPeer.ID, requestID, encAccept, nowMs); enqErr != nil {
				return enqErr
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, senderPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, s.store, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
			if _, _, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, senderPeer, prePeer, nowMs); dmErr != nil {
				return dmErr
			}
			if enqErr := s.enqueueEncryptedAcceptDirectMessageTx(ctx, q, senderPeer.ID, requestID, encAccept, nowMs); enqErr != nil {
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
				return connect.NewError(connect.CodePermissionDenied, "request_id conflicts with an existing request")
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
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, senderPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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

		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, inserted, senderPeer, prePeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestReceived(reqProto), nowMs)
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
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceRequestDirectMessageProcedure, localKey, sender.BaseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return signedResp, nil
}

// RespondDirectMessage implements PeerService.RespondDirectMessage.
func (s *Service) RespondDirectMessage(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	var respReq wicketv1.RespondDirectMessageRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peertransport.VerifyOptions{AllowPendingPromotion: true},
		&respReq,
	)
	if err != nil {
		return nil, err
	}

	requestID := strings.TrimSpace(respReq.GetRequestId())
	if requestID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "request_id is required")
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var prePeer *preDecryptedPeer
	if sp, spErr := s.store.Reader().GetPeerByID(ctx, sender.PeerID); spErr == nil {
		if dn, decErr := s.store.DecryptPeerDisplayName(sp.BaseUrlBlindIndex, sp.DisplayNameCiphertext, sp.DisplayNameNonce); decErr == nil {
			prePeer = &preDecryptedPeer{
				peerID:      sp.ID,
				nameCT:      sp.DisplayNameCiphertext,
				nameNonce:   sp.DisplayNameNonce,
				urlCT:       sp.BaseUrlCiphertext,
				urlNonce:    sp.BaseUrlNonce,
				displayName: dn,
				baseURL:     sender.BaseURL,
			}
		}
	}
	var brokerEventIDs []int64
	expired := false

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

		senderPeer, peerErr := q.GetPeerByID(ctx, activeKey.PeerID)
		if peerErr != nil {
			return fmt.Errorf("load sender peer: %w", peerErr)
		}

		dmRow, lookupErr := q.GetDMRequestByRequestID(ctx, requestID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "DM request not found")
			}
			return fmt.Errorf("lookup DM request: %w", lookupErr)
		}
		if dmRow.Direction != dmRequestDirectionOutgoing || dmRow.PeerID != senderPeer.ID {
			return connect.NewError(connect.CodePermissionDenied, "DM request does not belong to sender")
		}
		if dmRow.Status == DMRequestStatusExpired || dmRow.Status == DMRequestStatusCancelled || dmRow.Status == DMRequestStatusFailed {
			return connect.Errorf(connect.CodeFailedPrecondition, "DM request is %s", dmRow.Status)
		}
		if dmRow.Status != DMRequestStatusPending {
			return nil
		}
		if isDMRequestExpired(dmRow.ExpiresAt, nowMs) {
			updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusExpired, nowMs)
			if updErr != nil {
				return fmt.Errorf("expire outgoing DM request: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, senderPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
				return connect.NewError(connect.CodeFailedPrecondition, "no active shared group with this peer")
			}
			contact, _, dmErr := promotePeerAndEnsureDMTx(ctx, s.store, q, senderPeer, prePeer, nowMs)
			if dmErr != nil {
				return dmErr
			}
			updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusAccepted, nowMs)
			if updErr != nil {
				return fmt.Errorf("mark outgoing DM request accepted: %w", updErr)
			}
			reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, senderPeer, prePeer)
			if protoErr != nil {
				return protoErr
			}
			evContact, evErr := events.InsertTx(ctx, s.store, q, events.ContactAdded(contact), nowMs)
			if evErr != nil {
				return evErr
			}
			evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
			if evErr != nil {
				return evErr
			}
			brokerEventIDs = append(brokerEventIDs, evContact.ID, evReq.ID)
			return nil
		}

		updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusDeclined, nowMs)
		if updErr != nil {
			return fmt.Errorf("mark outgoing DM request declined: %w", updErr)
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, senderPeer, prePeer)
		if protoErr != nil {
			return protoErr
		}
		evReq, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
		return nil, connect.NewError(connect.CodeFailedPrecondition, "DM request has expired")
	}

	respMsg := &wicketv1.RespondDirectMessageResponse{
		RequestId:        requestID,
		ReceivedAtUnixMs: nowMs,
	}
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceRespondDirectMessageProcedure, localKey, sender.BaseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return signedResp, nil
}

func (s *Service) deliverRequestDirectMessageTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var dmReq wicketv1.RequestDirectMessageRequest
	if err := unmarshalDiscardUnknown(dc.Payload, &dmReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal RequestDirectMessageRequest: %w", err))
	}

	var dmResp wicketv1.RequestDirectMessageResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		&dmReq,
		&dmResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.RequestDirectMessage(ctx, env)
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
	prePeer := s.preDecryptDMRequestPeer(ctx, requestID)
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
		if !CanTransitionDMRequest(dmRow.Direction, dmRow.Status, DMRequestStatusFailed) {
			return nil
		}
		peerRow, peerErr := q.GetPeerByID(ctx, dmRow.PeerID)
		if peerErr != nil {
			if errors.Is(peerErr, sql.ErrNoRows) {
				return nil
			}
			return peerErr
		}
		updated, updErr := transitionDMRequestTx(ctx, q, dmRow, DMRequestStatusFailed, nowMs)
		if updErr != nil {
			return updErr
		}
		reqProto, protoErr := dmRequestRowToProtoTx(ctx, s.store, q, updated, peerRow, prePeer)
		if protoErr != nil {
			return protoErr
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.DMRequestUpdated(reqProto), nowMs)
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
	if err := unmarshalDiscardUnknown(dc.Payload, &respReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal RespondDirectMessageRequest: %w", err))
	}

	var respResp wicketv1.RespondDirectMessageResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		&respReq,
		&respResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.RespondDirectMessage(ctx, env)
		},
	); err != nil {
		return err
	}

	if respResp.GetRequestId() != respReq.GetRequestId() {
		return controloutbox.Permanent(errors.New("peer acknowledged unexpected request_id"))
	}
	return nil
}

type preDecryptedPeer struct {
	peerID      int64
	nameCT      []byte
	nameNonce   []byte
	urlCT       []byte
	urlNonce    []byte
	displayName string
	baseURL     string
}

func preDecryptPeer(st *store.Store, peerRow sqlcgen.Peer) (*preDecryptedPeer, error) {
	displayName, err := st.DecryptPeerDisplayName(peerRow.BaseUrlBlindIndex, peerRow.DisplayNameCiphertext, peerRow.DisplayNameNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt peer display_name: %w", err)
	}
	baseURL, err := st.DecryptPeerBaseURL(peerRow.BaseUrlBlindIndex, peerRow.BaseUrlCiphertext, peerRow.BaseUrlNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt peer base_url: %w", err)
	}
	return &preDecryptedPeer{
		peerID:      peerRow.ID,
		nameCT:      peerRow.DisplayNameCiphertext,
		nameNonce:   peerRow.DisplayNameNonce,
		urlCT:       peerRow.BaseUrlCiphertext,
		urlNonce:    peerRow.BaseUrlNonce,
		displayName: displayName,
		baseURL:     baseURL,
	}, nil
}

func (s *Service) preDecryptDMRequestPeer(ctx context.Context, requestID string) *preDecryptedPeer {
	dmRow, err := s.store.Reader().GetDMRequestByRequestID(ctx, requestID)
	if err != nil {
		return nil
	}
	peerRow, err := s.store.Reader().GetPeerByID(ctx, dmRow.PeerID)
	if err != nil {
		return nil
	}
	pre, err := preDecryptPeer(s.store, peerRow)
	if err != nil {
		return nil
	}
	return pre
}

func resolvePeerFields(st *store.Store, peerRow sqlcgen.Peer, pre *preDecryptedPeer) (displayName, baseURL string, err error) {
	if pre != nil && pre.peerID == peerRow.ID &&
		bytes.Equal(pre.nameCT, peerRow.DisplayNameCiphertext) &&
		bytes.Equal(pre.nameNonce, peerRow.DisplayNameNonce) &&
		bytes.Equal(pre.urlCT, peerRow.BaseUrlCiphertext) &&
		bytes.Equal(pre.urlNonce, peerRow.BaseUrlNonce) {
		return pre.displayName, pre.baseURL, nil
	}
	displayName, err = st.DecryptPeerDisplayName(peerRow.BaseUrlBlindIndex, peerRow.DisplayNameCiphertext, peerRow.DisplayNameNonce)
	if err != nil {
		return "", "", fmt.Errorf("decrypt peer display_name: %w", err)
	}
	baseURL, err = st.DecryptPeerBaseURL(peerRow.BaseUrlBlindIndex, peerRow.BaseUrlCiphertext, peerRow.BaseUrlNonce)
	if err != nil {
		return "", "", fmt.Errorf("decrypt peer base_url: %w", err)
	}
	return displayName, baseURL, nil
}

func encryptAcceptDirectMessagePayload(st *store.Store, peerID int64, requestID string) (controloutbox.EncryptedPayload, error) {
	payload, err := proto.Marshal(&wicketv1.RespondDirectMessageRequest{
		RequestId: requestID,
		Accepted:  true,
	})
	if err != nil {
		return controloutbox.EncryptedPayload{}, fmt.Errorf("marshal RespondDirectMessageRequest: %w", err)
	}
	return controloutbox.EncryptPayload(st, controloutbox.RPCTypeRespondDirectMessage, peerID, requestID, payload)
}

func (s *Service) enqueueEncryptedAcceptDirectMessageTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	requestID string,
	enc controloutbox.EncryptedPayload,
	nowMs int64,
) error {
	if _, err := controloutbox.EnqueueEncryptedTx(
		ctx,
		q,
		controloutbox.RPCTypeRespondDirectMessage,
		peerID,
		requestID,
		enc,
		nowMs,
		s.controlRetryWindow(),
	); err != nil {
		return fmt.Errorf("enqueue RespondDirectMessage: %w", err)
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
	enc, err := encryptAcceptDirectMessagePayload(s.store, peerID, requestID)
	if err != nil {
		return err
	}
	return s.enqueueEncryptedAcceptDirectMessageTx(ctx, q, peerID, requestID, enc, nowMs)
}

func promotePeerAndEnsureDMTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	peerRow sqlcgen.Peer,
	pre *preDecryptedPeer,
	nowMs int64,
) (*wicketv1.Contact, string, error) {
	activeKey, err := peertransport.ResolveActivePeerKey(ctx, q, peerRow.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", connect.NewError(connect.CodeFailedPrecondition, "peer has no verified signing key")
		}
		return nil, "", fmt.Errorf("resolve active peer key: %w", err)
	}

	if peerRow.IsBlocked != 0 {
		return nil, "", connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}

	if peerRow.IsContact == 0 {
		rows, promErr := q.PromotePeerToContact(ctx, sqlcgen.PromotePeerToContactParams{
			UpdatedAt: nowMs,
			ID:        peerRow.ID,
		})
		if promErr != nil {
			return nil, "", fmt.Errorf("promote peer to contact: %w", promErr)
		}
		if rows == 0 {
			return nil, "", connect.NewError(connect.CodePermissionDenied, "peer is blocked")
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

	displayName, baseURL, decErr := resolvePeerFields(st, peerRow, pre)
	if decErr != nil {
		return nil, "", decErr
	}

	serverKeys, skErr := peertransport.LoadValidPeerServerKeys(ctx, q, peerRow.ID, nowMs)
	if skErr != nil {
		return nil, "", fmt.Errorf("load peer keys: %w", skErr)
	}
	contact := &wicketv1.Contact{
		Id:              peerRow.PublicID,
		DisplayName:     displayName,
		BaseUrl:         baseURL,
		KeyId:           activeKey.KeyID,
		ConversationId:  conv.PublicID,
		CreatedAtUnixMs: peerRow.CreatedAt,
		PublicKey:       activeKey.PublicKey,
		SuiteId:         activeKey.SuiteID,
		ServerKeys:      serverKeys,
	}
	return contact, conv.PublicID, nil
}

func dmRequestRowToProtoTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	row sqlcgen.DmRequest,
	peerRow sqlcgen.Peer,
	pre *preDecryptedPeer,
) (*wicketv1.DMRequest, error) {
	sharedIDs, err := q.ListActiveSharedGroupIDsByPeerID(ctx, peerRow.ID)
	if err != nil {
		return nil, fmt.Errorf("list shared group IDs: %w", err)
	}
	displayName, baseURL, decErr := resolvePeerFields(st, peerRow, pre)
	if decErr != nil {
		return nil, decErr
	}
	return &wicketv1.DMRequest{
		RequestId:       row.RequestID,
		PeerId:          peerRow.PublicID,
		PeerDisplayName: displayName,
		PeerBaseUrl:     baseURL,
		SharedGroupId:   row.SharedGroupID,
		SharedGroupIds:  sharedIDs,
		Direction:       row.Direction,
		Status:          row.Status,
		CreatedAtUnixMs: row.CreatedAt,
		UpdatedAtUnixMs: row.UpdatedAt,
		ExpiresAtUnixMs: row.ExpiresAt,
	}, nil
}
