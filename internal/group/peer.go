package group

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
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
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	serverKeyFetchTimeout     = 5 * time.Second
	maxFutureSkewMs           = int64(5 * time.Minute / time.Millisecond)
	maxEventAgePastEnvelopeMs = int64(7 * 24 * time.Hour / time.Millisecond)
)

// DeliverGroupInvite implements PeerService.DeliverGroupInvite.
func (s *Service) DeliverGroupInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("group invite is for another server"))
	}

	// Resolve sender's verified key BEFORE parsing payload.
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

	var inviteReq wicketv1.DeliverGroupInviteRequest
	if verifyErr := s.coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		peerKey.PublicKey,
		&inviteReq,
	); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group invite payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group invite signature"))
	}
	if peerKey.IsBlocked != 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}
	if peerKey.IsContact == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only 1-on-1 contacts can send group invites"))
	}

	proof := inviteReq.GetProof()
	snap := inviteReq.GetSnapshot()
	if proof == nil || snap == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("proof and snapshot are required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	if proof.GetInviterKeyId() != env.GetKeyId() || snap.GetSignerKeyId() != env.GetKeyId() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("invite proof and snapshot must be signed by sender"))
	}
	if proof.GetGroupId() == "" || proof.GetGroupId() != snap.GetGroupId() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("proof and snapshot group_id mismatch"))
	}
	if _, parseErr := uuid.Parse(proof.GetGroupId()); parseErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("group_id must be a valid UUID"))
	}
	if _, parseErr := uuid.Parse(proof.GetInviteId()); parseErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite_id must be a valid UUID"))
	}
	if proof.GetInviteeKeyId() != localKey.KeyID {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("group invite is for a different invitee key"))
	}
	if normInviteeURL, normErr := peerclient.NormalizeBaseURL(proof.GetInviteeBaseUrl()); normErr != nil || !s.isOwnAudience(normInviteeURL) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("group invite is for another server"))
	}
	if proof.GetIssuedAtUnixMs() <= 0 || proof.GetIssuedAtUnixMs() >= proof.GetExpiresAtUnixMs() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite proof issued_at_unix_ms must be positive and before expires_at_unix_ms"))
	}
	if proof.GetIssuedAtUnixMs() > nowMs+maxFutureSkewMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("invite proof issued_at_unix_ms is too far in the future"))
	}
	if proof.GetExpiresAtUnixMs() <= nowMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite has expired"))
	}
	if snap.GetSnapshotAtUnixMs() > nowMs+maxFutureSkewMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("group snapshot timestamp is too far in the future"))
	}
	groupName, nameErr := validateGroupName(snap.GetGroupName())
	if nameErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid group name in snapshot: %w", nameErr))
	}
	if len(snap.GetRoster()) == 0 || len(snap.GetRoster()) > MaxGroupMembers {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group roster exceeds %d-member limit", MaxGroupMembers))
	}
	alreadyInRoster := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == localKey.KeyID
	})
	if !alreadyInRoster && len(snap.GetRoster()) >= MaxGroupMembers {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group has reached the %d-member limit", MaxGroupMembers))
	}
	inviterIsAdmin := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == proof.GetInviterKeyId() && isAdminOrOwner(m.GetRole())
	})
	if !inviterIsAdmin {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("inviter is not an owner or admin in group snapshot"))
	}

	if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, proof, peerKey.PublicKey); verifyErr != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid invite proof signature: %w", verifyErr))
	}
	if verifyErr := peercrypto.VerifyGroupSnapshot(s.registry, snap, peerKey.PublicKey); verifyErr != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid group snapshot signature: %w", verifyErr))
	}

	proofBytes, err := proto.Marshal(proof)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal invite proof: %w", err))
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal group snapshot: %w", err))
	}

	receivedAtMs := nowMs
	var brokerEventIDs []int64
	inserted := false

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
		if activeKey.IsContact == 0 {
			return connect.NewError(connect.CodePermissionDenied, errors.New("sender is not a verified 1-on-1 contact"))
		}

		existingInv, lookupErr := q.GetGroupInviteByInviteID(ctx, proof.GetInviteId())
		if lookupErr == nil {
			if existingInv.Direction != inviteDirectionIncoming ||
				existingInv.InviterKeyID != activeKey.KeyID ||
				existingInv.GroupID != proof.GetGroupId() {
				return connect.NewError(connect.CodePermissionDenied, errors.New("invite_id conflicts with an existing invite"))
			}
			if existingInv.Status == InviteStatusRevoked {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite has been revoked"))
			}
			receivedAtMs = existingInv.CreatedAt
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate group invite: %w", lookupErr)
		}

		consumed, consErr := q.IsGroupInviteConsumed(ctx, sqlcgen.IsGroupInviteConsumedParams{
			GroupID:  proof.GetGroupId(),
			InviteID: proof.GetInviteId(),
		})
		if consErr != nil {
			return fmt.Errorf("check consumed group invite: %w", consErr)
		}
		if consumed {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite has been revoked or already used"))
		}

		if pruneErr := q.DeleteExpiredOrDeclinedIncomingGroupInvites(ctx, nowMs); pruneErr != nil {
			return fmt.Errorf("prune expired or declined incoming invites: %w", pruneErr)
		}
		existingPending, pendErr := q.ListPendingIncomingGroupInvitesByGroupAndInvitee(ctx, sqlcgen.ListPendingIncomingGroupInvitesByGroupAndInviteeParams{
			GroupID:      proof.GetGroupId(),
			InviteeKeyID: localKey.KeyID,
		})
		if pendErr != nil {
			return fmt.Errorf("list pending incoming group invites: %w", pendErr)
		}
		if existingConv, convErr := q.GetConversationByPublicID(ctx, proof.GetGroupId()); convErr == nil {
			if existingConv.Kind == "group" && !existingConv.LeftAt.Valid {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("already a member of this group"))
			}
		} else if !errors.Is(convErr, sql.ErrNoRows) {
			return fmt.Errorf("check existing group conversation: %w", convErr)
		}
		pendingCount, countErr := q.CountPendingIncomingGroupInvitesByInviter(ctx, sqlcgen.CountPendingIncomingGroupInvitesByInviterParams{
			InviterKeyID: activeKey.KeyID,
			ExpiresAt:    nowMs,
		})
		if countErr != nil {
			return fmt.Errorf("count pending incoming invites: %w", countErr)
		}
		var sameInviterSuperseded int64
		for _, prev := range existingPending {
			if prev.InviterKeyID == activeKey.KeyID && prev.ExpiresAt > nowMs {
				sameInviterSuperseded++
			}
		}
		if pendingCount-sameInviterSuperseded >= MaxPendingGroupInvitesPerInviter {
			return connect.NewError(connect.CodeResourceExhausted, errors.New("too many pending group invites from this inviter"))
		}
		for _, prev := range existingPending {
			superseded, updErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
				Status:    InviteStatusExpired,
				UpdatedAt: nowMs,
				InviteID:  prev.InviteID,
			})
			if updErr != nil {
				return fmt.Errorf("supersede pending incoming group invite: %w", updErr)
			}
			supEv, supEvErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(superseded, nowMs)), nowMs)
			if supEvErr != nil {
				return supEvErr
			}
			brokerEventIDs = append(brokerEventIDs, supEv.ID)
		}

		inviterDisplayName := cmp.Or(nameutil.SanitizeTruncate(activeKey.DisplayName), nameutil.SanitizeTruncate(inviteReq.GetInviterDisplayName()))
		invRow, insErr := q.InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
			InviteID:           proof.GetInviteId(),
			GroupID:            proof.GetGroupId(),
			GroupName:          groupName,
			Direction:          inviteDirectionIncoming,
			InviterBaseUrl:     activeKey.BaseUrl,
			InviterDisplayName: inviterDisplayName,
			InviterKeyID:       activeKey.KeyID,
			InviteeBaseUrl:     s.publicURL,
			InviteeDisplayName: localDisplayName,
			InviteeKeyID:       localKey.KeyID,
			Proof:              proofBytes,
			Snapshot:           snapBytes,
			Status:             InviteStatusPending,
			ExpiresAt:          proof.GetExpiresAtUnixMs(),
			CreatedAt:          nowMs,
			UpdatedAt:          nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert incoming group invite: %w", insErr)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupInviteReceived(groupInviteRowToProto(invRow, nowMs)), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, ev.ID)
		inserted = true
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	if inserted {
		s.notifyEvents(brokerEventIDs)
	}

	respMsg := &wicketv1.DeliverGroupInviteResponse{
		InviteId:         proof.GetInviteId(),
		ReceivedAtUnixMs: receivedAtMs,
	}
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceDeliverGroupInviteProcedure, localKey, peerKey.BaseUrl, respMsg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(signedResp), nil
}

type bootstrappedJoiner struct {
	baseURL     string
	displayName string
	suiteID     string
	keyID       string
	pubKey      []byte
}

// DeliverGroupEvent implements PeerService.DeliverGroupEvent.
func (s *Service) DeliverGroupEvent(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing sender envelope authentication"))
	}
	if !s.isOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("group event is for another server"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventReq wicketv1.DeliverGroupEventRequest
	var senderBaseURL string
	var senderSuiteID string
	var senderPubKey []byte
	var senderBlocked bool
	var bootstrapped *bootstrappedJoiner

	peerKey, err := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	switch {
	case err == nil:
		if peerKey.SuiteID != env.GetSuiteId() {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
		}
		if verifyErr := s.coder.VerifyAndUnmarshal(
			env,
			wicketv1connect.PeerServiceDeliverGroupEventProcedure,
			peercrypto.DirectionRequest,
			peerKey.PublicKey,
			&eventReq,
		); verifyErr != nil {
			if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group event payload"))
			}
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group event signature"))
		}
		senderBaseURL = peerKey.BaseUrl
		senderSuiteID = peerKey.SuiteID
		senderPubKey = peerKey.PublicKey
		senderBlocked = peerKey.IsBlocked != 0

	case errors.Is(err, sql.ErrNoRows):
		// Check if sender is a pending group peer awaiting key verification.
		_, pendErr := s.store.Reader().GetGroupPendingPeerByKeyID(ctx, env.GetKeyId())
		switch {
		case pendErr == nil:
			promotedPeer, promotedKey, promErr := s.promotePendingPeerOnDemand(ctx, env.GetKeyId())
			if promErr != nil {
				return nil, promErr
			}
			if promotedKey.SuiteID != env.GetSuiteId() {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
			}
			if verifyErr := s.coder.VerifyAndUnmarshal(
				env,
				wicketv1connect.PeerServiceDeliverGroupEventProcedure,
				peercrypto.DirectionRequest,
				promotedKey.PublicKey,
				&eventReq,
			); verifyErr != nil {
				if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
					return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group event payload"))
				}
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group event signature"))
			}
			senderBaseURL = promotedPeer.BaseUrl
			senderSuiteID = promotedKey.SuiteID
			senderPubKey = promotedKey.PublicKey
			senderBlocked = promotedPeer.IsBlocked != 0
		case !errors.Is(pendErr, sql.ErrNoRows):
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup pending peer: %w", pendErr))
		default:
			// Re-check peer_keys once in case a concurrent promotion completed
			// between the two reader queries.
			recheckKey, recheckErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
			switch {
			case recheckErr == nil:
				if recheckKey.SuiteID != env.GetSuiteId() {
					return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sender key suite mismatch"))
				}
				if verifyErr := s.coder.VerifyAndUnmarshal(
					env,
					wicketv1connect.PeerServiceDeliverGroupEventProcedure,
					peercrypto.DirectionRequest,
					recheckKey.PublicKey,
					&eventReq,
				); verifyErr != nil {
					if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
						return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group event payload"))
					}
					return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group event signature"))
				}
				senderBaseURL = recheckKey.BaseUrl
				senderSuiteID = recheckKey.SuiteID
				senderPubKey = recheckKey.PublicKey
				senderBlocked = recheckKey.IsBlocked != 0
			case errors.Is(recheckErr, sql.ErrNoRows):
				// Unknown key_id: only MEMBER_JOINED can bootstrap trust via invite_proof + GetServerKey.
				var bootErr error
				bootstrapped, bootErr = s.bootstrapUnknownJoiner(ctx, env, localKey, nowMs, &eventReq)
				if bootErr != nil {
					return nil, bootErr
				}
				senderBaseURL = bootstrapped.baseURL
				senderSuiteID = bootstrapped.suiteID
				senderPubKey = bootstrapped.pubKey
			default:
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("recheck sender key: %w", recheckErr))
			}
		}

	default:
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup sender key: %w", err))
	}

	if senderBlocked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	if env.GetKeyId() != eventReq.GetActorKeyId() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("envelope key_id must match actor_key_id"))
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(env.GetKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}
	if s.groupEventLimiter != nil && !s.groupEventLimiter.Allow(eventReq.GetGroupId()+"\x00"+eventReq.GetActorKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many group events from this member; wait a minute and try again"))
	}
	if valErr := validateDeliverGroupEventRequest(&eventReq); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr)
	}
	if verifyErr := peercrypto.VerifyGroupEvent(s.registry, senderSuiteID, &eventReq, senderPubKey); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidGroupEvent) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid group event: %w", verifyErr))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid group event signature: %w", verifyErr))
	}

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, eventReq.GetGroupId())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("group conversation not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup group conversation: %w", err))
	}
	if conv.Kind != "group" {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("group conversation not found"))
	}
	if conv.LeftAt.Valid {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this server is no longer a member of the group"))
	}

	// Check idempotency early so duplicate deliveries skip freshness/monotonicity/consumed checks.
	existingDup, dupErr := s.store.Reader().GetGroupEventByEventID(ctx, eventReq.GetEventId())
	alreadyExists := dupErr == nil
	if dupErr != nil && !errors.Is(dupErr, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("check duplicate group event: %w", dupErr))
	}
	if alreadyExists && existingDup.GroupID != conv.PublicID {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("event_id belongs to a different group"))
	}
	if !alreadyExists && baseSnapshotIncludesEvent(conv.BaseSnapshot, eventReq.GetEventId()) {
		alreadyExists = true
	}

	if !alreadyExists {
		if tsErr := validateEventTimestamp(eventReq.GetTimestampUnixMs(), env.GetTimestampUnix(), nowMs, conv.BaseSnapshot); tsErr != nil {
			return nil, tsErr
		}
	}

	// For non-duplicate MEMBER_JOINED from an already-known peer (Case A/B), validate invite_proof now.
	if !alreadyExists && eventReq.GetEventType() == EventMemberJoined && bootstrapped == nil {
		if proofErr := s.verifyMemberJoinedProof(ctx, conv, localKey, &eventReq, nowMs); proofErr != nil {
			return nil, proofErr
		}
	}

	var respSnap *wicketv1.GroupSnapshot
	var brokerEventIDs []int64
	wakeOutbox := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if bootstrapped == nil {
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
		}

		currentConv, convErr := q.GetConversationByID(ctx, conv.ID)
		if convErr != nil {
			return fmt.Errorf("reload group conversation: %w", convErr)
		}
		if currentConv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("this server is no longer a member of the group"))
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, currentConv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}

		if existingEv, existsErr := q.GetGroupEventByEventID(ctx, eventReq.GetEventId()); existsErr == nil {
			if existingEv.GroupID != currentConv.PublicID {
				return connect.NewError(connect.CodePermissionDenied, errors.New("event_id belongs to a different group"))
			}
			if isAdminOrOwner(currentConv.OwnRole) && isActiveGroupMember(members, env.GetKeyId()) {
				snap, snapErr := s.buildSignedSnapshotTx(ctx, q, currentConv, localKey, localDisplayName, nowMs)
				if snapErr != nil {
					return snapErr
				}
				respSnap = snap
			}
			return nil
		} else if !errors.Is(existsErr, sql.ErrNoRows) {
			return fmt.Errorf("check group event in tx: %w", existsErr)
		}
		if baseSnapshotIncludesEvent(currentConv.BaseSnapshot, eventReq.GetEventId()) {
			if isAdminOrOwner(currentConv.OwnRole) && isActiveGroupMember(members, env.GetKeyId()) {
				snap, snapErr := s.buildSignedSnapshotTx(ctx, q, currentConv, localKey, localDisplayName, nowMs)
				if snapErr != nil {
					return snapErr
				}
				respSnap = snap
			}
			return nil
		}

		if tsErr := validateEventTimestamp(eventReq.GetTimestampUnixMs(), env.GetTimestampUnix(), nowMs, currentConv.BaseSnapshot); tsErr != nil {
			return tsErr
		}
		lastActorTs, lastTsErr := q.GetLatestGroupEventTimestampByActor(ctx, sqlcgen.GetLatestGroupEventTimestampByActorParams{
			GroupID:    currentConv.PublicID,
			ActorKeyID: eventReq.GetActorKeyId(),
		})
		if lastTsErr != nil {
			return fmt.Errorf("lookup latest actor event timestamp: %w", lastTsErr)
		}
		if lastActorTs > 0 && eventReq.GetTimestampUnixMs() <= lastActorTs {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("group event timestamp must be strictly greater than actor's previous event"))
		}

		foldedBefore, foldBeforeErr := foldConversationTx(ctx, q, currentConv, localKey.KeyID, nowMs)
		if foldBeforeErr != nil {
			return foldBeforeErr
		}
		if authErr := authorizeEvent(foldedBefore, &eventReq); authErr != nil {
			return connect.NewError(connect.CodePermissionDenied, authErr)
		}

		switch eventReq.GetEventType() {
		case EventMemberJoined:
			proof := eventReq.GetInviteProof()
			consumed, consErr := q.IsGroupInviteConsumed(ctx, sqlcgen.IsGroupInviteConsumedParams{
				GroupID:  currentConv.PublicID,
				InviteID: proof.GetInviteId(),
			})
			if consErr != nil {
				return fmt.Errorf("check consumed invite: %w", consErr)
			}
			if consumed {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite_id has already been used"))
			}

			_, alreadyMember := foldedBefore.Roster[eventReq.GetActorKeyId()]
			if !alreadyMember && len(foldedBefore.Roster) >= MaxGroupMembers {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group has reached the %d-member limit", MaxGroupMembers))
			}

			if bootstrapped != nil {
				if bootPersistErr := persistBootstrappedPeerTx(ctx, q, currentConv.ID, bootstrapped, nowMs); bootPersistErr != nil {
					return bootPersistErr
				}
			} else if selfName := nameutil.Sanitize(eventReq.GetTargetDisplayName()); selfName != "" {
				activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
				if keyErr == nil && activeKey.IsContact == 0 {
					if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
						DisplayName: selfName,
						UpdatedAt:   nowMs,
						ID:          activeKey.PeerID,
					}); updErr != nil {
						return fmt.Errorf("update self-asserted display name: %w", updErr)
					}
				} else if keyErr != nil && !errors.Is(keyErr, sql.ErrNoRows) {
					return fmt.Errorf("lookup sender peer for display name: %w", keyErr)
				}
			}

			if insConsErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    currentConv.PublicID,
				InviteID:   proof.GetInviteId(),
				ExpiresAt:  sql.NullInt64{Int64: proof.GetExpiresAtUnixMs(), Valid: true},
				ConsumedAt: nowMs,
			}); insConsErr != nil {
				return fmt.Errorf("record consumed invite: %w", insConsErr)
			}

			if outInv, invLookupErr := q.GetGroupInviteByInviteID(ctx, proof.GetInviteId()); invLookupErr == nil {
				if outInv.Direction == inviteDirectionOutgoing && outInv.Status == InviteStatusPending {
					updatedInv, updInvErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
						Status:    InviteStatusAccepted,
						UpdatedAt: nowMs,
						InviteID:  outInv.InviteID,
					})
					if updInvErr != nil {
						return fmt.Errorf("mark outgoing group invite accepted: %w", updInvErr)
					}
					evInv, evInvErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(updatedInv, nowMs)), nowMs)
					if evInvErr != nil {
						return evInvErr
					}
					brokerEventIDs = append(brokerEventIDs, evInv.ID)
				}
			} else if !errors.Is(invLookupErr, sql.ErrNoRows) {
				return fmt.Errorf("lookup outgoing group invite: %w", invLookupErr)
			}

		case EventInviteRevoked:
			var expiresAt sql.NullInt64
			if invRow, invLookupErr := q.GetGroupInviteByInviteID(ctx, eventReq.GetInviteId()); invLookupErr == nil {
				if invRow.GroupID == currentConv.PublicID {
					expiresAt = sql.NullInt64{Int64: invRow.ExpiresAt, Valid: true}
					if invRow.Status == InviteStatusPending {
						updatedInv, updInvErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
							Status:    InviteStatusRevoked,
							UpdatedAt: nowMs,
							InviteID:  invRow.InviteID,
						})
						if updInvErr != nil {
							return fmt.Errorf("mark group invite revoked: %w", updInvErr)
						}
						evInv, evInvErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(updatedInv, nowMs)), nowMs)
						if evInvErr != nil {
							return evInvErr
						}
						brokerEventIDs = append(brokerEventIDs, evInv.ID)
					}
				}
			} else if !errors.Is(invLookupErr, sql.ErrNoRows) {
				return fmt.Errorf("lookup revoked group invite: %w", invLookupErr)
			}
			if insConsErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    currentConv.PublicID,
				InviteID:   eventReq.GetInviteId(),
				ExpiresAt:  expiresAt,
				ConsumedAt: nowMs,
			}); insConsErr != nil {
				return fmt.Errorf("record revoked invite: %w", insConsErr)
			}
		}

		if insErr := insertGroupEventFromReqTx(ctx, q, &eventReq, nowMs); insErr != nil {
			return fmt.Errorf("insert group event: %w", insErr)
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, currentConv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		brokerEventIDs = append(brokerEventIDs, settleIDs...)
		if woke {
			wakeOutbox = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, currentConv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		afterMembers, afterErr := q.ListGroupMembersWithDetails(ctx, currentConv.ID)
		if afterErr != nil {
			return fmt.Errorf("list folded group members: %w", afterErr)
		}

		if folded.AppliedEvents[eventReq.GetEventId()] {
			if sysBody, sysEvent := remoteEventSystemMessage(&eventReq, members, afterMembers, localKey.KeyID); sysBody != "" {
				sysEvID, sysErr := insertSystemMessageTx(ctx, q, currentConv.ID, currentConv.PublicID, sysBody, sysEvent, nowMs)
				if sysErr != nil {
					return sysErr
				}
				brokerEventIDs = append(brokerEventIDs, sysEvID)
			}
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, ev.ID)

		reloaded, reloadErr := q.GetConversationByID(ctx, currentConv.ID)
		if reloadErr != nil {
			return fmt.Errorf("reload folded group conversation: %w", reloadErr)
		}
		if !reloaded.LeftAt.Valid && isAdminOrOwner(reloaded.OwnRole) {
			if isActiveGroupMember(afterMembers, env.GetKeyId()) {
				snap, snapErr := s.buildSignedSnapshotTx(ctx, q, reloaded, localKey, localDisplayName, nowMs)
				if snapErr != nil {
					return snapErr
				}
				respSnap = snap
			}
		}
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(brokerEventIDs)
	if wakeOutbox {
		s.wakeControlOutbox()
	}

	respMsg := &wicketv1.DeliverGroupEventResponse{
		Snapshot: respSnap,
	}
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceDeliverGroupEventProcedure, localKey, senderBaseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(signedResp), nil
}

func (s *Service) promotePendingPeerOnDemand(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if s.controlOutbox == nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnavailable, errors.New("peer key verification unavailable"))
	}
	fetchCtx, cancel := context.WithTimeout(ctx, serverKeyFetchTimeout)
	defer cancel()

	promotedPeer, promotedKey, err := s.controlOutbox.PromotePendingPeerByKeyID(fetchCtx, expectedKeyID)
	if err != nil {
		return s.handlePromotePendingPeerError(ctx, expectedKeyID, err)
	}
	return promotedPeer, promotedKey, nil
}

func (s *Service) promotePendingPeerForConversation(ctx context.Context, convID int64, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if s.controlOutbox == nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnavailable, errors.New("peer key verification unavailable"))
	}
	fetchCtx, cancel := context.WithTimeout(ctx, serverKeyFetchTimeout)
	defer cancel()

	promotedPeer, promotedKey, err := s.controlOutbox.PromotePendingPeerForConversation(fetchCtx, convID, expectedKeyID)
	if err != nil {
		return s.handlePromotePendingPeerError(ctx, expectedKeyID, err)
	}
	return promotedPeer, promotedKey, nil
}

func (s *Service) handlePromotePendingPeerError(ctx context.Context, expectedKeyID string, err error) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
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

func (s *Service) bootstrapUnknownJoiner(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	localKey sqlcgen.ServerKey,
	nowMs int64,
	dst *wicketv1.DeliverGroupEventRequest,
) (*bootstrappedJoiner, error) {
	var bootstrapped *bootstrappedJoiner
	err := s.coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		dst,
		func() ([]byte, error) {
			if dst.GetEventType() != EventMemberJoined {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unknown sender key"))
			}
			if dst.GetActorKeyId() != env.GetKeyId() {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("envelope key_id must match actor_key_id"))
			}
			if valErr := validateDeliverGroupEventRequest(dst); valErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, valErr)
			}
			proof := dst.GetInviteProof()
			if proof == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("MEMBER_JOINED requires invite_proof"))
			}

			conv, convErr := s.store.Reader().GetConversationByPublicID(ctx, dst.GetGroupId())
			if convErr != nil {
				if errors.Is(convErr, sql.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("group conversation not found"))
				}
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup group conversation: %w", convErr))
			}
			if conv.Kind != "group" || conv.LeftAt.Valid {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("group is not active"))
			}

			// Verify admin-signed invite_proof BEFORE dialing invitee_base_url.
			if err := s.verifyMemberJoinedProof(ctx, conv, localKey, dst, nowMs); err != nil {
				return nil, err
			}

			inviteeURL, normErr := peerclient.NormalizeBaseURL(proof.GetInviteeBaseUrl())
			if normErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid invitee_base_url: %w", normErr))
			}

			// Hard invariant: never overwrite an existing verified peer pinned to a different key.
			if _, lookupErr := s.store.Reader().GetPeerByBaseURL(ctx, inviteeURL); lookupErr == nil {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("base_url is already pinned to a different key"))
			} else if !errors.Is(lookupErr, sql.ErrNoRows) {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup peer by base_url: %w", lookupErr))
			}

			fetchCtx, cancel := context.WithTimeout(ctx, serverKeyFetchTimeout)
			defer cancel()

			verified, fetchErr := s.peerClient.FetchVerifiedServerKey(fetchCtx, inviteeURL, env.GetKeyId())
			if fetchErr != nil {
				if peerclient.IsPermanentPeerError(fetchErr) {
					return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("joiner GetServerKey rejected: %w", fetchErr))
				}
				return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("joiner server temporarily unreachable: %w", fetchErr))
			}
			if verified.SuiteID != env.GetSuiteId() {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("joiner server key suite mismatch"))
			}

			bootstrapped = &bootstrappedJoiner{
				baseURL:     verified.BaseURL,
				displayName: nameutil.Sanitize(dst.GetTargetDisplayName()),
				suiteID:     verified.SuiteID,
				keyID:       verified.KeyID,
				pubKey:      verified.PublicKey,
			}
			return verified.PublicKey, nil
		},
	)
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		if errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed group event payload"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid group event signature"))
	}
	return bootstrapped, nil
}

func (s *Service) verifyMemberJoinedProof(
	ctx context.Context,
	conv sqlcgen.Conversation,
	localKey sqlcgen.ServerKey,
	eventReq *wicketv1.DeliverGroupEventRequest,
	nowMs int64,
) error {
	proof := eventReq.GetInviteProof()
	if proof == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("MEMBER_JOINED requires invite_proof"))
	}
	if proof.GetGroupId() != eventReq.GetGroupId() {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invite_proof group_id mismatch"))
	}
	if proof.GetInviteeKeyId() != eventReq.GetActorKeyId() {
		return connect.NewError(connect.CodePermissionDenied, errors.New("invite_proof invitee_key_id must match actor_key_id"))
	}
	if proof.GetInviteId() == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invite_proof invite_id is required"))
	}
	if proof.GetIssuedAtUnixMs() <= 0 || proof.GetIssuedAtUnixMs() >= proof.GetExpiresAtUnixMs() {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invite_proof issued_at_unix_ms must be positive and before expires_at_unix_ms"))
	}
	if proof.GetIssuedAtUnixMs() > nowMs+maxFutureSkewMs {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite_proof issued_at_unix_ms is too far in the future"))
	}
	if proof.GetExpiresAtUnixMs() <= nowMs {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite_proof has expired"))
	}

	consumed, err := s.store.Reader().IsGroupInviteConsumed(ctx, sqlcgen.IsGroupInviteConsumedParams{
		GroupID:  conv.PublicID,
		InviteID: proof.GetInviteId(),
	})
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("check consumed invite: %w", err))
	}
	if consumed {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite_id has already been used"))
	}

	inviterPubKey, err := s.resolveGroupAdminPublicKey(ctx, conv, localKey, proof.GetInviterKeyId())
	if err != nil {
		return err
	}
	if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, proof, inviterPubKey); verifyErr != nil {
		return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid invite_proof signature: %w", verifyErr))
	}
	return nil
}

func (s *Service) resolveGroupAdminPublicKey(
	ctx context.Context,
	conv sqlcgen.Conversation,
	localKey sqlcgen.ServerKey,
	adminKeyID string,
) ([]byte, error) {
	if adminKeyID == localKey.KeyID {
		if !isAdminOrOwner(conv.OwnRole) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("local server is not an owner or admin of this group"))
		}
		return localKey.PublicKey, nil
	}

	members, err := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list group members: %w", err))
	}
	for _, m := range members {
		if !isAdminOrOwner(m.Role) || m.KeyID != adminKeyID {
			continue
		}
		pk, keyErr := s.store.Reader().GetPeerKeyByKeyID(ctx, adminKeyID)
		if keyErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("load admin public key: %w", keyErr))
		}
		return pk.PublicKey, nil
	}

	// If adminKeyID is pending verification for this group, promote on demand
	// and re-check its role against the materialized folded state.
	if _, pendErr := s.store.Reader().GetGroupPendingPeer(ctx, sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  adminKeyID,
	}); pendErr == nil {
		_, promotedKey, promErr := s.promotePendingPeerForConversation(ctx, conv.ID, adminKeyID)
		if promErr != nil {
			return nil, promErr
		}
		reloadedMembers, relErr := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
		if relErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("reload group members: %w", relErr))
		}
		for _, m := range reloadedMembers {
			if isAdminOrOwner(m.Role) && m.KeyID == adminKeyID {
				return promotedKey.PublicKey, nil
			}
		}
	} else if errors.Is(pendErr, sql.ErrNoRows) {
		// Re-check members once in case a concurrent promotion completed
		// between ListGroupMembersWithDetails and GetGroupPendingPeer.
		reloadedMembers, relErr := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
		if relErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("reload group members: %w", relErr))
		}
		for _, m := range reloadedMembers {
			if !isAdminOrOwner(m.Role) || m.KeyID != adminKeyID {
				continue
			}
			pk, keyErr := s.store.Reader().GetPeerKeyByKeyID(ctx, adminKeyID)
			if keyErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("load admin public key: %w", keyErr))
			}
			return pk.PublicKey, nil
		}
	} else {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup pending admin peer: %w", pendErr))
	}

	return nil, connect.NewError(connect.CodePermissionDenied, errors.New("inviter is not a verified owner or admin of this group"))
}

func isActiveGroupMember(members []sqlcgen.ListGroupMembersWithDetailsRow, keyID string) bool {
	return slices.ContainsFunc(members, func(m sqlcgen.ListGroupMembersWithDetailsRow) bool {
		return m.KeyID == keyID
	})
}

func persistBootstrappedPeerTx(ctx context.Context, q *sqlcgen.Queries, convID int64, b *bootstrappedJoiner, nowMs int64) error {
	if existing, err := q.GetPeerWithKeyByKeyID(ctx, b.keyID); err == nil {
		if existing.BaseUrl != b.baseURL {
			return connect.NewError(connect.CodePermissionDenied, errors.New("key_id is already pinned to a different base_url"))
		}
		if existing.IsContact == 0 && b.displayName != "" {
			if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
				DisplayName: b.displayName,
				UpdatedAt:   nowMs,
				ID:          existing.PeerID,
			}); updErr != nil {
				return fmt.Errorf("update self-asserted display name for existing peer: %w", updErr)
			}
		}
		return q.DeleteGroupPendingPeer(ctx, sqlcgen.DeleteGroupPendingPeerParams{
			ConversationID: convID,
			ExpectedKeyID:  b.keyID,
		})
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check bootstrapped peer key: %w", err)
	}

	_, err := q.GetPeerByBaseURL(ctx, b.baseURL)
	switch {
	case err == nil:
		return connect.NewError(connect.CodePermissionDenied, errors.New("base_url is already pinned to a different key"))

	case errors.Is(err, sql.ErrNoRows):
		var selfAsserted int64
		if b.displayName != "" {
			selfAsserted = 1
		}
		peerRow, insErr := q.InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrl:                 b.baseURL,
			DisplayName:             b.displayName,
			SupportedSuites:         b.suiteID,
			DisplayNameSelfAsserted: selfAsserted,
			CreatedAt:               nowMs,
			UpdatedAt:               nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert verified group peer: %w", insErr)
		}
		if _, pkErr := q.UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   b.suiteID,
			KeyID:     b.keyID,
			PublicKey: b.pubKey,
			CreatedAt: nowMs,
		}); pkErr != nil {
			return fmt.Errorf("insert peer key for bootstrapped peer: %w", pkErr)
		}
		if delErr := q.DeleteGroupPendingPeer(ctx, sqlcgen.DeleteGroupPendingPeerParams{
			ConversationID: convID,
			ExpectedKeyID:  b.keyID,
		}); delErr != nil {
			return fmt.Errorf("delete pending peer row for bootstrapped peer: %w", delErr)
		}
		return nil

	default:
		return fmt.Errorf("lookup peer by base_url: %w", err)
	}
}

func validateDeliverGroupEventRequest(req *wicketv1.DeliverGroupEventRequest) error {
	if strings.TrimSpace(req.GetEventId()) == "" {
		return errors.New("event_id is required")
	}
	if _, err := uuid.Parse(req.GetGroupId()); err != nil {
		return errors.New("group_id must be a valid UUID")
	}
	if req.GetTimestampUnixMs() <= 0 {
		return errors.New("timestamp_unix_ms must be positive")
	}
	switch req.GetEventType() {
	case EventMemberJoined:
		proof := req.GetInviteProof()
		if proof == nil {
			return errors.New("MEMBER_JOINED requires invite_proof")
		}
		if _, err := uuid.Parse(proof.GetGroupId()); err != nil {
			return errors.New("invite_proof group_id must be a valid UUID")
		}
		if _, err := uuid.Parse(proof.GetInviteId()); err != nil {
			return errors.New("invite_proof invite_id must be a valid UUID")
		}
		if _, err := nameutil.Validate(req.GetTargetDisplayName(), "target_display_name"); err != nil {
			return err
		}
		return nil
	case EventInviteRevoked:
		if _, err := uuid.Parse(req.GetInviteId()); err != nil {
			return errors.New("invite_id must be a valid UUID")
		}
		return nil
	case EventGroupRenamed:
		if _, err := validateGroupName(req.GetGroupName()); err != nil {
			return fmt.Errorf("invalid group_name: %w", err)
		}
		return nil
	case EventMemberRemoved, EventMemberLeft,
		EventMemberPromoted, EventAdminDemoted,
		EventAdminSteppedDown:
		return nil
	default:
		return fmt.Errorf("unsupported event_type %q", req.GetEventType())
	}
}

func validateEventTimestamp(eventTsMs, envelopeTsSec, nowMs int64, baseSnapBytes []byte) error {
	if eventTsMs > nowMs+maxFutureSkewMs {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("group event timestamp is too far in the future"))
	}
	if envelopeTsSec > 0 && eventTsMs < envelopeTsSec*1000-maxEventAgePastEnvelopeMs {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("group event timestamp is too old"))
	}
	if len(baseSnapBytes) > 0 {
		var baseSnap wicketv1.GroupSnapshot
		if unmarshalDiscardUnknown(baseSnapBytes, &baseSnap) == nil && baseSnap.GetSnapshotAtUnixMs() > 0 {
			if eventTsMs < baseSnap.GetSnapshotAtUnixMs() {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("group event timestamp precedes base snapshot"))
			}
		}
	}
	return nil
}

func baseSnapshotIncludesEvent(baseSnapBytes []byte, eventID string) bool {
	if len(baseSnapBytes) == 0 || eventID == "" {
		return false
	}
	var baseSnap wicketv1.GroupSnapshot
	if unmarshalDiscardUnknown(baseSnapBytes, &baseSnap) != nil {
		return false
	}
	return slices.Contains(baseSnap.GetIncludedEventIds(), eventID)
}

func (s *Service) signPeerResponse(
	reqEnv *wicketv1.SignedEnvelope,
	procedure string,
	localKey sqlcgen.ServerKey,
	audience string,
	respMsg proto.Message,
) (*wicketv1.SignedEnvelope, error) {
	reqHash, err := peercrypto.RequestHash(reqEnv, procedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("hash %s request: %w", procedure, err))
	}
	signedResp, err := s.coder.SignMessage(
		procedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		audience,
		reqHash,
		respMsg,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign %s response: %w", procedure, err))
	}
	return signedResp, nil
}

// deliverGroupInviteTask is the control_outbox handler for RPCTypeDeliverGroupInvite.
func (s *Service) deliverGroupInviteTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var inviteReq wicketv1.DeliverGroupInviteRequest
	if err := unmarshalDiscardUnknown(dc.Row.Payload, &inviteReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal DeliverGroupInviteRequest: %w", err))
	}

	conv, convErr := s.store.Reader().GetConversationByPublicID(ctx, inviteReq.GetProof().GetGroupId())
	if convErr != nil {
		if errors.Is(convErr, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("load group conversation for invite task: %w", convErr)
	}
	if conv.Kind != "group" || conv.LeftAt.Valid {
		return nil
	}
	inv, invErr := s.store.Reader().GetGroupInviteByInviteID(ctx, inviteReq.GetProof().GetInviteId())
	if invErr != nil {
		if errors.Is(invErr, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("load group invite for task: %w", invErr)
	}
	if inv.Status != InviteStatusPending {
		return nil
	}

	var inviteResp wicketv1.DeliverGroupInviteResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		&inviteReq,
		&inviteResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*connect.Response[wicketv1.SignedEnvelope], error) {
			return client.DeliverGroupInvite(ctx, connect.NewRequest(env))
		},
	); err != nil {
		return err
	}

	if inviteResp.GetInviteId() != inviteReq.GetProof().GetInviteId() {
		return controloutbox.Permanent(fmt.Errorf("%w: peer acknowledged unexpected invite_id", peerclient.ErrInvalidResponse))
	}
	return nil
}

func (s *Service) onDeliverGroupInvitePermanentFailure(ctx context.Context, row sqlcgen.ControlOutbox, errMsg string) {
	inviteID := row.DedupeKey
	s.logger.Warn("group: outbound DeliverGroupInvite permanently failed", "invite_id", inviteID, "peer_id", row.PeerID, "error", errMsg)

	nowMs := s.now().UnixMilli()
	var brokerEventID int64
	notify := false

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		inv, lookupErr := q.GetGroupInviteByInviteID(ctx, inviteID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return nil
			}
			return lookupErr
		}
		if inv.Direction != inviteDirectionOutgoing || inv.Status != InviteStatusPending {
			return nil
		}
		updated, updErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
			Status:    InviteStatusExpired,
			UpdatedAt: nowMs,
			InviteID:  inviteID,
		})
		if updErr != nil {
			return updErr
		}
		ev, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(updated, nowMs)), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventID = ev.ID
		notify = true
		return nil
	})
	if txErr != nil {
		s.logger.Error("group: update failed outgoing invite status", "invite_id", inviteID, "error", txErr)
		return
	}
	if notify {
		s.store.Broker().Notify(brokerEventID)
	}
}

// deliverGroupEventTask is the control_outbox handler for RPCTypeDeliverGroupEvent.
// When a known admin returns a signed GroupSnapshot in DeliverGroupEventResponse,
// it reconciles local group state and fans out MEMBER_JOINED to any newly
// discovered concurrent joiners not present in the initial invite snapshot.
func (s *Service) deliverGroupEventTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var eventReq wicketv1.DeliverGroupEventRequest
	if err := unmarshalDiscardUnknown(dc.Row.Payload, &eventReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal DeliverGroupEventRequest: %w", err))
	}

	allowed, checkErr := s.shouldDeliverGroupEvent(ctx, dc, &eventReq)
	if checkErr != nil {
		return checkErr
	}
	if !allowed {
		return nil
	}

	var eventResp wicketv1.DeliverGroupEventResponse
	if err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		&eventReq,
		&eventResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*connect.Response[wicketv1.SignedEnvelope], error) {
			return client.DeliverGroupEvent(ctx, connect.NewRequest(env))
		},
	); err != nil {
		return err
	}

	if snap := eventResp.GetSnapshot(); snap != nil &&
		eventReq.GetEventType() == EventMemberJoined &&
		eventReq.GetActorKeyId() == dc.LocalKey.KeyID {
		s.reconcileAdminSnapshot(ctx, dc, &eventReq, snap)
	}
	return nil
}

func (s *Service) shouldDeliverGroupEvent(ctx context.Context, dc controloutbox.DeliveryContext, eventReq *wicketv1.DeliverGroupEventRequest) (bool, error) {
	conv, err := s.store.Reader().GetConversationByPublicID(ctx, eventReq.GetGroupId())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("load group conversation for event task: %w", err)
	}
	if conv.Kind != "group" {
		return false, nil
	}
	isMember, err := s.store.Reader().IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         dc.Peer.ID,
	})
	if err != nil {
		return false, fmt.Errorf("check group membership for event task: %w", err)
	}

	switch eventReq.GetEventType() {
	case EventMemberLeft:
		return isMember, nil
	case EventMemberRemoved:
		if conv.LeftAt.Valid {
			return false, nil
		}
		return isMember || (eventReq.GetTargetKeyId() != "" && dc.PeerKey.KeyID == eventReq.GetTargetKeyId()), nil
	case EventInviteRevoked:
		if conv.LeftAt.Valid {
			return false, nil
		}
		if isMember {
			return true, nil
		}
		if eventReq.GetInviteId() == "" {
			return false, nil
		}
		inv, invErr := s.store.Reader().GetGroupInviteByInviteID(ctx, eventReq.GetInviteId())
		if invErr != nil {
			if errors.Is(invErr, sql.ErrNoRows) {
				return false, nil
			}
			return false, fmt.Errorf("load revoked invite for event task: %w", invErr)
		}
		return inv.GroupID == conv.PublicID && inv.InviteeKeyID == dc.PeerKey.KeyID, nil
	default:
		if conv.LeftAt.Valid {
			return false, nil
		}
		return isMember, nil
	}
}

func (s *Service) reconcileAdminSnapshot(
	ctx context.Context,
	dc controloutbox.DeliveryContext,
	origReq *wicketv1.DeliverGroupEventRequest,
	snap *wicketv1.GroupSnapshot,
) {
	if snap.GetGroupId() != origReq.GetGroupId() {
		return
	}
	if snap.GetSignerKeyId() != dc.PeerKey.KeyID {
		return
	}
	if _, nameErr := validateGroupName(snap.GetGroupName()); nameErr != nil {
		return
	}
	if len(snap.GetRoster()) == 0 || len(snap.GetRoster()) > MaxGroupMembers {
		return
	}
	nowMs := s.now().UnixMilli()
	if snap.GetSnapshotAtUnixMs() > nowMs+maxFutureSkewMs {
		s.logger.Warn("group: ignoring future-dated admin snapshot in DeliverGroupEventResponse", "group_id", origReq.GetGroupId())
		return
	}
	signerIsAdminInSnap := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == snap.GetSignerKeyId() && isAdminOrOwner(m.GetRole())
	})
	joinerInSnap := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == dc.LocalKey.KeyID
	})
	if !signerIsAdminInSnap || !joinerInSnap {
		return
	}
	if err := peercrypto.VerifyGroupSnapshot(s.registry, snap, dc.PeerKey.PublicKey); err != nil {
		s.logger.Warn("group: ignoring invalid admin snapshot in DeliverGroupEventResponse", "group_id", origReq.GetGroupId(), "error", err)
		return
	}

	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	var brokerEventIDs []int64
	wakeOutbox := false

	txErr := s.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		conv, convErr := q.GetConversationByPublicID(dbCtx, origReq.GetGroupId())
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return nil
			}
			return convErr
		}
		if conv.Kind != "group" || conv.LeftAt.Valid {
			return nil
		}

		beforeMembers, memErr := q.ListGroupMembersWithDetails(dbCtx, conv.ID)
		if memErr != nil {
			return memErr
		}
		knownPeerIDs := make(map[int64]struct{}, len(beforeMembers))
		for _, m := range beforeMembers {
			knownPeerIDs[m.PeerID] = struct{}{}
		}

		if len(conv.BaseSnapshot) > 0 {
			var curSnap wicketv1.GroupSnapshot
			if unmarshalDiscardUnknown(conv.BaseSnapshot, &curSnap) == nil {
				if snap.GetSnapshotAtUnixMs() < curSnap.GetSnapshotAtUnixMs() {
					return nil
				}
			}
		}

		folded, foldCheckErr := foldConversationTx(dbCtx, q, conv, dc.LocalKey.KeyID, nowMs)
		if foldCheckErr != nil {
			return foldCheckErr
		}
		signerMember, signerKnown := folded.Roster[dc.PeerKey.KeyID]
		if !signerKnown || !isAdminOrOwner(signerMember.Role) {
			return nil
		}

		if updErr := q.UpdateGroupBaseSnapshot(dbCtx, sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshot:     snapBytes,
			BaseSnapshotHash: snap.GetSnapshotHash(),
			UpdatedAt:        nowMs,
			ID:               conv.ID,
		}); updErr != nil {
			return updErr
		}

		var preserveOwnJoin *sqlcgen.GroupEvent
		if origReq.GetEventType() == EventMemberJoined && origReq.GetActorKeyId() == dc.LocalKey.KeyID {
			if evRow, evErr := q.GetGroupEventByEventID(dbCtx, origReq.GetEventId()); evErr == nil {
				preserveOwnJoin = &evRow
			}
		}

		if delErr := q.DeleteGroupEventsBeforeTimestamp(dbCtx, sqlcgen.DeleteGroupEventsBeforeTimestampParams{
			GroupID:         conv.PublicID,
			TimestampUnixMs: snap.GetSnapshotAtUnixMs(),
		}); delErr != nil {
			return delErr
		}

		for _, cid := range snap.GetConsumedInviteIds() {
			if cid == "" {
				continue
			}
			if consErr := q.InsertGroupConsumedInvite(dbCtx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    conv.PublicID,
				InviteID:   cid,
				ExpiresAt:  sql.NullInt64{},
				ConsumedAt: nowMs,
			}); consErr != nil {
				return consErr
			}
		}

		convProto, _, woke, settleIDs, foldErr := s.foldAndMaterializeTx(dbCtx, q, conv.ID, dc.LocalKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		brokerEventIDs = append(brokerEventIDs, settleIDs...)
		if woke {
			wakeOutbox = true
		}

		// Preserve our own MEMBER_JOINED row while newly discovered peers are still
		// awaiting key verification so materializePromotedPeerTx can fan it out.
		if preserveOwnJoin != nil {
			pending, pendErr := q.ListGroupPendingPeersByConversationID(dbCtx, conv.ID)
			if pendErr != nil {
				return pendErr
			}
			if len(pending) > 0 {
				if _, existsErr := q.GetGroupEventByEventID(dbCtx, preserveOwnJoin.EventID); errors.Is(existsErr, sql.ErrNoRows) {
					if _, insErr := q.InsertGroupEvent(dbCtx, sqlcgen.InsertGroupEventParams{
						EventID:           preserveOwnJoin.EventID,
						GroupID:           preserveOwnJoin.GroupID,
						EventType:         preserveOwnJoin.EventType,
						ActorKeyID:        preserveOwnJoin.ActorKeyID,
						TargetKeyID:       preserveOwnJoin.TargetKeyID,
						TargetBaseUrl:     preserveOwnJoin.TargetBaseUrl,
						TargetDisplayName: preserveOwnJoin.TargetDisplayName,
						GroupName:         preserveOwnJoin.GroupName,
						SuccessorKeyID:    preserveOwnJoin.SuccessorKeyID,
						InviteID:          preserveOwnJoin.InviteID,
						InviteProof:       preserveOwnJoin.InviteProof,
						EventSignature:    preserveOwnJoin.EventSignature,
						TimestampUnixMs:   preserveOwnJoin.TimestampUnixMs,
						ReceivedAt:        preserveOwnJoin.ReceivedAt,
					}); insErr != nil {
						return insErr
					}
				}
			}
		}

		// If this was our MEMBER_JOINED fan-out, enqueue MEMBER_JOINED to any newly
		// discovered concurrent joiners that were not in our initial invite snapshot.
		if origReq.GetEventType() == EventMemberJoined && origReq.GetActorKeyId() == dc.LocalKey.KeyID {
			afterMembers, afterErr := q.ListGroupMembersWithDetails(dbCtx, conv.ID)
			if afterErr != nil {
				return afterErr
			}
			var newlyDiscovered []int64
			for _, m := range afterMembers {
				if m.PeerID == dc.Peer.ID {
					continue
				}
				if _, alreadyKnown := knownPeerIDs[m.PeerID]; !alreadyKnown {
					newlyDiscovered = append(newlyDiscovered, m.PeerID)
				}
			}
			if len(newlyDiscovered) > 0 {
				if fanErr := s.enqueueGroupEventFanoutTx(dbCtx, q, origReq, newlyDiscovered, nowMs); fanErr != nil {
					return fanErr
				}
				wakeOutbox = true
			}
		}

		ev, evErr := events.InsertTx(dbCtx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, ev.ID)
		return nil
	})
	if txErr != nil {
		s.logger.Error("group: reconcile admin snapshot failed", "group_id", origReq.GetGroupId(), "error", txErr)
		return
	}

	if len(brokerEventIDs) > 0 {
		s.notifyEvents(brokerEventIDs)
	}
	if wakeOutbox {
		s.wakeControlOutbox()
	}
}

func remoteEventSystemMessage(
	ev *wicketv1.DeliverGroupEventRequest,
	beforeMembers []sqlcgen.ListGroupMembersWithDetailsRow,
	afterMembers []sqlcgen.ListGroupMembersWithDetailsRow,
	ownKeyID string,
) (string, *wicketv1.SystemEvent) {
	actorPeerID := cmp.Or(findMemberPeerID(beforeMembers, ev.GetActorKeyId()), findMemberPeerID(afterMembers, ev.GetActorKeyId()))
	switch ev.GetEventType() {
	case EventMemberJoined:
		name := cmp.Or(
			findMemberLabel(afterMembers, ev.GetActorKeyId()),
			nameutil.Sanitize(ev.GetTargetDisplayName()),
			findMemberLabel(beforeMembers, ev.GetActorKeyId()),
			strings.TrimSpace(ev.GetTargetBaseUrl()),
			"A member",
		)
		joinerPeerID := cmp.Or(findMemberPeerID(afterMembers, ev.GetActorKeyId()), findMemberPeerID(beforeMembers, ev.GetActorKeyId()))
		return fmt.Sprintf("%s joined", name), &wicketv1.SystemEvent{
			Type:         EventMemberJoined,
			ActorPeerId:  joinerPeerID,
			TargetPeerId: joinerPeerID,
		}
	case EventMemberLeft:
		return fmt.Sprintf("%s left", cmp.Or(findMemberLabel(beforeMembers, ev.GetActorKeyId()), "A member")), &wicketv1.SystemEvent{
			Type:        EventMemberLeft,
			ActorPeerId: actorPeerID,
		}
	case EventMemberRemoved:
		if ev.GetTargetKeyId() == ownKeyID {
			return "You were removed", &wicketv1.SystemEvent{
				Type:         EventMemberRemoved,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return fmt.Sprintf("%s was removed", cmp.Or(findMemberLabel(beforeMembers, ev.GetTargetKeyId()), "A member")), &wicketv1.SystemEvent{
			Type:         EventMemberRemoved,
			ActorPeerId:  actorPeerID,
			TargetPeerId: findMemberPeerID(beforeMembers, ev.GetTargetKeyId()),
		}
	case EventMemberPromoted:
		if ev.GetTargetKeyId() == ownKeyID {
			return "You are now an admin", &wicketv1.SystemEvent{
				Type:         EventMemberPromoted,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return fmt.Sprintf("%s is now an admin", cmp.Or(findMemberLabel(beforeMembers, ev.GetTargetKeyId()), "A member")), &wicketv1.SystemEvent{
			Type:         EventMemberPromoted,
			ActorPeerId:  actorPeerID,
			TargetPeerId: findMemberPeerID(beforeMembers, ev.GetTargetKeyId()),
		}
	case EventAdminDemoted:
		if ev.GetTargetKeyId() == ownKeyID {
			return "You are no longer an admin", &wicketv1.SystemEvent{
				Type:         EventAdminDemoted,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return fmt.Sprintf("%s is no longer an admin", cmp.Or(findMemberLabel(beforeMembers, ev.GetTargetKeyId()), "A member")), &wicketv1.SystemEvent{
			Type:         EventAdminDemoted,
			ActorPeerId:  actorPeerID,
			TargetPeerId: findMemberPeerID(beforeMembers, ev.GetTargetKeyId()),
		}
	case EventAdminSteppedDown:
		return fmt.Sprintf("%s stepped down as admin", cmp.Or(findMemberLabel(beforeMembers, ev.GetActorKeyId()), "A member")), &wicketv1.SystemEvent{
			Type:        EventAdminSteppedDown,
			ActorPeerId: actorPeerID,
		}
	case EventGroupRenamed:
		name := nameutil.Sanitize(ev.GetGroupName())
		if name == "" {
			return "", nil
		}
		return fmt.Sprintf("%s renamed the group to %s", cmp.Or(findMemberLabel(beforeMembers, ev.GetActorKeyId()), "A member"), name), &wicketv1.SystemEvent{
			Type:        EventGroupRenamed,
			ActorPeerId: actorPeerID,
			NewName:     name,
		}
	default:
		return "", nil
	}
}

func findMemberLabel(members []sqlcgen.ListGroupMembersWithDetailsRow, keyID string) string {
	for _, m := range members {
		if m.KeyID == keyID {
			return memberDisplayLabel(m.DisplayName, m.BaseUrl)
		}
	}
	return ""
}

func findMemberPeerID(members []sqlcgen.ListGroupMembersWithDetailsRow, keyID string) string {
	for _, m := range members {
		if m.KeyID == keyID {
			return m.PeerPublicID
		}
	}
	return ""
}
