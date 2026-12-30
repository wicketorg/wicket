package group

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	serverKeyFetchTimeout     = 5 * time.Second
	maxFutureSkewMs           = int64(5 * time.Minute / time.Millisecond)
	maxEventAgePastEnvelopeMs = int64(7 * 24 * time.Hour / time.Millisecond)
)

// DeliverGroupInvite implements PeerService.DeliverGroupInvite.
func (s *Service) DeliverGroupInvite(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	var inviteReq wicketv1.DeliverGroupInviteRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peertransport.VerifyOptions{},
		&inviteReq,
	)
	if err != nil {
		return nil, err
	}
	if !sender.IsContact {
		return nil, connect.NewError(connect.CodePermissionDenied, "only 1-on-1 contacts can send group invites")
	}

	proof := inviteReq.GetProof()
	snap := inviteReq.GetSnapshot()
	if proof == nil || snap == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "proof and snapshot are required")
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
	senderKeys, skErr := s.store.Reader().ListPeerKeysByPeerID(ctx, sender.PeerID)
	if skErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list sender peer keys: %v", skErr).WithCause(skErr)
	}
	inviterKey, okInviter := findValidPeerKeyByID(senderKeys, proof.GetInviterKeyId(), nowMs)
	signerKey, okSigner := findValidPeerKeyByID(senderKeys, snap.GetSignerKeyId(), nowMs)
	if !okInviter || !okSigner {
		return nil, connect.NewError(connect.CodePermissionDenied, "invite proof and snapshot must be signed by sender")
	}
	if proof.GetGroupId() == "" || proof.GetGroupId() != snap.GetGroupId() {
		return nil, connect.NewError(connect.CodeInvalidArgument, "proof and snapshot group_id mismatch")
	}
	if _, parseErr := uuid.Parse(proof.GetGroupId()); parseErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "group_id must be a valid UUID")
	}
	if _, parseErr := uuid.Parse(proof.GetInviteId()); parseErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite_id must be a valid UUID")
	}
	localKeys, lkErr := s.store.Reader().ListServerKeys(ctx)
	if lkErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list local server keys: %v", lkErr).WithCause(lkErr)
	}
	if !containsServerKeyID(localKeys, proof.GetInviteeKeyId()) {
		return nil, connect.NewError(connect.CodePermissionDenied, "group invite is for a different invitee key")
	}
	if normInviteeURL, normErr := peerclient.NormalizeBaseURL(proof.GetInviteeBaseUrl()); normErr != nil || !s.isOwnAudience(normInviteeURL) {
		return nil, connect.NewError(connect.CodePermissionDenied, "group invite is for another server")
	}
	if proof.GetIssuedAtUnixMs() <= 0 || proof.GetIssuedAtUnixMs() >= proof.GetExpiresAtUnixMs() {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite proof issued_at_unix_ms must be positive and before expires_at_unix_ms")
	}
	if proof.GetIssuedAtUnixMs() > nowMs+maxFutureSkewMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "invite proof issued_at_unix_ms is too far in the future")
	}
	if proof.GetExpiresAtUnixMs()-proof.GetIssuedAtUnixMs() > DefaultInviteTTL.Milliseconds() {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite proof lifetime exceeds maximum group invite TTL")
	}
	if proof.GetExpiresAtUnixMs() <= nowMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "group invite has expired")
	}
	if inviterKey.ValidUntil.Valid && proof.GetIssuedAtUnixMs() > inviterKey.ValidUntil.Int64 {
		return nil, connect.NewError(connect.CodePermissionDenied, "invite proof was issued after inviter key expired")
	}
	if snap.GetSnapshotAtUnixMs() > nowMs+maxFutureSkewMs {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "group snapshot timestamp is too far in the future")
	}
	if err = peercrypto.ValidateEncryptedName(snap.GetEncryptedName()); err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid encrypted_name in snapshot: %v", err)
	}
	if err = peercrypto.ValidateEncryptedPayload(inviteReq.GetEncryptedMetadataKey(), peercrypto.CipherSuiteSKDist); err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid encrypted_metadata_key: %v", err)
	}
	if len(snap.GetRoster()) == 0 || len(snap.GetRoster()) > MaxGroupMembers {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "group roster exceeds %d-member limit", MaxGroupMembers)
	}
	alreadyInRoster := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return containsServerKeyID(localKeys, m.GetKeyId())
	})
	if !alreadyInRoster && len(snap.GetRoster()) >= MaxGroupMembers {
		return nil, connect.Errorf(connect.CodeFailedPrecondition, "group has reached the %d-member limit", MaxGroupMembers)
	}
	inviterIsAdmin := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		_, sameSender := findPeerKeyByID(senderKeys, m.GetKeyId())
		return sameSender && isAdminOrOwner(m.GetRole())
	})
	if !inviterIsAdmin {
		return nil, connect.NewError(connect.CodePermissionDenied, "inviter is not an owner or admin in group snapshot")
	}

	if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, proof, inviterKey.PublicKey); verifyErr != nil {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "invalid invite proof signature: %v", verifyErr).WithCause(verifyErr)
	}
	if verifyErr := peercrypto.VerifyGroupSnapshot(s.registry, snap, signerKey.PublicKey); verifyErr != nil {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "invalid group snapshot signature: %v", verifyErr).WithCause(verifyErr)
	}

	proofBytes, err := proto.Marshal(proof)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal invite proof: %v", err).WithCause(err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal group snapshot: %v", err).WithCause(err)
	}
	inviteID := proof.GetInviteId()
	inviterURLCT, inviterURLNonce, err := s.store.EncryptGroupInviteInviterBaseURL(inviteID, sender.BaseURL)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt inviter base_url: %v", err).WithCause(err)
	}
	inviteeURLCT, inviteeURLNonce, err := s.store.EncryptGroupInviteInviteeBaseURL(inviteID, s.publicURL)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt invitee base_url: %v", err).WithCause(err)
	}
	proofCT, proofNonce, err := s.store.EncryptGroupInviteProof(inviteID, proofBytes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt invite proof: %v", err).WithCause(err)
	}
	snapCT, snapNonce, err := s.store.EncryptGroupInviteSnapshot(inviteID, snapBytes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt group snapshot: %v", err).WithCause(err)
	}

	var preActiveDisplayName string
	var preActiveNameCT, preActiveNameNonce []byte
	if preKey, preErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId()); preErr == nil {
		if dn, decErr := s.store.DecryptPeerDisplayName(preKey.BaseUrlBlindIndex, preKey.DisplayNameCiphertext, preKey.DisplayNameNonce); decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt active peer display_name: %v", decErr).WithCause(decErr)
		} else {
			preActiveDisplayName = dn
			preActiveNameCT = preKey.DisplayNameCiphertext
			preActiveNameNonce = preKey.DisplayNameNonce
		}
	} else if !errors.Is(preErr, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "lookup active peer: %v", preErr).WithCause(preErr)
	}
	preInviterDisplayName := cmp.Or(nameutil.SanitizeTruncate(preActiveDisplayName), nameutil.SanitizeTruncate(inviteReq.GetInviterDisplayName()))
	inviterNameCT, inviterNameNonce, err := s.store.EncryptGroupInviteInviterDisplayName(inviteID, preInviterDisplayName)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt inviter display_name: %v", err).WithCause(err)
	}
	inviteeNameCT, inviteeNameNonce, err := s.store.EncryptGroupInviteInviteeDisplayName(inviteID, localDisplayName)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt invitee display_name: %v", err).WithCause(err)
	}

	receivedAtMs := nowMs
	var brokerEventIDs []int64
	inserted := false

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
		if activeKey.IsContact == 0 {
			return connect.NewError(connect.CodePermissionDenied, "sender is not a verified 1-on-1 contact")
		}

		existingInv, lookupErr := q.GetGroupInviteByInviteID(ctx, proof.GetInviteId())
		if lookupErr == nil {
			senderKeysInTx, skTxErr := q.ListPeerKeysByPeerID(ctx, activeKey.PeerID)
			if skTxErr != nil {
				return fmt.Errorf("list sender peer keys in tx: %w", skTxErr)
			}
			_, sameInviter := findPeerKeyByID(senderKeysInTx, existingInv.InviterKeyID)
			if existingInv.Direction != inviteDirectionIncoming ||
				!sameInviter ||
				existingInv.GroupID != proof.GetGroupId() {
				return connect.NewError(connect.CodePermissionDenied, "invite_id conflicts with an existing invite")
			}
			if existingInv.Status == InviteStatusRevoked {
				return connect.NewError(connect.CodeFailedPrecondition, "group invite has been revoked")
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
			return connect.NewError(connect.CodeFailedPrecondition, "group invite has been revoked or already used")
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
				return connect.NewError(connect.CodeFailedPrecondition, "already a member of this group")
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
			return connect.NewError(connect.CodeResourceExhausted, "too many pending group invites from this inviter")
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
			invProto, protoErr := s.groupInviteRowToProto(superseded, nowMs)
			if protoErr != nil {
				return protoErr
			}
			supEv, supEvErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
			if supEvErr != nil {
				return supEvErr
			}
			brokerEventIDs = append(brokerEventIDs, supEv.ID)
		}

		inviterDisplayName := preInviterDisplayName
		rowInviterNameCT, rowInviterNameNonce := inviterNameCT, inviterNameNonce
		if !bytes.Equal(activeKey.DisplayNameCiphertext, preActiveNameCT) || !bytes.Equal(activeKey.DisplayNameNonce, preActiveNameNonce) {
			activeDisplayName, decErr := s.store.DecryptPeerDisplayName(activeKey.BaseUrlBlindIndex, activeKey.DisplayNameCiphertext, activeKey.DisplayNameNonce)
			if decErr != nil {
				return fmt.Errorf("decrypt active peer display_name: %w", decErr)
			}
			inviterDisplayName = cmp.Or(nameutil.SanitizeTruncate(activeDisplayName), nameutil.SanitizeTruncate(inviteReq.GetInviterDisplayName()))
			var encNameErr error
			rowInviterNameCT, rowInviterNameNonce, encNameErr = s.store.EncryptGroupInviteInviterDisplayName(inviteID, inviterDisplayName)
			if encNameErr != nil {
				return fmt.Errorf("encrypt inviter display_name: %w", encNameErr)
			}
		}
		var encMetaKeyBytes []byte
		if inviteReq.GetEncryptedMetadataKey() != nil {
			var mErr error
			encMetaKeyBytes, mErr = proto.Marshal(inviteReq.GetEncryptedMetadataKey())
			if mErr != nil {
				return fmt.Errorf("marshal encrypted_metadata_key: %w", mErr)
			}
		}
		invRow, insErr := q.InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
			InviteID:                     inviteID,
			GroupID:                      proof.GetGroupId(),
			EncryptedName:                snap.GetEncryptedName(),
			EncryptedMetadataKey:         encMetaKeyBytes,
			Direction:                    inviteDirectionIncoming,
			InviterBaseUrlCiphertext:     inviterURLCT,
			InviterBaseUrlNonce:          inviterURLNonce,
			InviterDisplayNameCiphertext: rowInviterNameCT,
			InviterDisplayNameNonce:      rowInviterNameNonce,
			InviterKeyID:                 proof.GetInviterKeyId(),
			InviteeBaseUrlCiphertext:     inviteeURLCT,
			InviteeBaseUrlNonce:          inviteeURLNonce,
			InviteeDisplayNameCiphertext: inviteeNameCT,
			InviteeDisplayNameNonce:      inviteeNameNonce,
			InviteeKeyID:                 localKey.KeyID,
			ProofCiphertext:              proofCT,
			ProofNonce:                   proofNonce,
			SnapshotCiphertext:           snapCT,
			SnapshotNonce:                snapNonce,
			Status:                       InviteStatusPending,
			ExpiresAt:                    proof.GetExpiresAtUnixMs(),
			CreatedAt:                    nowMs,
			UpdatedAt:                    nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert incoming group invite: %w", insErr)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteReceived(groupInviteProtoFromPlaintext(invRow, inviterDisplayName, localDisplayName, sender.BaseURL, s.publicURL, snap, nowMs)), nowMs)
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
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceDeliverGroupInviteProcedure, localKey, sender.BaseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return signedResp, nil
}

type bootstrappedJoiner struct {
	baseURL       string
	urlCT         []byte
	urlNonce      []byte
	urlBlindIndex []byte
	displayName   string
	nameCT        []byte
	nameNonce     []byte
	suiteID       string
	keyID         string
	pubKey        []byte
}

// DeliverGroupEvent implements PeerService.DeliverGroupEvent.
func (s *Service) DeliverGroupEvent(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	nowMs := s.now().UnixMilli()
	var eventReq wicketv1.DeliverGroupEventRequest
	var bootstrapped *bootstrappedJoiner
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peertransport.VerifyOptions{
			AllowPendingPromotion: true,
			OnUnknownKey: func(cbCtx context.Context, cbEnv *wicketv1.SignedEnvelope, dst proto.Message) (*peertransport.VerifiedPeer, error) {
				evDst, ok := dst.(*wicketv1.DeliverGroupEventRequest)
				if !ok {
					return nil, connect.NewError(connect.CodeInternal, "unexpected group event request type")
				}
				cbLocalKey, keyErr := s.loadActiveServerKey(cbCtx)
				if keyErr != nil {
					return nil, keyErr
				}
				boot, bootErr := s.bootstrapUnknownJoiner(cbCtx, cbEnv, cbLocalKey, nowMs, evDst)
				if bootErr != nil {
					return nil, bootErr
				}
				bootstrapped = boot
				return &peertransport.VerifiedPeer{
					KeyID:        boot.keyID,
					SuiteID:      boot.suiteID,
					PublicKey:    boot.pubKey,
					BaseURL:      boot.baseURL,
					Bootstrapped: true,
				}, nil
			},
		},
		&eventReq,
	)
	if err != nil {
		return nil, err
	}

	actorPubKey := sender.PublicKey
	actorSuiteID := sender.SuiteID
	if env.GetKeyId() != eventReq.GetActorKeyId() {
		if bootstrapped != nil || sender.PeerID == 0 {
			return nil, connect.NewError(connect.CodePermissionDenied, "envelope key_id must match actor_key_id")
		}
		senderKeys, skErr := s.store.Reader().ListPeerKeysByPeerID(ctx, sender.PeerID)
		if skErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "list sender peer keys: %v", skErr).WithCause(skErr)
		}
		actorKeyRow, okActor := findValidPeerKeyByID(senderKeys, eventReq.GetActorKeyId(), s.now().UnixMilli())
		if !okActor {
			return nil, connect.NewError(connect.CodePermissionDenied, "envelope key_id must match actor_key_id")
		}
		actorPubKey = actorKeyRow.PublicKey
		actorSuiteID = actorKeyRow.SuiteID
	}
	if s.groupEventLimiter != nil && !s.groupEventLimiter.Allow(eventReq.GetGroupId()+"\x00"+eventReq.GetActorKeyId(), s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, "too many group events from this member; wait a minute and try again")
	}
	if valErr := validateDeliverGroupEventRequest(&eventReq); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error()).WithCause(valErr)
	}
	if verifyErr := peercrypto.VerifyGroupEvent(s.registry, actorSuiteID, &eventReq, actorPubKey); verifyErr != nil {
		if errors.Is(verifyErr, peercrypto.ErrInvalidGroupEvent) {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid group event: %v", verifyErr).WithCause(verifyErr)
		}
		return nil, connect.Errorf(connect.CodeUnauthenticated, "invalid group event signature: %v", verifyErr).WithCause(verifyErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, eventReq.GetGroupId())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "group conversation not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup group conversation: %v", err).WithCause(err)
	}
	if conv.Kind != "group" {
		return nil, connect.NewError(connect.CodeNotFound, "group conversation not found")
	}
	if conv.LeftAt.Valid {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "this server is no longer a member of the group")
	}

	// Check idempotency early so duplicate deliveries skip freshness/monotonicity/consumed checks.
	existingDup, dupErr := s.store.Reader().GetGroupEventByEventID(ctx, eventReq.GetEventId())
	alreadyExists := dupErr == nil
	if dupErr != nil && !errors.Is(dupErr, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "check duplicate group event: %v", dupErr).WithCause(dupErr)
	}
	if alreadyExists && existingDup.GroupID != conv.PublicID {
		return nil, connect.NewError(connect.CodePermissionDenied, "event_id belongs to a different group")
	}
	convBaseSnap, decSnapErr := s.store.DecryptConversationBaseSnapshot(conv.PublicID, conv.BaseSnapshotCiphertext, conv.BaseSnapshotNonce)
	if decSnapErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt conversation base_snapshot: %v", decSnapErr).WithCause(decSnapErr)
	}
	if !alreadyExists && baseSnapshotIncludesEvent(convBaseSnap, eventReq.GetEventId()) {
		alreadyExists = true
	}

	if !alreadyExists {
		if tsErr := validateEventTimestamp(eventReq.GetTimestampUnixMs(), env.GetTimestampUnix(), nowMs, convBaseSnap); tsErr != nil {
			return nil, tsErr
		}
	}

	// For non-duplicate MEMBER_JOINED from an already-known peer (Case A/B), validate invite_proof now.
	if !alreadyExists && eventReq.GetEventType() == EventMemberJoined && bootstrapped == nil {
		if proofErr := s.verifyMemberJoinedProof(ctx, conv, localKey, &eventReq, nowMs); proofErr != nil {
			return nil, proofErr
		}
	}

	// Pre-encrypt display name and bootstrapped peer fields outside BEGIN IMMEDIATE.
	var selfNameCT, selfNameNonce []byte
	if eventReq.GetEventType() == EventMemberJoined {
		if bootstrapped != nil {
			var encErr error
			bootstrapped.urlCT, bootstrapped.urlNonce, bootstrapped.urlBlindIndex, encErr = s.store.EncryptPeerBaseURL(bootstrapped.baseURL)
			if encErr != nil {
				return nil, connect.Errorf(connect.CodeInternal, "encrypt bootstrapped peer base_url: %v", encErr).WithCause(encErr)
			}
			bootstrapped.nameCT, bootstrapped.nameNonce, encErr = s.store.EncryptPeerDisplayName(bootstrapped.urlBlindIndex, bootstrapped.displayName)
			if encErr != nil {
				return nil, connect.Errorf(connect.CodeInternal, "encrypt bootstrapped peer display_name: %v", encErr).WithCause(encErr)
			}
		} else if selfName := nameutil.Sanitize(eventReq.GetTargetDisplayName()); selfName != "" {
			if senderPeer, spErr := s.store.Reader().GetPeerByID(ctx, sender.PeerID); spErr == nil {
				var encErr error
				selfNameCT, selfNameNonce, encErr = s.store.EncryptPeerDisplayName(senderPeer.BaseUrlBlindIndex, selfName)
				if encErr != nil {
					return nil, connect.Errorf(connect.CodeInternal, "encrypt self-asserted display name: %v", encErr).WithCause(encErr)
				}
			}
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
					return connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
				}
				return fmt.Errorf("verify sender key in tx: %w", keyErr)
			}
			if activeKey.IsBlocked != 0 {
				return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
			}
		}

		currentConv, convErr := q.GetConversationByID(ctx, conv.ID)
		if convErr != nil {
			return fmt.Errorf("reload group conversation: %w", convErr)
		}
		if currentConv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, "this server is no longer a member of the group")
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, currentConv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}

		if existingEv, existsErr := q.GetGroupEventByEventID(ctx, eventReq.GetEventId()); existsErr == nil {
			if existingEv.GroupID != currentConv.PublicID {
				return connect.NewError(connect.CodePermissionDenied, "event_id belongs to a different group")
			}
			if isAdminOrOwner(currentConv.OwnRole) && isActiveGroupMember(members, sender.PeerID, env.GetKeyId()) {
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
		curBaseSnap := convBaseSnap
		if !bytes.Equal(currentConv.BaseSnapshotCiphertext, conv.BaseSnapshotCiphertext) ||
			!bytes.Equal(currentConv.BaseSnapshotNonce, conv.BaseSnapshotNonce) {
			var decCurErr error
			curBaseSnap, decCurErr = s.store.DecryptConversationBaseSnapshot(currentConv.PublicID, currentConv.BaseSnapshotCiphertext, currentConv.BaseSnapshotNonce)
			if decCurErr != nil {
				return fmt.Errorf("decrypt conversation base_snapshot: %w", decCurErr)
			}
		}
		if baseSnapshotIncludesEvent(curBaseSnap, eventReq.GetEventId()) {
			if isAdminOrOwner(currentConv.OwnRole) && isActiveGroupMember(members, sender.PeerID, env.GetKeyId()) {
				snap, snapErr := s.buildSignedSnapshotTx(ctx, q, currentConv, localKey, localDisplayName, nowMs)
				if snapErr != nil {
					return snapErr
				}
				respSnap = snap
			}
			return nil
		}

		if tsErr := validateEventTimestamp(eventReq.GetTimestampUnixMs(), env.GetTimestampUnix(), nowMs, curBaseSnap); tsErr != nil {
			return tsErr
		}

		lastActorTs, lastTsErr := q.GetLatestGroupEventTimestampByActorPeer(ctx, sqlcgen.GetLatestGroupEventTimestampByActorPeerParams{
			GroupID:    currentConv.PublicID,
			ActorKeyID: eventReq.GetActorKeyId(),
			PeerID:     sender.PeerID,
		})
		if lastTsErr != nil {
			return fmt.Errorf("lookup latest actor event timestamp: %w", lastTsErr)
		}
		if lastActorTs > 0 && eventReq.GetTimestampUnixMs() <= lastActorTs {
			return connect.NewError(connect.CodeInvalidArgument, "event timestamp must be strictly greater than actor's previous event")
		}

		foldedBefore, foldBeforeErr := foldConversationTx(ctx, s.store, q, currentConv, localKey.KeyID, nowMs)
		if foldBeforeErr != nil {
			return foldBeforeErr
		}
		if authErr := authorizeEvent(foldedBefore, &eventReq); authErr != nil {
			return connect.NewError(connect.CodePermissionDenied, authErr.Error()).WithCause(authErr)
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
				return connect.NewError(connect.CodeFailedPrecondition, "invite_id has already been used")
			}

			_, _, alreadyMember := rosterLookup(foldedBefore, eventReq.GetActorKeyId())
			if !alreadyMember && len(foldedBefore.Roster) >= MaxGroupMembers {
				return connect.Errorf(connect.CodeFailedPrecondition, "group has reached the %d-member limit", MaxGroupMembers)
			}

			if bootstrapped != nil {
				if bootPersistErr := persistBootstrappedPeerTx(ctx, q, currentConv.ID, bootstrapped, nowMs); bootPersistErr != nil {
					return bootPersistErr
				}
			} else if len(selfNameCT) > 0 {
				activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
				if keyErr == nil && activeKey.IsContact == 0 {
					if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
						DisplayNameCiphertext: selfNameCT,
						DisplayNameNonce:      selfNameNonce,
						UpdatedAt:             nowMs,
						ID:                    activeKey.PeerID,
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
					invProto, protoErr := s.groupInviteRowToProto(updatedInv, nowMs)
					if protoErr != nil {
						return protoErr
					}
					evInv, evInvErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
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
						invProto, protoErr := s.groupInviteRowToProto(updatedInv, nowMs)
						if protoErr != nil {
							return protoErr
						}
						evInv, evInvErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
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

		if insErr := s.insertGroupEventFromReqTx(ctx, q, &eventReq, nowMs); insErr != nil {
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
			localKeys, lkErr := q.ListServerKeys(ctx)
			if lkErr != nil {
				return fmt.Errorf("list local server keys: %w", lkErr)
			}
			if sysEvent := s.remoteEventSystemMessage(ctx, q, &eventReq, members, afterMembers, localKeys); sysEvent != nil {
				sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, currentConv.ID, currentConv.PublicID, sysEvent, nowMs)
				if sysErr != nil {
					return sysErr
				}
				brokerEventIDs = append(brokerEventIDs, sysEvID)
			}
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventIDs = append(brokerEventIDs, ev.ID)

		reloaded, reloadErr := q.GetConversationByID(ctx, currentConv.ID)
		if reloadErr != nil {
			return fmt.Errorf("reload folded group conversation: %w", reloadErr)
		}
		if !reloaded.LeftAt.Valid && isAdminOrOwner(reloaded.OwnRole) {
			if isActiveGroupMember(afterMembers, sender.PeerID, env.GetKeyId()) {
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
	signedResp, err := s.signPeerResponse(env, wicketv1connect.PeerServiceDeliverGroupEventProcedure, localKey, sender.BaseURL, respMsg)
	if err != nil {
		return nil, err
	}
	return signedResp, nil
}

func (s *Service) promotePendingPeerForConversation(ctx context.Context, convID int64, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	if s.controlOutbox == nil {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnavailable, "peer key verification unavailable")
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
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
	}
	if errors.Is(err, controloutbox.ErrPermanent) || peerclient.IsPermanentPeerError(err) {
		return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.Errorf(connect.CodeUnauthenticated, "peer server key verification failed: %v", err).WithCause(err)
	}
	return sqlcgen.Peer{}, sqlcgen.PeerKey{}, connect.Errorf(connect.CodeUnavailable, "peer server key temporarily unreachable: %v", err).WithCause(err)
}

func (s *Service) bootstrapUnknownJoiner(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	localKey store.ServerKey,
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
				return nil, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
			}
			if dst.GetActorKeyId() != env.GetKeyId() {
				return nil, connect.NewError(connect.CodePermissionDenied, "envelope key_id must match actor_key_id")
			}
			if valErr := validateDeliverGroupEventRequest(dst); valErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error()).WithCause(valErr)
			}
			proof := dst.GetInviteProof()
			if proof == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, "MEMBER_JOINED requires invite_proof")
			}

			conv, convErr := s.store.Reader().GetConversationByPublicID(ctx, dst.GetGroupId())
			if convErr != nil {
				if errors.Is(convErr, sql.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, "group conversation not found")
				}
				return nil, connect.Errorf(connect.CodeInternal, "lookup group conversation: %v", convErr).WithCause(convErr)
			}
			if conv.Kind != "group" || conv.LeftAt.Valid {
				return nil, connect.NewError(connect.CodeFailedPrecondition, "group is not active")
			}

			// Verify admin-signed invite_proof BEFORE dialing invitee_base_url.
			if err := s.verifyMemberJoinedProof(ctx, conv, localKey, dst, nowMs); err != nil {
				return nil, err
			}

			inviteeURL, normErr := peerclient.NormalizeBaseURL(proof.GetInviteeBaseUrl())
			if normErr != nil {
				return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid invitee_base_url: %v", normErr).WithCause(normErr)
			}

			// Hard invariant: never overwrite an existing verified peer pinned to a different key.
			if _, lookupErr := s.store.Reader().GetPeerByBaseURLBlindIndex(ctx, s.store.PeerBaseURLBlindIndex(inviteeURL)); lookupErr == nil {
				return nil, connect.NewError(connect.CodePermissionDenied, "base_url is already pinned to a different key")
			} else if !errors.Is(lookupErr, sql.ErrNoRows) {
				return nil, connect.Errorf(connect.CodeInternal, "lookup peer by base_url: %v", lookupErr).WithCause(lookupErr)
			}

			fetchCtx, cancel := context.WithTimeout(ctx, serverKeyFetchTimeout)
			defer cancel()

			verified, fetchErr := s.peerClient.FetchVerifiedServerKey(fetchCtx, inviteeURL, env.GetKeyId())
			if fetchErr != nil {
				if peerclient.IsPermanentPeerError(fetchErr) {
					return nil, connect.Errorf(connect.CodeUnauthenticated, "joiner GetServerKey rejected: %v", fetchErr).WithCause(fetchErr)
				}
				return nil, connect.Errorf(connect.CodeUnavailable, "joiner server temporarily unreachable: %v", fetchErr).WithCause(fetchErr)
			}
			if verified.SuiteID != env.GetSuiteId() {
				return nil, connect.NewError(connect.CodeUnauthenticated, "joiner server key suite mismatch")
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
			return nil, connect.NewError(connect.CodeInvalidArgument, "malformed group event payload")
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid group event signature")
	}
	return bootstrapped, nil
}

func (s *Service) verifyMemberJoinedProof(
	ctx context.Context,
	conv sqlcgen.Conversation,
	localKey store.ServerKey,
	eventReq *wicketv1.DeliverGroupEventRequest,
	nowMs int64,
) error {
	proof := eventReq.GetInviteProof()
	if proof == nil {
		return connect.NewError(connect.CodeInvalidArgument, "MEMBER_JOINED requires invite_proof")
	}
	if proof.GetGroupId() != eventReq.GetGroupId() {
		return connect.NewError(connect.CodeInvalidArgument, "invite_proof group_id mismatch")
	}
	if proof.GetInviteeKeyId() != eventReq.GetActorKeyId() {
		inviteeRow, iErr := s.store.Reader().GetPeerKeyByKeyID(ctx, proof.GetInviteeKeyId())
		actorRow, aErr := s.store.Reader().GetPeerKeyByKeyID(ctx, eventReq.GetActorKeyId())
		if iErr != nil || aErr != nil || inviteeRow.PeerID != actorRow.PeerID || !peertransport.IsPeerKeyValid(inviteeRow, nowMs) || !peertransport.IsPeerKeyValid(actorRow, nowMs) {
			return connect.NewError(connect.CodePermissionDenied, "invite_proof invitee_key_id must match actor_key_id")
		}
	}
	if proof.GetInviteId() == "" {
		return connect.NewError(connect.CodeInvalidArgument, "invite_proof invite_id is required")
	}
	if proof.GetIssuedAtUnixMs() <= 0 || proof.GetIssuedAtUnixMs() >= proof.GetExpiresAtUnixMs() {
		return connect.NewError(connect.CodeInvalidArgument, "invite_proof issued_at_unix_ms must be positive and before expires_at_unix_ms")
	}
	if proof.GetExpiresAtUnixMs()-proof.GetIssuedAtUnixMs() > DefaultInviteTTL.Milliseconds() {
		return connect.NewError(connect.CodeInvalidArgument, "invite_proof lifetime exceeds maximum group invite TTL")
	}
	if proof.GetIssuedAtUnixMs() > nowMs+maxFutureSkewMs {
		return connect.NewError(connect.CodeFailedPrecondition, "invite_proof issued_at_unix_ms is too far in the future")
	}
	if proof.GetExpiresAtUnixMs() <= nowMs {
		return connect.NewError(connect.CodeFailedPrecondition, "invite_proof has expired")
	}

	consumed, err := s.store.Reader().IsGroupInviteConsumed(ctx, sqlcgen.IsGroupInviteConsumedParams{
		GroupID:  conv.PublicID,
		InviteID: proof.GetInviteId(),
	})
	if err != nil {
		return connect.Errorf(connect.CodeInternal, "check consumed invite: %v", err).WithCause(err)
	}
	if consumed {
		return connect.NewError(connect.CodeFailedPrecondition, "invite_id has already been used")
	}

	inviterPubKey, validUntilMs, hasValidUntil, err := s.resolveGroupAdminPublicKey(ctx, conv, localKey, proof.GetInviterKeyId(), nowMs)
	if err != nil {
		return err
	}
	if hasValidUntil && proof.GetIssuedAtUnixMs() > validUntilMs {
		return connect.NewError(connect.CodePermissionDenied, "invite_proof was issued after inviter key expired")
	}
	if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, proof, inviterPubKey); verifyErr != nil {
		return connect.Errorf(connect.CodeUnauthenticated, "invalid invite_proof signature: %v", verifyErr).WithCause(verifyErr)
	}
	return nil
}

func (s *Service) resolveGroupAdminPublicKey(
	ctx context.Context,
	conv sqlcgen.Conversation,
	localKey store.ServerKey,
	adminKeyID string,
	nowMs int64,
) (pubKey []byte, validUntilMs int64, hasValidUntil bool, err error) {
	if adminKeyID == localKey.KeyID {
		if !isAdminOrOwner(conv.OwnRole) {
			return nil, 0, false, connect.NewError(connect.CodePermissionDenied, "local server is not an owner or admin of this group")
		}
		return localKey.PublicKey, 0, false, nil
	}
	if localRow, lkErr := s.store.Reader().GetServerKeyByKeyID(ctx, adminKeyID); lkErr == nil {
		if !isAdminOrOwner(conv.OwnRole) {
			return nil, 0, false, connect.NewError(connect.CodePermissionDenied, "local server is not an owner or admin of this group")
		}
		if !isLocalKeyValid(localRow, nowMs) {
			return nil, 0, false, connect.NewError(connect.CodePermissionDenied, "inviter key grace period has expired")
		}
		if localRow.RetiredAt.Valid {
			return localRow.PublicKey, localRow.RetiredAt.Int64 + peercrypto.KeyRotationGracePeriod.Milliseconds(), true, nil
		}
		return localRow.PublicKey, 0, false, nil
	} else if !errors.Is(lkErr, sql.ErrNoRows) {
		return nil, 0, false, connect.Errorf(connect.CodeInternal, "load local server key: %v", lkErr).WithCause(lkErr)
	}

	members, err := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, 0, false, connect.Errorf(connect.CodeInternal, "list group members: %v", err).WithCause(err)
	}
	if pk, found, pkErr := s.findAdminMemberKey(ctx, members, adminKeyID, nowMs); pkErr != nil {
		return nil, 0, false, pkErr
	} else if found {
		return pk.PublicKey, pk.ValidUntil.Int64, pk.ValidUntil.Valid, nil
	}

	// If adminKeyID is pending verification for this group, promote on demand
	// and re-check its role against the materialized folded state.
	if _, pendErr := s.store.Reader().GetGroupPendingPeer(ctx, sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  adminKeyID,
	}); pendErr == nil {
		_, promotedKey, promErr := s.promotePendingPeerForConversation(ctx, conv.ID, adminKeyID)
		if promErr != nil {
			return nil, 0, false, promErr
		}
		if !peertransport.IsPeerKeyValid(promotedKey, nowMs) {
			return nil, 0, false, connect.NewError(connect.CodePermissionDenied, "inviter key grace period has expired")
		}
		reloadedMembers, relErr := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
		if relErr != nil {
			return nil, 0, false, connect.Errorf(connect.CodeInternal, "reload group members: %v", relErr).WithCause(relErr)
		}
		for _, m := range reloadedMembers {
			if isAdminOrOwner(m.Role) && m.PeerID == promotedKey.PeerID {
				return promotedKey.PublicKey, promotedKey.ValidUntil.Int64, promotedKey.ValidUntil.Valid, nil
			}
		}
	} else if errors.Is(pendErr, sql.ErrNoRows) {
		// Re-check members once in case a concurrent promotion completed
		// between ListGroupMembersWithDetails and GetGroupPendingPeer.
		reloadedMembers, relErr := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
		if relErr != nil {
			return nil, 0, false, connect.Errorf(connect.CodeInternal, "reload group members: %v", relErr).WithCause(relErr)
		}
		if pk, found, pkErr := s.findAdminMemberKey(ctx, reloadedMembers, adminKeyID, nowMs); pkErr != nil {
			return nil, 0, false, pkErr
		} else if found {
			return pk.PublicKey, pk.ValidUntil.Int64, pk.ValidUntil.Valid, nil
		}
	} else {
		return nil, 0, false, connect.Errorf(connect.CodeInternal, "lookup pending admin peer: %v", pendErr).WithCause(pendErr)
	}

	return nil, 0, false, connect.NewError(connect.CodePermissionDenied, "inviter is not a verified owner or admin of this group")
}

func (s *Service) findAdminMemberKey(
	ctx context.Context,
	members []sqlcgen.ListGroupMembersWithDetailsRow,
	adminKeyID string,
	nowMs int64,
) (sqlcgen.PeerKey, bool, error) {
	pk, keyErr := s.store.Reader().GetPeerKeyByKeyID(ctx, adminKeyID)
	if keyErr != nil {
		if errors.Is(keyErr, sql.ErrNoRows) {
			return sqlcgen.PeerKey{}, false, nil
		}
		return sqlcgen.PeerKey{}, false, connect.Errorf(connect.CodeInternal, "load admin public key: %v", keyErr).WithCause(keyErr)
	}
	for _, m := range members {
		if isAdminOrOwner(m.Role) && m.PeerID == pk.PeerID {
			if !peertransport.IsPeerKeyValid(pk, nowMs) {
				return sqlcgen.PeerKey{}, false, connect.NewError(connect.CodePermissionDenied, "inviter key grace period has expired")
			}
			return pk, true, nil
		}
	}
	return sqlcgen.PeerKey{}, false, nil
}

func findPeerKeyByID(keys []sqlcgen.PeerKey, keyID string) (sqlcgen.PeerKey, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return k, true
		}
	}
	return sqlcgen.PeerKey{}, false
}

func findValidPeerKeyByID(keys []sqlcgen.PeerKey, keyID string, nowMs int64) (sqlcgen.PeerKey, bool) {
	k, ok := findPeerKeyByID(keys, keyID)
	if !ok || !peertransport.IsPeerKeyValid(k, nowMs) {
		return sqlcgen.PeerKey{}, false
	}
	return k, true
}

func isLocalKeyValid(k sqlcgen.ServerKey, nowMs int64) bool {
	return !k.RetiredAt.Valid || k.RetiredAt.Int64+peercrypto.KeyRotationGracePeriod.Milliseconds() >= nowMs
}

func isActiveGroupMember(members []sqlcgen.ListGroupMembersWithDetailsRow, peerID int64, keyID string) bool {
	return slices.ContainsFunc(members, func(m sqlcgen.ListGroupMembersWithDetailsRow) bool {
		return (peerID != 0 && m.PeerID == peerID) || m.KeyID == keyID
	})
}

func persistBootstrappedPeerTx(ctx context.Context, q *sqlcgen.Queries, convID int64, b *bootstrappedJoiner, nowMs int64) error {
	if existing, err := q.GetPeerWithKeyByKeyID(ctx, b.keyID); err == nil {
		if !bytes.Equal(existing.BaseUrlBlindIndex, b.urlBlindIndex) {
			return connect.NewError(connect.CodePermissionDenied, "key_id is already pinned to a different base_url")
		}
		if existing.IsContact == 0 && b.displayName != "" {
			if updErr := q.SetPeerSelfAssertedDisplayName(ctx, sqlcgen.SetPeerSelfAssertedDisplayNameParams{
				DisplayNameCiphertext: b.nameCT,
				DisplayNameNonce:      b.nameNonce,
				UpdatedAt:             nowMs,
				ID:                    existing.PeerID,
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

	_, err := q.GetPeerByBaseURLBlindIndex(ctx, b.urlBlindIndex)
	switch {
	case err == nil:
		return connect.NewError(connect.CodePermissionDenied, "base_url is already pinned to a different key")

	case errors.Is(err, sql.ErrNoRows):
		var selfAsserted int64
		if b.displayName != "" {
			selfAsserted = 1
		}
		peerRow, insErr := q.InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrlCiphertext:       b.urlCT,
			BaseUrlNonce:            b.urlNonce,
			BaseUrlBlindIndex:       b.urlBlindIndex,
			DisplayNameCiphertext:   b.nameCT,
			DisplayNameNonce:        b.nameNonce,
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
		return peercrypto.ValidateEncryptedName(req.GetEncryptedName())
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
		return connect.NewError(connect.CodeFailedPrecondition, "group event timestamp is too far in the future")
	}
	if envelopeTsSec > 0 && eventTsMs < envelopeTsSec*1000-maxEventAgePastEnvelopeMs {
		return connect.NewError(connect.CodeFailedPrecondition, "group event timestamp is too old")
	}
	if len(baseSnapBytes) > 0 {
		var baseSnap wicketv1.GroupSnapshot
		if unmarshalDiscardUnknown(baseSnapBytes, &baseSnap) == nil && baseSnap.GetSnapshotAtUnixMs() > 0 {
			if eventTsMs < baseSnap.GetSnapshotAtUnixMs() {
				return connect.NewError(connect.CodeFailedPrecondition, "group event timestamp precedes base snapshot")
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
	localKey store.ServerKey,
	audience string,
	respMsg proto.Message,
) (*wicketv1.SignedEnvelope, error) {
	reqHash, err := peercrypto.RequestHash(reqEnv, procedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash %s request: %v", procedure, err).WithCause(err)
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
		return nil, connect.Errorf(connect.CodeInternal, "sign %s response: %v", procedure, err).WithCause(err)
	}
	return signedResp, nil
}

// deliverGroupInviteTask is the control_outbox handler for RPCTypeDeliverGroupInvite.
func (s *Service) deliverGroupInviteTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var inviteReq wicketv1.DeliverGroupInviteRequest
	if err := unmarshalDiscardUnknown(dc.Payload, &inviteReq); err != nil {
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
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.DeliverGroupInvite(ctx, env)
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
		invProto, protoErr := s.groupInviteRowToProto(updated, nowMs)
		if protoErr != nil {
			return protoErr
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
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
	if err := unmarshalDiscardUnknown(dc.Payload, &eventReq); err != nil {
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
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.DeliverGroupEvent(ctx, env)
		},
	); err != nil {
		return err
	}

	if snap := eventResp.GetSnapshot(); snap != nil && eventReq.GetEventType() == EventMemberJoined {
		localKeys, lkErr := s.store.Reader().ListServerKeys(ctx)
		if lkErr != nil {
			s.logger.Warn("group: list local server keys for admin snapshot reconciliation failed", "group_id", eventReq.GetGroupId(), "error", lkErr)
		} else if containsServerKeyID(localKeys, eventReq.GetActorKeyId()) {
			s.reconcileAdminSnapshot(ctx, dc, &eventReq, snap)
		}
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
		if isMember {
			return true, nil
		}
		if eventReq.GetTargetKeyId() == "" {
			return false, nil
		}
		if dc.PeerKey.KeyID == eventReq.GetTargetKeyId() {
			return true, nil
		}
		peerKeys, pkErr := s.store.Reader().ListPeerKeysByPeerID(ctx, dc.Peer.ID)
		if pkErr != nil {
			return false, fmt.Errorf("list peer keys for event task: %w", pkErr)
		}
		_, matches := findPeerKeyByID(peerKeys, eventReq.GetTargetKeyId())
		return matches, nil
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
		if inv.GroupID != conv.PublicID {
			return false, nil
		}
		if dc.PeerKey.KeyID == inv.InviteeKeyID {
			return true, nil
		}
		peerKeys, pkErr := s.store.Reader().ListPeerKeysByPeerID(ctx, dc.Peer.ID)
		if pkErr != nil {
			return false, fmt.Errorf("list peer keys for revoked invite task: %w", pkErr)
		}
		_, matches := findPeerKeyByID(peerKeys, inv.InviteeKeyID)
		return matches, nil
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
	nowMs := s.now().UnixMilli()
	signerPubKey := dc.PeerKey.PublicKey
	if snap.GetSignerKeyId() != dc.PeerKey.KeyID {
		peerKeys, pkErr := s.store.Reader().ListPeerKeysByPeerID(ctx, dc.Peer.ID)
		if pkErr != nil {
			return
		}
		sk, ok := findValidPeerKeyByID(peerKeys, snap.GetSignerKeyId(), nowMs)
		if !ok {
			return
		}
		signerPubKey = sk.PublicKey
	}
	if err := peercrypto.ValidateEncryptedName(snap.GetEncryptedName()); err != nil {
		return
	}
	if len(snap.GetRoster()) == 0 || len(snap.GetRoster()) > MaxGroupMembers {
		return
	}
	if snap.GetSnapshotAtUnixMs() > nowMs+maxFutureSkewMs {
		s.logger.Warn("group: ignoring future-dated admin snapshot in DeliverGroupEventResponse", "group_id", origReq.GetGroupId())
		return
	}
	signerIsAdminInSnap := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == snap.GetSignerKeyId() && isAdminOrOwner(m.GetRole())
	})
	localKeys, lkErr := s.store.Reader().ListServerKeys(ctx)
	if lkErr != nil {
		return
	}
	joinerInSnap := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return containsServerKeyID(localKeys, m.GetKeyId())
	})
	if !signerIsAdminInSnap || !joinerInSnap {
		return
	}
	if err := peercrypto.VerifyGroupSnapshot(s.registry, snap, signerPubKey); err != nil {
		s.logger.Warn("group: ignoring invalid admin snapshot in DeliverGroupEventResponse", "group_id", origReq.GetGroupId(), "error", err)
		return
	}

	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return
	}
	snapCT, snapNonce, encErr := s.store.EncryptConversationBaseSnapshot(origReq.GetGroupId(), snapBytes)
	if encErr != nil {
		s.logger.Error("group: encrypt reconciled admin snapshot failed", "group_id", origReq.GetGroupId(), "error", encErr)
		return
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	var preCurSnapBytes []byte
	var preConvCT, preConvNonce []byte
	if preConv, preErr := s.store.Reader().GetConversationByPublicID(dbCtx, origReq.GetGroupId()); preErr == nil && preConv.Kind == "group" {
		if b, decErr := s.store.DecryptConversationBaseSnapshot(preConv.PublicID, preConv.BaseSnapshotCiphertext, preConv.BaseSnapshotNonce); decErr != nil {
			s.logger.Error("group: decrypt current base_snapshot failed", "group_id", origReq.GetGroupId(), "error", decErr)
			return
		} else {
			preCurSnapBytes = b
			preConvCT = preConv.BaseSnapshotCiphertext
			preConvNonce = preConv.BaseSnapshotNonce
		}
	}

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

		curSnapBytes := preCurSnapBytes
		if !bytes.Equal(conv.BaseSnapshotCiphertext, preConvCT) || !bytes.Equal(conv.BaseSnapshotNonce, preConvNonce) {
			var decSnapErr error
			curSnapBytes, decSnapErr = s.store.DecryptConversationBaseSnapshot(conv.PublicID, conv.BaseSnapshotCiphertext, conv.BaseSnapshotNonce)
			if decSnapErr != nil {
				return decSnapErr
			}
		}
		if len(curSnapBytes) > 0 {
			var curSnap wicketv1.GroupSnapshot
			if unmarshalDiscardUnknown(curSnapBytes, &curSnap) == nil {
				if snap.GetSnapshotAtUnixMs() < curSnap.GetSnapshotAtUnixMs() {
					return nil
				}
			}
		}

		folded, foldCheckErr := foldConversationTx(dbCtx, s.store, q, conv, dc.LocalKey.KeyID, nowMs)
		if foldCheckErr != nil {
			return foldCheckErr
		}
		signerMember, _, signerKnown := rosterLookup(folded, snap.GetSignerKeyId())
		if !signerKnown || !isAdminOrOwner(signerMember.Role) {
			return nil
		}

		if updErr := q.UpdateGroupBaseSnapshot(dbCtx, sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       snap.GetSnapshotHash(),
			UpdatedAt:              nowMs,
			ID:                     conv.ID,
		}); updErr != nil {
			return updErr
		}

		var preserveOwnJoin *sqlcgen.GroupEvent
		if origReq.GetEventType() == EventMemberJoined && containsServerKeyID(localKeys, origReq.GetActorKeyId()) {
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
			if err := preserveOwnJoinForPendingPeersTx(dbCtx, q, conv.ID, *preserveOwnJoin); err != nil {
				return err
			}
		}

		// If this was our MEMBER_JOINED fan-out, enqueue MEMBER_JOINED to any newly
		// discovered concurrent joiners that were not in our initial invite snapshot.
		if origReq.GetEventType() == EventMemberJoined && containsServerKeyID(localKeys, origReq.GetActorKeyId()) {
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

		ev, evErr := events.InsertTx(dbCtx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

func (s *Service) remoteEventSystemMessage(
	ctx context.Context,
	q *sqlcgen.Queries,
	ev *wicketv1.DeliverGroupEventRequest,
	beforeMembers []sqlcgen.ListGroupMembersWithDetailsRow,
	afterMembers []sqlcgen.ListGroupMembersWithDetailsRow,
	localKeys []sqlcgen.ServerKey,
) *wicketv1.SystemEvent {
	actorPeerID := cmp.Or(s.findMemberPeerID(ctx, q, beforeMembers, ev.GetActorKeyId()), s.findMemberPeerID(ctx, q, afterMembers, ev.GetActorKeyId()))
	switch ev.GetEventType() {
	case EventMemberJoined:
		joinerPeerID := cmp.Or(s.findMemberPeerID(ctx, q, afterMembers, ev.GetActorKeyId()), s.findMemberPeerID(ctx, q, beforeMembers, ev.GetActorKeyId()))
		return &wicketv1.SystemEvent{
			Type:         EventMemberJoined,
			ActorPeerId:  joinerPeerID,
			TargetPeerId: joinerPeerID,
		}
	case EventMemberLeft:
		return &wicketv1.SystemEvent{
			Type:        EventMemberLeft,
			ActorPeerId: actorPeerID,
		}
	case EventMemberRemoved:
		if containsServerKeyID(localKeys, ev.GetTargetKeyId()) {
			return &wicketv1.SystemEvent{
				Type:         EventMemberRemoved,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return &wicketv1.SystemEvent{
			Type:         EventMemberRemoved,
			ActorPeerId:  actorPeerID,
			TargetPeerId: s.findMemberPeerID(ctx, q, beforeMembers, ev.GetTargetKeyId()),
		}
	case EventMemberPromoted:
		if containsServerKeyID(localKeys, ev.GetTargetKeyId()) {
			return &wicketv1.SystemEvent{
				Type:         EventMemberPromoted,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return &wicketv1.SystemEvent{
			Type:         EventMemberPromoted,
			ActorPeerId:  actorPeerID,
			TargetPeerId: s.findMemberPeerID(ctx, q, beforeMembers, ev.GetTargetKeyId()),
		}
	case EventAdminDemoted:
		if containsServerKeyID(localKeys, ev.GetTargetKeyId()) {
			return &wicketv1.SystemEvent{
				Type:         EventAdminDemoted,
				ActorPeerId:  actorPeerID,
				TargetIsSelf: true,
			}
		}
		return &wicketv1.SystemEvent{
			Type:         EventAdminDemoted,
			ActorPeerId:  actorPeerID,
			TargetPeerId: s.findMemberPeerID(ctx, q, beforeMembers, ev.GetTargetKeyId()),
		}
	case EventAdminSteppedDown:
		return &wicketv1.SystemEvent{
			Type:        EventAdminSteppedDown,
			ActorPeerId: actorPeerID,
		}
	case EventGroupRenamed:
		if len(ev.GetEncryptedName()) == 0 {
			return nil
		}
		return &wicketv1.SystemEvent{
			Type:             EventGroupRenamed,
			ActorPeerId:      actorPeerID,
			EncryptedNewName: ev.GetEncryptedName(),
		}
	default:
		return nil
	}
}

func (s *Service) findMemberPeerID(ctx context.Context, q *sqlcgen.Queries, members []sqlcgen.ListGroupMembersWithDetailsRow, keyID string) string {
	for _, m := range members {
		if m.KeyID == keyID {
			return m.PeerPublicID
		}
	}
	if pk, err := q.GetPeerKeyByKeyID(ctx, keyID); err == nil {
		for _, m := range members {
			if m.PeerID == pk.PeerID {
				return m.PeerPublicID
			}
		}
	}
	return ""
}

func preserveOwnJoinForPendingPeersTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	ownJoin sqlcgen.GroupEvent,
) error {
	pending, err := q.ListGroupPendingPeersByConversationID(ctx, convID)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	if _, getErr := q.GetGroupEventByEventID(ctx, ownJoin.EventID); getErr == nil {
		return nil
	} else if !errors.Is(getErr, sql.ErrNoRows) {
		return getErr
	}
	_, err = q.InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
		EventID:                     ownJoin.EventID,
		GroupID:                     ownJoin.GroupID,
		EventType:                   ownJoin.EventType,
		ActorKeyID:                  ownJoin.ActorKeyID,
		TargetKeyID:                 ownJoin.TargetKeyID,
		TargetBaseUrlCiphertext:     ownJoin.TargetBaseUrlCiphertext,
		TargetBaseUrlNonce:          ownJoin.TargetBaseUrlNonce,
		TargetDisplayNameCiphertext: ownJoin.TargetDisplayNameCiphertext,
		TargetDisplayNameNonce:      ownJoin.TargetDisplayNameNonce,
		EncryptedName:               ownJoin.EncryptedName,
		SuccessorKeyID:              ownJoin.SuccessorKeyID,
		InviteID:                    ownJoin.InviteID,
		InviteProofCiphertext:       ownJoin.InviteProofCiphertext,
		InviteProofNonce:            ownJoin.InviteProofNonce,
		EventSignature:              ownJoin.EventSignature,
		TimestampUnixMs:             ownJoin.TimestampUnixMs,
		ReceivedAt:                  ownJoin.ReceivedAt,
	})
	return err
}
