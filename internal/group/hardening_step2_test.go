package group

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func seedGroupMemberWithKey(t *testing.T, st *store.Store, convID int64, baseURL, displayName, role string, nowMs int64) (sqlcgen.Peer, sqlcgen.PeerKey, []byte) {
	t.Helper()

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, displayName)
	if err != nil {
		t.Fatal(err)
	}
	var p sqlcgen.Peer
	var pk sqlcgen.PeerKey
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		p, pErr = q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
			PublicID:              uuid.NewV7().String(),
			BaseUrlCiphertext:     urlCT,
			BaseUrlNonce:          urlNonce,
			BaseUrlBlindIndex:     urlIdx,
			DisplayNameCiphertext: nameCT,
			DisplayNameNonce:      nameNonce,
			SupportedSuites:       suite.ID(),
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if pErr != nil {
			return pErr
		}
		pk, pErr = q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    p.ID,
			SuiteID:   suite.ID(),
			KeyID:     keyID,
			PublicKey: pub,
			CreatedAt: nowMs,
		})
		if pErr != nil {
			return pErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: convID,
			PeerID:         p.ID,
			Role:           role,
			CreatedAt:      nowMs,
		})
	})
	if err != nil {
		t.Fatalf("seedGroupMemberWithKey(%s): %v", displayName, err)
	}
	return p, pk, priv
}

func signEventEnvelope(
	t *testing.T,
	now time.Time,
	suiteID, keyID string,
	priv []byte,
	ev *wicketv1.DeliverGroupEventRequest,
) (*wicketv1.DeliverGroupEventRequest, *wicketv1.SignedEnvelope) {
	t.Helper()
	signedEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), suiteID, priv, ev)
	if err != nil {
		t.Fatalf("SignGroupEvent: %v", err)
	}
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		suiteID,
		keyID,
		priv,
		"https://owner.example.com",
		nil,
		signedEv,
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return signedEv, env
}

func TestDeliverGroupEventValidationAndPreInsertRejection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Hardened"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	_, adminKey, adminPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://admin.example.com", "Admin", RoleAdmin, nowMs)
	_, admin2Key, _ := seedGroupMemberWithKey(t, st, conv.ID, "https://admin2.example.com", "Admin2", RoleAdmin, nowMs)
	_, memberKey, memberPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://member.example.com", "Member", RoleMember, nowMs)

	// Update base_snapshot to include the seeded members.
	var snapBytes []byte
	var snapHash string
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		snap, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Hardened"),
			SnapshotAtUnixMs: nowMs,
			SuiteId:          localKey.SuiteID,
			SignerKeyId:      localKey.KeyID,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
				{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
				{BaseUrl: "https://admin2.example.com", DisplayName: "Admin2", KeyId: admin2Key.KeyID, Role: RoleAdmin},
				{BaseUrl: "https://member.example.com", DisplayName: "Member", KeyId: memberKey.KeyID, Role: RoleMember},
			},
		}, localKey.PrivateKey)
		if sErr != nil {
			return sErr
		}
		snapHash = snap.GetSnapshotHash()
		snapBytes, sErr = proto.Marshal(snap)
		if sErr != nil {
			return sErr
		}
		snapCT, snapNonce, encErr := st.EncryptConversationBaseSnapshot(groupID, snapBytes)
		if encErr != nil {
			return encErr
		}
		return q.UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       snapHash,
			UpdatedAt:              nowMs,
			ID:                     conv.ID,
		})
	})
	if err != nil {
		t.Fatalf("update base_snapshot: %v", err)
	}

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))

	// 1. Invalid UUID for group_id -> CodeInvalidArgument.
	_, badGroupEnv := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         "not-a-uuid",
		EventType:       EventGroupRenamed,
		ActorKeyId:      adminKey.KeyID,
		EncryptedName:   testEncNameInt("Bad"),
		TimestampUnixMs: nowMs,
	})
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), badGroupEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument {
		t.Fatalf("invalid group_id code = %v, want CodeInvalidArgument", connect.CodeOf(rpcErr))
	}

	// 2. Invalid UUID for INVITE_REVOKED invite_id -> CodeInvalidArgument.
	_, badInvEnv := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventInviteRevoked,
		ActorKeyId:      adminKey.KeyID,
		InviteId:        "not-a-uuid",
		TimestampUnixMs: nowMs,
	})
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), badInvEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument {
		t.Fatalf("invalid invite_id code = %v, want CodeInvalidArgument", connect.CodeOf(rpcErr))
	}

	// 2b. Invalid GROUP_RENAMED encrypted_name (too short / oversized) -> CodeInvalidArgument.
	for _, tc := range []struct {
		name    string
		encName []byte
	}{
		{"short encrypted_name", []byte{1, 2, 3}},
		{"overlong encrypted_name", make([]byte, peercrypto.MaxEncryptedNameBytes+1)},
	} {
		badEv := &wicketv1.DeliverGroupEventRequest{
			GroupId:         groupID,
			EventType:       EventGroupRenamed,
			ActorKeyId:      adminKey.KeyID,
			EncryptedName:   tc.encName,
			EventSignature:  []byte{1},
			EventId:         "bad-name-ev",
			TimestampUnixMs: nowMs + 2,
		}
		badNameEnv, signErr := coder.SignMessage(wicketv1connect.PeerServiceDeliverGroupEventProcedure, peercrypto.DirectionRequest, adminKey.SuiteID, adminKey.KeyID, adminPriv, "https://owner.example.com", nil, badEv)
		if signErr != nil {
			t.Fatalf("SignMessage %s: %v", tc.name, signErr)
		}
		if _, rpcErr := svc.DeliverGroupEvent(t.Context(), badNameEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument {
			t.Fatalf("%s code = %v, want CodeInvalidArgument", tc.name, connect.CodeOf(rpcErr))
		}
		if _, lookupErr := st.Reader().GetGroupEventByEventID(t.Context(), badEv.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
			t.Fatalf("%s event was inserted into group_events", tc.name)
		}
	}

	// 3. Mismatched content-addressed event_id -> CodeInvalidArgument, not inserted.
	validEv, _ := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventGroupRenamed,
		ActorKeyId:      adminKey.KeyID,
		EncryptedName:   testEncNameInt("Valid"),
		TimestampUnixMs: nowMs + 1,
	})
	badIDEv := proto.CloneOf(validEv)
	badIDEv.EventId = "wrong-event-id"
	badIDEnv, err := coder.SignMessage(wicketv1connect.PeerServiceDeliverGroupEventProcedure, peercrypto.DirectionRequest, adminKey.SuiteID, adminKey.KeyID, adminPriv, "https://owner.example.com", nil, badIDEv)
	if err != nil {
		t.Fatalf("SignMessage badID: %v", err)
	}
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), badIDEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument {
		t.Fatalf("mismatched event_id code = %v, want CodeInvalidArgument", connect.CodeOf(rpcErr))
	}

	// 4. Timestamp bounds: future (> now + 5m), stale (< env - 7d), pre-snapshot (< baseSnap.SnapshotAtUnixMs).
	for _, tc := range []struct {
		name string
		ts   int64
	}{
		{"future", nowMs + int64(5*time.Minute/time.Millisecond) + 1},
		{"stale", nowMs - int64(7*24*time.Hour/time.Millisecond) - 1000},
		{"pre-snapshot", nowMs - 1},
	} {
		ev, env := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
			GroupId:         groupID,
			EventType:       EventGroupRenamed,
			ActorKeyId:      adminKey.KeyID,
			EncryptedName:   testEncNameInt(tc.name),
			TimestampUnixMs: tc.ts,
		})
		if _, rpcErr := svc.DeliverGroupEvent(t.Context(), env); connect.CodeOf(rpcErr) != connect.CodeFailedPrecondition {
			t.Fatalf("%s event code = %v, want CodeFailedPrecondition", tc.name, connect.CodeOf(rpcErr))
		}
		if _, lookupErr := st.Reader().GetGroupEventByEventID(t.Context(), ev.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
			t.Fatalf("%s event was inserted into group_events", tc.name)
		}
	}

	// 5. Deliver events from the same actor:
	//    - replaying the same event_id succeeds idempotently
	//    - backdated event (ts <= actor's latest event) is rejected with CodeInvalidArgument
	newerEv, newerEnv := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventGroupRenamed,
		ActorKeyId:      adminKey.KeyID,
		EncryptedName:   testEncNameInt("Renamed Newer"),
		TimestampUnixMs: nowMs + 101,
	})
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), newerEnv); rpcErr != nil {
		t.Fatalf("newer event (ts+1): %v", rpcErr)
	}
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), newerEnv); rpcErr != nil {
		t.Fatalf("idempotent replay of %s: %v", newerEv.GetEventId(), rpcErr)
	}

	olderEv, olderEnv := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventGroupRenamed,
		ActorKeyId:      adminKey.KeyID,
		EncryptedName:   testEncNameInt("Renamed Older"),
		TimestampUnixMs: nowMs + 100,
	})
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), olderEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument {
		t.Fatalf("backdated older event (ts) code = %v, want CodeInvalidArgument (err=%v)", connect.CodeOf(rpcErr), rpcErr)
	}
	if _, lookupErr := st.Reader().GetGroupEventByEventID(t.Context(), olderEv.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("backdated event %s should not be persisted (err=%v)", olderEv.GetEventId(), lookupErr)
	}

	// 6. Unauthorized events (pre-insert rejection with CodePermissionDenied).
	unauthCases := []struct {
		name string
		key  sqlcgen.PeerKey
		priv []byte
		ev   *wicketv1.DeliverGroupEventRequest
	}{
		{
			name: "admin cannot demote owner",
			key:  adminKey,
			priv: adminPriv,
			ev: &wicketv1.DeliverGroupEventRequest{
				GroupId:         groupID,
				EventType:       EventAdminDemoted,
				ActorKeyId:      adminKey.KeyID,
				TargetKeyId:     localKey.KeyID,
				TimestampUnixMs: nowMs + 200,
			},
		},
		{
			name: "admin cannot remove other admin",
			key:  adminKey,
			priv: adminPriv,
			ev: &wicketv1.DeliverGroupEventRequest{
				GroupId:         groupID,
				EventType:       EventMemberRemoved,
				ActorKeyId:      adminKey.KeyID,
				TargetKeyId:     admin2Key.KeyID,
				TimestampUnixMs: nowMs + 201,
			},
		},
		{
			name: "member cannot rename",
			key:  memberKey,
			priv: memberPriv,
			ev: &wicketv1.DeliverGroupEventRequest{
				GroupId:         groupID,
				EventType:       EventGroupRenamed,
				ActorKeyId:      memberKey.KeyID,
				EncryptedName:   testEncNameInt("Member Rename"),
				TimestampUnixMs: nowMs + 202,
			},
		},
	}
	for _, tc := range unauthCases {
		ev, env := signEventEnvelope(t, now, tc.key.SuiteID, tc.key.KeyID, tc.priv, tc.ev)
		if _, rpcErr := svc.DeliverGroupEvent(t.Context(), env); connect.CodeOf(rpcErr) != connect.CodePermissionDenied {
			t.Fatalf("%s code = %v, want CodePermissionDenied", tc.name, connect.CodeOf(rpcErr))
		}
		if _, lookupErr := st.Reader().GetGroupEventByEventID(t.Context(), ev.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
			t.Fatalf("%s polluted group_events", tc.name)
		}
	}
}

func TestDemoteGroupAdminAndInviteRevokedEndToEnd(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Roles"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	adminPeer, adminKey, adminPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://admin.example.com", "Bob", RoleMember, nowMs)
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		snap, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Roles"),
			SnapshotAtUnixMs: nowMs,
			SuiteId:          localKey.SuiteID,
			SignerKeyId:      localKey.KeyID,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
				{BaseUrl: "https://admin.example.com", DisplayName: "Bob", KeyId: adminKey.KeyID, Role: RoleMember},
			},
		}, localKey.PrivateKey)
		if sErr != nil {
			return sErr
		}
		b, mErr := proto.Marshal(snap)
		if mErr != nil {
			return mErr
		}
		snapCT, snapNonce, encErr := st.EncryptConversationBaseSnapshot(groupID, b)
		if encErr != nil {
			return encErr
		}
		return q.UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       snap.GetSnapshotHash(),
			UpdatedAt:              nowMs,
			ID:                     conv.ID,
		})
	})
	if err != nil {
		t.Fatalf("seed base_snapshot: %v", err)
	}

	// Owner promotes Bob -> admin, then demotes Bob -> member.
	if _, promErr := svc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         adminPeer.PublicID,
	}); promErr != nil {
		t.Fatalf("PromoteGroupMember: %v", promErr)
	}
	if _, demErr := svc.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: groupID,
		PeerId:         adminPeer.PublicID,
	}); demErr != nil {
		t.Fatalf("DemoteGroupAdmin: %v", demErr)
	}
	members, err := svc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	for _, m := range members.GetMembers() {
		if m.GetKeyId() == adminKey.KeyID && m.GetRole() != RoleMember {
			t.Fatalf("Bob role after demote = %q, want member", m.GetRole())
		}
	}

	// Demoting a member (not an admin) fails with CodeFailedPrecondition.
	if _, demErr := svc.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: groupID,
		PeerId:         adminPeer.PublicID,
	}); connect.CodeOf(demErr) != connect.CodeFailedPrecondition {
		t.Fatalf("DemoteGroupAdmin(member) code = %v, want CodeFailedPrecondition", connect.CodeOf(demErr))
	}

	// Re-promote Bob so he can deliver INVITE_REVOKED for a pending invite.
	if _, promErr := svc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         adminPeer.PublicID,
	}); promErr != nil {
		t.Fatalf("re-PromoteGroupMember: %v", promErr)
	}

	revokedInviteID := uuid.NewV7().String()
	inviterCT, inviterNonce, err := st.EncryptGroupInviteInviterBaseURL(revokedInviteID, "https://owner.example.com")
	if err != nil {
		t.Fatal(err)
	}
	inviterNameCT, inviterNameNonce, err := st.EncryptGroupInviteInviterDisplayName(revokedInviteID, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	inviteeCT, inviteeNonce, err := st.EncryptGroupInviteInviteeBaseURL(revokedInviteID, "https://newbie.example.com")
	if err != nil {
		t.Fatal(err)
	}
	inviteeNameCT, inviteeNameNonce, err := st.EncryptGroupInviteInviteeDisplayName(revokedInviteID, "Newbie")
	if err != nil {
		t.Fatal(err)
	}
	proofCT, proofNonce, err := st.EncryptGroupInviteProof(revokedInviteID, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	invSnapCT, invSnapNonce, err := st.EncryptGroupInviteSnapshot(revokedInviteID, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
		InviteID:                     revokedInviteID,
		GroupID:                      groupID,
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     inviterCT,
		InviterBaseUrlNonce:          inviterNonce,
		InviterDisplayNameCiphertext: inviterNameCT,
		InviterDisplayNameNonce:      inviterNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     inviteeCT,
		InviteeBaseUrlNonce:          inviteeNonce,
		InviteeDisplayNameCiphertext: inviteeNameCT,
		InviteeDisplayNameNonce:      inviteeNameNonce,
		InviteeKeyID:                 "newbie-key",
		ProofCiphertext:              proofCT,
		ProofNonce:                   proofNonce,
		SnapshotCiphertext:           invSnapCT,
		SnapshotNonce:                invSnapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    nowMs + int64(time.Hour/time.Millisecond),
		CreatedAt:                    nowMs,
		UpdatedAt:                    nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupInvite: %v", err)
	}

	_, revEnv := signEventEnvelope(t, now, adminKey.SuiteID, adminKey.KeyID, adminPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventInviteRevoked,
		ActorKeyId:      adminKey.KeyID,
		InviteId:        revokedInviteID,
		TimestampUnixMs: nowMs + 50,
	})
	if _, rpcErr := svc.DeliverGroupEvent(t.Context(), revEnv); rpcErr != nil {
		t.Fatalf("DeliverGroupEvent(INVITE_REVOKED): %v", rpcErr)
	}

	invAfter, err := st.Reader().GetGroupInviteByInviteID(t.Context(), revokedInviteID)
	if err != nil {
		t.Fatalf("GetGroupInviteByInviteID: %v", err)
	}
	if invAfter.Status != InviteStatusRevoked {
		t.Fatalf("invite status after INVITE_REVOKED = %q, want revoked", invAfter.Status)
	}
	consumed, err := st.Reader().IsGroupInviteConsumed(t.Context(), sqlcgen.IsGroupInviteConsumedParams{
		GroupID:  groupID,
		InviteID: revokedInviteID,
	})
	if err != nil || !consumed {
		t.Fatalf("revoked invite not marked consumed: consumed=%v err=%v", consumed, err)
	}
}

func TestSnapshotFreshnessDescendantChainingAnd200EventCompaction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Compact"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}
	initialHash := conv.BaseSnapshotHash
	if initialHash == "" {
		t.Fatal("CreateGroup did not persist base_snapshot_hash")
	}

	// Insert 200 post-snapshot events and trigger compaction.
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		for i := range CompactionEventThreshold {
			evReq, signErr := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), localKey.SuiteID, localKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
				GroupId:         groupID,
				EventType:       EventGroupRenamed,
				ActorKeyId:      localKey.KeyID,
				EncryptedName:   testEncNameInt(fmt.Sprintf("Name %03d", i)),
				TimestampUnixMs: nowMs + int64(i+1),
			})
			if signErr != nil {
				return signErr
			}
			if insErr := svc.insertGroupEventFromReqTx(t.Context(), q, evReq, nowMs+int64(i+1)); insErr != nil {
				return insErr
			}
		}
		return svc.compactGroupSnapshotIfNeededTx(t.Context(), q, conv.ID, localKey, nowMs+10)
	})
	if err != nil {
		t.Fatalf("compactGroupSnapshotIfNeededTx: %v", err)
	}

	afterCompact, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after compact: %v", err)
	}
	if afterCompact.BaseSnapshotHash == "" || afterCompact.BaseSnapshotHash == initialHash {
		t.Fatalf("base_snapshot_hash did not advance on compaction: got %q, initial %q", afterCompact.BaseSnapshotHash, initialHash)
	}
	afterCompactSnapBytes, decErr := st.DecryptConversationBaseSnapshot(afterCompact.PublicID, afterCompact.BaseSnapshotCiphertext, afterCompact.BaseSnapshotNonce)
	if decErr != nil {
		t.Fatalf("decrypt compacted snapshot: %v", decErr)
	}
	var compactedSnap wicketv1.GroupSnapshot
	if unmErr := unmarshalDiscardUnknown(afterCompactSnapBytes, &compactedSnap); unmErr != nil {
		t.Fatalf("unmarshal compacted snapshot: %v", unmErr)
	}
	if compactedSnap.GetPrevSnapshotHash() != initialHash {
		t.Fatalf("compacted prev_snapshot_hash = %q, want %q", compactedSnap.GetPrevSnapshotHash(), initialHash)
	}
	if compactedSnap.GetSnapshotAtUnixMs() < nowMs+int64(CompactionEventThreshold) {
		t.Fatalf("compacted snapshot_at_unix_ms = %d, want >= %d", compactedSnap.GetSnapshotAtUnixMs(), nowMs+int64(CompactionEventThreshold))
	}
	if len(compactedSnap.GetIncludedEventIds()) > peercrypto.MaxSnapshotIncludedEventIDs {
		t.Fatalf("len(included_event_ids) = %d, want <= %d", len(compactedSnap.GetIncludedEventIds()), peercrypto.MaxSnapshotIncludedEventIDs)
	}
	remainingEvents, err := st.Reader().CountGroupEventsByGroupID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("CountGroupEventsByGroupID: %v", err)
	}
	if remainingEvents != 0 {
		t.Fatalf("remaining group_events after compaction = %d, want 0", remainingEvents)
	}

	// Verify reconcileAdminSnapshot rejects future snapshots and accepts valid
	// descendant snapshots from an admin while pruning older events.
	adminPeer, adminKey, adminPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://admin.example.com", "Admin", RoleAdmin, nowMs)
	dc := controloutbox.DeliveryContext{
		Peer:     adminPeer,
		PeerKey:  adminKey,
		LocalKey: localKey,
	}
	origJoin := &wicketv1.DeliverGroupEventRequest{
		GroupId:    groupID,
		EventType:  EventMemberJoined,
		ActorKeyId: localKey.KeyID,
	}

	// Future snapshot (> now + 5m) must be ignored.
	futureSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Future"),
		SnapshotAtUnixMs: nowMs + int64(5*time.Minute/time.Millisecond) + 5000,
		SuiteId:          adminKey.SuiteID,
		SignerKeyId:      adminKey.KeyID,
		PrevSnapshotHash: afterCompact.BaseSnapshotHash,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
		},
	}, adminPriv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(future): %v", err)
	}
	svc.reconcileAdminSnapshot(t.Context(), dc, origJoin, futureSnap)

	checkFuture, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after future snap: %v", err)
	}
	if checkFuture.BaseSnapshotHash != afterCompact.BaseSnapshotHash {
		t.Fatal("future-dated snapshot unexpectedly replaced base_snapshot")
	}

	// Insert an old event at nowMs + 250, then reconcile with a valid snapshot at nowMs + 300.
	oldEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), localKey.SuiteID, localKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventGroupRenamed,
		ActorKeyId:      localKey.KeyID,
		EncryptedName:   testEncNameInt("Old Pre-Reconcile"),
		TimestampUnixMs: nowMs + 250,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(old): %v", err)
	}
	if insErr := svc.insertGroupEventFromReqTx(t.Context(), st.Writer(), oldEv, nowMs+250); insErr != nil {
		t.Fatalf("svc.insertGroupEventFromReqTx(old): %v", insErr)
	}

	// Seed admin in base_snapshot first so admin is a known admin in folded state.
	var seededAdminSnapHash string
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		snapWithAdmin, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Compact"),
			SnapshotAtUnixMs: compactedSnap.GetSnapshotAtUnixMs(),
			SuiteId:          localKey.SuiteID,
			SignerKeyId:      localKey.KeyID,
			PrevSnapshotHash: afterCompact.BaseSnapshotHash,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
				{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
			},
		}, localKey.PrivateKey)
		if sErr != nil {
			return sErr
		}
		seededAdminSnapHash = snapWithAdmin.GetSnapshotHash()
		b, mErr := proto.Marshal(snapWithAdmin)
		if mErr != nil {
			return mErr
		}
		snapCT, snapNonce, encErr := st.EncryptConversationBaseSnapshot(groupID, b)
		if encErr != nil {
			return encErr
		}
		return q.UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       seededAdminSnapHash,
			UpdatedAt:              compactedSnap.GetSnapshotAtUnixMs(),
			ID:                     conv.ID,
		})
	})
	if err != nil {
		t.Fatalf("seed admin base_snapshot: %v", err)
	}

	descSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Descendant"),
		SnapshotAtUnixMs: nowMs + 300,
		SuiteId:          adminKey.SuiteID,
		SignerKeyId:      adminKey.KeyID,
		PrevSnapshotHash: seededAdminSnapHash,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
		},
	}, adminPriv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(descendant): %v", err)
	}
	svc.reconcileAdminSnapshot(t.Context(), dc, origJoin, descSnap)

	afterReconcile, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after reconcile: %v", err)
	}
	if afterReconcile.BaseSnapshotHash != descSnap.GetSnapshotHash() {
		t.Fatalf("base_snapshot_hash after reconcile = %q, want %q", afterReconcile.BaseSnapshotHash, descSnap.GetSnapshotHash())
	}
	if _, lookupErr := st.Reader().GetGroupEventByEventID(t.Context(), oldEv.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("old event was not pruned after accepting newer snapshot: err=%v", lookupErr)
	}

	// Verify a regular member in folded state cannot replace base_snapshot even with matching prev_snapshot_hash.
	memberPeer, memberKey, memberPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://member.example.com", "Member", RoleMember, nowMs)
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		snapWithMember, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Descendant"),
			SnapshotAtUnixMs: nowMs + 310,
			SuiteId:          localKey.SuiteID,
			SignerKeyId:      localKey.KeyID,
			PrevSnapshotHash: afterReconcile.BaseSnapshotHash,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
				{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
				{BaseUrl: "https://member.example.com", DisplayName: "Member", KeyId: memberKey.KeyID, Role: RoleMember},
			},
		}, localKey.PrivateKey)
		if sErr != nil {
			return sErr
		}
		b, mErr := proto.Marshal(snapWithMember)
		if mErr != nil {
			return mErr
		}
		snapCT, snapNonce, encErr := st.EncryptConversationBaseSnapshot(groupID, b)
		if encErr != nil {
			return encErr
		}
		return q.UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       snapWithMember.GetSnapshotHash(),
			UpdatedAt:              nowMs + 310,
			ID:                     conv.ID,
		})
	})
	if err != nil {
		t.Fatalf("seed snapWithMember: %v", err)
	}
	beforeMemberAttempt, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID before member attempt: %v", err)
	}
	rogueMemberSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Hijacked"),
		SnapshotAtUnixMs: nowMs + 320,
		SuiteId:          memberKey.SuiteID,
		SignerKeyId:      memberKey.KeyID,
		PrevSnapshotHash: beforeMemberAttempt.BaseSnapshotHash,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleMember},
			{BaseUrl: "https://member.example.com", DisplayName: "Member", KeyId: memberKey.KeyID, Role: RoleOwner},
		},
	}, memberPriv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(rogueMember): %v", err)
	}
	svc.reconcileAdminSnapshot(t.Context(), controloutbox.DeliveryContext{
		Peer:     memberPeer,
		PeerKey:  memberKey,
		LocalKey: localKey,
	}, origJoin, rogueMemberSnap)
	afterMemberAttempt, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after member attempt: %v", err)
	}
	if afterMemberAttempt.BaseSnapshotHash != beforeMemberAttempt.BaseSnapshotHash {
		t.Fatal("regular member snapshot unexpectedly replaced base_snapshot")
	}

	// Verify a non-roster signer with a matching prev_snapshot_hash is rejected.
	outsiderPeer, outsiderKey, outsiderPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://outsider.example.com", "Outsider", RoleMember, nowMs)
	outsiderSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Outsider Hijack"),
		SnapshotAtUnixMs: nowMs + 330,
		SuiteId:          outsiderKey.SuiteID,
		SignerKeyId:      outsiderKey.KeyID,
		PrevSnapshotHash: beforeMemberAttempt.BaseSnapshotHash,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: "https://outsider.example.com", DisplayName: "Outsider", KeyId: outsiderKey.KeyID, Role: RoleAdmin},
		},
	}, outsiderPriv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(outsider): %v", err)
	}
	svc.reconcileAdminSnapshot(t.Context(), controloutbox.DeliveryContext{
		Peer:     outsiderPeer,
		PeerKey:  outsiderKey,
		LocalKey: localKey,
	}, origJoin, outsiderSnap)
	afterOutsiderAttempt, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after outsider attempt: %v", err)
	}
	if afterOutsiderAttempt.BaseSnapshotHash != beforeMemberAttempt.BaseSnapshotHash {
		t.Fatal("non-roster signer snapshot unexpectedly replaced base_snapshot")
	}

	// Verify a removed former admin (still in base_snapshot, removed via folded event)
	// with a matching prev_snapshot_hash is rejected.
	removeAdminEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), localKey.SuiteID, localKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventMemberRemoved,
		ActorKeyId:      localKey.KeyID,
		TargetKeyId:     adminKey.KeyID,
		TimestampUnixMs: nowMs + 340,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(remove admin): %v", err)
	}
	if insErr := svc.insertGroupEventFromReqTx(t.Context(), st.Writer(), removeAdminEv, nowMs+340); insErr != nil {
		t.Fatalf("svc.insertGroupEventFromReqTx(remove admin): %v", insErr)
	}
	removedAdminSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Removed Admin Hijack"),
		SnapshotAtUnixMs: nowMs + 350,
		SuiteId:          adminKey.SuiteID,
		SignerKeyId:      adminKey.KeyID,
		PrevSnapshotHash: beforeMemberAttempt.BaseSnapshotHash,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
		},
	}, adminPriv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(removedAdmin): %v", err)
	}
	svc.reconcileAdminSnapshot(t.Context(), dc, origJoin, removedAdminSnap)
	afterRemovedAdminAttempt, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID after removed admin attempt: %v", err)
	}
	if afterRemovedAdminAttempt.BaseSnapshotHash != beforeMemberAttempt.BaseSnapshotHash {
		t.Fatal("removed admin snapshot unexpectedly replaced base_snapshot")
	}
}

func TestNextLocalEventTimestampMonotonicAfterCompaction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Monotonic"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	// Compact at snapAt = nowMs + 200 so group_events is empty while base_snapshot
	// carries snapshot_at_unix_ms = nowMs + 200.
	snapAt := nowMs + int64(CompactionEventThreshold)
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		for i := range CompactionEventThreshold {
			evReq, signErr := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), localKey.SuiteID, localKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
				GroupId:         groupID,
				EventType:       EventGroupRenamed,
				ActorKeyId:      localKey.KeyID,
				EncryptedName:   testEncNameInt(fmt.Sprintf("M %03d", i)),
				TimestampUnixMs: nowMs + int64(i+1),
			})
			if signErr != nil {
				return signErr
			}
			if insErr := svc.insertGroupEventFromReqTx(t.Context(), q, evReq, nowMs+int64(i+1)); insErr != nil {
				return insErr
			}
		}
		return svc.compactGroupSnapshotIfNeededTx(t.Context(), q, conv.ID, localKey, nowMs)
	})
	if err != nil {
		t.Fatalf("compactGroupSnapshotIfNeededTx: %v", err)
	}

	compactedConv, err := st.Reader().GetConversationByID(t.Context(), conv.ID)
	if err != nil {
		t.Fatalf("GetConversationByID: %v", err)
	}

	for _, tc := range []struct {
		name  string
		nowMs int64
		want  int64
	}{
		{"before snapshot", nowMs, snapAt + 1},
		{"equal to snapshot", snapAt, snapAt + 1},
		{"after snapshot", snapAt + 10, snapAt + 10},
	} {
		ts, tsErr := nextLocalEventTimestampTx(t.Context(), st, st.Reader(), compactedConv, localKey.KeyID, tc.nowMs)
		if tsErr != nil {
			t.Fatalf("%s: nextLocalEventTimestampTx error: %v", tc.name, tsErr)
		}
		if ts != tc.want {
			t.Fatalf("%s: nextLocalEventTimestampTx = %d, want %d", tc.name, ts, tc.want)
		}
	}
}

func TestVerifyMemberJoinedProofRejectsExpiredKeysAndExcessTTL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localK1 := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("KeyExpiry"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	_, adminK1, adminK1Priv := seedGroupMemberWithKey(t, st, conv.ID, "https://admin.example.com", "Admin", RoleAdmin, nowMs)
	graceMs := peercrypto.KeyRotationGracePeriod.Milliseconds()
	validUntilMs := nowMs + graceMs

	// Retire peer admin K1 with valid_until = nowMs + grace.
	if err = st.Writer().SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
		ValidUntil: sql.NullInt64{Int64: validUntilMs, Valid: true},
		KeyID:      adminK1.KeyID,
	}); err != nil {
		t.Fatalf("SetPeerKeyValidUntil: %v", err)
	}

	// Retire local K1 and insert local K2 so local K1 has retired_at = nowMs.
	suite, err := peercrypto.DefaultRegistry().Get(localK1.SuiteID)
	if err != nil {
		t.Fatal(err)
	}
	localK2Pub, localK2Priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	localK2ID := peercrypto.KeyID(suite.ID(), localK2Pub)
	localK2PrivCT, localK2PrivNonce, err := st.EncryptServerPrivateKey(localK2ID, localK2Priv)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if _, retErr := q.RetireServerKey(t.Context(), sqlcgen.RetireServerKeyParams{
			RetiredAt: sql.NullInt64{Int64: nowMs, Valid: true},
			ID:        localK1.ID,
		}); retErr != nil {
			return retErr
		}
		_, insErr := q.InsertServerKey(t.Context(), sqlcgen.InsertServerKeyParams{
			SuiteID:              suite.ID(),
			KeyID:                localK2ID,
			PublicKey:            localK2Pub,
			PrivateKeyCiphertext: localK2PrivCT,
			PrivateKeyNonce:      localK2PrivNonce,
			IsActive:             1,
			CreatedAt:            nowMs,
		})
		return insErr
	}); err != nil {
		t.Fatalf("rotate local key in test: %v", err)
	}
	localK2 := store.ServerKey{
		SuiteID:    suite.ID(),
		KeyID:      localK2ID,
		PublicKey:  localK2Pub,
		PrivateKey: localK2Priv,
	}

	makeJoinReq := func(inviterSuite, inviterKeyID string, inviterPriv []byte, issuedAt, expiresAt int64) *wicketv1.DeliverGroupEventRequest {
		t.Helper()
		inviteePub, _, genErr := suite.GenerateKey()
		if genErr != nil {
			t.Fatal(genErr)
		}
		inviteeKeyID := peercrypto.KeyID(suite.ID(), inviteePub)
		proof, signErr := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
			InviteId:        uuid.NewV7().String(),
			GroupId:         groupID,
			InviterKeyId:    inviterKeyID,
			InviteeKeyId:    inviteeKeyID,
			InviteeBaseUrl:  "https://joiner.example.com",
			SuiteId:         inviterSuite,
			IssuedAtUnixMs:  issuedAt,
			ExpiresAtUnixMs: expiresAt,
		}, inviterPriv)
		if signErr != nil {
			t.Fatalf("SignGroupInviteProof: %v", signErr)
		}
		return &wicketv1.DeliverGroupEventRequest{
			GroupId:     groupID,
			EventType:   EventMemberJoined,
			ActorKeyId:  inviteeKeyID,
			InviteProof: proof,
		}
	}

	// 1. Peer admin K1 inside grace with valid TTL -> accepted.
	insidePeer := makeJoinReq(adminK1.SuiteID, adminK1.KeyID, adminK1Priv, nowMs, nowMs+DefaultInviteTTL.Milliseconds())
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, insidePeer, nowMs); err != nil {
		t.Fatalf("peer K1 inside grace rejected: %v", err)
	}

	// 2. Peer admin K1 after grace ends -> rejected with PermissionDenied.
	afterGraceMs := validUntilMs + 1
	afterPeer := makeJoinReq(adminK1.SuiteID, adminK1.KeyID, adminK1Priv, afterGraceMs, afterGraceMs+time.Hour.Milliseconds())
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, afterPeer, afterGraceMs); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("peer K1 after grace = %v, want PermissionDenied", err)
	}

	// 3. Peer admin K1 with issued_at > valid_until (even while check nowMs <= validUntilMs) -> rejected.
	issuedAfterExpiry := makeJoinReq(adminK1.SuiteID, adminK1.KeyID, adminK1Priv, validUntilMs+1, validUntilMs+time.Hour.Milliseconds())
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, issuedAfterExpiry, validUntilMs); err == nil {
		t.Fatal("expected proof issued after peer K1 valid_until to be rejected")
	}

	// 4. Local retired K1 inside grace -> accepted; after grace -> rejected.
	insideLocal := makeJoinReq(localK1.SuiteID, localK1.KeyID, localK1.PrivateKey, nowMs, nowMs+time.Hour.Milliseconds())
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, insideLocal, nowMs); err != nil {
		t.Fatalf("local K1 inside grace rejected: %v", err)
	}
	afterLocal := makeJoinReq(localK1.SuiteID, localK1.KeyID, localK1.PrivateKey, afterGraceMs, afterGraceMs+time.Hour.Milliseconds())
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, afterLocal, afterGraceMs); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("local K1 after grace = %v, want PermissionDenied", err)
	}

	// 5. Proof lifetime exceeding DefaultInviteTTL -> rejected with InvalidArgument.
	excessTTL := makeJoinReq(localK2.SuiteID, localK2.KeyID, localK2.PrivateKey, nowMs, nowMs+DefaultInviteTTL.Milliseconds()+1)
	if err = svc.verifyMemberJoinedProof(t.Context(), conv, localK2, excessTTL, nowMs); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("excess TTL proof = %v, want InvalidArgument", err)
	}
}

func TestPruneControlOutboxRemovesQueuedSKDistributions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	_, st, _ := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp := uuid.NewV7().String()
	otherGroupID := uuid.NewV7().String()
	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  createResp,
		OwnRole:   RoleOwner,
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerRow, _, _ := seedGroupMemberWithKey(t, st, conv.ID, "https://member.example.com", "Member", RoleMember, nowMs)

	enqueue := func(groupID, distID string) {
		t.Helper()
		payload, mErr := proto.Marshal(&wicketv1.DeliverSenderKeyDistributionRequest{
			GroupId:        groupID,
			DistributionId: distID,
			SentAtUnixMs:   nowMs,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		enc, encErr := controloutbox.EncryptPayload(st, controloutbox.RPCTypeDeliverSenderKeyDistribution, peerRow.ID, distID, payload)
		if encErr != nil {
			t.Fatal(encErr)
		}
		if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			_, eErr := controloutbox.EnqueueEncryptedTx(
				t.Context(),
				q,
				controloutbox.RPCTypeDeliverSenderKeyDistribution,
				peerRow.ID,
				distID,
				enc,
				nowMs,
				controloutbox.DefaultMaxRetryWindow,
			)
			return eErr
		}); txErr != nil {
			t.Fatal(txErr)
		}
	}

	targetDist := uuid.NewV7().String()
	otherDist := uuid.NewV7().String()
	enqueue(createResp, targetDist)
	enqueue(otherGroupID, otherDist)

	if err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		return pruneControlOutboxForGroupPeerTx(t.Context(), st, q, createResp, peerRow.ID)
	}); err != nil {
		t.Fatalf("pruneControlOutboxForGroupPeerTx: %v", err)
	}

	rows, err := st.Reader().ListControlOutboxByPeerID(t.Context(), peerRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DedupeKey != otherDist {
		t.Fatalf("remaining control_outbox rows = %+v, want only %s", rows, otherDist)
	}
}
