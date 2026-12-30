package group

import (
	"bytes"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestSelfAssertedDisplayNameProtection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Cafe\u0301\u202e"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if !bytes.Equal(createResp.GetConversation().GetEncryptedName(), testEncNameInt("Cafe\u0301\u202e")) {
		t.Fatalf("encrypted_name mismatch")
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	bobKeyID := peercrypto.KeyID(suite.ID(), pub)

	bobURLCT, bobURLNonce, bobURLIdx, err := st.EncryptPeerBaseURL("https://bob.example.com")
	if err != nil {
		t.Fatal(err)
	}
	bobNameCT, bobNameNonce, err := st.EncryptPeerDisplayName(bobURLIdx, "PlaceholderBob")
	if err != nil {
		t.Fatal(err)
	}
	// Insert Bob as a group-only peer with a snapshot placeholder name (self_asserted = 0).
	var bobPeer sqlcgen.Peer
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		bobPeer, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrlCiphertext:       bobURLCT,
			BaseUrlNonce:            bobURLNonce,
			BaseUrlBlindIndex:       bobURLIdx,
			DisplayNameCiphertext:   bobNameCT,
			DisplayNameNonce:        bobNameNonce,
			SupportedSuites:         suite.ID(),
			DisplayNameSelfAsserted: 0,
			CreatedAt:               nowMs,
			UpdatedAt:               nowMs,
		})
		if pErr != nil {
			return pErr
		}
		if _, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    bobPeer.ID,
			SuiteID:   suite.ID(),
			KeyID:     bobKeyID,
			PublicKey: pub,
			CreatedAt: nowMs,
		}); kErr != nil {
			return kErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: conv.ID,
			PeerID:         bobPeer.ID,
			Role:           RoleMember,
			CreatedAt:      nowMs,
		})
	}); txErr != nil {
		t.Fatalf("seed bob: %v", txErr)
	}

	// Ensure a snapshot fold with a third-party claim does not overwrite placeholder or self-asserted names.
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, _, _, fErr := svc.ensureRosterPeerTx(t.Context(), q, conv.ID, &FoldedMember{
			KeyID:       bobKeyID,
			BaseURL:     "https://bob.example.com",
			DisplayName: "ThirdPartyClaim",
			Role:        RoleMember,
		}, false, nowMs+1)
		return fErr
	}); txErr != nil {
		t.Fatalf("ensureRosterPeerTx: %v", txErr)
	}
	reloaded, err := st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID: %v", err)
	}
	reloadedName, _ := st.DecryptPeerDisplayName(reloaded.BaseUrlBlindIndex, reloaded.DisplayNameCiphertext, reloaded.DisplayNameNonce)
	if reloadedName != "PlaceholderBob" || reloaded.DisplayNameSelfAsserted != 0 {
		t.Fatalf("after third-party claim: name=%q self_asserted=%d, want PlaceholderBob / 0", reloadedName, reloaded.DisplayNameSelfAsserted)
	}

	// Signed RequestDirectMessage from Bob sets his self-asserted name and replaces the placeholder.
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	dmEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		bobKeyID,
		priv,
		"https://owner.example.com",
		nil,
		&wicketv1.RequestDirectMessageRequest{
			RequestId:            uuid.NewV7().String(),
			SharedGroupId:        groupID,
			RequesterBaseUrl:     "https://bob.example.com",
			RequesterDisplayName: "Cafe\u0301\u200b",
		},
	)
	if err != nil {
		t.Fatalf("SignMessage DM: %v", err)
	}
	if _, err = svc.RequestDirectMessage(t.Context(), dmEnv); err != nil {
		t.Fatalf("RequestDirectMessage: %v", err)
	}
	reloaded, err = st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID after DM: %v", err)
	}
	reloadedName, _ = st.DecryptPeerDisplayName(reloaded.BaseUrlBlindIndex, reloaded.DisplayNameCiphertext, reloaded.DisplayNameNonce)
	if reloadedName != "Caf\u00e9" {
		t.Fatalf("expected NFC sanitized self-asserted name, got %q", reloadedName)
	}
	if reloaded.DisplayNameSelfAsserted != 1 {
		t.Fatalf("self_asserted = %d, want 1", reloaded.DisplayNameSelfAsserted)
	}

	// Signed MEMBER_JOINED from an already-known non-contact peer updates its self-asserted name.
	proof, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         groupID,
		SuiteId:         localKey.SuiteID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  "https://bob.example.com",
		InviteeKeyId:    bobKeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof: %v", err)
	}
	_, joinEnv := signEventEnvelope(t, now, suite.ID(), bobKeyID, priv, &wicketv1.DeliverGroupEventRequest{
		GroupId:           groupID,
		EventType:         EventMemberJoined,
		ActorKeyId:        bobKeyID,
		TargetKeyId:       bobKeyID,
		TargetBaseUrl:     "https://bob.example.com",
		TargetDisplayName: "Real\u202eBob",
		InviteProof:       proof,
		TimestampUnixMs:   nowMs + 10,
	})
	if _, err = svc.DeliverGroupEvent(t.Context(), joinEnv); err != nil {
		t.Fatalf("DeliverGroupEvent(MEMBER_JOINED): %v", err)
	}
	reloaded, err = st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID after MEMBER_JOINED: %v", err)
	}
	reloadedName, _ = st.DecryptPeerDisplayName(reloaded.BaseUrlBlindIndex, reloaded.DisplayNameCiphertext, reloaded.DisplayNameNonce)
	if reloadedName != "RealBob" || reloaded.DisplayNameSelfAsserted != 1 {
		t.Fatalf("after MEMBER_JOINED: name=%q self_asserted=%d, want RealBob / 1", reloadedName, reloaded.DisplayNameSelfAsserted)
	}

	// A third-party snapshot claim or placeholder update MUST NOT overwrite a self-asserted name.
	evilCT, evilNonce, err := st.EncryptPeerDisplayName(reloaded.BaseUrlBlindIndex, "EvilOverwrite")
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Writer().UpdateGroupPeerDisplayName(t.Context(), sqlcgen.UpdateGroupPeerDisplayNameParams{
		DisplayNameCiphertext: evilCT,
		DisplayNameNonce:      evilNonce,
		UpdatedAt:             nowMs + 20,
		ID:                    bobPeer.ID,
	}); err != nil {
		t.Fatalf("UpdateGroupPeerDisplayName: %v", err)
	}
	reloaded, err = st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID final: %v", err)
	}
	reloadedName, _ = st.DecryptPeerDisplayName(reloaded.BaseUrlBlindIndex, reloaded.DisplayNameCiphertext, reloaded.DisplayNameNonce)
	if reloadedName != "RealBob" {
		t.Fatalf("self-asserted name was overwritten: got %q, want RealBob", reloadedName)
	}
}

func TestRevokeGroupInviteRemoveRevokesPendingAndPreRemovalReject(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("RevokeTest"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, err := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID: %v", err)
	}

	bobPeer, bobKey, _ := seedGroupMemberWithKey(t, st, conv.ID, "https://bob.example.com", "Bob", RoleMember, nowMs)
	const bobBaseURL = "https://bob.example.com"
	charliePeer, charlieKey, _ := seedGroupMemberWithKey(t, st, conv.ID, "https://charlie.example.com", "Charlie", RoleMember, nowMs)
	// Include Bob in base_snapshot so folding preserves Bob as an active member.
	initSnapWithBob, snapErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("RevokeTest"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: bobBaseURL, DisplayName: "Bob", KeyId: bobKey.KeyID, Role: RoleMember},
		},
	}, localKey.PrivateKey)
	if snapErr != nil {
		t.Fatalf("SignGroupSnapshot with Bob: %v", snapErr)
	}
	initSnapBytes, marshalErr := proto.Marshal(initSnapWithBob)
	if marshalErr != nil {
		t.Fatalf("marshal initSnapWithBob: %v", marshalErr)
	}
	initSnapCT, initSnapNonce, err := st.EncryptConversationBaseSnapshot(groupID, initSnapBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Writer().UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
		BaseSnapshotCiphertext: initSnapCT,
		BaseSnapshotNonce:      initSnapNonce,
		BaseSnapshotHash:       initSnapWithBob.GetSnapshotHash(),
		UpdatedAt:              nowMs,
		ID:                     conv.ID,
	}); err != nil {
		t.Fatalf("UpdateGroupBaseSnapshot: %v", err)
	}
	// Remove Charlie from active membership so we can invite Charlie.
	if err = st.Writer().DeleteConversationMember(t.Context(), sqlcgen.DeleteConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         charliePeer.ID,
	}); err != nil {
		t.Fatalf("DeleteConversationMember: %v", err)
	}

	// Invite Charlie and revoke it via RevokeGroupInvite.
	invResp, err := svc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            charliePeer.PublicID,
		EncryptedMetadataKey: testMetaKeyInt(),
	})
	if err != nil {
		t.Fatalf("InviteToGroup: %v", err)
	}
	firstInviteID := invResp.GetInvite().GetInviteId()

	// Duplicate pending invite for same (group, invitee) is rejected cleanly.
	if _, err = svc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            charliePeer.PublicID,
		EncryptedMetadataKey: testMetaKeyInt(),
	}); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate pending invite code = %v, want AlreadyExists", connect.CodeOf(err))
	}

	revResp, err := svc.RevokeGroupInvite(t.Context(), &wicketv1.RevokeGroupInviteRequest{
		InviteId: firstInviteID,
	})
	if err != nil {
		t.Fatalf("RevokeGroupInvite: %v", err)
	}
	if revResp.GetInvite().GetStatus() != InviteStatusRevoked {
		t.Fatalf("revoked invite status = %q, want %q", revResp.GetInvite().GetStatus(), InviteStatusRevoked)
	}
	outboxAfterRevoke, err := st.Reader().ListControlOutboxByPeerID(t.Context(), charliePeer.ID)
	if err != nil {
		t.Fatalf("ListControlOutboxByPeerID(charlie): %v", err)
	}
	for _, row := range outboxAfterRevoke {
		if row.RpcType == controloutbox.RPCTypeDeliverGroupInvite && row.DedupeKey == firstInviteID {
			t.Fatalf("revoked group invite %s remained queued in control_outbox", firstInviteID)
		}
	}
	consumed, err := st.Reader().IsGroupInviteConsumed(t.Context(), sqlcgen.IsGroupInviteConsumedParams{
		GroupID:  groupID,
		InviteID: firstInviteID,
	})
	if err != nil || !consumed {
		t.Fatalf("revoked invite consumed=%v err=%v, want true", consumed, err)
	}

	// Insert an expired pending invite for Bob to verify stale expiry before re-inviting.
	expiredProof, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         groupID,
		SuiteId:         localKey.SuiteID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  bobBaseURL,
		InviteeKeyId:    bobKey.KeyID,
		IssuedAtUnixMs:  nowMs - int64(2*time.Hour/time.Millisecond),
		ExpiresAtUnixMs: nowMs - int64(time.Hour/time.Millisecond),
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof expired: %v", err)
	}
	expiredProofBytes, err := proto.Marshal(expiredProof)
	if err != nil {
		t.Fatalf("marshal expired proof: %v", err)
	}
	expInvID := expiredProof.GetInviteId()
	ownerURLCT, ownerURLNonce, _ := st.EncryptGroupInviteInviterBaseURL(expInvID, "https://owner.example.com")
	ownerNameCT, ownerNameNonce, _ := st.EncryptGroupInviteInviterDisplayName(expInvID, "Owner")
	bobInvURLCT, bobInvURLNonce, _ := st.EncryptGroupInviteInviteeBaseURL(expInvID, bobBaseURL)
	bobInvNameCT, bobInvNameNonce, _ := st.EncryptGroupInviteInviteeDisplayName(expInvID, "Bob")
	expProofCT, expProofNonce, _ := st.EncryptGroupInviteProof(expInvID, expiredProofBytes)
	invSnapCT, invSnapNonce, _ := st.EncryptGroupInviteSnapshot(expInvID, initSnapBytes)
	if _, err = st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
		InviteID:                     expInvID,
		GroupID:                      groupID,
		EncryptedName:                testEncNameInt("RevokeTest"),
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     ownerURLCT,
		InviterBaseUrlNonce:          ownerURLNonce,
		InviterDisplayNameCiphertext: ownerNameCT,
		InviterDisplayNameNonce:      ownerNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     bobInvURLCT,
		InviteeBaseUrlNonce:          bobInvURLNonce,
		InviteeDisplayNameCiphertext: bobInvNameCT,
		InviteeDisplayNameNonce:      bobInvNameNonce,
		InviteeKeyID:                 bobKey.KeyID,
		ProofCiphertext:              expProofCT,
		ProofNonce:                   expProofNonce,
		SnapshotCiphertext:           invSnapCT,
		SnapshotNonce:                invSnapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    expiredProof.GetExpiresAtUnixMs(),
		CreatedAt:                    nowMs - 1000,
		UpdatedAt:                    nowMs - 1000,
	}); err != nil {
		t.Fatalf("insert expired pending invite: %v", err)
	}

	// Insert an active pending invite for Bob directly, then remove Bob and assert it is revoked with monotonic INVITE_REVOKED.
	bobActiveInvID := uuid.NewV7().String()
	bobProofBytes, err := proto.Marshal(&wicketv1.GroupInviteProof{
		InviteId:        bobActiveInvID,
		GroupId:         groupID,
		SuiteId:         localKey.SuiteID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  bobBaseURL,
		InviteeKeyId:    bobKey.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	})
	if err != nil {
		t.Fatalf("marshal bob proof: %v", err)
	}
	// First expire the stale one so unique partial index permits inserting the active pending invite.
	if err = st.Writer().ExpireStalePendingGroupInvites(t.Context(), sqlcgen.ExpireStalePendingGroupInvitesParams{
		UpdatedAt: nowMs,
		ExpiresAt: nowMs,
	}); err != nil {
		t.Fatalf("ExpireStalePendingGroupInvites: %v", err)
	}
	bobOwnerURLCT, bobOwnerURLNonce, _ := st.EncryptGroupInviteInviterBaseURL(bobActiveInvID, "https://owner.example.com")
	bobOwnerNameCT, bobOwnerNameNonce, _ := st.EncryptGroupInviteInviterDisplayName(bobActiveInvID, "Owner")
	bobActiveInvURLCT, bobActiveInvURLNonce, _ := st.EncryptGroupInviteInviteeBaseURL(bobActiveInvID, bobBaseURL)
	bobActiveInvNameCT, bobActiveInvNameNonce, _ := st.EncryptGroupInviteInviteeDisplayName(bobActiveInvID, "Bob")
	bobProofCT, bobProofNonce, _ := st.EncryptGroupInviteProof(bobActiveInvID, bobProofBytes)
	bobSnapCT, bobSnapNonce, _ := st.EncryptGroupInviteSnapshot(bobActiveInvID, initSnapBytes)
	if _, err = st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
		InviteID:                     bobActiveInvID,
		GroupID:                      groupID,
		EncryptedName:                testEncNameInt("RevokeTest"),
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     bobOwnerURLCT,
		InviterBaseUrlNonce:          bobOwnerURLNonce,
		InviterDisplayNameCiphertext: bobOwnerNameCT,
		InviterDisplayNameNonce:      bobOwnerNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     bobActiveInvURLCT,
		InviteeBaseUrlNonce:          bobActiveInvURLNonce,
		InviteeDisplayNameCiphertext: bobActiveInvNameCT,
		InviteeDisplayNameNonce:      bobActiveInvNameNonce,
		InviteeKeyID:                 bobKey.KeyID,
		ProofCiphertext:              bobProofCT,
		ProofNonce:                   bobProofNonce,
		SnapshotCiphertext:           bobSnapCT,
		SnapshotNonce:                bobSnapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    nowMs + int64(time.Hour/time.Millisecond),
		CreatedAt:                    nowMs,
		UpdatedAt:                    nowMs,
	}); err != nil {
		t.Fatalf("insert active bob pending invite: %v", err)
	}
	if _, err = controloutbox.EnqueueTx(
		t.Context(),
		st,
		st.Writer(),
		controloutbox.RPCTypeDeliverGroupInvite,
		bobPeer.ID,
		bobActiveInvID,
		[]byte("payload"),
		nowMs,
		time.Hour,
	); err != nil {
		t.Fatalf("enqueue bob invite outbox row: %v", err)
	}

	if _, err = svc.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobPeer.PublicID,
	}); err != nil {
		t.Fatalf("RemoveGroupMember(Bob): %v", err)
	}
	bobOutbox, err := st.Reader().ListControlOutboxByPeerID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("ListControlOutboxByPeerID(bob): %v", err)
	}
	for _, row := range bobOutbox {
		if row.RpcType == controloutbox.RPCTypeDeliverGroupInvite && row.DedupeKey == bobActiveInvID {
			t.Fatalf("revoked pending invite %s for removed member remained queued in control_outbox", bobActiveInvID)
		}
	}
	bobInvAfter, err := st.Reader().GetGroupInviteByInviteID(t.Context(), bobActiveInvID)
	if err != nil {
		t.Fatalf("GetGroupInviteByInviteID(bobActiveInvID): %v", err)
	}
	if bobInvAfter.Status != InviteStatusRevoked {
		t.Fatalf("bob pending invite status = %q, want revoked", bobInvAfter.Status)
	}
	evs, err := st.Reader().ListGroupEventsByGroupID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("ListGroupEventsByGroupID: %v", err)
	}
	var removedTs, revokedTs int64
	for _, ev := range evs {
		if ev.EventType == EventMemberRemoved && ev.TargetKeyID == bobKey.KeyID {
			removedTs = ev.TimestampUnixMs
		}
		if ev.EventType == EventInviteRevoked && ev.InviteID == bobActiveInvID {
			revokedTs = ev.TimestampUnixMs
		}
	}
	if removedTs == 0 || revokedTs <= removedTs {
		t.Fatalf("expected INVITE_REVOKED timestamp (%d) > MEMBER_REMOVED timestamp (%d)", revokedTs, removedTs)
	}

	// Verify Fold rejects a MEMBER_JOINED whose invite issued_at_unix_ms <= latestRemovedAt.
	snap := &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("RevokeTest"),
		SnapshotAtUnixMs: 1000,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: localKey.KeyID, Role: RoleOwner},
			{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: bobKey.KeyID, Role: RoleMember},
		},
	}
	preRemovalProof, err := proto.Marshal(&wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         groupID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  bobBaseURL,
		InviteeKeyId:    bobKey.KeyID,
		IssuedAtUnixMs:  1900,
		ExpiresAtUnixMs: 9000,
	})
	if err != nil {
		t.Fatalf("marshal preRemovalProof: %v", err)
	}
	postRemovalProof, err := proto.Marshal(&wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         groupID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  bobBaseURL,
		InviteeKeyId:    bobKey.KeyID,
		IssuedAtUnixMs:  2100,
		ExpiresAtUnixMs: 9000,
	})
	if err != nil {
		t.Fatalf("marshal postRemovalProof: %v", err)
	}
	folded, err := Fold(snap, []GroupEvent{
		{
			EventID:         "ev-rem",
			GroupID:         groupID,
			EventType:       EventMemberRemoved,
			ActorKeyID:      localKey.KeyID,
			TargetKeyID:     bobKey.KeyID,
			TimestampUnixMs: 2000,
		},
		{
			EventID:         "ev-join-pre",
			GroupID:         groupID,
			EventType:       EventMemberJoined,
			ActorKeyID:      bobKey.KeyID,
			TargetKeyID:     bobKey.KeyID,
			InviteProof:     preRemovalProof,
			TimestampUnixMs: 2500,
		},
		{
			EventID:         "ev-join-post",
			GroupID:         groupID,
			EventType:       EventMemberJoined,
			ActorKeyID:      bobKey.KeyID,
			TargetKeyID:     bobKey.KeyID,
			InviteProof:     postRemovalProof,
			TimestampUnixMs: 2600,
		},
	}, localKey.KeyID, 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	if folded.AppliedEvents["ev-join-pre"] {
		t.Fatal("pre-removal invite must be rejected by Fold")
	}
	if !folded.AppliedEvents["ev-join-post"] {
		t.Fatal("post-removal invite must be accepted by Fold")
	}

	_ = charlieKey
}

func TestDeliverGroupInviteCapAndPruning(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	alicePub, alicePriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate alice key: %v", err)
	}
	aliceKeyID := peercrypto.KeyID(suite.ID(), alicePub)
	aliceURLCT, aliceURLNonce, aliceURLIdx, _ := st.EncryptPeerBaseURL("https://alice.example.com")
	aliceNameCT, aliceNameNonce, _ := st.EncryptPeerDisplayName(aliceURLIdx, "Alice")
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
			PublicID:              uuid.NewV7().String(),
			BaseUrlCiphertext:     aliceURLCT,
			BaseUrlNonce:          aliceURLNonce,
			BaseUrlBlindIndex:     aliceURLIdx,
			DisplayNameCiphertext: aliceNameCT,
			DisplayNameNonce:      aliceNameNonce,
			SupportedSuites:       suite.ID(),
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if pErr != nil {
			return pErr
		}
		_, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    p.ID,
			SuiteID:   suite.ID(),
			KeyID:     aliceKeyID,
			PublicKey: alicePub,
			CreatedAt: nowMs,
		})
		return kErr
	}); txErr != nil {
		t.Fatalf("seed alice: %v", txErr)
	}

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	sendInvite := func(inviteID, groupID string) error {
		proof, pErr := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
			InviteId:        inviteID,
			GroupId:         groupID,
			SuiteId:         suite.ID(),
			InviterKeyId:    aliceKeyID,
			InviteeBaseUrl:  "https://owner.example.com",
			InviteeKeyId:    localKey.KeyID,
			IssuedAtUnixMs:  nowMs,
			ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
		}, alicePriv)
		if pErr != nil {
			return pErr
		}
		snap, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Cap"),
			SnapshotAtUnixMs: nowMs,
			SuiteId:          suite.ID(),
			SignerKeyId:      aliceKeyID,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: aliceKeyID, Role: RoleOwner},
			},
		}, alicePriv)
		if sErr != nil {
			return sErr
		}
		env, envErr := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			aliceKeyID,
			alicePriv,
			"https://owner.example.com",
			nil,
			&wicketv1.DeliverGroupInviteRequest{
				Proof:                proof,
				InviterBaseUrl:       "https://alice.example.com",
				InviterDisplayName:   "Alice",
				Snapshot:             snap,
				EncryptedMetadataKey: testMetaKeyInt(),
			},
		)
		if envErr != nil {
			return envErr
		}
		_, callErr := svc.DeliverGroupInvite(t.Context(), env)
		return callErr
	}

	var firstID, firstGroup string
	for i := range MaxPendingGroupInvitesPerInviter {
		invID := uuid.NewV7().String()
		grpID := uuid.NewV7().String()
		if i == 0 {
			firstID = invID
			firstGroup = grpID
		}
		if err := sendInvite(invID, grpID); err != nil {
			t.Fatalf("sendInvite %d: %v", i, err)
		}
	}

	// 11th pending invite must be rejected.
	if err := sendInvite(uuid.NewV7().String(), uuid.NewV7().String()); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("11th invite code = %v, want ResourceExhausted", connect.CodeOf(err))
	}

	// Decline the first invite; pruning it frees a slot and prevents replay.
	if _, err := svc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: firstID,
		Accept:   false,
	}); err != nil {
		t.Fatalf("decline invite: %v", err)
	}
	if err := sendInvite(uuid.NewV7().String(), uuid.NewV7().String()); err != nil {
		t.Fatalf("invite after decline/prune failed: %v", err)
	}
	if err := sendInvite(firstID, firstGroup); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("replayed declined invite code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
}

func TestRespondGroupInviteRejoinGuard(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("Rejoin"),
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
	_, rogueKey, roguePriv := seedGroupMemberWithKey(t, st, conv.ID, "https://rogue.example.com", "Rogue", RoleMember, nowMs)

	// Mark local server as left, keeping admin and rogue in the base snapshot.
	lastSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("Rejoin"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: adminKey.KeyID, Role: RoleAdmin},
			{BaseUrl: "https://rogue.example.com", DisplayName: "Rogue", KeyId: rogueKey.KeyID, Role: RoleMember},
		},
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot last: %v", err)
	}
	lastSnapBytes, err := proto.Marshal(lastSnap)
	if err != nil {
		t.Fatalf("marshal lastSnap: %v", err)
	}
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		lastSnapCT, lastSnapNonce, encErr := st.EncryptConversationBaseSnapshot(groupID, lastSnapBytes)
		if encErr != nil {
			return encErr
		}
		if updErr := q.UpdateGroupBaseSnapshot(t.Context(), sqlcgen.UpdateGroupBaseSnapshotParams{
			BaseSnapshotCiphertext: lastSnapCT,
			BaseSnapshotNonce:      lastSnapNonce,
			BaseSnapshotHash:       lastSnap.GetSnapshotHash(),
			UpdatedAt:              nowMs,
			ID:                     conv.ID,
		}); updErr != nil {
			return updErr
		}
		_, stErr := q.UpdateGroupConversationState(t.Context(), sqlcgen.UpdateGroupConversationStateParams{
			EncryptedName: testEncNameInt("Rejoin"),
			OwnRole:       "",
			LeftAt:        sql.NullInt64{Int64: nowMs, Valid: true},
			UpdatedAt:     nowMs,
			ID:            conv.ID,
		})
		return stErr
	}); txErr != nil {
		t.Fatalf("mark left: %v", txErr)
	}

	insertInvite := func(inviterKeyID, inviterURL string, inviterPriv []byte, prevHash string, snapAt int64) string {
		invID := uuid.NewV7().String()
		proof, pErr := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
			InviteId:        invID,
			GroupId:         groupID,
			SuiteId:         localKey.SuiteID,
			InviterKeyId:    inviterKeyID,
			InviteeBaseUrl:  "https://owner.example.com",
			InviteeKeyId:    localKey.KeyID,
			IssuedAtUnixMs:  nowMs,
			ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
		}, inviterPriv)
		if pErr != nil {
			t.Fatalf("SignGroupInviteProof: %v", pErr)
		}
		snap, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt("Rejoin"),
			SnapshotAtUnixMs: snapAt,
			SuiteId:          localKey.SuiteID,
			SignerKeyId:      inviterKeyID,
			PrevSnapshotHash: prevHash,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: inviterURL, DisplayName: "Inviter", KeyId: inviterKeyID, Role: RoleAdmin},
			},
		}, inviterPriv)
		if sErr != nil {
			t.Fatalf("SignGroupSnapshot: %v", sErr)
		}
		pBytes, _ := proto.Marshal(proof)
		sBytes, _ := proto.Marshal(snap)
		inviterCT, inviterNonce, _ := st.EncryptGroupInviteInviterBaseURL(invID, inviterURL)
		inviterNameCT, inviterNameNonce, _ := st.EncryptGroupInviteInviterDisplayName(invID, "Inviter")
		inviteeCT, inviteeNonce, _ := st.EncryptGroupInviteInviteeBaseURL(invID, "https://owner.example.com")
		inviteeNameCT, inviteeNameNonce, _ := st.EncryptGroupInviteInviteeDisplayName(invID, "Owner")
		proofCT, proofNonce, _ := st.EncryptGroupInviteProof(invID, pBytes)
		snapCT, snapNonce, _ := st.EncryptGroupInviteSnapshot(invID, sBytes)
		if _, insErr := st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
			InviteID:                     invID,
			GroupID:                      groupID,
			EncryptedName:                testEncNameInt("Rejoin"),
			Direction:                    inviteDirectionIncoming,
			InviterBaseUrlCiphertext:     inviterCT,
			InviterBaseUrlNonce:          inviterNonce,
			InviterDisplayNameCiphertext: inviterNameCT,
			InviterDisplayNameNonce:      inviterNameNonce,
			InviterKeyID:                 inviterKeyID,
			InviteeBaseUrlCiphertext:     inviteeCT,
			InviteeBaseUrlNonce:          inviteeNonce,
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
		}); insErr != nil {
			t.Fatalf("InsertGroupInvite: %v", insErr)
		}
		return invID
	}

	// Rogue (not admin in last folded state) with unrelated snapshot MUST be rejected.
	rogueInvID := insertInvite(rogueKey.KeyID, "https://rogue.example.com", roguePriv, "wrong-hash", nowMs+10)
	if _, err := svc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: rogueInvID,
		Accept:   true,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("rogue rejoin code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	// Mark rogue invite declined so the partial unique index allows the next pending invite for the same (group, invitee).
	if _, err := st.Writer().UpdateGroupInviteStatus(t.Context(), sqlcgen.UpdateGroupInviteStatusParams{
		Status:    InviteStatusDeclined,
		UpdatedAt: nowMs + 1,
		InviteID:  rogueInvID,
	}); err != nil {
		t.Fatalf("decline rogue invite: %v", err)
	}

	// Rogue (not admin in last folded state) even WITH matching prev_snapshot_hash MUST be rejected.
	rogueDescInvID := insertInvite(rogueKey.KeyID, "https://rogue.example.com", roguePriv, lastSnap.GetSnapshotHash(), lastSnap.GetSnapshotAtUnixMs()+10)
	if _, err := svc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: rogueDescInvID,
		Accept:   true,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("rogue descendant rejoin code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	if _, err := st.Writer().UpdateGroupInviteStatus(t.Context(), sqlcgen.UpdateGroupInviteStatusParams{
		Status:    InviteStatusDeclined,
		UpdatedAt: nowMs + 2,
		InviteID:  rogueDescInvID,
	}); err != nil {
		t.Fatalf("decline rogue descendant invite: %v", err)
	}

	// Known admin from last folded state is allowed to rejoin.
	adminInvID := insertInvite(adminKey.KeyID, "https://admin.example.com", adminPriv, "other-hash", nowMs+10)
	if _, err := svc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: adminInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("known admin rejoin failed: %v", err)
	}

	// Mark left again and verify a known admin from last folded state with a valid descendant snapshot is accepted.
	curConv, _ := st.Reader().GetConversationByID(t.Context(), conv.ID)
	curSnapBytes, _ := st.DecryptConversationBaseSnapshot(curConv.PublicID, curConv.BaseSnapshotCiphertext, curConv.BaseSnapshotNonce)
	var curSnap wicketv1.GroupSnapshot
	_ = unmarshalDiscardUnknown(curSnapBytes, &curSnap)
	if _, err := st.Writer().UpdateGroupConversationState(t.Context(), sqlcgen.UpdateGroupConversationStateParams{
		EncryptedName: testEncNameInt("Rejoin"),
		OwnRole:       "",
		LeftAt:        sql.NullInt64{Int64: nowMs + 20, Valid: true},
		UpdatedAt:     nowMs + 20,
		ID:            conv.ID,
	}); err != nil {
		t.Fatalf("mark left again: %v", err)
	}
	descInvID := insertInvite(adminKey.KeyID, "https://admin.example.com", adminPriv, curConv.BaseSnapshotHash, curSnap.GetSnapshotAtUnixMs()+10)
	if _, err := svc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: descInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("known admin descendant snapshot rejoin failed: %v", err)
	}
}

func TestFoldMemberLeftDeterministicFallbackAndLeaveSuccessor(t *testing.T) {
	t.Parallel()

	snap := &wicketv1.GroupSnapshot{
		GroupId:          "grp-fb",
		EncryptedName:    testEncNameInt("Fallback"),
		SnapshotAtUnixMs: 1000,
		SuiteId:          peercrypto.SuiteIDMLDSA65Ed25519V1,
		SignerKeyId:      "owner-key",
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://o.example.com", DisplayName: "O", KeyId: "owner-key", Role: RoleOwner},
			{BaseUrl: "https://b.example.com", DisplayName: "B", KeyId: "key-b", Role: RoleMember},
			{BaseUrl: "https://a.example.com", DisplayName: "A", KeyId: "key-a", Role: RoleMember},
		},
	}

	// Owner leaves without successor -> lowest KeyID among earliest JoinedAt (0) becomes owner ("key-a").
	folded, err := Fold(snap, []GroupEvent{
		{
			EventID:         "ev-leave",
			GroupID:         "grp-fb",
			EventType:       EventMemberLeft,
			ActorKeyID:      "owner-key",
			TimestampUnixMs: 1500,
		},
	}, "key-a", 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	if !folded.AppliedEvents["ev-leave"] {
		t.Fatal("MEMBER_LEFT must always apply for active member")
	}
	if folded.OwnRole != RoleOwner {
		t.Fatalf("key-a role = %q, want owner", folded.OwnRole)
	}

	// Sole admin leaving promotes earliest JoinedAt member even if its KeyID is higher lexicographically.
	adminSnap := &wicketv1.GroupSnapshot{
		GroupId:          "grp-fb2",
		EncryptedName:    testEncNameInt("Fallback2"),
		SnapshotAtUnixMs: 1000,
		SuiteId:          peercrypto.SuiteIDMLDSA65Ed25519V1,
		SignerKeyId:      "admin-key",
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://adm.example.com", DisplayName: "Adm", KeyId: "admin-key", Role: RoleAdmin},
		},
	}
	proofZ, _ := proto.Marshal(&wicketv1.GroupInviteProof{InviteId: "iz", GroupId: "grp-fb2", InviterKeyId: "admin-key", InviteeKeyId: "key-z", IssuedAtUnixMs: 1050, ExpiresAtUnixMs: 9000})
	proofA, _ := proto.Marshal(&wicketv1.GroupInviteProof{InviteId: "ia", GroupId: "grp-fb2", InviterKeyId: "admin-key", InviteeKeyId: "key-a", IssuedAtUnixMs: 1150, ExpiresAtUnixMs: 9000})
	folded2, err := Fold(adminSnap, []GroupEvent{
		{EventID: "j-z", GroupID: "grp-fb2", EventType: EventMemberJoined, ActorKeyID: "key-z", InviteProof: proofZ, TimestampUnixMs: 1100},
		{EventID: "j-a", GroupID: "grp-fb2", EventType: EventMemberJoined, ActorKeyID: "key-a", InviteProof: proofA, TimestampUnixMs: 1200},
		{EventID: "l-adm", GroupID: "grp-fb2", EventType: EventMemberLeft, ActorKeyID: "admin-key", TimestampUnixMs: 1300},
	}, "key-z", 0)
	if err != nil {
		t.Fatalf("Fold2: %v", err)
	}
	if folded2.OwnRole != RoleAdmin {
		t.Fatalf("earliest joiner key-z role = %q, want admin", folded2.OwnRole)
	}

	// LeaveGroup requires successor_peer_id even when another admin exists.
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	svc, st, _ := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })
	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{EncryptedName: testEncNameInt("Succ")})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, _ := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	otherAdmin, _, _ := seedGroupMemberWithKey(t, st, conv.ID, "https://oa.example.com", "OA", RoleAdmin, now.UnixMilli())

	if _, err := svc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId: groupID,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("LeaveGroup without successor code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
	if _, err := svc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId:  groupID,
		SuccessorPeerId: otherAdmin.PublicID,
	}); err != nil {
		t.Fatalf("LeaveGroup with successor: %v", err)
	}
}

func TestDMRequestExpiryCancelAndSharedGroupRecheck(t *testing.T) {
	t.Parallel()

	curNow := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	svc, st, _ := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return curNow })

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{EncryptedName: testEncNameInt("DM")})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, _ := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	bobPeer, bobKey, bobPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://bob.example.com", "Bob", RoleMember, curNow.UnixMilli())
	if err = st.Writer().DowngradePeerToGroupOnly(t.Context(), sqlcgen.DowngradePeerToGroupOnlyParams{
		UpdatedAt: curNow.UnixMilli(),
		ID:        bobPeer.ID,
	}); err != nil {
		t.Fatalf("DowngradePeerToGroupOnly: %v", err)
	}

	// Send outgoing DM request -> 30-day expiry populated, CancelDMRequest works and removes queued outbox row.
	sendResp, err := svc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        bobPeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("SendDMRequest: %v", err)
	}
	wantExpiry := curNow.UnixMilli() + DMRequestTTL.Milliseconds()
	if got := sendResp.GetRequest().GetExpiresAtUnixMs(); got != wantExpiry {
		t.Fatalf("expires_at = %d, want %d", got, wantExpiry)
	}
	cancelledReqID := sendResp.GetRequest().GetRequestId()
	cancelResp, err := svc.CancelDMRequest(t.Context(), &wicketv1.CancelDMRequestRequest{
		RequestId: cancelledReqID,
	})
	if err != nil {
		t.Fatalf("CancelDMRequest: %v", err)
	}
	if cancelResp.GetRequest().GetStatus() != DMRequestStatusCancelled {
		t.Fatalf("status = %q, want cancelled", cancelResp.GetRequest().GetStatus())
	}
	dmOutbox, err := st.Reader().ListControlOutboxByPeerID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("ListControlOutboxByPeerID(bob): %v", err)
	}
	for _, row := range dmOutbox {
		if row.RpcType == controloutbox.RPCTypeRequestDirectMessage && row.DedupeKey == cancelledReqID {
			t.Fatalf("cancelled DM request %s remained queued in control_outbox", cancelledReqID)
		}
	}

	// Peer RespondDirectMessage against cancelled outgoing request returns FailedPrecondition.
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return curNow }))
	cancelRespEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobPriv,
		"https://owner.example.com",
		nil,
		&wicketv1.RespondDirectMessageRequest{RequestId: cancelledReqID, Accepted: true},
	)
	if err != nil {
		t.Fatalf("SignMessage cancelled RespondDirectMessage: %v", err)
	}
	if _, err = svc.RespondDirectMessage(t.Context(), cancelRespEnv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RespondDirectMessage on cancelled code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Insert incoming pending request expiring at +30d, advance clock past 30d -> marked expired.
	expReqID := uuid.NewV7().String()
	if _, err = st.Writer().InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
		RequestID:     expReqID,
		PeerID:        bobPeer.ID,
		SharedGroupID: groupID,
		Direction:     dmRequestDirectionIncoming,
		Status:        DMRequestStatusPending,
		ExpiresAt:     curNow.UnixMilli() + DMRequestTTL.Milliseconds(),
		CreatedAt:     curNow.UnixMilli(),
		UpdatedAt:     curNow.UnixMilli(),
	}); err != nil {
		t.Fatalf("InsertDMRequest incoming: %v", err)
	}
	curNow = curNow.Add(DMRequestTTL + time.Second)
	if _, err = svc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: expReqID,
		Accept:    true,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expired RespondDMRequest code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
	dmRow, err := st.Reader().GetDMRequestByRequestID(t.Context(), expReqID)
	if err != nil || dmRow.Status != DMRequestStatusExpired {
		t.Fatalf("dmRow status=%q err=%v, want expired", dmRow.Status, err)
	}

	// Fresh incoming request where Bob leaves the shared group before acceptance -> HasActiveSharedGroup re-check fails.
	freshReqID := uuid.NewV7().String()
	if _, err = st.Writer().InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
		RequestID:     freshReqID,
		PeerID:        bobPeer.ID,
		SharedGroupID: groupID,
		Direction:     dmRequestDirectionIncoming,
		Status:        DMRequestStatusPending,
		ExpiresAt:     curNow.UnixMilli() + DMRequestTTL.Milliseconds(),
		CreatedAt:     curNow.UnixMilli(),
		UpdatedAt:     curNow.UnixMilli(),
	}); err != nil {
		t.Fatalf("InsertDMRequest fresh: %v", err)
	}
	if err = st.Writer().DeleteConversationMember(t.Context(), sqlcgen.DeleteConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         bobPeer.ID,
	}); err != nil {
		t.Fatalf("DeleteConversationMember: %v", err)
	}
	if _, err = svc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: freshReqID,
		Accept:    true,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("accept without shared group code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// ListDMRequests also expires stale pending rows.
	staleReqID := uuid.NewV7().String()
	if _, err = st.Writer().InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
		RequestID:     staleReqID,
		PeerID:        bobPeer.ID,
		SharedGroupID: groupID,
		Direction:     dmRequestDirectionOutgoing,
		Status:        DMRequestStatusPending,
		ExpiresAt:     curNow.UnixMilli() - 1,
		CreatedAt:     curNow.UnixMilli() - 10,
		UpdatedAt:     curNow.UnixMilli() - 10,
	}); err != nil {
		t.Fatalf("InsertDMRequest stale: %v", err)
	}
	listResp, err := svc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("ListDMRequests: %v", err)
	}
	foundExpired := false
	for _, r := range listResp.GetRequests() {
		if r.GetRequestId() == staleReqID && r.GetStatus() == DMRequestStatusExpired {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("ListDMRequests did not expire stale pending request")
	}

	// RespondDirectMessage on already-expired request returns FailedPrecondition consistently.
	staleRespEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobPriv,
		"https://owner.example.com",
		nil,
		&wicketv1.RespondDirectMessageRequest{RequestId: staleReqID, Accepted: true},
	)
	if err != nil {
		t.Fatalf("SignMessage expired RespondDirectMessage: %v", err)
	}
	if _, err = svc.RespondDirectMessage(t.Context(), staleRespEnv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RespondDirectMessage on already-expired code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// RespondDirectMessage acceptance re-checks HasActiveSharedGroup (Bob was removed above).
	outNoSharedID := uuid.NewV7().String()
	if _, err = st.Writer().InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
		RequestID:     outNoSharedID,
		PeerID:        bobPeer.ID,
		SharedGroupID: groupID,
		Direction:     dmRequestDirectionOutgoing,
		Status:        DMRequestStatusPending,
		ExpiresAt:     curNow.UnixMilli() + DMRequestTTL.Milliseconds(),
		CreatedAt:     curNow.UnixMilli(),
		UpdatedAt:     curNow.UnixMilli(),
	}); err != nil {
		t.Fatalf("InsertDMRequest outNoSharedID: %v", err)
	}
	noSharedEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobPriv,
		"https://owner.example.com",
		nil,
		&wicketv1.RespondDirectMessageRequest{RequestId: outNoSharedID, Accepted: true},
	)
	if err != nil {
		t.Fatalf("SignMessage no-shared RespondDirectMessage: %v", err)
	}
	if _, err = svc.RespondDirectMessage(t.Context(), noSharedEnv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RespondDirectMessage without shared group code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
}

func TestGroupPeerRateLimitsAndBlockedPeer(t *testing.T) {
	t.Parallel()

	curNow := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := curNow.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return curNow })
	peerAuth, err := peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
		Store:          st,
		Coder:          svc.coder,
		PeerKeyLimiter: edge.NewLimiter(30, 15),
		IsOwnAudience:  svc.isOwnAudience,
		Now:            svc.now,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	svc.peerAuth = peerAuth
	svc.groupEventLimiter = edge.NewLimiter(10, 5)

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{EncryptedName: testEncNameInt("Rate")})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	conv, _ := st.Reader().GetConversationByPublicID(t.Context(), groupID)
	bobPeer, bobKey, bobPriv := seedGroupMemberWithKey(t, st, conv.ID, "https://bob.example.com", "Bob", RoleMember, nowMs)

	// Cannot block a 1-on-1 contact.
	if _, err = svc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  bobPeer.PublicID,
		Blocked: true,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("block contact code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Downgrade to group-only and verify blocking across group peer handlers + ListGroupMembers.
	if err = st.Writer().DowngradePeerToGroupOnly(t.Context(), sqlcgen.DowngradePeerToGroupOnlyParams{
		UpdatedAt: nowMs,
		ID:        bobPeer.ID,
	}); err != nil {
		t.Fatalf("DowngradePeerToGroupOnly: %v", err)
	}
	if _, err = svc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  bobPeer.PublicID,
		Blocked: true,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(true): %v", err)
	}
	memResp, err := svc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	foundBlocked := false
	for _, m := range memResp.GetMembers() {
		if m.GetPeerId() == bobPeer.PublicID && m.GetIsBlocked() {
			foundBlocked = true
		}
	}
	if !foundBlocked {
		t.Fatal("ListGroupMembers did not report IsBlocked=true")
	}

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return curNow }))

	// Spoofed signature with Bob's key_id does NOT consume quota or trip block check (fails Unauthenticated).
	badEnv := &wicketv1.SignedEnvelope{
		SuiteId:       bobKey.SuiteID,
		KeyId:         bobKey.KeyID,
		TimestampUnix: curNow.Unix(),
		Audience:      "https://owner.example.com",
		Payload:       []byte("garbage"),
		Signature:     []byte("bad-sig"),
	}
	if _, err = svc.DeliverGroupEvent(t.Context(), badEnv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("spoofed DeliverGroupEvent code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// Blocked Bob is denied on DeliverGroupInvite, DeliverGroupEvent, RequestDirectMessage, RespondDirectMessage.
	proof, _ := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         uuid.NewV7().String(),
		SuiteId:         bobKey.SuiteID,
		InviterKeyId:    bobKey.KeyID,
		InviteeBaseUrl:  "https://owner.example.com",
		InviteeKeyId:    localKey.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, bobPriv)
	snap, _ := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          proof.GetGroupId(),
		EncryptedName:    testEncNameInt("Blocked"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          bobKey.SuiteID,
		SignerKeyId:      bobKey.KeyID,
		Roster:           []*wicketv1.GroupMemberRef{{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: bobKey.KeyID, Role: RoleOwner}},
	}, bobPriv)
	invEnv, _ := coder.SignMessage(wicketv1connect.PeerServiceDeliverGroupInviteProcedure, peercrypto.DirectionRequest, bobKey.SuiteID, bobKey.KeyID, bobPriv, "https://owner.example.com", nil, &wicketv1.DeliverGroupInviteRequest{Proof: proof, Snapshot: snap, EncryptedMetadataKey: testMetaKeyInt()})
	if _, err = svc.DeliverGroupInvite(t.Context(), invEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked DeliverGroupInvite code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	_, evEnv := signEventEnvelope(t, curNow, bobKey.SuiteID, bobKey.KeyID, bobPriv, &wicketv1.DeliverGroupEventRequest{GroupId: groupID, EventType: EventMemberLeft, ActorKeyId: bobKey.KeyID, TimestampUnixMs: nowMs + 1})
	if _, err = svc.DeliverGroupEvent(t.Context(), evEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked DeliverGroupEvent code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	dmEnv, _ := coder.SignMessage(wicketv1connect.PeerServiceRequestDirectMessageProcedure, peercrypto.DirectionRequest, bobKey.SuiteID, bobKey.KeyID, bobPriv, "https://owner.example.com", nil, &wicketv1.RequestDirectMessageRequest{RequestId: uuid.NewV7().String(), SharedGroupId: groupID})
	if _, err = svc.RequestDirectMessage(t.Context(), dmEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked RequestDirectMessage code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	dmRespEnv, _ := coder.SignMessage(wicketv1connect.PeerServiceRespondDirectMessageProcedure, peercrypto.DirectionRequest, bobKey.SuiteID, bobKey.KeyID, bobPriv, "https://owner.example.com", nil, &wicketv1.RespondDirectMessageRequest{RequestId: uuid.NewV7().String(), Accepted: true})
	if _, err = svc.RespondDirectMessage(t.Context(), dmRespEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked RespondDirectMessage code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Unblock Bob and verify per-(group, actor) burst=5 limit applies cleanly.
	if _, err = svc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  bobPeer.PublicID,
		Blocked: false,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(false): %v", err)
	}
	for i := range 5 {
		_, e := signEventEnvelope(t, curNow, bobKey.SuiteID, bobKey.KeyID, bobPriv, &wicketv1.DeliverGroupEventRequest{
			GroupId:         groupID,
			EventType:       EventGroupRenamed,
			ActorKeyId:      bobKey.KeyID,
			EncryptedName:   testEncNameInt(fmt.Sprintf("Try %d", i)),
			TimestampUnixMs: nowMs + 10 + int64(i),
		})
		_, callErr := svc.DeliverGroupEvent(t.Context(), e)
		if connect.CodeOf(callErr) == connect.CodeResourceExhausted {
			t.Fatalf("event %d unexpectedly rate limited", i)
		}
	}
	_, e6 := signEventEnvelope(t, curNow, bobKey.SuiteID, bobKey.KeyID, bobPriv, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   testEncNameInt("Try 6"),
		TimestampUnixMs: nowMs + 20,
	})
	if _, err = svc.DeliverGroupEvent(t.Context(), e6); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("6th event code = %v, want ResourceExhausted", connect.CodeOf(err))
	}

	// PromotePeerToContact refuses blocked peers (0 rows affected) and succeeds once unblocked.
	if err = st.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 1,
		UpdatedAt: nowMs,
		ID:        bobPeer.ID,
	}); err != nil {
		t.Fatalf("SetPeerBlocked db: %v", err)
	}
	promRows, err := st.Writer().PromotePeerToContact(t.Context(), sqlcgen.PromotePeerToContactParams{
		UpdatedAt: nowMs + 1,
		ID:        bobPeer.ID,
	})
	if err != nil || promRows != 0 {
		t.Fatalf("PromotePeerToContact(blocked) = (rows=%d, err=%v), want (0, nil)", promRows, err)
	}
	bobBlocked, err := st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil || bobBlocked.IsBlocked != 1 || bobBlocked.IsContact != 0 {
		t.Fatalf("after blocked promote: is_contact=%d is_blocked=%d err=%v, want 0 / 1", bobBlocked.IsContact, bobBlocked.IsBlocked, err)
	}
	if err = st.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 0,
		UpdatedAt: nowMs + 2,
		ID:        bobPeer.ID,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(0) db: %v", err)
	}
	promRows, err = st.Writer().PromotePeerToContact(t.Context(), sqlcgen.PromotePeerToContactParams{
		UpdatedAt: nowMs + 3,
		ID:        bobPeer.ID,
	})
	if err != nil || promRows != 1 {
		t.Fatalf("PromotePeerToContact(unblocked) = (rows=%d, err=%v), want (1, nil)", promRows, err)
	}
	bobAfter, err := st.Reader().GetPeerByID(t.Context(), bobPeer.ID)
	if err != nil || bobAfter.IsBlocked != 0 || bobAfter.IsContact != 1 {
		t.Fatalf("after promote: is_contact=%d is_blocked=%d err=%v, want 1 / 0", bobAfter.IsContact, bobAfter.IsBlocked, err)
	}
}

func TestDeliverGroupInviteSupersedesAndSanitizes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://owner.example.com", func() time.Time { return now })

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	seedContact := func(baseURL, displayName string) (string, []byte) {
		pub, priv, kErr := suite.GenerateKey()
		if kErr != nil {
			t.Fatalf("generate key: %v", kErr)
		}
		keyID := peercrypto.KeyID(suite.ID(), pub)
		urlCT, urlNonce, urlIdx, _ := st.EncryptPeerBaseURL(baseURL)
		nameCT, nameNonce, _ := st.EncryptPeerDisplayName(urlIdx, displayName)
		if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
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
			_, upErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
				PeerID:    p.ID,
				SuiteID:   suite.ID(),
				KeyID:     keyID,
				PublicKey: pub,
				CreatedAt: nowMs,
			})
			return upErr
		}); txErr != nil {
			t.Fatalf("seed contact %s: %v", displayName, txErr)
		}
		return keyID, priv
	}

	admin1KeyID, admin1Priv := seedContact("https://admin1.example.com", "Admin1")
	admin2KeyID, admin2Priv := seedContact("https://admin2.example.com", "Admin2")
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))

	sendInvite := func(inviterKeyID, inviterURL string, inviterPriv []byte, groupID, inviteID, rawGroupName, rawRosterName string) error {
		proof, pErr := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
			InviteId:        inviteID,
			GroupId:         groupID,
			SuiteId:         suite.ID(),
			InviterKeyId:    inviterKeyID,
			InviteeBaseUrl:  "https://owner.example.com",
			InviteeKeyId:    localKey.KeyID,
			IssuedAtUnixMs:  nowMs,
			ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
		}, inviterPriv)
		if pErr != nil {
			return pErr
		}
		snap, sErr := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
			GroupId:          groupID,
			EncryptedName:    testEncNameInt(rawGroupName),
			SnapshotAtUnixMs: nowMs,
			SuiteId:          suite.ID(),
			SignerKeyId:      inviterKeyID,
			Roster: []*wicketv1.GroupMemberRef{
				{BaseUrl: inviterURL, DisplayName: rawRosterName, KeyId: inviterKeyID, Role: RoleAdmin},
			},
		}, inviterPriv)
		if sErr != nil {
			return sErr
		}
		env, envErr := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			inviterKeyID,
			inviterPriv,
			"https://owner.example.com",
			nil,
			&wicketv1.DeliverGroupInviteRequest{
				Proof:                proof,
				InviterBaseUrl:       inviterURL,
				InviterDisplayName:   "Admin",
				Snapshot:             snap,
				EncryptedMetadataKey: testMetaKeyInt(),
			},
		)
		if envErr != nil {
			return envErr
		}
		_, callErr := svc.DeliverGroupInvite(t.Context(), env)
		return callErr
	}

	groupID := uuid.NewV7().String()
	inv1 := uuid.NewV7().String()
	if err = sendInvite(admin1KeyID, "https://admin1.example.com", admin1Priv, groupID, inv1, "Cafe\u0301\u202e\u200b", "Ali\u200bce\u0301"); err != nil {
		t.Fatalf("sendInvite 1: %v", err)
	}
	inv1Row, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inv1)
	if err != nil {
		t.Fatalf("GetGroupInviteByInviteID(inv1): %v", err)
	}
	if !bytes.Equal(inv1Row.EncryptedName, testEncNameInt("Cafe\u0301\u202e\u200b")) {
		t.Fatalf("stored encrypted_name mismatch")
	}
	inv1Proto, err := svc.groupInviteRowToProto(inv1Row, nowMs)
	if err != nil {
		t.Fatalf("groupInviteRowToProto(inv1): %v", err)
	}
	if !bytes.Equal(inv1Proto.GetEncryptedName(), testEncNameInt("Cafe\u0301\u202e\u200b")) {
		t.Fatalf("proto encrypted_name mismatch")
	}
	if got := inv1Proto.GetRoster()[0].GetDisplayName(); got != "Alic\u00e9" {
		t.Fatalf("proto roster display_name = %q, want %q", got, "Alic\u00e9")
	}

	// Re-invite after revoke (same admin, new invite_id for the same group) supersedes inv1 without CodeInternal.
	inv2 := uuid.NewV7().String()
	if err = sendInvite(admin1KeyID, "https://admin1.example.com", admin1Priv, groupID, inv2, "Cafe\u0301\u202e", "Admin1"); err != nil {
		t.Fatalf("re-invite inv2 failed: %v", err)
	}
	inv1After, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inv1)
	if err != nil || inv1After.Status != InviteStatusExpired {
		t.Fatalf("inv1 status=%q err=%v, want expired", inv1After.Status, err)
	}
	inv2After, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inv2)
	if err != nil || inv2After.Status != InviteStatusPending {
		t.Fatalf("inv2 status=%q err=%v, want pending", inv2After.Status, err)
	}

	// Concurrent invite from a second admin for the same group supersedes inv2 cleanly.
	inv3 := uuid.NewV7().String()
	if err = sendInvite(admin2KeyID, "https://admin2.example.com", admin2Priv, groupID, inv3, "Cafe\u0301\u200b", "Admin2"); err != nil {
		t.Fatalf("concurrent admin inv3 failed: %v", err)
	}
	inv2After3, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inv2)
	if err != nil || inv2After3.Status != InviteStatusExpired {
		t.Fatalf("inv2 status=%q err=%v, want expired", inv2After3.Status, err)
	}
	inv3After, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inv3)
	if err != nil || inv3After.Status != InviteStatusPending {
		t.Fatalf("inv3 status=%q err=%v, want pending", inv3After.Status, err)
	}

	// remoteEventSystemMessage returns structured SystemEvent with encrypted_new_name.
	joinEv := svc.remoteEventSystemMessage(t.Context(), st.Reader(), &wicketv1.DeliverGroupEventRequest{
		EventType:         EventMemberJoined,
		ActorKeyId:        "unknown-key",
		TargetDisplayName: "E\u0301ve\u202e\u200b",
	}, nil, nil, []sqlcgen.ServerKey{{KeyID: localKey.KeyID}})
	if joinEv == nil || joinEv.GetType() != EventMemberJoined {
		t.Fatalf("join system event = %+v, want type %q", joinEv, EventMemberJoined)
	}
	encNewName := testEncNameInt("Cafe")
	renameEv := svc.remoteEventSystemMessage(t.Context(), st.Reader(), &wicketv1.DeliverGroupEventRequest{
		EventType:     EventGroupRenamed,
		ActorKeyId:    "unknown-key",
		EncryptedName: encNewName,
	}, nil, nil, []sqlcgen.ServerKey{{KeyID: localKey.KeyID}})
	if renameEv == nil || renameEv.GetType() != EventGroupRenamed || !bytes.Equal(renameEv.GetEncryptedNewName(), encNewName) {
		t.Fatalf("rename system event = %+v, want type %q encrypted_new_name %x", renameEv, EventGroupRenamed, encNewName)
	}
}

func TestListGroupInvitesLazyExpiryEmitsSSEEvent(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	broker := events.NewBroker()
	st, err := store.Open(
		t.Context(),
		filepath.Join(t.TempDir(), "wicket.db"),
		store.WithEventBroker(broker),
		store.WithKEK(bytes.Repeat([]byte{0x42}, 32)),
	)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	localKey, err := peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), nowFn)
	if err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	svc, err := NewService(st, Config{
		PublicURL:     "https://owner.example.com",
		IsOwnAudience: func(a string) bool { return a == "https://owner.example.com" },
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	inviteID := uuid.NewV7().String()
	groupID := uuid.NewV7().String()
	createdMs := now.UnixMilli()
	expiresMs := now.Add(time.Hour).UnixMilli()

	inviterURLCT, inviterURLNonce, err := st.EncryptGroupInviteInviterBaseURL(inviteID, "https://owner.example.com")
	if err != nil {
		t.Fatalf("encrypt inviter base_url: %v", err)
	}
	inviterNameCT, inviterNameNonce, err := st.EncryptGroupInviteInviterDisplayName(inviteID, "Owner")
	if err != nil {
		t.Fatalf("encrypt inviter display_name: %v", err)
	}
	inviteeURLCT, inviteeURLNonce, err := st.EncryptGroupInviteInviteeBaseURL(inviteID, "https://bob.example.com")
	if err != nil {
		t.Fatalf("encrypt invitee base_url: %v", err)
	}
	inviteeNameCT, inviteeNameNonce, err := st.EncryptGroupInviteInviteeDisplayName(inviteID, "Bob")
	if err != nil {
		t.Fatalf("encrypt invitee display_name: %v", err)
	}
	snapBytes, err := proto.Marshal(&wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("ExpiringGroup"),
		SnapshotAtUnixMs: createdMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{{
			BaseUrl:     "https://owner.example.com",
			DisplayName: "Owner",
			KeyId:       localKey.KeyID,
			Role:        RoleOwner,
		}},
	})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	proofCT, proofNonce, err := st.EncryptGroupInviteProof(inviteID, []byte("proof"))
	if err != nil {
		t.Fatalf("encrypt proof: %v", err)
	}
	snapCT, snapNonce, err := st.EncryptGroupInviteSnapshot(inviteID, snapBytes)
	if err != nil {
		t.Fatalf("encrypt snapshot: %v", err)
	}
	if _, err = st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
		InviteID:                     inviteID,
		GroupID:                      groupID,
		EncryptedName:                testEncNameInt("ExpiringGroup"),
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     inviterURLCT,
		InviterBaseUrlNonce:          inviterURLNonce,
		InviterDisplayNameCiphertext: inviterNameCT,
		InviterDisplayNameNonce:      inviterNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     inviteeURLCT,
		InviteeBaseUrlNonce:          inviteeURLNonce,
		InviteeDisplayNameCiphertext: inviteeNameCT,
		InviteeDisplayNameNonce:      inviteeNameNonce,
		InviteeKeyID:                 "bob-key-id",
		ProofCiphertext:              proofCT,
		ProofNonce:                   proofNonce,
		SnapshotCiphertext:           snapCT,
		SnapshotNonce:                snapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    expiresMs,
		CreatedAt:                    createdMs,
		UpdatedAt:                    createdMs,
	}); err != nil {
		t.Fatalf("InsertGroupInvite: %v", err)
	}

	sub, unsub, err := broker.Subscribe()
	if err != nil {
		t.Fatalf("broker.Subscribe: %v", err)
	}
	defer unsub()

	// Advance clock past expiry so ListGroupInvites lazily expires the invite.
	now = now.Add(2 * time.Hour)

	resp, err := svc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
	if err != nil {
		t.Fatalf("ListGroupInvites: %v", err)
	}
	if len(resp.GetInvites()) != 1 || resp.GetInvites()[0].GetStatus() != InviteStatusExpired {
		t.Fatalf("ListGroupInvites = %+v, want 1 expired invite", resp.GetInvites())
	}

	select {
	case <-sub:
	case <-t.Context().Done():
		t.Fatal("timed out waiting for GroupInviteUpdated broker notification")
	}

	evRows, evErr := st.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 10,
	})
	if evErr != nil {
		t.Fatalf("ListEventsAfter: %v", evErr)
	}
	found := false
	for _, row := range evRows {
		if row.EventType != events.TypeGroupInviteUpdated {
			continue
		}
		decoded, decErr := events.DecodeRow(st, row)
		if decErr != nil {
			t.Fatalf("DecodeRow: %v", decErr)
		}
		inv := decoded.GetGroupInviteUpdated().GetInvite()
		if inv != nil && inv.GetInviteId() == inviteID && inv.GetStatus() == InviteStatusExpired {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected GroupInviteUpdated SSE event with invite_id=%q status=expired", inviteID)
	}
}

func TestRevokeGroupInviteLazilyExpiresUnSweptInvite(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	broker := events.NewBroker()
	st, err := store.Open(
		t.Context(),
		filepath.Join(t.TempDir(), "revoke-expired-group-invite.db"),
		store.WithEventBroker(broker),
		store.WithKEK(bytes.Repeat([]byte{0x44}, 32)),
	)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	localKey, err := peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), nowFn)
	if err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	svc, err := NewService(st, Config{
		PublicURL:     "https://owner.example.com",
		IsOwnAudience: func(a string) bool { return a == "https://owner.example.com" },
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	createResp, err := svc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncNameInt("RevokeExpiredGroup"),
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	inviteID := uuid.NewV7().String()
	createdMs := now.UnixMilli()
	expiresMs := now.Add(time.Hour).UnixMilli()

	inviterURLCT, inviterURLNonce, err := st.EncryptGroupInviteInviterBaseURL(inviteID, "https://owner.example.com")
	if err != nil {
		t.Fatalf("encrypt inviter base_url: %v", err)
	}
	inviterNameCT, inviterNameNonce, err := st.EncryptGroupInviteInviterDisplayName(inviteID, "Owner")
	if err != nil {
		t.Fatalf("encrypt inviter display_name: %v", err)
	}
	inviteeURLCT, inviteeURLNonce, err := st.EncryptGroupInviteInviteeBaseURL(inviteID, "https://bob.example.com")
	if err != nil {
		t.Fatalf("encrypt invitee base_url: %v", err)
	}
	inviteeNameCT, inviteeNameNonce, err := st.EncryptGroupInviteInviteeDisplayName(inviteID, "Bob")
	if err != nil {
		t.Fatalf("encrypt invitee display_name: %v", err)
	}
	snapBytes, err := proto.Marshal(&wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncNameInt("RevokeExpiredGroup"),
		SnapshotAtUnixMs: createdMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{{
			BaseUrl:     "https://owner.example.com",
			DisplayName: "Owner",
			KeyId:       localKey.KeyID,
			Role:        RoleOwner,
		}},
	})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	proofCT, proofNonce, err := st.EncryptGroupInviteProof(inviteID, []byte("proof"))
	if err != nil {
		t.Fatalf("encrypt proof: %v", err)
	}
	snapCT, snapNonce, err := st.EncryptGroupInviteSnapshot(inviteID, snapBytes)
	if err != nil {
		t.Fatalf("encrypt snapshot: %v", err)
	}
	if _, err = st.Writer().InsertGroupInvite(t.Context(), sqlcgen.InsertGroupInviteParams{
		InviteID:                     inviteID,
		GroupID:                      groupID,
		EncryptedName:                testEncNameInt("RevokeExpiredGroup"),
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     inviterURLCT,
		InviterBaseUrlNonce:          inviterURLNonce,
		InviterDisplayNameCiphertext: inviterNameCT,
		InviterDisplayNameNonce:      inviterNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     inviteeURLCT,
		InviteeBaseUrlNonce:          inviteeURLNonce,
		InviteeDisplayNameCiphertext: inviteeNameCT,
		InviteeDisplayNameNonce:      inviteeNameNonce,
		InviteeKeyID:                 "bob-key-id",
		ProofCiphertext:              proofCT,
		ProofNonce:                   proofNonce,
		SnapshotCiphertext:           snapCT,
		SnapshotNonce:                snapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    expiresMs,
		CreatedAt:                    createdMs,
		UpdatedAt:                    createdMs,
	}); err != nil {
		t.Fatalf("InsertGroupInvite: %v", err)
	}

	sub, unsub, err := broker.Subscribe()
	if err != nil {
		t.Fatalf("broker.Subscribe: %v", err)
	}
	defer unsub()

	// Advance clock past expiry without running any sweeper, then attempt revoke.
	now = now.Add(2 * time.Hour)

	_, err = svc.RevokeGroupInvite(t.Context(), &wicketv1.RevokeGroupInviteRequest{
		InviteId: inviteID,
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RevokeGroupInvite(expired) code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}

	invRow, err := st.Reader().GetGroupInviteByInviteID(t.Context(), inviteID)
	if err != nil {
		t.Fatalf("GetGroupInviteByInviteID: %v", err)
	}
	if invRow.Status != InviteStatusExpired {
		t.Fatalf("group invite status = %q, want %q", invRow.Status, InviteStatusExpired)
	}

	consumed, err := st.Reader().IsGroupInviteConsumed(t.Context(), sqlcgen.IsGroupInviteConsumedParams{
		GroupID:  groupID,
		InviteID: inviteID,
	})
	if err != nil {
		t.Fatalf("IsGroupInviteConsumed: %v", err)
	}
	if consumed {
		t.Fatal("expected expired group invite NOT to be recorded in group_consumed_invites")
	}

	select {
	case <-sub:
	case <-t.Context().Done():
		t.Fatal("timed out waiting for GroupInviteUpdated broker notification")
	}

	evRows, evErr := st.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 20,
	})
	if evErr != nil {
		t.Fatalf("ListEventsAfter: %v", evErr)
	}
	found := false
	for _, row := range evRows {
		if row.EventType != events.TypeGroupInviteUpdated {
			continue
		}
		decoded, decErr := events.DecodeRow(st, row)
		if decErr != nil {
			t.Fatalf("DecodeRow: %v", decErr)
		}
		inv := decoded.GetGroupInviteUpdated().GetInvite()
		if inv != nil && inv.GetInviteId() == inviteID && inv.GetStatus() == InviteStatusExpired {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected GroupInviteUpdated SSE event with invite_id=%q status=expired", inviteID)
	}
}
