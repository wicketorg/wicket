package group_test

import (
	"bytes"
	"database/sql"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestFoldWithRotatedKeyAliases(t *testing.T) {
	t.Parallel()
	nowMs := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC).UnixMilli()

	snap := &wicketv1.GroupSnapshot{
		GroupId:          "group-1",
		EncryptedName:    testEncName("Original"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          "mldsa65-ed25519-v1",
		SignerKeyId:      "alice-k1",
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: "alice-k1", Role: group.RoleOwner},
			{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: "bob-k1", Role: group.RoleMember},
		},
	}

	aliases := map[string]string{
		"alice-k1": "alice-k1",
		"alice-k2": "alice-k1",
		"bob-k1":   "bob-k1",
		"bob-k2":   "bob-k1",
	}

	events := []group.GroupEvent{
		{
			EventID:         "ev-rename",
			GroupID:         "group-1",
			EventType:       group.EventGroupRenamed,
			ActorKeyID:      "alice-k2",
			EncryptedName:   testEncName("Renamed By K2"),
			TimestampUnixMs: nowMs + 10,
		},
		{
			EventID:         "ev-promote",
			GroupID:         "group-1",
			EventType:       group.EventMemberPromoted,
			ActorKeyID:      "alice-k2",
			TargetKeyID:     "bob-k2",
			TimestampUnixMs: nowMs + 20,
		},
	}

	// Fold with own rotated key bob-k2 resolves bob-k1's promoted admin role.
	folded, err := group.FoldWithAliases(snap, events, "bob-k2", 0, aliases)
	if err != nil {
		t.Fatalf("FoldWithAliases: %v", err)
	}
	if !bytes.Equal(folded.EncryptedName, testEncName("Renamed By K2")) {
		t.Fatalf("folded.EncryptedName = %x, want %x", folded.EncryptedName, testEncName("Renamed By K2"))
	}
	if folded.OwnRole != group.RoleAdmin {
		t.Fatalf("folded.OwnRole = %q, want %q", folded.OwnRole, group.RoleAdmin)
	}
	if folded.LeftAtUnixMs != 0 {
		t.Fatalf("folded.LeftAtUnixMs = %d, want 0", folded.LeftAtUnixMs)
	}
	if !folded.AppliedEvents["ev-rename"] || !folded.AppliedEvents["ev-promote"] {
		t.Fatalf("expected both rotated-key events applied: %+v", folded.AppliedEvents)
	}
}

func TestFoldAndMaterializeAfterLocalRotation(t *testing.T) {
	t.Parallel()
	router := newMeshRouter()
	alice := newSyncTestNode(t, router, "https://alice.rotgrp.example", "Alice")
	bob := newSyncTestNode(t, router, "https://bob.rotgrp.example", "Bob")
	bobContactID := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Local Rot Group"),
		ContactIds:    []string{bobContactID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: bobContactID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("alice CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	drainNodes(t, alice, bob)

	var inviteID string
	invs, err := bob.store.Reader().ListGroupInvites(t.Context())
	if err != nil {
		t.Fatalf("bob ListGroupInvites: %v", err)
	}
	for _, inv := range invs {
		if inv.GroupID == groupID && inv.Direction == "incoming" && inv.Status == group.InviteStatusPending {
			inviteID = inv.InviteID
			break
		}
	}
	if inviteID == "" {
		t.Fatalf("bob missing incoming group invite for %s", groupID)
	}

	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: inviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("bob RespondGroupInvite: %v", err)
	}
	drainNodes(t, alice, bob)

	aliceConv, err := alice.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("alice GetConversationByPublicID: %v", err)
	}
	aliceMembers, err := alice.store.Reader().ListGroupMembersWithDetails(t.Context(), aliceConv.ID)
	if err != nil || len(aliceMembers) != 1 {
		t.Fatalf("alice sees bob joined: err=%v members=%d, want 1", err, len(aliceMembers))
	}
	bobConvBefore, err := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("bob GetConversationByPublicID: %v", err)
	}
	bobMembers, err := bob.store.Reader().ListGroupMembersWithDetails(t.Context(), bobConvBefore.ID)
	if err != nil || len(bobMembers) != 1 {
		t.Fatalf("bob sees alice in group: err=%v members=%d, want 1", err, len(bobMembers))
	}

	// Bob rotates his local signing key (bob-k1 -> bob-k2).
	rotRes, err := peer.RotateServerKey(t.Context(), bob.store, peer.RotateServerKeyOptions{
		Registry: peercrypto.DefaultRegistry(),
		Now:      time.Now,
	})
	if err != nil {
		t.Fatalf("bob RotateServerKey: %v", err)
	}
	// Pin bob's rotated key on alice so Alice accepts subsequent events and Bob gets events.
	bobNewKey, err := bob.store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bobPeerOnAlice, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.baseURL))
	if err != nil {
		t.Fatal(err)
	}
	pinNowMs := time.Now().UnixMilli()
	if err = alice.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if retErr := q.SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: sql.NullInt64{Int64: pinNowMs + peercrypto.KeyRotationGracePeriod.Milliseconds(), Valid: true},
			KeyID:      rotRes.OldKeyID,
		}); retErr != nil {
			return retErr
		}
		_, upErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    bobPeerOnAlice.ID,
			SuiteID:   bobNewKey.SuiteID,
			KeyID:     rotRes.NewKeyID,
			PublicKey: bobNewKey.PublicKey,
			CreatedAt: pinNowMs,
		})
		return upErr
	}); err != nil {
		t.Fatal(err)
	}

	// Alice renames the group, triggering foldAndMaterializeTx on Bob with ownKeyID = bob-k2.
	if _, err = alice.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Local Rot Group v2"),
	}); err != nil {
		t.Fatalf("alice RenameGroup: %v", err)
	}
	drainNodes(t, alice, bob)

	bobConv, err := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("bob GetConversationByPublicID after rename: %v", err)
	}
	if !bytes.Equal(bobConv.EncryptedName, testEncName("Local Rot Group v2")) {
		t.Fatalf("bob EncryptedName = %x, want %x", bobConv.EncryptedName, testEncName("Local Rot Group v2"))
	}
	pending, err := bob.store.Reader().ListGroupPendingPeersByConversationID(t.Context(), bobConv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("bob must not insert his own pre-rotation key into group_pending_peers: got %+v", pending)
	}
}

func TestGroupInviteAcrossInviterKeyRotation(t *testing.T) {
	t.Parallel()
	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.invrot.example", "Alice")
	bob := newTestNode(t, router, "https://bob.invrot.example", "Bob")
	linkContacts(t, alice, bob)

	reg := peercrypto.DefaultRegistry()
	nowMs := time.Now().UnixMilli()
	groupID := uuid.NewV7().String()
	inviteID := uuid.NewV7().String()

	// Alice creates proof + snapshot signed by K1.
	proof, err := peercrypto.SignGroupInviteProof(reg, &wicketv1.GroupInviteProof{
		InviteId:        inviteID,
		GroupId:         groupID,
		SuiteId:         alice.key.SuiteID,
		InviterKeyId:    alice.key.KeyID,
		InviteeBaseUrl:  bob.baseURL,
		InviteeKeyId:    bob.key.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	// Alice rotates her key K1 -> K2 and pins K2 on Bob.
	rotRes, err := peer.RotateServerKey(t.Context(), alice.store, peer.RotateServerKeyOptions{
		Registry: reg,
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceK2Row, err := alice.store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	aliceK2, err := alice.store.DecryptServerKey(aliceK2Row)
	if err != nil {
		t.Fatal(err)
	}
	alicePeerOnBob, err := bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatal(err)
	}
	if err = bob.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if retErr := q.SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: sql.NullInt64{Int64: nowMs + peercrypto.KeyRotationGracePeriod.Milliseconds(), Valid: true},
			KeyID:      rotRes.OldKeyID,
		}); retErr != nil {
			return retErr
		}
		_, upErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    alicePeerOnBob.ID,
			SuiteID:   aliceK2.SuiteID,
			KeyID:     rotRes.NewKeyID,
			PublicKey: aliceK2.PublicKey,
			CreatedAt: nowMs,
		})
		return upErr
	}); err != nil {
		t.Fatal(err)
	}

	// Snapshot signed by K2 (roster still lists K1) proves mixed-key proof+snapshot works.
	snap, err := peercrypto.SignGroupSnapshot(reg, &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncName("Inviter Rotated"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          aliceK2.SuiteID,
		SignerKeyId:      aliceK2.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: alice.baseURL, DisplayName: "Alice", KeyId: alice.key.KeyID, Role: group.RoleOwner},
		},
	}, aliceK2.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	// DeliverGroupInvite signed by K2 delivers proof signed by K1 and snapshot signed by K2.
	env, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		aliceK2.SuiteID,
		aliceK2.KeyID,
		aliceK2.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverGroupInviteRequest{
			Proof:                proof,
			InviterBaseUrl:       alice.baseURL,
			InviterDisplayName:   "Alice",
			Snapshot:             snap,
			EncryptedMetadataKey: testMetaKey(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.groupSvc.DeliverGroupInvite(t.Context(), env); err != nil {
		t.Fatalf("bob DeliverGroupInvite across inviter rotation failed: %v", err)
	}

	invRow, err := bob.store.Reader().GetGroupInviteByInviteID(t.Context(), inviteID)
	if err != nil {
		t.Fatal(err)
	}
	if invRow.InviterKeyID != alice.key.KeyID {
		t.Fatalf("stored InviterKeyID = %q, want proof key %q", invRow.InviterKeyID, alice.key.KeyID)
	}

	// Idempotent redelivery from K2 succeeds.
	if _, err = bob.groupSvc.DeliverGroupInvite(t.Context(), env); err != nil {
		t.Fatalf("idempotent DeliverGroupInvite across inviter rotation failed: %v", err)
	}

	// RespondGroupInvite verifies proof with K1 and snapshot with K2.
	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: inviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("bob RespondGroupInvite across inviter rotation failed: %v", err)
	}
}

func TestDeliverGroupEventRejectsBackdatedEventAcrossKeyRotation(t *testing.T) {
	t.Parallel()
	router := newMeshRouter()
	alice := newSyncTestNode(t, router, "https://alice.backdate.example", "Alice")
	bob := newSyncTestNode(t, router, "https://bob.backdate.example", "Bob")
	bobContactID := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Backdate Group"),
		ContactIds:    []string{bobContactID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: bobContactID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("alice CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	drainNodes(t, alice, bob)

	var inviteID string
	invs, err := bob.store.Reader().ListGroupInvites(t.Context())
	if err != nil {
		t.Fatalf("bob ListGroupInvites: %v", err)
	}
	for _, inv := range invs {
		if inv.GroupID == groupID && inv.Direction == "incoming" && inv.Status == group.InviteStatusPending {
			inviteID = inv.InviteID
			break
		}
	}
	if inviteID == "" {
		t.Fatalf("bob missing incoming group invite for %s", groupID)
	}
	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: inviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("bob RespondGroupInvite: %v", err)
	}
	drainNodes(t, alice, bob)

	// Alice sends a rename event under K1.
	if _, err = alice.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Renamed K1"),
	}); err != nil {
		t.Fatalf("alice RenameGroup: %v", err)
	}
	drainNodes(t, alice, bob)

	evs, err := bob.store.Reader().ListGroupEventsByGroupID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("bob ListGroupEventsByGroupID: %v", err)
	}
	var aliceK1Ts int64
	for _, ev := range evs {
		if ev.ActorKeyID == alice.key.KeyID && ev.TimestampUnixMs > aliceK1Ts {
			aliceK1Ts = ev.TimestampUnixMs
		}
	}
	if aliceK1Ts == 0 {
		t.Fatal("expected at least one event from Alice K1 on Bob")
	}

	// Alice rotates her server key (K1 -> K2) and Bob pins K2.
	rotRes, err := peer.RotateServerKey(t.Context(), alice.store, peer.RotateServerKeyOptions{
		Registry: peercrypto.DefaultRegistry(),
		Now:      time.Now,
	})
	if err != nil {
		t.Fatalf("alice RotateServerKey: %v", err)
	}
	aliceK2Row, err := alice.store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	aliceK2, err := alice.store.DecryptServerKey(aliceK2Row)
	if err != nil {
		t.Fatal(err)
	}
	alicePeerOnBob, err := bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatal(err)
	}
	pinNowMs := time.Now().UnixMilli()
	if err = bob.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if retErr := q.SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: sql.NullInt64{Int64: pinNowMs + peercrypto.KeyRotationGracePeriod.Milliseconds(), Valid: true},
			KeyID:      rotRes.OldKeyID,
		}); retErr != nil {
			return retErr
		}
		_, upErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    alicePeerOnBob.ID,
			SuiteID:   aliceK2.SuiteID,
			KeyID:     rotRes.NewKeyID,
			PublicKey: aliceK2.PublicKey,
			CreatedAt: pinNowMs,
		})
		return upErr
	}); err != nil {
		t.Fatal(err)
	}

	reg := peercrypto.DefaultRegistry()
	sendK2Event := func(ts int64, name string) error {
		evReq, signErr := peercrypto.SignGroupEvent(reg, aliceK2.SuiteID, aliceK2.PrivateKey, &wicketv1.DeliverGroupEventRequest{
			EventId:         uuid.NewV7().String(),
			GroupId:         groupID,
			EventType:       group.EventGroupRenamed,
			ActorKeyId:      aliceK2.KeyID,
			EncryptedName:   testEncName(name),
			TimestampUnixMs: ts,
		})
		if signErr != nil {
			t.Fatal(signErr)
		}
		env, envErr := alice.coder.SignMessage(
			wicketv1connect.PeerServiceDeliverGroupEventProcedure,
			peercrypto.DirectionRequest,
			aliceK2.SuiteID,
			aliceK2.KeyID,
			aliceK2.PrivateKey,
			bob.baseURL,
			nil,
			evReq,
		)
		if envErr != nil {
			t.Fatal(envErr)
		}
		_, rpcErr := bob.groupSvc.DeliverGroupEvent(t.Context(), env)
		return rpcErr
	}

	// Equal or older timestamp under rotated key K2 must be rejected.
	if err = sendK2Event(aliceK1Ts, "Equal Ts Under K2"); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("equal timestamp across rotation code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}
	if err = sendK2Event(aliceK1Ts-1, "Backdated Under K2"); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("backdated timestamp across rotation code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}

	// Strictly newer timestamp under rotated key K2 succeeds.
	if err = sendK2Event(aliceK1Ts+1, "Newer Under K2"); err != nil {
		t.Fatalf("newer timestamp across rotation failed: %v", err)
	}
}
