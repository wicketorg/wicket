package group

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func newWhiteboxGroupService(t *testing.T, publicURL string, nowFn func() time.Time) (*Service, *store.Store, store.ServerKey) {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	key, err := peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), nowFn)
	if err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}

	svc, err := NewService(st, Config{
		PublicURL:     publicURL,
		IsOwnAudience: func(a string) bool { return a == publicURL },
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, st, key
}

func generateWhiteboxIdentity(t *testing.T) (suiteID, keyID string, pub []byte) {
	t.Helper()
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, _, err = suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return suite.ID(), peercrypto.KeyID(suite.ID(), pub), pub
}

func TestFoldAndSnapshotPendingPeers(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://alice.example.com", func() time.Time { return now })

	_, pendingKeyID, _ := generateWhiteboxIdentity(t)
	const pendingURL = "https://carol.example.com"

	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          "grp-pending-fold",
		EncryptedName:    testEncNameInt("Pending Fold"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: localKey.KeyID, Role: RoleAdmin},
			{BaseUrl: pendingURL, DisplayName: "Carol", KeyId: pendingKeyID, Role: RoleAdmin},
		},
		IncludedEventIds: []string{"ev-join-carol"},
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}

	snapCT, snapNonce, err := st.EncryptConversationBaseSnapshot("grp-pending-fold", snapBytes)
	if err != nil {
		t.Fatal(err)
	}
	var conv sqlcgen.Conversation
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var insErr error
		conv, insErr = q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               "grp-pending-fold",
			OwnRole:                RoleAdmin,
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if insErr != nil {
			return insErr
		}
		_, _, _, _, foldErr := svc.foldAndMaterializeTx(t.Context(), q, conv.ID, localKey.KeyID, nowMs)
		return foldErr
	})
	if err != nil {
		t.Fatalf("initial foldAndMaterializeTx: %v", err)
	}

	// Verify Carol is recorded in group_pending_peers, not conversation_members.
	if _, pendErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  pendingKeyID,
	}); pendErr != nil {
		t.Fatalf("expected Carol in group_pending_peers, err=%v", pendErr)
	}

	// 1. buildSignedSnapshotTx preserves pending member Carol and her admin role.
	var builtSnap *wicketv1.GroupSnapshot
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var snapErr error
		builtSnap, snapErr = svc.buildSignedSnapshotTx(t.Context(), q, conv, localKey, "Alice", nowMs+1)
		return snapErr
	})
	if err != nil {
		t.Fatalf("buildSignedSnapshotTx: %v", err)
	}
	if builtSnap.GetSnapshotAtUnixMs() != nowMs {
		t.Fatalf("built snapshot_at_unix_ms = %d, want %d", builtSnap.GetSnapshotAtUnixMs(), nowMs)
	}
	foundCarol := slices.ContainsFunc(builtSnap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
		return m.GetKeyId() == pendingKeyID && m.GetRole() == RoleAdmin && m.GetBaseUrl() == pendingURL
	})
	if !foundCarol {
		t.Fatalf("built snapshot roster missing pending admin Carol: %+v", builtSnap.GetRoster())
	}
	if !slices.Contains(builtSnap.GetIncludedEventIds(), "ev-join-carol") {
		t.Fatalf("built snapshot missing included event ID: %+v", builtSnap.GetIncludedEventIds())
	}

	// 2. When pending member leaves, foldAndMaterializeTx prunes their pending row.
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if insErr := svc.insertGroupEventFromReqTx(t.Context(), q, &wicketv1.DeliverGroupEventRequest{
			EventId:         "ev-carol-left",
			GroupId:         conv.PublicID,
			EventType:       EventMemberLeft,
			ActorKeyId:      pendingKeyID,
			SuccessorKeyId:  localKey.KeyID,
			EventSignature:  []byte("test-sig"),
			TimestampUnixMs: nowMs + 10,
		}, nowMs+10); insErr != nil {
			return insErr
		}
		_, _, _, _, foldErr := svc.foldAndMaterializeTx(t.Context(), q, conv.ID, localKey.KeyID, nowMs+10)
		return foldErr
	})
	if err != nil {
		t.Fatalf("fold after Carol leave: %v", err)
	}
	if _, pendErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  pendingKeyID,
	}); !errors.Is(pendErr, sql.ErrNoRows) {
		t.Fatalf("Carol pending row should be pruned after leave, err=%v", pendErr)
	}

	// 3. When local user leaves, foldAndMaterializeTx prunes ALL pending rows for the group.
	_, bobKeyID, _ := generateWhiteboxIdentity(t)
	snap2, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          "grp-local-leave",
		EncryptedName:    testEncNameInt("Local Leave"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: localKey.KeyID, Role: RoleAdmin},
			{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: bobKeyID, Role: RoleAdmin},
		},
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot 2: %v", err)
	}
	snap2Bytes, err := proto.Marshal(snap2)
	if err != nil {
		t.Fatalf("proto.Marshal 2: %v", err)
	}

	snap2CT, snap2Nonce, err := st.EncryptConversationBaseSnapshot("grp-local-leave", snap2Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var conv2 sqlcgen.Conversation
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var insErr error
		conv2, insErr = q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               "grp-local-leave",
			OwnRole:                RoleAdmin,
			BaseSnapshotCiphertext: snap2CT,
			BaseSnapshotNonce:      snap2Nonce,
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if insErr != nil {
			return insErr
		}
		if _, _, _, _, foldErr := svc.foldAndMaterializeTx(t.Context(), q, conv2.ID, localKey.KeyID, nowMs); foldErr != nil {
			return foldErr
		}
		if insEvErr := svc.insertGroupEventFromReqTx(t.Context(), q, &wicketv1.DeliverGroupEventRequest{
			EventId:         "ev-alice-left",
			GroupId:         conv2.PublicID,
			EventType:       EventMemberLeft,
			ActorKeyId:      localKey.KeyID,
			SuccessorKeyId:  bobKeyID,
			EventSignature:  []byte("test-sig"),
			TimestampUnixMs: nowMs + 20,
		}, nowMs+20); insEvErr != nil {
			return insEvErr
		}
		_, _, _, _, foldErr := svc.foldAndMaterializeTx(t.Context(), q, conv2.ID, localKey.KeyID, nowMs+20)
		return foldErr
	})
	if err != nil {
		t.Fatalf("fold after local leave: %v", err)
	}
	remaining, err := st.Reader().ListGroupPendingPeersByConversationID(t.Context(), conv2.ID)
	if err != nil {
		t.Fatalf("ListGroupPendingPeersByConversationID: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("remaining pending rows for left group = %+v, want 0", remaining)
	}
}

func TestInviteToGroupCountsPendingPeersAgainstMaxMembers(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	svc, st, localKey := newWhiteboxGroupService(t, "https://alice.example.com", func() time.Time { return now })

	roster := make([]*wicketv1.GroupMemberRef, 0, MaxGroupMembers)
	roster = append(roster, &wicketv1.GroupMemberRef{
		BaseUrl:     "https://alice.example.com",
		DisplayName: "Alice",
		KeyId:       localKey.KeyID,
		Role:        RoleAdmin,
	})
	for i := 1; i < MaxGroupMembers; i++ {
		_, kID, _ := generateWhiteboxIdentity(t)
		roster = append(roster, &wicketv1.GroupMemberRef{
			BaseUrl:     fmt.Sprintf("https://pending-%d.example.com", i),
			DisplayName: fmt.Sprintf("P%d", i),
			KeyId:       kID,
			Role:        RoleMember,
		})
	}

	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          "grp-full-pending",
		EncryptedName:    testEncNameInt("Full"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster:           roster,
	}, localKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}

	fullSnapCT, fullSnapNonce, err := st.EncryptConversationBaseSnapshot("grp-full-pending", snapBytes)
	if err != nil {
		t.Fatal(err)
	}
	extraURLCT, extraURLNonce, extraURLIdx, err := st.EncryptPeerBaseURL("https://extra.example.com")
	if err != nil {
		t.Fatal(err)
	}
	extraNameCT, extraNameNonce, err := st.EncryptPeerDisplayName(extraURLIdx, "Extra")
	if err != nil {
		t.Fatal(err)
	}
	extraSuite, extraKeyID, extraPub := generateWhiteboxIdentity(t)
	var extraPeer sqlcgen.Peer
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		conv, insErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               "grp-full-pending",
			OwnRole:                RoleAdmin,
			BaseSnapshotCiphertext: fullSnapCT,
			BaseSnapshotNonce:      fullSnapNonce,
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if insErr != nil {
			return insErr
		}
		if _, _, _, _, foldErr := svc.foldAndMaterializeTx(t.Context(), q, conv.ID, localKey.KeyID, nowMs); foldErr != nil {
			return foldErr
		}
		var upErr error
		extraPeer, upErr = q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
			PublicID:              "contact-extra",
			BaseUrlCiphertext:     extraURLCT,
			BaseUrlNonce:          extraURLNonce,
			BaseUrlBlindIndex:     extraURLIdx,
			DisplayNameCiphertext: extraNameCT,
			DisplayNameNonce:      extraNameNonce,
			SupportedSuites:       extraSuite,
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if upErr != nil {
			return upErr
		}
		_, pkErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    extraPeer.ID,
			SuiteID:   extraSuite,
			KeyID:     extraKeyID,
			PublicKey: extraPub,
			CreatedAt: nowMs,
		})
		return pkErr
	})
	if err != nil {
		t.Fatalf("seed full pending group: %v", err)
	}

	_, err = svc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       "grp-full-pending",
		ContactId:            extraPeer.PublicID,
		EncryptedMetadataKey: testMetaKeyInt(),
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("InviteToGroup err = %v (code %v), want CodeFailedPrecondition", err, connect.CodeOf(err))
	}
}

func TestPersistBootstrappedPeerTxScopesPendingDeletion(t *testing.T) {
	t.Parallel()

	nowMs := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC).UnixMilli()
	_, st, _ := newWhiteboxGroupService(t, "https://alice.example.com", func() time.Time { return time.UnixMilli(nowMs) })
	suiteID, joinerKeyID, joinerPub := generateWhiteboxIdentity(t)

	var convA, convB sqlcgen.Conversation
	err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var errA, errB error
		convA, errA = q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  "grp-a",
			OwnRole:   RoleMember,
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if errA != nil {
			return errA
		}
		convB, errB = q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  "grp-b",
			OwnRole:   RoleMember,
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if errB != nil {
			return errB
		}
		for _, c := range []sqlcgen.Conversation{convA, convB} {
			joinerURLCT, joinerURLNonce, joinerURLIdx, encErr := st.EncryptPendingPeerBaseURL(c.ID, joinerKeyID, "https://joiner.example.com")
			if encErr != nil {
				return encErr
			}
			joinerNameCT, joinerNameNonce, encErr := st.EncryptPendingPeerDisplayName(c.ID, joinerKeyID, "Joiner")
			if encErr != nil {
				return encErr
			}
			if _, pErr := q.UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
				ConversationID:        c.ID,
				ExpectedKeyID:         joinerKeyID,
				BaseUrlCiphertext:     joinerURLCT,
				BaseUrlNonce:          joinerURLNonce,
				BaseUrlBlindIndex:     joinerURLIdx,
				DisplayNameCiphertext: joinerNameCT,
				DisplayNameNonce:      joinerNameNonce,
				NextAttemptAt:         nowMs,
				CreatedAt:             nowMs,
			}); pErr != nil {
				return pErr
			}
		}
		bootURLCT, bootURLNonce, bootURLIdx, bErr := st.EncryptPeerBaseURL("https://joiner.example.com")
		if bErr != nil {
			return bErr
		}
		bootNameCT, bootNameNonce, bErr := st.EncryptPeerDisplayName(bootURLIdx, "Joiner")
		if bErr != nil {
			return bErr
		}
		return persistBootstrappedPeerTx(t.Context(), q, convA.ID, &bootstrappedJoiner{
			baseURL:       "https://joiner.example.com",
			urlCT:         bootURLCT,
			urlNonce:      bootURLNonce,
			urlBlindIndex: bootURLIdx,
			displayName:   "Joiner",
			nameCT:        bootNameCT,
			nameNonce:     bootNameNonce,
			suiteID:       suiteID,
			keyID:         joinerKeyID,
			pubKey:        joinerPub,
		}, nowMs)
	})
	if err != nil {
		t.Fatalf("persistBootstrappedPeerTx: %v", err)
	}

	if _, errA := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convA.ID,
		ExpectedKeyID:  joinerKeyID,
	}); !errors.Is(errA, sql.ErrNoRows) {
		t.Fatalf("convA pending row should be deleted, err=%v", errA)
	}
	if _, errB := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convB.ID,
		ExpectedKeyID:  joinerKeyID,
	}); errB != nil {
		t.Fatalf("convB pending row should remain for materialization, err=%v", errB)
	}
}
