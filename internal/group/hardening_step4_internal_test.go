package group

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func testEncNameInt(label string) []byte {
	out := make([]byte, 40)
	out[3] = 1
	copy(out[4:], label)
	return out
}

func testMetaKeyInt() *wicketv1.EncryptedPayload {
	return &wicketv1.EncryptedPayload{
		CipherSuite: "sk-dist-v1",
		Header:      []byte{1, 2, 3, 4},
		Nonce:       make([]byte, 12),
		Ciphertext:  make([]byte, 272),
	}
}

func TestDeliverGroupEventAndInviteTasksDropStaleRows(t *testing.T) {
	t.Parallel()

	nowFn := func() time.Time { return time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC) }
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), nowFn); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	svc, err := NewService(st, Config{
		PublicURL:     "https://alice.example.com",
		IsOwnAudience: func(a string) bool { return a == "https://alice.example.com" },
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	nowMs := nowFn().UnixMilli()
	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://bob.example.com")
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              "peer-bob",
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	convActive, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-active",
		OwnRole:   RoleOwner,
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation(active): %v", err)
	}
	convLeft, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-left",
		OwnRole:   "",
		LeftAt:    sql.NullInt64{Int64: nowMs, Valid: true},
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation(left): %v", err)
	}
	if err = st.Writer().UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
		ConversationID: convLeft.ID,
		PeerID:         p.ID,
		Role:           RoleMember,
		CreatedAt:      nowMs,
	}); err != nil {
		t.Fatalf("add peer to left conv: %v", err)
	}

	// Non-departure event for departed peer on active group is dropped without dialing (controlOutbox is nil).
	renamePayload, err := proto.Marshal(&wicketv1.DeliverGroupEventRequest{
		EventId:       "ev-rename",
		GroupId:       convActive.PublicID,
		EventType:     EventGroupRenamed,
		EncryptedName: testEncNameInt("New"),
	})
	if err != nil {
		t.Fatalf("marshal rename: %v", err)
	}
	dc := controloutbox.DeliveryContext{
		Payload: renamePayload,
		Peer:    p,
		PeerKey: sqlcgen.PeerKey{KeyID: "bob-key"},
	}
	if err = svc.deliverGroupEventTask(t.Context(), dc); err != nil {
		t.Fatalf("expected stale event for departed peer to drop cleanly, got %v", err)
	}

	// Non-departure event on left group is dropped cleanly.
	renameLeftPayload, err := proto.Marshal(&wicketv1.DeliverGroupEventRequest{
		EventId:       "ev-rename-left",
		GroupId:       convLeft.PublicID,
		EventType:     EventGroupRenamed,
		EncryptedName: testEncNameInt("New"),
	})
	if err != nil {
		t.Fatalf("marshal rename left: %v", err)
	}
	dcLeft := controloutbox.DeliveryContext{
		Payload: renameLeftPayload,
		Peer:    p,
		PeerKey: sqlcgen.PeerKey{KeyID: "bob-key"},
	}
	if err = svc.deliverGroupEventTask(t.Context(), dcLeft); err != nil {
		t.Fatalf("expected stale event for left group to drop cleanly, got %v", err)
	}

	// MEMBER_LEFT on left group IS allowed (returns true).
	allowed, err := svc.shouldDeliverGroupEvent(t.Context(), dcLeft, &wicketv1.DeliverGroupEventRequest{
		GroupId:   convLeft.PublicID,
		EventType: EventMemberLeft,
	})
	if err != nil || !allowed {
		t.Fatalf("shouldDeliverGroupEvent(MEMBER_LEFT on left conv) = (%v, %v), want (true, nil)", allowed, err)
	}

	// MEMBER_REMOVED to removed target peer on active group IS allowed.
	allowed, err = svc.shouldDeliverGroupEvent(t.Context(), dc, &wicketv1.DeliverGroupEventRequest{
		GroupId:     convActive.PublicID,
		EventType:   EventMemberRemoved,
		TargetKeyId: "bob-key",
	})
	if err != nil || !allowed {
		t.Fatalf("shouldDeliverGroupEvent(MEMBER_REMOVED to target) = (%v, %v), want (true, nil)", allowed, err)
	}

	// Invite task for left group drops cleanly without dialing.
	invPayload, err := proto.Marshal(&wicketv1.DeliverGroupInviteRequest{
		Proof: &wicketv1.GroupInviteProof{
			InviteId: "inv-left",
			GroupId:  convLeft.PublicID,
		},
	})
	if err != nil {
		t.Fatalf("marshal invite: %v", err)
	}
	if err := svc.deliverGroupInviteTask(t.Context(), controloutbox.DeliveryContext{
		Payload: invPayload,
		Peer:    p,
	}); err != nil {
		t.Fatalf("expected stale invite for left group to drop cleanly, got %v", err)
	}
}

func TestPruneControlOutboxForGroupTx(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	nowMs := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC).UnixMilli()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x43}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://bob.example.com")
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              "peer-bob-prune",
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}

	enqueue := func(rpcType, dedupeKey string, msg proto.Message) {
		t.Helper()
		raw, mErr := proto.Marshal(msg)
		if mErr != nil {
			t.Fatal(mErr)
		}
		enc, encErr := controloutbox.EncryptPayload(st, rpcType, p.ID, dedupeKey, raw)
		if encErr != nil {
			t.Fatal(encErr)
		}
		if txErr := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
			_, eErr := controloutbox.EnqueueEncryptedTx(ctx, q, rpcType, p.ID, dedupeKey, enc, nowMs, time.Hour)
			return eErr
		}); txErr != nil {
			t.Fatal(txErr)
		}
	}

	enqueue(controloutbox.RPCTypeDeliverSenderKeyDistribution, "sk-target", &wicketv1.DeliverSenderKeyDistributionRequest{
		DistributionId: "dist-target",
		GroupId:        "grp-target",
	})
	enqueue(controloutbox.RPCTypeDeliverSenderKeyDistribution, "sk-other", &wicketv1.DeliverSenderKeyDistributionRequest{
		DistributionId: "dist-other",
		GroupId:        "grp-other",
	})
	enqueue(controloutbox.RPCTypeDeliverGroupEvent, "ev-rename-target", &wicketv1.DeliverGroupEventRequest{
		EventId:   "ev-rename-target",
		GroupId:   "grp-target",
		EventType: EventGroupRenamed,
	})
	enqueue(controloutbox.RPCTypeDeliverGroupEvent, "ev-leave-target", &wicketv1.DeliverGroupEventRequest{
		EventId:   "ev-leave-target",
		GroupId:   "grp-target",
		EventType: EventMemberLeft,
	})
	enqueue(controloutbox.RPCTypeDeliverGroupInvite, "inv-target", &wicketv1.DeliverGroupInviteRequest{
		Proof: &wicketv1.GroupInviteProof{
			InviteId: "inv-target",
			GroupId:  "grp-target",
		},
	})

	if txErr := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		return pruneControlOutboxForGroupTx(ctx, st, q, "grp-target")
	}); txErr != nil {
		t.Fatalf("pruneControlOutboxForGroupTx: %v", txErr)
	}

	remaining, err := st.Reader().ListControlOutboxByPeerID(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	gotKeys := make(map[string]bool, len(remaining))
	for _, r := range remaining {
		gotKeys[r.DedupeKey] = true
	}
	if len(gotKeys) != 2 || !gotKeys["sk-other"] || !gotKeys["ev-leave-target"] {
		t.Fatalf("remaining control_outbox keys = %v, want {sk-other, ev-leave-target}", gotKeys)
	}
}
