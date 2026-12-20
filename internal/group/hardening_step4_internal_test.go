package group

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/controloutbox"
	"github.com/wicketchat/wicket/internal/peer"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

func TestDeliverGroupEventAndInviteTasksDropStaleRows(t *testing.T) {
	t.Parallel()

	nowFn := func() time.Time { return time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC) }
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"))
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
	p, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:        "peer-bob",
		BaseUrl:         "https://bob.example.com",
		DisplayName:     "Bob",
		SupportedSuites: peercrypto.SuiteIDMLDSA65Ed25519V1,
		CreatedAt:       nowMs,
		UpdatedAt:       nowMs,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	convActive, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-active",
		Name:      "Active",
		OwnRole:   RoleOwner,
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation(active): %v", err)
	}
	convLeft, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-left",
		Name:      "Left",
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
		EventId:   "ev-rename",
		GroupId:   convActive.PublicID,
		EventType: EventGroupRenamed,
		GroupName: "New",
	})
	if err != nil {
		t.Fatalf("marshal rename: %v", err)
	}
	dc := controloutbox.DeliveryContext{
		Row:     sqlcgen.ControlOutbox{Payload: renamePayload},
		Peer:    p,
		PeerKey: sqlcgen.PeerKey{KeyID: "bob-key"},
	}
	if err = svc.deliverGroupEventTask(t.Context(), dc); err != nil {
		t.Fatalf("expected stale event for departed peer to drop cleanly, got %v", err)
	}

	// Non-departure event on left group is dropped cleanly.
	renameLeftPayload, err := proto.Marshal(&wicketv1.DeliverGroupEventRequest{
		EventId:   "ev-rename-left",
		GroupId:   convLeft.PublicID,
		EventType: EventGroupRenamed,
		GroupName: "New",
	})
	if err != nil {
		t.Fatalf("marshal rename left: %v", err)
	}
	dcLeft := controloutbox.DeliveryContext{
		Row:     sqlcgen.ControlOutbox{Payload: renameLeftPayload},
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
		Row:  sqlcgen.ControlOutbox{Payload: invPayload},
		Peer: p,
	}); err != nil {
		t.Fatalf("expected stale invite for left group to drop cleanly, got %v", err)
	}
}
