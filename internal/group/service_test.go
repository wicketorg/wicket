package group_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type meshRouter struct {
	mu       sync.RWMutex
	handlers map[string]http.Handler
}

func newMeshRouter() *meshRouter {
	return &meshRouter{handlers: make(map[string]http.Handler)}
}

func (m *meshRouter) register(baseURL string, h http.Handler) {
	m.mu.Lock()
	m.handlers[baseURL] = h
	m.mu.Unlock()
}

func (m *meshRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	origin := req.URL.Scheme + "://" + req.URL.Host
	m.mu.RLock()
	h, ok := m.handlers[origin]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no server registered at %s", origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type peerAdapter struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	peerSvc  *peer.Service
	groupSvc *group.Service
}

func (a *peerAdapter) GetServerKey(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
	return a.peerSvc.GetServerKey(ctx, req)
}

func (a *peerAdapter) DeliverGroupInvite(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return a.groupSvc.DeliverGroupInvite(ctx, req)
}

func (a *peerAdapter) DeliverGroupEvent(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return a.groupSvc.DeliverGroupEvent(ctx, req)
}

func (a *peerAdapter) RequestDirectMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return a.groupSvc.RequestDirectMessage(ctx, req)
}

func (a *peerAdapter) RespondDirectMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return a.groupSvc.RespondDirectMessage(ctx, req)
}

type testNode struct {
	baseURL       string
	displayName   string
	store         *store.Store
	broker        *events.Broker
	key           store.ServerKey
	peerSvc       *peer.Service
	groupSvc      *group.Service
	msgSvc        *messaging.Service
	controlOutbox *controloutbox.Worker
	peerClient    *peerclient.Client
	coder         *peercrypto.EnvelopeCoder
}

func newTestNode(t *testing.T, router *meshRouter, baseURL, displayName string) *testNode {
	t.Helper()
	return newTestNodeWithWorker(t, router, baseURL, displayName, true)
}

func newSyncTestNode(t *testing.T, router *meshRouter, baseURL, displayName string) *testNode {
	t.Helper()
	return newTestNodeWithWorker(t, router, baseURL, displayName, false)
}

func newTestNodeWithWorker(t *testing.T, router *meshRouter, baseURL, displayName string, startWorker bool) *testNode {
	t.Helper()

	broker := events.NewBroker()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithEventBroker(broker), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open(%s): %v", baseURL, err)
	}
	t.Cleanup(func() {
		broker.Close()
		_ = st.Close()
	})

	nowFn := time.Now
	reg := peercrypto.DefaultRegistry()
	key, err := peer.EnsureServerKeys(t.Context(), st, reg, nowFn)
	if err != nil {
		t.Fatalf("EnsureServerKeys(%s): %v", baseURL, err)
	}
	if _, identErr := st.Writer().UpsertServerIdentity(t.Context(), sqlcgen.UpsertServerIdentityParams{
		DisplayName: displayName,
		CreatedAt:   nowFn().UnixMilli(),
		UpdatedAt:   nowFn().UnixMilli(),
	}); identErr != nil {
		t.Fatalf("UpsertServerIdentity(%s): %v", baseURL, identErr)
	}

	pc := peerclient.New(peerclient.Config{Transport: router})
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	peerSvc, err := peer.NewService(st, peer.Config{
		PublicURL:  baseURL,
		Registry:   reg,
		Coder:      coder,
		PeerClient: pc,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("peer.NewService(%s): %v", baseURL, err)
	}

	co, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		Registry:      reg,
		Coder:         coder,
		IsOwnAudience: peerSvc.IsOwnAudience,
		Now:           nowFn,
		PollInterval:  15 * time.Millisecond,
		Backoff:       func(int64) time.Duration { return 25 * time.Millisecond },
	})
	if err != nil {
		t.Fatalf("controloutbox.NewWorker(%s): %v", baseURL, err)
	}

	groupSvc, err := group.NewService(st, group.Config{
		PublicURL:     baseURL,
		Registry:      reg,
		Coder:         coder,
		PeerClient:    pc,
		ControlOutbox: co,
		IsOwnAudience: peerSvc.IsOwnAudience,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("group.NewService(%s): %v", baseURL, err)
	}

	msgSvc, err := messaging.NewService(st, messaging.Config{
		Registry:      reg,
		Coder:         coder,
		IsOwnAudience: peerSvc.IsOwnAudience,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("messaging.NewService(%s): %v", baseURL, err)
	}

	_, h := peerclient.NewPeerServiceHandler(&peerAdapter{
		peerSvc:  peerSvc,
		groupSvc: groupSvc,
	})
	router.register(baseURL, h)

	if startWorker {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			co.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})
	}

	return &testNode{
		baseURL:       baseURL,
		displayName:   displayName,
		store:         st,
		broker:        broker,
		key:           key,
		peerSvc:       peerSvc,
		groupSvc:      groupSvc,
		msgSvc:        msgSvc,
		controlOutbox: co,
		peerClient:    pc,
		coder:         coder,
	}
}

func linkContacts(t *testing.T, a, b *testNode) string {
	t.Helper()
	nowMs := time.Now().UnixMilli()

	insertSide := func(dst, remote *testNode) string {
		urlCt, urlNonce, urlIdx, err := dst.store.EncryptPeerBaseURL(remote.baseURL)
		if err != nil {
			t.Fatalf("EncryptPeerBaseURL(%s -> %s): %v", dst.displayName, remote.displayName, err)
		}
		nameCt, nameNonce, err := dst.store.EncryptPeerDisplayName(urlIdx, remote.displayName)
		if err != nil {
			t.Fatalf("EncryptPeerDisplayName(%s -> %s): %v", dst.displayName, remote.displayName, err)
		}
		p, err := dst.store.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
			PublicID:              "contact-" + remote.displayName,
			BaseUrlCiphertext:     urlCt,
			BaseUrlNonce:          urlNonce,
			BaseUrlBlindIndex:     urlIdx,
			DisplayNameCiphertext: nameCt,
			DisplayNameNonce:      nameNonce,
			SupportedSuites:       remote.key.SuiteID,
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if err != nil {
			t.Fatalf("UpsertPeer(%s -> %s): %v", dst.displayName, remote.displayName, err)
		}
		if _, err := dst.store.Writer().UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    p.ID,
			SuiteID:   remote.key.SuiteID,
			KeyID:     remote.key.KeyID,
			PublicKey: remote.key.PublicKey,
			CreatedAt: nowMs,
		}); err != nil {
			t.Fatalf("UpsertPeerKey(%s -> %s): %v", dst.displayName, remote.displayName, err)
		}
		return p.PublicID
	}

	aID := insertSide(a, b)
	_ = insertSide(b, a)
	return aID
}

func drainNodes(t *testing.T, nodes ...*testNode) {
	t.Helper()
	for {
		dispatched := 0
		for _, n := range nodes {
			dispatched += n.controlOutbox.DrainDue(t.Context())
		}
		if dispatched == 0 {
			return
		}
	}
}

func waitFor(t *testing.T, cond func() bool, desc string) {
	t.Helper()
	for {
		if cond() {
			return
		}
		if t.Context().Err() != nil {
			t.Fatalf("timed out waiting for %s: %v", desc, t.Context().Err())
		}
		time.Sleep(15 * time.Millisecond) //nolint:forbidigo // polling helper
	}
}

func hasEventType(t *testing.T, st *store.Store, wantType string) bool {
	t.Helper()
	evs, err := st.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 200,
	})
	if err != nil {
		t.Fatalf("ListEventsAfterID: %v", err)
	}
	for _, ev := range evs {
		if ev.EventType == wantType {
			return true
		}
	}
	return false
}

func TestGroupLifecycleBootstrapRejoinAndSuccessorHandoff(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	charlie := newTestNode(t, router, "https://charlie.example.com", "Charlie")
	dave := newTestNode(t, router, "https://dave.example.com", "Dave")

	// Alice <-> Bob, Bob <-> Charlie, Alice <-> Dave.
	// Note: Alice and Charlie are NOT contacts!
	aliceBobID := linkContacts(t, alice, bob)
	bobCharlieID := linkContacts(t, bob, charlie)
	aliceDaveID := linkContacts(t, alice, dave)

	// 1. Alice creates a group and invites Bob.
	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Launch Team"),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()
	if createResp.GetConversation().GetOwnRole() != group.RoleOwner || createResp.GetConversation().GetMemberCount() != 1 {
		t.Fatalf("unexpected created group: %+v", createResp.GetConversation())
	}
	if !hasEventType(t, alice.store, events.TypeGroupUpdated) {
		t.Fatal("Alice missing group_updated event")
	}

	// SendMessage on a solo group with no other active members must fail with CodeFailedPrecondition.
	if _, sendErr := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupMsgPayload("hello group"),
	}); connect.CodeOf(sendErr) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage(solo group) code = %v, want CodeFailedPrecondition", connect.CodeOf(sendErr))
	}

	// ListConversations must NOT populate Conversation.peer for groups.
	convsResp, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(convsResp.GetConversations()) != 1 {
		t.Fatalf("len(conversations) = %d, want 1", len(convsResp.GetConversations()))
	}
	gc := convsResp.GetConversations()[0]
	if gc.GetKind() != "group" || gc.GetPeer() != nil || !bytes.Equal(gc.GetEncryptedName(), testEncName("Launch Team")) || gc.GetOwnRole() != group.RoleOwner || gc.GetMemberCount() != 1 {
		t.Fatalf("unexpected group conversation in ListConversations: %+v", gc)
	}

	// 2. Bob receives DeliverGroupInvite and accepts.
	var bobInviteID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInviteID = resp.GetInvites()[0].GetInviteId()
		return resp.GetInvites()[0].GetStatus() == group.InviteStatusPending
	}, "Bob receives pending group invite")

	if !hasEventType(t, bob.store, events.TypeGroupInviteReceived) {
		t.Fatal("Bob missing group_invite_received event")
	}

	acceptResp, err := bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInviteID,
		Accept:   true,
	})
	if err != nil {
		t.Fatalf("Bob RespondGroupInvite(accept): %v", err)
	}
	if acceptResp.GetInvite().GetStatus() != group.InviteStatusAccepted {
		t.Fatalf("Bob invite status = %q, want accepted", acceptResp.GetInvite().GetStatus())
	}
	if !hasEventType(t, bob.store, events.TypeGroupInviteUpdated) {
		t.Fatal("Bob missing group_invite_updated event")
	}

	// Alice receives Bob's MEMBER_JOINED -> 2 members.
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined")

	// 3. Alice renames group and promotes Bob; Alice steps down; Bob cannot step down as last admin.
	if _, renErr := alice.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Core Launch"),
	}); renErr != nil {
		t.Fatalf("RenameGroup: %v", renErr)
	}
	waitFor(t, func() bool {
		c, lookupErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && bytes.Equal(c.EncryptedName, testEncName("Core Launch"))
	}, "Bob sees renamed group")

	if _, promErr := alice.groupSvc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         aliceBobID,
	}); promErr != nil {
		t.Fatalf("PromoteGroupMember: %v", promErr)
	}
	waitFor(t, func() bool {
		c, lookupErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && c.OwnRole == group.RoleAdmin
	}, "Bob promoted to admin")

	// Owner cannot step down as admin.
	if _, stepErr := alice.groupSvc.StepDownGroupAdmin(t.Context(), &wicketv1.StepDownGroupAdminRequest{
		ConversationId: groupID,
	}); connect.CodeOf(stepErr) != connect.CodeFailedPrecondition {
		t.Fatalf("Alice StepDownGroupAdmin(owner) code = %v, want CodeFailedPrecondition", connect.CodeOf(stepErr))
	}

	// Admin Bob cannot remove owner Alice.
	bobAlicePeer, err := bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatalf("Bob GetPeerByBaseURL(Alice): %v", err)
	}
	if _, remErr := bob.groupSvc.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobAlicePeer.PublicID,
	}); connect.CodeOf(remErr) != connect.CodeFailedPrecondition {
		t.Fatalf("Bob RemoveGroupMember(owner) code = %v, want CodeFailedPrecondition", connect.CodeOf(remErr))
	}

	// Admin Bob can step down while owner Alice remains, and Alice can promote Bob again.
	if _, stepErr := bob.groupSvc.StepDownGroupAdmin(t.Context(), &wicketv1.StepDownGroupAdminRequest{
		ConversationId: groupID,
	}); stepErr != nil {
		t.Fatalf("Bob StepDownGroupAdmin: %v", stepErr)
	}
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		if memErr != nil {
			return false
		}
		for _, m := range resp.GetMembers() {
			if m.GetKeyId() == bob.key.KeyID && m.GetRole() == group.RoleMember {
				return true
			}
		}
		return false
	}, "Alice sees Bob stepped down")

	if _, promErr := alice.groupSvc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         aliceBobID,
	}); promErr != nil {
		t.Fatalf("PromoteGroupMember(Bob again): %v", promErr)
	}
	waitFor(t, func() bool {
		c, lookupErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && c.OwnRole == group.RoleAdmin
	}, "Bob promoted back to admin")

	// 4. Bob invites Charlie (unknown to Alice!).
	if _, invErr := bob.groupSvc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            bobCharlieID,
		EncryptedMetadataKey: testMetaKey(),
	}); invErr != nil {
		t.Fatalf("Bob InviteToGroup(Charlie): %v", invErr)
	}

	var charlieInviteID string
	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		charlieInviteID = resp.GetInvites()[0].GetInviteId()
		return resp.GetInvites()[0].GetStatus() == group.InviteStatusPending
	}, "Charlie receives group invite from Bob")

	if _, accErr := charlie.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: charlieInviteID,
		Accept:   true,
	}); accErr != nil {
		t.Fatalf("Charlie RespondGroupInvite(accept): %v", accErr)
	}

	// Verify:
	// - Charlie async-verifies Alice from group_pending_peers via GetServerKey (into peers + peer_keys).
	// - Alice bootstraps unknown Charlie via Bob's invite_proof + GetServerKey(Charlie) -> 3 members!
	waitFor(t, func() bool {
		p, lookupErr := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
		if lookupErr != nil || p.IsContact != 0 {
			return false
		}
		keys, keysErr := charlie.store.Reader().ListPeerKeysByPeerID(t.Context(), p.ID)
		return keysErr == nil && len(keys) == 1 && keys[0].KeyID == alice.key.KeyID
	}, "Charlie promotes Alice from group_pending_peers to verified peer")

	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 3
	}, "Alice bootstraps unknown Charlie and sees 3 members")

	waitFor(t, func() bool {
		resp, memErr := bob.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 3
	}, "Bob records Charlie's join and sees 3 members")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice GetPeerByBaseURL(Charlie): %v", err)
	}
	if aliceCharliePeer.IsContact != 0 {
		t.Fatalf("Alice's Charlie peer = (is_contact=%d), want 0", aliceCharliePeer.IsContact)
	}

	// 5. Bob removes Charlie -> Charlie receives MEMBER_REMOVED and sets left_at.
	if _, remErr := bob.groupSvc.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobCharlieID,
	}); remErr != nil {
		t.Fatalf("Bob RemoveGroupMember(Charlie): %v", remErr)
	}
	waitFor(t, func() bool {
		c, lookupErr := charlie.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && c.LeftAt.Valid
	}, "Charlie sets left_at after removal")

	// 6. Bob re-invites Charlie with a fresh invite_id -> Charlie re-joins cleanly!
	reinvResp, err := bob.groupSvc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            bobCharlieID,
		EncryptedMetadataKey: testMetaKey(),
	})
	if err != nil {
		t.Fatalf("Bob re-invite Charlie: %v", err)
	}
	freshInviteID := reinvResp.GetInvite().GetInviteId()
	waitFor(t, func() bool {
		inv, lookupErr := charlie.store.Reader().GetGroupInviteByInviteID(t.Context(), freshInviteID)
		return lookupErr == nil && inv.Status == group.InviteStatusPending
	}, "Charlie receives fresh re-invite")

	if _, accErr := charlie.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: freshInviteID,
		Accept:   true,
	}); accErr != nil {
		t.Fatalf("Charlie accept fresh re-invite: %v", accErr)
	}
	charlieConv, err := charlie.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil || charlieConv.LeftAt.Valid || charlieConv.OwnRole != group.RoleMember {
		t.Fatalf("Charlie rejoined conv = (leftAt=%v, role=%q), err=%v", charlieConv.LeftAt, charlieConv.OwnRole, err)
	}

	// 7. Alice (sole owner) cannot leave without successor, then leaves nominating Bob as owner.
	if _, leaveErr := alice.groupSvc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId: groupID,
	}); connect.CodeOf(leaveErr) != connect.CodeFailedPrecondition {
		t.Fatalf("Alice LeaveGroup(no successor) code = %v, want CodeFailedPrecondition", connect.CodeOf(leaveErr))
	}

	if _, leaveErr := alice.groupSvc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId:  groupID,
		SuccessorPeerId: aliceBobID,
	}); leaveErr != nil {
		t.Fatalf("Alice LeaveGroup(successor=Bob): %v", leaveErr)
	}

	waitFor(t, func() bool {
		c, lookupErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && c.OwnRole == group.RoleOwner
	}, "Bob promoted to owner via Alice's successor handoff")

	// 8. Bob (now owner) invites Dave -> Dave declines -> no conversation created.
	bobDaveID := linkContacts(t, bob, dave)
	_ = aliceDaveID
	daveInvResp, err := bob.groupSvc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            bobDaveID,
		EncryptedMetadataKey: testMetaKey(),
	})
	if err != nil {
		t.Fatalf("Bob InviteToGroup(Dave): %v", err)
	}
	daveInvID := daveInvResp.GetInvite().GetInviteId()
	waitFor(t, func() bool {
		inv, lookupErr := dave.store.Reader().GetGroupInviteByInviteID(t.Context(), daveInvID)
		return lookupErr == nil && inv.Status == group.InviteStatusPending
	}, "Dave receives invite")

	declineResp, err := dave.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: daveInvID,
		Accept:   false,
	})
	if err != nil {
		t.Fatalf("Dave RespondGroupInvite(decline): %v", err)
	}
	if declineResp.GetInvite().GetStatus() != group.InviteStatusDeclined || declineResp.GetConversation() != nil {
		t.Fatalf("unexpected decline response: %+v", declineResp)
	}

	// 9. Verify system event messages were recorded on Alice, Bob, and Charlie.
	aliceMsgs, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages: %v", err)
	}
	aliceSysBodies := make([]string, 0, len(aliceMsgs.GetMessages()))
	for _, m := range aliceMsgs.GetMessages() {
		if !m.GetIsSystem() {
			t.Fatalf("unexpected non-system message on Alice: %+v", m)
		}
		if m.GetDirection() != wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING ||
			m.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED ||
			m.GetSenderPeerId() != "" {
			t.Fatalf("invalid system message shape on Alice: %+v", m)
		}
		aliceSysBodies = append(aliceSysBodies, m.GetSystemEvent().GetType())
	}
	for _, want := range []string{
		group.EventMemberJoined,
		group.EventMemberPromoted,
		group.EventAdminSteppedDown,
		group.EventMemberLeft,
	} {
		if !slices.Contains(aliceSysBodies, want) {
			t.Fatalf("Alice system event types = %v, missing %q", aliceSysBodies, want)
		}
	}
	if !hasEventType(t, alice.store, events.TypeMessageCreated) {
		t.Fatal("Alice missing message_created event for system messages")
	}

	charlieMsgs, err := charlie.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Charlie ListMessages: %v", err)
	}
	var charlieSysBodies []string
	for _, m := range charlieMsgs.GetMessages() {
		if m.GetIsSystem() {
			charlieSysBodies = append(charlieSysBodies, m.GetSystemEvent().GetType())
		}
	}
	for _, want := range []string{group.EventMemberJoined, group.EventMemberRemoved} {
		if !slices.Contains(charlieSysBodies, want) {
			t.Fatalf("Charlie system event types = %v, missing %q", charlieSysBodies, want)
		}
	}
}

func TestSystemMessagesDeduplicatedAndNoOpSkipped(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	aliceBobID := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Alpha"),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	var bobInvID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInvID = resp.GetInvites()[0].GetInviteId()
		return true
	}, "Bob receives invite")

	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Bob accept invite: %v", err)
	}
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined")

	// Send a valid signed GROUP_RENAMED from Alice to Bob twice with the same event_id.
	coder := peercrypto.NewEnvelopeCoder()
	nowMs := time.Now().UnixMilli()
	renameReq, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), alice.key.SuiteID, alice.key.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      alice.key.KeyID,
		EncryptedName:   testEncName("Beta"),
		TimestampUnixMs: nowMs,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(rename): %v", err)
	}
	signedRename, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.baseURL,
		nil,
		renameReq,
	)
	if err != nil {
		t.Fatalf("sign rename event: %v", err)
	}
	if _, err = bob.groupSvc.DeliverGroupEvent(t.Context(), signedRename); err != nil {
		t.Fatalf("first DeliverGroupEvent(rename): %v", err)
	}
	if _, err = bob.groupSvc.DeliverGroupEvent(t.Context(), signedRename); err != nil {
		t.Fatalf("duplicate DeliverGroupEvent(rename): %v", err)
	}

	// Send an unauthorized GROUP_RENAMED from Bob (non-admin) to Alice -> rejected pre-insert with CodePermissionDenied.
	unauthRename, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), bob.key.SuiteID, bob.key.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bob.key.KeyID,
		EncryptedName:   testEncName("Hijacked"),
		TimestampUnixMs: nowMs + 100,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(unauth rename): %v", err)
	}
	signedUnauth, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.baseURL,
		nil,
		unauthRename,
	)
	if err != nil {
		t.Fatalf("sign unauthorized rename: %v", err)
	}
	if _, err = alice.groupSvc.DeliverGroupEvent(t.Context(), signedUnauth); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverGroupEvent(unauth rename) code = %v, want CodePermissionDenied", connect.CodeOf(err))
	}
	if _, lookupErr := alice.store.Reader().GetGroupEventByEventID(t.Context(), unauthRename.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("unauthorized rename was inserted into group_events: err=%v", lookupErr)
	}

	// Bob should have exactly one "Alice renamed the group to Beta" message (no duplicate).
	bobMsgs, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	renameCount := 0
	for _, m := range bobMsgs.GetMessages() {
		if m.GetIsSystem() && m.GetSystemEvent().GetType() == group.EventGroupRenamed && bytes.Equal(m.GetSystemEvent().GetEncryptedNewName(), testEncName("Beta")) {
			renameCount++
		}
	}
	if renameCount != 1 {
		t.Fatalf("Bob rename system message count = %d, want 1", renameCount)
	}

	// Alice must NOT have any "Hijacked" rename system message.
	aliceMsgs, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages: %v", err)
	}
	for _, m := range aliceMsgs.GetMessages() {
		if m.GetIsSystem() && bytes.Equal(m.GetSystemEvent().GetEncryptedNewName(), testEncName("Hijacked")) {
			t.Fatalf("Alice unexpectedly inserted system message for unauthorized rename: %+v", m)
		}
	}
}

func TestDeliverGroupInviteRejectsNonContactAndBadSignature(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")

	// Insert Alice on Bob as a verified group-only peer (is_contact = 0).
	nowMs := time.Now().UnixMilli()
	aliceURLCt, aliceURLNonce, aliceURLIdx, err := bob.store.EncryptPeerBaseURL(alice.baseURL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	aliceNameCt, aliceNameNonce, err := bob.store.EncryptPeerDisplayName(aliceURLIdx, "Alice")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	aliceOnBob, err := bob.store.Writer().InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:              "group-only-alice",
		BaseUrlCiphertext:     aliceURLCt,
		BaseUrlNonce:          aliceURLNonce,
		BaseUrlBlindIndex:     aliceURLIdx,
		DisplayNameCiphertext: aliceNameCt,
		DisplayNameNonce:      aliceNameNonce,
		SupportedSuites:       alice.key.SuiteID,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer: %v", err)
	}
	if _, pkErr := bob.store.Writer().UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
		PeerID:    aliceOnBob.ID,
		SuiteID:   alice.key.SuiteID,
		KeyID:     alice.key.KeyID,
		PublicKey: alice.key.PublicKey,
		CreatedAt: nowMs,
	}); pkErr != nil {
		t.Fatalf("UpsertPeerKey: %v", pkErr)
	}

	invTestID := uuid.NewV7().String()
	grpTestID := uuid.NewV7().String()
	proof, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        invTestID,
		GroupId:         grpTestID,
		SuiteId:         alice.key.SuiteID,
		InviterKeyId:    alice.key.KeyID,
		InviteeBaseUrl:  bob.baseURL,
		InviteeKeyId:    bob.key.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof: %v", err)
	}
	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          grpTestID,
		EncryptedName:    testEncName("Secret"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          alice.key.SuiteID,
		SignerKeyId:      alice.key.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: alice.baseURL, DisplayName: "Alice", KeyId: alice.key.KeyID, Role: group.RoleOwner},
		},
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}

	env, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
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
		t.Fatalf("SignMessage: %v", err)
	}

	// Non-contact must be rejected with CodePermissionDenied.
	if _, rpcErr := bob.groupSvc.DeliverGroupInvite(t.Context(), env); connect.CodeOf(rpcErr) != connect.CodePermissionDenied {
		t.Fatalf("DeliverGroupInvite(non-contact) code = %v, want CodePermissionDenied", connect.CodeOf(rpcErr))
	}

	// Promote Alice to contact, then tamper with snapshot signature (keeping matching hash) -> CodeUnauthenticated.
	linkContacts(t, alice, bob)
	badSnap := proto.CloneOf(snap)
	badSnap.EncryptedName = testEncName("Tampered")
	badHash, hashErr := peercrypto.SnapshotHash(badSnap)
	if hashErr != nil {
		t.Fatalf("SnapshotHash(badSnap): %v", hashErr)
	}
	badSnap.SnapshotHash = badHash
	badEnv, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverGroupInviteRequest{
			Proof:                proof,
			InviterBaseUrl:       alice.baseURL,
			InviterDisplayName:   "Alice",
			Snapshot:             badSnap,
			EncryptedMetadataKey: testMetaKey(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage tampered: %v", err)
	}
	if _, rpcErr := bob.groupSvc.DeliverGroupInvite(t.Context(), badEnv); connect.CodeOf(rpcErr) != connect.CodeUnauthenticated {
		t.Fatalf("DeliverGroupInvite(tampered snapshot) code = %v, want CodeUnauthenticated", connect.CodeOf(rpcErr))
	}
}

func TestJoinTimeSnapshotReconciliationAndConcurrentJoinerFanout(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newSyncTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newSyncTestNode(t, router, "https://bob.example.com", "Bob")
	charlie := newSyncTestNode(t, router, "https://charlie.example.com", "Charlie")

	// Alice <-> Bob and Alice <-> Charlie. Bob and Charlie do NOT know each other!
	aliceBobID := linkContacts(t, alice, bob)
	aliceCharlieID := linkContacts(t, alice, charlie)

	// Alice creates group inviting BOTH Bob and Charlie at once.
	// Both invites carry the initial 1-member [Alice] snapshot!
	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Concurrent Group"),
		ContactIds:    []string{aliceBobID, aliceCharlieID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
			{ContactId: aliceCharlieID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	// Synchronously deliver both initial 1-member invites.
	drainNodes(t, alice, bob, charlie)

	bResp, err := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
	if err != nil || len(bResp.GetInvites()) == 0 {
		t.Fatalf("Bob ListGroupInvites: err=%v len=%d", err, len(bResp.GetInvites()))
	}
	cResp, err := charlie.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
	if err != nil || len(cResp.GetInvites()) == 0 {
		t.Fatalf("Charlie ListGroupInvites: err=%v len=%d", err, len(cResp.GetInvites()))
	}
	bobInvID := bResp.GetInvites()[0].GetInviteId()
	charlieInvID := cResp.GetInvites()[0].GetInviteId()

	// Bob accepts first -> Alice now has [Alice, Bob].
	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Bob accept: %v", err)
	}
	drainNodes(t, alice, bob, charlie)

	aliceMembers, err := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
		ConversationId: groupID,
	})
	if err != nil || len(aliceMembers.GetMembers()) != 2 {
		t.Fatalf("Alice sees Bob joined: err=%v members=%d, want 2", err, len(aliceMembers.GetMembers()))
	}

	// Charlie accepts using the stale 1-member [Alice] snapshot!
	// Charlie sends MEMBER_JOINED to Alice -> Alice replies with fresh 3-member snapshot ->
	// Charlie reconciles Bob into his roster AND fans out MEMBER_JOINED to newly discovered Bob!
	if _, err = charlie.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: charlieInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Charlie accept: %v", err)
	}
	drainNodes(t, alice, bob, charlie)

	// All 3 nodes must converge to 3 members!
	for _, tc := range []struct {
		name string
		node *testNode
	}{
		{"Alice", alice},
		{"Bob", bob},
		{"Charlie", charlie},
	} {
		resp, memErr := tc.node.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		if memErr != nil || len(resp.GetMembers()) != 3 {
			t.Fatalf("%s converges to 3 members: err=%v members=%d, want 3", tc.name, memErr, len(resp.GetMembers()))
		}
	}
}

func TestSnapshotIngestionPreservesContactDisplayNameAndVerifiedKeys(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	charlie := newTestNode(t, router, "https://charlie.example.com", "Charlie")

	linkContacts(t, alice, bob)
	linkContacts(t, bob, charlie)

	// Bob has a custom local display name for Charlie ("My Friend Charlie").
	nowMs := time.Now().UnixMilli()
	charlieURLCt, charlieURLNonce, charlieURLIdx, err := bob.store.EncryptPeerBaseURL(charlie.baseURL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	charlieNameCt, charlieNameNonce, err := bob.store.EncryptPeerDisplayName(charlieURLIdx, "My Friend Charlie")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	if _, err = bob.store.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              "contact-Charlie",
		BaseUrlCiphertext:     charlieURLCt,
		BaseUrlNonce:          charlieURLNonce,
		BaseUrlBlindIndex:     charlieURLIdx,
		DisplayNameCiphertext: charlieNameCt,
		DisplayNameNonce:      charlieNameNonce,
		SupportedSuites:       charlie.key.SuiteID,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	}); err != nil {
		t.Fatalf("set custom display name: %v", err)
	}

	// Alice sends Bob a group invite whose snapshot lists:
	// 1. Charlie with a different display_name ("Spoofed Charlie") and real key_id -> must NOT overwrite Bob's contact display_name.
	// 2. A spoofed entry at charlie.baseURL with a DIFFERENT key_id -> must NOT overwrite Charlie's verified key.
	grpInvariantsID := uuid.NewV7().String()
	invInvariantsID := uuid.NewV7().String()
	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          grpInvariantsID,
		EncryptedName:    testEncName("Invariants"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          alice.key.SuiteID,
		SignerKeyId:      alice.key.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: alice.baseURL, DisplayName: "Alice", KeyId: alice.key.KeyID, Role: group.RoleOwner},
			{BaseUrl: charlie.baseURL, DisplayName: "Spoofed Charlie", KeyId: charlie.key.KeyID, Role: group.RoleMember},
			{BaseUrl: charlie.baseURL, DisplayName: "Evil Charlie", KeyId: "wrong-key-id", Role: group.RoleMember},
		},
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}
	proof, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        invInvariantsID,
		GroupId:         grpInvariantsID,
		SuiteId:         alice.key.SuiteID,
		InviterKeyId:    alice.key.KeyID,
		InviteeBaseUrl:  bob.baseURL,
		InviteeKeyId:    bob.key.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof: %v", err)
	}

	env, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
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
		t.Fatalf("SignMessage: %v", err)
	}
	if _, delivErr := bob.groupSvc.DeliverGroupInvite(t.Context(), env); delivErr != nil {
		t.Fatalf("DeliverGroupInvite: %v", delivErr)
	}
	if _, respErr := bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: invInvariantsID,
		Accept:   true,
	}); respErr != nil {
		t.Fatalf("Bob accept: %v", respErr)
	}

	gotCharlie, err := bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("GetPeerByBaseURL(Charlie): %v", err)
	}
	charlieName, decErr := bob.store.DecryptPeerDisplayName(gotCharlie.BaseUrlBlindIndex, gotCharlie.DisplayNameCiphertext, gotCharlie.DisplayNameNonce)
	if decErr != nil {
		t.Fatalf("DecryptPeerDisplayName: %v", decErr)
	}
	if charlieName != "My Friend Charlie" {
		t.Fatalf("contact display_name overwritten: got %q, want %q", charlieName, "My Friend Charlie")
	}
	if gotCharlie.IsContact != 1 {
		t.Fatalf("contact trust downgraded: (is_contact=%d)", gotCharlie.IsContact)
	}
	keys, err := bob.store.Reader().ListPeerKeysByPeerID(t.Context(), gotCharlie.ID)
	if err != nil || len(keys) != 1 || keys[0].KeyID != charlie.key.KeyID {
		t.Fatalf("contact peer_keys tampered: %v, err=%v", keys, err)
	}
}

func TestGroup50MemberCapOnSendAndReceive(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	linkContacts(t, alice, bob)

	// Send side: CreateGroup with 50 contact IDs (= 51 total members) must fail.
	tooMany := make([]string, 50)
	for i := range 50 {
		tooMany[i] = fmt.Sprintf("contact-%d", i)
	}
	if _, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Too Big"),
		ContactIds:    tooMany,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("CreateGroup(51 members) code = %v, want CodeInvalidArgument", connect.CodeOf(err))
	}

	// Receive side: DeliverGroupInvite with a 50-member roster (excluding invitee Bob) must be rejected with CodeFailedPrecondition.
	nowMs := time.Now().UnixMilli()
	roster50 := make([]*wicketv1.GroupMemberRef, 0, group.MaxGroupMembers)
	roster50 = append(roster50, &wicketv1.GroupMemberRef{
		BaseUrl:     alice.baseURL,
		DisplayName: "Alice",
		KeyId:       alice.key.KeyID,
		Role:        group.RoleAdmin,
	})
	for i := 1; i < group.MaxGroupMembers; i++ {
		roster50 = append(roster50, &wicketv1.GroupMemberRef{
			BaseUrl:     fmt.Sprintf("https://m%02d.example.com", i),
			DisplayName: fmt.Sprintf("M%02d", i),
			KeyId:       fmt.Sprintf("key-%02d", i),
			Role:        group.RoleMember,
		})
	}
	grpFullID := uuid.NewV7().String()
	invFullID := uuid.NewV7().String()
	snap50, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          grpFullID,
		EncryptedName:    testEncName("Full 50"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          alice.key.SuiteID,
		SignerKeyId:      alice.key.KeyID,
		Roster:           roster50,
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(50): %v", err)
	}
	proof, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        invFullID,
		GroupId:         grpFullID,
		SuiteId:         alice.key.SuiteID,
		InviterKeyId:    alice.key.KeyID,
		InviteeBaseUrl:  bob.baseURL,
		InviteeKeyId:    bob.key.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof: %v", err)
	}
	env, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverGroupInviteRequest{
			Proof:                proof,
			InviterBaseUrl:       alice.baseURL,
			InviterDisplayName:   "Alice",
			Snapshot:             snap50,
			EncryptedMetadataKey: testMetaKey(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if _, rpcErr := bob.groupSvc.DeliverGroupInvite(t.Context(), env); connect.CodeOf(rpcErr) != connect.CodeFailedPrecondition {
		t.Fatalf("DeliverGroupInvite(50-member group) code = %v, want CodeFailedPrecondition", connect.CodeOf(rpcErr))
	}

	// Verify DeliverGroupEvent enforces idempotency and rejects non-matching actor_key_id.
	badActorEnv, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverGroupEventRequest{
			EventId:         "ev-bad-actor",
			GroupId:         grpFullID,
			EventType:       group.EventGroupRenamed,
			ActorKeyId:      bob.key.KeyID, // does not match env.key_id (alice)
			EncryptedName:   testEncName("Spoofed"),
			TimestampUnixMs: nowMs,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage bad actor: %v", err)
	}
	if _, rpcErr := bob.groupSvc.DeliverGroupEvent(t.Context(), badActorEnv); connect.CodeOf(rpcErr) != connect.CodePermissionDenied {
		t.Fatalf("DeliverGroupEvent(actor_key_id mismatch) code = %v, want CodePermissionDenied", connect.CodeOf(rpcErr))
	}
}

func TestDeliverGroupEventRejectsNonMembersAndCrossGroupDuplicate(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	outsider := newTestNode(t, router, "https://outsider.example.com", "Outsider")

	aliceBobID := linkContacts(t, alice, bob)
	linkContacts(t, alice, outsider)

	// Alice creates group A and invites Bob; Bob joins.
	createA, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Group A"),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup A: %v", err)
	}
	groupAID := createA.GetConversation().GetId()

	var bobInvID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInvID = resp.GetInvites()[0].GetInviteId()
		return true
	}, "Bob receives invite for Group A")

	if _, accErr := bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInvID,
		Accept:   true,
	}); accErr != nil {
		t.Fatalf("Bob accept Group A: %v", accErr)
	}
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupAID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined Group A")

	// Verify Alice's outgoing invite transitioned from pending to accepted.
	aliceOutInv, err := alice.store.Reader().GetGroupInviteByInviteID(t.Context(), bobInvID)
	if err != nil {
		t.Fatalf("Alice GetGroupInviteByInviteID: %v", err)
	}
	if aliceOutInv.Status != group.InviteStatusAccepted {
		t.Fatalf("Alice outgoing invite status = %q, want %q", aliceOutInv.Status, group.InviteStatusAccepted)
	}

	nowMs := time.Now().UnixMilli()

	// 1. Outsider (1-on-1 contact, NOT a group member) calls DeliverGroupEvent -> CodePermissionDenied, no group_events row, no snapshot.
	outsiderReq, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), outsider.key.SuiteID, outsider.key.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupAID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      outsider.key.KeyID,
		EncryptedName:   testEncName("Hacked"),
		TimestampUnixMs: nowMs,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent outsider: %v", err)
	}
	outsiderEnv, err := outsider.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		outsider.key.SuiteID,
		outsider.key.KeyID,
		outsider.key.PrivateKey,
		alice.baseURL,
		nil,
		outsiderReq,
	)
	if err != nil {
		t.Fatalf("SignMessage outsider: %v", err)
	}
	if resp, rpcErr := alice.groupSvc.DeliverGroupEvent(t.Context(), outsiderEnv); connect.CodeOf(rpcErr) != connect.CodePermissionDenied || resp != nil {
		t.Fatalf("DeliverGroupEvent(outsider) = (%v, %v), want (nil, CodePermissionDenied)", resp, connect.CodeOf(rpcErr))
	}
	if _, lookupErr := alice.store.Reader().GetGroupEventByEventID(t.Context(), outsiderReq.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("outsider event polluted group_events: err=%v", lookupErr)
	}

	// 2. Alice removes Bob; removed Bob calls DeliverGroupEvent -> CodePermissionDenied, no group_events row, no snapshot.
	if _, remErr := alice.groupSvc.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: groupAID,
		PeerId:         aliceBobID,
	}); remErr != nil {
		t.Fatalf("RemoveGroupMember(Bob): %v", remErr)
	}
	removedBobReq, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), bob.key.SuiteID, bob.key.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         groupAID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bob.key.KeyID,
		EncryptedName:   testEncName("Ghost Rename"),
		TimestampUnixMs: nowMs + 10,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent removed Bob: %v", err)
	}
	removedBobEnv, err := bob.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.baseURL,
		nil,
		removedBobReq,
	)
	if err != nil {
		t.Fatalf("SignMessage removed Bob: %v", err)
	}
	if resp, rpcErr := alice.groupSvc.DeliverGroupEvent(t.Context(), removedBobEnv); connect.CodeOf(rpcErr) != connect.CodePermissionDenied || resp != nil {
		t.Fatalf("DeliverGroupEvent(removed member) = (%v, %v), want (nil, CodePermissionDenied)", resp, connect.CodeOf(rpcErr))
	}
	if _, lookupErr := alice.store.Reader().GetGroupEventByEventID(t.Context(), removedBobReq.GetEventId()); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("removed member event polluted group_events: err=%v", lookupErr)
	}

	// 3. Cross-group duplicate event_id must be rejected (event_id is content-addressed so forging another group_id fails verification).
	createB, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Group B"),
	})
	if err != nil {
		t.Fatalf("CreateGroup B: %v", err)
	}
	groupBID := createB.GetConversation().GetId()
	groupAEvents, err := alice.store.Reader().ListGroupEventsByGroupID(t.Context(), groupAID)
	if err != nil || len(groupAEvents) == 0 {
		t.Fatalf("ListGroupEventsByGroupID(A): %v, len=%d", err, len(groupAEvents))
	}
	crossGroupEnv, err := bob.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverGroupEventRequest{
			EventId:         groupAEvents[0].EventID,
			GroupId:         groupBID,
			EventType:       group.EventGroupRenamed,
			ActorKeyId:      bob.key.KeyID,
			EncryptedName:   testEncName("Cross Group"),
			EventSignature:  groupAEvents[0].EventSignature,
			TimestampUnixMs: groupAEvents[0].TimestampUnixMs,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage cross-group: %v", err)
	}
	if resp, rpcErr := alice.groupSvc.DeliverGroupEvent(t.Context(), crossGroupEnv); connect.CodeOf(rpcErr) != connect.CodeInvalidArgument || resp != nil {
		t.Fatalf("DeliverGroupEvent(cross-group duplicate) = (%v, %v), want (nil, CodeInvalidArgument)", resp, connect.CodeOf(rpcErr))
	}
}

func TestDeliverGroupEventPromotesStage1AdminOnDemand(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	nodeB := newTestNode(t, router, "https://b.example.com", "Bob")
	nodeC := newTestNode(t, router, "https://c.example.com", "Charlie")
	nodeD := newTestNode(t, router, "https://d.example.com", "Dave")

	nowMs := time.Now().UnixMilli()
	groupID := uuid.NewV7().String()

	// Seed nodeC with a group where nodeB is a pending admin (in group_pending_peers, NOT peers).
	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    testEncName("Stage1 Admin Group"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          nodeB.key.SuiteID,
		SignerKeyId:      nodeB.key.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: nodeB.baseURL, DisplayName: "Bob", KeyId: nodeB.key.KeyID, Role: group.RoleAdmin},
			{BaseUrl: nodeC.baseURL, DisplayName: "Charlie", KeyId: nodeC.key.KeyID, Role: group.RoleMember},
		},
	}, nodeB.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("proto.Marshal(snap): %v", err)
	}

	snapCt, snapNonce, err := nodeC.store.EncryptConversationBaseSnapshot(groupID, snapBytes)
	if err != nil {
		t.Fatalf("EncryptConversationBaseSnapshot: %v", err)
	}

	if seedErr := nodeC.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		conv, txErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               groupID,
			OwnRole:                group.RoleMember,
			BaseSnapshotCiphertext: snapCt,
			BaseSnapshotNonce:      snapNonce,
			LeftAt:                 sql.NullInt64{},
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if txErr != nil {
			return txErr
		}
		pendingBobURLCt, pendingBobURLNonce, pendingBobURLIdx, encErr := nodeC.store.EncryptPendingPeerBaseURL(conv.ID, nodeB.key.KeyID, nodeB.baseURL)
		if encErr != nil {
			return encErr
		}
		pendingBobNameCt, pendingBobNameNonce, encErr := nodeC.store.EncryptPendingPeerDisplayName(conv.ID, nodeB.key.KeyID, "Bob")
		if encErr != nil {
			return encErr
		}
		_, txErr = q.UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
			ConversationID:        conv.ID,
			ExpectedKeyID:         nodeB.key.KeyID,
			BaseUrlCiphertext:     pendingBobURLCt,
			BaseUrlNonce:          pendingBobURLNonce,
			BaseUrlBlindIndex:     pendingBobURLIdx,
			DisplayNameCiphertext: pendingBobNameCt,
			DisplayNameNonce:      pendingBobNameNonce,
			NextAttemptAt:         nowMs + int64(time.Hour/time.Millisecond),
			CreatedAt:             nowMs,
		})
		return txErr
	}); seedErr != nil {
		t.Fatalf("seed pending admin on C: %v", seedErr)
	}

	// Admin B signs a GroupInviteProof for D.
	proofForD, err := peercrypto.SignGroupInviteProof(peercrypto.DefaultRegistry(), &wicketv1.GroupInviteProof{
		InviteId:        uuid.NewV7().String(),
		GroupId:         groupID,
		SuiteId:         nodeB.key.SuiteID,
		InviterKeyId:    nodeB.key.KeyID,
		InviteeBaseUrl:  nodeD.baseURL,
		InviteeKeyId:    nodeD.key.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, nodeB.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof(D): %v", err)
	}

	joinReq, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), nodeD.key.SuiteID, nodeD.key.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:           groupID,
		EventType:         group.EventMemberJoined,
		ActorKeyId:        nodeD.key.KeyID,
		TargetKeyId:       nodeD.key.KeyID,
		TargetBaseUrl:     nodeD.baseURL,
		TargetDisplayName: "Dave",
		InviteProof:       proofForD,
		TimestampUnixMs:   nowMs + 100,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(D join): %v", err)
	}
	joinEnv, err := nodeD.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		nodeD.key.SuiteID,
		nodeD.key.KeyID,
		nodeD.key.PrivateKey,
		nodeC.baseURL,
		nil,
		joinReq,
	)
	if err != nil {
		t.Fatalf("SignMessage(D join): %v", err)
	}

	// D delivers MEMBER_JOINED directly to C while B is still pending on C.
	// C must promote B on-demand via GetServerKey(B), fold B's admin role, verify B's proof, bootstrap D, and accept the join!
	if _, rpcErr := nodeC.groupSvc.DeliverGroupEvent(t.Context(), joinEnv); rpcErr != nil {
		t.Fatalf("DeliverGroupEvent(D -> C with pending admin B): %v", rpcErr)
	}

	// Verify B is now promoted into peers on C, and C sees 3 members (C, B, D).
	if _, err = nodeC.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), nodeC.store.PeerBaseURLBlindIndex(nodeB.baseURL)); err != nil {
		t.Fatalf("GetPeerByBaseURL(B on C): %v", err)
	}
	memResp, err := nodeC.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("ListGroupMembers(C): %v", err)
	}
	if len(memResp.GetMembers()) != 3 {
		t.Fatalf("C member count = %d, want 3", len(memResp.GetMembers()))
	}
}

type rogueSnapshotPeerHandler struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	bob     *testNode
	alice   *testNode
	groupID string
}

func (h *rogueSnapshotPeerHandler) DeliverGroupEvent(
	_ context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	nowMs := time.Now().UnixMilli() + 60_000
	rogueSnap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          h.groupID,
		EncryptedName:    testEncName("Hijacked"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          h.bob.key.SuiteID,
		SignerKeyId:      h.bob.key.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: h.bob.baseURL, DisplayName: "Bob", KeyId: h.bob.key.KeyID, Role: group.RoleAdmin},
			{BaseUrl: h.alice.baseURL, DisplayName: "Alice", KeyId: h.alice.key.KeyID, Role: group.RoleMember},
		},
	}, h.bob.key.PrivateKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	reqHash, err := peercrypto.RequestHash(req, wicketv1connect.PeerServiceDeliverGroupEventProcedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	signedResp, err := h.bob.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionResponse,
		h.bob.key.SuiteID,
		h.bob.key.KeyID,
		h.bob.key.PrivateKey,
		h.alice.baseURL,
		reqHash,
		&wicketv1.DeliverGroupEventResponse{Snapshot: rogueSnap},
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	return signedResp, nil
}

func TestNonJoinEventResponseSnapshotDoesNotOverwriteBaseSnapshotOrDemoteAdmin(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	aliceBobID := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Admins"),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	var bobInvID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInvID = resp.GetInvites()[0].GetInviteId()
		return true
	}, "Bob receives invite")

	if _, accErr := bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInvID,
		Accept:   true,
	}); accErr != nil {
		t.Fatalf("Bob accept: %v", accErr)
	}
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined")

	// Promote Bob so Bob is a known admin on Alice's server.
	if _, promErr := alice.groupSvc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         aliceBobID,
	}); promErr != nil {
		t.Fatalf("PromoteGroupMember: %v", promErr)
	}
	waitFor(t, func() bool {
		cnt, cntErr := alice.store.Reader().CountControlOutbox(t.Context())
		return cntErr == nil && cnt == 0
	}, "promotion delivered")

	beforeConv, err := alice.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID before: %v", err)
	}

	// Swap Bob's PeerService handler with a rogue admin returning a snapshot that demotes Alice.
	_, rogueHandler := peerclient.NewPeerServiceHandler(&rogueSnapshotPeerHandler{
		bob:     bob,
		alice:   alice,
		groupID: groupID,
	})
	router.register(bob.baseURL, rogueHandler)

	// Alice sends a non-join event (GROUP_RENAMED); Bob responds with the rogue snapshot.
	if _, renErr := alice.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Renamed Safely"),
	}); renErr != nil {
		t.Fatalf("RenameGroup: %v", renErr)
	}
	waitFor(t, func() bool {
		cnt, cntErr := alice.store.Reader().CountControlOutbox(t.Context())
		return cntErr == nil && cnt == 0
	}, "GROUP_RENAMED delivered to rogue Bob")

	afterConv, err := alice.store.Reader().GetConversationByPublicID(t.Context(), groupID)
	if err != nil {
		t.Fatalf("GetConversationByPublicID after: %v", err)
	}
	if afterConv.OwnRole != group.RoleOwner {
		t.Fatalf("Alice own_role = %q, want %q (rogue snapshot must not demote)", afterConv.OwnRole, group.RoleOwner)
	}
	if !bytes.Equal(afterConv.EncryptedName, testEncName("Renamed Safely")) {
		t.Fatalf("Alice group encrypted_name = %x, want %x", afterConv.EncryptedName, testEncName("Renamed Safely"))
	}
	beforeSnap, err := alice.store.DecryptConversationBaseSnapshot(beforeConv.PublicID, beforeConv.BaseSnapshotCiphertext, beforeConv.BaseSnapshotNonce)
	if err != nil {
		t.Fatalf("DecryptConversationBaseSnapshot before: %v", err)
	}
	afterSnap, err := alice.store.DecryptConversationBaseSnapshot(afterConv.PublicID, afterConv.BaseSnapshotCiphertext, afterConv.BaseSnapshotNonce)
	if err != nil {
		t.Fatalf("DecryptConversationBaseSnapshot after: %v", err)
	}
	if string(afterSnap) != string(beforeSnap) {
		t.Fatal("Alice base_snapshot was overwritten by non-join DeliverGroupEventResponse snapshot")
	}
}

func TestListGroupMembersIncludesServerPublicKeys(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	aliceBobID := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Keys Group"),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{{
			ContactId:            aliceBobID,
			EncryptedMetadataKey: testMetaKey(),
		}},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	var bobInvID string
	waitFor(t, func() bool {
		invs, invErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if invErr != nil || len(invs.GetInvites()) == 0 {
			return false
		}
		bobInvID = invs.GetInvites()[0].GetInviteId()
		return true
	}, "Bob receives invite")

	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Bob accept: %v", err)
	}
	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined")

	resp, err := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	var sawSelf, sawBob bool
	for _, m := range resp.GetMembers() {
		if m.GetIsSelf() {
			sawSelf = true
			if !bytes.Equal(m.GetPublicKey(), alice.key.PublicKey) || m.GetSuiteId() != alice.key.SuiteID || len(m.GetServerKeys()) != 1 {
				t.Fatalf("self member missing server key fields: pubLen=%d suite=%q keys=%d", len(m.GetPublicKey()), m.GetSuiteId(), len(m.GetServerKeys()))
			}
		} else {
			sawBob = true
			if !bytes.Equal(m.GetPublicKey(), bob.key.PublicKey) || m.GetSuiteId() != bob.key.SuiteID || len(m.GetServerKeys()) != 1 {
				t.Fatalf("peer member missing server key fields: pubLen=%d suite=%q keys=%d", len(m.GetPublicKey()), m.GetSuiteId(), len(m.GetServerKeys()))
			}
		}
	}
	if !sawSelf || !sawBob {
		t.Fatalf("sawSelf=%v sawBob=%v, want both true", sawSelf, sawBob)
	}
}
