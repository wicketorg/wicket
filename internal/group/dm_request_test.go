package group_test

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// setupThreePeerSharedGroup creates a 3-node mesh (Alice, Bob, Charlie) where
// Alice<->Bob and Bob<->Charlie are 1-on-1 contacts, Alice and Charlie are NOT
// contacts, and all three are active verified members of the returned groupID.
func setupThreePeerSharedGroup(t *testing.T, router *meshRouter, groupName string) (*testNode, *testNode, *testNode, string) {
	t.Helper()

	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	charlie := newTestNode(t, router, "https://charlie.example.com", "Charlie")

	aliceBobID := linkContacts(t, alice, bob)
	bobCharlieID := linkContacts(t, bob, charlie)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName(groupName),
		ContactIds:    []string{aliceBobID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: aliceBobID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	// Bob accepts Alice's invite.
	var bobInviteID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInviteID = resp.GetInvites()[0].GetInviteId()
		return true
	}, "Bob to receive group invite")

	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Bob RespondGroupInvite: %v", err)
	}

	waitFor(t, func() bool {
		resp, listErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return listErr == nil && len(resp.GetMembers()) == 2
	}, "Alice to see Bob in group")

	// Alice promotes Bob to admin so Bob can invite Charlie.
	if _, err = alice.groupSvc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         aliceBobID,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}

	waitFor(t, func() bool {
		conv, convErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return convErr == nil && conv.OwnRole == group.RoleAdmin
	}, "Bob to become group admin")

	// Bob invites Charlie.
	if _, err = bob.groupSvc.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            bobCharlieID,
		EncryptedMetadataKey: testMetaKey(),
	}); err != nil {
		t.Fatalf("Bob InviteToGroup(Charlie): %v", err)
	}

	var charlieInviteID string
	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		charlieInviteID = resp.GetInvites()[0].GetInviteId()
		return true
	}, "Charlie to receive group invite")

	if _, err = charlie.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: charlieInviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Charlie RespondGroupInvite: %v", err)
	}

	// Wait for Alice and Charlie to verify each other's keys and for all three
	// nodes to drain their control_outbox queues so setup events do not race
	// subsequent assertions.
	waitFor(t, func() bool {
		p, pErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
		if pErr != nil {
			return false
		}
		k1, k1Err := alice.store.Reader().ListPeerKeysByPeerID(t.Context(), p.ID)
		if k1Err != nil || len(k1) == 0 {
			return false
		}
		p2, p2Err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
		if p2Err != nil {
			return false
		}
		k2, k2Err := charlie.store.Reader().ListPeerKeysByPeerID(t.Context(), p2.ID)
		if k2Err != nil || len(k2) == 0 {
			return false
		}
		for _, n := range []*testNode{alice, bob, charlie} {
			cnt, cntErr := n.store.Reader().CountControlOutbox(t.Context())
			if cntErr != nil || cnt != 0 {
				return false
			}
		}
		return true
	}, "Alice and Charlie to verify each other's keys and drain control_outbox")

	return alice, bob, charlie, groupID
}

func TestDMRequestEndToEndAccept(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Design")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie peer: %v", err)
	}
	if aliceCharliePeer.IsContact != 0 {
		t.Fatalf("expected Charlie to start as group-only peer on Alice")
	}

	// Alice sends a DM request to group-only peer Charlie.
	sendResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	reqID := sendResp.GetRequest().GetRequestId()
	if reqID == "" {
		t.Fatalf("expected non-empty request_id")
	}
	if sendResp.GetRequest().GetDirection() != "outgoing" || sendResp.GetRequest().GetStatus() != group.DMRequestStatusPending {
		t.Fatalf("unexpected outgoing request state: %+v", sendResp.GetRequest())
	}

	// Sending again while pending is idempotent.
	dupResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice duplicate SendDMRequest: %v", err)
	}
	if dupResp.GetRequest().GetRequestId() != reqID {
		t.Fatalf("duplicate SendDMRequest returned %q, want %q", dupResp.GetRequest().GetRequestId(), reqID)
	}

	// Charlie receives RequestDirectMessage and sees it in ListDMRequests.
	var incoming *wicketv1.DMRequest
	waitFor(t, func() bool {
		listResp, listErr := charlie.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		if listErr != nil || len(listResp.GetRequests()) == 0 {
			return false
		}
		incoming = listResp.GetRequests()[0]
		return true
	}, "Charlie to receive DM request")

	if incoming.GetRequestId() != reqID {
		t.Fatalf("incoming request_id = %q, want %q", incoming.GetRequestId(), reqID)
	}
	if incoming.GetDirection() != "incoming" || incoming.GetStatus() != group.DMRequestStatusPending {
		t.Fatalf("unexpected incoming request: %+v", incoming)
	}
	if len(incoming.GetSharedGroupIds()) != 1 || incoming.GetSharedGroupIds()[0] != groupID {
		t.Fatalf("shared_group_ids = %v, want [%s]", incoming.GetSharedGroupIds(), groupID)
	}
	if !hasEventType(t, charlie.store, events.TypeDMRequestReceived) {
		t.Fatalf("expected dm_request_received event on Charlie")
	}

	// Charlie accepts the DM request.
	respAccept, err := charlie.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: reqID,
		Accept:    true,
	})
	if err != nil {
		t.Fatalf("Charlie RespondDMRequest(accept=true): %v", err)
	}
	if respAccept.GetRequest().GetStatus() != group.DMRequestStatusAccepted {
		t.Fatalf("Charlie request status = %q, want accepted", respAccept.GetRequest().GetStatus())
	}
	if respAccept.GetContact() == nil || respAccept.GetConversationId() == "" {
		t.Fatalf("expected contact and conversation_id on Charlie accept")
	}
	if !hasEventType(t, charlie.store, events.TypeDMRequestUpdated) || !hasEventType(t, charlie.store, events.TypeContactAdded) {
		t.Fatalf("expected dm_request_updated and contact_added events on Charlie")
	}

	// Alice receives RespondDirectMessage and promotes Charlie to contact + DM conversation.
	waitFor(t, func() bool {
		p, pErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
		return pErr == nil && p.IsContact == 1
	}, "Alice to promote Charlie to contact")

	aliceDM, err := alice.store.Reader().GetDMConversationByPeerID(t.Context(), aliceCharliePeer.ID)
	if err != nil || aliceDM.Kind != "dm" {
		t.Fatalf("expected DM conversation on Alice for Charlie, err=%v", err)
	}
	charlieAlicePeer, err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil || charlieAlicePeer.IsContact != 1 {
		t.Fatalf("expected Alice to be contact on Charlie, err=%v", err)
	}
	if _, err = charlie.store.Reader().GetDMConversationByPeerID(t.Context(), charlieAlicePeer.ID); err != nil {
		t.Fatalf("expected DM conversation on Charlie for Alice: %v", err)
	}

	if !hasEventType(t, alice.store, events.TypeDMRequestUpdated) || !hasEventType(t, alice.store, events.TypeContactAdded) {
		t.Fatalf("expected dm_request_updated and contact_added events on Alice")
	}
}

func TestDMRequestSharedGroupEnforcement(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Engineering")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}

	// ClientService.SendDMRequest rejects a non-shared group_id.
	if _, err = alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: "non-existent-group",
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendDMRequest non-shared group: got %v, want FailedPrecondition", err)
	}

	// Direct PeerService.RequestDirectMessage with a non-shared group_id is rejected with PermissionDenied.
	signDMReq := func(sender, receiver *testNode, reqID, grpID string) *wicketv1.SignedEnvelope {
		env, signErr := sender.coder.SignMessage(
			wicketv1connect.PeerServiceRequestDirectMessageProcedure,
			peercrypto.DirectionRequest,
			sender.key.SuiteID,
			sender.key.KeyID,
			sender.key.PrivateKey,
			receiver.baseURL,
			nil,
			&wicketv1.RequestDirectMessageRequest{
				RequestId:            reqID,
				SharedGroupId:        grpID,
				RequesterBaseUrl:     sender.baseURL,
				RequesterDisplayName: sender.displayName,
			},
		)
		if signErr != nil {
			t.Fatalf("SignMessage: %v", signErr)
		}
		return env
	}

	if _, err = charlie.groupSvc.RequestDirectMessage(
		t.Context(),
		signDMReq(alice, charlie, "req-bad-group", "non-existent-group"),
	); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("RequestDirectMessage non-shared group: got %v, want PermissionDenied", err)
	}

	// Charlie leaves the group; neither side can now initiate a DM request using groupID.
	if _, err = charlie.groupSvc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId: groupID,
	}); err != nil {
		t.Fatalf("Charlie LeaveGroup: %v", err)
	}

	waitFor(t, func() bool {
		resp, listErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return listErr == nil && len(resp.GetMembers()) == 2
	}, "Alice to process Charlie leaving the group")

	if _, err = alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendDMRequest after leave: got %v, want FailedPrecondition", err)
	}

	if _, err = charlie.groupSvc.RequestDirectMessage(
		t.Context(),
		signDMReq(alice, charlie, "req-after-leave", groupID),
	); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("RequestDirectMessage after leave: got %v, want PermissionDenied", err)
	}
}

func TestDMRequestSimultaneousMutualAutoAccept(t *testing.T) {
	t.Parallel()

	inner := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, inner, "Product")

	var mu sync.Mutex
	hold := true
	wrapHandler := func(orig http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, wicketv1connect.PeerServiceRequestDirectMessageProcedure) ||
				strings.HasSuffix(r.URL.Path, wicketv1connect.PeerServiceRespondDirectMessageProcedure) {
				mu.Lock()
				blocked := hold
				mu.Unlock()
				if blocked {
					http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			orig.ServeHTTP(w, r)
		})
	}

	inner.mu.Lock()
	inner.handlers[alice.baseURL] = wrapHandler(inner.handlers[alice.baseURL])
	inner.handlers[charlie.baseURL] = wrapHandler(inner.handlers[charlie.baseURL])
	inner.mu.Unlock()

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}
	charlieAlicePeer, err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatalf("Charlie lookup Alice: %v", err)
	}

	// Both Alice and Charlie initiate DM requests simultaneously before either arrives.
	if _, err = alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	}); err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	if _, err = charlie.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charlieAlicePeer.PublicID,
		SharedGroupId: groupID,
	}); err != nil {
		t.Fatalf("Charlie SendDMRequest: %v", err)
	}

	// Release delivery and let control_outbox retry and converge both sides.
	mu.Lock()
	hold = false
	mu.Unlock()
	alice.controlOutbox.Wake()
	charlie.controlOutbox.Wake()

	waitFor(t, func() bool {
		pA, errA := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
		pC, errC := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
		if errA != nil || errC != nil {
			return false
		}
		if pA.IsContact != 1 || pC.IsContact != 1 {
			return false
		}
		reqsA, rErrA := alice.store.Reader().ListDMRequests(t.Context())
		reqsC, rErrC := charlie.store.Reader().ListDMRequests(t.Context())
		if rErrA != nil || rErrC != nil || len(reqsA) != 1 || len(reqsC) != 1 {
			return false
		}
		return reqsA[0].Status == group.DMRequestStatusAccepted && reqsC[0].Status == group.DMRequestStatusAccepted
	}, "simultaneous mutual DM requests to auto-accept on both sides")

	if _, err = alice.store.Reader().GetDMConversationByPeerID(t.Context(), aliceCharliePeer.ID); err != nil {
		t.Fatalf("expected DM conversation on Alice: %v", err)
	}
	if _, err = charlie.store.Reader().GetDMConversationByPeerID(t.Context(), charlieAlicePeer.ID); err != nil {
		t.Fatalf("expected DM conversation on Charlie: %v", err)
	}
}

func TestDMRequestSilentDeclineBlocksRepeat(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Security")

	// Track any RespondDirectMessage RPCs hitting Alice.
	var respondCalls atomic.Int64
	router.mu.Lock()
	origAliceHandler := router.handlers[alice.baseURL]
	router.handlers[alice.baseURL] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, wicketv1connect.PeerServiceRespondDirectMessageProcedure) {
			respondCalls.Add(1)
		}
		origAliceHandler.ServeHTTP(w, r)
	})
	router.mu.Unlock()

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}

	sendResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	reqID := sendResp.GetRequest().GetRequestId()

	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		return listErr == nil && len(resp.GetRequests()) == 1
	}, "Charlie to receive DM request")

	// Charlie declines silently.
	decResp, err := charlie.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: reqID,
		Accept:    false,
	})
	if err != nil {
		t.Fatalf("Charlie RespondDMRequest(accept=false): %v", err)
	}
	if decResp.GetRequest().GetStatus() != group.DMRequestStatusDeclined {
		t.Fatalf("Charlie request status = %q, want declined", decResp.GetRequest().GetStatus())
	}

	// Verify no control_outbox task was enqueued on Charlie and zero RespondDirectMessage RPCs hit Alice.
	outboxRows, err := charlie.store.Reader().ListDueControlOutbox(t.Context(), sqlcgen.ListDueControlOutboxParams{
		NextAttemptAt: time.Now().Add(24 * time.Hour).UnixMilli(),
		Limit:         50,
	})
	if err != nil {
		t.Fatalf("ListDueControlOutbox: %v", err)
	}
	for _, row := range outboxRows {
		if row.RpcType == "respond_direct_message" {
			t.Fatalf("silent decline must not enqueue respond_direct_message")
		}
	}
	if respondCalls.Load() != 0 {
		t.Fatalf("silent decline sent %d RespondDirectMessage RPCs, want 0", respondCalls.Load())
	}

	// Alice's outgoing request remains pending (silent decline).
	aliceReqs, err := alice.store.Reader().ListDMRequests(t.Context())
	if err != nil || len(aliceReqs) != 1 || aliceReqs[0].Status != group.DMRequestStatusPending {
		t.Fatalf("expected Alice's outgoing request to remain pending, got %+v (err=%v)", aliceReqs, err)
	}

	// Count events on Charlie before a repeat RequestDirectMessage arrives.
	eventsBefore, err := charlie.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 200,
	})
	if err != nil {
		t.Fatalf("ListEventsAfter: %v", err)
	}

	// Alice sends a fresh signed RequestDirectMessage directly to Charlie.
	repeatEnv, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		charlie.baseURL,
		nil,
		&wicketv1.RequestDirectMessageRequest{
			RequestId:            "repeat-req-after-decline",
			SharedGroupId:        groupID,
			RequesterBaseUrl:     alice.baseURL,
			RequesterDisplayName: alice.displayName,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage repeat request: %v", err)
	}
	if _, err = charlie.groupSvc.RequestDirectMessage(t.Context(), repeatEnv); err != nil {
		t.Fatalf("repeat RequestDirectMessage should succeed silently, got: %v", err)
	}

	// Charlie still has only the 1 declined row and no new events.
	charlieReqs, err := charlie.store.Reader().ListDMRequests(t.Context())
	if err != nil || len(charlieReqs) != 1 || charlieReqs[0].Status != group.DMRequestStatusDeclined {
		t.Fatalf("expected only original declined row on Charlie, got %+v (err=%v)", charlieReqs, err)
	}
	eventsAfter, err := charlie.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 200,
	})
	if err != nil {
		t.Fatalf("ListEventsAfter: %v", err)
	}
	if len(eventsAfter) != len(eventsBefore) {
		t.Fatalf("repeat RequestDirectMessage emitted %d new events, want 0", len(eventsAfter)-len(eventsBefore))
	}
}

func TestLocalContactDisplayNameNeverOverwritten(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, bob, _, groupID := setupThreePeerSharedGroup(t, router, "Ops")

	// Override Bob's local contact display_name on Alice.
	const customName = "Bob (Local Custom Name)"
	bobURLCt, bobURLNonce, bobURLIdx, encErr := alice.store.EncryptPeerBaseURL(bob.baseURL)
	if encErr != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", encErr)
	}
	bobNameCt, bobNameNonce, encErr := alice.store.EncryptPeerDisplayName(bobURLIdx, customName)
	if encErr != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", encErr)
	}
	if _, err := alice.store.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              "contact-Bob",
		BaseUrlCiphertext:     bobURLCt,
		BaseUrlNonce:          bobURLNonce,
		BaseUrlBlindIndex:     bobURLIdx,
		DisplayNameCiphertext: bobNameCt,
		DisplayNameNonce:      bobNameNonce,
		SupportedSuites:       bob.key.SuiteID,
		CreatedAt:             time.Now().UnixMilli(),
		UpdatedAt:             time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("set custom local contact name: %v", err)
	}

	// Bob sends a RequestDirectMessage with a different requester_display_name.
	env, err := bob.coder.SignMessage(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.RequestDirectMessageRequest{
			RequestId:            "req-spoof-name",
			SharedGroupId:        groupID,
			RequesterBaseUrl:     bob.baseURL,
			RequesterDisplayName: "Spoofed Bob",
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if _, err = alice.groupSvc.RequestDirectMessage(t.Context(), env); err != nil {
		t.Fatalf("RequestDirectMessage: %v", err)
	}

	// Also verify a group event/rename fold does not overwrite Bob's contact display_name.
	if _, err = bob.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Ops Renamed"),
	}); err != nil {
		t.Fatalf("Bob RenameGroup: %v", err)
	}
	waitFor(t, func() bool {
		c, cErr := alice.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return cErr == nil && bytes.Equal(c.EncryptedName, testEncName("Ops Renamed"))
	}, "Alice to fold group rename")

	bobPeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Bob: %v", err)
	}
	bobName, decErr := alice.store.DecryptPeerDisplayName(bobPeer.BaseUrlBlindIndex, bobPeer.DisplayNameCiphertext, bobPeer.DisplayNameNonce)
	if decErr != nil {
		t.Fatalf("DecryptPeerDisplayName: %v", decErr)
	}
	if bobName != customName {
		t.Fatalf("local contact display_name = %q, want %q", bobName, customName)
	}
}

func TestRespondDirectMessageReplayAfterRemoveContactDoesNotRepromote(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Core")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}

	sendResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	reqID := sendResp.GetRequest().GetRequestId()

	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		return listErr == nil && len(resp.GetRequests()) == 1
	}, "Charlie to receive DM request")

	if _, err = charlie.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: reqID,
		Accept:    true,
	}); err != nil {
		t.Fatalf("Charlie RespondDMRequest: %v", err)
	}

	waitFor(t, func() bool {
		p, pErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
		return pErr == nil && p.IsContact == 1
	}, "Alice to promote Charlie to contact")

	// Alice removes Charlie as a 1-on-1 contact (downgrading to group-only since they share a group).
	if _, err = alice.peerSvc.RemoveContact(t.Context(), &wicketv1.RemoveContactRequest{
		Id: aliceCharliePeer.PublicID,
	}); err != nil {
		t.Fatalf("Alice RemoveContact(Charlie): %v", err)
	}
	downgraded, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil || downgraded.IsContact != 0 {
		t.Fatalf("expected Charlie to be downgraded to is_contact=0 on Alice, got %+v (err=%v)", downgraded, err)
	}

	// Replaying RespondDirectMessage(accepted=true) for the already-accepted request_id
	// must be an idempotent no-op and must NOT re-promote Charlie or re-create a DM conversation.
	replayEnv, err := charlie.coder.SignMessage(
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		charlie.key.SuiteID,
		charlie.key.KeyID,
		charlie.key.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.RespondDirectMessageRequest{
			RequestId: reqID,
			Accepted:  true,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage replay: %v", err)
	}
	if _, err = alice.groupSvc.RespondDirectMessage(t.Context(), replayEnv); err != nil {
		t.Fatalf("RespondDirectMessage replay should return OK no-op, got: %v", err)
	}

	afterReplay, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice reload Charlie: %v", err)
	}
	if afterReplay.IsContact != 0 {
		t.Fatalf("replay re-promoted downgraded peer: is_contact = %d, want 0", afterReplay.IsContact)
	}
	if _, dmErr := alice.store.Reader().GetDMConversationByPeerID(t.Context(), afterReplay.ID); dmErr == nil {
		t.Fatalf("replay re-created DM conversation for downgraded peer")
	}
}

func TestDMRequestUnknownAndStage1KeyVerification(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")
	stranger := newTestNode(t, router, "https://stranger.example.com", "Stranger")

	// Unknown key_id must be rejected with Unauthenticated before VerifyAndUnmarshal.
	unknownReqEnv := &wicketv1.SignedEnvelope{
		SuiteId:       stranger.key.SuiteID,
		KeyId:         stranger.key.KeyID,
		TimestampUnix: time.Now().Unix(),
		Audience:      alice.baseURL,
		Payload:       []byte("corrupt-unparsed-payload"),
		Signature:     []byte("fake-sig"),
	}
	if _, err := alice.groupSvc.RequestDirectMessage(t.Context(), unknownReqEnv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("RequestDirectMessage unknown key: got %v, want Unauthenticated", err)
	}
	if _, err := alice.groupSvc.RespondDirectMessage(t.Context(), unknownReqEnv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("RespondDirectMessage unknown key: got %v, want Unauthenticated", err)
	}

	// Seed Bob on Alice as a pending group peer (in group_pending_peers, NOT peers)
	// with a signed base_snapshot containing Alice and Bob, and send RequestDirectMessage from Bob -> Alice.
	nowMs := time.Now().UnixMilli()
	snap, err := peercrypto.SignGroupSnapshot(peercrypto.DefaultRegistry(), &wicketv1.GroupSnapshot{
		GroupId:          "grp-stage1",
		EncryptedName:    testEncName("Stage1 Group"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          alice.key.SuiteID,
		SignerKeyId:      alice.key.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: alice.baseURL, DisplayName: alice.displayName, KeyId: alice.key.KeyID, Role: group.RoleAdmin},
			{BaseUrl: bob.baseURL, DisplayName: bob.displayName, KeyId: bob.key.KeyID, Role: group.RoleMember},
		},
	}, alice.key.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("proto.Marshal(snap): %v", err)
	}
	snapCt, snapNonce, err := alice.store.EncryptConversationBaseSnapshot("grp-stage1", snapBytes)
	if err != nil {
		t.Fatalf("EncryptConversationBaseSnapshot(Alice): %v", err)
	}
	conv, err := alice.store.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:               "grp-stage1",
		OwnRole:                group.RoleAdmin,
		BaseSnapshotCiphertext: snapCt,
		BaseSnapshotNonce:      snapNonce,
		CreatedAt:              nowMs,
		UpdatedAt:              nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}
	pendingBobURLCt, pendingBobURLNonce, pendingBobURLIdx, err := alice.store.EncryptPendingPeerBaseURL(conv.ID, bob.key.KeyID, bob.baseURL)
	if err != nil {
		t.Fatalf("EncryptPendingPeerBaseURL(Bob): %v", err)
	}
	pendingBobNameCt, pendingBobNameNonce, err := alice.store.EncryptPendingPeerDisplayName(conv.ID, bob.key.KeyID, bob.displayName)
	if err != nil {
		t.Fatalf("EncryptPendingPeerDisplayName(Bob): %v", err)
	}
	if _, err = alice.store.Writer().UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        conv.ID,
		ExpectedKeyID:         bob.key.KeyID,
		BaseUrlCiphertext:     pendingBobURLCt,
		BaseUrlNonce:          pendingBobURLNonce,
		BaseUrlBlindIndex:     pendingBobURLIdx,
		DisplayNameCiphertext: pendingBobNameCt,
		DisplayNameNonce:      pendingBobNameNonce,
		NextAttemptAt:         nowMs + int64(time.Hour/time.Millisecond),
		CreatedAt:             nowMs,
	}); err != nil {
		t.Fatalf("UpsertGroupPendingPeer(Bob): %v", err)
	}

	reqEnv, err := bob.coder.SignMessage(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.RequestDirectMessageRequest{
			RequestId:            "req-from-stage1-bob",
			SharedGroupId:        conv.PublicID,
			RequesterBaseUrl:     bob.baseURL,
			RequesterDisplayName: bob.displayName,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage RequestDirectMessage: %v", err)
	}
	if _, err = alice.groupSvc.RequestDirectMessage(t.Context(), reqEnv); err != nil {
		t.Fatalf("RequestDirectMessage from pending peer should promote on demand, got: %v", err)
	}
	if _, err = alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.baseURL)); err != nil {
		t.Fatalf("expected Bob to be promoted into peers on Alice, err=%v", err)
	}
	if _, err = alice.store.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  bob.key.KeyID,
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected Bob removed from group_pending_peers, err=%v", err)
	}

	// Now test RespondDirectMessage on-demand promotion: insert Alice on Bob as a
	// pending group peer; RespondDirectMessage must promote Alice on-demand before
	// checking the DM request (returning NotFound rather than Unauthenticated).
	bobSnapCt, bobSnapNonce, err := bob.store.EncryptConversationBaseSnapshot("grp-stage1", snapBytes)
	if err != nil {
		t.Fatalf("EncryptConversationBaseSnapshot(Bob): %v", err)
	}
	bobConv, err := bob.store.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:               "grp-stage1",
		OwnRole:                group.RoleMember,
		BaseSnapshotCiphertext: bobSnapCt,
		BaseSnapshotNonce:      bobSnapNonce,
		CreatedAt:              nowMs,
		UpdatedAt:              nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation(Bob): %v", err)
	}
	pendingAliceURLCt, pendingAliceURLNonce, pendingAliceURLIdx, err := bob.store.EncryptPendingPeerBaseURL(bobConv.ID, alice.key.KeyID, alice.baseURL)
	if err != nil {
		t.Fatalf("EncryptPendingPeerBaseURL(Alice): %v", err)
	}
	pendingAliceNameCt, pendingAliceNameNonce, err := bob.store.EncryptPendingPeerDisplayName(bobConv.ID, alice.key.KeyID, alice.displayName)
	if err != nil {
		t.Fatalf("EncryptPendingPeerDisplayName(Alice): %v", err)
	}
	if _, err = bob.store.Writer().UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        bobConv.ID,
		ExpectedKeyID:         alice.key.KeyID,
		BaseUrlCiphertext:     pendingAliceURLCt,
		BaseUrlNonce:          pendingAliceURLNonce,
		BaseUrlBlindIndex:     pendingAliceURLIdx,
		DisplayNameCiphertext: pendingAliceNameCt,
		DisplayNameNonce:      pendingAliceNameNonce,
		NextAttemptAt:         nowMs + int64(time.Hour/time.Millisecond),
		CreatedAt:             nowMs,
	}); err != nil {
		t.Fatalf("UpsertGroupPendingPeer(Alice): %v", err)
	}

	respEnv, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceRespondDirectMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.RespondDirectMessageRequest{
			RequestId: "missing-out-req",
			Accepted:  true,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage RespondDirectMessage: %v", err)
	}
	if _, err = bob.groupSvc.RespondDirectMessage(t.Context(), respEnv); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("RespondDirectMessage from pending peer code = %v, want NotFound (err=%v)", connect.CodeOf(err), err)
	}
	if _, err = bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(alice.baseURL)); err != nil {
		t.Fatalf("expected Alice to be promoted into peers on Bob, err=%v", err)
	}
}

func TestListDMRequestsMultipleSharedGroupsSortedAndExcludesLeft(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob.example.com", "Bob")

	nowMs := time.Now().UnixMilli()
	bobURLCt, bobURLNonce, bobURLIdx, err := alice.store.EncryptPeerBaseURL(bob.baseURL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	bobNameCt, bobNameNonce, err := alice.store.EncryptPeerDisplayName(bobURLIdx, bob.displayName)
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	bobPeer, err := alice.store.Writer().InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:              "peer-bob",
		BaseUrlCiphertext:     bobURLCt,
		BaseUrlNonce:          bobURLNonce,
		BaseUrlBlindIndex:     bobURLIdx,
		DisplayNameCiphertext: bobNameCt,
		DisplayNameNonce:      bobNameNonce,
		SupportedSuites:       bob.key.SuiteID,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer: %v", err)
	}

	groups := []struct {
		id   string
		name string
		left bool
	}{
		{id: "grp-zeta", name: "Zeta", left: false},
		{id: "grp-alpha", name: "Alpha", left: false},
		{id: "grp-left", name: "Middle Left", left: true},
	}
	for _, g := range groups {
		var leftAt sql.NullInt64
		ownRole := group.RoleMember
		if g.left {
			leftAt = sql.NullInt64{Int64: nowMs, Valid: true}
			ownRole = ""
		}
		conv, insErr := alice.store.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  g.id,
			OwnRole:   ownRole,
			LeftAt:    leftAt,
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if insErr != nil {
			t.Fatalf("InsertGroupConversation(%s): %v", g.name, insErr)
		}
		if memErr := alice.store.Writer().UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: conv.ID,
			PeerID:         bobPeer.ID,
			Role:           group.RoleMember,
			CreatedAt:      nowMs,
		}); memErr != nil {
			t.Fatalf("UpsertConversationMemberRole(%s): %v", g.name, memErr)
		}
	}

	if _, err = alice.store.Writer().InsertDMRequest(t.Context(), sqlcgen.InsertDMRequestParams{
		RequestID:     "dmr-multi-group",
		PeerID:        bobPeer.ID,
		SharedGroupID: "grp-zeta",
		Direction:     "incoming",
		Status:        group.DMRequestStatusPending,
		CreatedAt:     nowMs,
		UpdatedAt:     nowMs,
	}); err != nil {
		t.Fatalf("InsertDMRequest: %v", err)
	}

	listResp, err := alice.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("ListDMRequests: %v", err)
	}
	if len(listResp.GetRequests()) != 1 {
		t.Fatalf("got %d requests, want 1", len(listResp.GetRequests()))
	}
	wantIDs := []string{"grp-zeta", "grp-alpha"}
	gotIDs := listResp.GetRequests()[0].GetSharedGroupIds()
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("shared_group_ids = %v, want %v", gotIDs, wantIDs)
	}
}

func TestRequestDirectMessagePermanentFailureMarksFailed(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Support")

	// Simulate an older remote server returning Unimplemented (permanent error) on RequestDirectMessage.
	router.mu.Lock()
	origCharlieHandler := router.handlers[charlie.baseURL]
	router.handlers[charlie.baseURL] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, wicketv1connect.PeerServiceRequestDirectMessageProcedure) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"unimplemented","message":"older server"}`))
			return
		}
		origCharlieHandler.ServeHTTP(w, r)
	})
	router.mu.Unlock()

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}

	firstResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	firstReqID := firstResp.GetRequest().GetRequestId()

	// Wait for control_outbox permanent failure callback to transition the outgoing request to failed (not declined).
	waitFor(t, func() bool {
		row, getErr := alice.store.Reader().GetDMRequestByRequestID(t.Context(), firstReqID)
		return getErr == nil && row.Status == group.DMRequestStatusFailed
	}, "permanent failure to transition outgoing DM request to failed")

	// Restore Charlie's handler and verify Alice is not stuck and can send a fresh request.
	router.mu.Lock()
	router.handlers[charlie.baseURL] = origCharlieHandler
	router.mu.Unlock()

	secondResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice retry SendDMRequest after permanent failure: %v", err)
	}
	secondReqID := secondResp.GetRequest().GetRequestId()
	if secondReqID == firstReqID {
		t.Fatalf("expected new request_id after permanent failure, got same %q", secondReqID)
	}

	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		return listErr == nil && len(resp.GetRequests()) == 1 && resp.GetRequests()[0].GetRequestId() == secondReqID
	}, "Charlie to receive retried DM request")
}

func TestDMRequestPriorDeclineDoesNotBlockMutualAutoAccept(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "MutualAfterDecline")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("Alice lookup Charlie: %v", err)
	}
	charlieAlicePeer, err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatalf("Charlie lookup Alice: %v", err)
	}

	// Step 1: Alice sends a DM request to Charlie; Charlie silently declines it.
	firstResp, err := alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice SendDMRequest: %v", err)
	}
	firstReqID := firstResp.GetRequest().GetRequestId()

	waitFor(t, func() bool {
		resp, listErr := charlie.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		return listErr == nil && len(resp.GetRequests()) == 1
	}, "Charlie to receive Alice's first DM request")

	if _, err = charlie.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: firstReqID,
		Accept:    false,
	}); err != nil {
		t.Fatalf("Charlie RespondDMRequest(accept=false): %v", err)
	}

	// Step 2: Later, Charlie changes their mind and initiates SendDMRequest to Alice.
	// Hold Charlie's outbound delivery briefly so Charlie has an outgoing pending request
	// when a simultaneous RequestDirectMessage from Alice arrives.
	var mu sync.Mutex
	hold := true
	router.mu.Lock()
	origAliceHandler := router.handlers[alice.baseURL]
	router.handlers[alice.baseURL] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, wicketv1connect.PeerServiceRequestDirectMessageProcedure) {
			mu.Lock()
			blocked := hold
			mu.Unlock()
			if blocked {
				http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		origAliceHandler.ServeHTTP(w, r)
	})
	router.mu.Unlock()

	outResp, err := charlie.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charlieAlicePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Charlie SendDMRequest: %v", err)
	}
	charlieOutReqID := outResp.GetRequest().GetRequestId()

	// Step 3: Simultaneous RequestDirectMessage from Alice arrives at Charlie.
	// Charlie must auto-accept rather than silently ignoring it due to the older decline.
	simultaneousEnv, err := alice.coder.SignMessage(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		charlie.baseURL,
		nil,
		&wicketv1.RequestDirectMessageRequest{
			RequestId:            firstReqID,
			SharedGroupId:        groupID,
			RequesterBaseUrl:     alice.baseURL,
			RequesterDisplayName: alice.displayName,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage simultaneous RequestDirectMessage: %v", err)
	}
	if _, err = charlie.groupSvc.RequestDirectMessage(t.Context(), simultaneousEnv); err != nil {
		t.Fatalf("Charlie RequestDirectMessage: %v", err)
	}

	// Release Alice's handler so RespondDirectMessage can complete.
	mu.Lock()
	hold = false
	mu.Unlock()
	charlie.controlOutbox.Wake()

	// Assert Charlie auto-accepted: Alice is promoted to contact and Charlie's outgoing request is accepted.
	charlieAliceAfter, err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil || charlieAliceAfter.IsContact != 1 {
		t.Fatalf("expected Charlie to auto-accept and promote Alice to is_contact=1, got %+v (err=%v)", charlieAliceAfter, err)
	}
	outRow, err := charlie.store.Reader().GetDMRequestByRequestID(t.Context(), charlieOutReqID)
	if err != nil || outRow.Status != group.DMRequestStatusAccepted {
		t.Fatalf("expected Charlie's outgoing DM request to be accepted, got %+v (err=%v)", outRow, err)
	}

	// And Alice receives the RespondDirectMessage(firstReqID, accepted=true) and promotes Charlie.
	waitFor(t, func() bool {
		p, pErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
		return pErr == nil && p.IsContact == 1
	}, "Alice to promote Charlie after mutual auto-accept")
}

func TestBlockedPeerCannotSendOrAcceptDMRequest(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice, _, charlie, groupID := setupThreePeerSharedGroup(t, router, "Blocked DM Guard")

	aliceCharliePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(charlie.baseURL))
	if err != nil {
		t.Fatalf("lookup Charlie on Alice: %v", err)
	}
	charlieAlicePeer, err := charlie.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), charlie.store.PeerBaseURLBlindIndex(alice.baseURL))
	if err != nil {
		t.Fatalf("lookup Alice on Charlie: %v", err)
	}

	// 1. Blocking Charlie prevents Alice from sending a DM request to Charlie.
	if _, err = alice.groupSvc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  aliceCharliePeer.PublicID,
		Blocked: true,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(true): %v", err)
	}
	if _, err = alice.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        aliceCharliePeer.PublicID,
		SharedGroupId: groupID,
	}); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "peer is blocked") {
		t.Fatalf("SendDMRequest(blocked) = %v (code %v), want PermissionDenied 'peer is blocked'", err, connect.CodeOf(err))
	}

	// 2. Unblock Charlie, let Charlie send a DM request to Alice, then block Charlie again.
	if _, err = alice.groupSvc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  aliceCharliePeer.PublicID,
		Blocked: false,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(false): %v", err)
	}
	sendResp, err := charlie.groupSvc.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charlieAlicePeer.PublicID,
		SharedGroupId: groupID,
	})
	if err != nil {
		t.Fatalf("Charlie SendDMRequest: %v", err)
	}
	reqID := sendResp.GetRequest().GetRequestId()

	waitFor(t, func() bool {
		resp, listErr := alice.groupSvc.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
		return listErr == nil && len(resp.GetRequests()) == 1
	}, "Alice to receive Charlie's DM request")

	if _, err = alice.groupSvc.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  aliceCharliePeer.PublicID,
		Blocked: true,
	}); err != nil {
		t.Fatalf("SetPeerBlocked(true) after incoming DM request: %v", err)
	}

	// Accepting a pending DM request from a blocked peer must be rejected.
	if _, err = alice.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: reqID,
		Accept:    true,
	}); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "peer is blocked") {
		t.Fatalf("RespondDMRequest(accept=true, blocked) = %v (code %v), want PermissionDenied 'peer is blocked'", err, connect.CodeOf(err))
	}
	reloaded, err := alice.store.Reader().GetPeerByID(t.Context(), aliceCharliePeer.ID)
	if err != nil || reloaded.IsContact != 0 || reloaded.IsBlocked != 1 {
		t.Fatalf("Charlie after blocked accept = (is_contact=%d is_blocked=%d err=%v), want (0, 1, nil)", reloaded.IsContact, reloaded.IsBlocked, err)
	}

	// Declining a pending DM request from a blocked peer still succeeds cleanly.
	declineResp, err := alice.groupSvc.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: reqID,
		Accept:    false,
	})
	if err != nil || declineResp.GetRequest().GetStatus() != group.DMRequestStatusDeclined {
		t.Fatalf("RespondDMRequest(accept=false, blocked) = (%+v, %v), want declined", declineResp, err)
	}
}
