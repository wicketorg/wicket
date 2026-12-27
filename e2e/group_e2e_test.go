//go:build e2e

package e2e_test

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func activeServerKey(t *testing.T, n *e2eNode) store.ServerKey {
	t.Helper()
	row, err := n.app.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatalf("%s GetActiveServerKey: %v", n.host, err)
	}
	key, err := n.app.Store.DecryptServerKey(row)
	if err != nil {
		t.Fatalf("%s DecryptServerKey: %v", n.host, err)
	}
	return key
}

func linkContacts(
	t *testing.T,
	inviter, invitee *e2eNode,
	inviterEvents, inviteeEvents *eventCollector,
) string {
	t.Helper()

	invResp, err := inviter.clientCli.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
		Label: "Link " + invitee.host,
	})
	if err != nil {
		t.Fatalf("%s CreateInvite for %s: %v", inviter.host, invitee.host, err)
	}

	if _, err = invitee.clientCli.RedeemInvite(t.Context(), &wicketv1.RedeemInviteRequest{
		Invite: invResp.GetInviteUrl(),
	}); err != nil {
		t.Fatalf("%s RedeemInvite from %s: %v", invitee.host, inviter.host, err)
	}

	ev := inviterEvents.waitFor(t, fmt.Sprintf("%s ContactAdded for %s", inviter.host, invitee.host), func(ev *wicketv1.SubscribeEventsResponse) bool {
		ca := ev.GetContactAdded()
		return ca != nil && ca.GetContact().GetBaseUrl() == invitee.baseURL
	})
	inviteeContactOnInviter := ev.GetContactAdded().GetContact().GetId()

	inviteeEvents.waitFor(t, fmt.Sprintf("%s ContactAdded for %s", invitee.host, inviter.host), func(ev *wicketv1.SubscribeEventsResponse) bool {
		ca := ev.GetContactAdded()
		return ca != nil && ca.GetContact().GetBaseUrl() == inviter.baseURL
	})

	return inviteeContactOnInviter
}

func waitForGroupMembers(
	t *testing.T,
	node *e2eNode,
	convID string,
	wantCount int,
	check func([]*wicketv1.GroupMember) bool,
) []*wicketv1.GroupMember {
	t.Helper()

	var latest []*wicketv1.GroupMember
	waitUntil(t, fmt.Sprintf("%s group %s reaches %d members", node.host, convID, wantCount), func() bool {
		resp, err := node.clientCli.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: convID,
		})
		if err != nil {
			return false
		}
		members := resp.GetMembers()
		if len(members) != wantCount {
			return false
		}
		if check != nil && !check(members) {
			return false
		}
		latest = members
		return true
	})
	return latest
}

func findMemberByBaseURL(t *testing.T, members []*wicketv1.GroupMember, baseURL string) *wicketv1.GroupMember {
	t.Helper()
	for _, m := range members {
		if m.GetBaseUrl() == baseURL {
			return m
		}
	}
	t.Fatalf("member with base_url %q not found in %+v", baseURL, members)
	return nil
}

func getConversation(t *testing.T, node *e2eNode, convID string) *wicketv1.Conversation {
	t.Helper()

	resp, err := node.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("%s ListConversations: %v", node.host, err)
	}
	for _, conv := range resp.GetConversations() {
		if conv.GetId() == convID {
			return conv
		}
	}
	t.Fatalf("%s conversation %s not found", node.host, convID)
	return nil
}

func TestE2E_GroupCreateInviteAcceptMessagesAndRoles(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.group.test")
	bob := mesh.addNode(t, "bob.group.test")
	charlie := mesh.addNode(t, "charlie.group.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	// Alice links with Bob and Charlie; Bob and Charlie are not 1-on-1 contacts.
	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	// Create group with Bob and Charlie.
	aliceConvID := e2eeCreateGroup(t, alice, "Field Crew", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Field Crew")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Field Crew")

	// All 3 servers converge on the same 3-member roster with verified peer keys.
	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	bobMembers := waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	charlieMembers := waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	if findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetIsContact() {
		t.Fatalf("expected Bob and Charlie to have is_contact=false")
	}
	if findMemberByBaseURL(t, charlieMembers, bob.baseURL).GetIsContact() {
		t.Fatalf("expected Charlie and Bob to have is_contact=false")
	}
	if !findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetIsContact() ||
		!findMemberByBaseURL(t, aliceMembers, charlie.baseURL).GetIsContact() {
		t.Fatalf("expected Alice to remain is_contact=true with Bob and Charlie")
	}

	// Online 3-server message exchange with sender attribution.
	peers := e2eeNodeMap(alice, bob, charlie)
	sendAndVerify := func(
		sender *e2eNode,
		senderEvents *eventCollector,
		senderConvID string,
		senderName string,
		body string,
		receivers []*e2eNode,
		receiverEvents []*eventCollector,
	) {
		t.Helper()
		sentMsg := e2eeSendGroup(t, sender, senderConvID, body, receivers)
		msgID := sentMsg.GetId()

		senderEvents.waitFor(t, fmt.Sprintf("%s message %q SENT to 2", sender.host, body), func(ev *wicketv1.SubscribeEventsResponse) bool {
			dc := ev.GetMessageDeliveryChanged()
			return dc != nil &&
				dc.GetMessageId() == msgID &&
				dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
				dc.GetDeliveredCount() == 2 &&
				dc.GetPendingCount() == 0 &&
				dc.GetFailedCount() == 0
		})

		for i, recv := range receivers {
			msg := e2eeWaitForGroupMessage(t, recv, sender, receiverEvents[i], senderConvID, body, peers)
			if msg.GetSenderDisplayName() != senderName || msg.GetSenderBaseUrl() != sender.baseURL {
				t.Fatalf("%s attribution = (%q, %q), want (%q, %q)",
					recv.host, msg.GetSenderDisplayName(), msg.GetSenderBaseUrl(), senderName, sender.baseURL)
			}
		}
	}

	sendAndVerify(alice, aliceEvents, aliceConvID, "Alice", "Hello team",
		[]*e2eNode{bob, charlie}, []*eventCollector{bobEvents, charlieEvents})
	sendAndVerify(bob, bobEvents, bobConvID, "Bob", "Hi from Bob",
		[]*e2eNode{alice, charlie}, []*eventCollector{aliceEvents, charlieEvents})
	sendAndVerify(charlie, charlieEvents, charlieConvID, "Charlie", "Hi from Charlie",
		[]*e2eNode{alice, bob}, []*eventCollector{aliceEvents, bobEvents})

	// Rename group converges on all 3 servers with a quiet system event message.
	e2eeRenameGroup(t, alice, aliceConvID, "Field Ops")
	for _, pair := range []struct {
		node   *e2eNode
		convID string
	}{
		{alice, aliceConvID},
		{bob, bobConvID},
		{charlie, charlieConvID},
	} {
		waitUntil(t, fmt.Sprintf("%s sees renamed group Field Ops", pair.node.host), func() bool {
			return e2eeDecryptGroupName(t, pair.node, pair.convID, getConversation(t, pair.node, pair.convID).GetEncryptedName()) == "Field Ops"
		})
		if !e2eeHasGroupRenamedEvent(t, pair.node, pair.convID, "Field Ops") {
			t.Fatalf("%s missing structured system event message after rename", pair.node.host)
		}
	}

	// Promote Bob to admin.
	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	bobIsAdmin := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, bobIsAdmin)
	bobMembers = waitForGroupMembers(t, bob, bobConvID, 3, bobIsAdmin)
	waitForGroupMembers(t, charlie, charlieConvID, 3, bobIsAdmin)

	// Admin cannot remove or demote owner.
	alicePeerOnBob := findMemberByBaseURL(t, bobMembers, alice.baseURL).GetPeerId()
	if _, err := bob.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: bobConvID,
		PeerId:         alicePeerOnBob,
	}); err == nil {
		t.Fatalf("expected Bob RemoveGroupMember(Alice owner) to fail")
	}
	if _, err := bob.clientCli.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: bobConvID,
		PeerId:         alicePeerOnBob,
	}); err == nil {
		t.Fatalf("expected Bob DemoteGroupAdmin(Alice owner) to fail")
	}

	// Bob (admin) removes Charlie (non-admin).
	charliePeerOnBob := findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetPeerId()
	if _, err := bob.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: bobConvID,
		PeerId:         charliePeerOnBob,
	}); err != nil {
		t.Fatalf("Bob RemoveGroupMember(Charlie): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitForGroupMembers(t, bob, bobConvID, 2, nil)
	waitUntil(t, "Charlie conversation marked read-only", func() bool {
		return getConversation(t, charlie, charlieConvID).GetLeftAtUnixMs() > 0
	})
	if _, err := charlie.clientCli.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: charlieConvID,
		TransitPayload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuiteSenderKey,
			Header:      make([]byte, peercrypto.SenderKeyHeaderBytes),
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 272),
		},
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("removed Charlie SendMessage code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Bob steps down from admin while Alice is still owner.
	if _, err := bob.clientCli.StepDownGroupAdmin(t.Context(), &wicketv1.StepDownGroupAdminRequest{
		ConversationId: bobConvID,
	}); err != nil {
		t.Fatalf("Bob StepDownGroupAdmin: %v", err)
	}
	bobIsMember := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "member"
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, bobIsMember)
	waitForGroupMembers(t, bob, bobConvID, 2, bobIsMember)

	// Alice (owner) cannot step down from admin role.
	if _, err := alice.clientCli.StepDownGroupAdmin(t.Context(), &wicketv1.StepDownGroupAdminRequest{
		ConversationId: aliceConvID,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("owner Alice StepDownGroupAdmin code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Alice (owner) cannot leave without a successor while Bob remains.
	if _, err := alice.clientCli.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId: aliceConvID,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("owner Alice LeaveGroup without successor code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Owner leave with successor handoff promotes Bob to owner.
	if _, err := alice.clientCli.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId:  aliceConvID,
		SuccessorPeerId: bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice LeaveGroup with successor Bob: %v", err)
	}
	waitUntil(t, "Alice conversation marked read-only after leave", func() bool {
		return getConversation(t, alice, aliceConvID).GetLeftAtUnixMs() > 0
	})
	waitForGroupMembers(t, bob, bobConvID, 1, func(members []*wicketv1.GroupMember) bool {
		return members[0].GetIsSelf() && members[0].GetRole() == "owner"
	})

	// Bob can now perform owner/admin actions.
	e2eeRenameGroup(t, bob, bobConvID, "Bob Ops")
	if got := e2eeDecryptGroupName(t, bob, bobConvID, getConversation(t, bob, bobConvID).GetEncryptedName()); got != "Bob Ops" {
		t.Fatalf("Bob group name after handoff rename = %q, want Bob Ops", got)
	}
}

func TestE2E_GroupPartialOfflineDeliveryAndRetry(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNodeWithOutbox(t, "alice.offline.test", &messaging.OutboxConfig{
		BaseBackoff:    30 * time.Millisecond,
		MaxBackoff:     60 * time.Millisecond,
		PollInterval:   50 * time.Millisecond,
		MaxRetryWindow: 500 * time.Millisecond,
		Backoff: func(int64) time.Duration {
			return 30 * time.Millisecond
		},
	})
	bob := mesh.addNode(t, "bob.offline.test")
	charlie := mesh.addNode(t, "charlie.offline.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Offline Test", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Offline Test")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Offline Test")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	peers := e2eeNodeMap(alice, bob, charlie)

	// Distribute Sender Keys while all members are online so Phase A/B exercise
	// group message delivery retry rather than pre-key fetch failure.
	e2eeEnsureSenderKeySent(t, alice, aliceConvID, []*e2eNode{bob, charlie})
	e2eeEnsureSenderKeySent(t, bob, bobConvID, []*e2eNode{alice, charlie})
	e2eeWaitForSenderKey(t, charlie, alice, charlieConvID, peers)
	e2eeWaitForSenderKey(t, charlie, bob, charlieConvID, peers)

	// Phase A: Charlie offline until Alice's short retry window exhausts -> explicit RetryMessage.
	mesh.SetOffline(charlie.host, true)

	failSend := e2eeSendGroup(t, alice, aliceConvID, "Retry Charlie later", []*e2eNode{bob, charlie})
	failMsgID := failSend.GetId()

	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, bobConvID, "Retry Charlie later", peers)

	aliceEvents.waitFor(t, "Alice sees partial failure after retry window", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == failMsgID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED &&
			dc.GetDeliveredCount() == 1 &&
			dc.GetPendingCount() == 0 &&
			dc.GetFailedCount() == 1
	})

	delivResp, err := alice.clientCli.GetMessageDeliveries(t.Context(), &wicketv1.GetMessageDeliveriesRequest{
		MessageId: failMsgID,
	})
	if err != nil {
		t.Fatalf("Alice GetMessageDeliveries: %v", err)
	}
	if len(delivResp.GetDeliveries()) != 2 {
		t.Fatalf("expected 2 delivery records, got %d", len(delivResp.GetDeliveries()))
	}
	for _, d := range delivResp.GetDeliveries() {
		switch d.GetBaseUrl() {
		case bob.baseURL:
			if d.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
				t.Fatalf("Bob delivery status = %v, want SENT", d.GetStatus())
			}
		case charlie.baseURL:
			if d.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_FAILED {
				t.Fatalf("Charlie delivery status = %v, want FAILED", d.GetStatus())
			}
		default:
			t.Fatalf("unexpected delivery recipient %q", d.GetBaseUrl())
		}
	}

	mesh.SetOffline(charlie.host, false)

	if _, err = alice.clientCli.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: failMsgID,
	}); err != nil {
		t.Fatalf("Alice RetryMessage: %v", err)
	}

	aliceEvents.waitFor(t, "Alice sees retried group message SENT to 2", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == failMsgID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			dc.GetDeliveredCount() == 2 &&
			dc.GetPendingCount() == 0 &&
			dc.GetFailedCount() == 0
	})
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, charlieConvID, "Retry Charlie later", peers)

	// Phase B: Bob (default 24h retry window) sends while Charlie is offline -> automatic recovery.
	mesh.SetOffline(charlie.host, true)

	autoSend := e2eeSendGroup(t, bob, bobConvID, "Auto recover Charlie", []*e2eNode{alice, charlie})
	autoMsgID := autoSend.GetId()

	e2eeWaitForGroupMessage(t, alice, bob, aliceEvents, aliceConvID, "Auto recover Charlie", peers)
	bobEvents.waitFor(t, "Bob sees partial pending (1 delivered, 1 pending)", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == autoMsgID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_PENDING &&
			dc.GetDeliveredCount() == 1 &&
			dc.GetPendingCount() == 1 &&
			dc.GetFailedCount() == 0
	})
	waitUntil(t, "at least one offline attempt to Charlie", func() bool {
		return mesh.OfflineAttempts(charlie.host) >= 1
	})
	bobMsgs, err := bob.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		Limit:          1,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if bobMsgs.GetMessages()[0].GetId() != autoMsgID ||
		bobMsgs.GetMessages()[0].GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING ||
		bobMsgs.GetMessages()[0].GetDeliveredCount() != 1 ||
		bobMsgs.GetMessages()[0].GetPendingCount() != 1 {
		t.Fatalf("expected PENDING (1 delivered, 1 pending), got %+v", bobMsgs.GetMessages()[0])
	}

	mesh.SetOffline(charlie.host, false)

	bobEvents.waitFor(t, "Bob sees auto-recovered message SENT to 2", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == autoMsgID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			dc.GetDeliveredCount() == 2 &&
			dc.GetPendingCount() == 0 &&
			dc.GetFailedCount() == 0
	})
	e2eeWaitForGroupMessage(t, charlie, bob, charlieEvents, charlieConvID, "Auto recover Charlie", peers)
}

func TestE2E_GroupOnlyDMRequestsAcceptAndSilentDecline(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.dmreq.test")
	bob := mesh.addNode(t, "bob.dmreq.test")
	charlie := mesh.addNode(t, "charlie.dmreq.test")
	dave := mesh.addNode(t, "dave.dmreq.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")
	dave.completeInitialSetup(t, "Dave", "Dave Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)
	daveEvents := startEventCollector(t, dave)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)
	daveOnAlice := linkContacts(t, alice, dave, aliceEvents, daveEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Request Hub", []*e2eNode{bob, charlie, dave}, []string{bobOnAlice, charlieOnAlice, daveOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Request Hub")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Request Hub")
	daveConvID := e2eeAcceptGroupInvite(t, dave, daveEvents, alice, "Request Hub")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	waitForGroupMembers(t, alice, aliceConvID, 4, allVerified)
	bobMembers := waitForGroupMembers(t, bob, bobConvID, 4, allVerified)
	waitForGroupMembers(t, charlie, charlieConvID, 4, allVerified)
	daveMembers := waitForGroupMembers(t, dave, daveConvID, 4, allVerified)

	// Group-only peers (Bob and Charlie) cannot send direct 1-on-1 messages initially.
	bobKey := activeServerKey(t, bob)
	coder := peercrypto.NewEnvelopeCoder()
	dmPayload, err := proto.Marshal(&wicketv1.DeliverMessageRequest{
		MessageId: "unsolicited-dm-1",
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuitePQXDHDR,
			Header:      []byte{1, 2, 3},
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 272),
		},
		SentAtUnixMs: time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatalf("marshal DeliverMessageRequest: %v", err)
	}
	env, err := coder.SignEnvelope(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		bobKey.SuiteID,
		bobKey.KeyID,
		bobKey.PrivateKey,
		charlie.baseURL,
		nil,
		dmPayload,
	)
	if err != nil {
		t.Fatalf("sign DeliverMessage envelope: %v", err)
	}
	rawTransport := mesh.newBaseTransport()
	t.Cleanup(rawTransport.CloseIdleConnections)
	pc := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		Transport:         rawTransport,
		Timeout:           5 * time.Second,
	})
	peerCli, err := pc.PeerServiceClient(charlie.baseURL)
	if err != nil {
		t.Fatalf("PeerServiceClient(Charlie): %v", err)
	}
	if _, err = peerCli.DeliverMessage(t.Context(), env); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("unsolicited DeliverMessage from group-only peer code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Accept flow: Bob sends DM request to Charlie.
	charliePeerOnBob := findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetPeerId()
	if _, err = bob.clientCli.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charliePeerOnBob,
		SharedGroupId: bobConvID,
	}); err != nil {
		t.Fatalf("Bob SendDMRequest(Charlie): %v", err)
	}

	dmEv := charlieEvents.waitFor(t, "Charlie receives DM request from Bob", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dr := ev.GetDmRequestReceived()
		return dr != nil && dr.GetRequest().GetPeerBaseUrl() == bob.baseURL
	})
	bobDMReqID := dmEv.GetDmRequestReceived().GetRequest().GetRequestId()
	if !slices.Contains(dmEv.GetDmRequestReceived().GetRequest().GetSharedGroupIds(), charlieConvID) {
		t.Fatalf("Charlie DM request shared_group_ids = %v, want %s", dmEv.GetDmRequestReceived().GetRequest().GetSharedGroupIds(), charlieConvID)
	}

	listDMResp, err := charlie.clientCli.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("Charlie ListDMRequests: %v", err)
	}
	if len(listDMResp.GetRequests()) != 1 || listDMResp.GetRequests()[0].GetRequestId() != bobDMReqID {
		t.Fatalf("unexpected Charlie ListDMRequests: %+v", listDMResp.GetRequests())
	}

	acceptResp, err := charlie.clientCli.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: bobDMReqID,
		Accept:    true,
	})
	if err != nil {
		t.Fatalf("Charlie RespondDMRequest(accept=true): %v", err)
	}
	charlieDMConvID := acceptResp.GetConversationId()
	if charlieDMConvID == "" {
		t.Fatalf("Charlie RespondDMRequest returned empty DM conversation ID")
	}

	bobContactEv := bobEvents.waitFor(t, "Bob promotes Charlie to 1-on-1 contact", func(ev *wicketv1.SubscribeEventsResponse) bool {
		ca := ev.GetContactAdded()
		return ca != nil && ca.GetContact().GetBaseUrl() == charlie.baseURL
	})
	bobDMConvID := bobContactEv.GetContactAdded().GetContact().GetConversationId()
	if bobDMConvID == "" {
		t.Fatalf("Bob ContactAdded missing DM conversation ID")
	}

	// Verify both Bob and Charlie now show is_contact=true and can exchange 1-on-1 DMs.
	waitForGroupMembers(t, bob, bobConvID, 4, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, charlie.baseURL).GetIsContact()
	})
	waitForGroupMembers(t, charlie, charlieConvID, 4, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetIsContact()
	})

	e2eeSendDMTo(t, bob, charlie, bobDMConvID, "Private hi to Charlie")
	e2eeWaitForDMMessage(t, charlie, bob, charlieEvents, charlieDMConvID, "Private hi to Charlie")

	e2eeSendDMTo(t, charlie, bob, charlieDMConvID, "Private hi back to Bob")
	e2eeWaitForDMMessage(t, bob, charlie, bobEvents, bobDMConvID, "Private hi back to Bob")

	// Silent decline flow: Dave sends DM request to Charlie, Charlie declines silently.
	charliePeerOnDave := findMemberByBaseURL(t, daveMembers, charlie.baseURL).GetPeerId()
	if _, err = dave.clientCli.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charliePeerOnDave,
		SharedGroupId: daveConvID,
	}); err != nil {
		t.Fatalf("Dave SendDMRequest(Charlie): %v", err)
	}

	daveDMEv := charlieEvents.waitFor(t, "Charlie receives DM request from Dave", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dr := ev.GetDmRequestReceived()
		return dr != nil && dr.GetRequest().GetPeerBaseUrl() == dave.baseURL
	})
	daveDMReqID := daveDMEv.GetDmRequestReceived().GetRequest().GetRequestId()

	// Ensure no outbound peer call reaches Dave when Charlie declines.
	mesh.SetOffline(dave.host, true)
	if _, err = charlie.clientCli.RespondDMRequest(t.Context(), &wicketv1.RespondDMRequestRequest{
		RequestId: daveDMReqID,
		Accept:    false,
	}); err != nil {
		t.Fatalf("Charlie RespondDMRequest(decline): %v", err)
	}
	if attempts := mesh.OfflineAttempts(dave.host); attempts != 0 {
		t.Fatalf("expected 0 outbound attempts to Dave on silent decline, got %d", attempts)
	}
	mesh.SetOffline(dave.host, false)

	// Confirm Charlie has zero pending control_outbox rows (no queued response to Dave).
	charlieOutboxCount, err := charlie.app.Store.Reader().CountControlOutbox(t.Context())
	if err != nil {
		t.Fatalf("Charlie CountControlOutbox: %v", err)
	}
	if charlieOutboxCount != 0 {
		t.Fatalf("expected 0 control_outbox rows on Charlie after silent decline, got %d", charlieOutboxCount)
	}

	// Dave still sees his outgoing request as pending (never notified of decline).
	daveReqs, err := dave.clientCli.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("Dave ListDMRequests: %v", err)
	}
	if len(daveReqs.GetRequests()) != 1 || daveReqs.GetRequests()[0].GetStatus() != "pending" {
		t.Fatalf("expected Dave outgoing DM request to stay pending, got %+v", daveReqs.GetRequests())
	}

	// Repeat request from Dave (fresh signed RequestDirectMessage RPC with a new request_id)
	// is accepted silently on the wire and ignored locally by Charlie.
	daveKey := activeServerKey(t, dave)
	repeatPayload, err := proto.Marshal(&wicketv1.RequestDirectMessageRequest{
		RequestId:            "repeat-dm-req-after-decline",
		SharedGroupId:        daveConvID,
		RequesterBaseUrl:     dave.baseURL,
		RequesterDisplayName: "Dave",
	})
	if err != nil {
		t.Fatalf("marshal repeat RequestDirectMessageRequest: %v", err)
	}
	repeatEnv, err := coder.SignEnvelope(
		wicketv1connect.PeerServiceRequestDirectMessageProcedure,
		peercrypto.DirectionRequest,
		daveKey.SuiteID,
		daveKey.KeyID,
		daveKey.PrivateKey,
		charlie.baseURL,
		nil,
		repeatPayload,
	)
	if err != nil {
		t.Fatalf("sign repeat RequestDirectMessage envelope: %v", err)
	}
	if _, err = peerCli.RequestDirectMessage(t.Context(), repeatEnv); err != nil {
		t.Fatalf("repeat RequestDirectMessage from Dave failed: %v", err)
	}

	charlieReqs, err := charlie.clientCli.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("Charlie ListDMRequests after repeat: %v", err)
	}
	daveReqCount := 0
	for _, r := range charlieReqs.GetRequests() {
		if r.GetPeerBaseUrl() == dave.baseURL {
			daveReqCount++
			if r.GetStatus() != "declined" {
				t.Fatalf("expected Charlie request from Dave to remain declined, got %+v", r)
			}
		}
	}
	if daveReqCount != 1 {
		t.Fatalf("expected 1 declined request from Dave on Charlie, got %d (%+v)", daveReqCount, charlieReqs.GetRequests())
	}

	charlieMembers := waitForGroupMembers(t, charlie, charlieConvID, 4, nil)
	if findMemberByBaseURL(t, charlieMembers, dave.baseURL).GetIsContact() {
		t.Fatalf("expected Charlie and Dave to remain is_contact=false after decline")
	}
}

func newMeshPeerClient(t *testing.T, mesh *testMesh, targetBaseURL string) wicketv1connect.PeerServiceClient {
	t.Helper()
	rawTransport := mesh.newBaseTransport()
	t.Cleanup(rawTransport.CloseIdleConnections)
	pc := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		Transport:         rawTransport,
		Timeout:           5 * time.Second,
	})
	cli, err := pc.PeerServiceClient(targetBaseURL)
	if err != nil {
		t.Fatalf("PeerServiceClient(%s): %v", targetBaseURL, err)
	}
	return cli
}

func signAndDeliverGroupEvent(
	t *testing.T,
	mesh *testMesh,
	sender *e2eNode,
	target *e2eNode,
	evReq *wicketv1.DeliverGroupEventRequest,
) error {
	t.Helper()
	senderKey := activeServerKey(t, sender)
	coder := peercrypto.NewEnvelopeCoder()
	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		peercrypto.DirectionRequest,
		senderKey.SuiteID,
		senderKey.KeyID,
		senderKey.PrivateKey,
		target.baseURL,
		nil,
		evReq,
	)
	if err != nil {
		t.Fatalf("sign DeliverGroupEvent envelope: %v", err)
	}
	peerCli := newMeshPeerClient(t, mesh, target.baseURL)
	_, err = peerCli.DeliverGroupEvent(t.Context(), env)
	return err
}

func TestE2E_ServerKeyProofOfPossession(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.pop.test")
	alice.completeInitialSetup(t, "Alice", "Alice Key")

	peerCli := newMeshPeerClient(t, mesh, alice.baseURL)

	// Missing nonce is rejected.
	if _, err := peerCli.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("GetServerKey(empty nonce) code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Short nonce is rejected.
	if _, err := peerCli.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{
		Nonce: make([]byte, 16),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("GetServerKey(short nonce) code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Valid 32-byte nonce returns signed proof bound to base_url and key ID.
	nonce := make([]byte, peercrypto.ServerKeyNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read nonce: %v", err)
	}
	resp, err := peerCli.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{
		Nonce: nonce,
	})
	if err != nil {
		t.Fatalf("GetServerKey(valid nonce): %v", err)
	}
	msg := resp
	if msg.GetBaseUrl() != alice.baseURL {
		t.Fatalf("GetServerKey base_url = %q, want %q", msg.GetBaseUrl(), alice.baseURL)
	}
	aliceKey := activeServerKey(t, alice)
	gotKeyID := peercrypto.KeyID(msg.GetSuiteId(), msg.GetPublicKey())
	if gotKeyID != aliceKey.KeyID {
		t.Fatalf("GetServerKey KeyID = %q, want %q", gotKeyID, aliceKey.KeyID)
	}
	if err = peercrypto.VerifyServerKeyProof(peercrypto.DefaultRegistry(), msg.GetSuiteId(), msg.GetPublicKey(), msg.GetBaseUrl(), nonce, msg.GetSignature()); err != nil {
		t.Fatalf("VerifyServerKeyProof failed: %v", err)
	}

	// Proof fails under a different nonce or URL.
	wrongNonce := slices.Clone(nonce)
	wrongNonce[0] ^= 0xFF
	if err = peercrypto.VerifyServerKeyProof(peercrypto.DefaultRegistry(), msg.GetSuiteId(), msg.GetPublicKey(), msg.GetBaseUrl(), wrongNonce, msg.GetSignature()); err == nil {
		t.Fatalf("expected VerifyServerKeyProof to reject wrong nonce")
	}
	if err = peercrypto.VerifyServerKeyProof(peercrypto.DefaultRegistry(), msg.GetSuiteId(), msg.GetPublicKey(), "https://evil.test", nonce, msg.GetSignature()); err == nil {
		t.Fatalf("expected VerifyServerKeyProof to reject wrong base_url")
	}
}

func TestE2E_GroupEventAndSnapshotForgeryRejection(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.forge.test")
	bob := mesh.addNode(t, "bob.forge.test")
	charlie := mesh.addNode(t, "charlie.forge.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Security Room", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Security Room")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Security Room")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	aliceKey := activeServerKey(t, alice)
	bobKey := activeServerKey(t, bob)
	charlieKey := activeServerKey(t, charlie)
	reg := peercrypto.DefaultRegistry()

	// Promote Bob to admin so we can test valid/invalid admin events.
	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	waitForGroupMembers(t, charlie, charlieConvID, 3, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	})

	nowMs := time.Now().UnixMilli()

	// 1. Valid rename from Bob succeeds, duplicate event_id is idempotent,
	// out-of-order event within window is accepted with LWW convergence, and
	// pre-snapshot event is rejected.
	aliceConvRow, err := alice.app.Store.Reader().GetConversationByPublicID(t.Context(), aliceConvID)
	if err != nil {
		t.Fatalf("Alice GetConversationByPublicID: %v", err)
	}
	aliceBaseSnapBytes, err := alice.app.Store.DecryptConversationBaseSnapshot(aliceConvRow.PublicID, aliceConvRow.BaseSnapshotCiphertext, aliceConvRow.BaseSnapshotNonce)
	if err != nil {
		t.Fatalf("Alice DecryptConversationBaseSnapshot: %v", err)
	}
	var aliceBaseSnap wicketv1.GroupSnapshot
	if err = proto.Unmarshal(aliceBaseSnapBytes, &aliceBaseSnap); err != nil {
		t.Fatalf("unmarshal Alice base snapshot: %v", err)
	}
	baseSnapTs := aliceBaseSnap.GetSnapshotAtUnixMs()
	if baseSnapTs <= 0 {
		t.Fatalf("expected positive Alice base snapshot timestamp, got %d", baseSnapTs)
	}
	aliceMaxTs, err := alice.app.Store.Reader().GetMaxGroupEventTimestampByGroupID(t.Context(), aliceConvID)
	if err != nil {
		t.Fatalf("Alice GetMaxGroupEventTimestampByGroupID: %v", err)
	}
	validRenameTs := max(nowMs, max(aliceMaxTs, baseSnapTs)+1000)
	validEncName := e2eeEncryptGroupName(t, bob, aliceConvID, "Valid Bob Rename")
	validRenameEv, err := peercrypto.SignGroupEvent(reg, bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   validEncName,
		TimestampUnixMs: validRenameTs,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(validRename): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, alice, validRenameEv); err != nil {
		t.Fatalf("expected valid Bob GROUP_RENAMED to succeed, got %v", err)
	}
	if got := e2eeDecryptGroupName(t, alice, aliceConvID, getConversation(t, alice, aliceConvID).GetEncryptedName()); got != "Valid Bob Rename" {
		t.Fatalf("Alice group name = %q, want Valid Bob Rename", got)
	}

	// Duplicate event_id delivery is idempotent.
	if err = signAndDeliverGroupEvent(t, mesh, bob, alice, validRenameEv); err != nil {
		t.Fatalf("duplicate event_id delivery failed: %v", err)
	}
	if got := e2eeDecryptGroupName(t, alice, aliceConvID, getConversation(t, alice, aliceConvID).GetEncryptedName()); got != "Valid Bob Rename" {
		t.Fatalf("Alice group name after duplicate = %q, want Valid Bob Rename", got)
	}

	// Backdated event from the same actor (Bob) within the snapshot window must
	// be rejected by the per-actor monotonic timestamp check.
	outOfOrderEv, err := peercrypto.SignGroupEvent(reg, bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeEncryptGroupName(t, bob, aliceConvID, "Out Of Order Rename"),
		TimestampUnixMs: validRenameTs - 500,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(outOfOrder): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, alice, outOfOrderEv); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("backdated same-actor event err = %v, want InvalidArgument", err)
	}
	if _, err = alice.app.Store.Reader().GetGroupEventByEventID(t.Context(), outOfOrderEv.GetEventId()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected rejected backdated event not to be stored, got err = %v", err)
	}
	if got := e2eeDecryptGroupName(t, alice, aliceConvID, getConversation(t, alice, aliceConvID).GetEncryptedName()); got != "Valid Bob Rename" {
		t.Fatalf("Alice group name after rejected backdated event = %q, want Valid Bob Rename", got)
	}
	evRows, err := alice.app.Store.Reader().ListGroupEventsByGroupID(t.Context(), aliceConvID)
	if err != nil {
		t.Fatalf("Alice ListGroupEventsByGroupID: %v", err)
	}
	storedEvents := make([]group.GroupEvent, 0, len(evRows))
	for _, row := range evRows {
		targetBaseURL, decErr := alice.app.Store.DecryptGroupEventTargetBaseURL(row.EventID, row.TargetBaseUrlCiphertext, row.TargetBaseUrlNonce)
		if decErr != nil {
			t.Fatalf("DecryptGroupEventTargetBaseURL(%s): %v", row.EventID, decErr)
		}
		targetDisplayName, decErr := alice.app.Store.DecryptGroupEventTargetDisplayName(row.EventID, row.TargetDisplayNameCiphertext, row.TargetDisplayNameNonce)
		if decErr != nil {
			t.Fatalf("DecryptGroupEventTargetDisplayName(%s): %v", row.EventID, decErr)
		}
		inviteProof, decErr := alice.app.Store.DecryptGroupEventInviteProof(row.EventID, row.InviteProofCiphertext, row.InviteProofNonce)
		if decErr != nil {
			t.Fatalf("DecryptGroupEventInviteProof(%s): %v", row.EventID, decErr)
		}
		storedEvents = append(storedEvents, group.GroupEvent{
			ID:                row.ID,
			EventID:           row.EventID,
			GroupID:           row.GroupID,
			EventType:         row.EventType,
			ActorKeyID:        row.ActorKeyID,
			TargetKeyID:       row.TargetKeyID,
			TargetBaseUrl:     targetBaseURL,
			TargetDisplayName: targetDisplayName,
			EncryptedName:     row.EncryptedName,
			SuccessorKeyID:    row.SuccessorKeyID,
			InviteID:          row.InviteID,
			InviteProof:       inviteProof,
			EventSignature:    row.EventSignature,
			TimestampUnixMs:   row.TimestampUnixMs,
			ReceivedAt:        row.ReceivedAt,
		})
	}
	// Order A: forward with duplicate validRenameEv; Order B: reversed arrival order.
	var validRenameGroupEv *group.GroupEvent
	for i := range storedEvents {
		if storedEvents[i].EventID == validRenameEv.GetEventId() {
			validRenameGroupEv = &storedEvents[i]
			break
		}
	}
	if validRenameGroupEv == nil {
		t.Fatalf("validRenameEv %s not found in Alice stored group events", validRenameEv.GetEventId())
	}
	orderA := append(slices.Clone(storedEvents), *validRenameGroupEv)
	orderB := slices.Clone(storedEvents)
	slices.Reverse(orderB)
	foldOrder := func(evs []group.GroupEvent) ([]string, string) {
		st, fErr := group.FoldWithAliases(&aliceBaseSnap, evs, aliceKey.KeyID, 0, nil)
		if fErr != nil {
			t.Fatalf("group.FoldWithAliases: %v", fErr)
		}
		members := make([]string, 0, len(st.Roster))
		for k := range st.Roster {
			members = append(members, k)
		}
		slices.Sort(members)
		return members, e2eeDecryptGroupName(t, alice, aliceConvID, st.EncryptedName)
	}
	membersA, nameA := foldOrder(orderA)
	membersB, nameB := foldOrder(orderB)
	if !slices.Equal(membersA, membersB) || nameA != nameB || nameA != "Valid Bob Rename" {
		t.Fatalf("two-order fold diverged: A=(%v, %q) B=(%v, %q)", membersA, nameA, membersB, nameB)
	}

	// Event preceding base snapshot timestamp is rejected with FailedPrecondition
	// (sent Alice -> Bob so Bob -> Alice stays within the 5-event per-key burst).
	bobConvRow, err := bob.app.Store.Reader().GetConversationByPublicID(t.Context(), bobConvID)
	if err != nil {
		t.Fatalf("Bob GetConversationByPublicID: %v", err)
	}
	bobBaseSnapBytes, err := bob.app.Store.DecryptConversationBaseSnapshot(bobConvRow.PublicID, bobConvRow.BaseSnapshotCiphertext, bobConvRow.BaseSnapshotNonce)
	if err != nil {
		t.Fatalf("Bob DecryptConversationBaseSnapshot: %v", err)
	}
	var bobBaseSnap wicketv1.GroupSnapshot
	if err = proto.Unmarshal(bobBaseSnapBytes, &bobBaseSnap); err != nil {
		t.Fatalf("unmarshal Bob base snapshot: %v", err)
	}
	preSnapEv, err := peercrypto.SignGroupEvent(reg, aliceKey.SuiteID, aliceKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         bobConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      aliceKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Pre-Snapshot Rename"),
		TimestampUnixMs: bobBaseSnap.GetSnapshotAtUnixMs() - 1,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(preSnap): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, alice, bob, preSnapEv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("pre-snapshot timestamp code = %v, want FailedPrecondition (err=%v)", connect.CodeOf(err), err)
	}

	// 2. Missing event_signature rejected (sent to Charlie to stay below per-key rate burst).
	missingSigEv := &wicketv1.DeliverGroupEventRequest{
		EventId:         "missing-sig-event",
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Hacked Missing Sig"),
		TimestampUnixMs: validRenameTs + 1000,
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, charlie, missingSigEv); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing event_signature code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}

	// 3. Forged event_signature rejected.
	forgedEv, err := peercrypto.SignGroupEvent(reg, bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Hacked Forged Sig"),
		TimestampUnixMs: validRenameTs + 2000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(forged): %v", err)
	}
	forgedEv.EventSignature[0] ^= 0xFF
	forgedID, err := peercrypto.GroupEventID(forgedEv)
	if err != nil {
		t.Fatalf("GroupEventID(forged): %v", err)
	}
	forgedEv.EventId = forgedID
	if err = signAndDeliverGroupEvent(t, mesh, bob, charlie, forgedEv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("forged event_signature code = %v, want Unauthenticated (err=%v)", connect.CodeOf(err), err)
	}

	// 4. Tampered event_id rejected.
	tamperedIDEv, err := peercrypto.SignGroupEvent(reg, bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Hacked Event ID"),
		TimestampUnixMs: validRenameTs + 3000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(tamperedID): %v", err)
	}
	tamperedIDEv.EventId = "tampered-event-id"
	if err = signAndDeliverGroupEvent(t, mesh, bob, charlie, tamperedIDEv); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("tampered event_id code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}

	// 5. Non-admin event forgery rejected.
	nonAdminEv, err := peercrypto.SignGroupEvent(reg, charlieKey.SuiteID, charlieKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      charlieKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Charlie Hack"),
		TimestampUnixMs: validRenameTs + 4000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(nonAdmin): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, charlie, alice, nonAdminEv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("non-admin GROUP_RENAMED code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// 6. Stale and future timestamps rejected (checked using Alice -> Charlie so Bob's burst stays clear).
	futureEv, err := peercrypto.SignGroupEvent(reg, aliceKey.SuiteID, aliceKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      aliceKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Future Rename"),
		TimestampUnixMs: nowMs + int64(10*time.Minute/time.Millisecond),
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(future): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, alice, charlie, futureEv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("future timestamp code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	staleEv, err := peercrypto.SignGroupEvent(reg, aliceKey.SuiteID, aliceKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      aliceKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Stale Rename"),
		TimestampUnixMs: nowMs - int64(8*24*time.Hour/time.Millisecond),
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(stale): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, alice, charlie, staleEv); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("stale timestamp code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// 7. Non-admin / forged snapshot rejected via DeliverGroupInvite.
	newGroupID := uuid.NewV7().String()
	newInviteID := uuid.NewV7().String()
	proof, err := peercrypto.SignGroupInviteProof(reg, &wicketv1.GroupInviteProof{
		InviteId:        newInviteID,
		GroupId:         newGroupID,
		SuiteId:         charlieKey.SuiteID,
		InviterKeyId:    charlieKey.KeyID,
		InviteeBaseUrl:  alice.baseURL,
		InviteeKeyId:    aliceKey.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: nowMs + int64(time.Hour/time.Millisecond),
	}, charlieKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupInviteProof(nonAdmin): %v", err)
	}
	nonAdminSnap, err := peercrypto.SignGroupSnapshot(reg, &wicketv1.GroupSnapshot{
		GroupId:          newGroupID,
		EncryptedName:    e2eeFakeEncryptedName("Forged Group"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          charlieKey.SuiteID,
		SignerKeyId:      charlieKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{
				BaseUrl:     charlie.baseURL,
				DisplayName: "Charlie",
				KeyId:       charlieKey.KeyID,
				Role:        group.RoleMember,
			},
		},
	}, charlieKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(nonAdmin): %v", err)
	}
	coder := peercrypto.NewEnvelopeCoder()
	peerCli := newMeshPeerClient(t, mesh, alice.baseURL)
	fakeMetaKey := &wicketv1.EncryptedPayload{
		CipherSuite: peercrypto.CipherSuiteSKDist,
		Header:      []byte{1, 2, 3},
		Nonce:       make([]byte, peercrypto.AEADNonceSize),
		Ciphertext:  make([]byte, 272),
	}
	invEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		charlieKey.SuiteID,
		charlieKey.KeyID,
		charlieKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverGroupInviteRequest{
			Proof:                proof,
			Snapshot:             nonAdminSnap,
			InviterBaseUrl:       charlie.baseURL,
			InviterDisplayName:   "Charlie",
			EncryptedMetadataKey: fakeMetaKey,
		},
	)
	if err != nil {
		t.Fatalf("sign DeliverGroupInvite envelope(nonAdmin): %v", err)
	}
	if _, err = peerCli.DeliverGroupInvite(t.Context(), invEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("non-admin snapshot DeliverGroupInvite code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Forged snapshot signature (valid admin role claimed, corrupted signature) rejected.
	forgedSnap, err := peercrypto.SignGroupSnapshot(reg, &wicketv1.GroupSnapshot{
		GroupId:          newGroupID,
		EncryptedName:    e2eeFakeEncryptedName("Forged Sig Group"),
		SnapshotAtUnixMs: nowMs,
		SuiteId:          charlieKey.SuiteID,
		SignerKeyId:      charlieKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{
				BaseUrl:     charlie.baseURL,
				DisplayName: "Charlie",
				KeyId:       charlieKey.KeyID,
				Role:        group.RoleOwner,
			},
		},
	}, charlieKey.PrivateKey)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(forged): %v", err)
	}
	forgedSnap.Signature[0] ^= 0xFF
	forgedEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		peercrypto.DirectionRequest,
		charlieKey.SuiteID,
		charlieKey.KeyID,
		charlieKey.PrivateKey,
		alice.baseURL,
		nil,
		&wicketv1.DeliverGroupInviteRequest{
			Proof:                proof,
			Snapshot:             forgedSnap,
			InviterBaseUrl:       charlie.baseURL,
			InviterDisplayName:   "Charlie",
			EncryptedMetadataKey: fakeMetaKey,
		},
	)
	if err != nil {
		t.Fatalf("sign DeliverGroupInvite envelope(forgedSnap): %v", err)
	}
	if _, err = peerCli.DeliverGroupInvite(t.Context(), forgedEnv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("forged snapshot DeliverGroupInvite code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// 8. Removed-admin event forgery rejected.
	if _, err = alice.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice RemoveGroupMember(Bob): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitUntil(t, "Bob marked read-only after removal", func() bool {
		return getConversation(t, bob, bobConvID).GetLeftAtUnixMs() > 0
	})
	nameBeforeForged := getConversation(t, alice, aliceConvID).GetEncryptedName()
	removedAdminEv, err := peercrypto.SignGroupEvent(reg, bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         aliceConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeFakeEncryptedName("Removed Admin Hack"),
		TimestampUnixMs: validRenameTs + 5000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(removedAdmin): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, alice, removedAdminEv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("removed admin GROUP_RENAMED code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	if got := getConversation(t, alice, aliceConvID).GetEncryptedName(); !slices.Equal(got, nameBeforeForged) {
		t.Fatalf("Alice group encrypted_name mutated by forged/removed event")
	}
}

func TestE2E_GroupOwnerAndAdminRoles(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.roles.test")
	bob := mesh.addNode(t, "bob.roles.test")
	charlie := mesh.addNode(t, "charlie.roles.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Role Hierarchy", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Role Hierarchy")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Role Hierarchy")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	bobMembers := waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()
	alicePeerOnBob := findMemberByBaseURL(t, bobMembers, alice.baseURL).GetPeerId()

	// Promote Bob to admin.
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	isBobAdmin := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, isBobAdmin)
	waitForGroupMembers(t, bob, bobConvID, 3, isBobAdmin)
	waitForGroupMembers(t, charlie, charlieConvID, 3, isBobAdmin)

	// Admin cannot demote or remove owner.
	if _, err := bob.clientCli.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: bobConvID,
		PeerId:         alicePeerOnBob,
	}); err == nil {
		t.Fatalf("expected admin Bob DemoteGroupAdmin(owner Alice) to fail")
	}
	if _, err := bob.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: bobConvID,
		PeerId:         alicePeerOnBob,
	}); err == nil {
		t.Fatalf("expected admin Bob RemoveGroupMember(owner Alice) to fail")
	}

	// Owner can demote admin.
	if _, err := alice.clientCli.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("owner Alice DemoteGroupAdmin(Bob): %v", err)
	}
	isBobMember := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "member"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, isBobMember)
	waitForGroupMembers(t, bob, bobConvID, 3, isBobMember)
	waitForGroupMembers(t, charlie, charlieConvID, 3, isBobMember)

	// Promote Bob again, then verify owner can remove admin.
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice re-PromoteGroupMember(Bob): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, isBobAdmin)
	waitForGroupMembers(t, bob, bobConvID, 3, isBobAdmin)

	if _, err := alice.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("owner Alice RemoveGroupMember(admin Bob): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitForGroupMembers(t, charlie, charlieConvID, 2, nil)
	waitUntil(t, "removed admin Bob marked read-only", func() bool {
		return getConversation(t, bob, bobConvID).GetLeftAtUnixMs() > 0
	})
}

func TestE2E_GroupInviteRevocation(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.revoke.test")
	bob := mesh.addNode(t, "bob.revoke.test")
	charlie := mesh.addNode(t, "charlie.revoke.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	// Alice creates group with Bob and invites Charlie later.
	aliceConvID := e2eeCreateGroup(t, alice, "Revoke Test", []*e2eNode{bob}, []string{bobOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Revoke Test")
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitForGroupMembers(t, bob, bobConvID, 2, nil)

	// Phase A: RevokeGroupInvite cancels pending invite before acceptance.
	revokedInvID := e2eeInviteToGroup(t, alice, charlie, aliceConvID, charlieOnAlice)

	// Wait until Charlie receives the invite before Alice revokes it.
	charlieEvents.waitFor(t, "Charlie receives pending invite", func(ev *wicketv1.SubscribeEventsResponse) bool {
		gi := ev.GetGroupInviteReceived()
		return gi != nil && gi.GetInvite().GetInviteId() == revokedInvID
	})

	revResp, err := alice.clientCli.RevokeGroupInvite(t.Context(), &wicketv1.RevokeGroupInviteRequest{
		InviteId: revokedInvID,
	})
	if err != nil {
		t.Fatalf("Alice RevokeGroupInvite: %v", err)
	}
	if revResp.GetInvite().GetStatus() != group.InviteStatusRevoked {
		t.Fatalf("revoked invite status = %q, want %q", revResp.GetInvite().GetStatus(), group.InviteStatusRevoked)
	}

	// Wait for INVITE_REVOKED to propagate to Bob's consumed invites.
	waitUntil(t, "Bob records revoked invite ID", func() bool {
		consumed, consErr := bob.app.Store.Reader().ListUnexpiredConsumedInviteIDs(t.Context(), sqlcgen.ListUnexpiredConsumedInviteIDsParams{
			GroupID:   bobConvID,
			ExpiresAt: sql.NullInt64{Int64: time.Now().UnixMilli(), Valid: true},
		})
		if consErr != nil {
			return false
		}
		return slices.Contains(consumed, revokedInvID)
	})

	// Wait for INVITE_REVOKED to be processed on Alice, then Charlie tries to accept.
	if _, err = charlie.clientCli.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: revokedInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Charlie RespondGroupInvite(revoked): %v", err)
	}
	waitUntil(t, "Charlie control_outbox drains after revoked invite rejection", func() bool {
		cnt, cntErr := charlie.app.Store.Reader().CountControlOutbox(t.Context())
		return cntErr == nil && cnt == 0
	})
	// Verify Charlie never becomes an active member on Alice or Bob.
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	for _, m := range aliceMembers {
		if m.GetBaseUrl() == charlie.baseURL {
			t.Fatalf("Alice added Charlie despite revoked invite")
		}
	}
	bobMembers := waitForGroupMembers(t, bob, bobConvID, 2, nil)
	for _, m := range bobMembers {
		if m.GetBaseUrl() == charlie.baseURL {
			t.Fatalf("Bob added Charlie despite revoked invite")
		}
	}

	// Phase B: RemoveGroupMember blocks rejoin with pre-removal invite.
	// Use a fresh invitee (Dave) so Phase A's async rejection on Charlie never races Phase B.
	dave := mesh.addNode(t, "dave.revoke.test")
	dave.completeInitialSetup(t, "Dave", "Dave Key")
	daveEvents := startEventCollector(t, dave)
	daveOnAlice := linkContacts(t, alice, dave, aliceEvents, daveEvents)

	joinInvID := e2eeInviteToGroup(t, alice, dave, aliceConvID, daveOnAlice)
	daveEvents.waitFor(t, "Dave receives invite #2", func(ev *wicketv1.SubscribeEventsResponse) bool {
		gi := ev.GetGroupInviteReceived()
		return gi != nil && gi.GetInvite().GetInviteId() == joinInvID
	})
	joinInvRow, err := dave.app.Store.Reader().GetGroupInviteByInviteID(t.Context(), joinInvID)
	if err != nil {
		t.Fatalf("Dave load invite #2 row: %v", err)
	}
	joinProofBytes, err := dave.app.Store.DecryptGroupInviteProof(joinInvRow.InviteID, joinInvRow.ProofCiphertext, joinInvRow.ProofNonce)
	if err != nil {
		t.Fatalf("decrypt invite #2 proof: %v", err)
	}
	var joinProof wicketv1.GroupInviteProof
	if err = proto.Unmarshal(joinProofBytes, &joinProof); err != nil {
		t.Fatalf("unmarshal invite #2 proof: %v", err)
	}
	if _, err = dave.clientCli.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: joinInvID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Dave accept invite #2: %v", err)
	}
	aliceMembers = waitForGroupMembers(t, alice, aliceConvID, 3, nil)
	davePeerOnAlice := findMemberByBaseURL(t, aliceMembers, dave.baseURL).GetPeerId()

	if _, err = alice.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         davePeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice RemoveGroupMember(Dave): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)

	// Replay the pre-removal invite proof as a signed MEMBER_JOINED event.
	daveKey := activeServerKey(t, dave)
	replayJoinEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), daveKey.SuiteID, daveKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:           aliceConvID,
		EventType:         group.EventMemberJoined,
		ActorKeyId:        daveKey.KeyID,
		TargetBaseUrl:     dave.baseURL,
		TargetDisplayName: "Dave",
		InviteProof:       &joinProof,
		TimestampUnixMs:   time.Now().UnixMilli() + 5000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(replayJoin): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, dave, alice, replayJoinEv); err == nil {
		t.Fatalf("expected pre-removal invite rejoin to be rejected")
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
}

func TestE2E_PeerBlocking(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.block.test")
	bob := mesh.addNode(t, "bob.block.test")
	charlie := mesh.addNode(t, "charlie.block.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Block Room", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Block Room")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Block Room")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	bobMembers := waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	charlieMembers := waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	bobPeerOnCharlie := findMemberByBaseURL(t, charlieMembers, bob.baseURL).GetPeerId()
	charliePeerOnBob := findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetPeerId()
	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()

	// Promote Bob to admin so we can also test blocking Bob's direct group event.
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	waitForGroupMembers(t, charlie, charlieConvID, 3, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	})

	// Distribute Bob's Sender Key while unblocked so the test exercises blocking
	// on group message delivery rather than pre-key bundle fetch.
	peers := e2eeNodeMap(alice, bob, charlie)
	e2eeEnsureSenderKeySent(t, bob, bobConvID, []*e2eNode{alice, charlie})
	e2eeWaitForSenderKey(t, charlie, bob, charlieConvID, peers)

	// Charlie blocks group-only peer Bob.
	if _, err := charlie.clientCli.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  bobPeerOnCharlie,
		Blocked: true,
	}); err != nil {
		t.Fatalf("Charlie SetPeerBlocked(Bob, true): %v", err)
	}
	waitForGroupMembers(t, charlie, charlieConvID, 3, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetIsBlocked()
	})

	// Blocked Bob cannot deliver group messages, group events, or DM requests to Charlie.
	blockedMsgResp := e2eeSendGroup(t, bob, bobConvID, "Blocked group msg", []*e2eNode{alice, charlie})
	blockedMsgID := blockedMsgResp.GetId()
	e2eeWaitForGroupMessage(t, alice, bob, aliceEvents, aliceConvID, "Blocked group msg", peers)
	waitUntil(t, "Bob delivery to blocked Charlie fails", func() bool {
		delivResp, delivErr := bob.clientCli.GetMessageDeliveries(t.Context(), &wicketv1.GetMessageDeliveriesRequest{
			MessageId: blockedMsgID,
		})
		if delivErr != nil {
			return false
		}
		for _, d := range delivResp.GetDeliveries() {
			if d.GetBaseUrl() == charlie.baseURL {
				return d.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
			}
		}
		return false
	})

	bobKey := activeServerKey(t, bob)
	blockedRenameEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         charlieConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeEncryptGroupName(t, bob, bobConvID, "Blocked Rename"),
		TimestampUnixMs: time.Now().UnixMilli() + 2000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(blockedRename): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, charlie, blockedRenameEv); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked peer DeliverGroupEvent code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	if _, err = bob.clientCli.SendDMRequest(t.Context(), &wicketv1.SendDMRequestRequest{
		PeerId:        charliePeerOnBob,
		SharedGroupId: bobConvID,
	}); err != nil {
		t.Fatalf("Bob SendDMRequest(blocked Charlie): %v", err)
	}
	waitUntil(t, "Bob control_outbox drains after blocked DM request rejection", func() bool {
		cnt, cntErr := bob.app.Store.Reader().CountControlOutbox(t.Context())
		return cntErr == nil && cnt == 0
	})

	// Verify Charlie never received the blocked message, rename, or DM request.
	charlieMsgs, err := charlie.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: charlieConvID,
		Limit:          20,
	})
	if err != nil {
		t.Fatalf("Charlie ListMessages: %v", err)
	}
	for _, m := range charlieMsgs.GetMessages() {
		if m.GetId() == blockedMsgID {
			t.Fatalf("Charlie received message from blocked peer Bob")
		}
	}
	if got := e2eeDecryptGroupName(t, charlie, charlieConvID, getConversation(t, charlie, charlieConvID).GetEncryptedName()); got == "Blocked Rename" {
		t.Fatalf("Charlie applied rename event from blocked peer Bob")
	}
	charlieDMs, err := charlie.clientCli.ListDMRequests(t.Context(), &wicketv1.ListDMRequestsRequest{})
	if err != nil {
		t.Fatalf("Charlie ListDMRequests: %v", err)
	}
	if len(charlieDMs.GetRequests()) != 0 {
		t.Fatalf("Charlie received DM request from blocked peer Bob: %+v", charlieDMs.GetRequests())
	}

	// Unblocking Bob restores delivery.
	if _, err = charlie.clientCli.SetPeerBlocked(t.Context(), &wicketv1.SetPeerBlockedRequest{
		PeerId:  bobPeerOnCharlie,
		Blocked: false,
	}); err != nil {
		t.Fatalf("Charlie SetPeerBlocked(Bob, false): %v", err)
	}
	waitForGroupMembers(t, charlie, charlieConvID, 3, func(members []*wicketv1.GroupMember) bool {
		return !findMemberByBaseURL(t, members, bob.baseURL).GetIsBlocked()
	})

	e2eeSendGroup(t, bob, bobConvID, "Unblocked group msg", []*e2eNode{alice, charlie})
	e2eeWaitForGroupMessage(t, charlie, bob, charlieEvents, charlieConvID, "Unblocked group msg", peers)

	unblockedRenameEv, err := peercrypto.SignGroupEvent(peercrypto.DefaultRegistry(), bobKey.SuiteID, bobKey.PrivateKey, &wicketv1.DeliverGroupEventRequest{
		GroupId:         charlieConvID,
		EventType:       group.EventGroupRenamed,
		ActorKeyId:      bobKey.KeyID,
		EncryptedName:   e2eeEncryptGroupName(t, bob, bobConvID, "Unblocked Rename"),
		TimestampUnixMs: time.Now().UnixMilli() + 5000,
	})
	if err != nil {
		t.Fatalf("SignGroupEvent(unblockedRename): %v", err)
	}
	if err = signAndDeliverGroupEvent(t, mesh, bob, charlie, unblockedRenameEv); err != nil {
		t.Fatalf("unblocked peer DeliverGroupEvent failed: %v", err)
	}
	if got := e2eeDecryptGroupName(t, charlie, charlieConvID, getConversation(t, charlie, charlieConvID).GetEncryptedName()); got != "Unblocked Rename" {
		t.Fatalf("Charlie group name after unblock rename = %q, want Unblocked Rename", got)
	}
}

func TestE2E_GroupStructuredSystemNotices(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.notice.test")
	bob := mesh.addNode(t, "bob.notice.test")
	charlie := mesh.addNode(t, "charlie.notice.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceConvID := e2eeCreateGroup(t, alice, "Notice Lab", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	bobConvID := e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Notice Lab")
	charlieConvID := e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "Notice Lab")

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	aliceMembers := waitForGroupMembers(t, alice, aliceConvID, 3, allVerified)
	waitForGroupMembers(t, bob, bobConvID, 3, allVerified)
	waitForGroupMembers(t, charlie, charlieConvID, 3, allVerified)

	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()
	charliePeerOnAlice := findMemberByBaseURL(t, aliceMembers, charlie.baseURL).GetPeerId()

	// Rename
	e2eeRenameGroup(t, alice, aliceConvID, "Notice Lab v2")
	// Promote Bob
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	bobIsAdmin := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, bobIsAdmin)
	waitForGroupMembers(t, bob, bobConvID, 3, bobIsAdmin)
	// Demote Bob
	if _, err := alice.clientCli.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice DemoteGroupAdmin(Bob): %v", err)
	}
	bobIsMember := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "member"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, bobIsMember)
	waitForGroupMembers(t, bob, bobConvID, 3, bobIsMember)
	// Remove Charlie
	if _, err := alice.clientCli.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         charliePeerOnAlice,
	}); err != nil {
		t.Fatalf("Alice RemoveGroupMember(Charlie): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitForGroupMembers(t, bob, bobConvID, 2, nil)
	// Bob leaves
	if _, err := bob.clientCli.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId: bobConvID,
	}); err != nil {
		t.Fatalf("Bob LeaveGroup: %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 1, nil)

	// Verify all 6 structured SystemEvent types appear on Alice.
	wantTypes := []string{
		group.EventMemberJoined,
		group.EventGroupRenamed,
		group.EventMemberPromoted,
		group.EventAdminDemoted,
		group.EventMemberRemoved,
		group.EventMemberLeft,
	}
	waitUntil(t, "Alice has all structured SystemEvent notices", func() bool {
		msgsResp, listErr := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: aliceConvID,
			Limit:          50,
		})
		if listErr != nil {
			return false
		}
		seen := make(map[string]*wicketv1.SystemEvent)
		for _, m := range msgsResp.GetMessages() {
			if se := m.GetSystemEvent(); se != nil {
				seen[se.GetType()] = se
			}
		}
		for _, wt := range wantTypes {
			if _, ok := seen[wt]; !ok {
				return false
			}
		}
		if got := e2eeDecryptGroupName(t, alice, aliceConvID, seen[group.EventGroupRenamed].GetEncryptedNewName()); got != "Notice Lab v2" {
			return false
		}
		return seen[group.EventMemberPromoted].GetActorIsSelf() &&
			seen[group.EventAdminDemoted].GetActorIsSelf() &&
			seen[group.EventMemberRemoved].GetActorIsSelf() &&
			seen[group.EventMemberLeft].GetActorPeerId() == bobPeerOnAlice
	})
}
