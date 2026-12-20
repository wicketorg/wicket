//go:build e2e

package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/messaging"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
)

func linkContacts(
	t *testing.T,
	inviter, invitee *e2eNode,
	inviterEvents, inviteeEvents *eventCollector,
) string {
	t.Helper()

	invResp, err := inviter.clientCli.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "Link " + invitee.host,
	}))
	if err != nil {
		t.Fatalf("%s CreateInvite for %s: %v", inviter.host, invitee.host, err)
	}

	if _, err = invitee.clientCli.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: invResp.Msg.GetInviteUrl(),
	})); err != nil {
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
		resp, err := node.clientCli.ListGroupMembers(t.Context(), connect.NewRequest(&wicketv1.ListGroupMembersRequest{
			ConversationId: convID,
		}))
		if err != nil {
			return false
		}
		members := resp.Msg.GetMembers()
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

func acceptPendingGroupInvite(
	t *testing.T,
	invitee *e2eNode,
	inviteeEvents *eventCollector,
	groupName string,
) string {
	t.Helper()

	ev := inviteeEvents.waitFor(t, fmt.Sprintf("%s GroupInviteReceived %s", invitee.host, groupName), func(ev *wicketv1.SubscribeEventsResponse) bool {
		gi := ev.GetGroupInviteReceived()
		return gi != nil && gi.GetInvite().GetGroupName() == groupName
	})
	inviteID := ev.GetGroupInviteReceived().GetInvite().GetInviteId()

	listResp, err := invitee.clientCli.ListGroupInvites(t.Context(), connect.NewRequest(&wicketv1.ListGroupInvitesRequest{}))
	if err != nil {
		t.Fatalf("%s ListGroupInvites: %v", invitee.host, err)
	}
	found := false
	for _, inv := range listResp.Msg.GetInvites() {
		if inv.GetInviteId() == inviteID && inv.GetStatus() == "pending" && inv.GetDirection() == "incoming" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("%s ListGroupInvites missing pending incoming invite %s: %+v", invitee.host, inviteID, listResp.Msg.GetInvites())
	}

	resp, err := invitee.clientCli.RespondGroupInvite(t.Context(), connect.NewRequest(&wicketv1.RespondGroupInviteRequest{
		InviteId: inviteID,
		Accept:   true,
	}))
	if err != nil {
		t.Fatalf("%s RespondGroupInvite(accept=true): %v", invitee.host, err)
	}
	convID := resp.Msg.GetConversation().GetId()
	if convID == "" {
		t.Fatalf("%s RespondGroupInvite returned empty conversation ID", invitee.host)
	}
	return convID
}

func getConversation(t *testing.T, node *e2eNode, convID string) *wicketv1.Conversation {
	t.Helper()

	resp, err := node.clientCli.ListConversations(t.Context(), connect.NewRequest(&wicketv1.ListConversationsRequest{}))
	if err != nil {
		t.Fatalf("%s ListConversations: %v", node.host, err)
	}
	for _, conv := range resp.Msg.GetConversations() {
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
	createResp, err := alice.clientCli.CreateGroup(t.Context(), connect.NewRequest(&wicketv1.CreateGroupRequest{
		Name:       "Field Crew",
		ContactIds: []string{bobOnAlice, charlieOnAlice},
	}))
	if err != nil {
		t.Fatalf("Alice CreateGroup: %v", err)
	}
	aliceConvID := createResp.Msg.GetConversation().GetId()
	if createResp.Msg.GetConversation().GetOwnRole() != "admin" {
		t.Fatalf("Alice own_role = %q, want admin", createResp.Msg.GetConversation().GetOwnRole())
	}

	bobConvID := acceptPendingGroupInvite(t, bob, bobEvents, "Field Crew")
	charlieConvID := acceptPendingGroupInvite(t, charlie, charlieEvents, "Field Crew")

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
		sendResp, sendErr := sender.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
			ConversationId: senderConvID,
			Body:           body,
		}))
		if sendErr != nil {
			t.Fatalf("%s SendMessage(%q): %v", sender.host, body, sendErr)
		}
		msgID := sendResp.Msg.GetMessage().GetId()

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
			ev := receiverEvents[i].waitFor(t, fmt.Sprintf("%s receives %q", recv.host, body), func(ev *wicketv1.SubscribeEventsResponse) bool {
				mc := ev.GetMessageCreated()
				return mc != nil && mc.GetMessage().GetBody() == body
			})
			msg := ev.GetMessageCreated().GetMessage()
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
	if _, err = alice.clientCli.RenameGroup(t.Context(), connect.NewRequest(&wicketv1.RenameGroupRequest{
		ConversationId: aliceConvID,
		Name:           "Field Ops",
	})); err != nil {
		t.Fatalf("Alice RenameGroup: %v", err)
	}
	for _, pair := range []struct {
		node   *e2eNode
		convID string
	}{
		{alice, aliceConvID},
		{bob, bobConvID},
		{charlie, charlieConvID},
	} {
		waitUntil(t, fmt.Sprintf("%s sees renamed group Field Ops", pair.node.host), func() bool {
			return getConversation(t, pair.node, pair.convID).GetName() == "Field Ops"
		})
		msgsResp, listErr := pair.node.clientCli.ListMessages(t.Context(), connect.NewRequest(&wicketv1.ListMessagesRequest{
			ConversationId: pair.convID,
			Limit:          10,
		}))
		if listErr != nil {
			t.Fatalf("%s ListMessages after rename: %v", pair.node.host, listErr)
		}
		hasSystemRename := false
		for _, m := range msgsResp.Msg.GetMessages() {
			if m.GetIsSystem() && strings.Contains(m.GetBody(), "Field Ops") {
				hasSystemRename = true
				break
			}
		}
		if !hasSystemRename {
			t.Fatalf("%s missing system event message after rename", pair.node.host)
		}
	}

	// Promote Bob to admin.
	bobPeerOnAlice := findMemberByBaseURL(t, aliceMembers, bob.baseURL).GetPeerId()
	if _, err = alice.clientCli.PromoteGroupMember(t.Context(), connect.NewRequest(&wicketv1.PromoteGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	})); err != nil {
		t.Fatalf("Alice PromoteGroupMember(Bob): %v", err)
	}
	bobIsAdmin := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	}
	waitForGroupMembers(t, alice, aliceConvID, 3, bobIsAdmin)
	bobMembers = waitForGroupMembers(t, bob, bobConvID, 3, bobIsAdmin)
	waitForGroupMembers(t, charlie, charlieConvID, 3, bobIsAdmin)

	// Admin non-removal invariant: Bob cannot remove Alice, Alice cannot remove Bob.
	alicePeerOnBob := findMemberByBaseURL(t, bobMembers, alice.baseURL).GetPeerId()
	if _, err = bob.clientCli.RemoveGroupMember(t.Context(), connect.NewRequest(&wicketv1.RemoveGroupMemberRequest{
		ConversationId: bobConvID,
		PeerId:         alicePeerOnBob,
	})); err == nil {
		t.Fatalf("expected Bob RemoveGroupMember(Alice admin) to fail")
	}
	if _, err = alice.clientCli.RemoveGroupMember(t.Context(), connect.NewRequest(&wicketv1.RemoveGroupMemberRequest{
		ConversationId: aliceConvID,
		PeerId:         bobPeerOnAlice,
	})); err == nil {
		t.Fatalf("expected Alice RemoveGroupMember(Bob admin) to fail")
	}

	// Bob (admin) removes Charlie (non-admin).
	charliePeerOnBob := findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetPeerId()
	if _, err = bob.clientCli.RemoveGroupMember(t.Context(), connect.NewRequest(&wicketv1.RemoveGroupMemberRequest{
		ConversationId: bobConvID,
		PeerId:         charliePeerOnBob,
	})); err != nil {
		t.Fatalf("Bob RemoveGroupMember(Charlie): %v", err)
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, nil)
	waitForGroupMembers(t, bob, bobConvID, 2, nil)
	waitUntil(t, "Charlie conversation marked read-only", func() bool {
		return getConversation(t, charlie, charlieConvID).GetLeftAtUnixMs() > 0
	})
	if _, err = charlie.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: charlieConvID,
		Body:           "Should be rejected",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("removed Charlie SendMessage code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Bob steps down from admin while Alice is still admin.
	if _, err = bob.clientCli.StepDownGroupAdmin(t.Context(), connect.NewRequest(&wicketv1.StepDownGroupAdminRequest{
		ConversationId: bobConvID,
	})); err != nil {
		t.Fatalf("Bob StepDownGroupAdmin: %v", err)
	}
	bobIsMember := func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "member"
	}
	waitForGroupMembers(t, alice, aliceConvID, 2, bobIsMember)
	waitForGroupMembers(t, bob, bobConvID, 2, bobIsMember)

	// Alice cannot step down as sole admin.
	if _, err = alice.clientCli.StepDownGroupAdmin(t.Context(), connect.NewRequest(&wicketv1.StepDownGroupAdminRequest{
		ConversationId: aliceConvID,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("sole admin Alice StepDownGroupAdmin code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Alice cannot leave without a successor while Bob remains.
	if _, err = alice.clientCli.LeaveGroup(t.Context(), connect.NewRequest(&wicketv1.LeaveGroupRequest{
		ConversationId: aliceConvID,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("sole admin Alice LeaveGroup without successor code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	// Last-admin leave with successor handoff promotes Bob to admin.
	if _, err = alice.clientCli.LeaveGroup(t.Context(), connect.NewRequest(&wicketv1.LeaveGroupRequest{
		ConversationId:  aliceConvID,
		SuccessorPeerId: bobPeerOnAlice,
	})); err != nil {
		t.Fatalf("Alice LeaveGroup with successor Bob: %v", err)
	}
	waitUntil(t, "Alice conversation marked read-only after leave", func() bool {
		return getConversation(t, alice, aliceConvID).GetLeftAtUnixMs() > 0
	})
	waitForGroupMembers(t, bob, bobConvID, 1, func(members []*wicketv1.GroupMember) bool {
		return members[0].GetIsSelf() && members[0].GetRole() == "admin"
	})

	// Bob can now perform admin actions.
	if _, err = bob.clientCli.RenameGroup(t.Context(), connect.NewRequest(&wicketv1.RenameGroupRequest{
		ConversationId: bobConvID,
		Name:           "Bob Ops",
	})); err != nil {
		t.Fatalf("new admin Bob RenameGroup: %v", err)
	}
	if got := getConversation(t, bob, bobConvID).GetName(); got != "Bob Ops" {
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

	createResp, err := alice.clientCli.CreateGroup(t.Context(), connect.NewRequest(&wicketv1.CreateGroupRequest{
		Name:       "Offline Test",
		ContactIds: []string{bobOnAlice, charlieOnAlice},
	}))
	if err != nil {
		t.Fatalf("Alice CreateGroup: %v", err)
	}
	aliceConvID := createResp.Msg.GetConversation().GetId()
	bobConvID := acceptPendingGroupInvite(t, bob, bobEvents, "Offline Test")
	charlieConvID := acceptPendingGroupInvite(t, charlie, charlieEvents, "Offline Test")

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

	// Phase A: Charlie offline until Alice's short retry window exhausts -> explicit RetryMessage.
	mesh.SetOffline(charlie.host, true)

	failSend, err := alice.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: aliceConvID,
		Body:           "Retry Charlie later",
	}))
	if err != nil {
		t.Fatalf("Alice SendMessage while Charlie offline: %v", err)
	}
	failMsgID := failSend.Msg.GetMessage().GetId()

	bobEvents.waitFor(t, "Bob receives message while Charlie offline", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Retry Charlie later"
	})

	aliceEvents.waitFor(t, "Alice sees partial failure after retry window", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == failMsgID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED &&
			dc.GetDeliveredCount() == 1 &&
			dc.GetPendingCount() == 0 &&
			dc.GetFailedCount() == 1
	})

	delivResp, err := alice.clientCli.GetMessageDeliveries(t.Context(), connect.NewRequest(&wicketv1.GetMessageDeliveriesRequest{
		MessageId: failMsgID,
	}))
	if err != nil {
		t.Fatalf("Alice GetMessageDeliveries: %v", err)
	}
	if len(delivResp.Msg.GetDeliveries()) != 2 {
		t.Fatalf("expected 2 delivery records, got %d", len(delivResp.Msg.GetDeliveries()))
	}
	for _, d := range delivResp.Msg.GetDeliveries() {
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

	if _, err = alice.clientCli.RetryMessage(t.Context(), connect.NewRequest(&wicketv1.RetryMessageRequest{
		MessageId: failMsgID,
	})); err != nil {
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
	charlieEvents.waitFor(t, "Charlie receives retried message", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Retry Charlie later"
	})

	// Phase B: Bob (default 24h retry window) sends while Charlie is offline -> automatic recovery.
	mesh.SetOffline(charlie.host, true)

	autoSend, err := bob.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: bobConvID,
		Body:           "Auto recover Charlie",
	}))
	if err != nil {
		t.Fatalf("Bob SendMessage while Charlie offline: %v", err)
	}
	autoMsgID := autoSend.Msg.GetMessage().GetId()

	aliceEvents.waitFor(t, "Alice receives Bob message while Charlie offline", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Auto recover Charlie"
	})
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
	bobMsgs, err := bob.clientCli.ListMessages(t.Context(), connect.NewRequest(&wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		Limit:          1,
	}))
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if bobMsgs.Msg.GetMessages()[0].GetId() != autoMsgID ||
		bobMsgs.Msg.GetMessages()[0].GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING ||
		bobMsgs.Msg.GetMessages()[0].GetDeliveredCount() != 1 ||
		bobMsgs.Msg.GetMessages()[0].GetPendingCount() != 1 {
		t.Fatalf("expected PENDING (1 delivered, 1 pending), got %+v", bobMsgs.Msg.GetMessages()[0])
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
	charlieEvents.waitFor(t, "Charlie receives auto-recovered message", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Auto recover Charlie"
	})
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

	createResp, err := alice.clientCli.CreateGroup(t.Context(), connect.NewRequest(&wicketv1.CreateGroupRequest{
		Name:       "Request Hub",
		ContactIds: []string{bobOnAlice, charlieOnAlice, daveOnAlice},
	}))
	if err != nil {
		t.Fatalf("Alice CreateGroup: %v", err)
	}
	aliceConvID := createResp.Msg.GetConversation().GetId()
	bobConvID := acceptPendingGroupInvite(t, bob, bobEvents, "Request Hub")
	charlieConvID := acceptPendingGroupInvite(t, charlie, charlieEvents, "Request Hub")
	daveConvID := acceptPendingGroupInvite(t, dave, daveEvents, "Request Hub")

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
	bobKey, err := bob.app.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatalf("load Bob active key: %v", err)
	}
	coder := peercrypto.NewEnvelopeCoder()
	dmPayload, err := proto.Marshal(&wicketv1.DeliverMessageRequest{
		MessageId:    "unsolicited-dm-1",
		ContentType:  "text/plain",
		Body:         "Hello unsolicited",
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
	if _, err = peerCli.DeliverMessage(t.Context(), connect.NewRequest(env)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("unsolicited DeliverMessage from group-only peer code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Accept flow: Bob sends DM request to Charlie.
	charliePeerOnBob := findMemberByBaseURL(t, bobMembers, charlie.baseURL).GetPeerId()
	if _, err = bob.clientCli.SendDMRequest(t.Context(), connect.NewRequest(&wicketv1.SendDMRequestRequest{
		PeerId:        charliePeerOnBob,
		SharedGroupId: bobConvID,
	})); err != nil {
		t.Fatalf("Bob SendDMRequest(Charlie): %v", err)
	}

	dmEv := charlieEvents.waitFor(t, "Charlie receives DM request from Bob", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dr := ev.GetDmRequestReceived()
		return dr != nil && dr.GetRequest().GetPeerBaseUrl() == bob.baseURL
	})
	bobDMReqID := dmEv.GetDmRequestReceived().GetRequest().GetRequestId()
	if !slices.Contains(dmEv.GetDmRequestReceived().GetRequest().GetSharedGroupNames(), "Request Hub") {
		t.Fatalf("Charlie DM request shared_group_names = %v, want Request Hub", dmEv.GetDmRequestReceived().GetRequest().GetSharedGroupNames())
	}

	listDMResp, err := charlie.clientCli.ListDMRequests(t.Context(), connect.NewRequest(&wicketv1.ListDMRequestsRequest{}))
	if err != nil {
		t.Fatalf("Charlie ListDMRequests: %v", err)
	}
	if len(listDMResp.Msg.GetRequests()) != 1 || listDMResp.Msg.GetRequests()[0].GetRequestId() != bobDMReqID {
		t.Fatalf("unexpected Charlie ListDMRequests: %+v", listDMResp.Msg.GetRequests())
	}

	acceptResp, err := charlie.clientCli.RespondDMRequest(t.Context(), connect.NewRequest(&wicketv1.RespondDMRequestRequest{
		RequestId: bobDMReqID,
		Accept:    true,
	}))
	if err != nil {
		t.Fatalf("Charlie RespondDMRequest(accept=true): %v", err)
	}
	charlieDMConvID := acceptResp.Msg.GetConversationId()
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

	if _, err = bob.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: bobDMConvID,
		Body:           "Private hi to Charlie",
	})); err != nil {
		t.Fatalf("Bob SendMessage DM to Charlie: %v", err)
	}
	charlieEvents.waitFor(t, "Charlie receives DM from Bob", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetConversationId() == charlieDMConvID && mc.GetMessage().GetBody() == "Private hi to Charlie"
	})

	if _, err = charlie.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: charlieDMConvID,
		Body:           "Private hi back to Bob",
	})); err != nil {
		t.Fatalf("Charlie SendMessage DM to Bob: %v", err)
	}
	bobEvents.waitFor(t, "Bob receives DM from Charlie", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetConversationId() == bobDMConvID && mc.GetMessage().GetBody() == "Private hi back to Bob"
	})

	// Silent decline flow: Dave sends DM request to Charlie, Charlie declines silently.
	charliePeerOnDave := findMemberByBaseURL(t, daveMembers, charlie.baseURL).GetPeerId()
	if _, err = dave.clientCli.SendDMRequest(t.Context(), connect.NewRequest(&wicketv1.SendDMRequestRequest{
		PeerId:        charliePeerOnDave,
		SharedGroupId: daveConvID,
	})); err != nil {
		t.Fatalf("Dave SendDMRequest(Charlie): %v", err)
	}

	daveDMEv := charlieEvents.waitFor(t, "Charlie receives DM request from Dave", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dr := ev.GetDmRequestReceived()
		return dr != nil && dr.GetRequest().GetPeerBaseUrl() == dave.baseURL
	})
	daveDMReqID := daveDMEv.GetDmRequestReceived().GetRequest().GetRequestId()

	// Ensure no outbound peer call reaches Dave when Charlie declines.
	mesh.SetOffline(dave.host, true)
	if _, err = charlie.clientCli.RespondDMRequest(t.Context(), connect.NewRequest(&wicketv1.RespondDMRequestRequest{
		RequestId: daveDMReqID,
		Accept:    false,
	})); err != nil {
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
	daveReqs, err := dave.clientCli.ListDMRequests(t.Context(), connect.NewRequest(&wicketv1.ListDMRequestsRequest{}))
	if err != nil {
		t.Fatalf("Dave ListDMRequests: %v", err)
	}
	if len(daveReqs.Msg.GetRequests()) != 1 || daveReqs.Msg.GetRequests()[0].GetStatus() != "pending" {
		t.Fatalf("expected Dave outgoing DM request to stay pending, got %+v", daveReqs.Msg.GetRequests())
	}

	// Repeat request from Dave (fresh signed RequestDirectMessage RPC with a new request_id)
	// is accepted silently on the wire and ignored locally by Charlie.
	daveKey, err := dave.app.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatalf("load Dave active key: %v", err)
	}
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
	if _, err = peerCli.RequestDirectMessage(t.Context(), connect.NewRequest(repeatEnv)); err != nil {
		t.Fatalf("repeat RequestDirectMessage from Dave failed: %v", err)
	}

	charlieReqs, err := charlie.clientCli.ListDMRequests(t.Context(), connect.NewRequest(&wicketv1.ListDMRequestsRequest{}))
	if err != nil {
		t.Fatalf("Charlie ListDMRequests after repeat: %v", err)
	}
	daveReqCount := 0
	for _, r := range charlieReqs.Msg.GetRequests() {
		if r.GetPeerBaseUrl() == dave.baseURL {
			daveReqCount++
			if r.GetStatus() != "declined" {
				t.Fatalf("expected Charlie request from Dave to remain declined, got %+v", r)
			}
		}
	}
	if daveReqCount != 1 {
		t.Fatalf("expected 1 declined request from Dave on Charlie, got %d (%+v)", daveReqCount, charlieReqs.Msg.GetRequests())
	}

	charlieMembers := waitForGroupMembers(t, charlie, charlieConvID, 4, nil)
	if findMemberByBaseURL(t, charlieMembers, dave.baseURL).GetIsContact() {
		t.Fatalf("expected Charlie and Dave to remain is_contact=false after decline")
	}
}
