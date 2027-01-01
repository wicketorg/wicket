package group_test

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestStructuredSystemEventsAcrossEndpoints(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice-s4.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob-s4.example.com", "Bob")
	bobOnAlice := linkContacts(t, alice, bob)

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Alpha"),
		ContactIds:    []string{bobOnAlice},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: bobOnAlice, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	var bobInviteID string
	waitFor(t, func() bool {
		resp, listErr := bob.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
		if listErr != nil || len(resp.GetInvites()) == 0 {
			return false
		}
		bobInviteID = resp.GetInvites()[0].GetInviteId()
		return resp.GetInvites()[0].GetStatus() == group.InviteStatusPending
	}, "Bob receives invite")

	if _, err = bob.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: bobInviteID,
		Accept:   true,
	}); err != nil {
		t.Fatalf("Bob RespondGroupInvite: %v", err)
	}

	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 2
	}, "Alice sees Bob joined")

	if _, err = alice.groupSvc.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobOnAlice,
	}); err != nil {
		t.Fatalf("PromoteGroupMember: %v", err)
	}
	waitFor(t, func() bool {
		resp, memErr := bob.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		if memErr != nil {
			return false
		}
		for _, m := range resp.GetMembers() {
			if m.GetIsSelf() && m.GetRole() == group.RoleAdmin {
				return true
			}
		}
		return false
	}, "Bob applies MEMBER_PROMOTED before demote")
	if _, err = alice.groupSvc.DemoteGroupAdmin(t.Context(), &wicketv1.DemoteGroupAdminRequest{
		ConversationId: groupID,
		PeerId:         bobOnAlice,
	}); err != nil {
		t.Fatalf("DemoteGroupAdmin: %v", err)
	}
	if _, err = alice.groupSvc.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  testEncName("Beta"),
	}); err != nil {
		t.Fatalf("RenameGroup: %v", err)
	}

	waitFor(t, func() bool {
		resp, listErr := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: groupID,
		})
		if listErr != nil {
			return false
		}
		var sawDemote, sawRename bool
		for _, m := range resp.GetMessages() {
			ev := m.GetSystemEvent()
			if ev == nil {
				continue
			}
			if ev.GetType() == group.EventAdminDemoted {
				sawDemote = true
			}
			if ev.GetType() == group.EventGroupRenamed && bytes.Equal(ev.GetEncryptedNewName(), testEncName("Beta")) {
				sawRename = true
			}
		}
		return sawDemote && sawRename
	}, "Bob receives structured ADMIN_DEMOTED and GROUP_RENAMED")

	// Alice ListMessages has structured SystemEvent for join, promote, demote, rename.
	aliceMsgs, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages: %v", err)
	}
	gotTypes := make(map[string]*wicketv1.SystemEvent)
	for _, m := range aliceMsgs.GetMessages() {
		if m.GetIsSystem() && m.GetSystemEvent() != nil {
			gotTypes[m.GetSystemEvent().GetType()] = m.GetSystemEvent()
		}
	}
	for _, wantType := range []string{group.EventMemberJoined, group.EventMemberPromoted, group.EventAdminDemoted, group.EventGroupRenamed} {
		if gotTypes[wantType] == nil {
			t.Fatalf("Alice missing structured SystemEvent %q (got %+v)", wantType, gotTypes)
		}
	}
	if !gotTypes[group.EventMemberPromoted].GetActorIsSelf() || gotTypes[group.EventMemberPromoted].GetTargetPeerId() != bobOnAlice {
		t.Fatalf("unexpected promote SystemEvent: %+v", gotTypes[group.EventMemberPromoted])
	}
	if !gotTypes[group.EventGroupRenamed].GetActorIsSelf() || !bytes.Equal(gotTypes[group.EventGroupRenamed].GetEncryptedNewName(), testEncName("Beta")) {
		t.Fatalf("unexpected rename SystemEvent: %+v", gotTypes[group.EventGroupRenamed])
	}

	// Alice ListConversations populates LastMessage.SystemEvent.
	convsResp, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("Alice ListConversations: %v", err)
	}
	var lastMsg *wicketv1.Message
	for _, c := range convsResp.GetConversations() {
		if c.GetId() == groupID {
			lastMsg = c.GetLastMessage()
		}
	}
	if lastMsg == nil || lastMsg.GetSystemEvent() == nil || lastMsg.GetSystemEvent().GetType() != group.EventGroupRenamed || !bytes.Equal(lastMsg.GetSystemEvent().GetEncryptedNewName(), testEncName("Beta")) {
		t.Fatalf("ListConversations LastMessage missing SystemEvent: %+v", lastMsg)
	}

	// SubscribeEvents store carries MessageCreated with SystemEvent.
	evRows, err := alice.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{ID: 0, Limit: 200})
	if err != nil {
		t.Fatalf("ListEventsAfter: %v", err)
	}
	var sawRenameEv bool
	for _, r := range evRows {
		ev, decErr := events.DecodeRow(alice.store, r)
		if decErr != nil {
			t.Fatalf("events.Decode: %v", decErr)
		}
		if mc := ev.GetMessageCreated(); mc != nil &&
			mc.GetMessage().GetSystemEvent() != nil &&
			mc.GetMessage().GetSystemEvent().GetType() == group.EventGroupRenamed &&
			bytes.Equal(mc.GetMessage().GetSystemEvent().GetEncryptedNewName(), testEncName("Beta")) {
			sawRenameEv = true
		}
	}
	if !sawRenameEv {
		t.Fatal("Alice missing MessageCreated event with structured GROUP_RENAMED SystemEvent")
	}

	// Bob's remote events carry TargetIsSelf for promote/demote.
	bobMsgs, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	bobEvents := make(map[string]*wicketv1.SystemEvent)
	for _, m := range bobMsgs.GetMessages() {
		if m.GetIsSystem() && m.GetSystemEvent() != nil {
			bobEvents[m.GetSystemEvent().GetType()] = m.GetSystemEvent()
		}
	}
	if bobEvents[group.EventMemberPromoted] == nil || !bobEvents[group.EventMemberPromoted].GetTargetIsSelf() {
		t.Fatalf("Bob promote SystemEvent = %+v, want TargetIsSelf=true", bobEvents[group.EventMemberPromoted])
	}
	if bobEvents[group.EventAdminDemoted] == nil || !bobEvents[group.EventAdminDemoted].GetTargetIsSelf() {
		t.Fatalf("Bob demote SystemEvent = %+v, want TargetIsSelf=true", bobEvents[group.EventAdminDemoted])
	}
}

func TestLeaveAndRemovePruneOutboxesAndDeliverDepartureNotices(t *testing.T) {
	t.Parallel()

	router := newMeshRouter()
	alice := newTestNode(t, router, "https://alice-prune.example.com", "Alice")
	bob := newTestNode(t, router, "https://bob-prune.example.com", "Bob")
	carol := newTestNode(t, router, "https://carol-prune.example.com", "Carol")

	bobPubID := linkContacts(t, alice, bob)
	carolPubID := linkContacts(t, alice, carol)

	bobOnAlice, err := alice.store.Reader().GetPeerByPublicID(t.Context(), bobPubID)
	if err != nil {
		t.Fatalf("GetPeerByPublicID(bob): %v", err)
	}
	carolOnAlice, err := alice.store.Reader().GetPeerByPublicID(t.Context(), carolPubID)
	if err != nil {
		t.Fatalf("GetPeerByPublicID(carol): %v", err)
	}

	createResp, err := alice.groupSvc.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		EncryptedName: testEncName("Prune Team"),
		ContactIds:    []string{bobPubID, carolPubID},
		EncryptedMetadataKeys: []*wicketv1.InviteeMetadataKey{
			{ContactId: bobPubID, EncryptedMetadataKey: testMetaKey()},
			{ContactId: carolPubID, EncryptedMetadataKey: testMetaKey()},
		},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groupID := createResp.GetConversation().GetId()

	acceptInvite := func(node *testNode) {
		t.Helper()
		var invID string
		waitFor(t, func() bool {
			resp, listErr := node.groupSvc.ListGroupInvites(t.Context(), &wicketv1.ListGroupInvitesRequest{})
			if listErr != nil || len(resp.GetInvites()) == 0 {
				return false
			}
			invID = resp.GetInvites()[0].GetInviteId()
			return resp.GetInvites()[0].GetStatus() == group.InviteStatusPending
		}, node.displayName+" receives invite")
		if _, respErr := node.groupSvc.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
			InviteId: invID,
			Accept:   true,
		}); respErr != nil {
			t.Fatalf("%s RespondGroupInvite: %v", node.displayName, respErr)
		}
	}
	acceptInvite(bob)
	acceptInvite(carol)

	waitFor(t, func() bool {
		resp, memErr := alice.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 3
	}, "Alice sees 3 members")

	nowMs := time.Now().UnixMilli()

	// Send a group message (creates pending outbox + message_deliveries for Bob and Carol).
	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupMsgPayload("pending before removal"),
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	msgID := sendResp.GetMessage().GetId()
	msgRow, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID: %v", err)
	}

	// Mark Carol's delivery as sent so removing Bob settles the message to 'sent'.
	if _, err = alice.store.Writer().UpdateMessageDeliveryStatus(t.Context(), sqlcgen.UpdateMessageDeliveryStatusParams{
		Status:       "sent",
		ErrorMessage: "",
		UpdatedAt:    nowMs,
		MessageID:    msgRow.ID,
		PeerID:       carolOnAlice.ID,
	}); err != nil {
		t.Fatalf("mark carol sent: %v", err)
	}

	// Queue a stale GROUP_RENAMED control_outbox task far enough in the future so the
	// running control outbox worker does not dial it before RemoveGroupMember/LeaveGroup.
	staleRenamePayload, err := proto.Marshal(&wicketv1.DeliverGroupEventRequest{
		EventId:       "stale-rename-ev",
		GroupId:       groupID,
		EventType:     group.EventGroupRenamed,
		EncryptedName: testEncName("Stale Name"),
	})
	if err != nil {
		t.Fatalf("marshal stale rename: %v", err)
	}
	futureMs := nowMs + 60_000
	if _, err = controloutbox.EnqueueTx(t.Context(), alice.store, alice.store.Writer(), controloutbox.RPCTypeDeliverGroupEvent, bobOnAlice.ID, "stale-rename-ev", staleRenamePayload, futureMs, time.Hour); err != nil {
		t.Fatalf("enqueue stale rename for bob: %v", err)
	}
	if _, err = controloutbox.EnqueueTx(t.Context(), alice.store, alice.store.Writer(), controloutbox.RPCTypeDeliverGroupEvent, carolOnAlice.ID, "stale-rename-ev", staleRenamePayload, futureMs, time.Hour); err != nil {
		t.Fatalf("enqueue stale rename for carol: %v", err)
	}

	// Remove Bob -> prunes Bob's pending outbox row, settles msg to 'sent', prunes Bob's stale rename,
	// and delivers MEMBER_REMOVED to Bob.
	if _, err = alice.groupSvc.RemoveGroupMember(t.Context(), &wicketv1.RemoveGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobPubID,
	}); err != nil {
		t.Fatalf("RemoveGroupMember(bob): %v", err)
	}

	dueOutbox, err := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
		NextAttemptAt: nowMs + 5000,
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("ListDueOutbox: %v", err)
	}
	for _, r := range dueOutbox {
		if r.PeerID == bobOnAlice.ID {
			t.Fatalf("expected Bob's pending outbox row to be pruned on removal")
		}
	}

	settledMsg, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil || settledMsg.Status != "sent" {
		t.Fatalf("message status after removing pending Bob = %q (err=%v), want sent", settledMsg.Status, err)
	}

	bobCtrlRows, err := alice.store.Reader().ListControlOutboxByPeerID(t.Context(), bobOnAlice.ID)
	if err != nil {
		t.Fatalf("ListControlOutboxByPeerID(bob): %v", err)
	}
	for _, r := range bobCtrlRows {
		if r.DedupeKey == "stale-rename-ev" {
			t.Fatalf("stale GROUP_RENAMED control_outbox row was not pruned for removed Bob")
		}
	}

	// Bob MUST still receive MEMBER_REMOVED.
	waitFor(t, func() bool {
		c, lookupErr := bob.store.Reader().GetConversationByPublicID(t.Context(), groupID)
		return lookupErr == nil && c.LeftAt.Valid
	}, "Bob received MEMBER_REMOVED after being removed")

	// Alice sends another message (pending for Carol) and leaves with Carol as successor.
	leaveMsgResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupMsgPayload("pending before leave"),
	})
	if err != nil {
		t.Fatalf("SendMessage(before leave): %v", err)
	}
	leaveMsgID := leaveMsgResp.GetMessage().GetId()

	if _, err = alice.groupSvc.LeaveGroup(t.Context(), &wicketv1.LeaveGroupRequest{
		ConversationId:  groupID,
		SuccessorPeerId: carolPubID,
	}); err != nil {
		t.Fatalf("LeaveGroup: %v", err)
	}

	leftMsg, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), leaveMsgID)
	if err != nil || leftMsg.Status != "failed" {
		t.Fatalf("pending message after local leave = %q (err=%v), want failed", leftMsg.Status, err)
	}

	leaveMsgRow, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), leaveMsgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID(leaveMsg): %v", err)
	}
	dueAfterLeave, err := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
		NextAttemptAt: nowMs + 10_000,
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("ListDueOutbox after leave: %v", err)
	}
	for _, r := range dueAfterLeave {
		if r.MessageID == leaveMsgRow.ID {
			t.Fatalf("expected pending outbox rows for left group to be pruned, got %+v", dueAfterLeave)
		}
	}

	carolCtrlRows, err := alice.store.Reader().ListControlOutboxByPeerID(t.Context(), carolOnAlice.ID)
	if err != nil {
		t.Fatalf("ListControlOutboxByPeerID(carol): %v", err)
	}
	for _, r := range carolCtrlRows {
		if r.DedupeKey == "stale-rename-ev" {
			t.Fatalf("stale GROUP_RENAMED control_outbox row was not pruned on local leave")
		}
	}

	// Carol MUST still receive MEMBER_LEFT.
	waitFor(t, func() bool {
		resp, memErr := carol.groupSvc.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		return memErr == nil && len(resp.GetMembers()) == 1
	}, "Carol received MEMBER_LEFT after Alice left")
}
