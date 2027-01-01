package messaging_test

import (
	"context"
	"database/sql"
	"testing"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
)

func TestDMMessageStatusVersionLifecycle(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 24101, clock, netw)
	bob := newTestNode(t, "Bob", 24102, clock, netw)
	aliceBobConv, _ := linkNodes(t, alice, bob)

	// Force permanent failure on the first delivery attempt.
	bob.peerMux.SetDeliverHook(func(
		_ context.Context,
		_ *wicketv1.SignedEnvelope,
		_ func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, "blocked")
	})

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testDMPayload("status version dm"),
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	msg := sendResp.GetMessage()
	if msg.GetStatusVersion() != 1 {
		t.Fatalf("SendMessage status_version = %d, want 1", msg.GetStatusVersion())
	}
	msgID := msg.GetId()

	// Drain outbox -> fails permanently -> status_version becomes 2.
	alice.worker.DrainDue(t.Context())

	// Allow delivery to succeed on retry.
	bob.peerMux.SetDeliverHook(nil)

	retryResp, err := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msgID,
	})
	if err != nil {
		t.Fatalf("RetryMessage: %v", err)
	}
	if retryResp.GetMessage().GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
		t.Fatalf("RetryMessage status = %v, want PENDING", retryResp.GetMessage().GetStatus())
	}
	if retryResp.GetMessage().GetStatusVersion() != 3 {
		t.Fatalf("RetryMessage status_version = %d, want 3", retryResp.GetMessage().GetStatusVersion())
	}

	// Drain outbox -> succeeds -> status_version becomes 4.
	alice.worker.DrainDue(t.Context())

	// Verify ListMessages and ListConversations report status_version == 4.
	listResp, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: aliceBobConv,
	})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(listResp.GetMessages()) != 1 || listResp.GetMessages()[0].GetStatusVersion() != 4 {
		t.Fatalf("ListMessages status_version = %v, want 4", listResp.GetMessages())
	}

	convResp, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(convResp.GetConversations()) != 1 || convResp.GetConversations()[0].GetLastMessage().GetStatusVersion() != 4 {
		t.Fatalf("ListConversations last_message.status_version = %d, want 4", convResp.GetConversations()[0].GetLastMessage().GetStatusVersion())
	}

	// Verify SSE events emitted exact monotonic status versions:
	// MessageCreated(v1), MessageStatusChanged(FAILED, v2),
	// MessageStatusChanged(PENDING, v3), MessageStatusChanged(SENT, v4).
	type statusEv struct {
		status  wicketv1.MessageStatus
		version uint64
	}
	var createdVersion uint64
	var gotStatuses []statusEv
	for _, ev := range readDecodedEvents(t, alice.store) {
		if mc := ev.GetMessageCreated(); mc != nil && mc.GetMessage().GetId() == msgID {
			createdVersion = mc.GetMessage().GetStatusVersion()
		}
		if msc := ev.GetMessageStatusChanged(); msc != nil && msc.GetMessageId() == msgID {
			gotStatuses = append(gotStatuses, statusEv{
				status:  msc.GetStatus(),
				version: msc.GetStatusVersion(),
			})
		}
	}
	if createdVersion != 1 {
		t.Fatalf("MessageCreated status_version = %d, want 1", createdVersion)
	}
	wantStatuses := []statusEv{
		{status: wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, version: 2},
		{status: wicketv1.MessageStatus_MESSAGE_STATUS_PENDING, version: 3},
		{status: wicketv1.MessageStatus_MESSAGE_STATUS_SENT, version: 4},
	}
	if len(gotStatuses) != len(wantStatuses) {
		t.Fatalf("MessageStatusChanged events = %+v, want %+v", gotStatuses, wantStatuses)
	}
	for i := range wantStatuses {
		if gotStatuses[i] != wantStatuses[i] {
			t.Fatalf("MessageStatusChanged[%d] = %+v, want %+v", i, gotStatuses[i], wantStatuses[i])
		}
	}
}

func TestGroupMessageStatusVersionIncrementsOnPartialDeliveryAndRetry(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 24201, clock, netw)
	bob := newTestNode(t, "Bob", 24202, clock, netw)
	carol := newTestNode(t, "Carol", 24203, clock, netw)

	nowMs := clock.Now().UnixMilli()
	bobPeer := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	carolPeer := insertVerifiedGroupPeer(t, alice, carol, nowMs)
	alicePeerOnBob := insertVerifiedGroupPeer(t, bob, alice, nowMs)
	alicePeerOnCarol := insertVerifiedGroupPeer(t, carol, alice, nowMs)

	const groupID = "grp-status-ver"
	seedGroupConversation(t, alice, groupID, "owner", sql.NullInt64{}, []int64{bobPeer.ID, carolPeer.ID}, nowMs)
	seedGroupConversation(t, bob, groupID, "member", sql.NullInt64{}, []int64{alicePeerOnBob.ID}, nowMs)
	seedGroupConversation(t, carol, groupID, "member", sql.NullInt64{}, []int64{alicePeerOnCarol.ID}, nowMs)

	// Bob succeeds, Carol fails permanently on first pass.
	carol.peerMux.SetDeliverGroupHook(func(
		_ context.Context,
		_ *wicketv1.SignedEnvelope,
		_ func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, "carol rejected")
	})

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupPayload("group version test"),
	})
	if err != nil {
		t.Fatalf("SendMessage(group): %v", err)
	}
	if sendResp.GetMessage().GetStatusVersion() != 1 {
		t.Fatalf("SendMessage(group) status_version = %d, want 1", sendResp.GetMessage().GetStatusVersion())
	}
	msgID := sendResp.GetMessage().GetId()

	// Drain due deliveries: one peer succeeds (bumps version to 2 while aggregate stays pending),
	// the other fails (transitions aggregate to failed and bumps version to 3).
	alice.worker.DrainDue(t.Context())

	// Now let Carol accept on retry.
	carol.peerMux.SetDeliverGroupHook(nil)

	retryResp, err := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msgID,
	})
	if err != nil {
		t.Fatalf("RetryMessage(group): %v", err)
	}
	if retryResp.GetMessage().GetStatusVersion() != 4 {
		t.Fatalf("RetryMessage(group) status_version = %d, want 4", retryResp.GetMessage().GetStatusVersion())
	}

	// Drain retry delivery -> Carol succeeds -> aggregate becomes SENT, version becomes 5.
	alice.worker.DrainDue(t.Context())

	var delivVersions []uint64
	var statusVersions []uint64
	for _, ev := range readDecodedEvents(t, alice.store) {
		if mdc := ev.GetMessageDeliveryChanged(); mdc != nil && mdc.GetMessageId() == msgID {
			delivVersions = append(delivVersions, mdc.GetStatusVersion())
		}
		if msc := ev.GetMessageStatusChanged(); msc != nil && msc.GetMessageId() == msgID {
			statusVersions = append(statusVersions, msc.GetStatusVersion())
		}
	}

	// MessageDeliveryChanged emitted for:
	// v2 (1st peer settled, aggregate still pending),
	// v3 (2nd peer settled, aggregate failed),
	// v4 (RetryMessage, aggregate pending),
	// v5 (Carol retry succeeded, aggregate sent).
	wantDeliv := []uint64{2, 3, 4, 5}
	if len(delivVersions) != len(wantDeliv) {
		t.Fatalf("MessageDeliveryChanged versions = %v, want %v", delivVersions, wantDeliv)
	}
	for i := range wantDeliv {
		if delivVersions[i] != wantDeliv[i] {
			t.Fatalf("MessageDeliveryChanged[%d] version = %d, want %d (all=%v)", i, delivVersions[i], wantDeliv[i], delivVersions)
		}
	}

	// MessageStatusChanged emitted for aggregate transitions: v3 (FAILED), v4 (PENDING), v5 (SENT).
	wantStatus := []uint64{3, 4, 5}
	if len(statusVersions) != len(wantStatus) {
		t.Fatalf("MessageStatusChanged versions = %v, want %v", statusVersions, wantStatus)
	}
	for i := range wantStatus {
		if statusVersions[i] != wantStatus[i] {
			t.Fatalf("MessageStatusChanged[%d] version = %d, want %d (all=%v)", i, statusVersions[i], wantStatus[i], statusVersions)
		}
	}
}
