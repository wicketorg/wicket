package messaging_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

func TestMessagePublicIDCollisionRejection(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20600, clock, netw)
	bob := newTestNode(t, "Bob", 20601, clock, netw)
	carol := newTestNode(t, "Carol", 20602, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-collision-1"

	bobOnAlice := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	carolOnAlice := insertVerifiedGroupPeer(t, alice, carol, nowMs)
	conv := seedGroupConversation(t, alice, groupID, "Collision Group", "member", sql.NullInt64{}, []int64{bobOnAlice.ID, carolOnAlice.ID}, nowMs)

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signGroupMsg := func(sender *testNode, gID, mID, body string) *wicketv1.SignedEnvelope {
		t.Helper()
		env, err := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
			peercrypto.DirectionRequest,
			sender.key.SuiteID,
			sender.key.KeyID,
			sender.key.PrivateKey,
			alice.server.URL,
			nil,
			&wicketv1.DeliverGroupMessageRequest{
				GroupId:      gID,
				MessageId:    mID,
				ContentType:  "text/plain",
				Body:         body,
				SentAtUnixMs: nowMs,
			},
		)
		if err != nil {
			t.Fatalf("SignMessage: %v", err)
		}
		return env
	}

	// Bob delivers msg-1; replay from Bob is idempotent OK.
	bobEnv := signGroupMsg(bob, groupID, "msg-shared-1", "from bob")
	if _, err := alice.msgSvc.DeliverGroupMessage(t.Context(), connect.NewRequest(bobEnv)); err != nil {
		t.Fatalf("first Bob DeliverGroupMessage: %v", err)
	}
	if _, err := alice.msgSvc.DeliverGroupMessage(t.Context(), connect.NewRequest(bobEnv)); err != nil {
		t.Fatalf("replay Bob DeliverGroupMessage: %v", err)
	}

	// Carol reuses msg-shared-1 in the same group -> CodePermissionDenied.
	carolEnv := signGroupMsg(carol, groupID, "msg-shared-1", "from carol spoof")
	if _, err := alice.msgSvc.DeliverGroupMessage(t.Context(), connect.NewRequest(carolEnv)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("cross-sender collision code = %v, want CodePermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// Outgoing message ID collision in the same group -> CodePermissionDenied.
	sendResp, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: groupID,
		Body:           "alice outgoing",
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	outID := sendResp.Msg.GetMessage().GetId()
	if _, err = alice.msgSvc.DeliverGroupMessage(t.Context(), connect.NewRequest(signGroupMsg(bob, groupID, outID, "spoof outgoing"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("outgoing collision code = %v, want CodePermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// System message ID collision in the same group -> CodePermissionDenied.
	sysID := "sys-collision-1"
	if _, err = alice.store.Writer().InsertSystemMessage(t.Context(), sqlcgen.InsertSystemMessageParams{
		PublicID:        sysID,
		ConversationID:  conv.ID,
		Body:            "Bob joined",
		CreatedAt:       nowMs,
		UpdatedAt:       nowMs,
		SystemEventJson: `{"type":"MEMBER_JOINED"}`,
	}); err != nil {
		t.Fatalf("InsertSystemMessage: %v", err)
	}
	if _, err = alice.msgSvc.DeliverGroupMessage(t.Context(), connect.NewRequest(signGroupMsg(bob, groupID, sysID, "spoof system"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("system collision code = %v, want CodePermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// 1-on-1 DM outgoing collision -> CodePermissionDenied.
	dmConvID, _ := linkNodes(t, alice, bob)
	dmOut, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: dmConvID,
		Body:           "dm outgoing",
	}))
	if err != nil {
		t.Fatalf("DM SendMessage: %v", err)
	}
	dmEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.server.URL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    dmOut.Msg.GetMessage().GetId(),
			ContentType:  "text/plain",
			Body:         "spoof dm outgoing",
			SentAtUnixMs: nowMs,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage(DM): %v", err)
	}
	if _, err := alice.msgSvc.DeliverMessage(t.Context(), connect.NewRequest(dmEnv)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DM outgoing collision code = %v, want CodePermissionDenied (err=%v)", connect.CodeOf(err), err)
	}
}

func TestOutboxChecksMembershipLeftAtAndStatusGuards(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20610, clock, netw, nodeOptions{
		pollInterval: 10 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20611, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-membership-guard"
	bobOnAlice := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	conv := seedGroupConversation(t, alice, groupID, "Guard Group", "owner", sql.NullInt64{}, []int64{bobOnAlice.ID}, nowMs)

	var bobCalls atomic.Int32
	bob.peerMux.SetDeliverGroupHook(func(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope], next func(context.Context, *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error)) (*connect.Response[wicketv1.SignedEnvelope], error) {
		bobCalls.Add(1)
		return next(ctx, req)
	})

	// Enqueue message while Bob is a member, then remove Bob before starting the worker.
	sendResp, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: groupID,
		Body:           "before removal",
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	msgID := sendResp.Msg.GetMessage().GetId()
	if err = alice.store.Writer().DeleteConversationMember(t.Context(), sqlcgen.DeleteConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         bobOnAlice.ID,
	}); err != nil {
		t.Fatalf("DeleteConversationMember: %v", err)
	}

	alice.startWorker(t)

	waitFor(t, "outbox settles departed recipient without dialing", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
		return getErr == nil && m.Status == "failed"
	})
	if bobCalls.Load() != 0 {
		t.Fatalf("dialed departed peer %d times, want 0", bobCalls.Load())
	}
	bobAfter, err := alice.store.Reader().GetPeerByID(t.Context(), bobOnAlice.ID)
	if err != nil {
		t.Fatalf("GetPeerByID(bob): %v", err)
	}
	if bobAfter.ConsecutiveFailures != 0 {
		t.Fatalf("departed drop incremented consecutive_failures to %d, want 0", bobAfter.ConsecutiveFailures)
	}
	var sawStatusChanged bool
	for _, ev := range listStoredEvents(t, alice) {
		if msc := ev.GetMessageStatusChanged(); msc != nil &&
			msc.GetMessageId() == msgID &&
			msc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED {
			sawStatusChanged = true
		}
	}
	if !sawStatusChanged {
		t.Fatal("expected MessageStatusChanged(failed) event for departed recipient")
	}

	// Verify UpdateMessageDeliveryStatus and UpdatePendingMessageStatus respect status = 'pending'.
	msgRow, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID: %v", err)
	}
	if err = alice.store.Writer().UpdateMessageDeliveryStatus(t.Context(), sqlcgen.UpdateMessageDeliveryStatusParams{
		Status:       "sent",
		ErrorMessage: "",
		UpdatedAt:    nowMs + 1,
		MessageID:    msgRow.ID,
		PeerID:       bobOnAlice.ID,
	}); err != nil {
		t.Fatalf("UpdateMessageDeliveryStatus guarded: %v", err)
	}
	delivs, err := alice.store.Reader().ListMessageDeliveriesByMessageID(t.Context(), msgRow.ID)
	if err != nil || len(delivs) != 1 || delivs[0].Status != "failed" {
		t.Fatalf("guarded UpdateMessageDeliveryStatus overwrote failed row: %+v err=%v", delivs, err)
	}
	if _, err := alice.store.Writer().UpdatePendingMessageStatus(t.Context(), sqlcgen.UpdatePendingMessageStatusParams{
		Status:       "sent",
		ErrorMessage: "",
		UpdatedAt:    nowMs + 1,
		ID:           msgRow.ID,
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("guarded UpdatePendingMessageStatus err = %v, want sql.ErrNoRows", err)
	}
}

func TestRetryMessageFiltersDepartedPeers(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20620, clock, netw)
	bob := newTestNode(t, "Bob", 20621, clock, netw)
	carol := newTestNode(t, "Carol", 20622, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-retry-departed"
	bobOnAlice := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	carolOnAlice := insertVerifiedGroupPeer(t, alice, carol, nowMs)
	conv := seedGroupConversation(t, alice, groupID, "Retry Group", "owner", sql.NullInt64{}, []int64{bobOnAlice.ID, carolOnAlice.ID}, nowMs)

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: groupID,
		Body:           "retry active only",
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	msgID := sendResp.Msg.GetMessage().GetId()
	msgRow, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID: %v", err)
	}

	// Simulate both Bob and Carol failed, then Carol leaves the group.
	if err = alice.store.Writer().DeleteOutboxByMessageID(t.Context(), msgRow.ID); err != nil {
		t.Fatalf("DeleteOutboxByMessageID: %v", err)
	}
	for _, pid := range []int64{bobOnAlice.ID, carolOnAlice.ID} {
		if err = alice.store.Writer().UpdateMessageDeliveryStatus(t.Context(), sqlcgen.UpdateMessageDeliveryStatusParams{
			Status:       "failed",
			ErrorMessage: "Peer server is currently unavailable.",
			UpdatedAt:    nowMs,
			MessageID:    msgRow.ID,
			PeerID:       pid,
		}); err != nil {
			t.Fatalf("mark delivery failed: %v", err)
		}
	}
	if _, err = alice.store.Writer().UpdateMessageStatus(t.Context(), sqlcgen.UpdateMessageStatusParams{
		Status:       "failed",
		ErrorMessage: "Peer server is currently unavailable.",
		UpdatedAt:    nowMs,
		ID:           msgRow.ID,
	}); err != nil {
		t.Fatalf("mark message failed: %v", err)
	}
	if err = alice.store.Writer().DeleteConversationMember(t.Context(), sqlcgen.DeleteConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         carolOnAlice.ID,
	}); err != nil {
		t.Fatalf("remove carol: %v", err)
	}

	retryResp, err := alice.msgSvc.RetryMessage(t.Context(), connect.NewRequest(&wicketv1.RetryMessageRequest{
		MessageId: msgID,
	}))
	if err != nil {
		t.Fatalf("RetryMessage: %v", err)
	}
	if retryResp.Msg.GetMessage().GetPendingCount() != 1 || retryResp.Msg.GetMessage().GetFailedCount() != 1 {
		t.Fatalf("retry counts = (pending=%d failed=%d), want (1, 1)",
			retryResp.Msg.GetMessage().GetPendingCount(), retryResp.Msg.GetMessage().GetFailedCount())
	}
	due, err := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
		NextAttemptAt: nowMs + 1000,
		Limit:         10,
	})
	if err != nil || len(due) != 1 || due[0].PeerID != bobOnAlice.ID {
		t.Fatalf("due outbox after retry = %+v (err=%v), want only Bob (%d)", due, err, bobOnAlice.ID)
	}

	// Now remove Bob too and mark Bob failed; retrying with zero active failed recipients fails cleanly.
	if err = alice.store.Writer().DeleteOutboxByMessageID(t.Context(), msgRow.ID); err != nil {
		t.Fatalf("DeleteOutboxByMessageID 2: %v", err)
	}
	if err = alice.store.Writer().UpdateMessageDeliveryStatus(t.Context(), sqlcgen.UpdateMessageDeliveryStatusParams{
		Status:       "failed",
		ErrorMessage: "Peer server is currently unavailable.",
		UpdatedAt:    nowMs,
		MessageID:    msgRow.ID,
		PeerID:       bobOnAlice.ID,
	}); err != nil {
		t.Fatalf("mark bob failed: %v", err)
	}
	if err = alice.store.Writer().DeleteConversationMember(t.Context(), sqlcgen.DeleteConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         bobOnAlice.ID,
	}); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	if _, err = alice.msgSvc.RetryMessage(t.Context(), connect.NewRequest(&wicketv1.RetryMessageRequest{
		MessageId: msgID,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RetryMessage with no active failed recipients code = %v, want CodeFailedPrecondition", connect.CodeOf(err))
	}
	reloaded, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil || reloaded.Status != "failed" {
		t.Fatalf("reloaded message after no-active retry = %+v (err=%v), want status=failed", reloaded, err)
	}
}

func TestOutboxPerPeerCapNoStarvationAndLocalErrors(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20630, clock, netw, nodeOptions{
		maxWorkers:   4,
		pollInterval: 10 * time.Millisecond,
		backoff:      func(int64) time.Duration { return time.Hour },
	})
	bob := newTestNode(t, "Bob", 20631, clock, netw)
	carol := newTestNode(t, "Carol", 20632, clock, netw)

	bobConv, _ := linkNodes(t, alice, bob)
	carolConv, _ := linkNodes(t, alice, carol)

	var bobActive atomic.Int32
	var bobMax atomic.Int32
	releaseBob := make(chan struct{})
	bobTwoActive := make(chan struct{})
	bob.peerMux.SetDeliverHook(func(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope], next func(context.Context, *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error)) (*connect.Response[wicketv1.SignedEnvelope], error) {
		cur := bobActive.Add(1)
		for {
			prev := bobMax.Load()
			if cur <= prev || bobMax.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur == 2 {
			select {
			case <-bobTwoActive:
			default:
				close(bobTwoActive)
			}
		}
		<-releaseBob
		bobActive.Add(-1)
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("SECRET_DB_PASSWORD_123"))
	})

	// Enqueue 6 messages to Bob first, then 1 message to Carol.
	for range 6 {
		if _, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
			ConversationId: bobConv,
			Body:           "stalled bob",
		})); err != nil {
			t.Fatalf("SendMessage(bob): %v", err)
		}
	}
	carolSend, err := alice.msgSvc.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: carolConv,
		Body:           "fast carol",
	}))
	if err != nil {
		t.Fatalf("SendMessage(carol): %v", err)
	}
	carolMsgID := carolSend.Msg.GetMessage().GetId()

	alice.startWorker(t)

	<-bobTwoActive
	// Carol's message MUST finish while Bob holds 2 slots.
	waitFor(t, "Carol delivered while Bob capped at 2 in-flight", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), carolMsgID)
		return getErr == nil && m.Status == "sent"
	})
	if got := bobMax.Load(); got > 2 {
		t.Fatalf("Bob max concurrent deliveries = %d, want <= 2", got)
	}

	close(releaseBob)
	waitFor(t, "Bob retry recorded with fixed local error", func() bool {
		rows, listErr := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
			NextAttemptAt: clock.Now().Add(2 * time.Hour).UnixMilli(),
			Limit:         10,
		})
		if listErr != nil {
			return false
		}
		for _, r := range rows {
			if r.Attempts >= 1 {
				if strings.Contains(r.LastError, "SECRET_DB_PASSWORD_123") {
					t.Errorf("raw remote error leaked into outbox.last_error: %q", r.LastError)
				}
				return r.LastError == "Peer server is currently unavailable."
			}
		}
		return false
	})
}
