package messaging_test

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func seedGroupConversation(t *testing.T, node *testNode, groupID, ownRole string, leftAt sql.NullInt64, peerIDs []int64, nowMs int64) sqlcgen.Conversation {
	t.Helper()
	var created sqlcgen.Conversation
	if err := node.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		conv, err := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               groupID,
			OwnRole:                ownRole,
			BaseSnapshotCiphertext: nil,
			BaseSnapshotNonce:      nil,
			LeftAt:                 leftAt,
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if err != nil {
			return err
		}
		created = conv
		for _, pid := range peerIDs {
			if err := q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
				ConversationID: conv.ID,
				PeerID:         pid,
				Role:           "member",
				CreatedAt:      nowMs,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seedGroupConversation(%s): %v", node.name, err)
	}
	return created
}

func insertVerifiedGroupPeer(t *testing.T, host, remote *testNode, nowMs int64) sqlcgen.Peer {
	t.Helper()
	urlCT, urlNonce, urlIdx, err := host.store.EncryptPeerBaseURL(remote.server.URL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := host.store.EncryptPeerDisplayName(urlIdx, remote.name)
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	var peerRow sqlcgen.Peer
	if err := host.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		p, err := q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:              "peer-" + remote.name,
			BaseUrlCiphertext:     urlCT,
			BaseUrlNonce:          urlNonce,
			BaseUrlBlindIndex:     urlIdx,
			DisplayNameCiphertext: nameCT,
			DisplayNameNonce:      nameNonce,
			SupportedSuites:       remote.key.SuiteID,
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if err != nil {
			return err
		}
		if _, err := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    p.ID,
			SuiteID:   remote.key.SuiteID,
			KeyID:     remote.key.KeyID,
			PublicKey: remote.key.PublicKey,
			CreatedAt: nowMs,
		}); err != nil {
			return err
		}
		peerRow = p
		return nil
	}); err != nil {
		t.Fatalf("insertVerifiedGroupPeer(%s->%s): %v", host.name, remote.name, err)
	}
	return peerRow
}

func insertPendingPeer(t *testing.T, host, remote *testNode, convID int64, expectedKeyID string, nowMs int64) {
	t.Helper()
	urlCT, urlNonce, urlIdx, err := host.store.EncryptPendingPeerBaseURL(convID, expectedKeyID, remote.server.URL)
	if err != nil {
		t.Fatalf("EncryptPendingPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := host.store.EncryptPendingPeerDisplayName(convID, expectedKeyID, remote.name)
	if err != nil {
		t.Fatalf("EncryptPendingPeerDisplayName: %v", err)
	}
	if _, err := host.store.Writer().UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        convID,
		ExpectedKeyID:         expectedKeyID,
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		NextAttemptAt:         nowMs,
		CreatedAt:             nowMs,
	}); err != nil {
		t.Fatalf("insertPendingPeer(%s->%s): %v", host.name, remote.name, err)
	}
}

func listStoredEvents(t *testing.T, node *testNode) []*wicketv1.SubscribeEventsResponse {
	t.Helper()
	rows, err := node.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 200,
	})
	if err != nil {
		t.Fatalf("ListEventsAfter(%s): %v", node.name, err)
	}
	out := make([]*wicketv1.SubscribeEventsResponse, 0, len(rows))
	for _, r := range rows {
		ev, decErr := events.DecodeRow(node.store, r)
		if decErr != nil {
			t.Fatalf("Decode event %d: %v", r.ID, decErr)
		}
		out = append(out, ev)
	}
	return out
}

func TestGroupMessageFanoutPartialFailureRetryWhilePendingAndDeliveries(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20500, clock, netw, nodeOptions{
		backoff:      func(int64) time.Duration { return 10 * time.Millisecond },
		pollInterval: 10 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20501, clock, netw)
	carol := newTestNode(t, "Carol", 20502, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-fanout-1"

	// Wire 3-member group across Alice, Bob, and Carol (as verified group-only peers, is_contact = 0!).
	bobOnAlice := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	carolOnAlice := insertVerifiedGroupPeer(t, alice, carol, nowMs)
	aliceOnBob := insertVerifiedGroupPeer(t, bob, alice, nowMs)
	carolOnBob := insertVerifiedGroupPeer(t, bob, carol, nowMs)
	aliceOnCarol := insertVerifiedGroupPeer(t, carol, alice, nowMs)
	bobOnCarol := insertVerifiedGroupPeer(t, carol, bob, nowMs)

	seedGroupConversation(t, alice, groupID, "admin", sql.NullInt64{}, []int64{bobOnAlice.ID, carolOnAlice.ID}, nowMs)
	seedGroupConversation(t, bob, groupID, "member", sql.NullInt64{}, []int64{aliceOnBob.ID, carolOnBob.ID}, nowMs)
	seedGroupConversation(t, carol, groupID, "member", sql.NullInt64{}, []int64{aliceOnCarol.ID, bobOnCarol.ID}, nowMs)

	// Hold Bob's delivery in-flight (so Bob stays pending) while Carol permanently fails with CodeUnimplemented.
	bobReached := make(chan struct{})
	releaseBob := make(chan struct{})
	var bobCalls atomic.Int32
	bob.peerMux.SetDeliverGroupHook(func(ctx context.Context, req *wicketv1.SignedEnvelope, next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error)) (*wicketv1.SignedEnvelope, error) {
		if bobCalls.Add(1) == 1 {
			close(bobReached)
			<-releaseBob
		}
		return next(ctx, req)
	})

	var carolFail atomic.Bool
	carolFail.Store(true)
	var carolCalls atomic.Int32
	carol.peerMux.SetDeliverGroupHook(func(ctx context.Context, req *wicketv1.SignedEnvelope, next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error)) (*wicketv1.SignedEnvelope, error) {
		carolCalls.Add(1)
		if carolFail.Load() {
			return nil, connect.NewError(connect.CodeUnimplemented, "older server")
		}
		return next(ctx, req)
	})

	alice.startWorker(t)

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupPayload("hello everyone"),
	})
	if err != nil {
		t.Fatalf("SendMessage(group): %v", err)
	}
	msgID := sendResp.GetMessage().GetId()
	if sendResp.GetMessage().GetPendingCount() != 2 {
		t.Fatalf("initial PendingCount = %d, want 2", sendResp.GetMessage().GetPendingCount())
	}

	// Wait for Bob to be in-flight and Carol to have permanently failed.
	<-bobReached
	waitFor(t, "Carol failed while Bob still pending", func() bool {
		resp, delivErr := alice.msgSvc.GetMessageDeliveries(t.Context(), &wicketv1.GetMessageDeliveriesRequest{
			MessageId: msgID,
		})
		if delivErr != nil {
			return false
		}
		var sawPending, sawFailed bool
		for _, d := range resp.GetDeliveries() {
			if d.GetPeerId() == bobOnAlice.PublicID && d.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
				sawPending = true
			}
			if d.GetPeerId() == carolOnAlice.PublicID && d.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED {
				sawFailed = true
			}
		}
		return sawPending && sawFailed
	})

	// Overall message status must still be PENDING (pending_count=1, failed_count=1).
	listResp, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages: %v", err)
	}
	gotMsg := listResp.GetMessages()[0]
	if gotMsg.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING ||
		gotMsg.GetDeliveredCount() != 0 || gotMsg.GetPendingCount() != 1 || gotMsg.GetFailedCount() != 1 {
		t.Fatalf("unexpected partial message state: status=%v counts=(%d,%d,%d)",
			gotMsg.GetStatus(), gotMsg.GetDeliveredCount(), gotMsg.GetPendingCount(), gotMsg.GetFailedCount())
	}

	// Carol's consecutive_failures must have incremented.
	carolPeerAfterFail, err := alice.store.Reader().GetPeerByID(t.Context(), carolOnAlice.ID)
	if err != nil {
		t.Fatalf("GetPeerByID(carol): %v", err)
	}
	if carolPeerAfterFail.ConsecutiveFailures != 1 {
		t.Fatalf("Carol consecutive_failures = %d, want 1", carolPeerAfterFail.ConsecutiveFailures)
	}

	// RetryMessage MUST succeed while failed_count > 0 even though Bob is still pending,
	// and MUST re-enqueue ONLY Carol!
	carolFail.Store(false)
	retryResp, err := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msgID,
	})
	if err != nil {
		t.Fatalf("RetryMessage while pending+failed: %v", err)
	}
	if retryResp.GetMessage().GetPendingCount() != 2 || retryResp.GetMessage().GetFailedCount() != 0 {
		t.Fatalf("RetryMessage counts = (%d,%d,%d), want (0,2,0)",
			retryResp.GetMessage().GetDeliveredCount(),
			retryResp.GetMessage().GetPendingCount(),
			retryResp.GetMessage().GetFailedCount())
	}

	// Wait for Carol to succeed while Bob is still held.
	waitFor(t, "Carol receives retried group message", func() bool {
		resp, delivErr := alice.msgSvc.GetMessageDeliveries(t.Context(), &wicketv1.GetMessageDeliveriesRequest{
			MessageId: msgID,
		})
		if delivErr != nil {
			return false
		}
		for _, d := range resp.GetDeliveries() {
			if d.GetPeerId() == carolOnAlice.PublicID && d.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
				return true
			}
		}
		return false
	})

	// Carol's consecutive_failures must reset to 0 after success.
	carolPeerAfterSuccess, err := alice.store.Reader().GetPeerByID(t.Context(), carolOnAlice.ID)
	if err != nil {
		t.Fatalf("GetPeerByID(carol): %v", err)
	}
	if carolPeerAfterSuccess.ConsecutiveFailures != 0 {
		t.Fatalf("Carol consecutive_failures after success = %d, want 0", carolPeerAfterSuccess.ConsecutiveFailures)
	}

	// Release Bob so all recipients are delivered -> overall status transitions to SENT.
	close(releaseBob)
	waitFor(t, "Alice group message aggregated to SENT", func() bool {
		resp, listErr := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: groupID,
		})
		if listErr != nil || len(resp.GetMessages()) == 0 {
			return false
		}
		m := resp.GetMessages()[0]
		return m.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			m.GetDeliveredCount() == 2 && m.GetPendingCount() == 0 && m.GetFailedCount() == 0
	})

	if bobCalls.Load() != 1 {
		t.Fatalf("Bob received %d delivery calls, want 1 (RetryMessage must not re-enqueue pending recipient)", bobCalls.Load())
	}
	if carolCalls.Load() != 2 {
		t.Fatalf("Carol received %d delivery calls, want 2", carolCalls.Load())
	}

	// Verify SubscribeEvents recorded message_delivery_changed with final counts (2, 0, 0).
	var sawDeliveryChanged bool
	for _, ev := range listStoredEvents(t, alice) {
		if dc := ev.GetMessageDeliveryChanged(); dc != nil &&
			dc.GetMessageId() == msgID &&
			dc.GetConversationId() == groupID &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			dc.GetDeliveredCount() == 2 && dc.GetPendingCount() == 0 && dc.GetFailedCount() == 0 {
			sawDeliveryChanged = true
		}
	}
	if !sawDeliveryChanged {
		t.Fatal("Alice missing message_delivery_changed event for final SENT state")
	}

	// Verify Bob and Carol received the message with sender attribution in ListMessages and ListConversations.
	for _, recipient := range []*testNode{bob, carol} {
		msgsResp, listErr := recipient.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: groupID,
		})
		if listErr != nil {
			t.Fatalf("%s ListMessages: %v", recipient.name, listErr)
		}
		if len(msgsResp.GetMessages()) != 1 {
			t.Fatalf("%s len(messages) = %d, want 1", recipient.name, len(msgsResp.GetMessages()))
		}
		m := msgsResp.GetMessages()[0]
		if m.GetTransitPayload().GetCipherSuite() != peercrypto.CipherSuiteSenderKey ||
			m.GetSenderDisplayName() != "Alice" ||
			m.GetSenderBaseUrl() != alice.server.URL ||
			m.GetSenderPeerId() == "" ||
			m.GetIsSystem() {
			t.Fatalf("%s unexpected received group message: %+v", recipient.name, m)
		}

		convsResp, convErr := recipient.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
		if convErr != nil {
			t.Fatalf("%s ListConversations: %v", recipient.name, convErr)
		}
		lm := convsResp.GetConversations()[0].GetLastMessage()
		if lm == nil || lm.GetSenderDisplayName() != "Alice" || lm.GetSenderBaseUrl() != alice.server.URL {
			t.Fatalf("%s ListConversations last_message missing sender info: %+v", recipient.name, lm)
		}
	}
}

func TestGroupMessageGuardsAndIdempotency(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20510, clock, netw)
	bob := newTestNode(t, "Bob", 20511, clock, netw)
	outsider := newTestNode(t, "Outsider", 20512, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-guards-1"

	bobOnAlice := insertVerifiedGroupPeer(t, alice, bob, nowMs)
	aliceOnBob := insertVerifiedGroupPeer(t, bob, alice, nowMs)
	_ = insertVerifiedGroupPeer(t, bob, outsider, nowMs)

	// Left group on Alice rejects SendMessage with CodeFailedPrecondition.
	seedGroupConversation(t, alice, "grp-left", "", sql.NullInt64{Int64: nowMs, Valid: true}, []int64{bobOnAlice.ID}, nowMs)
	if _, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: "grp-left",
		TransitPayload: testGroupPayload("after leaving"),
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage(left group) code = %v, want CodeFailedPrecondition", connect.CodeOf(err))
	}

	// Active group on Bob with Alice as member, Outsider NOT a member.
	seedGroupConversation(t, bob, groupID, "member", sql.NullInt64{}, []int64{aliceOnBob.ID}, nowMs)

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signGroupMsg := func(sender *testNode, gID, mID, body string) *wicketv1.SignedEnvelope {
		t.Helper()
		env, err := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
			peercrypto.DirectionRequest,
			sender.key.SuiteID,
			sender.key.KeyID,
			sender.key.PrivateKey,
			bob.server.URL,
			nil,
			&wicketv1.DeliverGroupMessageRequest{
				GroupId:      gID,
				MessageId:    mID,
				Payload:      testGroupPayload(body),
				SentAtUnixMs: nowMs,
			},
		)
		if err != nil {
			t.Fatalf("SignMessage: %v", err)
		}
		return env
	}

	// Outsider (verified peer, not in conversation_members) -> CodePermissionDenied.
	if _, err := bob.msgSvc.DeliverGroupMessage(t.Context(), signGroupMsg(outsider, groupID, "m-out", "sneak")); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverGroupMessage(outsider) code = %v, want CodePermissionDenied", connect.CodeOf(err))
	}

	// Unknown group_id -> CodePermissionDenied.
	if _, err := bob.msgSvc.DeliverGroupMessage(t.Context(), signGroupMsg(alice, "grp-unknown", "m-unk", "hi")); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverGroupMessage(unknown group) code = %v, want CodePermissionDenied", connect.CodeOf(err))
	}

	// Valid delivery from Alice -> succeeds and deduplicates cleanly on replay.
	validEnv := signGroupMsg(alice, groupID, "m-dedup-1", "hello bob")
	if _, err := bob.msgSvc.DeliverGroupMessage(t.Context(), validEnv); err != nil {
		t.Fatalf("first DeliverGroupMessage: %v", err)
	}
	if _, err := bob.msgSvc.DeliverGroupMessage(t.Context(), validEnv); err != nil {
		t.Fatalf("duplicate DeliverGroupMessage: %v", err)
	}
	msgs, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if len(msgs.GetMessages()) != 1 {
		t.Fatalf("Bob message count after duplicate = %d, want 1", len(msgs.GetMessages()))
	}

	// Left group on Bob rejects DeliverGroupMessage with CodeFailedPrecondition.
	seedGroupConversation(t, bob, "grp-bob-left", "", sql.NullInt64{Int64: nowMs, Valid: true}, []int64{aliceOnBob.ID}, nowMs)
	if _, err := bob.msgSvc.DeliverGroupMessage(t.Context(), signGroupMsg(alice, "grp-bob-left", "m-left", "hi")); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("DeliverGroupMessage(left group) code = %v, want CodeFailedPrecondition", connect.CodeOf(err))
	}
}

func TestGroupMessageStage1PromotionOutboundAndInbound(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20520, clock, netw, nodeOptions{
		backoff:      func(int64) time.Duration { return 10 * time.Millisecond },
		pollInterval: 10 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20521, clock, netw)
	carol := newTestNode(t, "Carol", 20522, clock, netw)

	nowMs := clock.Now().UnixMilli()
	groupID := "grp-stage1-1"

	// On Alice: Bob is in group_pending_peers with the right expected_key_id;
	// Carol is in group_pending_peers with a WRONG expected_key_id (must be deleted permanently!).
	aliceConv := seedGroupConversation(t, alice, groupID, "admin", sql.NullInt64{}, nil, nowMs)
	bobConv := seedGroupConversation(t, bob, groupID, "member", sql.NullInt64{}, nil, nowMs)
	insertPendingPeer(t, alice, bob, aliceConv.ID, bob.key.KeyID, nowMs)
	insertPendingPeer(t, alice, carol, aliceConv.ID, "wrong-key-id", nowMs)

	// On Bob: Alice is ALSO in group_pending_peers, so inbound DeliverGroupMessage
	// exercises on-demand promotion too!
	insertPendingPeer(t, bob, alice, bobConv.ID, alice.key.KeyID, nowMs+int64(time.Hour/time.Millisecond))

	// Start Alice's control_outbox worker to promote Bob and delete Carol.
	ctrlCtx, ctrlCancel := context.WithCancel(t.Context())
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		alice.controlOutbox.Run(ctrlCtx)
	}()
	t.Cleanup(func() {
		ctrlCancel()
		<-ctrlDone
	})

	// Wait for Bob to be promoted into peers + conversation_members and Carol to be deleted.
	waitFor(t, "Bob promoted from group_pending_peers and Carol deleted on key mismatch", func() bool {
		_, bobErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.server.URL))
		if bobErr != nil {
			return false
		}
		_, carolPendErr := alice.store.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: aliceConv.ID,
			ExpectedKeyID:  "wrong-key-id",
		})
		return errors.Is(carolPendErr, sql.ErrNoRows)
	})
	if _, carolPeerErr := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(carol.server.URL)); !errors.Is(carolPeerErr, sql.ErrNoRows) {
		t.Fatalf("mismatched Carol should never enter peers table, err=%v", carolPeerErr)
	}

	alice.startWorker(t)

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: groupID,
		TransitPayload: testGroupPayload("stage 1 hello"),
	})
	if err != nil {
		t.Fatalf("SendMessage(stage1 group): %v", err)
	}
	msgID := sendResp.GetMessage().GetId()

	// Wait for delivery to Bob (which triggers on-demand promotion of Alice on Bob!).
	waitFor(t, "Bob promoted and delivered message", func() bool {
		resp, delivErr := alice.msgSvc.GetMessageDeliveries(t.Context(), &wicketv1.GetMessageDeliveriesRequest{
			MessageId: msgID,
		})
		if delivErr != nil {
			return false
		}
		for _, d := range resp.GetDeliveries() {
			if d.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
				return true
			}
		}
		return false
	})

	// Bob's view of Alice must now be promoted into peers.
	if _, err = bob.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), bob.store.PeerBaseURLBlindIndex(alice.server.URL)); err != nil {
		t.Fatalf("Bob's Alice peer after inbound promotion err=%v", err)
	}

	// Overall message status on Alice is SENT (delivered=1, pending=0, failed=0).
	aliceMsgs, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages: %v", err)
	}
	m := aliceMsgs.GetMessages()[0]
	if m.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_SENT ||
		m.GetDeliveredCount() != 1 || m.GetPendingCount() != 0 || m.GetFailedCount() != 0 {
		t.Fatalf("unexpected Alice message state: status=%v counts=(%d,%d,%d)",
			m.GetStatus(), m.GetDeliveredCount(), m.GetPendingCount(), m.GetFailedCount())
	}

	// Bob received Alice's message.
	bobMsgs, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if len(bobMsgs.GetMessages()) != 1 || bobMsgs.GetMessages()[0].GetTransitPayload().GetCipherSuite() != peercrypto.CipherSuiteSenderKey {
		t.Fatalf("unexpected Bob messages: %+v", bobMsgs.GetMessages())
	}
}

func TestConsecutiveFailuresIncrementOnRetryableAndResetOnSuccess(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20530, clock, netw, nodeOptions{
		backoff:      func(int64) time.Duration { return 10 * time.Millisecond },
		pollInterval: 10 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20531, clock, netw)
	convID, _ := linkNodes(t, alice, bob)

	bobPeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.server.URL))
	if err != nil {
		t.Fatalf("GetPeerByBaseURL(bob): %v", err)
	}

	var failBob atomic.Bool
	failBob.Store(true)
	bob.peerMux.SetDeliverHook(func(ctx context.Context, req *wicketv1.SignedEnvelope, next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error)) (*wicketv1.SignedEnvelope, error) {
		if failBob.Load() {
			return nil, connect.NewError(connect.CodeUnavailable, "temporarily down")
		}
		return next(ctx, req)
	})

	alice.startWorker(t)

	if _, err = alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: convID,
		TransitPayload: testDMPayload("flaky delivery"),
	}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	// Advance clock until at least 2 retryable failures increment consecutive_failures.
	waitFor(t, "consecutive_failures reaches 2 on retryable errors", func() bool {
		clock.Advance(20 * time.Millisecond)
		alice.worker.Wake()
		p, lookupErr := alice.store.Reader().GetPeerByID(t.Context(), bobPeer.ID)
		return lookupErr == nil && p.ConsecutiveFailures >= 2
	})

	// Allow delivery to succeed and verify consecutive_failures resets to 0.
	failBob.Store(false)
	waitFor(t, "message sent and consecutive_failures reset to 0", func() bool {
		clock.Advance(20 * time.Millisecond)
		alice.worker.Wake()
		p, lookupErr := alice.store.Reader().GetPeerByID(t.Context(), bobPeer.ID)
		if lookupErr != nil {
			return false
		}
		msgs, listErr := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: convID,
		})
		return listErr == nil && len(msgs.GetMessages()) == 1 &&
			msgs.GetMessages()[0].GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			p.ConsecutiveFailures == 0
	})
}
