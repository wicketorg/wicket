package e2eeserver_test

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/events"
)

func newPairingTestNode(t *testing.T, nowFn func() time.Time) *testNode {
	t.Helper()
	return newTestNode(t, &handlerTransport{handlers: make(map[string]http.Handler)}, "https://pairing.wicket.test", nowFn)
}

func TestPairingSessionLifecycleExpiryAndSingleUse(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	node := newPairingTestNode(t, nowFn)
	svc := node.app.E2EE
	ctx := auth.WithSessionID(t.Context(), 42)

	// Invalid session IDs and payloads rejected.
	if _, err := svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       "",
		SealedMkPayload: []byte{1, 2, 3},
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty session_id submit code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if _, err := svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       "unknown-session",
		SealedMkPayload: nil,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty payload submit code = %v, want InvalidArgument", connect.CodeInvalidArgument)
	}
	if _, err := svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       "unknown-session",
		SealedMkPayload: bytes.Repeat([]byte{0xaa}, 257),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("oversized payload submit code = %v, want InvalidArgument", connect.CodeInvalidArgument)
	}
	if _, err := svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       "does-not-exist",
		SealedMkPayload: bytes.Repeat([]byte{0x02}, 93),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown session submit code = %v, want NotFound", connect.CodeOf(err))
	}
	if _, err := svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: "does-not-exist",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown session claim code = %v, want NotFound", connect.CodeOf(err))
	}

	// Happy path: create -> claim-before-submit fails -> submit -> second submit fails -> claim -> second claim fails.
	created, err := svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	if created.GetSessionId() == "" {
		t.Fatal("expected non-empty session_id")
	}
	wantExpiry := nowFn().Add(2 * time.Minute).UnixMilli()
	if created.GetExpiresAtUnixMs() != wantExpiry {
		t.Fatalf("expires_at = %d, want %d", created.GetExpiresAtUnixMs(), wantExpiry)
	}

	if _, err = svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("claim before submit code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	payload := bytes.Repeat([]byte{0x7a}, 93)
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       created.GetSessionId(),
		SealedMkPayload: payload,
	}); err != nil {
		t.Fatalf("SubmitPairingPayload: %v", err)
	}
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       created.GetSessionId(),
		SealedMkPayload: payload,
	}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("second submit code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	claimed, err := svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	})
	if err != nil {
		t.Fatalf("ClaimPairingSession: %v", err)
	}
	if !bytes.Equal(claimed.GetSealedMkPayload(), payload) {
		t.Fatalf("claimed payload mismatch: got %d bytes", len(claimed.GetSealedMkPayload()))
	}
	if _, err = svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("second claim code = %v, want NotFound", connect.CodeOf(err))
	}

	// Expiry: session expires strictly at +2m.
	expSess, err := svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession (expiry): %v", err)
	}
	advance(2 * time.Minute)
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       expSess.GetSessionId(),
		SealedMkPayload: payload,
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("submit after expiry code = %v, want NotFound", connect.CodeOf(err))
	}

	// Expiry after submit prevents claim.
	expAfterSub, err := svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession (expire after submit): %v", err)
	}
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       expAfterSub.GetSessionId(),
		SealedMkPayload: payload,
	}); err != nil {
		t.Fatalf("submit before expiry: %v", err)
	}
	advance(2 * time.Minute)
	if _, err = svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: expAfterSub.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("claim after expiry code = %v, want NotFound", connect.CodeOf(err))
	}

	// Bounded active session cap (max 16).
	for i := range 16 {
		if _, err = svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{}); err != nil {
			t.Fatalf("CreatePairingSession #%d: %v", i, err)
		}
	}
	if _, err = svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{}); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("17th active session code = %v, want ResourceExhausted", connect.CodeOf(err))
	}
	advance(2 * time.Minute)
	if _, err = svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{}); err != nil {
		t.Fatalf("CreatePairingSession after expiry prune: %v", err)
	}
}

func TestPairingPayloadEventDelivery(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	node := newPairingTestNode(t, func() time.Time { return now })
	broker, ok := node.app.Store.Broker().(*events.Broker)
	if !ok {
		t.Fatal("expected *events.Broker")
	}

	ch, unsub, err := broker.SubscribeEphemeral()
	if err != nil {
		t.Fatalf("SubscribeEphemeral: %v", err)
	}
	defer unsub()

	ctx := auth.WithSessionID(t.Context(), 42)
	created, err := node.app.E2EE.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	payload := bytes.Repeat([]byte{0x5c}, 93)
	if _, err = node.app.E2EE.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       created.GetSessionId(),
		SealedMkPayload: payload,
	}); err != nil {
		t.Fatalf("SubmitPairingPayload: %v", err)
	}

	select {
	case ev := <-ch:
		got := ev.GetPairingPayloadSubmitted()
		if got == nil {
			t.Fatalf("unexpected event variant: %T", ev.GetEvent())
		}
		if got.GetSessionId() != created.GetSessionId() {
			t.Fatalf("event session_id = %q, want %q", got.GetSessionId(), created.GetSessionId())
		}
		if !bytes.Equal(got.GetSealedMkPayload(), payload) {
			t.Fatalf("event payload mismatch")
		}
		if ev.GetEventId() != 0 {
			t.Fatalf("ephemeral event_id = %d, want 0", ev.GetEventId())
		}
	default:
		t.Fatal("expected PairingPayloadSubmitted event immediately on SubmitPairingPayload")
	}

	// Verify event was NOT persisted to SQLite.
	bounds, err := node.app.Store.Reader().GetEventBounds(ctx)
	if err != nil {
		t.Fatalf("GetEventBounds: %v", err)
	}
	if bounds.MaxID != 0 {
		t.Fatalf("expected no persisted events, got MaxID=%d", bounds.MaxID)
	}
}

func TestCancelPairingSession(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	node := newPairingTestNode(t, func() time.Time { return now })
	svc := node.app.E2EE
	ctx := auth.WithSessionID(t.Context(), 42)

	if _, err := svc.CancelPairingSession(ctx, &wicketv1.CancelPairingSessionRequest{
		SessionId: "",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty session_id cancel code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Cancelling an unknown session is idempotent and succeeds.
	if _, err := svc.CancelPairingSession(ctx, &wicketv1.CancelPairingSessionRequest{
		SessionId: "does-not-exist",
	}); err != nil {
		t.Fatalf("CancelPairingSession (unknown): %v", err)
	}

	// Cancel before submit removes the session.
	beforeSub, err := svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession (before submit): %v", err)
	}
	if _, err = svc.CancelPairingSession(ctx, &wicketv1.CancelPairingSessionRequest{
		SessionId: beforeSub.GetSessionId(),
	}); err != nil {
		t.Fatalf("CancelPairingSession (before submit): %v", err)
	}
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       beforeSub.GetSessionId(),
		SealedMkPayload: bytes.Repeat([]byte{0x11}, 93),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("submit after cancel code = %v, want NotFound", connect.CodeOf(err))
	}

	// Cancel after submit deletes the session and prevents claim.
	afterSub, err := svc.CreatePairingSession(ctx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession (after submit): %v", err)
	}
	if _, err = svc.SubmitPairingPayload(ctx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       afterSub.GetSessionId(),
		SealedMkPayload: bytes.Repeat([]byte{0x22}, 93),
	}); err != nil {
		t.Fatalf("SubmitPairingPayload: %v", err)
	}
	if _, err = svc.CancelPairingSession(ctx, &wicketv1.CancelPairingSessionRequest{
		SessionId: afterSub.GetSessionId(),
	}); err != nil {
		t.Fatalf("CancelPairingSession (after submit): %v", err)
	}
	if _, err = svc.ClaimPairingSession(ctx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: afterSub.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("claim after cancel code = %v, want NotFound", connect.CodeOf(err))
	}
	// Repeat cancel remains idempotent.
	if _, err = svc.CancelPairingSession(ctx, &wicketv1.CancelPairingSessionRequest{
		SessionId: afterSub.GetSessionId(),
	}); err != nil {
		t.Fatalf("CancelPairingSession (repeat): %v", err)
	}
}

func TestPairingSessionBoundToCreatorSession(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	node := newPairingTestNode(t, func() time.Time { return now })
	svc := node.app.E2EE

	creatorCtx := auth.WithSessionID(t.Context(), 101)
	otherCtx := auth.WithSessionID(t.Context(), 202)
	noSessionCtx := t.Context()

	created, err := svc.CreatePairingSession(creatorCtx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}

	// Another owner session (the existing unlocked device) can submit the payload.
	payload := bytes.Repeat([]byte{0x4b}, 93)
	if _, err = svc.SubmitPairingPayload(otherCtx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       created.GetSessionId(),
		SealedMkPayload: payload,
	}); err != nil {
		t.Fatalf("SubmitPairingPayload from other session: %v", err)
	}

	// Another session (or missing session) cannot claim or cancel.
	if _, err = svc.ClaimPairingSession(otherCtx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("claim from other session code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	if _, err = svc.ClaimPairingSession(noSessionCtx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("claim with no session code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	if _, err = svc.CancelPairingSession(otherCtx, &wicketv1.CancelPairingSessionRequest{
		SessionId: created.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("cancel from other session code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Creating session can claim and receives the intact payload.
	claimed, err := svc.ClaimPairingSession(creatorCtx, &wicketv1.ClaimPairingSessionRequest{
		SessionId: created.GetSessionId(),
	})
	if err != nil {
		t.Fatalf("ClaimPairingSession from creator session: %v", err)
	}
	if !bytes.Equal(claimed.GetSealedMkPayload(), payload) {
		t.Fatal("claimed payload mismatch")
	}

	// Second session: another session cannot cancel, creating session can cancel.
	created2, err := svc.CreatePairingSession(creatorCtx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession(2): %v", err)
	}
	if _, err = svc.CancelPairingSession(otherCtx, &wicketv1.CancelPairingSessionRequest{
		SessionId: created2.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("cancel(2) from other session code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	if _, err = svc.CancelPairingSession(creatorCtx, &wicketv1.CancelPairingSessionRequest{
		SessionId: created2.GetSessionId(),
	}); err != nil {
		t.Fatalf("CancelPairingSession from creator session: %v", err)
	}
}

func TestPairingSessionRejectsZeroSessionIDAndSweepsExpired(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	node := newPairingTestNode(t, nowFn)
	svc := node.app.E2EE

	// Missing or zero session ID must be rejected on create, claim, and cancel.
	if _, err := svc.CreatePairingSession(t.Context(), &wicketv1.CreatePairingSessionRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CreatePairingSession without session code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	if _, err := svc.CreatePairingSession(auth.WithSessionID(t.Context(), 0), &wicketv1.CreatePairingSessionRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CreatePairingSession with session 0 code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	if _, err := svc.ClaimPairingSession(auth.WithSessionID(t.Context(), 0), &wicketv1.ClaimPairingSessionRequest{SessionId: "s"}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("ClaimPairingSession with session 0 code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	if _, err := svc.CancelPairingSession(auth.WithSessionID(t.Context(), 0), &wicketv1.CancelPairingSessionRequest{SessionId: "s"}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CancelPairingSession with session 0 code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// Create and submit a pairing session, then sweep after expiry.
	creatorCtx := auth.WithSessionID(t.Context(), 77)
	created, err := svc.CreatePairingSession(creatorCtx, &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	if _, err = svc.SubmitPairingPayload(creatorCtx, &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       created.GetSessionId(),
		SealedMkPayload: bytes.Repeat([]byte{0x99}, 93),
	}); err != nil {
		t.Fatalf("SubmitPairingPayload: %v", err)
	}

	if swept := svc.SweepExpiredPairingSessions(nowFn()); swept != 0 {
		t.Fatalf("SweepExpiredPairingSessions before expiry = %d, want 0", swept)
	}

	advance(2 * time.Minute)
	if swept := svc.SweepExpiredPairingSessions(nowFn()); swept != 1 {
		t.Fatalf("SweepExpiredPairingSessions after expiry = %d, want 1", swept)
	}
	if swept := svc.SweepExpiredPairingSessions(nowFn()); swept != 0 {
		t.Fatalf("second SweepExpiredPairingSessions = %d, want 0", swept)
	}

	// Verify RunPairingSweeper exits cleanly on context cancellation.
	sweepCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		svc.RunPairingSweeper(sweepCtx, 5*time.Millisecond)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-t.Context().Done():
		t.Fatal("RunPairingSweeper did not exit on context cancel")
	}
}
