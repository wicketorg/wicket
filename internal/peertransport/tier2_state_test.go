package peertransport

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestApplyVerifiedRotationTxPartialAlreadyPinnedMultiHop(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st := newTestStore(t)

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	k3 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://multihop.example.com", true, false, nowMs)

	hop1 := peercrypto.VerifiedRotation{
		SuiteID:         k1.suiteID,
		OldKeyID:        k1.keyID,
		NewKeyID:        k2.keyID,
		NewPublicKey:    k2.pub,
		RotatedAtUnixMs: nowMs + 1000,
	}
	hop2 := peercrypto.VerifiedRotation{
		SuiteID:         k2.suiteID,
		OldKeyID:        k2.keyID,
		NewKeyID:        k3.keyID,
		NewPublicKey:    k3.pub,
		RotatedAtUnixMs: nowMs + 2000,
	}

	// First apply K1 -> K2 (K1 becomes retired, K2 becomes active).
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		res, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, []peercrypto.VerifiedRotation{hop1}, nowMs+1000)
		if err != nil {
			return err
		}
		if !res.NewlyPinned || res.NewKeyID != k2.keyID {
			t.Fatalf("hop1 result = %+v, want NewlyPinned=true NewKeyID=%q", res, k2.keyID)
		}
		return nil
	}); err != nil {
		t.Fatalf("apply hop1: %v", err)
	}

	// Now apply the 2-hop chain [K1 -> K2, K2 -> K3] when K1 -> K2 is already pinned.
	// Iteration 0 must NOT prematurely retire K2 before iteration 1 validates K2 as active.
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		res, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, []peercrypto.VerifiedRotation{hop1, hop2}, nowMs+2000)
		if err != nil {
			return err
		}
		if !res.NewlyPinned || res.NewKeyID != k3.keyID {
			t.Fatalf("2-hop result = %+v, want NewlyPinned=true NewKeyID=%q", res, k3.keyID)
		}
		return nil
	}); err != nil {
		t.Fatalf("apply [K1->K2, K2->K3] with K1->K2 already pinned: %v", err)
	}

	// Verify final state: K1 and K2 retired, K3 active.
	active, err := ResolveActivePeerKey(t.Context(), st.Reader(), peerRow.ID)
	if err != nil {
		t.Fatalf("ResolveActivePeerKey: %v", err)
	}
	if active.KeyID != k3.keyID {
		t.Fatalf("active key = %q, want %q", active.KeyID, k3.keyID)
	}
	for _, retiredID := range []string{k1.keyID, k2.keyID} {
		row, getErr := st.Reader().GetPeerKeyByKeyID(t.Context(), retiredID)
		if getErr != nil {
			t.Fatalf("GetPeerKeyByKeyID(%q): %v", retiredID, getErr)
		}
		if !row.ValidUntil.Valid {
			t.Fatalf("expected key %q to have valid_until set", retiredID)
		}
	}
}

func TestClassifyPeerTrust(t *testing.T) {
	t.Parallel()

	if got, err := ClassifyPeerTrust(0, 0); err != nil || got != PeerGroupOnly {
		t.Fatalf("ClassifyPeerTrust(0, 0) = (%v, %v), want (PeerGroupOnly, nil)", got, err)
	}
	if got, err := ClassifyPeerTrust(0, 1); err != nil || got != PeerBlockedGroupOnly {
		t.Fatalf("ClassifyPeerTrust(0, 1) = (%v, %v), want (PeerBlockedGroupOnly, nil)", got, err)
	}
	if got, err := ClassifyPeerTrust(1, 0); err != nil || got != PeerContact {
		t.Fatalf("ClassifyPeerTrust(1, 0) = (%v, %v), want (PeerContact, nil)", got, err)
	}
	if _, err := ClassifyPeerTrust(1, 1); !errors.Is(err, ErrInvalidPeerTrustState) {
		t.Fatalf("ClassifyPeerTrust(1, 1) err = %v, want ErrInvalidPeerTrustState", err)
	}
}

func TestVerifyOutcomeRejectReasonsAccurate(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	unknownID := newTestIdentity(t)
	unknownEnv := signDeliverMessage(t, coder, unknownID, testAudience, "msg-unknown")

	// 1. Non-block CodePermissionDenied from OnUnknownKey must NOT be classified as AuthRejectBlocked.
	var dst wicketv1.DeliverMessageRequest
	outPerm := auth.VerifyOutcome(
		t.Context(),
		unknownEnv,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, _ proto.Message) (*VerifiedPeer, error) {
				return nil, connect.NewError(connect.CodePermissionDenied, "invite proof rejected")
			},
		},
		&dst,
	)
	rejPerm, ok := outPerm.(AuthRejected)
	if !ok {
		t.Fatalf("VerifyOutcome(CodePermissionDenied) = %T (%+v), want AuthRejected", outPerm, outPerm)
	}
	if rejPerm.Reason == AuthRejectBlocked || rejPerm.Reason != AuthRejectForbidden {
		t.Fatalf("VerifyOutcome(non-block CodePermissionDenied) reason = %v, want AuthRejectForbidden (not AuthRejectBlocked)", rejPerm.Reason)
	}

	// 2. Non-unknown-key CodeUnauthenticated from OnUnknownKey (e.g., bad signature / expired key)
	// must NOT be classified as AuthRejectUnknownKey.
	outUnauth := auth.VerifyOutcome(
		t.Context(),
		unknownEnv,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, _ proto.Message) (*VerifiedPeer, error) {
				return nil, connect.NewError(connect.CodeUnauthenticated, "invalid joiner signature")
			},
		},
		&dst,
	)
	rejUnauth, ok := outUnauth.(AuthRejected)
	if !ok {
		t.Fatalf("VerifyOutcome(CodeUnauthenticated) = %T (%+v), want AuthRejected", outUnauth, outUnauth)
	}
	if rejUnauth.Reason == AuthRejectUnknownKey || rejUnauth.Reason != AuthRejectUnauthorized {
		t.Fatalf("VerifyOutcome(non-unknown-key CodeUnauthenticated) reason = %v, want AuthRejectUnauthorized (not AuthRejectUnknownKey)", rejUnauth.Reason)
	}

	// 3. Unknown key without OnUnknownKey still returns AuthRejectUnknownKey.
	outUnknown := auth.VerifyOutcome(
		t.Context(),
		unknownEnv,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{},
		&dst,
	)
	rejUnknown, ok := outUnknown.(AuthRejected)
	if !ok || rejUnknown.Reason != AuthRejectUnknownKey {
		t.Fatalf("VerifyOutcome(unknown key) = %T (%+v), want AuthRejected{AuthRejectUnknownKey}", outUnknown, outUnknown)
	}

	// 4. Actual blocked peer still returns AuthRejectBlocked.
	blockedID := newTestIdentity(t)
	seedPeer(t, st, blockedID, "https://blocked.example.com", false, true, nowMs)
	blockedEnv := signDeliverMessage(t, coder, blockedID, testAudience, "msg-blocked")
	outBlocked := auth.VerifyOutcome(
		t.Context(),
		blockedEnv,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{},
		&dst,
	)
	rejBlocked, ok := outBlocked.(AuthRejected)
	if !ok || rejBlocked.Reason != AuthRejectBlocked {
		t.Fatalf("VerifyOutcome(blocked peer) = %T (%+v), want AuthRejected{AuthRejectBlocked}", outBlocked, outBlocked)
	}
}
