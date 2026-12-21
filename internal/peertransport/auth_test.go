package peertransport

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const testAudience = "https://host.example.com"

type testIdentity struct {
	suiteID string
	keyID   string
	pub     []byte
	priv    []byte
}

func newTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return testIdentity{
		suiteID: suite.ID(),
		keyID:   peercrypto.KeyID(suite.ID(), pub),
		pub:     pub,
		priv:    priv,
	}
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func signDeliverMessage(t *testing.T, coder *peercrypto.EnvelopeCoder, id testIdentity, aud, body string) *wicketv1.SignedEnvelope {
	t.Helper()
	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		id.suiteID,
		id.keyID,
		id.priv,
		aud,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:   uuid.NewV7().String(),
			ContentType: "text/plain",
			Body:        body,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return env
}

func seedPeer(t *testing.T, st *store.Store, id testIdentity, baseURL string, isContact, isBlocked bool, nowMs int64) sqlcgen.Peer {
	t.Helper()
	var peerRow sqlcgen.Peer
	err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrl:                 baseURL,
			DisplayName:             "Peer",
			SupportedSuites:         id.suiteID,
			DisplayNameSelfAsserted: 0,
			CreatedAt:               nowMs,
			UpdatedAt:               nowMs,
		})
		if pErr != nil {
			return pErr
		}
		if _, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   id.suiteID,
			KeyID:     id.keyID,
			PublicKey: id.pub,
			CreatedAt: nowMs,
		}); kErr != nil {
			return kErr
		}
		if isContact {
			if cErr := q.PromotePeerToContact(t.Context(), sqlcgen.PromotePeerToContactParams{
				UpdatedAt: nowMs,
				ID:        peerRow.ID,
			}); cErr != nil {
				return cErr
			}
		}
		if isBlocked {
			return q.SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
				IsBlocked: 1,
				UpdatedAt: nowMs,
				ID:        peerRow.ID,
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seedPeer: %v", err)
	}
	return peerRow
}

func seedPendingPeer(t *testing.T, st *store.Store, id testIdentity, baseURL string, nowMs int64) {
	t.Helper()
	err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		conv, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  uuid.NewV7().String(),
			Name:      "Group",
			OwnRole:   "member",
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if cErr != nil {
			return cErr
		}
		_, pErr := q.UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  id.keyID,
			BaseUrl:        baseURL,
			DisplayName:    "Pending",
			NextAttemptAt:  nowMs,
			CreatedAt:      nowMs,
		})
		return pErr
	})
	if err != nil {
		t.Fatalf("seedPendingPeer: %v", err)
	}
}

type stubPromoter struct {
	fn func(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error)
}

func (p stubPromoter) PromotePendingPeerByKeyID(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
	return p.fn(ctx, expectedKeyID)
}

func TestAuthenticatorVerifyEnvelopeAndAudience(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	for _, tc := range []struct {
		name string
		env  *wicketv1.SignedEnvelope
		want connect.Code
	}{
		{name: "nil envelope", env: nil, want: connect.CodeUnauthenticated},
		{name: "empty key_id", env: &wicketv1.SignedEnvelope{SuiteId: id.suiteID, Signature: []byte("s"), Audience: testAudience}, want: connect.CodeUnauthenticated},
		{name: "empty suite_id", env: &wicketv1.SignedEnvelope{KeyId: id.keyID, Signature: []byte("s"), Audience: testAudience}, want: connect.CodeUnauthenticated},
		{name: "empty signature", env: &wicketv1.SignedEnvelope{SuiteId: id.suiteID, KeyId: id.keyID, Audience: testAudience}, want: connect.CodeUnauthenticated},
		{name: "wrong audience", env: signDeliverMessage(t, coder, id, "https://other.example.com", "hi"), want: connect.CodePermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var dst wicketv1.DeliverMessageRequest
			_, vErr := auth.Verify(t.Context(), tc.env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
			if connect.CodeOf(vErr) != tc.want {
				t.Fatalf("Verify(%s) code = %v, want %v (err=%v)", tc.name, connect.CodeOf(vErr), tc.want, vErr)
			}
		})
	}
}

func TestAuthenticatorPreDialLimiterBlocksPendingPeerFlood(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)
	seedPendingPeer(t, st, id, "https://pending.example.com", now.UnixMilli())

	var dials atomic.Int64
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		PreDialLimiter: edge.NewLimiter(6, 2),
		PeerKeyLimiter: edge.NewLimiter(30, 15),
		Promoter: stubPromoter{fn: func(_ context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			dials.Add(1)
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, errors.New("temporary dial error")
		}},
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	env := signDeliverMessage(t, coder, id, testAudience, "hello")
	var dst wicketv1.DeliverMessageRequest

	for i := range 2 {
		_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst)
		if connect.CodeOf(vErr) != connect.CodeUnavailable {
			t.Fatalf("attempt %d code = %v, want Unavailable", i+1, connect.CodeOf(vErr))
		}
	}
	_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst)
	if connect.CodeOf(vErr) != connect.CodeResourceExhausted {
		t.Fatalf("3rd attempt code = %v, want ResourceExhausted", connect.CodeOf(vErr))
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("promoter dial count = %d, want 2 (pre-dial limiter must block before dialing)", got)
	}
}

func TestAuthenticatorPreDialLimiterBlocksUnknownJoinerFlood(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)

	var callbacks atomic.Int64
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		PreDialLimiter: edge.NewLimiter(6, 2),
		PeerKeyLimiter: edge.NewLimiter(30, 15),
		IsOwnAudience:  func(aud string) bool { return aud == testAudience },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	env := signDeliverMessage(t, coder, id, testAudience, "hello")
	var dst wicketv1.DeliverMessageRequest
	opts := VerifyOptions{
		AllowPendingPromotion: true,
		OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, _ proto.Message) (*VerifiedPeer, error) {
			callbacks.Add(1)
			return nil, connect.NewError(connect.CodeUnauthenticated, "rejected joiner")
		},
	}

	for i := range 2 {
		_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, opts, &dst)
		if connect.CodeOf(vErr) != connect.CodeUnauthenticated {
			t.Fatalf("attempt %d code = %v, want Unauthenticated", i+1, connect.CodeOf(vErr))
		}
	}
	_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, opts, &dst)
	if connect.CodeOf(vErr) != connect.CodeResourceExhausted {
		t.Fatalf("3rd attempt code = %v, want ResourceExhausted", connect.CodeOf(vErr))
	}
	if got := callbacks.Load(); got != 2 {
		t.Fatalf("OnUnknownKey count = %d, want 2 (pre-dial limiter must block before callback)", got)
	}
}

func TestAuthenticatorForgedEnvelopeDoesNotDrainPeerKeyLimiter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)
	seedPeer(t, st, id, "https://peer.example.com", true, false, now.UnixMilli())

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		PeerKeyLimiter: edge.NewLimiter(30, 2),
		IsOwnAudience:  func(aud string) bool { return aud == testAudience },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	forged := &wicketv1.SignedEnvelope{
		SuiteId:       id.suiteID,
		KeyId:         id.keyID,
		TimestampUnix: now.Unix(),
		Audience:      testAudience,
		Payload:       []byte("tampered"),
		Signature:     []byte("invalid-signature"),
	}
	var dst wicketv1.DeliverMessageRequest
	for i := range 5 {
		_, vErr := auth.Verify(t.Context(), forged, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
		if connect.CodeOf(vErr) != connect.CodeUnauthenticated {
			t.Fatalf("forged %d code = %v, want Unauthenticated", i+1, connect.CodeOf(vErr))
		}
	}

	valid := signDeliverMessage(t, coder, id, testAudience, "real")
	for i := range 2 {
		peer, vErr := auth.Verify(t.Context(), valid, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
		if vErr != nil {
			t.Fatalf("valid %d unexpectedly failed: %v", i+1, vErr)
		}
		if !peer.IsContact || peer.KeyID != id.keyID || peer.Bootstrapped {
			t.Fatalf("unexpected verified peer: %+v", peer)
		}
	}
	_, vErr := auth.Verify(t.Context(), valid, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if connect.CodeOf(vErr) != connect.CodeResourceExhausted {
		t.Fatalf("3rd valid request code = %v, want ResourceExhausted", connect.CodeOf(vErr))
	}
}

func TestAuthenticatorConcurrentPendingPromotionsDeduplicate(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		st := newTestStore(t)
		coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
		id := newTestIdentity(t)
		seedPendingPeer(t, st, id, "https://pending.example.com", now.UnixMilli())

		const callers = 5
		release := make(chan struct{})
		var calls atomic.Int64

		auth, err := NewAuthenticator(AuthenticatorConfig{
			Store:          st,
			Coder:          coder,
			PreDialLimiter: edge.NewLimiter(30, 10),
			Promoter: stubPromoter{fn: func(_ context.Context, keyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
				calls.Add(1)
				<-release
				return sqlcgen.Peer{ID: 42, BaseUrl: "https://pending.example.com", IsContact: 0, IsBlocked: 0},
					sqlcgen.PeerKey{KeyID: keyID, SuiteID: id.suiteID, PublicKey: id.pub},
					nil
			}},
			IsOwnAudience: func(aud string) bool { return aud == testAudience },
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}

		env := signDeliverMessage(t, coder, id, testAudience, "concurrent")

		var wg sync.WaitGroup
		errs := make([]error, callers)
		for i := range callers {
			wg.Go(func() {
				var dst wicketv1.DeliverMessageRequest
				_, errs[i] = auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst)
			})
		}

		// Wait until every caller is durably blocked in the shared in-flight promotion.
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			close(release)
			wg.Wait()
			t.Fatalf("promoter call count while blocked = %d, want 1", got)
		}

		close(release)
		wg.Wait()

		for i, vErr := range errs {
			if vErr != nil {
				t.Fatalf("caller %d failed: %v", i, vErr)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("promoter call count = %d, want 1 (singleflight must deduplicate)", got)
		}
	})
}

func TestAuthenticatorPromotePendingPeerContextCancellation(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		st := newTestStore(t)
		coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
		id := newTestIdentity(t)
		seedPendingPeer(t, st, id, "https://pending.example.com", now.UnixMilli())

		release := make(chan struct{})
		var calls atomic.Int64
		var fetchCtxErr atomic.Value

		auth, err := NewAuthenticator(AuthenticatorConfig{
			Store:          st,
			Coder:          coder,
			PreDialLimiter: edge.NewLimiter(30, 10),
			Promoter: stubPromoter{fn: func(ctx context.Context, keyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
				calls.Add(1)
				<-release
				if err := ctx.Err(); err != nil {
					fetchCtxErr.Store(err)
				}
				return sqlcgen.Peer{ID: 42, BaseUrl: "https://pending.example.com", IsContact: 0, IsBlocked: 0},
					sqlcgen.PeerKey{KeyID: keyID, SuiteID: id.suiteID, PublicKey: id.pub},
					nil
			}},
			IsOwnAudience: func(aud string) bool { return aud == testAudience },
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}

		env := signDeliverMessage(t, coder, id, testAudience, "cancel-isolation")

		// Start sibling caller first so it owns the in-flight promotion.
		siblingDone := make(chan error, 1)
		var siblingDst wicketv1.DeliverMessageRequest
		go func() {
			_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &siblingDst)
			siblingDone <- vErr
		}()
		synctest.Wait()

		// Caller with a deadline must get CodeDeadlineExceeded without aborting sibling.
		deadlineCtx, cancelDeadline := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancelDeadline()
		deadlineDone := make(chan error, 1)
		go func() {
			var dst wicketv1.DeliverMessageRequest
			_, vErr := auth.Verify(deadlineCtx, env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst)
			deadlineDone <- vErr
		}()

		// Caller that cancels explicitly must get CodeCanceled without aborting sibling.
		canceledCtx, cancelCaller := context.WithCancel(t.Context())
		canceledDone := make(chan error, 1)
		go func() {
			var dst wicketv1.DeliverMessageRequest
			_, vErr := auth.Verify(canceledCtx, env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst)
			canceledDone <- vErr
		}()

		synctest.Wait()
		cancelCaller()
		if vErr := <-canceledDone; connect.CodeOf(vErr) != connect.CodeCanceled {
			close(release)
			t.Fatalf("canceled caller code = %v, want Canceled (err=%v)", connect.CodeOf(vErr), vErr)
		}

		// Advance fake clock past deadlineCtx timeout (still below 5s serverKeyFetchTimeout).
		time.Sleep(150 * time.Millisecond)
		if vErr := <-deadlineDone; connect.CodeOf(vErr) != connect.CodeDeadlineExceeded {
			close(release)
			t.Fatalf("deadline caller code = %v, want DeadlineExceeded (err=%v)", connect.CodeOf(vErr), vErr)
		}

		close(release)
		if vErr := <-siblingDone; vErr != nil {
			t.Fatalf("sibling caller failed after peers canceled/timed out: %v", vErr)
		}
		if got := fetchCtxErr.Load(); got != nil {
			t.Fatalf("shared promotion context had error: %v", got)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("promoter call count = %d, want 1", got)
		}
	})
}

func TestAuthenticatorPendingPromotionDisabledByDefault(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)
	seedPendingPeer(t, st, id, "https://pending.example.com", now.UnixMilli())

	var calls atomic.Int64
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store: st,
		Coder: coder,
		Promoter: stubPromoter{fn: func(_ context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			calls.Add(1)
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, errors.New("must not be called")
		}},
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	env := signDeliverMessage(t, coder, id, testAudience, "no-promote")
	var dst wicketv1.DeliverMessageRequest
	_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if connect.CodeOf(vErr) != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated", connect.CodeOf(vErr))
	}
	if calls.Load() != 0 {
		t.Fatalf("promoter called %d times, want 0", calls.Load())
	}
}

func TestAuthenticatorOnUnknownKeyBootstrappedSkipsDuplicateVerify(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Intentionally invalid signature/payload bytes: Verify must NOT run
	// VerifyAndUnmarshal again when OnUnknownKey returns Bootstrapped: true.
	env := &wicketv1.SignedEnvelope{
		SuiteId:       "different-suite-if-rechecked",
		KeyId:         id.keyID,
		TimestampUnix: now.Unix(),
		Audience:      testAudience,
		Payload:       []byte("opaque"),
		Signature:     []byte("already-verified-by-callback"),
	}
	var dst wicketv1.DeliverMessageRequest
	var calls atomic.Int64
	got, vErr := auth.Verify(
		t.Context(),
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, out proto.Message) (*VerifiedPeer, error) {
				calls.Add(1)
				if req, ok := out.(*wicketv1.DeliverMessageRequest); ok {
					req.Body = "bootstrapped-body"
				}
				return &VerifiedPeer{
					KeyID:        id.keyID,
					SuiteID:      id.suiteID,
					PublicKey:    id.pub,
					BaseURL:      "https://joiner.example.com",
					Bootstrapped: true,
				}, nil
			},
		},
		&dst,
	)
	if vErr != nil {
		t.Fatalf("Verify with Bootstrapped=true failed: %v", vErr)
	}
	if !got.Bootstrapped || dst.GetBody() != "bootstrapped-body" || calls.Load() != 1 {
		t.Fatalf("unexpected result: peer=%+v body=%q calls=%d", got, dst.GetBody(), calls.Load())
	}

	// Even if OnUnknownKey leaves Bootstrapped false, Verify must force it true.
	var dstUnset wicketv1.DeliverMessageRequest
	gotUnset, unsetErr := auth.Verify(
		t.Context(),
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, out proto.Message) (*VerifiedPeer, error) {
				if req, ok := out.(*wicketv1.DeliverMessageRequest); ok {
					req.Body = "forced-bootstrap"
				}
				return &VerifiedPeer{
					KeyID:     id.keyID,
					SuiteID:   id.suiteID,
					PublicKey: id.pub,
					BaseURL:   "https://joiner.example.com",
				}, nil
			},
		},
		&dstUnset,
	)
	if unsetErr != nil {
		t.Fatalf("Verify with Bootstrapped=false from OnUnknownKey failed: %v", unsetErr)
	}
	if !gotUnset.Bootstrapped || dstUnset.GetBody() != "forced-bootstrap" {
		t.Fatalf("unexpected result: peer=%+v body=%q", gotUnset, dstUnset.GetBody())
	}
}

func TestAuthenticatorBlockCheckRunsAfterSignatureVerification(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	id := newTestIdentity(t)
	peerRow := seedPeer(t, st, id, "https://blocked.example.com", false, true, now.UnixMilli())

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		PeerKeyLimiter: edge.NewLimiter(30, 1),
		IsOwnAudience:  func(aud string) bool { return aud == testAudience },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	var dst wicketv1.DeliverMessageRequest
	forged := &wicketv1.SignedEnvelope{
		SuiteId:       id.suiteID,
		KeyId:         id.keyID,
		TimestampUnix: now.Unix(),
		Audience:      testAudience,
		Payload:       []byte("x"),
		Signature:     []byte("bad"),
	}
	// Signature verification runs before block check.
	if _, vErr := auth.Verify(t.Context(), forged, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(vErr) != connect.CodeUnauthenticated {
		t.Fatalf("forged from blocked peer code = %v, want Unauthenticated", connect.CodeOf(vErr))
	}

	// Valid envelope hits block check before peerKeyLimiter.
	valid := signDeliverMessage(t, coder, id, testAudience, "hi")
	if _, vErr := auth.Verify(t.Context(), valid, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(vErr) != connect.CodePermissionDenied {
		t.Fatalf("valid from blocked peer code = %v, want PermissionDenied", connect.CodeOf(vErr))
	}

	// Unblocking lets the very first request pass because block check ran before rate limiter.
	if err := st.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 0,
		UpdatedAt: now.UnixMilli() + 1,
		ID:        peerRow.ID,
	}); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	if _, vErr := auth.Verify(t.Context(), valid, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); vErr != nil {
		t.Fatalf("valid after unblock failed: %v", vErr)
	}
}

func TestAuthenticatorPendingPromotionErrorClassificationAndRecheck(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))

	// 1. sql.ErrNoRows with concurrent insert succeeds on recheck.
	idRecheck := newTestIdentity(t)
	seedPendingPeer(t, st, idRecheck, "https://recheck.example.com", now.UnixMilli())
	authRecheck, err := NewAuthenticator(AuthenticatorConfig{
		Store: st,
		Coder: coder,
		Promoter: stubPromoter{fn: func(ctx context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			if txErr := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
				pRow, pErr := q.InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
					PublicID:                uuid.NewV7().String(),
					BaseUrl:                 "https://recheck.example.com",
					DisplayName:             "Peer",
					SupportedSuites:         idRecheck.suiteID,
					DisplayNameSelfAsserted: 0,
					CreatedAt:               now.UnixMilli(),
					UpdatedAt:               now.UnixMilli(),
				})
				if pErr != nil {
					return pErr
				}
				_, kErr := q.UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
					PeerID:    pRow.ID,
					SuiteID:   idRecheck.suiteID,
					KeyID:     idRecheck.keyID,
					PublicKey: idRecheck.pub,
					CreatedAt: now.UnixMilli(),
				})
				return kErr
			}); txErr != nil {
				return sqlcgen.Peer{}, sqlcgen.PeerKey{}, txErr
			}
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, sql.ErrNoRows
		}},
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	var dst wicketv1.DeliverMessageRequest
	if _, vErr := authRecheck.Verify(t.Context(), signDeliverMessage(t, coder, idRecheck, testAudience, "hi"), wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst); vErr != nil {
		t.Fatalf("recheck after sql.ErrNoRows failed: %v", vErr)
	}

	// 2. Permanent promotion error maps to CodeUnauthenticated.
	sentinelPerm := errors.New("permanent conflict")
	idPerm := newTestIdentity(t)
	seedPendingPeer(t, st, idPerm, "https://perm.example.com", now.UnixMilli())
	authPerm, err := NewAuthenticator(AuthenticatorConfig{
		Store: st,
		Coder: coder,
		Promoter: stubPromoter{fn: func(_ context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, sentinelPerm
		}},
		IsPermanentPromotionError: func(e error) bool { return errors.Is(e, sentinelPerm) },
		IsOwnAudience:             func(aud string) bool { return aud == testAudience },
		Now:                       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	if _, vErr := authPerm.Verify(t.Context(), signDeliverMessage(t, coder, idPerm, testAudience, "hi"), wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst); connect.CodeOf(vErr) != connect.CodeUnauthenticated {
		t.Fatalf("permanent error code = %v, want Unauthenticated", connect.CodeOf(vErr))
	}

	// 3. peerclient permanent error maps to CodeUnauthenticated.
	idMismatch := newTestIdentity(t)
	seedPendingPeer(t, st, idMismatch, "https://mismatch.example.com", now.UnixMilli())
	authMismatch, err := NewAuthenticator(AuthenticatorConfig{
		Store: st,
		Coder: coder,
		Promoter: stubPromoter{fn: func(_ context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, peerclient.ErrServerKeyMismatch
		}},
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	if _, vErr := authMismatch.Verify(t.Context(), signDeliverMessage(t, coder, idMismatch, testAudience, "hi"), wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{AllowPendingPromotion: true}, &dst); connect.CodeOf(vErr) != connect.CodeUnauthenticated {
		t.Fatalf("peerclient mismatch code = %v, want Unauthenticated", connect.CodeOf(vErr))
	}
}
