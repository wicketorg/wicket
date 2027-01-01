package peertransport

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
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
			MessageId: uuid.NewV7().String(),
			Payload: &wicketv1.EncryptedPayload{
				CipherSuite: peercrypto.CipherSuitePQXDHDR,
				Header:      []byte{1, 2, 3},
				Nonce:       make([]byte, peercrypto.AEADNonceSize),
				Ciphertext:  []byte(body),
			},
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return env
}

func seedPeer(t *testing.T, st *store.Store, id testIdentity, baseURL string, isContact, isBlocked bool, nowMs int64) sqlcgen.Peer {
	t.Helper()
	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(baseURL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Peer")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	var peerRow sqlcgen.Peer
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrlCiphertext:       urlCT,
			BaseUrlNonce:            urlNonce,
			BaseUrlBlindIndex:       urlIdx,
			DisplayNameCiphertext:   nameCT,
			DisplayNameNonce:        nameNonce,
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
			if _, cErr := q.PromotePeerToContact(t.Context(), sqlcgen.PromotePeerToContactParams{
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
			OwnRole:   "member",
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if cErr != nil {
			return cErr
		}
		urlCT, urlNonce, urlIdx, encErr := st.EncryptPendingPeerBaseURL(conv.ID, id.keyID, baseURL)
		if encErr != nil {
			return encErr
		}
		nameCT, nameNonce, encErr := st.EncryptPendingPeerDisplayName(conv.ID, id.keyID, "Pending")
		if encErr != nil {
			return encErr
		}
		_, pErr := q.UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
			ConversationID:        conv.ID,
			ExpectedKeyID:         id.keyID,
			BaseUrlCiphertext:     urlCT,
			BaseUrlNonce:          urlNonce,
			BaseUrlBlindIndex:     urlIdx,
			DisplayNameCiphertext: nameCT,
			DisplayNameNonce:      nameNonce,
			NextAttemptAt:         nowMs,
			CreatedAt:             nowMs,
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
		outcome := auth.VerifyOutcome(t.Context(), valid, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
		verified, ok := outcome.(AuthVerified)
		if !ok {
			t.Fatalf("valid %d outcome = %T, want AuthVerified", i+1, outcome)
		}
		if !verified.Peer.IsContact || verified.Peer.KeyID != id.keyID {
			t.Fatalf("unexpected verified peer: %+v", verified.Peer)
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
				urlCT, urlNonce, urlIdx, _ := st.EncryptPeerBaseURL("https://pending.example.com")
				return sqlcgen.Peer{ID: 42, BaseUrlCiphertext: urlCT, BaseUrlNonce: urlNonce, BaseUrlBlindIndex: urlIdx, IsContact: 0, IsBlocked: 0},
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
				urlCT, urlNonce, urlIdx, _ := st.EncryptPeerBaseURL("https://pending.example.com")
				return sqlcgen.Peer{ID: 42, BaseUrlCiphertext: urlCT, BaseUrlNonce: urlNonce, BaseUrlBlindIndex: urlIdx, IsContact: 0, IsBlocked: 0},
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
		time.Sleep(150 * time.Millisecond) //nolint:forbidigo // advances synctest fake clock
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
	outcome := auth.VerifyOutcome(
		t.Context(),
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, out proto.Message) (*VerifiedPeer, error) {
				calls.Add(1)
				if req, ok := out.(*wicketv1.DeliverMessageRequest); ok {
					req.MessageId = "bootstrapped-id"
				}
				return &VerifiedPeer{
					KeyID:     id.keyID,
					SuiteID:   id.suiteID,
					PublicKey: id.pub,
					BaseURL:   "https://joiner.example.com",
				}, nil
			},
		},
		&dst,
	)
	boot, ok := outcome.(AuthBootstrapped)
	if !ok {
		t.Fatalf("VerifyOutcome with OnUnknownKey = %T (%+v), want AuthBootstrapped", outcome, outcome)
	}
	if boot.Peer.KeyID != id.keyID || dst.GetMessageId() != "bootstrapped-id" || calls.Load() != 1 {
		t.Fatalf("unexpected result: outcome=%+v message_id=%q calls=%d", boot, dst.GetMessageId(), calls.Load())
	}

	// Verify() wrapper still succeeds for bootstrapped peers.
	var dstUnset wicketv1.DeliverMessageRequest
	gotUnset, unsetErr := auth.Verify(
		t.Context(),
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		VerifyOptions{
			OnUnknownKey: func(_ context.Context, _ *wicketv1.SignedEnvelope, out proto.Message) (*VerifiedPeer, error) {
				if req, ok := out.(*wicketv1.DeliverMessageRequest); ok {
					req.MessageId = "forced-bootstrap"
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
		t.Fatalf("Verify with OnUnknownKey failed: %v", unsetErr)
	}
	if gotUnset.KeyID != id.keyID || dstUnset.GetMessageId() != "forced-bootstrap" {
		t.Fatalf("unexpected result: peer=%+v message_id=%q", gotUnset, dstUnset.GetMessageId())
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
				urlCT, urlNonce, urlIdx, _ := st.EncryptPeerBaseURL("https://recheck.example.com")
				nameCT, nameNonce, _ := st.EncryptPeerDisplayName(urlIdx, "Peer")
				pRow, pErr := q.InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
					PublicID:                uuid.NewV7().String(),
					BaseUrlCiphertext:       urlCT,
					BaseUrlNonce:            urlNonce,
					BaseUrlBlindIndex:       urlIdx,
					DisplayNameCiphertext:   nameCT,
					DisplayNameNonce:        nameNonce,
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

	// 2. ErrPermanent promotion error maps to CodeUnauthenticated.
	sentinelPerm := errors.New("permanent conflict")
	idPerm := newTestIdentity(t)
	seedPendingPeer(t, st, idPerm, "https://perm.example.com", now.UnixMilli())
	authPerm, err := NewAuthenticator(AuthenticatorConfig{
		Store: st,
		Coder: coder,
		Promoter: stubPromoter{fn: func(_ context.Context, _ string) (sqlcgen.Peer, sqlcgen.PeerKey, error) {
			return sqlcgen.Peer{}, sqlcgen.PeerKey{}, Permanent(sentinelPerm)
		}},
		IsOwnAudience: func(aud string) bool { return aud == testAudience },
		Now:           func() time.Time { return now },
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

func TestAuthenticatorSenderBaseURLHintDoesNotExhaustPreDialLimiter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://alice.example.com"),
	)

	k1 := newTestIdentity(t)
	seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	var calls atomic.Int64
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if err := proto.Unmarshal(body, &gskReq); err != nil {
			return nil, err
		}
		calls.Add(1)
		sig, err := peercrypto.SignServerKeyProof(reg, k1.suiteID, k1.priv, "https://alice.example.com", gskReq.GetNonce())
		if err != nil {
			return nil, err
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:   k1.suiteID,
			PublicKey: k1.pub,
			BaseUrl:   "https://alice.example.com",
			Signature: sig,
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(6, 2),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attacker floods with distinct fake keys carrying Alice's sender_base_url hint.
	// The first call dials GetServerKey (populates posCache and mismatchCache) and
	// returns permanent CodeUnauthenticated; subsequent calls hit the stale posCache
	// and return retryable CodeUnavailable without dialing or consuming preDialLimiter.
	for i := range 5 {
		fake := newTestIdentity(t)
		env := signDeliverMessage(t, coder, fake, testAudience, fmt.Sprintf("spoof-%d", i))
		var dst wicketv1.DeliverMessageRequest
		_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
		wantCode := connect.CodeUnavailable
		if i == 0 {
			wantCode = connect.CodeUnauthenticated
		}
		if connect.CodeOf(vErr) != wantCode {
			t.Fatalf("spoof %d code = %v, want %v (err=%v)", i, connect.CodeOf(vErr), wantCode, vErr)
		}
		if i > 0 && peerclient.IsPermanentPeerError(vErr) {
			t.Fatalf("spoof %d posCache miss must be retryable, got permanent err=%v", i, vErr)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("GetServerKey calls = %d, want 1 (positive cache should absorb spoofed hints)", got)
	}
}

func TestAuthenticatorRotationWithinPositiveCacheTTLIsRetryable(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://alice.example.com"),
	)

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	var rotated atomic.Bool
	var calls atomic.Int64
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if err := proto.Unmarshal(body, &gskReq); err != nil {
			return nil, err
		}
		calls.Add(1)
		active := k1
		var chain []*wicketv1.KeyRotationStatement
		if rotated.Load() {
			active = k2
			stmt, stmtErr := peercrypto.SignKeyRotationStatement(reg, k1.suiteID, k1.keyID, k1.priv, k2.pub, k2.priv, nowFn().UnixMilli())
			if stmtErr != nil {
				return nil, stmtErr
			}
			chain = []*wicketv1.KeyRotationStatement{stmt}
		}
		sig, err := peercrypto.SignServerKeyProof(reg, active.suiteID, active.priv, "https://alice.example.com", gskReq.GetNonce())
		if err != nil {
			return nil, err
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:       active.suiteID,
			PublicKey:     active.pub,
			BaseUrl:       "https://alice.example.com",
			Signature:     sig,
			RotationChain: chain,
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(6, 2),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Populate posCache with k1.
	if _, err := pc.FetchVerifiedServerKey(t.Context(), "https://alice.example.com", k1.keyID); err != nil {
		t.Fatalf("seed posCache: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}

	// Alice rotates k1 -> k2 within the 30s posCache TTL.
	rotated.Store(true)
	advance(5 * time.Second)
	rotEnv := signDeliverMessage(t, coder, k2, testAudience, "after-rotate")
	var dst wicketv1.DeliverMessageRequest
	if _, vErr := auth.Verify(t.Context(), rotEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(vErr) != connect.CodeUnavailable || peerclient.IsPermanentPeerError(vErr) {
		t.Fatalf("rotation within posCache TTL err = %v (code=%v), want retryable CodeUnavailable", vErr, connect.CodeOf(vErr))
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls during posCache TTL = %d, want 1", got)
	}

	// Once posCache expires, retry catches up k1 -> k2 and accepts the delivery.
	advance(peerclient.DefaultPositiveCacheTTL)
	vp, vErr := auth.Verify(t.Context(), rotEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if vErr != nil {
		t.Fatalf("retry after posCache expiry failed: %v", vErr)
	}
	if vp.KeyID != k2.keyID {
		t.Fatalf("verified key = %q, want %q", vp.KeyID, k2.keyID)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls after posCache expiry = %d, want 2", got)
	}
}

func TestAuthenticatorNegativeCacheSkipsPreDialLimiter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://alice.example.com"),
	)

	k1 := newTestIdentity(t)
	seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	var calls atomic.Int64
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("network down")
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(1, 1),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// First unknown key spends the single preDialLimiter token and populates negCache.
	var dst wicketv1.DeliverMessageRequest
	first := signDeliverMessage(t, coder, newTestIdentity(t), testAudience, "first")
	if _, vErr := auth.Verify(t.Context(), first, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(vErr) != connect.CodeUnavailable {
		t.Fatalf("first err code = %v, want Unavailable", connect.CodeOf(vErr))
	}
	// Subsequent spoofed hints short-circuit on negCache before preDialLimiter (must not return ResourceExhausted).
	for i := range 5 {
		env := signDeliverMessage(t, coder, newTestIdentity(t), testAudience, fmt.Sprintf("neg-%d", i))
		if _, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(vErr) != connect.CodeUnavailable {
			t.Fatalf("neg hint %d code = %v, want Unavailable (not ResourceExhausted)", i, connect.CodeOf(vErr))
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("GetServerKey calls = %d, want 1", got)
	}
}

func TestAuthenticatorConcurrentRotateKeyDuringCatchup(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://alice.example.com"),
	)

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	stmt, err := peercrypto.SignKeyRotationStatement(reg, k1.suiteID, k1.keyID, k1.priv, k2.pub, k2.priv, now.UnixMilli())
	if err != nil {
		t.Fatalf("SignKeyRotationStatement: %v", err)
	}
	hops, err := peercrypto.VerifyRotationChain(reg, k1.suiteID, k1.pub, []*wicketv1.KeyRotationStatement{stmt}, k2.keyID)
	if err != nil {
		t.Fatalf("VerifyRotationChain: %v", err)
	}

	var calls atomic.Int64
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if unmarshalErr := proto.Unmarshal(body, &gskReq); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		calls.Add(1)

		// Simulate an inbound RotateKey committing k1 -> k2 concurrently while
		// performRotationCatchup is waiting on GetServerKey.
		ctx := req.Context()
		if txErr := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
			_, applyErr := ApplyVerifiedRotationTx(ctx, st, q, peerRow.ID, peerRow.PublicID, hops, now.UnixMilli())
			return applyErr
		}); txErr != nil {
			return nil, txErr
		}

		// Return k2 with no rotation chain so catch-up can only succeed via
		// the post-fetch lookupExistingPinnedKey re-check.
		sig, sigErr := peercrypto.SignServerKeyProof(reg, k2.suiteID, k2.priv, "https://alice.example.com", gskReq.GetNonce())
		if sigErr != nil {
			return nil, sigErr
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:   k2.suiteID,
			PublicKey: k2.pub,
			BaseUrl:   "https://alice.example.com",
			Signature: sig,
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(6, 2),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	rotEnv := signDeliverMessage(t, coder, k2, testAudience, "concurrent-rotate")
	var dst wicketv1.DeliverMessageRequest
	vp, vErr := auth.Verify(t.Context(), rotEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if vErr != nil {
		t.Fatalf("Verify failed despite concurrent RotateKey pinning k2: %v", vErr)
	}
	if vp.KeyID != k2.keyID || vp.PeerID != peerRow.ID {
		t.Fatalf("unexpected verified peer: got peer=%d key=%q, want peer=%d key=%q", vp.PeerID, vp.KeyID, peerRow.ID, k2.keyID)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("GetServerKey calls = %d, want 1", got)
	}
}

func TestAuthenticatorBlockedPeerHidesBlockStatusInRotationCatchup(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://blocked.example.com"),
	)

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	seedPeer(t, st, k1, "https://blocked.example.com", false, true, now.UnixMilli())

	var calls atomic.Int64
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unexpected outbound request")
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(6, 2),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	env := signDeliverMessage(t, coder, k2, testAudience, "from-blocked-rotated")
	var dst wicketv1.DeliverMessageRequest
	_, vErr := auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if connect.CodeOf(vErr) != connect.CodeUnauthenticated {
		t.Fatalf("blocked peer rotation catchup code = %v (err=%v), want Unauthenticated", connect.CodeOf(vErr), vErr)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 outbound GetServerKey calls for blocked peer, got %d", calls.Load())
	}
}

func TestAuthenticatorRotationCatchupDoubleRotationInFlightK2(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://alice.example.com"),
	)

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	k3 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	stmt12, err := peercrypto.SignKeyRotationStatement(reg, k1.suiteID, k1.keyID, k1.priv, k2.pub, k2.priv, now.UnixMilli()+1)
	if err != nil {
		t.Fatalf("SignKeyRotationStatement k1->k2: %v", err)
	}
	stmt23, err := peercrypto.SignKeyRotationStatement(reg, k2.suiteID, k2.keyID, k2.priv, k3.pub, k3.priv, now.UnixMilli()+2)
	if err != nil {
		t.Fatalf("SignKeyRotationStatement k2->k3: %v", err)
	}

	var calls atomic.Int64
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if unmarshalErr := proto.Unmarshal(body, &gskReq); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		calls.Add(1)

		// Remote server has already rotated to K3 and serves chain [K1->K2, K2->K3].
		sig, sigErr := peercrypto.SignServerKeyProof(reg, k3.suiteID, k3.priv, "https://alice.example.com", gskReq.GetNonce())
		if sigErr != nil {
			return nil, sigErr
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:       k3.suiteID,
			PublicKey:     k3.pub,
			BaseUrl:       "https://alice.example.com",
			Signature:     sig,
			RotationChain: []*wicketv1.KeyRotationStatement{stmt12, stmt23},
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       reg,
		PeerClient:     pc,
		PreDialLimiter: edge.NewLimiter(6, 2),
		IsOwnAudience:  NewAudienceMatcher(testAudience),
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Envelope was signed with K2 while remote has already moved on to K3.
	envK2 := signDeliverMessage(t, coder, k2, testAudience, "in-flight-k2")
	var dst wicketv1.DeliverMessageRequest
	vp, vErr := auth.Verify(t.Context(), envK2, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
	if vErr != nil {
		t.Fatalf("Verify(K2 when remote on K3): %v", vErr)
	}
	if vp.KeyID != k2.keyID || vp.PeerID != peerRow.ID {
		t.Fatalf("unexpected verified peer: got peer=%d key=%q, want peer=%d key=%q", vp.PeerID, vp.KeyID, peerRow.ID, k2.keyID)
	}
	if calls.Load() != 1 {
		t.Fatalf("GetServerKey calls = %d, want 1", calls.Load())
	}

	// K2 must now be pinned in peer_keys.
	pinnedK2, lookupErr := st.Reader().GetPeerWithKeyByKeyID(t.Context(), k2.keyID)
	if lookupErr != nil {
		t.Fatalf("expected K2 to be pinned in peer_keys: %v", lookupErr)
	}
	if pinnedK2.PeerID != peerRow.ID {
		t.Fatalf("pinned K2 peer_id = %d, want %d", pinnedK2.PeerID, peerRow.ID)
	}
}
