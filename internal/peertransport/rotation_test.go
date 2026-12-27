package peertransport

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestGracePeriodEnforcement(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(nowFn))

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	hops := []peercrypto.VerifiedRotation{
		{
			SuiteID:         k2.suiteID,
			OldKeyID:        k1.keyID,
			NewKeyID:        k2.keyID,
			NewPublicKey:    k2.pub,
			RotatedAtUnixMs: now.UnixMilli(),
		},
	}
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, hops, now.UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		IsOwnAudience: NewAudienceMatcher(testAudience),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Just before 7 days: K1 is still accepted.
	now = now.Add(peercrypto.KeyRotationGracePeriod - time.Millisecond)
	var dst wicketv1.DeliverMessageRequest
	env := signDeliverMessage(t, coder, k1, testAudience, "grace-ok")
	if _, err = auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); err != nil {
		t.Fatalf("expected K1 accepted within grace period, got %v", err)
	}

	// Past 7 days: K1 is rejected with Unauthenticated.
	now = now.Add(2 * time.Millisecond)
	envExpired := signDeliverMessage(t, coder, k1, testAudience, "grace-expired")
	if _, err = auth.Verify(t.Context(), envExpired, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected K1 rejected with Unauthenticated after grace period, got %v", err)
	}

	// K2 continues to be accepted after K1 expires.
	envK2 := signDeliverMessage(t, coder, k2, testAudience, "k2-ok")
	if _, err = auth.Verify(t.Context(), envK2, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); err != nil {
		t.Fatalf("expected K2 accepted after grace period, got %v", err)
	}
}

func TestRotationCatchupSingleflightAndRejection(t *testing.T) {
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
	// Create a DM conversation so the quiet chat event is emitted.
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		conv, err := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now.UnixMilli(),
			UpdatedAt: now.UnixMilli(),
		})
		if err != nil {
			return err
		}
		return q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         peerRow.ID,
			CreatedAt:      now.UnixMilli(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	stmt, err := peercrypto.SignKeyRotationStatement(reg, k1.suiteID, k1.keyID, k1.priv, k2.pub, k2.priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	var serveChain atomic.Bool
	serveChain.Store(true)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if unmErr := proto.Unmarshal(body, &gskReq); unmErr != nil {
			return nil, unmErr
		}
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		sig, signErr := peercrypto.SignServerKeyProof(reg, k2.suiteID, k2.priv, "https://alice.example.com", gskReq.GetNonce())
		if signErr != nil {
			return nil, signErr
		}
		resp := &wicketv1.GetServerKeyResponse{
			SuiteId:   k2.suiteID,
			PublicKey: k2.pub,
			BaseUrl:   "https://alice.example.com",
			Signature: sig,
		}
		if serveChain.Load() {
			resp.RotationChain = []*wicketv1.KeyRotationStatement{stmt}
		}
		respBytes, _ := proto.Marshal(resp)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		Registry:      reg,
		PeerClient:    pc,
		IsOwnAudience: NewAudienceMatcher(testAudience),
		Now:           nowFn,
		Logger:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two concurrent deliveries signed by K2 trigger a single GetServerKey call.
	env1 := signDeliverMessage(t, coder, k2, testAudience, "msg-1")
	env2 := signDeliverMessage(t, coder, k2, testAudience, "msg-2")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, env := range []*wicketv1.SignedEnvelope{env1, env2} {
		wg.Go(func() {
			var dst wicketv1.DeliverMessageRequest
			_, errs[i] = auth.Verify(t.Context(), env, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst)
		})
	}
	<-started
	close(release)
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("verify[%d] failed: %v", i, e)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("GetServerKey calls = %d, want 1 (singleflight)", got)
	}
	if !strings.Contains(logs.String(), "rotate_key_catchup_result") {
		t.Fatalf("expected rotate_key_catchup_result log, got %q", logs.String())
	}

	conv, err := st.Reader().GetDMConversationByPeerID(t.Context(), peerRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := st.Reader().ListMessages(t.Context(), sqlcgen.ListMessagesParams{ConversationID: conv.ID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || events.DecodeSystemEvent(msgs[0].SystemEventJson).GetType() != events.SystemEventPeerKeyRotated {
		t.Fatalf("expected 1 peer_key_rotated system message, got %+v", msgs)
	}

	// Unknown sender_base_url never dials GetServerKey.
	unknownCoder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(reg),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL("https://stranger.example.com"),
	)
	kUnknown := newTestIdentity(t)
	var dst wicketv1.DeliverMessageRequest
	strangerEnv := signDeliverMessage(t, unknownCoder, kUnknown, testAudience, "stranger")
	if _, err = auth.Verify(t.Context(), strangerEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("stranger env = %v, want Unauthenticated", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("stranger dialed GetServerKey: calls=%d, want 1", got)
	}

	// Unlinked rotation chain (K3 with empty chain) is rejected once posCache expires
	// (while cached, unknown keys return retryable CodeUnavailable instead of permanently failing).
	k3 := newTestIdentity(t)
	serveChain.Store(false)
	envK3 := signDeliverMessage(t, coder, k3, testAudience, "unlinked")
	if _, err = auth.Verify(t.Context(), envK3, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("unlinked K3 during posCache TTL = %v, want Unavailable", err)
	}
	now = now.Add(peerclient.DefaultPositiveCacheTTL)
	envK3AfterTTL := signDeliverMessage(t, coder, k3, testAudience, "unlinked-after-ttl")
	if _, err = auth.Verify(t.Context(), envK3AfterTTL, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unlinked K3 after posCache TTL = %v, want Unauthenticated", err)
	}
	if _, err = st.Reader().GetPeerKeyByKeyID(t.Context(), k3.keyID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unlinked K3 must not be persisted, got err=%v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestApplyVerifiedRotationTxRejectsRetiredOldKeyAndCatchupAnchorsActive(t *testing.T) {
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
	k4 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	// Valid multi-hop chain starting from active K1 succeeds.
	chainHops := []peercrypto.VerifiedRotation{
		{SuiteID: k2.suiteID, OldKeyID: k1.keyID, NewKeyID: k2.keyID, NewPublicKey: k2.pub, RotatedAtUnixMs: now.UnixMilli()},
		{SuiteID: k3.suiteID, OldKeyID: k2.keyID, NewKeyID: k3.keyID, NewPublicKey: k3.pub, RotatedAtUnixMs: now.UnixMilli() + 10},
	}
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, chainHops, now.UnixMilli())
		return err
	}); err != nil {
		t.Fatalf("valid multi-hop ApplyVerifiedRotationTx failed: %v", err)
	}

	// Idempotent redelivery of already-pinned K1 -> K2 succeeds despite K1 being retired.
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		res, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, chainHops[:1], now.UnixMilli()+20)
		if err == nil && res.NewlyPinned {
			return errors.New("expected NewlyPinned=false on idempotent redelivery")
		}
		return err
	}); err != nil {
		t.Fatalf("idempotent redelivery failed: %v", err)
	}

	// Forking an unpinned K4 from retired K1 must be rejected with ErrRotationOldKeyRetired.
	forkHops := []peercrypto.VerifiedRotation{
		{SuiteID: k4.suiteID, OldKeyID: k1.keyID, NewKeyID: k4.keyID, NewPublicKey: k4.pub, RotatedAtUnixMs: now.UnixMilli() + 30},
	}
	if err := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		_, err := ApplyVerifiedRotationTx(t.Context(), st, q, peerRow.ID, peerRow.PublicID, forkHops, now.UnixMilli()+30)
		return err
	}); !errors.Is(err, ErrRotationOldKeyRetired) {
		t.Fatalf("fork from retired K1 = %v, want ErrRotationOldKeyRetired", err)
	}
	if _, err := st.Reader().GetPeerKeyByKeyID(t.Context(), k4.keyID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("forked K4 must not be persisted, got err=%v", err)
	}

	// Rotation catch-up must NOT anchor a chain at retired K1.
	forkStmt, err := peercrypto.SignKeyRotationStatement(reg, k1.suiteID, k1.keyID, k1.priv, k4.pub, k4.priv, now.UnixMilli()+30)
	if err != nil {
		t.Fatal(err)
	}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if unmErr := proto.Unmarshal(body, &gskReq); unmErr != nil {
			return nil, unmErr
		}
		sig, signErr := peercrypto.SignServerKeyProof(reg, k4.suiteID, k4.priv, "https://alice.example.com", gskReq.GetNonce())
		if signErr != nil {
			return nil, signErr
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:       k4.suiteID,
			PublicKey:     k4.pub,
			BaseUrl:       "https://alice.example.com",
			Signature:     sig,
			RotationChain: []*wicketv1.KeyRotationStatement{forkStmt},
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/proto"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
			Request:    req,
		}, nil
	})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		Registry:      reg,
		PeerClient:    peerclient.New(peerclient.Config{Transport: rt, Now: nowFn}),
		IsOwnAudience: NewAudienceMatcher(testAudience),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	var dst wicketv1.DeliverMessageRequest
	envK4 := signDeliverMessage(t, coder, k4, testAudience, "fork-k4")
	if _, err = auth.Verify(t.Context(), envK4, wicketv1connect.PeerServiceDeliverMessageProcedure, VerifyOptions{}, &dst); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("catch-up anchored at retired K1 = %v, want Unauthenticated", err)
	}
	if _, err = st.Reader().GetPeerKeyByKeyID(t.Context(), k4.keyID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("catch-up must not persist forked K4, got err=%v", err)
	}
}

func TestSignedPeerCallWithResolverRotatedResponse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	const ownURL = "https://alice.example.com"
	const peerURL = "https://bob.example.com"
	localID := newTestIdentity(t)
	bobK1 := newTestIdentity(t)
	bobK2 := newTestIdentity(t)
	bobUnlinked := newTestIdentity(t)

	peerRow := seedPeer(t, st, bobK1, peerURL, true, false, now.UnixMilli())
	peerKey := sqlcgen.PeerKey{
		PeerID:    peerRow.ID,
		SuiteID:   bobK1.suiteID,
		KeyID:     bobK1.keyID,
		PublicKey: bobK1.pub,
	}
	localKey := store.ServerKey{
		SuiteID:    localID.suiteID,
		KeyID:      localID.keyID,
		PublicKey:  localID.pub,
		PrivateKey: localID.priv,
	}

	stmt12, err := peercrypto.SignKeyRotationStatement(reg, bobK1.suiteID, bobK1.keyID, bobK1.priv, bobK2.pub, bobK2.priv, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	var serveUnlinked atomic.Bool
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var gskReq wicketv1.GetServerKeyRequest
		body, _ := io.ReadAll(req.Body)
		if unmErr := proto.Unmarshal(body, &gskReq); unmErr != nil {
			return nil, unmErr
		}
		active := bobK2
		chain := []*wicketv1.KeyRotationStatement{stmt12}
		if serveUnlinked.Load() {
			active = bobUnlinked
			chain = nil
		}
		sig, signErr := peercrypto.SignServerKeyProof(reg, active.suiteID, active.priv, peerURL, gskReq.GetNonce())
		if signErr != nil {
			return nil, signErr
		}
		respBytes, _ := proto.Marshal(&wicketv1.GetServerKeyResponse{
			SuiteId:       active.suiteID,
			PublicKey:     active.pub,
			BaseUrl:       peerURL,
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
		Store:         st,
		Coder:         coder,
		Registry:      reg,
		PeerClient:    pc,
		IsOwnAudience: NewAudienceMatcher(ownURL),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeResp := func(t *testing.T, reqEnv *wicketv1.SignedEnvelope, signer testIdentity, msgID string) *wicketv1.SignedEnvelope {
		t.Helper()
		reqHash, hashErr := peercrypto.RequestHash(reqEnv, wicketv1connect.PeerServiceDeliverMessageProcedure)
		if hashErr != nil {
			t.Fatal(hashErr)
		}
		env, signErr := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverMessageProcedure,
			peercrypto.DirectionResponse,
			signer.suiteID,
			signer.keyID,
			signer.priv,
			ownURL,
			reqHash,
			&wicketv1.DeliverMessageResponse{MessageId: msgID},
		)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return env
	}

	req := &wicketv1.DeliverMessageRequest{
		MessageId: "m1",
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuitePQXDHDR,
			Header:      []byte{1, 2, 3},
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 32),
		},
		SentAtUnixMs: now.UnixMilli(),
	}
	var resp wicketv1.DeliverMessageResponse

	// Unlinked rotated key fails permanently.
	serveUnlinked.Store(true)
	err = SignedPeerCallWithResolver(
		t.Context(),
		pc,
		coder,
		NewAudienceMatcher(ownURL),
		peerURL,
		peerKey,
		localKey,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		req,
		&resp,
		func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return makeResp(t, env, bobUnlinked, "m1"), nil
		},
		auth.ResolveResponseKey,
	)
	if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
		t.Fatalf("unlinked response key err = %v, want ErrPermanent + ErrInvalidResponse", err)
	}

	// Valid rotated key K2 (chained from K1) succeeds and pins K2.
	serveUnlinked.Store(false)
	err = SignedPeerCallWithResolver(
		t.Context(),
		pc,
		coder,
		NewAudienceMatcher(ownURL),
		peerURL,
		peerKey,
		localKey,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		req,
		&resp,
		func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return makeResp(t, env, bobK2, "m1"), nil
		},
		auth.ResolveResponseKey,
	)
	if err != nil {
		t.Fatalf("SignedPeerCallWithResolver with rotated K2 failed: %v", err)
	}
	if resp.GetMessageId() != "m1" {
		t.Fatalf("resp.MessageId = %q, want m1", resp.GetMessageId())
	}
	if _, err = st.Reader().GetPeerKeyByKeyID(t.Context(), bobK2.keyID); err != nil {
		t.Fatalf("expected bob K2 pinned after response catch-up: %v", err)
	}
}

func TestResolvePeerKeyForRotationRejectsMismatchedBaseURL(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	st := newTestStore(t)
	reg := peercrypto.DefaultRegistry()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithRegistry(reg), peercrypto.WithClock(nowFn))

	k1 := newTestIdentity(t)
	k2 := newTestIdentity(t)
	peerRow := seedPeer(t, st, k1, "https://alice.example.com", true, false, now.UnixMilli())

	var calls atomic.Int64
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("must not dial mismatched base_url")
	})
	auth, err := NewAuthenticator(AuthenticatorConfig{
		Store:         st,
		Coder:         coder,
		Registry:      reg,
		PeerClient:    peerclient.New(peerclient.Config{Transport: rt, Now: nowFn}),
		IsOwnAudience: NewAudienceMatcher(testAudience),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = auth.ResolvePeerKeyForRotation(t.Context(), peerRow.ID, "https://evil.example.com", k2.keyID, k2.suiteID)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("ResolvePeerKeyForRotation mismatched URL code = %v, want PermissionDenied (err=%v)", connect.CodeOf(err), err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("GetServerKey calls = %d, want 0", got)
	}
}
