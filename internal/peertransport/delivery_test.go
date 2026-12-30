package peertransport

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestErrPermanentAndPermanent(t *testing.T) {
	t.Parallel()

	if err := Permanent(nil); err != nil {
		t.Fatalf("Permanent(nil) = %v, want nil", err)
	}

	inner := errors.New("bad payload")
	wrapped := Permanent(inner)
	if !errors.Is(wrapped, ErrPermanent) {
		t.Fatalf("errors.Is(wrapped, ErrPermanent) = false, want true")
	}
	if !errors.Is(wrapped, inner) {
		t.Fatalf("errors.Is(wrapped, inner) = false, want true")
	}
}

func TestNewAudienceMatcher(t *testing.T) {
	t.Parallel()

	match := NewAudienceMatcher("https://ALICE.EXAMPLE.COM:443/")
	cases := []struct {
		name string
		aud  string
		want bool
	}{
		{"exact_normalized", "https://alice.example.com", true},
		{"trailing_slash", "https://alice.example.com/", true},
		{"uppercase_and_default_port", "https://ALICE.EXAMPLE.COM:443/", true},
		{"different_host", "https://bob.example.com", false},
		{"different_port", "https://alice.example.com:8443", false},
		{"http_scheme", "http://alice.example.com", false},
		{"with_path", "https://alice.example.com/path", false},
		{"with_query", "https://alice.example.com?a=1", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := match(tc.aud); got != tc.want {
				t.Fatalf("match(%q) = %v, want %v", tc.aud, got, tc.want)
			}
		})
	}

	invalid := NewAudienceMatcher("http://insecure.example.com")
	if invalid("http://insecure.example.com") {
		t.Fatal("invalid publicURL matcher must fail closed")
	}
}

func TestEqualJitterBackoff(t *testing.T) {
	t.Parallel()

	base := 2 * time.Second
	capDelay := 10 * time.Second

	for range 20 {
		d := EqualJitterBackoff(0, base, capDelay)
		if d < base/2 || d >= base {
			t.Fatalf("attempt 0 backoff = %v, want in [%v, %v)", d, base/2, base)
		}
		d = EqualJitterBackoff(3, base, capDelay)
		if d < 4*time.Second || d >= 8*time.Second {
			t.Fatalf("attempt 3 backoff = %v, want in [4s, 8s)", d)
		}
		d = EqualJitterBackoff(100, base, capDelay)
		if d < capDelay/2 || d >= capDelay {
			t.Fatalf("attempt 100 backoff = %v, want in [%v, %v)", d, capDelay/2, capDelay)
		}
	}
}

type fakeRow struct {
	id     int64
	peerID int64
}

func TestDeliveryEngineValidationAndDefaults(t *testing.T) {
	t.Parallel()

	noopList := func(context.Context, int64, int64, int64) ([]fakeRow, error) { return nil, nil }
	noopNext := func(context.Context) (int64, bool) { return 0, false }
	noopID := func(r fakeRow) int64 { return r.id }
	noopDeliver := func(context.Context, fakeRow) DeliveryOutcome { return DeliveryNoOp }

	if _, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		NextAttemptAt: noopNext,
		RowKey:        noopID,
		PeerID:        noopID,
		Deliver:       noopDeliver,
	}); err == nil {
		t.Fatal("expected error when ListDue is nil")
	}
	if _, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		ListDue: noopList,
		RowKey:  noopID,
		PeerID:  noopID,
		Deliver: noopDeliver,
	}); err == nil {
		t.Fatal("expected error when NextAttemptAt is nil")
	}
	if _, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		ListDue:       noopList,
		NextAttemptAt: noopNext,
		PeerID:        noopID,
		Deliver:       noopDeliver,
	}); err == nil {
		t.Fatal("expected error when RowKey is nil")
	}
	if _, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		ListDue:       noopList,
		NextAttemptAt: noopNext,
		RowKey:        noopID,
		PeerID:        noopID,
	}); err == nil {
		t.Fatal("expected error when Deliver is nil")
	}

	engNoPeer, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		ListDue:            noopList,
		NextAttemptAt:      noopNext,
		RowKey:             noopID,
		MaxInFlightPerPeer: 3,
		Deliver:            noopDeliver,
	})
	if err != nil {
		t.Fatalf("NewDeliveryEngine without PeerID: %v", err)
	}
	if engNoPeer.maxInFlightPerPeer != 0 {
		t.Fatalf("maxInFlightPerPeer without PeerID = %d, want 0", engNoPeer.maxInFlightPerPeer)
	}

	eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		ListDue:       noopList,
		NextAttemptAt: noopNext,
		RowKey:        noopID,
		PeerID:        noopID,
		Deliver:       noopDeliver,
	})
	if err != nil {
		t.Fatalf("NewDeliveryEngine: %v", err)
	}
	if eng.maxWorkers != DefaultMaxWorkers {
		t.Fatalf("maxWorkers = %d, want %d", eng.maxWorkers, DefaultMaxWorkers)
	}
	if eng.maxInFlightPerPeer != DefaultMaxInFlightPerPeer {
		t.Fatalf("maxInFlightPerPeer = %d, want %d", eng.maxInFlightPerPeer, DefaultMaxInFlightPerPeer)
	}
	if got := eng.nextSleepDelay(t.Context()); got != DefaultPollInterval {
		t.Fatalf("nextSleepDelay(empty) = %v, want %v", got, DefaultPollInterval)
	}
}

func TestDeliveryEngineNextSleepDelay(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	var nextMs atomic.Int64
	var hasNext atomic.Bool

	eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		PollInterval: 5 * time.Second,
		Now:          func() time.Time { return now },
		ListDue:      func(context.Context, int64, int64, int64) ([]fakeRow, error) { return nil, nil },
		NextAttemptAt: func(context.Context) (int64, bool) {
			return nextMs.Load(), hasNext.Load()
		},
		RowKey:  func(r fakeRow) int64 { return r.id },
		PeerID:  func(r fakeRow) int64 { return r.peerID },
		Deliver: func(context.Context, fakeRow) DeliveryOutcome { return DeliveryNoOp },
	})
	if err != nil {
		t.Fatalf("NewDeliveryEngine: %v", err)
	}

	if got := eng.nextSleepDelay(t.Context()); got != 5*time.Second {
		t.Fatalf("empty queue delay = %v, want 5s", got)
	}

	hasNext.Store(true)
	nextMs.Store(now.Add(1500 * time.Millisecond).UnixMilli())
	if got := eng.nextSleepDelay(t.Context()); got != 1500*time.Millisecond {
		t.Fatalf("future row delay = %v, want 1.5s", got)
	}

	nextMs.Store(now.Add(30 * time.Second).UnixMilli())
	if got := eng.nextSleepDelay(t.Context()); got != 5*time.Second {
		t.Fatalf("clamped future delay = %v, want 5s", got)
	}

	nextMs.Store(now.Add(-time.Second).UnixMilli())
	if got := eng.nextSleepDelay(t.Context()); got != 5*time.Second {
		t.Fatalf("past-due delay = %v, want 5s (avoid busy-spin)", got)
	}
}

func TestDeliveryEngineFairnessPerPeerCapWakeAndDrain(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		rows := []fakeRow{
			{id: 1, peerID: 100},
			{id: 2, peerID: 100},
			{id: 3, peerID: 100},
			{id: 4, peerID: 100},
			{id: 5, peerID: 200},
		}

		var peer100Active atomic.Int32
		var peer100Max atomic.Int32
		var totalActive atomic.Int32
		var totalMax atomic.Int32
		peer100Two := make(chan struct{})
		release100 := make(chan struct{})
		peer200Done := make(chan struct{}, 1)
		var exited atomic.Bool
		var finishedInFlight atomic.Bool

		eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
			Name:               "test",
			MaxWorkers:         3,
			MaxInFlightPerPeer: 2,
			PollInterval:       time.Hour,
			ListDue: func(_ context.Context, _ int64, perPeerLimit int64, rowLimit int64) ([]fakeRow, error) {
				if perPeerLimit != 2 {
					t.Errorf("perPeerLimit = %d, want 2", perPeerLimit)
				}
				if rowLimit <= 0 {
					t.Errorf("rowLimit = %d, want > 0", rowLimit)
				}
				mu.Lock()
				defer mu.Unlock()
				out := make([]fakeRow, 0, len(rows))
				perPeer := make(map[int64]int64)
				for _, r := range rows {
					if perPeer[r.peerID] >= perPeerLimit {
						continue
					}
					perPeer[r.peerID]++
					out = append(out, r)
					if int64(len(out)) >= rowLimit {
						break
					}
				}
				return out, nil
			},
			NextAttemptAt: func(context.Context) (int64, bool) {
				mu.Lock()
				defer mu.Unlock()
				if len(rows) == 0 {
					return 0, false
				}
				return 0, true
			},
			RowKey: func(r fakeRow) int64 { return r.id },
			PeerID: func(r fakeRow) int64 { return r.peerID },
			Deliver: func(_ context.Context, r fakeRow) DeliveryOutcome {
				tCur := totalActive.Add(1)
				for {
					prev := totalMax.Load()
					if tCur <= prev || totalMax.CompareAndSwap(prev, tCur) {
						break
					}
				}
				defer totalActive.Add(-1)

				if r.peerID == 200 {
					mu.Lock()
					for i, cur := range rows {
						if cur.id == r.id {
							rows = append(rows[:i], rows[i+1:]...)
							break
						}
					}
					mu.Unlock()
					select {
					case peer200Done <- struct{}{}:
					default:
					}
					return DeliverySucceeded
				}

				pCur := peer100Active.Add(1)
				for {
					prev := peer100Max.Load()
					if pCur <= prev || peer100Max.CompareAndSwap(prev, pCur) {
						break
					}
				}
				if pCur == 2 {
					select {
					case <-peer100Two:
					default:
						close(peer100Two)
					}
				}
				<-release100
				peer100Active.Add(-1)
				finishedInFlight.Store(true)
				return DeliveryNoOp
			},
		})
		if err != nil {
			t.Fatalf("NewDeliveryEngine: %v", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			eng.Run(ctx)
			exited.Store(true)
		}()

		select {
		case <-peer100Two:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for 2 peer-100 deliveries")
		}

		select {
		case <-peer200Done:
		case <-time.After(5 * time.Second):
			t.Fatal("peer 200 was starved by peer 100")
		}

		if got := peer100Max.Load(); got > 2 {
			t.Fatalf("peer100Max = %d, want <= 2", got)
		}
		if got := totalMax.Load(); got > 3 {
			t.Fatalf("totalMax = %d, want <= 3", got)
		}

		// Verify Run waits for in-flight deliveries before returning on cancel.
		cancel()
		synctest.Wait()
		if exited.Load() {
			t.Fatal("Run exited while in-flight deliveries were still blocked")
		}
		close(release100)
		<-done
		if !finishedInFlight.Load() {
			t.Fatal("expected in-flight delivery to finish before Run returned")
		}
	})
}

func TestDeliveryEngineWakeFromIdle(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		rows := make([]fakeRow, 0, 1)
		delivered := make(chan int64, 1)

		eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
			Name:               "wake-test",
			MaxWorkers:         2,
			MaxInFlightPerPeer: 1,
			PollInterval:       time.Hour,
			ListDue: func(_ context.Context, _ int64, _ int64, _ int64) ([]fakeRow, error) {
				mu.Lock()
				defer mu.Unlock()
				out := make([]fakeRow, len(rows))
				copy(out, rows)
				return out, nil
			},
			NextAttemptAt: func(context.Context) (int64, bool) {
				mu.Lock()
				defer mu.Unlock()
				if len(rows) == 0 {
					return 0, false
				}
				return 0, true
			},
			RowKey: func(r fakeRow) int64 { return r.id },
			PeerID: func(r fakeRow) int64 { return r.peerID },
			Deliver: func(_ context.Context, r fakeRow) DeliveryOutcome {
				mu.Lock()
				rows = nil
				mu.Unlock()
				delivered <- r.id
				return DeliverySucceeded
			},
		})
		if err != nil {
			t.Fatalf("NewDeliveryEngine: %v", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			eng.Run(ctx)
		}()

		// Engine is now blocked idle on its 1-hour timer.
		synctest.Wait()

		mu.Lock()
		rows = append(rows, fakeRow{id: 42, peerID: 300})
		mu.Unlock()

		// Without Wake(), the engine stays parked on its 1-hour poll timer.
		synctest.Wait()
		select {
		case id := <-delivered:
			t.Fatalf("row %d delivered before Wake()", id)
		default:
		}

		eng.Wake()
		synctest.Wait()
		select {
		case id := <-delivered:
			if id != 42 {
				t.Fatalf("delivered id = %d, want 42", id)
			}
		default:
			t.Fatal("Wake() did not trigger immediate delivery")
		}

		cancel()
		synctest.Wait()
		<-done
	})
}

func TestSignedPeerCall(t *testing.T) {
	t.Parallel()

	localID := newTestIdentity(t)
	remoteID := newTestIdentity(t)
	otherID := newTestIdentity(t)
	const ownURL = "https://alice.example.com"
	const peerURL = "https://bob.example.com"

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	pc := peerclient.New(peerclient.Config{Transport: http.DefaultTransport})
	isOwn := NewAudienceMatcher(ownURL)

	peerKey := sqlcgen.PeerKey{
		SuiteID:   remoteID.suiteID,
		KeyID:     remoteID.keyID,
		PublicKey: remoteID.pub,
	}
	localKey := store.ServerKey{
		SuiteID:    localID.suiteID,
		KeyID:      localID.keyID,
		PrivateKey: localID.priv,
		PublicKey:  localID.pub,
	}

	makeSignedResp := func(t *testing.T, reqEnv *wicketv1.SignedEnvelope, signer testIdentity, aud string, reqHash []byte, msgID string, ts time.Time) *wicketv1.SignedEnvelope {
		t.Helper()
		respCoder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return ts }))
		if reqHash == nil {
			var err error
			reqHash, err = peercrypto.RequestHash(reqEnv, wicketv1connect.PeerServiceDeliverMessageProcedure)
			if err != nil {
				t.Fatalf("RequestHash: %v", err)
			}
		}
		env, err := respCoder.SignMessage(
			wicketv1connect.PeerServiceDeliverMessageProcedure,
			peercrypto.DirectionResponse,
			signer.suiteID,
			signer.keyID,
			signer.priv,
			aud,
			reqHash,
			&wicketv1.DeliverMessageResponse{MessageId: msgID},
		)
		if err != nil {
			t.Fatalf("SignMessage resp: %v", err)
		}
		return env
	}

	req := &wicketv1.DeliverMessageRequest{
		MessageId: "msg-1",
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuitePQXDHDR,
			Header:      []byte{1, 2, 3},
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 32),
		},
		SentAtUnixMs: now.UnixMilli(),
	}

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(
			t.Context(),
			pc,
			coder,
			isOwn,
			peerURL,
			peerKey,
			localKey,
			wicketv1connect.PeerServiceDeliverMessageProcedure,
			req,
			&resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				if env.GetAudience() != peerURL {
					t.Errorf("req audience = %q, want %q", env.GetAudience(), peerURL)
				}
				return makeSignedResp(t, env, remoteID, ownURL, nil, "msg-1", now), nil
			},
		)
		if err != nil {
			t.Fatalf("SignedPeerCall: %v", err)
		}
		if resp.GetMessageId() != "msg-1" {
			t.Fatalf("resp.MessageId = %q, want msg-1", resp.GetMessageId())
		}
	})

	t.Run("empty_response_is_permanent", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				var empty *wicketv1.SignedEnvelope
				return empty, nil
			},
		)
		if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
			t.Fatalf("err = %v, want ErrPermanent + ErrInvalidResponse", err)
		}
	})

	t.Run("wrong_key_is_permanent", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return makeSignedResp(t, env, otherID, ownURL, nil, "msg-1", now), nil
			},
		)
		if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
			t.Fatalf("err = %v, want ErrPermanent + ErrInvalidResponse", err)
		}
	})

	t.Run("wrong_audience_is_permanent", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return makeSignedResp(t, env, remoteID, "https://carol.example.com", nil, "msg-1", now), nil
			},
		)
		if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
			t.Fatalf("err = %v, want ErrPermanent + ErrInvalidResponse", err)
		}
	})

	t.Run("wrong_request_hash_is_permanent", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		wrongHash := make([]byte, 32)
		wrongHash[0] = 0xAA
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return makeSignedResp(t, env, remoteID, ownURL, wrongHash, "msg-1", now), nil
			},
		)
		if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
			t.Fatalf("err = %v, want ErrPermanent + ErrInvalidResponse", err)
		}
	})

	t.Run("bad_signature_is_permanent", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				r := makeSignedResp(t, env, remoteID, ownURL, nil, "msg-1", now)
				r.Signature[0] ^= 0xff
				return r, nil
			},
		)
		if !errors.Is(err, ErrPermanent) || !errors.Is(err, peerclient.ErrInvalidResponse) {
			t.Fatalf("err = %v, want ErrPermanent + ErrInvalidResponse", err)
		}
	})

	t.Run("timestamp_out_of_window_is_transient", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(_ wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return makeSignedResp(t, env, remoteID, ownURL, nil, "msg-1", now.Add(-time.Hour)), nil
			},
		)
		if err == nil {
			t.Fatal("expected error for stale response timestamp")
		}
		if errors.Is(err, ErrPermanent) {
			t.Fatalf("stale timestamp should be transient, got permanent err: %v", err)
		}
	})

	t.Run("call_error_passed_through", func(t *testing.T) {
		t.Parallel()
		var resp wicketv1.DeliverMessageResponse
		wantErr := connect.NewError(connect.CodeUnavailable, "down")
		err := SignedPeerCall(t.Context(), pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				return nil, wantErr
			},
		)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
	})

	t.Run("canceled_context_skips_call", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		called := false
		var resp wicketv1.DeliverMessageResponse
		err := SignedPeerCall(ctx, pc, coder, isOwn, peerURL, peerKey, localKey, wicketv1connect.PeerServiceDeliverMessageProcedure, req, &resp,
			func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
				called = true
				return nil, errors.New("should not be called")
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if called {
			t.Fatal("expected remote call to be skipped on canceled context")
		}
	})
}

func TestDeliveryOutcomeAndInFlightBookkeeping(t *testing.T) {
	t.Parallel()

	if DeliveryNoOp.Progressed() {
		t.Fatal("DeliveryNoOp.Progressed() = true, want false")
	}
	for _, outcome := range []DeliveryOutcome{
		DeliverySucceeded,
		DeliveryRetry,
		DeliveryServerKeyBackoff,
		DeliveryPermanentFailure,
		DeliveryOrphaned,
	} {
		if !outcome.Progressed() {
			t.Fatalf("%v.Progressed() = false, want true", outcome)
		}
		if outcome.String() == "" {
			t.Fatalf("%v.String() is empty", outcome)
		}
	}

	eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		MaxWorkers:         2,
		MaxInFlightPerPeer: 1,
		ListDue:            func(context.Context, int64, int64, int64) ([]fakeRow, error) { return nil, nil },
		NextAttemptAt:      func(context.Context) (int64, bool) { return 0, false },
		RowKey:             func(r fakeRow) int64 { return r.id },
		PeerID:             func(r fakeRow) int64 { return r.peerID },
		Deliver:            func(context.Context, fakeRow) DeliveryOutcome { return DeliveryNoOp },
	})
	if err != nil {
		t.Fatalf("NewDeliveryEngine: %v", err)
	}

	// Acquire row 1 for peer 10.
	if acq, full := eng.tryAcquire(1, 10); !acq || full {
		t.Fatalf("tryAcquire(1, 10) = (%v, %v), want (true, false)", acq, full)
	}
	// Duplicate row 1 is rejected without touching per-peer count.
	if acq, full := eng.tryAcquire(1, 10); acq || full {
		t.Fatalf("duplicate tryAcquire(1, 10) = (%v, %v), want (false, false)", acq, full)
	}
	// Second row for peer 10 is rejected by per-peer cap.
	if acq, full := eng.tryAcquire(2, 10); acq || full {
		t.Fatalf("per-peer capped tryAcquire(2, 10) = (%v, %v), want (false, false)", acq, full)
	}
	// Acquire row 3 for peer 20 fills maxWorkers (2).
	if acq, full := eng.tryAcquire(3, 20); !acq || full {
		t.Fatalf("tryAcquire(3, 20) = (%v, %v), want (true, false)", acq, full)
	}
	// Next acquire sees full = true.
	if acq, full := eng.tryAcquire(4, 30); acq || !full {
		t.Fatalf("tryAcquire(4, 30) when full = (%v, %v), want (false, true)", acq, full)
	}

	// Releasing row 1 twice must not corrupt peer 10's count or global count.
	eng.release(1, 10)
	eng.release(1, 10)
	if got := eng.inFlightCount(); got != 1 {
		t.Fatalf("inFlightCount = %d, want 1", got)
	}
	eng.release(3, 20)
	if got := eng.inFlightCount(); got != 0 {
		t.Fatalf("inFlightCount = %d, want 0", got)
	}
	eng.mu.Lock()
	perPeerLen := len(eng.inFlightPerPeer)
	eng.mu.Unlock()
	if perPeerLen != 0 {
		t.Fatalf("inFlightPerPeer has %d stale entries, want 0", perPeerLen)
	}
}

func TestDeliveryEngineNextRetry(t *testing.T) {
	t.Parallel()

	var backoffDelay time.Duration
	var gotAttempt int64
	eng, err := NewDeliveryEngine(DeliveryEngineConfig[fakeRow, int64]{
		Backoff: func(attempt int64) time.Duration {
			gotAttempt = attempt
			return backoffDelay
		},
		ListDue:       func(context.Context, int64, int64, int64) ([]fakeRow, error) { return nil, nil },
		NextAttemptAt: func(context.Context) (int64, bool) { return 0, false },
		RowKey:        func(r fakeRow) int64 { return r.id },
		Deliver:       func(context.Context, fakeRow) DeliveryOutcome { return DeliveryNoOp },
	})
	if err != nil {
		t.Fatalf("NewDeliveryEngine: %v", err)
	}

	const nowMs int64 = 10_000

	cases := []struct {
		name          string
		backoff       time.Duration
		minDelay      time.Duration
		attempts      int64
		deadlineMs    int64
		wantNextMs    int64
		wantAttempts  int64
		wantExhausted bool
	}{
		{
			name:          "backoff_above_min_delay",
			backoff:       5 * time.Second,
			minDelay:      time.Second,
			attempts:      2,
			deadlineMs:    20_000,
			wantNextMs:    15_000,
			wantAttempts:  3,
			wantExhausted: false,
		},
		{
			name:          "min_delay_floor_applied",
			backoff:       200 * time.Millisecond,
			minDelay:      time.Second,
			attempts:      0,
			deadlineMs:    20_000,
			wantNextMs:    11_000,
			wantAttempts:  1,
			wantExhausted: false,
		},
		{
			name:          "negative_backoff_and_min_delay_floored_to_zero",
			backoff:       -5 * time.Second,
			minDelay:      -time.Second,
			attempts:      4,
			deadlineMs:    10_001,
			wantNextMs:    10_000,
			wantAttempts:  5,
			wantExhausted: false,
		},
		{
			name:          "exact_deadline_not_exhausted_when_now_before_deadline",
			backoff:       5 * time.Second,
			minDelay:      0,
			attempts:      0,
			deadlineMs:    15_000,
			wantNextMs:    15_000,
			wantAttempts:  1,
			wantExhausted: false,
		},
		{
			name:          "next_attempt_past_deadline_exhausted",
			backoff:       5 * time.Second,
			minDelay:      0,
			attempts:      1,
			deadlineMs:    14_999,
			wantNextMs:    15_000,
			wantAttempts:  2,
			wantExhausted: true,
		},
		{
			name:          "now_at_deadline_exhausted_even_with_zero_delay",
			backoff:       0,
			minDelay:      0,
			attempts:      0,
			deadlineMs:    nowMs,
			wantNextMs:    nowMs,
			wantAttempts:  1,
			wantExhausted: true,
		},
		{
			name:          "now_past_deadline_exhausted",
			backoff:       0,
			minDelay:      0,
			attempts:      0,
			deadlineMs:    nowMs - 1,
			wantNextMs:    nowMs,
			wantAttempts:  1,
			wantExhausted: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backoffDelay = tc.backoff
			gotAttempt = -1
			nextMs, nextAttempts, exhausted := eng.NextRetry(nowMs, tc.deadlineMs, tc.attempts, tc.minDelay)
			if gotAttempt != tc.wantAttempts {
				t.Fatalf("Backoff called with attempt %d, want %d", gotAttempt, tc.wantAttempts)
			}
			if nextMs != tc.wantNextMs || nextAttempts != tc.wantAttempts || exhausted != tc.wantExhausted {
				t.Fatalf("NextRetry = (%d, %d, %v), want (%d, %d, %v)",
					nextMs, nextAttempts, exhausted, tc.wantNextMs, tc.wantAttempts, tc.wantExhausted)
			}
		})
	}
}

type compositeRowKey struct {
	conversationID int64
	expectedKeyID  string
}

type compositeRow struct {
	key compositeRowKey
}

func TestDeliveryEngineStructKeyWithoutPeerCap(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		rows := []compositeRow{
			{key: compositeRowKey{conversationID: 1, expectedKeyID: "key-a"}},
			{key: compositeRowKey{conversationID: 1, expectedKeyID: "key-a"}}, // duplicate key
			{key: compositeRowKey{conversationID: 2, expectedKeyID: "key-b"}},
			{key: compositeRowKey{conversationID: 3, expectedKeyID: "key-c"}},
		}

		var gotPerPeerLimit atomic.Int64
		gotPerPeerLimit.Store(-1)
		delivered := make(map[compositeRowKey]int)
		started := make(chan compositeRowKey, 4)
		release := make(chan struct{})

		eng, err := NewDeliveryEngine(DeliveryEngineConfig[compositeRow, compositeRowKey]{
			Name:         "struct-key-test",
			MaxWorkers:   2,
			PollInterval: time.Hour,
			ListDue: func(_ context.Context, _ int64, perPeerLimit int64, rowLimit int64) ([]compositeRow, error) {
				gotPerPeerLimit.Store(perPeerLimit)
				mu.Lock()
				defer mu.Unlock()
				n := min(len(rows), int(rowLimit))
				out := make([]compositeRow, n)
				copy(out, rows[:n])
				return out, nil
			},
			NextAttemptAt: func(context.Context) (int64, bool) {
				mu.Lock()
				defer mu.Unlock()
				return 0, len(rows) > 0
			},
			RowKey: func(r compositeRow) compositeRowKey { return r.key },
			Deliver: func(_ context.Context, r compositeRow) DeliveryOutcome {
				started <- r.key
				<-release
				mu.Lock()
				delivered[r.key]++
				kept := rows[:0]
				for _, cur := range rows {
					if cur.key != r.key {
						kept = append(kept, cur)
					}
				}
				rows = kept
				mu.Unlock()
				return DeliverySucceeded
			},
		})
		if err != nil {
			t.Fatalf("NewDeliveryEngine: %v", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			eng.Run(ctx)
		}()

		// MaxWorkers=2: expect key-a (deduplicated) and key-b to start concurrently.
		synctest.Wait()
		k1 := <-started
		k2 := <-started
		if k1 == k2 {
			t.Fatalf("duplicate composite key %+v dispatched concurrently", k1)
		}
		if got := gotPerPeerLimit.Load(); got != 0 {
			t.Fatalf("perPeerLimit without PeerID = %d, want 0", got)
		}

		// Release all workers; key-c should then be dispatched via doneCh.
		close(release)
		k3 := <-started
		if k3 != (compositeRowKey{conversationID: 3, expectedKeyID: "key-c"}) {
			t.Fatalf("third key = %+v, want {3 key-c}", k3)
		}
		synctest.Wait()

		cancel()
		synctest.Wait()
		<-done

		mu.Lock()
		defer mu.Unlock()
		if len(delivered) != 3 {
			t.Fatalf("delivered %d unique keys, want 3: %+v", len(delivered), delivered)
		}
		for k, count := range delivered {
			if count != 1 {
				t.Fatalf("key %+v delivered %d times, want 1", k, count)
			}
		}
	})
}
