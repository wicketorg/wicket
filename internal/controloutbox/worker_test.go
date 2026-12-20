package controloutbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/controloutbox"
	"github.com/wicketchat/wicket/internal/peer"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

type handlerRoundTripper struct {
	mu       sync.RWMutex
	handlers map[string]http.Handler
}

func newHandlerRoundTripper() *handlerRoundTripper {
	return &handlerRoundTripper{handlers: make(map[string]http.Handler)}
}

func (rt *handlerRoundTripper) register(baseURL string, h http.Handler) {
	rt.mu.Lock()
	rt.handlers[baseURL] = h
	rt.mu.Unlock()
}

func (rt *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	origin := req.URL.Scheme + "://" + req.URL.Host
	rt.mu.RLock()
	h, ok := rt.handlers[origin]
	rt.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no handler registered for %s", origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type stubPeerServer struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	getServerKey func(ctx context.Context, req *connect.Request[wicketv1.GetServerKeyRequest]) (*connect.Response[wicketv1.GetServerKeyResponse], error)
}

func (s *stubPeerServer) GetServerKey(ctx context.Context, req *connect.Request[wicketv1.GetServerKeyRequest]) (*connect.Response[wicketv1.GetServerKeyResponse], error) {
	if s.getServerKey != nil {
		return s.getServerKey(ctx, req)
	}
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("unimplemented"))
}

func openTestStore(t *testing.T, now func() time.Time) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), now); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	return st
}

func insertVerifiedPeer(t *testing.T, st *store.Store, baseURL string) sqlcgen.Peer {
	t.Helper()
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	nowMs := time.Now().UnixMilli()
	p, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:        "peer-" + baseURL,
		BaseUrl:         baseURL,
		DisplayName:     "Peer",
		SupportedSuites: suite.ID(),
		CreatedAt:       nowMs,
		UpdatedAt:       nowMs,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	if _, err := st.Writer().UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
		PeerID:    p.ID,
		SuiteID:   suite.ID(),
		KeyID:     peercrypto.KeyID(pub),
		PublicKey: pub,
		CreatedAt: nowMs,
	}); err != nil {
		t.Fatalf("UpsertPeerKey: %v", err)
	}
	return p
}

func waitUntil(t *testing.T, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestControlOutboxRetryBackoffAnd7DayWindow(t *testing.T) {
	t.Parallel()

	var currentMs atomic.Int64
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	currentMs.Store(start.UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(currentMs.Load()) }

	st := openTestStore(t, nowFn)
	p := insertVerifiedPeer(t, st, "https://bob.example.com")

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		IsOwnAudience: func(a string) bool { return a == "https://alice.example.com" },
		Now:           nowFn,
		PollInterval:  15 * time.Millisecond,
		Backoff:       func(int64) time.Duration { return time.Hour },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var attempts atomic.Int32
	var permFailed atomic.Bool
	w.Register("test_rpc", controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			attempts.Add(1)
			return connect.NewError(connect.CodeUnavailable, errors.New("temporarily offline"))
		},
		OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
			permFailed.Store(true)
		},
	})

	row, err := controloutbox.EnqueueTx(t.Context(), st.Writer(), "test_rpc", p.ID, "dedupe-1", []byte("hi"), start.UnixMilli(), controloutbox.DefaultMaxRetryWindow)
	if err != nil {
		t.Fatalf("EnqueueTx: %v", err)
	}
	wantDeadline := start.Add(7 * 24 * time.Hour).UnixMilli()
	if row.MaxRetryUntil != wantDeadline {
		t.Fatalf("MaxRetryUntil = %d, want %d (7d)", row.MaxRetryUntil, wantDeadline)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// First attempt fails transiently and schedules retry +1h, incrementing consecutive_failures.
	waitUntil(t, func() bool { return attempts.Load() == 1 }, "first attempt")
	waitUntil(t, func() bool {
		got, lookupErr := st.Reader().GetPeerByID(t.Context(), p.ID)
		return lookupErr == nil && got.ConsecutiveFailures == 1
	}, "consecutive_failures == 1")

	updatedRow, err := st.Reader().GetControlOutboxByID(t.Context(), row.ID)
	if err != nil {
		t.Fatalf("GetControlOutboxByID: %v", err)
	}
	if updatedRow.Attempts != 1 || updatedRow.NextAttemptAt != start.Add(time.Hour).UnixMilli() {
		t.Fatalf("unexpected retry row: attempts=%d next=%d", updatedRow.Attempts, updatedRow.NextAttemptAt)
	}
	if permFailed.Load() {
		t.Fatal("task should not permanently fail while inside 7-day window")
	}

	// Advance clock past the 7-day window -> next failure permanently fails and deletes row.
	currentMs.Store(start.Add(7*24*time.Hour + time.Minute).UnixMilli())
	w.Wake()

	waitUntil(t, permFailed.Load, "permanent failure after 7-day window")
	waitUntil(t, func() bool {
		cnt, cntErr := st.Reader().CountControlOutbox(t.Context())
		return cntErr == nil && cnt == 0
	}, "control_outbox empty")

	gotPeer, err := st.Reader().GetPeerByID(t.Context(), p.ID)
	if err != nil {
		t.Fatalf("GetPeerByID: %v", err)
	}
	if gotPeer.ConsecutiveFailures != 2 {
		t.Fatalf("ConsecutiveFailures = %d, want 2", gotPeer.ConsecutiveFailures)
	}

	// A subsequent successful delivery resets consecutive_failures to 0.
	w.Register("test_ok", controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			return nil
		},
	})
	if _, err := controloutbox.EnqueueTx(t.Context(), st.Writer(), "test_ok", p.ID, "dedupe-ok", nil, currentMs.Load(), controloutbox.DefaultMaxRetryWindow); err != nil {
		t.Fatalf("EnqueueTx ok: %v", err)
	}
	w.Wake()

	waitUntil(t, func() bool {
		got, lookupErr := st.Reader().GetPeerByID(t.Context(), p.ID)
		return lookupErr == nil && got.ConsecutiveFailures == 0
	}, "consecutive_failures reset to 0")
}

func TestControlOutboxBoundedWorkerPool(t *testing.T) {
	t.Parallel()

	nowFn := time.Now
	st := openTestStore(t, nowFn)

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		IsOwnAudience: func(string) bool { return true },
		Now:           nowFn,
		PollInterval:  15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var active atomic.Int32
	var maxObserved atomic.Int32
	var completed atomic.Int32
	release := make(chan struct{})

	w.Register("pool_test", controloutbox.Handler{
		RequiresPeerKey: false,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			cur := active.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			<-release
			active.Add(-1)
			completed.Add(1)
			return nil
		},
	})

	p := insertVerifiedPeer(t, st, "https://pool.example.com")
	nowMs := nowFn().UnixMilli()
	for i := range 16 {
		if _, err := controloutbox.EnqueueTx(t.Context(), st.Writer(), "pool_test", p.ID, fmt.Sprintf("k-%d", i), nil, nowMs, time.Hour); err != nil {
			t.Fatalf("EnqueueTx %d: %v", i, err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	waitUntil(t, func() bool { return active.Load() == controloutbox.DefaultMaxWorkers }, "8 active workers")
	// Give the loop a moment to ensure it never exceeds DefaultMaxWorkers.
	time.Sleep(40 * time.Millisecond)
	if got := maxObserved.Load(); got != controloutbox.DefaultMaxWorkers {
		t.Fatalf("max concurrent workers = %d, want %d", got, controloutbox.DefaultMaxWorkers)
	}

	close(release)
	waitUntil(t, func() bool { return completed.Load() >= 16 }, "all 16 tasks completed")
	if got := completed.Load(); got != 16 {
		t.Fatalf("completed = %d, want 16", got)
	}
}

func TestControlOutboxPermanentErrorsFailImmediately(t *testing.T) {
	t.Parallel()

	nowFn := time.Now
	st := openTestStore(t, nowFn)
	p := insertVerifiedPeer(t, st, "https://old.example.com")

	codes := []connect.Code{
		connect.CodeUnimplemented,
		connect.CodeFailedPrecondition,
		connect.CodePermissionDenied,
		connect.CodeInvalidArgument,
		connect.CodeUnauthenticated,
	}

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		IsOwnAudience: func(string) bool { return true },
		Now:           nowFn,
		PollInterval:  15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var attempts atomic.Int32
	var failedCount atomic.Int32
	for _, code := range codes {
		rpcType := fmt.Sprintf("perm_%d", code)
		w.Register(rpcType, controloutbox.Handler{
			RequiresPeerKey: true,
			Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
				attempts.Add(1)
				return connect.NewError(code, errors.New("permanent"))
			},
			OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
				failedCount.Add(1)
			},
		})
		if _, enqErr := controloutbox.EnqueueTx(t.Context(), st.Writer(), rpcType, p.ID, "d1", nil, nowFn().UnixMilli(), time.Hour); enqErr != nil {
			t.Fatalf("EnqueueTx %s: %v", rpcType, enqErr)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	waitUntil(t, func() bool { return failedCount.Load() == int32(len(codes)) }, "all permanent errors failed")
	if got := attempts.Load(); got != int32(len(codes)) {
		t.Fatalf("attempts = %d, want %d (no retries)", got, len(codes))
	}
	cnt, err := st.Reader().CountControlOutbox(t.Context())
	if err != nil {
		t.Fatalf("CountControlOutbox: %v", err)
	}
	if cnt != 0 {
		t.Fatalf("remaining control_outbox rows = %d, want 0", cnt)
	}
}

func TestControlOutboxStage1InlineAndTransientHandling(t *testing.T) {
	t.Parallel()

	var currentMs atomic.Int64
	currentMs.Store(time.Now().UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(currentMs.Load()) }

	st := openTestStore(t, nowFn)
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	remotePub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate remote key: %v", err)
	}
	remoteKeyID := peercrypto.KeyID(remotePub)
	wrongPub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}

	var keyAvailable atomic.Bool
	rt := newHandlerRoundTripper()
	_, goodHandler := wicketv1connect.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, _ *connect.Request[wicketv1.GetServerKeyRequest]) (*connect.Response[wicketv1.GetServerKeyResponse], error) {
			if !keyAvailable.Load() {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New("offline"))
			}
			return connect.NewResponse(&wicketv1.GetServerKeyResponse{
				SuiteId:   suite.ID(),
				PublicKey: remotePub,
			}), nil
		},
	})
	rt.register("https://stage1.example.com", goodHandler)

	_, mismatchHandler := wicketv1connect.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, _ *connect.Request[wicketv1.GetServerKeyRequest]) (*connect.Response[wicketv1.GetServerKeyResponse], error) {
			return connect.NewResponse(&wicketv1.GetServerKeyResponse{
				SuiteId:   suite.ID(),
				PublicKey: wrongPub,
			}), nil
		},
	})
	rt.register("https://mismatch.example.com", mismatchHandler)

	pc := peerclient.New(peerclient.Config{Transport: rt})
	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		IsOwnAudience: func(string) bool { return true },
		Now:           nowFn,
		PollInterval:  15 * time.Millisecond,
		Backoff:       func(int64) time.Duration { return 50 * time.Millisecond },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var deliveredKeyID atomic.Value
	var mismatchFailed atomic.Bool
	w.Register("signed_rpc", controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, dc controloutbox.DeliveryContext) error {
			deliveredKeyID.Store(dc.PeerKey.KeyID)
			return nil
		},
		OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
			mismatchFailed.Store(true)
		},
	})

	// Insert Stage 1 peer (key_verified = 0, expected_key_id = remoteKeyID).
	stage1Peer, err := st.Writer().InsertReferencedPeer(t.Context(), sqlcgen.InsertReferencedPeerParams{
		PublicID:      "ref-1",
		BaseUrl:       "https://stage1.example.com",
		DisplayName:   "Stage1",
		ExpectedKeyID: remoteKeyID,
		CreatedAt:     currentMs.Load(),
		UpdatedAt:     currentMs.Load(),
	})
	if err != nil {
		t.Fatalf("InsertReferencedPeer: %v", err)
	}
	row, err := controloutbox.EnqueueTx(t.Context(), st.Writer(), "signed_rpc", stage1Peer.ID, "d1", nil, currentMs.Load(), time.Hour)
	if err != nil {
		t.Fatalf("EnqueueTx: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// While offline, task retries (not permanent failure) and peer stays key_verified = 0.
	waitUntil(t, func() bool {
		r, lookupErr := st.Reader().GetControlOutboxByID(t.Context(), row.ID)
		return lookupErr == nil && r.Attempts >= 1
	}, "stage1 retry scheduled")

	reloaded, err := st.Reader().GetPeerByID(t.Context(), stage1Peer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID: %v", err)
	}
	if reloaded.KeyVerified != 0 {
		t.Fatalf("KeyVerified = %d, want 0 while unreachable", reloaded.KeyVerified)
	}

	// Bring peer online and advance clock -> inline GetServerKey promotes peer and delivers RPC.
	keyAvailable.Store(true)
	currentMs.Store(currentMs.Load() + 100)
	w.Wake()

	waitUntil(t, func() bool {
		v := deliveredKeyID.Load()
		return v != nil && v.(string) == remoteKeyID
	}, "inline promotion and delivery")

	promoted, err := st.Reader().GetPeerByID(t.Context(), stage1Peer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID promoted: %v", err)
	}
	if promoted.KeyVerified != 1 || promoted.ExpectedKeyID != "" {
		t.Fatalf("promoted peer = (key_verified=%d, expected_key_id=%q), want (1, \"\")", promoted.KeyVerified, promoted.ExpectedKeyID)
	}
	keys, err := st.Reader().ListPeerKeysByPeerID(t.Context(), stage1Peer.ID)
	if err != nil || len(keys) != 1 || keys[0].KeyID != remoteKeyID {
		t.Fatalf("peer_keys = %v, err=%v; want 1 key with %q", keys, err, remoteKeyID)
	}

	// Mismatched server key must fail permanently without promoting.
	badPeer, err := st.Writer().InsertReferencedPeer(t.Context(), sqlcgen.InsertReferencedPeerParams{
		PublicID:      "ref-bad",
		BaseUrl:       "https://mismatch.example.com",
		DisplayName:   "Bad",
		ExpectedKeyID: remoteKeyID,
		CreatedAt:     currentMs.Load(),
		UpdatedAt:     currentMs.Load(),
	})
	if err != nil {
		t.Fatalf("InsertReferencedPeer bad: %v", err)
	}
	if _, enqErr := controloutbox.EnqueueTx(t.Context(), st.Writer(), "signed_rpc", badPeer.ID, "d-bad", nil, currentMs.Load(), time.Hour); enqErr != nil {
		t.Fatalf("EnqueueTx bad: %v", enqErr)
	}
	w.Wake()

	waitUntil(t, mismatchFailed.Load, "mismatched key permanent failure")
	badReloaded, err := st.Reader().GetPeerByID(t.Context(), badPeer.ID)
	if err != nil {
		t.Fatalf("GetPeerByID bad: %v", err)
	}
	if badReloaded.KeyVerified != 0 {
		t.Fatalf("mismatched peer was wrongly promoted: key_verified=%d", badReloaded.KeyVerified)
	}
}
