package controloutbox_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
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
	getServerKey func(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error)
}

func (s *stubPeerServer) GetServerKey(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
	if s.getServerKey != nil {
		return s.getServerKey(ctx, req)
	}
	return nil, connect.NewError(connect.CodeUnimplemented, "unimplemented")
}

func openTestStore(t *testing.T, now func() time.Time) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), now); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	return st
}

func insertPendingPeerTest(t *testing.T, st *store.Store, convID int64, expectedKeyID, baseURL, displayName string, nextAttemptAt, createdAt int64) {
	t.Helper()
	urlCT, urlNonce, urlIdx, err := st.EncryptPendingPeerBaseURL(convID, expectedKeyID, baseURL)
	if err != nil {
		t.Fatalf("EncryptPendingPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPendingPeerDisplayName(convID, expectedKeyID, displayName)
	if err != nil {
		t.Fatalf("EncryptPendingPeerDisplayName: %v", err)
	}
	if _, err = st.Writer().UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        convID,
		ExpectedKeyID:         expectedKeyID,
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		NextAttemptAt:         nextAttemptAt,
		CreatedAt:             createdAt,
	}); err != nil {
		t.Fatalf("UpsertGroupPendingPeer: %v", err)
	}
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
	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(baseURL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Peer")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	nowMs := time.Now().UnixMilli()
	p, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              "peer-" + baseURL,
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       suite.ID(),
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	if _, err := st.Writer().UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
		PeerID:    p.ID,
		SuiteID:   suite.ID(),
		KeyID:     peercrypto.KeyID(suite.ID(), pub),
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
		time.Sleep(10 * time.Millisecond) //nolint:forbidigo // polling helper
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
	w.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			attempts.Add(1)
			return connect.NewError(connect.CodeUnavailable, "temporarily offline")
		},
		OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
			permFailed.Store(true)
		},
	})

	row, err := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, p.ID, "dedupe-1", []byte("hi"), start.UnixMilli(), controloutbox.DefaultMaxRetryWindow)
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
	w.Register(controloutbox.RPCTypeDeliverGroupInvite, controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			return nil
		},
	})
	if _, err := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupInvite, p.ID, "dedupe-ok", nil, currentMs.Load(), controloutbox.DefaultMaxRetryWindow); err != nil {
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

	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	st := openTestStore(t, nowFn)

	// Spread 16 tasks across 4 distinct peers (4 each) so the 2-in-flight-per-peer
	// cap allows all DefaultMaxWorkers (8) slots to fill concurrently.
	nowMs := nowFn().UnixMilli()
	for peerIdx := range 4 {
		p := insertVerifiedPeer(t, st, fmt.Sprintf("https://pool-%d.example.com", peerIdx))
		for i := range 4 {
			if _, err := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, p.ID, fmt.Sprintf("k-%d-%d", peerIdx, i), nil, nowMs, time.Hour); err != nil {
				t.Fatalf("EnqueueTx %d-%d: %v", peerIdx, i, err)
			}
		}
	}

	synctest.Test(t, func(t *testing.T) {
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

		w.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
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

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.Run(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()

		synctest.Wait()
		if got := active.Load(); got != controloutbox.DefaultMaxWorkers {
			t.Fatalf("active workers = %d, want %d", got, controloutbox.DefaultMaxWorkers)
		}
		if got := maxObserved.Load(); got != controloutbox.DefaultMaxWorkers {
			t.Fatalf("max concurrent workers = %d, want %d", got, controloutbox.DefaultMaxWorkers)
		}

		close(release)
		synctest.Wait()
		if got := completed.Load(); got != 16 {
			t.Fatalf("completed = %d, want 16", got)
		}
	})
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
	w.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(_ context.Context, dc controloutbox.DeliveryContext) error {
			attempts.Add(1)
			var code connect.Code
			if _, scanErr := fmt.Sscanf(dc.Row.DedupeKey, "perm_%d", &code); scanErr != nil {
				return scanErr
			}
			return connect.NewError(code, "permanent")
		},
		OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
			failedCount.Add(1)
		},
	})
	for _, code := range codes {
		dedupeKey := fmt.Sprintf("perm_%d", code)
		if _, enqErr := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, p.ID, dedupeKey, nil, nowFn().UnixMilli(), time.Hour); enqErr != nil {
			t.Fatalf("EnqueueTx %s: %v", dedupeKey, enqErr)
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
	remotePub, remotePriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate remote key: %v", err)
	}
	remoteKeyID := peercrypto.KeyID(suite.ID(), remotePub)
	wrongPub, wrongPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}

	var keyAvailable atomic.Bool
	rt := newHandlerRoundTripper()
	_, goodHandler := peerclient.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			if !keyAvailable.Load() {
				return nil, connect.NewError(connect.CodeUnavailable, "offline")
			}
			sig, sigErr := peercrypto.SignServerKeyProof(nil, suite.ID(), remotePriv, "https://stage1.example.com", req.GetNonce())
			if sigErr != nil {
				return nil, sigErr
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suite.ID(),
				PublicKey: remotePub,
				BaseUrl:   "https://stage1.example.com",
				Signature: sig,
			}, nil
		},
	})
	rt.register("https://stage1.example.com", goodHandler)

	_, mismatchHandler := peerclient.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			sig, sigErr := peercrypto.SignServerKeyProof(nil, suite.ID(), wrongPriv, "https://mismatch.example.com", req.GetNonce())
			if sigErr != nil {
				return nil, sigErr
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suite.ID(),
				PublicKey: wrongPub,
				BaseUrl:   "https://mismatch.example.com",
				Signature: sig,
			}, nil
		},
	})
	rt.register("https://mismatch.example.com", mismatchHandler)

	pc := peerclient.New(peerclient.Config{
		Transport:        rt,
		Now:              nowFn,
		NegativeCacheTTL: 40 * time.Millisecond,
	})
	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:             pc,
		IsOwnAudience:          func(string) bool { return true },
		Now:                    nowFn,
		PollInterval:           15 * time.Millisecond,
		Backoff:                func(int64) time.Duration { return 50 * time.Millisecond },
		MaxPendingPeerAttempts: 3,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var materialized atomic.Bool
	w.SetPendingPeerMaterializer(func(ctx context.Context, q *sqlcgen.Queries, convID, peerID int64, _ string, nowMs int64) ([]int64, bool, error) {
		if upErr := q.UpsertConversationMemberRole(ctx, sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: convID,
			PeerID:         peerID,
			Role:           "admin",
			CreatedAt:      nowMs,
		}); upErr != nil {
			return nil, false, upErr
		}
		materialized.Store(true)
		return nil, false, nil
	})

	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-pending-1",
		OwnRole:   "member",
		CreatedAt: currentMs.Load(),
		UpdatedAt: currentMs.Load(),
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}

	insertPendingPeerTest(t, st, conv.ID, remoteKeyID, "https://stage1.example.com", "Stage1", currentMs.Load(), currentMs.Load())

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

	// While offline, pending row retries with backoff and does NOT enter peers.
	waitUntil(t, func() bool {
		r, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  remoteKeyID,
		})
		return lookupErr == nil && r.Attempts >= 1
	}, "pending peer retry scheduled")
	if _, lookupErr := st.Reader().GetPeerByBaseURLBlindIndex(t.Context(), st.PeerBaseURLBlindIndex("https://stage1.example.com")); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("unverified pending peer should not be in peers table, err=%v", lookupErr)
	}

	// Bring peer online and advance clock past backoff + negative cache TTL.
	keyAvailable.Store(true)
	currentMs.Store(currentMs.Load() + 100)
	w.Wake()

	waitUntil(t, func() bool {
		if !materialized.Load() {
			return false
		}
		_, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  remoteKeyID,
		})
		return errors.Is(lookupErr, sql.ErrNoRows)
	}, "pending peer promoted, materialized, and committed")
	promoted, err := st.Reader().GetPeerByBaseURLBlindIndex(t.Context(), st.PeerBaseURLBlindIndex("https://stage1.example.com"))
	if err != nil {
		t.Fatalf("GetPeerByBaseURL promoted: %v", err)
	}
	keys, err := st.Reader().ListPeerKeysByPeerID(t.Context(), promoted.ID)
	if err != nil || len(keys) != 1 || keys[0].KeyID != remoteKeyID {
		t.Fatalf("peer_keys = %v, err=%v; want 1 key with %q", keys, err, remoteKeyID)
	}

	// Mismatched server key must delete pending row without inserting into peers.
	insertPendingPeerTest(t, st, conv.ID, remoteKeyID, "https://mismatch.example.com", "Bad", currentMs.Load(), currentMs.Load())
	w.Wake()

	waitUntil(t, func() bool {
		_, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  remoteKeyID,
		})
		return errors.Is(lookupErr, sql.ErrNoRows)
	}, "mismatched pending peer deleted")
	if _, lookupErr := st.Reader().GetPeerByBaseURLBlindIndex(t.Context(), st.PeerBaseURLBlindIndex("https://mismatch.example.com")); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("mismatched pending peer was wrongly inserted into peers, err=%v", lookupErr)
	}

	// Persistent transient failures hit MaxPendingPeerAttempts (3) and delete the pending row.
	keyAvailable.Store(false)
	const offlineKeyID = "offline-expected-key"
	insertPendingPeerTest(t, st, conv.ID, offlineKeyID, "https://stage1.example.com", "Offline", currentMs.Load(), currentMs.Load())
	w.Wake()
	for wantAttempt := int64(1); wantAttempt <= 2; wantAttempt++ {
		waitUntil(t, func() bool {
			r, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
				ConversationID: conv.ID,
				ExpectedKeyID:  offlineKeyID,
			})
			return lookupErr == nil && r.Attempts >= wantAttempt
		}, "offline pending peer attempt")
		currentMs.Store(currentMs.Load() + 100)
		w.Wake()
	}
	waitUntil(t, func() bool {
		_, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  offlineKeyID,
		})
		return errors.Is(lookupErr, sql.ErrNoRows)
	}, "max-attempts pending peer deleted")
}

func TestPromotePendingPeerByKeyIDFallbackAndConflicts(t *testing.T) {
	t.Parallel()

	nowFn := func() time.Time { return time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC) }
	st := openTestStore(t, nowFn)
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)
	otherPub, otherPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherKeyID := peercrypto.KeyID(suite.ID(), otherPub)

	rt := newHandlerRoundTripper()
	serveKey := func(baseURL, sID string, pKey, sKey []byte, hook func()) http.Handler {
		_, h := peerclient.NewPeerServiceHandler(&stubPeerServer{
			getServerKey: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
				if hook != nil {
					hook()
				}
				sig, sigErr := peercrypto.SignServerKeyProof(nil, sID, sKey, baseURL, req.GetNonce())
				if sigErr != nil {
					return nil, sigErr
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   sID,
					PublicKey: pKey,
					BaseUrl:   baseURL,
					Signature: sig,
				}, nil
			},
		})
		return h
	}

	const (
		staleURL    = "https://stale.example.com"
		validURL    = "https://valid.example.com"
		conflictURL = "https://conflict-url.example.com"
		altURL      = "https://alt.example.com"
		orphanURL   = "https://orphan.example.com"
	)

	rt.register(staleURL, serveKey(staleURL, suite.ID(), otherPub, otherPriv, nil))
	rt.register(validURL, serveKey(validURL, suite.ID(), pub, priv, nil))
	rt.register(conflictURL, serveKey(conflictURL, suite.ID(), pub, priv, nil))
	rt.register(altURL, serveKey(altURL, suite.ID(), pub, priv, nil))

	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})
	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		IsOwnAudience: func(string) bool { return true },
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	nowMs := nowFn().UnixMilli()
	makeConv := func(publicID string) sqlcgen.Conversation {
		t.Helper()
		c, insErr := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:  publicID,
			OwnRole:   "member",
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if insErr != nil {
			t.Fatalf("InsertGroupConversation(%s): %v", publicID, insErr)
		}
		return c
	}

	// 1. Stale/bad URL in older group does not block valid URL in newer group.
	convOld := makeConv("grp-old")
	convNew := makeConv("grp-new")
	insertPendingPeerTest(t, st, convOld.ID, keyID, staleURL, "", nowMs, nowMs)
	insertPendingPeerTest(t, st, convNew.ID, keyID, validURL, "ValidPeer", nowMs, nowMs+1)

	promotedPeer, promotedKey, err := w.PromotePendingPeerByKeyID(t.Context(), keyID)
	if err != nil {
		t.Fatalf("PromotePendingPeerByKeyID fallback: %v", err)
	}
	gotPromotedURL, err := st.DecryptPeerBaseURL(promotedPeer.BaseUrlBlindIndex, promotedPeer.BaseUrlCiphertext, promotedPeer.BaseUrlNonce)
	if err != nil || gotPromotedURL != validURL || promotedKey.KeyID != keyID {
		t.Fatalf("got (%q, %q, err=%v), want (%q, %q)", gotPromotedURL, promotedKey.KeyID, err, validURL, keyID)
	}

	// 2. Calling PromotePendingPeerByKeyID / PromotePendingPeerForConversation after
	//    no pending rows remain falls back to the already-promoted peer.
	p2, k2, err := w.PromotePendingPeerByKeyID(t.Context(), keyID)
	if err != nil || p2.ID != promotedPeer.ID || k2.KeyID != keyID {
		t.Fatalf("PromotePendingPeerByKeyID already-promoted = (%v, %v, %v)", p2.ID, k2.KeyID, err)
	}
	p3, k3, err := w.PromotePendingPeerForConversation(t.Context(), convNew.ID, keyID)
	if err != nil || p3.ID != promotedPeer.ID || k3.KeyID != keyID {
		t.Fatalf("PromotePendingPeerForConversation already-promoted = (%v, %v, %v)", p3.ID, k3.KeyID, err)
	}

	// 3. existingKey.BaseUrl != verified.BaseURL deletes pending row and returns permanent error.
	convKeyConflict := makeConv("grp-key-conflict")
	insertPendingPeerTest(t, st, convKeyConflict.ID, keyID, altURL, "", nowMs, nowMs)
	if _, _, err = w.PromotePendingPeerForConversation(t.Context(), convKeyConflict.ID, keyID); !errors.Is(err, controloutbox.ErrPermanent) {
		t.Fatalf("expected ErrPermanent for key pinned to different base_url, got %v", err)
	}
	if _, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convKeyConflict.ID,
		ExpectedKeyID:  keyID,
	}); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("conflicting pending row should be deleted, err=%v", lookupErr)
	}

	// 4. GetPeerByBaseURL conflict (base_url pinned to a different key) deletes pending row and returns permanent error.
	otherPeer := insertVerifiedPeer(t, st, conflictURL)
	_ = otherPeer
	conflictPub, conflictPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate conflict key: %v", err)
	}
	conflictKeyID := peercrypto.KeyID(suite.ID(), conflictPub)
	rt.register(conflictURL, serveKey(conflictURL, suite.ID(), conflictPub, conflictPriv, nil))

	convURLConflict := makeConv("grp-url-conflict")
	insertPendingPeerTest(t, st, convURLConflict.ID, conflictKeyID, conflictURL, "", nowMs, nowMs)
	if _, _, err = w.PromotePendingPeerByKeyID(t.Context(), conflictKeyID); !errors.Is(err, controloutbox.ErrPermanent) {
		t.Fatalf("expected ErrPermanent for base_url pinned to different key, got %v", err)
	}
	if _, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convURLConflict.ID,
		ExpectedKeyID:  conflictKeyID,
	}); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("url-conflicting pending row should be deleted, err=%v", lookupErr)
	}
	if _, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), conflictKeyID); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("conflicting key should not be inserted, err=%v", lookupErr)
	}

	// 5. Pending row deleted while GetServerKey is in flight does not insert an orphaned peer.
	orphanPub, orphanPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate orphan key: %v", err)
	}
	orphanKeyID := peercrypto.KeyID(suite.ID(), orphanPub)
	convOrphan := makeConv("grp-orphan")
	insertPendingPeerTest(t, st, convOrphan.ID, orphanKeyID, orphanURL, "", nowMs, nowMs)
	rt.register(orphanURL, serveKey(orphanURL, suite.ID(), orphanPub, orphanPriv, func() {
		_ = st.Writer().DeleteGroupPendingPeer(context.Background(), sqlcgen.DeleteGroupPendingPeerParams{
			ConversationID: convOrphan.ID,
			ExpectedKeyID:  orphanKeyID,
		})
	}))

	if _, _, err = w.PromotePendingPeerByKeyID(t.Context(), orphanKeyID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows when pending row deleted mid-flight, got %v", err)
	}
	if _, lookupErr := st.Reader().GetPeerByBaseURLBlindIndex(t.Context(), st.PeerBaseURLBlindIndex(orphanURL)); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("orphaned peer should not be inserted, err=%v", lookupErr)
	}
	if _, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), orphanKeyID); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("orphaned peer_key should not be inserted, err=%v", lookupErr)
	}

	// 6. ListDueGroupPendingPeers groups duplicate (expected_key_id, base_url) rows.
	convDup1 := makeConv("grp-dup-1")
	convDup2 := makeConv("grp-dup-2")
	for _, c := range []sqlcgen.Conversation{convDup1, convDup2} {
		insertPendingPeerTest(t, st, c.ID, otherKeyID, "https://dup.example.com", "", nowMs, nowMs)
	}
	due, err := st.ListDueGroupPendingPeers(t.Context(), nowMs, 10)
	if err != nil {
		t.Fatalf("ListDueGroupPendingPeers: %v", err)
	}
	if len(due) != 1 || due[0].ExpectedKeyID != otherKeyID {
		t.Fatalf("due = %+v, want 1 grouped row for %q", due, otherKeyID)
	}
}

func TestPendingPeerNegativeCacheDoesNotBurnAttempts(t *testing.T) {
	t.Parallel()

	var currentMs atomic.Int64
	currentMs.Store(time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC).UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(currentMs.Load()) }

	st := openTestStore(t, nowFn)
	var calls atomic.Int32
	rt := newHandlerRoundTripper()
	_, offlineHandler := peerclient.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, _ *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			calls.Add(1)
			return nil, connect.NewError(connect.CodeUnavailable, "offline")
		},
	})
	const offlineURL = "https://cached-offline.example.com"
	rt.register(offlineURL, offlineHandler)

	pc := peerclient.New(peerclient.Config{
		Transport:        rt,
		Now:              nowFn,
		NegativeCacheTTL: 30 * time.Second,
	})
	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:             pc,
		IsOwnAudience:          func(string) bool { return true },
		Now:                    nowFn,
		PollInterval:           15 * time.Millisecond,
		Backoff:                func(int64) time.Duration { return time.Second },
		MaxPendingPeerAttempts: 3,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	// Prime the negative cache before the worker processes the pending row.
	if _, fetchErr := pc.FetchVerifiedServerKey(t.Context(), offlineURL, "cached-key"); fetchErr == nil {
		t.Fatal("expected unavailable error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-cached",
		OwnRole:   "member",
		CreatedAt: currentMs.Load(),
		UpdatedAt: currentMs.Load(),
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}
	insertPendingPeerTest(t, st, conv.ID, "cached-key", offlineURL, "", currentMs.Load(), currentMs.Load())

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

	wantNext := currentMs.Load() + (30 * time.Second).Milliseconds()
	waitUntil(t, func() bool {
		r, lookupErr := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
			ConversationID: conv.ID,
			ExpectedKeyID:  "cached-key",
		})
		return lookupErr == nil && r.NextAttemptAt >= wantNext
	}, "cached pending peer rescheduled without burning attempt")

	r, err := st.Reader().GetGroupPendingPeer(t.Context(), sqlcgen.GetGroupPendingPeerParams{
		ConversationID: conv.ID,
		ExpectedKeyID:  "cached-key",
	})
	if err != nil {
		t.Fatalf("GetGroupPendingPeer: %v", err)
	}
	if r.Attempts != 0 {
		t.Fatalf("Attempts = %d, want 0 on negative cache hit", r.Attempts)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (must not re-dial while negatively cached)", calls.Load())
	}
}

func TestControlOutboxPerPeerCapNoStarvationAndLocalErrors(t *testing.T) {
	t.Parallel()

	nowFn := time.Now
	st := openTestStore(t, nowFn)

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		IsOwnAudience: func(string) bool { return true },
		MaxWorkers:    4,
		Now:           nowFn,
		PollInterval:  10 * time.Millisecond,
		Backoff:       func(int64) time.Duration { return time.Hour },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	peerA := insertVerifiedPeer(t, st, "https://stalled-a.example.com")
	peerB := insertVerifiedPeer(t, st, "https://fast-b.example.com")

	var aActive atomic.Int32
	var aMax atomic.Int32
	var bDone atomic.Bool
	aTwo := make(chan struct{})
	releaseA := make(chan struct{})
	const secret = "SECRET_REMOTE_CONTROL_ERR"

	w.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
		RequiresPeerKey: false,
		Deliver: func(_ context.Context, dc controloutbox.DeliveryContext) error {
			if dc.Peer.ID == peerB.ID {
				bDone.Store(true)
				return nil
			}
			cur := aActive.Add(1)
			for {
				prev := aMax.Load()
				if cur <= prev || aMax.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur == 2 {
				select {
				case <-aTwo:
				default:
					close(aTwo)
				}
			}
			<-releaseA
			aActive.Add(-1)
			return connect.NewError(connect.CodeUnavailable, secret)
		},
	})

	nowMs := nowFn().UnixMilli()
	for i := range 6 {
		if _, err := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, peerA.ID, fmt.Sprintf("a-%d", i), nil, nowMs, 24*time.Hour); err != nil {
			t.Fatalf("EnqueueTx A-%d: %v", i, err)
		}
	}
	if _, err := controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, peerB.ID, "b-0", nil, nowMs, 24*time.Hour); err != nil {
		t.Fatalf("EnqueueTx B: %v", err)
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

	<-aTwo
	waitUntil(t, bDone.Load, "peer B delivered while peer A capped at 2")
	if got := aMax.Load(); got > 2 {
		t.Fatalf("peer A max concurrent = %d, want <= 2", got)
	}

	close(releaseA)
	waitUntil(t, func() bool {
		rows, listErr := st.Reader().ListControlOutboxByPeerID(t.Context(), peerA.ID)
		if listErr != nil {
			return false
		}
		for _, r := range rows {
			if r.Attempts >= 1 {
				if r.LastError != "Peer server is currently unavailable." {
					t.Errorf("last_error = %q, want fixed local string", r.LastError)
				}
				return true
			}
		}
		return false
	}, "peer A retry error mapped locally")
}

func TestControlOutboxPendingPeersNotStarvedByControlDeliveries(t *testing.T) {
	t.Parallel()

	nowFn := time.Now
	st := openTestStore(t, nowFn)

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	remotePub, remotePriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const pendingURL = "https://pending-starve.example.com"
	keyID := peercrypto.KeyID(suite.ID(), remotePub)

	rt := newHandlerRoundTripper()
	_, handler := peerclient.NewPeerServiceHandler(&stubPeerServer{
		getServerKey: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			sig, sigErr := peercrypto.SignServerKeyProof(nil, suite.ID(), remotePriv, pendingURL, req.GetNonce())
			if sigErr != nil {
				return nil, sigErr
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suite.ID(),
				PublicKey: remotePub,
				BaseUrl:   pendingURL,
				Signature: sig,
			}, nil
		},
	})
	rt.register(pendingURL, handler)
	pc := peerclient.New(peerclient.Config{Transport: rt, Now: nowFn})

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		IsOwnAudience: func(string) bool { return true },
		MaxWorkers:    2,
		Now:           nowFn,
		PollInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	peerA := insertVerifiedPeer(t, st, "https://sat-a.example.com")
	peerB := insertVerifiedPeer(t, st, "https://sat-b.example.com")

	var satActive atomic.Int32
	satFull := make(chan struct{})
	releaseSat := make(chan struct{})
	w.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
		RequiresPeerKey: false,
		Deliver: func(_ context.Context, _ controloutbox.DeliveryContext) error {
			if satActive.Add(1) == 2 {
				select {
				case <-satFull:
				default:
					close(satFull)
				}
			}
			<-releaseSat
			satActive.Add(-1)
			return nil
		},
	})

	nowMs := nowFn().UnixMilli()
	if _, err = controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, peerA.ID, "sat-a", nil, nowMs, 24*time.Hour); err != nil {
		t.Fatalf("EnqueueTx A: %v", err)
	}
	if _, err = controloutbox.EnqueueTx(t.Context(), st, st.Writer(), controloutbox.RPCTypeDeliverGroupEvent, peerB.ID, "sat-b", nil, nowMs, 24*time.Hour); err != nil {
		t.Fatalf("EnqueueTx B: %v", err)
	}

	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-starve",
		OwnRole:   "member",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t.Cleanup(func() {
		close(releaseSat)
		cancel()
		<-done
	})

	// Wait until all MaxWorkers (2) control delivery slots are saturated.
	select {
	case <-satFull:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control workers to saturate")
	}

	// Enqueue a pending peer while control deliveries are completely blocked.
	insertPendingPeerTest(t, st, conv.ID, keyID, "https://pending-starve.example.com", "Pending", nowMs, nowMs)
	w.Wake()

	// Pending peer must be promoted by its dedicated loop without waiting for releaseSat.
	waitUntil(t, func() bool {
		_, lookupErr := st.Reader().GetPeerKeyByKeyID(t.Context(), keyID)
		return lookupErr == nil
	}, "pending peer promoted while control workers saturated")
}

type decryptBackoffEvent struct {
	taskID        int64
	peerID        int64
	rpcType       string
	nextAttemptAt time.Time
	exhausted     bool
}

type recordingBackoffObserver struct {
	controloutbox.NopObserver
	mu     sync.Mutex
	events []decryptBackoffEvent
}

func (o *recordingBackoffObserver) ControlOutboxServerKeyDecryptBackoff(taskID, peerID int64, rpcType string, nextAttemptAt time.Time, exhausted bool) {
	o.mu.Lock()
	o.events = append(o.events, decryptBackoffEvent{
		taskID:        taskID,
		peerID:        peerID,
		rpcType:       rpcType,
		nextAttemptAt: nextAttemptAt,
		exhausted:     exhausted,
	})
	o.mu.Unlock()
}

func (o *recordingBackoffObserver) snapshot() []decryptBackoffEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]decryptBackoffEvent, len(o.events))
	copy(out, o.events)
	return out
}

func TestControlOutboxServerKeyDecryptBackoffAndExhaustion(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	var currentMs atomic.Int64
	currentMs.Store(now.UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(currentMs.Load()) }

	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	st, err := store.Open(ctx, dbPath, store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = peer.EnsureServerKeys(ctx, st, peercrypto.DefaultRegistry(), nowFn); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	peerRow := insertVerifiedPeer(t, st, "https://decrypt-backoff-peer.example.com")

	// Corrupt active server key ciphertext to trigger atrest.ErrDecryptFailed deterministically.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	if _, err = rawDB.ExecContext(ctx, `UPDATE server_keys SET private_key_ciphertext = X'00112233445566778899AABBCCDDEEFF00112233' WHERE is_active = 1`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("corrupt server_keys: %v", err)
	}
	if err = rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	obs1 := &recordingBackoffObserver{}
	obs2 := &recordingBackoffObserver{}
	fanout := controloutbox.NewFanoutObserver(obs1, nil, obs2)

	w, err := controloutbox.NewWorker(st, controloutbox.Config{
		IsOwnAudience:  func(string) bool { return true },
		Now:            nowFn,
		MaxRetryWindow: 5 * time.Second,
		Backoff:        func(int64) time.Duration { return 3 * time.Second },
		Observer:       fanout,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	var permFailed atomic.Int32
	w.Register(controloutbox.RPCTypeRotateKey, controloutbox.Handler{
		RequiresPeerKey: true,
		Deliver: func(context.Context, controloutbox.DeliveryContext) error {
			t.Error("Deliver should not be called when active server key fails decryption")
			return nil
		},
		OnPermanentFailure: func(_ context.Context, _ sqlcgen.ControlOutbox, _ string) {
			permFailed.Add(1)
		},
	})

	if err = st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		_, enqErr := controloutbox.EnqueueTx(ctx, st, q, controloutbox.RPCTypeRotateKey, peerRow.ID, "dedupe-decrypt-backoff", []byte("payload"), now.UnixMilli(), 5*time.Second)
		return enqErr
	}); err != nil {
		t.Fatalf("EnqueueTx: %v", err)
	}

	// Attempt 1 (t=0s): nextAttemptAt = t+3s <= deadline (t+5s) => backoff retry, not exhausted.
	if drained := w.DrainDue(ctx); drained != 1 {
		t.Fatalf("DrainDue #1 = %d, want 1", drained)
	}
	ev1 := obs1.snapshot()
	if len(ev1) != 1 || ev1[0].exhausted {
		t.Fatalf("observer #1 after attempt 1 = %+v, want 1 non-exhausted event", ev1)
	}
	wantNext := now.Add(3 * time.Second)
	if !ev1[0].nextAttemptAt.Equal(wantNext) {
		t.Fatalf("nextAttemptAt = %v, want %v", ev1[0].nextAttemptAt, wantNext)
	}
	if len(obs2.snapshot()) != 1 {
		t.Fatalf("fanout observer #2 got %d events, want 1", len(obs2.snapshot()))
	}
	if permFailed.Load() != 0 {
		t.Fatalf("OnPermanentFailure called early: %d", permFailed.Load())
	}

	// Advance clock to t+3s. Attempt 2: nextAttemptAt = t+6s > deadline (t+5s) => exhausted.
	currentMs.Store(now.Add(3 * time.Second).UnixMilli())
	if drained := w.DrainDue(ctx); drained != 1 {
		t.Fatalf("DrainDue #2 = %d, want 1", drained)
	}
	ev2 := obs1.snapshot()
	if len(ev2) != 2 || !ev2[1].exhausted {
		t.Fatalf("observer #1 after attempt 2 = %+v, want 2nd event exhausted=true", ev2)
	}
	if permFailed.Load() != 1 {
		t.Fatalf("OnPermanentFailure count = %d, want 1", permFailed.Load())
	}

	// Task row must be deleted, and peer.consecutive_failures must remain 0 (local error, not peer fault).
	if _, lookupErr := st.Reader().GetNextControlOutboxAttemptAt(ctx); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("expected empty control_outbox after exhaustion, err = %v", lookupErr)
	}
	updatedPeer, err := st.Reader().GetPeerByID(ctx, peerRow.ID)
	if err != nil {
		t.Fatalf("GetPeerByID: %v", err)
	}
	if updatedPeer.ConsecutiveFailures != 0 {
		t.Fatalf("peer ConsecutiveFailures = %d, want 0", updatedPeer.ConsecutiveFailures)
	}
}
