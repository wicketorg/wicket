package peerclient_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

type fakeServerKeyHandler struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	fn func(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error)
}

func (h *fakeServerKeyHandler) GetServerKey(
	ctx context.Context,
	req *wicketv1.GetServerKeyRequest,
) (*wicketv1.GetServerKeyResponse, error) {
	return h.fn(ctx, req)
}

func newTestKeyClient(t *testing.T, handler wicketv1connect.PeerServiceHandler, nowFn func() time.Time) *peerclient.Client {
	t.Helper()
	_, httpHandler := peerclient.NewPeerServiceHandler(handler)
	return peerclient.New(peerclient.Config{
		Transport: &inProcessTransport{handler: httpHandler},
		Now:       nowFn,
	})
}

func generateTestIdentity(t *testing.T) (suiteID, keyID string, pub, priv []byte) {
	t.Helper()
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err = suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return suite.ID(), peercrypto.KeyID(suite.ID(), pub), pub, priv
}

func TestFetchVerifiedServerKeyValidation(t *testing.T) {
	t.Parallel()

	suiteID, keyID, pub, priv := generateTestIdentity(t)
	_, _, _, otherPriv := generateTestIdentity(t)
	const targetURL = "https://alice.example.com"

	t.Run("valid proof succeeds and matches expected key ID", func(t *testing.T) {
		t.Parallel()
		pc := newTestKeyClient(t, &fakeServerKeyHandler{
			fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
				if len(req.GetNonce()) != peercrypto.ServerKeyNonceSize {
					return nil, connect.NewError(connect.CodeInvalidArgument, "bad nonce len")
				}
				sig, err := peercrypto.SignServerKeyProof(nil, suiteID, priv, targetURL, req.GetNonce())
				if err != nil {
					return nil, err
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   suiteID,
					PublicKey: pub,
					BaseUrl:   targetURL,
					Signature: sig,
				}, nil
			},
		}, time.Now)

		got, err := pc.FetchVerifiedServerKey(t.Context(), "https://ALICE.example.com:443/", keyID)
		if err != nil {
			t.Fatalf("FetchVerifiedServerKey: %v", err)
		}
		if got.SuiteID != suiteID || got.KeyID != keyID || got.BaseURL != targetURL {
			t.Fatalf("unexpected verified key: %+v", got)
		}
	})

	t.Run("rejects mismatched base_url", func(t *testing.T) {
		t.Parallel()
		pc := newTestKeyClient(t, &fakeServerKeyHandler{
			fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
				const spoofed = "https://spoofed.example.com"
				sig, err := peercrypto.SignServerKeyProof(nil, suiteID, priv, spoofed, req.GetNonce())
				if err != nil {
					return nil, err
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   suiteID,
					PublicKey: pub,
					BaseUrl:   spoofed,
					Signature: sig,
				}, nil
			},
		}, time.Now)

		_, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID)
		if !errors.Is(err, peerclient.ErrServerKeyVerification) || !peerclient.IsPermanentPeerError(err) {
			t.Fatalf("err = %v, want permanent ErrServerKeyVerification", err)
		}
	})

	t.Run("rejects invalid signature", func(t *testing.T) {
		t.Parallel()
		pc := newTestKeyClient(t, &fakeServerKeyHandler{
			fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
				sig, err := peercrypto.SignServerKeyProof(nil, suiteID, otherPriv, targetURL, req.GetNonce())
				if err != nil {
					return nil, err
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   suiteID,
					PublicKey: pub,
					BaseUrl:   targetURL,
					Signature: sig,
				}, nil
			},
		}, time.Now)

		_, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID)
		if !errors.Is(err, peerclient.ErrServerKeyVerification) || !peerclient.IsPermanentPeerError(err) {
			t.Fatalf("err = %v, want permanent ErrServerKeyVerification", err)
		}
	})

	t.Run("rejects mismatched expected_key_id without poisoning negative cache", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		pc := newTestKeyClient(t, &fakeServerKeyHandler{
			fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
				calls.Add(1)
				sig, err := peercrypto.SignServerKeyProof(nil, suiteID, priv, targetURL, req.GetNonce())
				if err != nil {
					return nil, err
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   suiteID,
					PublicKey: pub,
					BaseUrl:   targetURL,
					Signature: sig,
				}, nil
			},
		}, time.Now)

		_, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, "wrong-expected-key-id")
		if !errors.Is(err, peerclient.ErrServerKeyMismatch) || !peerclient.IsPermanentPeerError(err) {
			t.Fatalf("err = %v, want permanent ErrServerKeyMismatch", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1", got)
		}

		// Repeated lookup for the same wrong key ID is negatively cached (no extra dial).
		_, err = pc.FetchVerifiedServerKey(t.Context(), targetURL, "wrong-expected-key-id")
		if !errors.Is(err, peerclient.ErrServerKeyCached) || !errors.Is(err, peerclient.ErrServerKeyMismatch) {
			t.Fatalf("repeat mismatch err = %v, want ErrServerKeyCached wrapping ErrServerKeyMismatch", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("repeat mismatch dialed again: calls = %d, want 1", got)
		}

		// Subsequent lookup with the true key ID must still succeed immediately.
		if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); err != nil {
			t.Fatalf("legitimate lookup after mismatch failed: %v", err)
		}
	})
}

func TestFetchVerifiedServerKeySingleflightAndNegativeCache(t *testing.T) {
	t.Parallel()

	suiteID, keyID, pub, priv := generateTestIdentity(t)
	const targetURL = "https://shared.example.com"

	var mu sync.Mutex
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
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

	var calls atomic.Int32
	var shouldFail atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	var closeEntered sync.Once

	pc := newTestKeyClient(t, &fakeServerKeyHandler{
		fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			calls.Add(1)
			closeEntered.Do(func() { close(entered) })
			<-release

			if shouldFail.Load() {
				return nil, connect.NewError(connect.CodeUnavailable, "offline")
			}
			sig, err := peercrypto.SignServerKeyProof(nil, suiteID, priv, targetURL, req.GetNonce())
			if err != nil {
				return nil, err
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suiteID,
				PublicKey: pub,
				BaseUrl:   targetURL,
				Signature: sig,
			}, nil
		},
	}, nowFn)

	// 1. Concurrent callers share one singleflight RPC.
	const waiters = 5
	registered := make(chan struct{}, waiters)
	pc.SetOnSingleflightJoin(func() {
		registered <- struct{}{}
	})
	defer pc.SetOnSingleflightJoin(nil)

	errCh := make(chan error, waiters)
	var wg sync.WaitGroup
	for range waiters {
		wg.Go(func() {
			got, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID)
			if err == nil && got.KeyID != keyID {
				err = errors.New("unexpected key ID")
			}
			errCh <- err
		})
	}
	<-entered
	for range waiters {
		<-registered
	}
	close(release)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent FetchVerifiedServerKey error: %v", err)
		}
	}
	if gotCalls := calls.Load(); gotCalls != 1 {
		t.Fatalf("singleflight RPC count = %d, want 1", gotCalls)
	}

	// 2. Failed fetch is negatively cached for 30 seconds.
	shouldFail.Store(true)
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); err == nil {
		t.Fatal("expected unavailable error")
	}
	if gotCalls := calls.Load(); gotCalls != 2 {
		t.Fatalf("RPC count after first failure = %d, want 2", gotCalls)
	}

	// Within 30s: cached failure, no additional dial.
	advance(29 * time.Second)
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); !errors.Is(err, peerclient.ErrServerKeyCached) {
		t.Fatalf("err = %v, want ErrServerKeyCached", err)
	}
	if gotCalls := calls.Load(); gotCalls != 2 {
		t.Fatalf("RPC count within 30s negative cache = %d, want 2", gotCalls)
	}

	// At 30s: cache expires and next call dials again and succeeds.
	shouldFail.Store(false)
	advance(time.Second)
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); err != nil {
		t.Fatalf("FetchVerifiedServerKey after cache expiry: %v", err)
	}
	if gotCalls := calls.Load(); gotCalls != 3 {
		t.Fatalf("RPC count after negative cache expiry = %d, want 3", gotCalls)
	}
}

func TestFetchVerifiedServerKeyCanceledContextAndBoundedCache(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	pc := newTestKeyClient(t, &fakeServerKeyHandler{
		fn: func(_ context.Context, _ *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			calls.Add(1)
			return nil, connect.NewError(connect.CodeUnavailable, "offline")
		},
	}, time.Now)

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := pc.FetchVerifiedServerKey(canceledCtx, "https://canceled.example.com", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("canceled context dialed %d times, want 0", got)
	}

	for i := range peerclient.MaxNegativeCacheEntries + 25 {
		target := "https://neg-" + string(rune('a'+(i%26))) + "-" + time.Duration(i).String() + ".example.com"
		if _, err := pc.FetchVerifiedServerKey(t.Context(), target, ""); err == nil {
			t.Fatalf("expected error for %s", target)
		}
	}
	if got := pc.NegativeCacheLen(); got > peerclient.MaxNegativeCacheEntries {
		t.Fatalf("NegativeCacheLen = %d, want <= %d", got, peerclient.MaxNegativeCacheEntries)
	}
}

func TestCachedServerKeyPositiveCacheTTLCloneEvictionAndMismatchClear(t *testing.T) {
	t.Parallel()

	suiteID1, keyID1, pub1, priv1 := generateTestIdentity(t)
	suiteID2, keyID2, pub2, priv2 := generateTestIdentity(t)
	const targetURL = "https://poscache.example.com"

	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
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

	var serveSecond atomic.Bool
	var serveDynamicHost atomic.Bool
	pc := newTestKeyClient(t, &fakeServerKeyHandler{
		fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			if serveDynamicHost.Load() {
				// Unused: dynamic hosts use a separate client below.
				return nil, connect.NewError(connect.CodeUnavailable, "unexpected")
			}
			suiteID, pub, priv := suiteID1, pub1, priv1
			if serveSecond.Load() {
				suiteID, pub, priv = suiteID2, pub2, priv2
			}
			sig, err := peercrypto.SignServerKeyProof(nil, suiteID, priv, targetURL, req.GetNonce())
			if err != nil {
				return nil, err
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suiteID,
				PublicKey: pub,
				BaseUrl:   targetURL,
				Signature: sig,
			}, nil
		},
	}, nowFn)

	// 1. Mismatch against keyID2 populates mismatchCache while posCache holds keyID1.
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID2); !errors.Is(err, peerclient.ErrServerKeyMismatch) {
		t.Fatalf("initial mismatch err = %v, want ErrServerKeyMismatch", err)
	}
	if !pc.HasCachedServerKeyMismatch(targetURL, keyID2) {
		t.Fatal("expected mismatchCache entry for keyID2")
	}

	// 2. CachedServerKey returns isolated clones.
	cached1, ok := pc.CachedServerKey(targetURL)
	if !ok || cached1.KeyID != keyID1 {
		t.Fatalf("CachedServerKey = (%+v, %v), want keyID1", cached1, ok)
	}
	cached1.PublicKey[0] ^= 0xFF
	cached2, ok := pc.CachedServerKey(targetURL)
	if !ok || cached2.PublicKey[0] != pub1[0] {
		t.Fatal("mutating CachedServerKey result corrupted positive cache")
	}

	// 3. Positive cache TTL: present at 29s, expired at 30s.
	advance(peerclient.DefaultPositiveCacheTTL - time.Second)
	if _, ok := pc.CachedServerKey(targetURL); !ok {
		t.Fatal("expected posCache hit at 29s")
	}
	advance(time.Second)
	if _, ok := pc.CachedServerKey(targetURL); ok {
		t.Fatal("expected posCache expiry at 30s")
	}

	// 4. Re-populate mismatchCache while serving keyID1, then rotate to keyID2 and
	// fetch without expectedKeyID so setPositive clears mismatchCache for keyID2.
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID2); !errors.Is(err, peerclient.ErrServerKeyMismatch) {
		t.Fatalf("second mismatch err = %v, want ErrServerKeyMismatch", err)
	}
	if !pc.HasCachedServerKeyMismatch(targetURL, keyID2) {
		t.Fatal("expected mismatchCache entry for keyID2 before rotation")
	}
	serveSecond.Store(true)
	if got, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, ""); err != nil || got.KeyID != keyID2 {
		t.Fatalf("unkeyed fetch after rotation = (%+v, %v), want keyID2", got, err)
	}
	if pc.HasCachedServerKeyMismatch(targetURL, keyID2) {
		t.Fatal("expected setPositive(keyID2) to clear mismatchCache entry for keyID2")
	}
	if got, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID2); err != nil || got.KeyID != keyID2 {
		t.Fatalf("keyed fetch after mismatch clear = (%+v, %v), want keyID2", got, err)
	}

	// 5. Positive cache is bounded to MaxNegativeCacheEntries.
	serveDynamicHost.Store(true)
	_, httpHandler := peerclient.NewPeerServiceHandler(&fakeServerKeyHandler{
		fn: func(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			host, _ := ctx.Value(ctxHostKey{}).(string)
			sig, err := peercrypto.SignServerKeyProof(nil, suiteID1, priv1, host, req.GetNonce())
			if err != nil {
				return nil, err
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suiteID1,
				PublicKey: pub1,
				BaseUrl:   host,
				Signature: sig,
			}, nil
		},
	})
	boundClient := peerclient.New(peerclient.Config{
		Transport: &hostContextTransport{handler: httpHandler},
		Now:       nowFn,
	})
	for i := range peerclient.MaxNegativeCacheEntries + 25 {
		target := fmt.Sprintf("https://pos-%d.example.com", i)
		if _, err := boundClient.FetchVerifiedServerKey(t.Context(), target, keyID1); err != nil {
			t.Fatalf("FetchVerifiedServerKey(%s): %v", target, err)
		}
	}
	if got := boundClient.PositiveCacheLen(); got > peerclient.MaxNegativeCacheEntries {
		t.Fatalf("PositiveCacheLen = %d, want <= %d", got, peerclient.MaxNegativeCacheEntries)
	}
}

type ctxHostKey struct{}

type hostContextTransport struct {
	handler http.Handler
}

func (rt *hostContextTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := "https://" + req.URL.Host
	r := req.WithContext(context.WithValue(req.Context(), ctxHostKey{}, host))
	rw := newBufferedResponseWriter()
	rt.handler.ServeHTTP(rw, r)
	return rw.response(r), nil
}

type inProcessTransport struct {
	handler http.Handler
}

func (rt *inProcessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rw := newBufferedResponseWriter()
	rt.handler.ServeHTTP(rw, req)
	return rw.response(req), nil
}

type bufferedResponseWriter struct {
	header http.Header
	status int
	body   []byte
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (w *bufferedResponseWriter) Header() http.Header        { return w.header }
func (w *bufferedResponseWriter) WriteHeader(statusCode int) { w.status = statusCode }
func (w *bufferedResponseWriter) Write(p []byte) (int, error) {
	w.body = append(w.body, p...)
	return len(p), nil
}
func (w *bufferedResponseWriter) response(req *http.Request) *http.Response {
	return &http.Response{
		StatusCode: w.status,
		Header:     w.header.Clone(),
		Body:       &sliceReadCloser{data: w.body},
		Request:    req,
	}
}

type sliceReadCloser struct {
	data []byte
	pos  int
}

func (s *sliceReadCloser) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := copy(p, s.data[s.pos:])
	s.pos += n
	return n, nil
}

func (s *sliceReadCloser) Close() error { return nil }
