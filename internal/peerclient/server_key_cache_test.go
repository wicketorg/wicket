package peerclient_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

func TestServerKeyCacheNegativeAtomicallyOverwritesPositive(t *testing.T) {
	t.Parallel()

	suiteID, keyID, pub, priv := generateTestIdentity(t)
	const targetURL = "https://atomic-cache.example.com"

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var failNext atomic.Bool

	pc := newTestKeyClient(t, &fakeServerKeyHandler{
		fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			if failNext.Load() {
				return nil, connect.NewError(connect.CodeUnavailable, "down")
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
	}, func() time.Time { return now })

	// 1. Populate positive cache.
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); err != nil {
		t.Fatalf("initial FetchVerifiedServerKey: %v", err)
	}
	if entry, ok := pc.LookupServerKeyCache(targetURL, ""); !ok || entry.Kind != peerclient.ServerKeyCachePositive {
		t.Fatalf("LookupServerKeyCache after success = (%+v, %v), want Positive", entry, ok)
	}

	// 2. Subsequent failed fetch must atomically overwrite positive with negative (never both cached).
	failNext.Store(true)
	if _, err := pc.FetchVerifiedServerKey(t.Context(), targetURL, keyID); err == nil {
		t.Fatal("expected unavailable error")
	}
	if !pc.HasCachedServerKeyFailure(targetURL) {
		t.Fatal("expected HasCachedServerKeyFailure == true")
	}
	if _, ok := pc.CachedServerKey(targetURL); ok {
		t.Fatal("CachedServerKey must be false after negative cache overwrites positive entry")
	}
	if pc.PositiveCacheLen() != 0 || pc.NegativeCacheLen() != 1 {
		t.Fatalf("cache lens = (pos=%d neg=%d), want (0, 1)", pc.PositiveCacheLen(), pc.NegativeCacheLen())
	}
}

func TestServerKeyCacheMismatchSurvivesPositiveExpiryOnOtherURLWrite(t *testing.T) {
	t.Parallel()

	suiteA, _, pubA, privA := generateTestIdentity(t)
	suiteB, keyB, pubB, privB := generateTestIdentity(t)
	const (
		urlA       = "https://peer-a.example.com"
		urlB       = "https://peer-b.example.com"
		wrongKeyID = "wrong-expected-key-id"
	)

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var serveB atomic.Bool
	_, httpHandler := peerclient.NewPeerServiceHandler(&fakeServerKeyHandler{
		fn: func(_ context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
			if serveB.Load() {
				sig, err := peercrypto.SignServerKeyProof(nil, suiteB, privB, urlB, req.GetNonce())
				if err != nil {
					return nil, err
				}
				return &wicketv1.GetServerKeyResponse{
					SuiteId:   suiteB,
					PublicKey: pubB,
					BaseUrl:   urlB,
					Signature: sig,
				}, nil
			}
			sig, err := peercrypto.SignServerKeyProof(nil, suiteA, privA, urlA, req.GetNonce())
			if err != nil {
				return nil, err
			}
			return &wicketv1.GetServerKeyResponse{
				SuiteId:   suiteA,
				PublicKey: pubA,
				BaseUrl:   urlA,
				Signature: sig,
			}, nil
		},
	})
	pc := peerclient.New(peerclient.Config{
		Transport:        &inProcessTransport{handler: httpHandler},
		Now:              func() time.Time { return now },
		NegativeCacheTTL: 60 * time.Second,
	})

	// 1. At t=0, fetch urlA with wrongKeyID: positive entry expires at t=30s (DefaultPositiveCacheTTL),
	// while the attached mismatch entry expires at t=60s (NegativeCacheTTL).
	if _, err := pc.FetchVerifiedServerKey(t.Context(), urlA, wrongKeyID); err == nil {
		t.Fatal("expected mismatch error for wrongKeyID")
	}

	// 2. At t=35s (after positive TTL 30s expired, before mismatch TTL 60s), write urlB to the cache.
	now = now.Add(35 * time.Second)
	serveB.Store(true)
	if _, err := pc.FetchVerifiedServerKey(t.Context(), urlB, keyB); err != nil {
		t.Fatalf("FetchVerifiedServerKey(urlB, keyB): %v", err)
	}

	// 3. The unexpired mismatch for (urlA, wrongKeyID) must survive the eviction pass.
	entry, ok := pc.LookupServerKeyCache(urlA, wrongKeyID)
	if !ok || entry.Kind != peerclient.ServerKeyCacheMismatch {
		t.Fatalf("LookupServerKeyCache(urlA, wrongKeyID) = (%+v, %v), want ServerKeyCacheMismatch", entry, ok)
	}

	// The expired positive entry itself must no longer be returned, while the mismatch remains.
	if _, ok = pc.LookupServerKeyCache(urlA, ""); ok {
		t.Fatal("expected expired positive entry for urlA to be absent")
	}
	if entry, ok = pc.LookupServerKeyCache(urlA, wrongKeyID); !ok || entry.Kind != peerclient.ServerKeyCacheMismatch {
		t.Fatalf("LookupServerKeyCache(urlA, wrongKeyID) after positive prune = (%+v, %v), want ServerKeyCacheMismatch", entry, ok)
	}

	// 4. At t=65s (past mismatch TTL 60s), the mismatch expires cleanly.
	now = now.Add(30 * time.Second)
	if _, ok = pc.LookupServerKeyCache(urlA, wrongKeyID); ok {
		t.Fatal("expected mismatch entry for urlA to expire after mismatch TTL")
	}
}
