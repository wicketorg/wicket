package peerclient

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sync/singleflight"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/peercrypto"
)

// DefaultNegativeCacheTTL is how long failed GetServerKey fetches are cached
// before the target URL is dialed again.
const DefaultNegativeCacheTTL = 30 * time.Second

// MaxNegativeCacheEntries bounds memory used by the GetServerKey negative cache.
const MaxNegativeCacheEntries = 1024

var (
	// ErrServerKeyVerification is returned when a remote GetServerKey response
	// fails proof-of-possession, suite, key, or base_url validation.
	ErrServerKeyVerification = errors.New("server key verification failed")

	// ErrServerKeyMismatch is returned when a verified remote server key does
	// not match the expected key ID. It is never negatively cached by URL.
	ErrServerKeyMismatch = errors.New("server key mismatch")

	// ErrServerKeyCached wraps a negatively cached GetServerKey failure so
	// callers can distinguish cached rejections from new network attempts.
	ErrServerKeyCached = errors.New("server key failure cached")
)

// VerifiedServerKey contains a remote server's proof-of-possession-verified
// public key and canonical base URL.
type VerifiedServerKey struct {
	SuiteID   string
	PublicKey []byte
	BaseURL   string
	KeyID     string
}

type negativeCacheEntry struct {
	err       error
	expiresAt time.Time
}

type serverKeyFetcher struct {
	client           *Client
	registry         *peercrypto.Registry
	now              func() time.Time
	negativeCacheTTL time.Duration
	timeout          time.Duration

	group    singleflight.Group
	onDoChan func()

	negMu    sync.Mutex
	negCache map[string]negativeCacheEntry
}

func newServerKeyFetcher(c *Client, cfg Config, timeout time.Duration) *serverKeyFetcher {
	reg := cfg.Registry
	if reg == nil {
		reg = peercrypto.DefaultRegistry()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	negTTL := cfg.NegativeCacheTTL
	if negTTL <= 0 {
		negTTL = DefaultNegativeCacheTTL
	}
	return &serverKeyFetcher{
		client:           c,
		registry:         reg,
		now:              nowFn,
		negativeCacheTTL: negTTL,
		timeout:          timeout,
		negCache:         make(map[string]negativeCacheEntry),
	}
}

// NegativeCacheTTL returns how long failed GetServerKey fetches are cached.
func (c *Client) NegativeCacheTTL() time.Duration {
	return c.serverKeys.negativeCacheTTL
}

// FetchVerifiedServerKey dials targetURL with a fresh 32-byte random nonce,
// verifies that GetServerKeyResponse.base_url matches the normalized targetURL,
// verifies the proof-of-possession signature, and when expectedKeyID is
// non-empty verifies that KeyID(suite_id, public_key) matches it.
//
// Concurrent fetches for the same normalized targetURL are deduplicated with
// singleflight. Failed fetches (network/RPC or response validation failures)
// are negatively cached for NegativeCacheTTL (default 30s). An expectedKeyID
// mismatch is checked outside the URL cache so one wrong expectation cannot
// block legitimate lookups for the same host.
func (c *Client) FetchVerifiedServerKey(ctx context.Context, targetURL, expectedKeyID string) (VerifiedServerKey, error) {
	if err := ctx.Err(); err != nil {
		return VerifiedServerKey{}, err
	}

	normURL, err := NormalizeBaseURL(targetURL)
	if err != nil {
		return VerifiedServerKey{}, err
	}

	if cachedErr, ok := c.serverKeys.getNegative(normURL); ok {
		return VerifiedServerKey{}, cachedErr
	}

	ch := c.serverKeys.group.DoChan(normURL, func() (any, error) {
		return c.serverKeys.fetchOnce(ctx, normURL)
	})
	if c.serverKeys.onDoChan != nil {
		c.serverKeys.onDoChan()
	}

	select {
	case <-ctx.Done():
		return VerifiedServerKey{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return VerifiedServerKey{}, res.Err
		}
		key, ok := res.Val.(VerifiedServerKey)
		if !ok {
			return VerifiedServerKey{}, fmt.Errorf("%w: unexpected singleflight result type", ErrServerKeyVerification)
		}
		key.PublicKey = slices.Clone(key.PublicKey)
		if expectedKeyID != "" && subtle.ConstantTimeCompare([]byte(key.KeyID), []byte(expectedKeyID)) != 1 {
			return VerifiedServerKey{}, fmt.Errorf("%w: got %q, want %q", ErrServerKeyMismatch, key.KeyID, expectedKeyID)
		}
		return key, nil
	}
}

func (f *serverKeyFetcher) fetchOnce(parentCtx context.Context, normURL string) (VerifiedServerKey, error) {
	if cachedErr, ok := f.getNegative(normURL); ok {
		return VerifiedServerKey{}, cachedErr
	}

	nonce := make([]byte, peercrypto.ServerKeyNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return VerifiedServerKey{}, fmt.Errorf("generate server key nonce: %w", err)
	}

	remoteClient, err := f.client.PeerServiceClient(normURL)
	if err != nil {
		f.setNegative(normURL, err)
		return VerifiedServerKey{}, err
	}

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), f.timeout)
	defer cancel()

	resp, err := remoteClient.GetServerKey(fetchCtx, connect.NewRequest(&wicketv1.GetServerKeyRequest{
		Nonce: nonce,
	}))
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			f.setNegative(normURL, err)
		}
		return VerifiedServerKey{}, err
	}

	verified, err := verifyServerKeyResponse(f.registry, normURL, nonce, resp.Msg)
	if err != nil {
		f.setNegative(normURL, err)
		return VerifiedServerKey{}, err
	}

	f.clearNegative(normURL)
	return verified, nil
}

func verifyServerKeyResponse(
	reg *peercrypto.Registry,
	normTargetURL string,
	nonce []byte,
	msg *wicketv1.GetServerKeyResponse,
) (VerifiedServerKey, error) {
	if msg == nil {
		return VerifiedServerKey{}, fmt.Errorf("%w: empty response", ErrServerKeyVerification)
	}
	respBaseURL, err := NormalizeBaseURL(msg.GetBaseUrl())
	if err != nil {
		return VerifiedServerKey{}, fmt.Errorf("%w: invalid response base_url: %w", ErrServerKeyVerification, err)
	}
	if respBaseURL != normTargetURL {
		return VerifiedServerKey{}, fmt.Errorf("%w: response base_url %q does not match %q", ErrServerKeyVerification, respBaseURL, normTargetURL)
	}

	suiteID := msg.GetSuiteId()
	pubKey := msg.GetPublicKey()
	if suiteID == "" || len(pubKey) == 0 {
		return VerifiedServerKey{}, fmt.Errorf("%w: empty suite_id or public_key", ErrServerKeyVerification)
	}
	if err := peercrypto.VerifyServerKeyProof(reg, suiteID, pubKey, normTargetURL, nonce, msg.GetSignature()); err != nil {
		return VerifiedServerKey{}, fmt.Errorf("%w: %w", ErrServerKeyVerification, err)
	}

	return VerifiedServerKey{
		SuiteID:   suiteID,
		PublicKey: slices.Clone(pubKey),
		BaseURL:   normTargetURL,
		KeyID:     peercrypto.KeyID(suiteID, pubKey),
	}, nil
}

func (f *serverKeyFetcher) getNegative(normURL string) (error, bool) {
	now := f.now()
	f.negMu.Lock()
	defer f.negMu.Unlock()

	entry, ok := f.negCache[normURL]
	if !ok {
		return nil, false
	}
	if !entry.expiresAt.After(now) {
		delete(f.negCache, normURL)
		return nil, false
	}
	return fmt.Errorf("%w: %w", ErrServerKeyCached, entry.err), true
}

func (f *serverKeyFetcher) setNegative(normURL string, err error) {
	now := f.now()
	f.negMu.Lock()
	defer f.negMu.Unlock()

	for k, entry := range f.negCache {
		if !entry.expiresAt.After(now) {
			delete(f.negCache, k)
		}
	}
	if _, exists := f.negCache[normURL]; !exists && len(f.negCache) >= MaxNegativeCacheEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, entry := range f.negCache {
			if first || entry.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = entry.expiresAt
				first = false
			}
		}
		if !first {
			delete(f.negCache, oldestKey)
		}
	}
	f.negCache[normURL] = negativeCacheEntry{
		err:       err,
		expiresAt: now.Add(f.negativeCacheTTL),
	}
}

func (f *serverKeyFetcher) clearNegative(normURL string) {
	f.negMu.Lock()
	delete(f.negCache, normURL)
	f.negMu.Unlock()
}
