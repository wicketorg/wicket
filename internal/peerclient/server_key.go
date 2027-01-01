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

	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

// DefaultNegativeCacheTTL is how long failed GetServerKey fetches are cached
// before the target URL is dialed again.
const DefaultNegativeCacheTTL = 30 * time.Second

// DefaultPositiveCacheTTL is how long verified GetServerKey responses are
// retained for pre-dial rotation-hint filtering.
const DefaultPositiveCacheTTL = 30 * time.Second

// MaxNegativeCacheEntries bounds memory used by the GetServerKey negative cache.
const MaxNegativeCacheEntries = 1024

var (
	// ErrServerKeyVerification is returned when a remote GetServerKey response
	// fails proof-of-possession, suite, key, or base_url validation.
	ErrServerKeyVerification = errors.New("server key verification failed")

	// ErrServerKeyMismatch is returned when a verified remote server key does
	// not match the expected key ID. It is negatively cached per (url, key_id)
	// so one wrong expectation cannot block legitimate lookups for the same host.
	ErrServerKeyMismatch = errors.New("server key mismatch")

	// ErrServerKeyCached wraps a negatively cached GetServerKey failure so
	// callers can distinguish cached rejections from new network attempts.
	ErrServerKeyCached = errors.New("server key failure cached")
)

// VerifiedServerKey contains a remote server's proof-of-possession-verified
// public key, canonical base URL, and optional key-rotation metadata.
type VerifiedServerKey struct {
	SuiteID          string
	PublicKey        []byte
	BaseURL          string
	KeyID            string
	RotationChain    []*wicketv1.KeyRotationStatement
	OwnerE2EEBinding *wicketv1.OwnerE2EEBinding
}

// ServerKeyCacheKind classifies the state of a URL entry in the server-key cache.
type ServerKeyCacheKind uint8

const (
	ServerKeyCachePositive ServerKeyCacheKind = iota + 1
	ServerKeyCacheNegative
	ServerKeyCacheMismatch
)

// ServerKeyCacheEntry is the typed cache snapshot for a normalized peer URL.
type ServerKeyCacheEntry struct {
	Kind      ServerKeyCacheKind
	Key       *VerifiedServerKey // non-nil only when Kind == ServerKeyCachePositive
	Err       error              // non-nil when Kind == ServerKeyCacheNegative or ServerKeyCacheMismatch
	ExpiresAt time.Time
}

type mismatchCacheEntry struct {
	err       error
	expiresAt time.Time
}

type serverKeyCacheRecord struct {
	kind       ServerKeyCacheKind // ServerKeyCachePositive | ServerKeyCacheNegative | ServerKeyCacheMismatch
	key        *VerifiedServerKey
	err        error
	expiresAt  time.Time
	mismatches map[string]mismatchCacheEntry
}

func (r serverKeyCacheRecord) effectiveExpiresAt() time.Time {
	exp := r.expiresAt
	for _, m := range r.mismatches {
		if m.expiresAt.After(exp) {
			exp = m.expiresAt
		}
	}
	return exp
}

type serverKeyFetcher struct {
	client           *Client
	registry         *peercrypto.Registry
	now              func() time.Time
	negativeCacheTTL time.Duration
	positiveCacheTTL time.Duration
	timeout          time.Duration

	group    singleflight.Group
	onDoChan func()

	cacheMu sync.Mutex
	cache   map[string]serverKeyCacheRecord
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
		positiveCacheTTL: DefaultPositiveCacheTTL,
		timeout:          timeout,
		cache:            make(map[string]serverKeyCacheRecord),
	}
}

// NegativeCacheTTL returns how long failed GetServerKey fetches are cached.
func (c *Client) NegativeCacheTTL() time.Duration {
	return c.serverKeys.negativeCacheTTL
}

// LookupServerKeyCache returns the unified server-key cache state for
// (targetURL, expectedKeyID). Negative entries take precedence over any prior
// positive/mismatch state (overwritten atomically by setNegative). When a
// positive entry exists and expectedKeyID has an unexpired mismatch entry,
// ServerKeyCacheMismatch is returned.
func (c *Client) LookupServerKeyCache(targetURL, expectedKeyID string) (ServerKeyCacheEntry, bool) {
	normURL, err := NormalizeBaseURL(targetURL)
	if err != nil {
		return ServerKeyCacheEntry{}, false
	}
	return c.serverKeys.lookup(normURL, expectedKeyID)
}

// CachedServerKey returns the most recently verified GetServerKey result for
// targetURL if it has not expired.
func (c *Client) CachedServerKey(targetURL string) (VerifiedServerKey, bool) {
	entry, ok := c.LookupServerKeyCache(targetURL, "")
	if !ok || entry.Kind != ServerKeyCachePositive || entry.Key == nil {
		return VerifiedServerKey{}, false
	}
	return *entry.Key, true
}

// HasCachedServerKeyFailure reports whether targetURL has an active negative
// cache entry from a recent failed GetServerKey fetch.
func (c *Client) HasCachedServerKeyFailure(targetURL string) bool {
	entry, ok := c.LookupServerKeyCache(targetURL, "")
	return ok && entry.Kind == ServerKeyCacheNegative
}

// HasCachedServerKeyMismatch reports whether (targetURL, expectedKeyID) has an
// active mismatch cache entry from a GetServerKey dial that returned a
// different verified key.
func (c *Client) HasCachedServerKeyMismatch(targetURL, expectedKeyID string) bool {
	if expectedKeyID == "" {
		return false
	}
	entry, ok := c.LookupServerKeyCache(targetURL, expectedKeyID)
	return ok && entry.Kind == ServerKeyCacheMismatch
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

	if entry, ok := c.serverKeys.lookup(normURL, expectedKeyID); ok {
		switch entry.Kind {
		case ServerKeyCacheNegative, ServerKeyCacheMismatch:
			return VerifiedServerKey{}, entry.Err
		case ServerKeyCachePositive:
			// Positive cache is used for pre-dial filtering, not to skip GetServerKey dials.
		}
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
		key = cloneVerifiedServerKey(key)
		if expectedKeyID != "" && subtle.ConstantTimeCompare([]byte(key.KeyID), []byte(expectedKeyID)) != 1 {
			mismatchErr := fmt.Errorf("%w: got %q, want %q", ErrServerKeyMismatch, key.KeyID, expectedKeyID)
			c.serverKeys.setMismatch(normURL, expectedKeyID, mismatchErr)
			return VerifiedServerKey{}, mismatchErr
		}
		return key, nil
	}
}

func cloneVerifiedServerKey(key VerifiedServerKey) VerifiedServerKey {
	key.PublicKey = slices.Clone(key.PublicKey)
	if len(key.RotationChain) > 0 {
		chain := make([]*wicketv1.KeyRotationStatement, len(key.RotationChain))
		for i, stmt := range key.RotationChain {
			chain[i] = proto.CloneOf(stmt)
		}
		key.RotationChain = chain
	}
	if key.OwnerE2EEBinding != nil {
		key.OwnerE2EEBinding = proto.CloneOf(key.OwnerE2EEBinding)
	}
	return key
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

	resp, err := remoteClient.GetServerKey(fetchCtx, &wicketv1.GetServerKeyRequest{
		Nonce: nonce,
	})
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			f.setNegative(normURL, err)
		}
		return VerifiedServerKey{}, err
	}

	verified, err := verifyServerKeyResponse(f.registry, normURL, nonce, resp)
	if err != nil {
		f.setNegative(normURL, err)
		return VerifiedServerKey{}, err
	}

	f.setPositive(normURL, verified)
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

	var chain []*wicketv1.KeyRotationStatement
	if rawChain := msg.GetRotationChain(); len(rawChain) > 0 {
		chain = make([]*wicketv1.KeyRotationStatement, len(rawChain))
		for i, stmt := range rawChain {
			chain[i] = proto.CloneOf(stmt)
		}
	}
	var binding *wicketv1.OwnerE2EEBinding
	if msg.GetOwnerE2EeBinding() != nil {
		binding = proto.CloneOf(msg.GetOwnerE2EeBinding())
	}

	return VerifiedServerKey{
		SuiteID:          suiteID,
		PublicKey:        slices.Clone(pubKey),
		BaseURL:          normTargetURL,
		KeyID:            peercrypto.KeyID(suiteID, pubKey),
		RotationChain:    chain,
		OwnerE2EEBinding: binding,
	}, nil
}

func (f *serverKeyFetcher) lookup(normURL, expectedKeyID string) (ServerKeyCacheEntry, bool) {
	now := f.now()
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()

	rec, ok := f.cache[normURL]
	if !ok {
		return ServerKeyCacheEntry{}, false
	}

	switch rec.kind {
	case ServerKeyCacheNegative:
		if !rec.expiresAt.After(now) {
			delete(f.cache, normURL)
			return ServerKeyCacheEntry{}, false
		}
		return ServerKeyCacheEntry{
			Kind:      ServerKeyCacheNegative,
			Err:       fmt.Errorf("%w: %w", ErrServerKeyCached, rec.err),
			ExpiresAt: rec.expiresAt,
		}, true

	case ServerKeyCachePositive:
		if expectedKeyID != "" && len(rec.mismatches) > 0 {
			if m, hasMismatch := rec.mismatches[expectedKeyID]; hasMismatch {
				if m.expiresAt.After(now) {
					return ServerKeyCacheEntry{
						Kind:      ServerKeyCacheMismatch,
						Err:       fmt.Errorf("%w: %w", ErrServerKeyCached, m.err),
						ExpiresAt: m.expiresAt,
					}, true
				}
				delete(rec.mismatches, expectedKeyID)
				f.cache[normURL] = rec
			}
		}
		if !rec.expiresAt.After(now) {
			pruneExpiredMismatches(rec.mismatches, now)
			if len(rec.mismatches) == 0 {
				delete(f.cache, normURL)
			} else {
				rec.kind = ServerKeyCacheMismatch
				rec.key = nil
				rec.expiresAt = maxMismatchExpiry(rec.mismatches)
				f.cache[normURL] = rec
			}
			return ServerKeyCacheEntry{}, false
		}
		cloned := cloneVerifiedServerKey(*rec.key)
		return ServerKeyCacheEntry{
			Kind:      ServerKeyCachePositive,
			Key:       &cloned,
			ExpiresAt: rec.expiresAt,
		}, true

	case ServerKeyCacheMismatch:
		if expectedKeyID != "" && len(rec.mismatches) > 0 {
			if m, hasMismatch := rec.mismatches[expectedKeyID]; hasMismatch {
				if m.expiresAt.After(now) {
					return ServerKeyCacheEntry{
						Kind:      ServerKeyCacheMismatch,
						Err:       fmt.Errorf("%w: %w", ErrServerKeyCached, m.err),
						ExpiresAt: m.expiresAt,
					}, true
				}
				delete(rec.mismatches, expectedKeyID)
			}
		}
		pruneExpiredMismatches(rec.mismatches, now)
		if len(rec.mismatches) == 0 {
			delete(f.cache, normURL)
		} else {
			rec.expiresAt = maxMismatchExpiry(rec.mismatches)
			f.cache[normURL] = rec
		}
		return ServerKeyCacheEntry{}, false

	default:
		delete(f.cache, normURL)
		return ServerKeyCacheEntry{}, false
	}
}

func (f *serverKeyFetcher) getNegative(normURL string) (error, bool) {
	entry, ok := f.lookup(normURL, "")
	if !ok || entry.Kind != ServerKeyCacheNegative {
		return nil, false
	}
	return entry.Err, true
}

func (f *serverKeyFetcher) setNegative(normURL string, err error) {
	now := f.now()
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()

	evictExpiredAndBound(f.cache, normURL, now, func(r serverKeyCacheRecord) time.Time { return r.effectiveExpiresAt() })
	f.cache[normURL] = serverKeyCacheRecord{
		kind:      ServerKeyCacheNegative,
		err:       err,
		expiresAt: now.Add(f.negativeCacheTTL),
	}
}

func (f *serverKeyFetcher) setMismatch(normURL, expectedKeyID string, err error) {
	now := f.now()
	exp := now.Add(f.negativeCacheTTL)

	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()

	evictExpiredAndBound(f.cache, normURL, now, func(r serverKeyCacheRecord) time.Time { return r.effectiveExpiresAt() })
	rec, ok := f.cache[normURL]
	if !ok || rec.kind == ServerKeyCacheNegative {
		rec = serverKeyCacheRecord{
			kind:      ServerKeyCacheMismatch,
			expiresAt: exp,
		}
	}
	if rec.mismatches == nil {
		rec.mismatches = make(map[string]mismatchCacheEntry)
	}
	evictExpiredAndBound(rec.mismatches, expectedKeyID, now, func(e mismatchCacheEntry) time.Time { return e.expiresAt })
	rec.mismatches[expectedKeyID] = mismatchCacheEntry{
		err:       err,
		expiresAt: exp,
	}
	if rec.kind == ServerKeyCacheMismatch && exp.After(rec.expiresAt) {
		rec.expiresAt = exp
	}
	f.cache[normURL] = rec
}

func (f *serverKeyFetcher) setPositive(normURL string, key VerifiedServerKey) {
	now := f.now()
	cloned := cloneVerifiedServerKey(key)

	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()

	evictExpiredAndBound(f.cache, normURL, now, func(r serverKeyCacheRecord) time.Time { return r.effectiveExpiresAt() })
	var mismatches map[string]mismatchCacheEntry
	if prev, ok := f.cache[normURL]; ok && prev.kind == ServerKeyCachePositive && prev.key != nil && prev.key.KeyID == cloned.KeyID {
		pruneExpiredMismatches(prev.mismatches, now)
		delete(prev.mismatches, cloned.KeyID)
		if len(prev.mismatches) > 0 {
			mismatches = prev.mismatches
		}
	}
	f.cache[normURL] = serverKeyCacheRecord{
		kind:       ServerKeyCachePositive,
		key:        &cloned,
		expiresAt:  now.Add(f.positiveCacheTTL),
		mismatches: mismatches,
	}
}

func pruneExpiredMismatches(m map[string]mismatchCacheEntry, now time.Time) {
	for k, e := range m {
		if !e.expiresAt.After(now) {
			delete(m, k)
		}
	}
}

func maxMismatchExpiry(m map[string]mismatchCacheEntry) time.Time {
	var latest time.Time
	for _, e := range m {
		if e.expiresAt.After(latest) {
			latest = e.expiresAt
		}
	}
	return latest
}

func evictExpiredAndBound[V any](m map[string]V, newKey string, now time.Time, expiresAt func(V) time.Time) {
	for k, entry := range m {
		if !expiresAt(entry).After(now) {
			delete(m, k)
		}
	}
	if _, exists := m[newKey]; exists || len(m) < MaxNegativeCacheEntries {
		return
	}
	var oldestKey string
	var oldestExp time.Time
	first := true
	for k, entry := range m {
		exp := expiresAt(entry)
		if first || exp.Before(oldestExp) {
			oldestKey = k
			oldestExp = exp
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}
