package auth

import (
	"maps"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type challengeKind uint8

const (
	challengeSetup challengeKind = iota + 1
	challengeLogin
	challengeAddPasskey
)

const maxPendingChallenges = 1024

type challengeEntry struct {
	kind        challengeKind
	sessionData *webauthn.SessionData
	expiresAt   time.Time

	// Setup/recovery fields (unused for login and add-passkey).
	authTokenID int64
	isRecovery  bool
	displayName string
}

type challengeStore struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]challengeEntry
}

func newChallengeStore(ttl time.Duration, now func() time.Time) *challengeStore {
	return &challengeStore{
		ttl:     ttl,
		now:     now,
		entries: make(map[string]challengeEntry),
	}
}

func (c *challengeStore) put(entry challengeEntry) (string, error) {
	id, err := randomBase64URL(24)
	if err != nil {
		return "", err
	}

	now := c.now()
	entry.expiresAt = now.Add(c.ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneLocked(now)
	if len(c.entries) >= maxPendingChallenges {
		c.evictOldestLocked()
	}
	c.entries[id] = entry
	return id, nil
}

func (c *challengeStore) consume(id string, expectedKind challengeKind) (challengeEntry, bool) {
	if id == "" {
		return challengeEntry{}, false
	}

	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneLocked(now)

	entry, ok := c.entries[id]
	if !ok {
		return challengeEntry{}, false
	}
	if entry.kind != expectedKind {
		return challengeEntry{}, false
	}
	delete(c.entries, id)
	if !entry.expiresAt.After(now) {
		return challengeEntry{}, false
	}
	return entry, true
}

func (c *challengeStore) pruneLocked(now time.Time) {
	maps.DeleteFunc(c.entries, func(_ string, entry challengeEntry) bool {
		return !entry.expiresAt.After(now)
	})
}

func (c *challengeStore) evictOldestLocked() {
	var oldestID string
	var oldestExp time.Time
	first := true
	for id, entry := range c.entries {
		if first || entry.expiresAt.Before(oldestExp) {
			oldestID = id
			oldestExp = entry.expiresAt
			first = false
		}
	}
	if !first {
		delete(c.entries, oldestID)
	}
}
