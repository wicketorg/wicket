package auth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/wicketchat/wicket/internal/edge"
)

type challengeKind uint8

const (
	challengeSetup challengeKind = iota + 1
	challengeLogin
	challengeAddPasskey
)

const (
	maxPendingChallengesPerClient = 3
	maxPendingChallenges          = 1024
)

type challengeEntry struct {
	kind        challengeKind
	clientKey   string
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

// put stores entry under the client key of ctx and returns its challenge ID.
// A client key with maxPendingChallengesPerClient entries loses its oldest one.
// A full store refuses the entry with Connect resource_exhausted.
// Calls without a client key (only tests that call services directly) share the key "".
func (c *challengeStore) put(ctx context.Context, entry challengeEntry) (string, error) {
	id, err := randomBase64URL(24)
	if err != nil {
		return "", connect.NewError(connect.CodeInternal, fmt.Errorf("generate challenge id: %w", err))
	}

	now := c.now()
	entry.clientKey = edge.ClientKey(ctx)
	entry.expiresAt = now.Add(c.ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneLocked(now)
	c.evictClientOldestLocked(entry.clientKey)
	if len(c.entries) >= maxPendingChallenges {
		return "", connect.NewError(connect.CodeResourceExhausted, errors.New("too many pending passkey requests; wait a few minutes and try again"))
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

// evictClientOldestLocked removes the oldest entry of clientKey when it has
// maxPendingChallengesPerClient entries.
func (c *challengeStore) evictClientOldestLocked(clientKey string) {
	var oldestID string
	var oldestExp time.Time
	count := 0
	for id, entry := range c.entries {
		if entry.clientKey != clientKey {
			continue
		}
		if count == 0 || entry.expiresAt.Before(oldestExp) {
			oldestID = id
			oldestExp = entry.expiresAt
		}
		count++
	}
	if count >= maxPendingChallengesPerClient {
		delete(c.entries, oldestID)
	}
}
