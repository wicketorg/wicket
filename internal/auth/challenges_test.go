package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wicketorg/wicket/internal/edge"
)

func clientCtx(t *testing.T, ip string) context.Context {
	t.Helper()
	var ctx context.Context
	h := edge.WithClientKey("")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctx = r.Context()
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	req.RemoteAddr = ip + ":1234"
	h.ServeHTTP(httptest.NewRecorder(), req)
	return ctx
}

func steppingStore() *challengeStore {
	now := time.Unix(1_700_000_000, 0)
	return newChallengeStore(5*time.Minute, func() time.Time {
		now = now.Add(time.Millisecond)
		return now
	})
}

func TestChallengeStorePerClientCapEvictsOwnOldest(t *testing.T) {
	c := steppingStore()
	a := clientCtx(t, "192.0.2.1")
	b := clientCtx(t, "192.0.2.2")

	other, err := c.put(b, challengeEntry{kind: challengeLogin})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 4)
	for range 4 {
		id, err := c.put(a, challengeEntry{kind: challengeLogin})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	if _, ok := c.consume(ids[0], challengeLogin); ok {
		t.Fatal("oldest challenge of client a was not evicted")
	}
	for _, id := range append(ids[1:], other) {
		if _, ok := c.consume(id, challengeLogin); !ok {
			t.Fatalf("challenge %s was evicted", id)
		}
	}
}

func TestChallengeStoreFullEvictsGloballyOldest(t *testing.T) {
	c := steppingStore()
	firstID, err := c.put(clientCtx(t, "10.0.0.0"), challengeEntry{kind: challengeLogin})
	if err != nil {
		t.Fatal(err)
	}
	var secondID string
	for i := 1; i < maxPendingChallenges; i++ {
		ctx := clientCtx(t, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
		id, putErr := c.put(ctx, challengeEntry{kind: challengeLogin})
		if putErr != nil {
			t.Fatal(putErr)
		}
		if i == 1 {
			secondID = id
		}
	}

	newID, err := c.put(clientCtx(t, "192.0.2.9"), challengeEntry{kind: challengeLogin})
	if err != nil {
		t.Fatalf("expected full store to evict oldest and accept owner login, got %v", err)
	}
	if len(c.entries) != maxPendingChallenges {
		t.Fatalf("store has %d entries, want %d", len(c.entries), maxPendingChallenges)
	}
	if _, ok := c.consume(firstID, challengeLogin); ok {
		t.Fatal("globally oldest challenge was not evicted")
	}
	if _, ok := c.consume(secondID, challengeLogin); !ok {
		t.Fatal("second oldest challenge was evicted")
	}
	if _, ok := c.consume(newID, challengeLogin); !ok {
		t.Fatal("new challenge was not stored")
	}
}
