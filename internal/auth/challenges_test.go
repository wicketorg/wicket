package auth

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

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

func TestChallengeStoreFullRejects(t *testing.T) {
	c := steppingStore()
	for i := range maxPendingChallenges {
		ctx := clientCtx(t, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
		if _, err := c.put(ctx, challengeEntry{kind: challengeLogin}); err != nil {
			t.Fatal(err)
		}
	}
	before := maps.Clone(c.entries)

	_, err := c.put(clientCtx(t, "192.0.2.9"), challengeEntry{kind: challengeLogin})
	if got := connect.CodeOf(err); got != connect.CodeResourceExhausted {
		t.Fatalf("code = %v, want resource_exhausted (err: %v)", got, err)
	}
	if len(c.entries) != len(before) {
		t.Fatalf("store has %d entries, want %d", len(c.entries), len(before))
	}
	for id := range before {
		if _, ok := c.entries[id]; !ok {
			t.Fatalf("challenge %s was evicted", id)
		}
	}
}
