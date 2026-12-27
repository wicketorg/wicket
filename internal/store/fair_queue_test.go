package store

import (
	"slices"
	"strings"
	"testing"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func seedFairQueuePeers(t *testing.T, st *Store, nowMs int64) (int64, int64, int64) {
	t.Helper()
	makePeer := func(pubID, url string) int64 {
		urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL(url)
		if err != nil {
			t.Fatalf("EncryptPeerBaseURL(%s): %v", pubID, err)
		}
		nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, pubID)
		if err != nil {
			t.Fatalf("EncryptPeerDisplayName(%s): %v", pubID, err)
		}
		p, err := st.Writer().InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:              pubID,
			BaseUrlCiphertext:     urlCT,
			BaseUrlNonce:          urlNonce,
			BaseUrlBlindIndex:     urlIdx,
			DisplayNameCiphertext: nameCT,
			DisplayNameNonce:      nameNonce,
			SupportedSuites:       "mldsa65-ed25519-v1",
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if err != nil {
			t.Fatalf("InsertVerifiedGroupPeer(%s): %v", pubID, err)
		}
		return p.ID
	}
	return makePeer("p1", "https://p1.example.com"),
		makePeer("p2", "https://p2.example.com"),
		makePeer("p3", "https://p3.example.com")
}

func TestListDueOutboxFairParityAndWindowPlan(t *testing.T) {
	t.Parallel()

	const nowMs int64 = 10000
	st := openTestStore(t)
	p1, p2, p3 := seedFairQueuePeers(t, st, nowMs)

	insertMsg := func(convID int64, id string) int64 {
		m, err := st.Writer().InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
			PublicID:       id,
			ConversationID: convID,
			Direction:      "outgoing",
			Status:         "pending",
			CreatedAt:      nowMs,
			UpdatedAt:      nowMs,
		})
		if err != nil {
			t.Fatalf("InsertMessage(%s): %v", id, err)
		}
		return m.ID
	}

	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-fair",
		OwnRole:   "member",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}

	specs := []struct {
		peerID        int64
		nextAttemptAt int64
		label         string
	}{
		{p1, 100, "p1-1"},
		{p1, 100, "p1-2"},
		{p1, 100, "p1-3"},
		{p1, 200, "p1-4"},
		{p2, 100, "p2-1"},
		{p2, 150, "p2-2"},
		{p2, 300, "p2-3"},
		{p3, 500, "p3-1"},
		{p3, nowMs + 1, "p3-future"},
	}
	for _, s := range specs {
		msgID := insertMsg(conv.ID, s.label)
		if _, err := st.Writer().InsertOutbox(t.Context(), sqlcgen.InsertOutboxParams{
			MessageID:     msgID,
			PeerID:        s.peerID,
			Attempts:      0,
			NextAttemptAt: s.nextAttemptAt,
			CreatedAt:     nowMs,
			UpdatedAt:     nowMs,
		}); err != nil {
			t.Fatalf("InsertOutbox(%s): %v", s.label, err)
		}
	}

	// Reference correlated subquery (the pre-optimization query).
	const refQuery = `
SELECT o.id
FROM outbox o
WHERE o.next_attempt_at <= ?1
  AND (
      SELECT COUNT(*)
      FROM outbox o2
      WHERE o2.peer_id = o.peer_id
        AND o2.next_attempt_at <= ?1
        AND (o2.next_attempt_at < o.next_attempt_at OR (o2.next_attempt_at = o.next_attempt_at AND o2.id < o.id))
  ) < ?2
ORDER BY o.next_attempt_at ASC, o.id ASC
LIMIT ?3`

	for _, tc := range []struct {
		perPeer int64
		limit   int64
	}{
		{0, 10},
		{1, 10},
		{2, 10},
		{2, 3},
		{5, 20},
	} {
		gotRows, err := st.ListDueOutboxFair(t.Context(), nowMs, tc.perPeer, tc.limit)
		if err != nil {
			t.Fatalf("ListDueOutboxFair(%+v): %v", tc, err)
		}
		gotIDs := make([]int64, len(gotRows))
		for i, r := range gotRows {
			gotIDs[i] = r.ID
		}

		var wantIDs []int64
		qRows, err := st.reader.QueryContext(t.Context(), refQuery, nowMs, tc.perPeer, tc.limit)
		if err != nil {
			t.Fatalf("ref query: %v", err)
		}
		for qRows.Next() {
			var id int64
			if err := qRows.Scan(&id); err != nil {
				_ = qRows.Close()
				t.Fatalf("scan ref id: %v", err)
			}
			wantIDs = append(wantIDs, id)
		}
		if err := qRows.Err(); err != nil {
			_ = qRows.Close()
			t.Fatalf("ref query rows: %v", err)
		}
		_ = qRows.Close()

		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("perPeer=%d limit=%d: got IDs %v, want %v", tc.perPeer, tc.limit, gotIDs, wantIDs)
		}
	}

	assertExplainUsesWindowFunction(t, st, listDueOutboxFairSQL, nowMs, int64(2), int64(10))
}

func TestListDueControlOutboxFairParityAndWindowPlan(t *testing.T) {
	t.Parallel()

	const nowMs int64 = 10000
	st := openTestStore(t)
	p1, p2, p3 := seedFairQueuePeers(t, st, nowMs)

	specs := []struct {
		peerID        int64
		nextAttemptAt int64
		key           string
	}{
		{p1, 100, "p1-1"},
		{p1, 100, "p1-2"},
		{p1, 100, "p1-3"},
		{p1, 200, "p1-4"},
		{p2, 100, "p2-1"},
		{p2, 150, "p2-2"},
		{p2, 300, "p2-3"},
		{p3, 500, "p3-1"},
		{p3, nowMs + 1, "p3-future"},
	}
	for _, s := range specs {
		if _, err := st.Writer().UpsertControlOutbox(t.Context(), sqlcgen.UpsertControlOutboxParams{
			RpcType:           "deliver_group_event",
			PeerID:            s.peerID,
			DedupeKey:         s.key,
			PayloadCiphertext: []byte{},
			PayloadNonce:      []byte{},
			Attempts:          0,
			NextAttemptAt:     s.nextAttemptAt,
			MaxRetryUntil:     nowMs + 100000,
			CreatedAt:         nowMs,
			UpdatedAt:         nowMs,
		}); err != nil {
			t.Fatalf("UpsertControlOutbox(%s): %v", s.key, err)
		}
	}

	const refQuery = `
SELECT co.id
FROM control_outbox co
WHERE co.next_attempt_at <= ?1
  AND (
      SELECT COUNT(*)
      FROM control_outbox co2
      WHERE co2.peer_id = co.peer_id
        AND co2.next_attempt_at <= ?1
        AND (co2.next_attempt_at < co.next_attempt_at OR (co2.next_attempt_at = co.next_attempt_at AND co2.id < co.id))
  ) < ?2
ORDER BY co.next_attempt_at ASC, co.id ASC
LIMIT ?3`

	for _, tc := range []struct {
		perPeer int64
		limit   int64
	}{
		{0, 10},
		{1, 10},
		{2, 10},
		{2, 3},
		{5, 20},
	} {
		gotRows, err := st.ListDueControlOutboxFair(t.Context(), nowMs, tc.perPeer, tc.limit)
		if err != nil {
			t.Fatalf("ListDueControlOutboxFair(%+v): %v", tc, err)
		}
		gotIDs := make([]int64, len(gotRows))
		for i, r := range gotRows {
			gotIDs[i] = r.ID
		}

		var wantIDs []int64
		qRows, err := st.reader.QueryContext(t.Context(), refQuery, nowMs, tc.perPeer, tc.limit)
		if err != nil {
			t.Fatalf("ref query: %v", err)
		}
		for qRows.Next() {
			var id int64
			if err := qRows.Scan(&id); err != nil {
				_ = qRows.Close()
				t.Fatalf("scan ref id: %v", err)
			}
			wantIDs = append(wantIDs, id)
		}
		if err := qRows.Err(); err != nil {
			_ = qRows.Close()
			t.Fatalf("ref query rows: %v", err)
		}
		_ = qRows.Close()

		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("perPeer=%d limit=%d: got IDs %v, want %v", tc.perPeer, tc.limit, gotIDs, wantIDs)
		}
	}

	assertExplainUsesWindowFunction(t, st, listDueControlOutboxFairSQL, nowMs, int64(2), int64(10))
}

func assertExplainUsesWindowFunction(t *testing.T, st *Store, query string, args ...any) {
	t.Helper()
	if !strings.Contains(query, "ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY next_attempt_at ASC, id ASC)") {
		t.Fatalf("query does not use ROW_NUMBER() window function:\n%s", query)
	}
	rows, err := st.reader.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer func() { _ = rows.Close() }()

	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN rows: %v", err)
	}
	joined := strings.Join(details, "\n")
	if !strings.Contains(joined, "CO-ROUTINE") {
		t.Fatalf("expected window-function plan with CO-ROUTINE, got:\n%s", joined)
	}
	if strings.Contains(joined, "CORRELATED") {
		t.Fatalf("expected no CORRELATED subquery in plan, got:\n%s", joined)
	}
}
