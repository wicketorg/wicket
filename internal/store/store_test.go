package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/pressly/goose/v3"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func openTestStore(t *testing.T, opts ...Option) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	allOpts := append([]Option{WithKEK(testKEK())}, opts...)
	st, err := Open(t.Context(), dbPath, allOpts...)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close(): %v", err)
		}
	})
	return st
}

func queryPragmaString(t *testing.T, db *sql.DB, pragma string) string {
	t.Helper()
	var val string
	if err := db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&val); err != nil {
		t.Fatalf("PRAGMA %s: %v", pragma, err)
	}
	return val
}

func queryPragmaInt(t *testing.T, db *sql.DB, pragma string) int {
	t.Helper()
	var val int
	if err := db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&val); err != nil {
		t.Fatalf("PRAGMA %s: %v", pragma, err)
	}
	return val
}

func TestOpenPragmasAndPools(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "nested", "wicket.db")

	st, err := Open(ctx, dbPath, WithKEK(testKEK()))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	if got := queryPragmaString(t, st.writer, "journal_mode"); got != "wal" {
		t.Fatalf("writer journal_mode = %q, want wal", got)
	}
	if got := queryPragmaInt(t, st.writer, "busy_timeout"); got != 5000 {
		t.Fatalf("writer busy_timeout = %d, want 5000", got)
	}
	if got := queryPragmaInt(t, st.writer, "foreign_keys"); got != 1 {
		t.Fatalf("writer foreign_keys = %d, want 1", got)
	}
	if got := queryPragmaInt(t, st.writer, "query_only"); got != 0 {
		t.Fatalf("writer query_only = %d, want 0", got)
	}

	if got := queryPragmaInt(t, st.reader, "busy_timeout"); got != 5000 {
		t.Fatalf("reader busy_timeout = %d, want 5000", got)
	}
	if got := queryPragmaInt(t, st.reader, "foreign_keys"); got != 1 {
		t.Fatalf("reader foreign_keys = %d, want 1", got)
	}
	if got := queryPragmaInt(t, st.reader, "query_only"); got != 1 {
		t.Fatalf("reader query_only = %d, want 1", got)
	}

	// Attempting a write through the reader pool must fail because query_only=ON.
	now := time.Now().UnixMilli()
	_, err = st.Reader().UpsertServerIdentity(ctx, sqlcgen.UpsertServerIdentityParams{
		DisplayName: "Alice",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err == nil {
		t.Fatal("expected write on reader pool to fail under query_only=ON")
	}

	// Reopening the same DB must succeed cleanly (idempotent migrations).
	st2, err := Open(ctx, dbPath, WithKEK(testKEK()))
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("re-Open Close: %v", err)
	}
}

func TestOpenFileModes(t *testing.T) {
	assertModes := func(t *testing.T, dir, dbPath string, extra ...string) {
		t.Helper()
		st, err := Open(t.Context(), dbPath, WithKEK(testKEK()))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		want := map[string]fs.FileMode{dir: 0o700, dbPath: 0o600}
		for _, path := range extra {
			want[path] = 0o600
		}
		for path, want := range want {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("Stat(%q): %v", path, err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Fatalf("%s mode = %o, want %o", path, got, want)
			}
		}
	}

	t.Run("new database", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		assertModes(t, dir, filepath.Join(dir, "wicket.db"))
	})

	t.Run("existing 0755 dir and 0644 file become 0700 and 0600", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		dbPath := filepath.Join(dir, "wicket.db")
		walPath := dbPath + "-wal"
		// A first Store keeps a live WAL file, so SQLite does not recreate it.
		first, err := Open(t.Context(), dbPath, WithKEK(testKEK()))
		if err != nil {
			t.Fatalf("Open first: %v", err)
		}
		t.Cleanup(func() { _ = first.Close() })
		if err = os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{dbPath, walPath} {
			if err = os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		assertModes(t, dir, dbPath, walPath)
	})
}

func TestWithTxBeginImmediateAndRollback(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "tx.db")
	st, err := Open(ctx, dbPath, WithKEK(testKEK()))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	// Rollback on error leaves no persisted state.
	sentinel := errors.New("abort tx")
	now := time.Now().UnixMilli()
	err = st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, upsertErr := q.UpsertServerIdentity(ctx, sqlcgen.UpsertServerIdentityParams{
			DisplayName: "RolledBack",
			CreatedAt:   now,
			UpdatedAt:   now,
		}); upsertErr != nil {
			return upsertErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WithTx err = %v, want %v", err, sentinel)
	}
	if _, getErr := st.Reader().GetServerIdentity(ctx); !errors.Is(getErr, sql.ErrNoRows) {
		t.Fatalf("GetServerIdentity after rollback = %v, want sql.ErrNoRows", getErr)
	}

	// Verify BEGIN IMMEDIATE acquires the RESERVED write lock immediately before
	// any write statement executes, blocking another connection with busy_timeout=0.
	other, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_busy_timeout=0&_txlock=immediate")
	if err != nil {
		t.Fatalf("open probe connection: %v", err)
	}
	t.Cleanup(func() { _ = other.Close() })

	err = st.WithTx(ctx, func(_ *sqlcgen.Queries) error {
		tx, beginErr := other.BeginTx(ctx, nil)
		if beginErr == nil {
			_ = tx.Rollback()
			return errors.New("expected second BEGIN IMMEDIATE to fail while WithTx holds write lock")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("BEGIN IMMEDIATE verification failed: %v", err)
	}
}

func TestCascadeDeletes(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)
	now := time.Now().UnixMilli()

	var (
		peerID      int64
		convID      int64
		msgID       int64
		incomingID  int64
		sharedMsgID = uuid.NewV7().String()
		invPub      string
	)
	err := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		peerURLCT, peerURLNonce, peerURLIdx, encErr := st.EncryptPeerBaseURL("https://bob.example.com")
		if encErr != nil {
			return encErr
		}
		peerNameCT, peerNameNonce, encErr := st.EncryptPeerDisplayName(peerURLIdx, "Bob")
		if encErr != nil {
			return encErr
		}
		peer, txErr := q.UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
			PublicID:              uuid.NewV7().String(),
			BaseUrlCiphertext:     peerURLCT,
			BaseUrlNonce:          peerURLNonce,
			BaseUrlBlindIndex:     peerURLIdx,
			DisplayNameCiphertext: peerNameCT,
			DisplayNameNonce:      peerNameNonce,
			SupportedSuites:       "mldsa65-ed25519-v1",
			CreatedAt:             now,
			UpdatedAt:             now,
		})
		if txErr != nil {
			return txErr
		}
		peerID = peer.ID

		if _, txErr = q.UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
			PeerID:    peer.ID,
			SuiteID:   "mldsa65-ed25519-v1",
			KeyID:     "bob-key-1",
			PublicKey: []byte("pubkey-bytes"),
			CreatedAt: now,
		}); txErr != nil {
			return txErr
		}

		conv, txErr := q.InsertConversation(ctx, sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now,
			UpdatedAt: now,
		})
		if txErr != nil {
			return txErr
		}
		convID = conv.ID

		if txErr = q.InsertConversationMember(ctx, sqlcgen.InsertConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         peer.ID,
			CreatedAt:      now,
		}); txErr != nil {
			return txErr
		}

		msg, txErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:       sharedMsgID,
			ConversationID: conv.ID,
			SenderPeerID:   sql.NullInt64{},
			Direction:      "outgoing",
			Status:         "pending",
			CreatedAt:      now,
			UpdatedAt:      now,
		})
		if txErr != nil {
			return txErr
		}
		msgID = msg.ID

		// Incoming message in another conversation sharing the same public_id
		// as the outgoing message; deleting the peer sets sender_peer_id = NULL
		// and must not collide with idx_messages_owner_public_id.
		conv2, txErr := q.InsertConversation(ctx, sqlcgen.InsertConversationParams{
			PublicID:  uuid.NewV7().String(),
			Kind:      "dm",
			CreatedAt: now,
			UpdatedAt: now,
		})
		if txErr != nil {
			return txErr
		}
		incoming, txErr := q.InsertMessage(ctx, sqlcgen.InsertMessageParams{
			PublicID:       sharedMsgID,
			ConversationID: conv2.ID,
			SenderPeerID:   sql.NullInt64{Int64: peer.ID, Valid: true},
			Direction:      "incoming",
			Status:         "received",
			CreatedAt:      now + 1,
			UpdatedAt:      now + 1,
		})
		if txErr != nil {
			return txErr
		}
		incomingID = incoming.ID

		if _, txErr = q.InsertOutbox(ctx, sqlcgen.InsertOutboxParams{
			MessageID:     msg.ID,
			PeerID:        peer.ID,
			Attempts:      0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); txErr != nil {
			return txErr
		}

		invPub = uuid.NewV7().String()
		labelCT, labelNonce, encErr := st.EncryptInviteLabel(invPub, "Bob")
		if encErr != nil {
			return encErr
		}
		inv, txErr := q.InsertInvite(ctx, sqlcgen.InsertInviteParams{
			PublicID:        invPub,
			TokenHash:       []byte("hash-1"),
			LabelCiphertext: labelCT,
			LabelNonce:      labelNonce,
			CreatedAt:       now,
			ExpiresAt:       now + 60_000,
		})
		if txErr != nil {
			return txErr
		}
		if _, txErr = q.ConsumeInvite(ctx, sqlcgen.ConsumeInviteParams{
			ConsumedAt:       sql.NullInt64{Int64: now, Valid: true},
			ConsumedByPeerID: sql.NullInt64{Int64: peer.ID, Valid: true},
			ID:               inv.ID,
			ExpiresAt:        now,
		}); txErr != nil {
			return txErr
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	// Deleting peer cascades to peer_keys, conversation_members, and outbox,
	// while preserving the consumed invite row with consumed_by_peer_id = NULL.
	if _, err = st.Writer().DeletePeerByID(ctx, peerID); err != nil {
		t.Fatalf("DeletePeerByID: %v", err)
	}

	if _, err = st.Reader().GetPeerKeyByKeyID(ctx, "bob-key-1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected peer_keys cascade delete, got err = %v", err)
	}
	members, err := st.Reader().ListConversationMemberPeerIDs(ctx, convID)
	if err != nil {
		t.Fatalf("ListConversationMemberPeerIDs: %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("expected conversation_members cascade delete, got %v", members)
	}
	due, err := st.Reader().ListDueOutbox(ctx, sqlcgen.ListDueOutboxParams{
		NextAttemptAt: now + 1000,
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("ListDueOutbox: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("expected outbox cascade delete, got %d rows", len(due))
	}
	inv, err := st.Reader().GetInviteByPublicID(ctx, invPub)
	if err != nil {
		t.Fatalf("GetInviteByPublicID: %v", err)
	}
	if inv.ConsumedByPeerID.Valid {
		t.Fatalf("expected invites.consumed_by_peer_id to be NULL after peer delete, got %+v", inv.ConsumedByPeerID)
	}
	incomingAfter, err := st.Reader().GetMessageByID(ctx, incomingID)
	if err != nil {
		t.Fatalf("GetMessageByID(incoming): %v", err)
	}
	if incomingAfter.SenderPeerID.Valid {
		t.Fatalf("expected incoming message sender_peer_id to be NULL after peer delete, got %+v", incomingAfter.SenderPeerID)
	}
	ownerMsg, err := st.Reader().GetOwnerMessageByPublicID(ctx, sharedMsgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID: %v", err)
	}
	if ownerMsg.ID != msgID {
		t.Fatalf("GetOwnerMessageByPublicID returned ID %d, want %d", ownerMsg.ID, msgID)
	}

	// Deleting the DM conversation cascades to its messages.
	if _, err := st.Writer().DeleteConversationByID(ctx, convID); err != nil {
		t.Fatalf("DeleteConversationByID: %v", err)
	}
	if _, err := st.Reader().GetMessageByID(ctx, msgID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected messages cascade delete, got err = %v", err)
	}
}

func TestConcurrentReadersAndWriters(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)

	const (
		numWriters       = 4
		writesPerWriter  = 25
		numReaders       = 8
		readsPerReader   = 40
		expectedTotalEvt = numWriters * writesPerWriter
	)

	var (
		wg        sync.WaitGroup
		errCount  atomic.Int64
		firstErr  atomic.Value
		recordErr = func(err error) {
			errCount.Add(1)
			firstErr.CompareAndSwap(nil, err)
		}
	)

	for range numWriters {
		wg.Go(func() {
			for range writesPerWriter {
				if _, err := st.AppendEvent(ctx, "message_created", []byte(`{"ok":true}`), time.Now().UnixMilli()); err != nil {
					recordErr(err)
					return
				}
			}
		})
	}

	for range numReaders {
		wg.Go(func() {
			for range readsPerReader {
				if _, err := st.Reader().ListEventsAfter(ctx, sqlcgen.ListEventsAfterParams{
					ID:    0,
					Limit: 20,
				}); err != nil {
					recordErr(err)
					return
				}
				if _, err := st.Reader().GetEventBounds(ctx); err != nil {
					recordErr(err)
					return
				}
			}
		})
	}

	wg.Wait()

	if n := errCount.Load(); n != 0 {
		t.Fatalf("concurrent readers/writers hit %d errors; first: %v", n, firstErr.Load())
	}

	bounds, err := st.Reader().GetEventBounds(ctx)
	if err != nil {
		t.Fatalf("GetEventBounds: %v", err)
	}
	if bounds.MaxID != expectedTotalEvt {
		t.Fatalf("MaxID = %d, want %d", bounds.MaxID, expectedTotalEvt)
	}
}

func TestMessageIdempotency(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)
	now := time.Now().UnixMilli()

	aURLCT, aURLNonce, aURLIdx, err := st.EncryptPeerBaseURL("https://peer-a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	aNameCT, aNameNonce, err := st.EncryptPeerDisplayName(aURLIdx, "Peer A")
	if err != nil {
		t.Fatal(err)
	}
	peerA, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     aURLCT,
		BaseUrlNonce:          aURLNonce,
		BaseUrlBlindIndex:     aURLIdx,
		DisplayNameCiphertext: aNameCT,
		DisplayNameNonce:      aNameNonce,
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer A: %v", err)
	}
	bURLCT, bURLNonce, bURLIdx, err := st.EncryptPeerBaseURL("https://peer-b.example.com")
	if err != nil {
		t.Fatal(err)
	}
	bNameCT, bNameNonce, err := st.EncryptPeerDisplayName(bURLIdx, "Peer B")
	if err != nil {
		t.Fatal(err)
	}
	peerB, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     bURLCT,
		BaseUrlNonce:          bURLNonce,
		BaseUrlBlindIndex:     bURLIdx,
		DisplayNameCiphertext: bNameCT,
		DisplayNameNonce:      bNameNonce,
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer B: %v", err)
	}

	conv, err := st.Writer().InsertConversation(ctx, sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertConversation: %v", err)
	}

	// 1. Owner-sent message: duplicate public_id must be rejected.
	ownerPubID := uuid.NewV7().String()
	_, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       ownerPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{},
		Direction:      "outgoing",
		Status:         "pending",
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err != nil {
		t.Fatalf("insert owner message: %v", err)
	}
	_, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       ownerPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{},
		Direction:      "outgoing",
		Status:         "pending",
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err == nil {
		t.Fatal("expected duplicate owner-sent public_id to be rejected")
	}

	// 2. Received message: duplicate (sender_peer_id, public_id) must be rejected.
	sharedPubID := uuid.NewV7().String()
	_, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       sharedPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerA.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 1,
		UpdatedAt:      now + 1,
	})
	if err != nil {
		t.Fatalf("insert peerA message: %v", err)
	}
	_, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       sharedPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerA.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 2,
		UpdatedAt:      now + 2,
	})
	if err == nil {
		t.Fatal("expected duplicate (sender_peer_id, public_id) to be rejected")
	}

	// 3. Same public_id from a different sender_peer_id in the SAME conversation must be rejected.
	_, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       sharedPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerB.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 3,
		UpdatedAt:      now + 3,
	})
	if err == nil {
		t.Fatal("expected duplicate public_id from different sender in same conversation to be rejected")
	}

	// 4. Same public_id from a different sender_peer_id in a DIFFERENT conversation must succeed.
	convOther, err := st.Writer().InsertConversation(ctx, sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "group",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertConversation(other): %v", err)
	}
	if _, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       sharedPubID,
		ConversationID: convOther.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerB.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 3,
		UpdatedAt:      now + 3,
	}); err != nil {
		t.Fatalf("expected same public_id in distinct conversation to succeed, got: %v", err)
	}

	// 5. Same public_id as an outgoing message in the same conversation must be rejected.
	if _, err = st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       ownerPubID,
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerB.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 4,
		UpdatedAt:      now + 4,
	}); err == nil {
		t.Fatal("expected incoming message colliding with outgoing public_id in same conversation to be rejected")
	}

	// 6. Verify newest-first cursor pagination.
	msgB, err := st.Writer().InsertMessage(ctx, sqlcgen.InsertMessageParams{
		PublicID:       uuid.NewV7().String(),
		ConversationID: conv.ID,
		SenderPeerID:   sql.NullInt64{Int64: peerB.ID, Valid: true},
		Direction:      "incoming",
		Status:         "received",
		CreatedAt:      now + 5,
		UpdatedAt:      now + 5,
	})
	if err != nil {
		t.Fatalf("insert peerB distinct message: %v", err)
	}
	page1, err := st.Reader().ListMessages(ctx, sqlcgen.ListMessagesParams{
		ConversationID: conv.ID,
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(page1) != 2 || page1[0].ID != msgB.ID {
		t.Fatalf("unexpected page1: %+v", page1)
	}
	page2, err := st.Reader().ListMessagesBeforeID(ctx, sqlcgen.ListMessagesBeforeIDParams{
		ConversationID: conv.ID,
		ID:             page1[len(page1)-1].ID,
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("ListMessagesBeforeID: %v", err)
	}
	if len(page2) != 1 || page2[0].PublicID != ownerPubID {
		t.Fatalf("unexpected page2: %+v", page2)
	}
}

type spyBroker struct {
	mu      sync.Mutex
	ids     []int64
	onEvent func(eventID int64)
}

func (b *spyBroker) Notify(eventID int64) {
	b.mu.Lock()
	b.ids = append(b.ids, eventID)
	cb := b.onEvent
	b.mu.Unlock()
	if cb != nil {
		cb(eventID)
	}
}

func TestEventsAppendNotifyAndPruning(t *testing.T) {
	ctx := t.Context()
	broker := &spyBroker{}
	st := openTestStore(t, WithEventBroker(broker))

	// Ensure broker.Notify runs AFTER commit so reader pool sees the row immediately.
	var visibleOnNotify atomic.Bool
	broker.onEvent = func(eventID int64) {
		evts, err := st.Reader().ListEventsAfter(ctx, sqlcgen.ListEventsAfterParams{
			ID:    eventID - 1,
			Limit: 1,
		})
		if err == nil && len(evts) == 1 && evts[0].ID == eventID {
			visibleOnNotify.Store(true)
		}
	}

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := range 10 {
		ts := baseTime.Add(time.Duration(i) * time.Hour).UnixMilli()
		if _, err := st.AppendEvent(ctx, "message_created", []byte("{}"), ts); err != nil {
			t.Fatalf("AppendEvent %d: %v", i, err)
		}
	}
	if !visibleOnNotify.Load() {
		t.Fatal("expected event to be visible on reader pool when broker.Notify is called")
	}
	if len(broker.ids) != 10 {
		t.Fatalf("broker notified %d times, want 10", len(broker.ids))
	}

	// One session expires before the prune time and one after it.
	for i, expiresAt := range []time.Time{baseTime.Add(time.Hour), baseTime.Add(30 * 24 * time.Hour)} {
		if _, err := st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
			TokenHash:  []byte{byte(i)},
			CreatedAt:  baseTime.UnixMilli(),
			ExpiresAt:  expiresAt.UnixMilli(),
			LastSeenAt: baseTime.UnixMilli(),
		}); err != nil {
			t.Fatalf("InsertSession %d: %v", i, err)
		}
	}

	// Prune events older than 3 hours relative to baseTime+9h (cutoff = baseTime+6h),
	// keeping at least 2 recent events. Events 0..5 (6 rows) are older than cutoff.
	deleted, err := st.PruneEvents(ctx, PruneConfig{
		MaxAge:  3 * time.Hour,
		MinKeep: 2,
		Now:     func() time.Time { return baseTime.Add(9 * time.Hour) },
	})
	if err != nil {
		t.Fatalf("PruneEvents (age): %v", err)
	}
	if deleted != 6 {
		t.Fatalf("deleted = %d, want 6", deleted)
	}
	if _, err = st.Reader().GetSessionByTokenHash(ctx, []byte{0}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired session lookup: expected sql.ErrNoRows, got %v", err)
	}
	if _, err = st.Reader().GetSessionByTokenHash(ctx, []byte{1}); err != nil {
		t.Fatalf("live session lookup: %v", err)
	}

	bounds, err := st.Reader().GetEventBounds(ctx)
	if err != nil {
		t.Fatalf("GetEventBounds: %v", err)
	}
	if bounds.MinID != 7 || bounds.MaxID != 10 {
		t.Fatalf("bounds = %+v, want MinID=7 MaxID=10", bounds)
	}

	// Prune excess down to MaxKeep=2.
	deleted, err = st.PruneEvents(ctx, PruneConfig{
		MaxKeep: 2,
	})
	if err != nil {
		t.Fatalf("PruneEvents (excess): %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted excess = %d, want 2", deleted)
	}
	bounds, err = st.Reader().GetEventBounds(ctx)
	if err != nil {
		t.Fatalf("GetEventBounds after excess prune: %v", err)
	}
	if bounds.MinID != 9 || bounds.MaxID != 10 {
		t.Fatalf("bounds after excess prune = %+v, want MinID=9 MaxID=10", bounds)
	}

	// Verify RunEventPruner runs periodically and stops cleanly on context cancel.
	pruneCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		st.RunEventPruner(pruneCtx, PruneConfig{
			Interval: 5 * time.Millisecond,
			MaxKeep:  1,
		})
	})

	// Wait until RunEventPruner trims the table down to the single latest event.
	deadline := time.After(2 * time.Second)
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		b, err := st.Reader().GetEventBounds(ctx)
		if err != nil {
			t.Fatalf("GetEventBounds in loop: %v", err)
		}
		if b.MinID == 10 && b.MaxID == 10 {
			break
		}
		select {
		case <-poll.C:
		case <-deadline:
			t.Fatalf("timed out waiting for RunEventPruner; bounds = %+v", b)
		}
	}

	cancel()
	wg.Wait()
}

func TestAuthTokenExpiryAndConsumption(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)
	now := int64(1_700_000_000_000)

	expired, err := st.Writer().InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
		Kind:      "recovery",
		TokenHash: []byte("expired-token"),
		CreatedAt: now - 20_000,
		ExpiresAt: sql.NullInt64{Int64: now - 1, Valid: true},
	})
	if err != nil {
		t.Fatalf("InsertAuthToken(expired): %v", err)
	}

	hasUnused, err := st.Reader().HasUnusedAuthToken(ctx, sqlcgen.HasUnusedAuthTokenParams{
		Kind:  "recovery",
		NowMs: now,
	})
	if err != nil {
		t.Fatalf("HasUnusedAuthToken(expired): %v", err)
	}
	if hasUnused {
		t.Fatal("expected expired recovery token not to be reported as unused")
	}

	rows, err := st.Writer().ConsumeAuthToken(ctx, sqlcgen.ConsumeAuthTokenParams{
		NowMs: now,
		ID:    expired.ID,
	})
	if err != nil {
		t.Fatalf("ConsumeAuthToken(expired): %v", err)
	}
	if rows != 0 {
		t.Fatalf("ConsumeAuthToken(expired) affected %d rows, want 0", rows)
	}

	active, err := st.Writer().InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
		Kind:      "recovery",
		TokenHash: []byte("active-token"),
		CreatedAt: now,
		ExpiresAt: sql.NullInt64{Int64: now + 60_000, Valid: true},
	})
	if err != nil {
		t.Fatalf("InsertAuthToken(active): %v", err)
	}

	hasUnused, err = st.Reader().HasUnusedAuthToken(ctx, sqlcgen.HasUnusedAuthTokenParams{
		Kind:  "recovery",
		NowMs: now,
	})
	if err != nil {
		t.Fatalf("HasUnusedAuthToken(active): %v", err)
	}
	if !hasUnused {
		t.Fatal("expected active recovery token to be reported as unused")
	}

	rows, err = st.Writer().ConsumeAuthToken(ctx, sqlcgen.ConsumeAuthTokenParams{
		NowMs: now + 100,
		ID:    active.ID,
	})
	if err != nil {
		t.Fatalf("ConsumeAuthToken(active): %v", err)
	}
	if rows != 1 {
		t.Fatalf("ConsumeAuthToken(active) affected %d rows, want 1", rows)
	}

	// Second consume must be rejected atomically.
	rows, err = st.Writer().ConsumeAuthToken(ctx, sqlcgen.ConsumeAuthTokenParams{
		NowMs: now + 200,
		ID:    active.ID,
	})
	if err != nil {
		t.Fatalf("ConsumeAuthToken(second): %v", err)
	}
	if rows != 0 {
		t.Fatalf("ConsumeAuthToken(second) affected %d rows, want 0", rows)
	}
}

func TestMigration00002GroupChatUpDownUp(t *testing.T) {
	ctx := t.Context()
	// Test 00001 <-> 00002 directly on a fresh database (v0.2.0's 00003 is a
	// breaking schema cut with no down-migration back to plaintext v2).
	v2DBPath := filepath.Join(t.TempDir(), "v2.db")
	v2DB, err := sql.Open("sqlite", buildDSN(v2DBPath, true))
	if err != nil {
		t.Fatalf("open v2 db: %v", err)
	}
	t.Cleanup(func() { _ = v2DB.Close() })

	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		t.Fatalf("fs.Sub(migrations): %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, v2DB, subFS)
	if err != nil {
		t.Fatalf("goose.NewProvider: %v", err)
	}
	if _, err = provider.UpTo(ctx, 2); err != nil {
		t.Fatalf("goose UpTo(2): %v", err)
	}

	assertTableExists := func(table string, want bool) {
		t.Helper()
		var name string
		qErr := v2DB.QueryRowContext(
			ctx,
			"SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
			table,
		).Scan(&name)
		got := qErr == nil
		if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
			t.Fatalf("query sqlite_master for %s: %v", table, qErr)
		}
		if got != want {
			t.Fatalf("table %s exists = %v, want %v", table, got, want)
		}
	}

	assertColumnExists := func(table, col string, want bool) {
		t.Helper()
		rows, qErr := v2DB.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if qErr != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, qErr)
		}
		defer func() { _ = rows.Close() }()
		var found bool
		for rows.Next() {
			var (
				cid       int
				name      string
				colType   string
				notNull   int
				dfltValue sql.NullString
				pk        int
			)
			if scanErr := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr != nil {
				t.Fatalf("scan table_info(%s): %v", table, scanErr)
			}
			if name == col {
				found = true
			}
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			t.Fatalf("rows table_info(%s): %v", table, rowsErr)
		}
		if found != want {
			t.Fatalf("column %s.%s exists = %v, want %v", table, col, found, want)
		}
	}

	newTables := []string{
		"group_invites",
		"group_events",
		"group_consumed_invites",
		"dm_requests",
		"message_deliveries",
		"control_outbox",
		"group_pending_peers",
	}
	newCols := [][2]string{
		{"peers", "is_contact"},
		{"peers", "consecutive_failures"},
		{"conversations", "name"},
		{"conversations", "own_role"},
		{"conversations", "base_snapshot"},
		{"conversations", "base_snapshot_hash"},
		{"conversations", "left_at"},
		{"conversation_members", "role"},
		{"messages", "is_system"},
		{"messages", "system_event_json"},
	}

	// Verify 00002 is applied.
	for _, tbl := range newTables {
		assertTableExists(tbl, true)
	}
	for _, tc := range newCols {
		assertColumnExists(tc[0], tc[1], true)
	}

	// Seed a 1-on-1 contact, a group-only peer (is_contact = 0), and a group
	// conversation before migrating down to verify the rollback guarantee:
	// down-migrating removes group-only peers and group conversations while
	// preserving 1-on-1 contacts.
	now := time.Now().UnixMilli()
	if _, err = v2DB.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url, display_name, supported_suites, is_contact, created_at, updated_at)
		 VALUES (?, 'https://contact.example.com', 'Contact', 'mldsa65-ed25519-v1', 1, ?, ?)`,
		uuid.NewV7().String(), now, now,
	); err != nil {
		t.Fatalf("insert contact peer: %v", err)
	}
	res, err := v2DB.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url, display_name, supported_suites, is_contact, created_at, updated_at)
		 VALUES (?, 'https://group-only.example.com', 'GroupOnly', 'mldsa65-ed25519-v1', 0, ?, ?)`,
		uuid.NewV7().String(), now, now,
	)
	if err != nil {
		t.Fatalf("insert group-only peer: %v", err)
	}
	groupOnlyID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("LastInsertId(group-only): %v", err)
	}
	res, err = v2DB.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, created_at, updated_at)
		 VALUES (?, 'group', ?, ?)`,
		uuid.NewV7().String(), now, now,
	)
	if err != nil {
		t.Fatalf("insert group conversation: %v", err)
	}
	groupConvID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("LastInsertId(group conv): %v", err)
	}
	if _, err = v2DB.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, peer_id, created_at)
		 VALUES (?, ?, ?)`,
		groupConvID, groupOnlyID, now,
	); err != nil {
		t.Fatalf("insert group member: %v", err)
	}

	// Migrate down one version (00002 -> 00001).
	if _, err = provider.Down(ctx); err != nil {
		t.Fatalf("goose Down(00002): %v", err)
	}
	ver, err := provider.GetDBVersion(ctx)
	if err != nil {
		t.Fatalf("GetDBVersion after Down: %v", err)
	}
	if ver != 1 {
		t.Fatalf("DB version after Down = %d, want 1", ver)
	}
	for _, tbl := range newTables {
		assertTableExists(tbl, false)
	}
	for _, tc := range newCols {
		assertColumnExists(tc[0], tc[1], false)
	}

	// Verify down-migration removed group-only peers and group conversations,
	// while preserving 1-on-1 contacts.
	var remainingPeers int
	if err = v2DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM peers WHERE base_url = 'https://group-only.example.com'").Scan(&remainingPeers); err != nil {
		t.Fatalf("count group-only peers after Down: %v", err)
	}
	if remainingPeers != 0 {
		t.Fatalf("group-only peers after Down = %d, want 0", remainingPeers)
	}
	var remainingContacts int
	if err = v2DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM peers WHERE base_url = 'https://contact.example.com'").Scan(&remainingContacts); err != nil {
		t.Fatalf("count contact peers after Down: %v", err)
	}
	if remainingContacts != 1 {
		t.Fatalf("contact peers after Down = %d, want 1", remainingContacts)
	}
	var remainingGroups int
	if err = v2DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM conversations WHERE kind = 'group'").Scan(&remainingGroups); err != nil {
		t.Fatalf("count group conversations after Down: %v", err)
	}
	if remainingGroups != 0 {
		t.Fatalf("group conversations after Down = %d, want 0", remainingGroups)
	}

	// Seed a v1 peer before migrating back up to verify defaults on existing rows.
	if _, err = v2DB.ExecContext(
		ctx,
		`INSERT INTO peers (public_id, base_url, display_name, supported_suites, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		uuid.NewV7().String(), "https://legacy.example.com", "Legacy", "mldsa65-ed25519-v1", now, now,
	); err != nil {
		t.Fatalf("insert v1 peer: %v", err)
	}

	// Migrate back up to 00002.
	if _, err = provider.UpTo(ctx, 2); err != nil {
		t.Fatalf("goose UpTo(2): %v", err)
	}
	ver, err = provider.GetDBVersion(ctx)
	if err != nil {
		t.Fatalf("GetDBVersion after re-Up: %v", err)
	}
	if ver != 2 {
		t.Fatalf("DB version after re-Up = %d, want 2", ver)
	}
	for _, tbl := range newTables {
		assertTableExists(tbl, true)
	}
	for _, tc := range newCols {
		assertColumnExists(tc[0], tc[1], true)
	}

	var isContact, consecutiveFailures int
	if err = v2DB.QueryRowContext(ctx, "SELECT is_contact, consecutive_failures FROM peers WHERE base_url = 'https://legacy.example.com'").Scan(&isContact, &consecutiveFailures); err != nil {
		t.Fatalf("query legacy peer: %v", err)
	}
	if isContact != 1 || consecutiveFailures != 0 {
		t.Fatalf("unexpected defaults on migrated peer: is_contact=%d consecutive_failures=%d", isContact, consecutiveFailures)
	}
	assertColumnExists("peers", "key_verified", false)
	assertColumnExists("peers", "expected_key_id", false)
}

func TestGroupChatCheckConstraints(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "wicket.db"), WithKEK(testKEK()))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UnixMilli()
	pURLCT, pURLNonce, pURLIdx, err := st.EncryptPeerBaseURL("https://peer.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pNameCT, pNameNonce, err := st.EncryptPeerDisplayName(pURLIdx, "Peer")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     pURLCT,
		BaseUrlNonce:          pURLNonce,
		BaseUrlBlindIndex:     pURLIdx,
		DisplayNameCiphertext: pNameCT,
		DisplayNameNonce:      pNameNonce,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}

	// conversations.own_role CHECK
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, created_at, updated_at) VALUES (?, 'group', 'superadmin', ?, ?)`,
		uuid.NewV7().String(), now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid conversations.own_role")
	}

	conv, err := st.Writer().InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
		PublicID:  uuid.NewV7().String(),
		OwnRole:   "owner",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation(owner): %v", err)
	}

	// conversation_members.role CHECK
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, peer_id, role, created_at) VALUES (?, ?, 'boss', ?)`,
		conv.ID, p.ID, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid conversation_members.role")
	}
	if err = st.Writer().UpsertConversationMemberRole(ctx, sqlcgen.UpsertConversationMemberRoleParams{
		ConversationID: conv.ID,
		PeerID:         p.ID,
		Role:           "owner",
		CreatedAt:      now,
	}); err != nil {
		t.Fatalf("UpsertConversationMemberRole(owner): %v", err)
	}

	// group_invites.status CHECK
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO group_invites (invite_id, group_id, direction, inviter_base_url_ciphertext, inviter_base_url_nonce, inviter_display_name_ciphertext, inviter_display_name_nonce, inviter_key_id, invitee_base_url_ciphertext, invitee_base_url_nonce, invitee_display_name_ciphertext, invitee_display_name_nonce, invitee_key_id, proof_ciphertext, proof_nonce, snapshot_ciphertext, snapshot_nonce, status, expires_at, created_at, updated_at)
		 VALUES (?, ?, 'incoming', X'01', X'02', X'', X'', 'k1', X'03', X'04', X'', X'', 'k2', X'05', X'06', X'07', X'08', 'bogus', ?, ?, ?)`,
		uuid.NewV7().String(), conv.PublicID, now+1000, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid group_invites.status")
	}
	if _, err = st.Writer().InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
		InviteID:                     uuid.NewV7().String(),
		GroupID:                      conv.PublicID,
		Direction:                    "incoming",
		InviterBaseUrlCiphertext:     []byte{1},
		InviterBaseUrlNonce:          []byte{2},
		InviterDisplayNameCiphertext: []byte{},
		InviterDisplayNameNonce:      []byte{},
		InviterKeyID:                 "k1",
		InviteeBaseUrlCiphertext:     []byte{3},
		InviteeBaseUrlNonce:          []byte{4},
		InviteeDisplayNameCiphertext: []byte{},
		InviteeDisplayNameNonce:      []byte{},
		InviteeKeyID:                 "k2",
		ProofCiphertext:              []byte{5},
		ProofNonce:                   []byte{6},
		SnapshotCiphertext:           []byte{7},
		SnapshotNonce:                []byte{8},
		Status:                       "revoked",
		ExpiresAt:                    now + 1000,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}); err != nil {
		t.Fatalf("InsertGroupInvite(revoked): %v", err)
	}

	// group_events.event_type CHECK and event_signature NOT NULL
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO group_events (event_id, group_id, event_type, actor_key_id, target_base_url_ciphertext, target_base_url_nonce, target_display_name_ciphertext, target_display_name_nonce, event_signature, timestamp_unix_ms, received_at)
		 VALUES ('e-bad-type', ?, 'UNKNOWN', 'k1', X'', X'', X'', X'', X'01', ?, ?)`,
		conv.PublicID, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid group_events.event_type")
	}
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO group_events (event_id, group_id, event_type, actor_key_id, target_base_url_ciphertext, target_base_url_nonce, target_display_name_ciphertext, target_display_name_nonce, timestamp_unix_ms, received_at)
		 VALUES ('e-no-sig', ?, 'ADMIN_DEMOTED', 'k1', X'', X'', X'', X'', ?, ?)`,
		conv.PublicID, now, now,
	); err == nil {
		t.Fatal("expected NOT NULL failure for missing group_events.event_signature")
	}

	sharedInviteID := uuid.NewV7().String()
	for _, ev := range []struct {
		id, typ string
	}{
		{"e-join-1", "MEMBER_JOINED"},
		{"e-revoke-1", "INVITE_REVOKED"},
		{"e-demote-1", "ADMIN_DEMOTED"},
	} {
		invID := ""
		if ev.typ != "ADMIN_DEMOTED" {
			invID = sharedInviteID
		}
		if _, err = st.Writer().InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
			EventID:                     ev.id,
			GroupID:                     conv.PublicID,
			EventType:                   ev.typ,
			ActorKeyID:                  "k1",
			TargetBaseUrlCiphertext:     []byte{},
			TargetBaseUrlNonce:          []byte{},
			TargetDisplayNameCiphertext: []byte{},
			TargetDisplayNameNonce:      []byte{},
			InviteID:                    invID,
			EventSignature:              []byte{1},
			TimestampUnixMs:             now,
			ReceivedAt:                  now,
		}); err != nil {
			t.Fatalf("InsertGroupEvent(%s): %v", ev.typ, err)
		}
	}
	// Duplicate MEMBER_JOINED with the same invite_id must fail unique partial index.
	if _, err = st.Writer().InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
		EventID:                     "e-join-dup",
		GroupID:                     conv.PublicID,
		EventType:                   "MEMBER_JOINED",
		ActorKeyID:                  "k2",
		TargetBaseUrlCiphertext:     []byte{},
		TargetBaseUrlNonce:          []byte{},
		TargetDisplayNameCiphertext: []byte{},
		TargetDisplayNameNonce:      []byte{},
		InviteID:                    sharedInviteID,
		EventSignature:              []byte{1},
		TimestampUnixMs:             now,
		ReceivedAt:                  now,
	}); err == nil {
		t.Fatal("expected UNIQUE failure for duplicate MEMBER_JOINED invite_id")
	}

	// dm_requests.status CHECK
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO dm_requests (request_id, peer_id, shared_group_id, direction, status, created_at, updated_at)
		 VALUES (?, ?, ?, 'outgoing', 'bogus', ?, ?)`,
		uuid.NewV7().String(), p.ID, conv.PublicID, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid dm_requests.status")
	}
	for _, stVal := range []string{"cancelled", "expired"} {
		if _, err = st.writer.ExecContext(ctx,
			`INSERT INTO dm_requests (request_id, peer_id, shared_group_id, direction, status, created_at, updated_at)
			 VALUES (?, ?, ?, 'outgoing', ?, ?, ?)`,
			uuid.NewV7().String(), p.ID, conv.PublicID, stVal, now, now,
		); err != nil {
			t.Fatalf("dm_requests status %q rejected: %v", stVal, err)
		}
	}

	// control_outbox.rpc_type CHECK
	if _, err = st.writer.ExecContext(ctx,
		`INSERT INTO control_outbox (rpc_type, peer_id, dedupe_key, payload_ciphertext, payload_nonce, next_attempt_at, max_retry_until, created_at, updated_at)
		 VALUES ('unknown_rpc', ?, 'd1', X'01', X'02', ?, ?, ?, ?)`,
		p.ID, now, now+1000, now, now,
	); err == nil {
		t.Fatal("expected CHECK failure for invalid control_outbox.rpc_type")
	}
}

func TestOpenRefusesV01Database(t *testing.T) {
	t.Parallel()

	const wantErr = "this database is from v0.1.x; v0.2.0 requires a fresh database (see CHANGELOG)"

	for _, version := range []int64{1, 2} {
		t.Run("v"+string('0'+byte(version)), func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			dbPath := filepath.Join(t.TempDir(), "v01.db")
			db, err := sql.Open("sqlite", buildDSN(dbPath, true))
			if err != nil {
				t.Fatalf("open v0.1 db: %v", err)
			}

			subFS, err := fs.Sub(migrationsFS, "migrations")
			if err != nil {
				_ = db.Close()
				t.Fatalf("fs.Sub(migrations): %v", err)
			}
			provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS)
			if err != nil {
				_ = db.Close()
				t.Fatalf("goose.NewProvider: %v", err)
			}
			if _, err = provider.UpTo(ctx, version); err != nil {
				_ = db.Close()
				t.Fatalf("goose UpTo(%d): %v", version, err)
			}

			// Seed v0.1.x rows so we can confirm nothing is dropped or altered.
			if _, err = db.ExecContext(ctx, `
				INSERT INTO server_identity (id, display_name, initialized_at, created_at, updated_at) VALUES (1, 'alice', 1, 1, 1);
				INSERT INTO server_keys (id, suite_id, key_id, public_key, private_key, is_active, created_at) VALUES (1, 's', 'k1', X'00', X'01', 1, 1);
				INSERT INTO peers (id, public_id, base_url, display_name, supported_suites, created_at, updated_at) VALUES (1, 'p1', 'https://bob.example', 'Bob', 's', 1, 1);
			`); err != nil {
				_ = db.Close()
				t.Fatalf("seed v0.1 rows: %v", err)
			}
			if err = db.Close(); err != nil {
				t.Fatalf("close v0.1 db: %v", err)
			}

			st, openErr := Open(ctx, dbPath, WithKEK(testKEK()))
			if openErr == nil {
				_ = st.Close()
				t.Fatalf("expected Open on v0.1.x DB (version %d) to fail", version)
			}
			if !strings.Contains(openErr.Error(), wantErr) {
				t.Fatalf("Open error = %q, want substring %q", openErr.Error(), wantErr)
			}

			// Verify database version and rows were left untouched.
			verifyDB, err := sql.Open("sqlite", buildDSN(dbPath, false))
			if err != nil {
				t.Fatalf("reopen v0.1 db: %v", err)
			}
			defer func() { _ = verifyDB.Close() }()

			var gotVersion int64
			if err = verifyDB.QueryRowContext(ctx, "SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1").Scan(&gotVersion); err != nil {
				t.Fatalf("query goose version: %v", err)
			}
			if gotVersion != version {
				t.Fatalf("goose version = %d, want %d (DB was modified)", gotVersion, version)
			}

			var serverKeys, peers int
			if err = verifyDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM server_keys").Scan(&serverKeys); err != nil {
				t.Fatalf("count server_keys: %v", err)
			}
			if err = verifyDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM peers").Scan(&peers); err != nil {
				t.Fatalf("count peers: %v", err)
			}
			if serverKeys != 1 || peers != 1 {
				t.Fatalf("unexpected row counts after refused Open: server_keys=%d peers=%d, want 1, 1", serverKeys, peers)
			}
		})
	}
}

func TestPruneEventsPrunesSenderKeyDistributions(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := openTestStore(t)
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://sender.example")
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Sender")
	if err != nil {
		t.Fatal(err)
	}
	peerRow, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             baseTime.UnixMilli(),
		UpdatedAt:             baseTime.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}

	insertDist := func(id string, createdAt time.Time, acked bool) {
		t.Helper()
		if _, insErr := st.Writer().InsertPendingSenderKeyDistribution(ctx, sqlcgen.InsertPendingSenderKeyDistributionParams{
			DistributionID: id,
			GroupID:        "grp-1",
			SenderPeerID:   peerRow.ID,
			SenderKeyID:    "k1",
			PayloadProto:   []byte{1, 2, 3},
			CreatedAt:      createdAt.UnixMilli(),
		}); insErr != nil {
			t.Fatal(insErr)
		}
		if acked {
			if _, ackErr := st.Writer().AckPendingSenderKeyDistribution(ctx, sqlcgen.AckPendingSenderKeyDistributionParams{
				AckedAt:        sql.NullInt64{Int64: createdAt.UnixMilli(), Valid: true},
				DistributionID: id,
			}); ackErr != nil {
				t.Fatal(ackErr)
			}
		}
	}

	now := baseTime.Add(31 * 24 * time.Hour)
	insertDist("acked-recent", now.Add(-13*24*time.Hour), true)
	insertDist("acked-expired", now.Add(-14*24*time.Hour-time.Millisecond), true)
	insertDist("unacked-expired", now.Add(-30*24*time.Hour-time.Millisecond), false)
	insertDist("unacked-recent", now.Add(-29*24*time.Hour), false)

	if _, err = st.PruneEvents(ctx, PruneConfig{
		Now: func() time.Time { return now },
	}); err != nil {
		t.Fatalf("PruneEvents: %v", err)
	}

	for _, tc := range []struct {
		id         string
		wantExists bool
	}{
		{"acked-recent", true},
		{"acked-expired", false},
		{"unacked-expired", false},
		{"unacked-recent", true},
	} {
		_, getErr := st.Reader().GetPendingSenderKeyDistribution(ctx, tc.id)
		gotExists := getErr == nil
		if gotExists != tc.wantExists {
			t.Fatalf("distribution %s exists = %v, want %v (err=%v)", tc.id, gotExists, tc.wantExists, getErr)
		}
	}
}
