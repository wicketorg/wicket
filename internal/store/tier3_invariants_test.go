package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestMigration00011To00012CleanUpgradeAndDownUp(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "tier3-migrate.db")
	db, err := sql.Open("sqlite", buildDSN(dbPath, true))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		t.Fatalf("fs.Sub(migrations): %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS)
	if err != nil {
		t.Fatalf("goose.NewProvider: %v", err)
	}

	if _, err = provider.UpTo(ctx, 11); err != nil {
		t.Fatalf("UpTo(11): %v", err)
	}

	now := int64(1_700_000_000_000)

	// Seed a peer and a group conversation for FK targets.
	peerRes, err := db.ExecContext(ctx,
		`INSERT INTO peers (public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, is_contact, is_blocked, created_at, updated_at)
		 VALUES ('peer-t3', ?, ?, ?, 1, 0, ?, ?)`,
		[]byte("ct"), []byte("nonce"), []byte("idx-t3"), now, now,
	)
	if err != nil {
		t.Fatalf("seed peer: %v", err)
	}
	peerID, err := peerRes.LastInsertId()
	if err != nil {
		t.Fatalf("peer LastInsertId: %v", err)
	}

	convRes, err := db.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, created_at, updated_at)
		 VALUES ('grp-t3', 'group', 'owner', ?, ?)`,
		now, now,
	)
	if err != nil {
		t.Fatalf("seed conversation: %v", err)
	}
	convID, err := convRes.LastInsertId()
	if err != nil {
		t.Fatalf("conv LastInsertId: %v", err)
	}

	// Seed dirty ratchet_states rows violating 00012 invariants:
	// 1. dm: row with both peer_id and conversation_id set (must keep peer_id, clear conversation_id) and version=0 (must normalize to 1).
	// 2. group-meta: row with both set (must keep conversation_id, clear peer_id).
	// 3. peer-pin: row with both set (must clear both).
	if _, err = db.ExecContext(ctx,
		`INSERT INTO ratchet_states (session_id, version, ciphertext, nonce, updated_at, conversation_id, peer_id)
		 VALUES
		   ('dm:peer-t3', 0, ?, ?, ?, ?, ?),
		   ('group-meta:grp-t3', 2, ?, ?, ?, ?, ?),
		   ('peer-pin:peer-t3', 1, ?, ?, ?, ?, ?)`,
		[]byte("ct1"), []byte("n1"), now, convID, peerID,
		[]byte("ct2"), []byte("n2"), now, convID, peerID,
		[]byte("ct3"), []byte("n3"), now, convID, peerID,
	); err != nil {
		t.Fatalf("seed dirty ratchet_states: %v", err)
	}

	// Upgrade 00011 -> 00012.
	if _, err = provider.UpTo(ctx, 12); err != nil {
		t.Fatalf("UpTo(12): %v", err)
	}

	// Verify normalized rows.
	type ownerRow struct {
		version int64
		convID  sql.NullInt64
		peerID  sql.NullInt64
	}
	queryRow := func(sessionID string) ownerRow {
		t.Helper()
		var r ownerRow
		if scanErr := db.QueryRowContext(ctx,
			`SELECT version, conversation_id, peer_id FROM ratchet_states WHERE session_id = ?`,
			sessionID,
		).Scan(&r.version, &r.convID, &r.peerID); scanErr != nil {
			t.Fatalf("query %s: %v", sessionID, scanErr)
		}
		return r
	}

	dm := queryRow("dm:peer-t3")
	if dm.version != 1 || dm.convID.Valid || !dm.peerID.Valid || dm.peerID.Int64 != peerID {
		t.Fatalf("dm:peer-t3 = %+v, want version=1 convID=NULL peerID=%d", dm, peerID)
	}

	grp := queryRow("group-meta:grp-t3")
	if grp.version != 2 || !grp.convID.Valid || grp.convID.Int64 != convID || grp.peerID.Valid {
		t.Fatalf("group-meta:grp-t3 = %+v, want version=2 convID=%d peerID=NULL", grp, convID)
	}

	pin := queryRow("peer-pin:peer-t3")
	if pin.version != 1 || pin.convID.Valid || pin.peerID.Valid {
		t.Fatalf("peer-pin:peer-t3 = %+v, want version=1 convID=NULL peerID=NULL", pin)
	}

	// Verify CHECK constraint rejects both peer_id and conversation_id non-NULL.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO ratchet_states (session_id, version, ciphertext, nonce, updated_at, conversation_id, peer_id)
		 VALUES ('invalid-both', 1, ?, ?, ?, ?, ?)`,
		[]byte("ct"), []byte("n"), now, convID, peerID,
	); err == nil {
		t.Fatal("expected CHECK constraint failure when both peer_id and conversation_id are non-NULL")
	}

	// Verify CHECK constraint rejects version < 1.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO ratchet_states (session_id, version, ciphertext, nonce, updated_at, conversation_id, peer_id)
		 VALUES ('invalid-version', 0, ?, ?, ?, NULL, NULL)`,
		[]byte("ct"), []byte("n"), now,
	); err == nil {
		t.Fatal("expected CHECK constraint failure when version < 1")
	}

	// Verify Down migration 00012 -> 00011 and re-upgrade 00011 -> 00012 succeed cleanly.
	if _, err = provider.DownTo(ctx, 11); err != nil {
		t.Fatalf("DownTo(11): %v", err)
	}
	if _, err = provider.UpTo(ctx, 12); err != nil {
		t.Fatalf("re-UpTo(12): %v", err)
	}
}

func TestTier3RatchetStatesUpdateCASBackfillsOwner(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tier3-ratchet.db"), WithKEK(testKEK()))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := int64(1_700_000_000_000)

	// Insert unowned ratchet state initially.
	if _, err = st.Writer().InsertRatchetState(ctx, sqlcgen.InsertRatchetStateParams{
		SessionID:  "dm:peer-early",
		Ciphertext: []byte("ct-v1"),
		Nonce:      []byte("123456789012"),
		UpdatedAt:  now,
	}); err != nil {
		t.Fatalf("InsertRatchetState: %v", err)
	}

	// Later the peer row is created.
	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://peer-early.example.com")
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	peerRow, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:          "peer-early",
		BaseUrlCiphertext: urlCT,
		BaseUrlNonce:      urlNonce,
		BaseUrlBlindIndex: urlIdx,
		CreatedAt:         now,
		UpdatedAt:         now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}

	// UpdateRatchetStateCAS backfills peer_id when previously (NULL, NULL).
	affected, err := st.Writer().UpdateRatchetStateCAS(ctx, sqlcgen.UpdateRatchetStateCASParams{
		Ciphertext: []byte("ct-v2"),
		Nonce:      []byte("123456789012"),
		UpdatedAt:  now + 1,
		PeerID:     sql.NullInt64{Int64: peerRow.ID, Valid: true},
		SessionID:  "dm:peer-early",
		Version:    1,
	})
	if err != nil || affected != 1 {
		t.Fatalf("UpdateRatchetStateCAS = (%d, %v), want (1, nil)", affected, err)
	}

	// Deleting the peer now cascades and removes the backfilled ratchet state.
	if _, err = st.Writer().DeletePeerByID(ctx, peerRow.ID); err != nil {
		t.Fatalf("DeletePeerByID: %v", err)
	}
	if _, err = st.Reader().GetRatchetState(ctx, "dm:peer-early"); err == nil {
		t.Fatal("expected ratchet state to be cascade-deleted after peer deletion")
	}
}
