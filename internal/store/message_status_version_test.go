package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"
)

func TestMigration00012To00013MessageStatusVersion(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "message-status-version.db")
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

	if _, err = provider.UpTo(ctx, 12); err != nil {
		t.Fatalf("UpTo(12): %v", err)
	}

	now := int64(1_700_000_000_000)
	convRes, err := db.ExecContext(ctx,
		`INSERT INTO conversations (public_id, kind, own_role, created_at, updated_at)
		 VALUES ('conv-v13', 'dm', '', ?, ?)`,
		now, now,
	)
	if err != nil {
		t.Fatalf("seed conversation: %v", err)
	}
	convID, err := convRes.LastInsertId()
	if err != nil {
		t.Fatalf("conv LastInsertId: %v", err)
	}

	if _, err = db.ExecContext(ctx,
		`INSERT INTO messages (public_id, conversation_id, direction, status, error_message, created_at, updated_at)
		 VALUES ('msg-pre-13', ?, 'outgoing', 'pending', '', ?, ?)`,
		convID, now, now,
	); err != nil {
		t.Fatalf("seed pre-00013 message: %v", err)
	}

	// Upgrade 00012 -> 00013.
	if _, err = provider.UpTo(ctx, 13); err != nil {
		t.Fatalf("UpTo(13): %v", err)
	}

	var statusVersion int64
	if err = db.QueryRowContext(ctx,
		`SELECT status_version FROM messages WHERE public_id = 'msg-pre-13'`,
	).Scan(&statusVersion); err != nil {
		t.Fatalf("query status_version: %v", err)
	}
	if statusVersion != 1 {
		t.Fatalf("existing row status_version = %d, want 1", statusVersion)
	}

	// Verify CHECK (status_version >= 1) rejects INSERT with status_version < 1.
	if _, err = db.ExecContext(ctx,
		`INSERT INTO messages (public_id, conversation_id, direction, status, error_message, status_version, created_at, updated_at)
		 VALUES ('msg-bad-zero', ?, 'outgoing', 'pending', '', 0, ?, ?)`,
		convID, now, now,
	); err == nil {
		t.Fatal("expected CHECK constraint failure for INSERT status_version = 0")
	}

	// Verify CHECK (status_version >= 1) rejects UPDATE to status_version < 1.
	if _, err = db.ExecContext(ctx,
		`UPDATE messages SET status_version = 0 WHERE public_id = 'msg-pre-13'`,
	); err == nil {
		t.Fatal("expected CHECK constraint failure for UPDATE status_version = 0")
	}

	// Verify Down migration 00013 -> 00012 and re-upgrade 00012 -> 00013 succeed cleanly.
	if _, err = provider.DownTo(ctx, 12); err != nil {
		t.Fatalf("DownTo(12): %v", err)
	}
	if _, err = provider.UpTo(ctx, 13); err != nil {
		t.Fatalf("re-UpTo(13): %v", err)
	}

	if err = db.QueryRowContext(ctx,
		`SELECT status_version FROM messages WHERE public_id = 'msg-pre-13'`,
	).Scan(&statusVersion); err != nil {
		t.Fatalf("re-query status_version: %v", err)
	}
	if statusVersion != 1 {
		t.Fatalf("post re-upgrade status_version = %d, want 1", statusVersion)
	}
}
