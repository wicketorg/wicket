package auth

import (
	"bytes"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestValidateSessionLogsTouchSessionError(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	st, err := store.Open(t.Context(), dbPath, store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	svc, err := NewService(st, Config{
		PublicURL: "https://example.com",
		Now:       func() time.Time { return now },
		Logger:    slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}

	token, hash, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	oldMs := now.Add(-10 * time.Minute).UnixMilli()
	if _, err = st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hash,
		CreatedAt:  oldMs,
		ExpiresAt:  now.Add(24 * time.Hour).UnixMilli(),
		LastSeenAt: oldMs,
	}); err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	if _, err = rawDB.ExecContext(t.Context(), `
		CREATE TRIGGER fail_session_touch BEFORE UPDATE ON sessions
		BEGIN
			SELECT RAISE(ABORT, 'simulated write error');
		END;
	`); err != nil {
		t.Fatal(err)
	}

	var headers connect.Header
	headers.Add("Cookie", svc.cfg.CookieName+"="+token)
	ok, err := svc.validateSession(t.Context(), &headers)
	if err != nil || !ok {
		t.Fatalf("validateSession = (%v, %v), want (true, nil)", ok, err)
	}
	if !strings.Contains(logs.String(), "touch session failed") {
		t.Fatalf("expected touch session failed warning log, got %q", logs.String())
	}
}

func TestValidateSessionWithIDAndContextHelpers(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	st, err := store.Open(t.Context(), dbPath, store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(st, Config{
		PublicURL: "https://example.com",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}

	token, hash, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	inserted, err := st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hash,
		CreatedAt:  now.UnixMilli(),
		ExpiresAt:  now.Add(24 * time.Hour).UnixMilli(),
		LastSeenAt: now.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var headers connect.Header
	headers.Add("Cookie", svc.cfg.CookieName+"="+token)
	gotID, valid, err := svc.validateSessionWithID(t.Context(), &headers)
	if err != nil || !valid || gotID != inserted.ID {
		t.Fatalf("validateSessionWithID = (%d, %v, %v), want (%d, true, nil)", gotID, valid, err, inserted.ID)
	}

	if _, ok := SessionIDFromContext(t.Context()); ok {
		t.Fatal("expected no session ID on bare context")
	}
	ctxWithID := WithSessionID(t.Context(), gotID)
	if ctxID, ok := SessionIDFromContext(ctxWithID); !ok || ctxID != inserted.ID {
		t.Fatalf("SessionIDFromContext = (%d, %v), want (%d, true)", ctxID, ok, inserted.ID)
	}
}
