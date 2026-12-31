package auth

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/go-webauthn/webauthn/webauthn"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func openAuthTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "auth-tier2.db"), store.WithKEK(bytes.Repeat([]byte{0x2a}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestRequireStepUpVerifiesHardAndIdleExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	st := openAuthTestStore(t)
	svc, err := NewService(st, Config{
		PublicURL: "https://owner.example.com",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	makeHeaders := func(tok string) *connect.Header {
		h := &connect.Header{}
		h.Set("Cookie", defaultCookieName+"="+tok)
		return h
	}

	nowMs := now.UnixMilli()

	// 1. Fresh created_at, but hard-expired (expires_at <= now): MUST return Unauthenticated.
	hardTok := "hard-expired-token"
	if _, err = st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hashToken(hardTok),
		CreatedAt:  nowMs - 10_000,
		ExpiresAt:  nowMs - 1,
		LastSeenAt: nowMs - 10_000,
	}); err != nil {
		t.Fatalf("insert hard-expired session: %v", err)
	}
	if _, err = svc.requireStepUp(t.Context(), makeHeaders(hardTok)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("requireStepUp(hard-expired) code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// 2. Idle-expired (now - last_seen_at > 7d): MUST return Unauthenticated, even before checking step-up.
	idleTok := "idle-expired-token"
	idleCreated := nowMs - (store.DefaultSessionIdleMax + time.Hour).Milliseconds()
	if _, err = st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hashToken(idleTok),
		CreatedAt:  idleCreated,
		ExpiresAt:  nowMs + (20 * 24 * time.Hour).Milliseconds(),
		LastSeenAt: idleCreated,
	}); err != nil {
		t.Fatalf("insert idle-expired session: %v", err)
	}
	if _, err = svc.requireStepUp(t.Context(), makeHeaders(idleTok)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("requireStepUp(idle-expired) code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// 3. Active but stale step-up (> 5m old, recently seen): MUST return PermissionDenied.
	staleTok := "stale-stepup-token"
	if _, err = st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hashToken(staleTok),
		CreatedAt:  nowMs - (stepUpMaxAge + time.Second).Milliseconds(),
		ExpiresAt:  nowMs + (20 * 24 * time.Hour).Milliseconds(),
		LastSeenAt: nowMs - 1000,
	}); err != nil {
		t.Fatalf("insert stale-stepup session: %v", err)
	}
	if _, err = svc.requireStepUp(t.Context(), makeHeaders(staleTok)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("requireStepUp(stale) code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// 4. Active and fresh step-up: succeeds.
	freshTok := "fresh-stepup-token"
	sessRow, err := st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  hashToken(freshTok),
		CreatedAt:  nowMs - 1000,
		ExpiresAt:  nowMs + (20 * 24 * time.Hour).Milliseconds(),
		LastSeenAt: nowMs - 1000,
	})
	if err != nil {
		t.Fatalf("insert fresh session: %v", err)
	}
	gotID, err := svc.requireStepUp(t.Context(), makeHeaders(freshTok))
	if err != nil || gotID != sessRow.ID {
		t.Fatalf("requireStepUp(fresh) = (%d, %v), want (%d, nil)", gotID, err, sessRow.ID)
	}
}

func TestChallengeStoreSeparatesSetupAndRecoveryAndPreservesOnMalformedInput(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cs := newChallengeStore(5*time.Minute, func() time.Time { return now })

	setupID, err := cs.put(t.Context(), challengeEntry{
		kind:        challengeSetup,
		sessionData: &webauthn.SessionData{},
		authTokenID: 1,
		displayName: "Alice",
	})
	if err != nil {
		t.Fatalf("put setup challenge: %v", err)
	}
	if _, ok := cs.consume(setupID, challengeRecovery); ok {
		t.Fatal("setup challenge must not be consumed as recovery")
	}
	entry, ok := cs.consume(setupID, challengeSetup)
	if !ok || entry.kind != challengeSetup {
		t.Fatalf("consume setup challenge = (%+v, %v), want ok with challengeSetup", entry, ok)
	}

	// Malformed credential JSON in FinishSetup must not burn a valid challenge.
	st := openAuthTestStore(t)
	svc, err := NewService(st, Config{
		PublicURL: "https://owner.example.com",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	recID, err := svc.challenges.put(t.Context(), challengeEntry{
		kind:        challengeRecovery,
		sessionData: &webauthn.SessionData{},
		authTokenID: 2,
		displayName: "Alice",
	})
	if err != nil {
		t.Fatalf("put recovery challenge: %v", err)
	}
	if _, err = svc.FinishSetup(t.Context(), &wicketv1.FinishSetupRequest{
		ChallengeId:    recID,
		CredentialJson: []byte("not-valid-json"),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishSetup malformed JSON code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	// Challenge is still present and consumable as challengeRecovery.
	if got, ok := svc.challenges.consume(recID, challengeRecovery); !ok || got.kind != challengeRecovery {
		t.Fatalf("recovery challenge was unexpectedly burned on malformed JSON")
	}
}

func TestClassifyAuthTokenAndServerInitState(t *testing.T) {
	t.Parallel()

	nowMs := int64(1_700_000_000_000)

	if got := ClassifyAuthToken(sqlcgen.AuthToken{UsedAt: sql.NullInt64{Int64: nowMs - 1, Valid: true}}, nowMs); got != AuthTokenConsumed {
		t.Fatalf("ClassifyAuthToken(used) = %v, want AuthTokenConsumed", got)
	}
	if got := ClassifyAuthToken(sqlcgen.AuthToken{ExpiresAt: sql.NullInt64{Int64: nowMs, Valid: true}}, nowMs); got != AuthTokenExpired {
		t.Fatalf("ClassifyAuthToken(expired) = %v, want AuthTokenExpired", got)
	}
	if got := ClassifyAuthToken(sqlcgen.AuthToken{ExpiresAt: sql.NullInt64{Int64: nowMs + 1, Valid: true}}, nowMs); got != AuthTokenActive {
		t.Fatalf("ClassifyAuthToken(active) = %v, want AuthTokenActive", got)
	}

	if got := ClassifyServerInitState(0, true); got != ServerUninitialized {
		t.Fatalf("ClassifyServerInitState(0, true) = %v, want ServerUninitialized", got)
	}
	if got := ClassifyServerInitState(1, false); got != ServerInitialized {
		t.Fatalf("ClassifyServerInitState(1, false) = %v, want ServerInitialized", got)
	}
	if got := ClassifyServerInitState(1, true); got != ServerInitializedWithRecovery {
		t.Fatalf("ClassifyServerInitState(1, true) = %v, want ServerInitializedWithRecovery", got)
	}
}
