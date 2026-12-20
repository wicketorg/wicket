package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// TokenKindSetup identifies a first-run bootstrap token in auth_tokens.
	TokenKindSetup = "setup"

	// TokenKindRecovery identifies a one-time recovery token in auth_tokens.
	TokenKindRecovery = "recovery"
)

// EnsureBootstrapToken guarantees a first-run setup token exists when the server
// has not yet been initialized (no passkeys exist). Once initialized, any
// envSetupToken is ignored and ("", false, nil) is returned.
//
// Setup tokens expire bootstrapTokenTTL after insert. An env token is inserted
// once, so it stays expired across restarts.
//
// If envSetupToken is non-empty and not yet stored, its SHA-256 hash is stored
// and ("", false, nil) is returned. Otherwise a random base64url token is
// generated, its hash is stored, and (plaintext, true, nil) is returned so the
// server can print it on boot.
func (s *Service) EnsureBootstrapToken(ctx context.Context, envSetupToken string) (string, bool, error) {
	var plaintext string
	var generated bool

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		count, err := q.CountPasskeys(ctx)
		if err != nil {
			return fmt.Errorf("count passkeys: %w", err)
		}
		if count > 0 {
			return nil
		}

		now := s.now()
		nowMs := now.UnixMilli()
		expiresAt := sql.NullInt64{Int64: now.Add(bootstrapTokenTTL).UnixMilli(), Valid: true}
		trimmed := strings.TrimSpace(envSetupToken)
		if trimmed != "" {
			hash := hashToken(trimmed)
			if tok, lookupErr := q.GetAuthTokenByHash(ctx, hash); lookupErr == nil {
				s.warnIfExpired(tok, nowMs, "WICKET_SETUP_TOKEN")
				return nil
			} else if !errors.Is(lookupErr, sql.ErrNoRows) {
				return fmt.Errorf("check existing setup token: %w", lookupErr)
			}

			if delErr := q.DeleteUnusedAuthTokensByKind(ctx, TokenKindSetup); delErr != nil {
				return fmt.Errorf("clear unused setup tokens: %w", delErr)
			}
			if _, insertErr := q.InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
				Kind:      TokenKindSetup,
				TokenHash: hash,
				CreatedAt: nowMs,
				ExpiresAt: expiresAt,
			}); insertErr != nil {
				return fmt.Errorf("insert env setup token: %w", insertErr)
			}
			return nil
		}

		if delErr := q.DeleteUnusedAuthTokensByKind(ctx, TokenKindSetup); delErr != nil {
			return fmt.Errorf("clear unused setup tokens: %w", delErr)
		}
		tok, hash, err := generateToken()
		if err != nil {
			return fmt.Errorf("generate bootstrap token: %w", err)
		}
		if _, insertErr := q.InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
			Kind:      TokenKindSetup,
			TokenHash: hash,
			CreatedAt: nowMs,
			ExpiresAt: expiresAt,
		}); insertErr != nil {
			return fmt.Errorf("insert generated setup token: %w", insertErr)
		}
		plaintext = tok
		generated = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return plaintext, generated, nil
}

// EnsureEnvRecoveryToken registers a one-time recovery token supplied via
// WICKET_RECOVERY_TOKEN when the server is already initialized. If the token's
// hash already exists in auth_tokens (including already-consumed tokens), it is
// ignored across restarts, so an expired token stays expired.
func (s *Service) EnsureEnvRecoveryToken(ctx context.Context, envRecoveryToken string) error {
	trimmed := strings.TrimSpace(envRecoveryToken)
	if trimmed == "" {
		return nil
	}

	return s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		count, err := q.CountPasskeys(ctx)
		if err != nil {
			return fmt.Errorf("count passkeys: %w", err)
		}
		if count == 0 {
			return nil
		}

		hash := hashToken(trimmed)
		now := s.now()
		if tok, lookupErr := q.GetAuthTokenByHash(ctx, hash); lookupErr == nil {
			s.warnIfExpired(tok, now.UnixMilli(), "WICKET_RECOVERY_TOKEN")
			return nil
		} else if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check existing recovery token: %w", lookupErr)
		}

		if _, insertErr := q.InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
			Kind:      TokenKindRecovery,
			TokenHash: hash,
			CreatedAt: now.UnixMilli(),
			ExpiresAt: sql.NullInt64{Int64: now.Add(bootstrapTokenTTL).UnixMilli(), Valid: true},
		}); insertErr != nil {
			return fmt.Errorf("insert env recovery token: %w", insertErr)
		}
		return nil
	})
}

func (s *Service) warnIfExpired(tok sqlcgen.AuthToken, nowMs int64, envName string) {
	if !tok.UsedAt.Valid && tok.ExpiresAt.Valid && tok.ExpiresAt.Int64 <= nowMs {
		s.cfg.Logger.Warn(envName + " has expired; set a new value to replace it")
	}
}

// CreateRecoveryToken generates a random recovery token with RecoveryTokenTTL
// (default 15 minutes), stores its SHA-256 hash in auth_tokens, and returns the
// plaintext token and expiry time.
func (s *Service) CreateRecoveryToken(ctx context.Context) (string, time.Time, error) {
	return CreateRecoveryTokenForStore(ctx, s.store, s.now(), s.cfg.RecoveryTokenTTL)
}

// CreateRecoveryTokenForStore generates and stores a recovery token directly
// against a Store, for CLI commands such as `wicket recover --data-dir` that do
// not configure a full HTTP/WebAuthn Service.
func CreateRecoveryTokenForStore(ctx context.Context, st *store.Store, now time.Time, ttl time.Duration) (string, time.Time, error) {
	if st == nil {
		return "", time.Time{}, errors.New("store is required")
	}
	if ttl <= 0 {
		ttl = defaultRecoveryTokenTTL
	}
	if now.IsZero() {
		now = time.Now()
	}

	plaintext, hash, err := generateToken()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generate recovery token: %w", err)
	}
	expiresAt := now.Add(ttl)

	err = st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		count, countErr := q.CountPasskeys(ctx)
		if countErr != nil {
			return fmt.Errorf("count passkeys: %w", countErr)
		}
		if count == 0 {
			return errors.New("server is not initialized")
		}

		if _, insertErr := q.InsertAuthToken(ctx, sqlcgen.InsertAuthTokenParams{
			Kind:      TokenKindRecovery,
			TokenHash: hash,
			CreatedAt: now.UnixMilli(),
			ExpiresAt: sql.NullInt64{Int64: expiresAt.UnixMilli(), Valid: true},
		}); insertErr != nil {
			return fmt.Errorf("insert recovery token: %w", insertErr)
		}
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}

	return plaintext, expiresAt, nil
}

func storeTouchSessionParams(id, nowMs int64) sqlcgen.TouchSessionParams {
	return sqlcgen.TouchSessionParams{
		LastSeenAt: nowMs,
		ID:         id,
	}
}
