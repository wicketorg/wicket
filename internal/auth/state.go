package auth

import (
	"context"
	"fmt"

	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ServerInitState represents the onboarding and recovery lifecycle of a Wicket server.
type ServerInitState uint8

const (
	ServerUninitialized ServerInitState = iota + 1
	ServerInitialized
	ServerInitializedWithRecovery
)

// ClassifyServerInitState derives the server initialization state from passkey
// count (the single source of truth for initialization) and recovery-token availability.
func ClassifyServerInitState(passkeyCount int64, hasRecoveryToken bool) ServerInitState {
	if passkeyCount <= 0 {
		return ServerUninitialized
	}
	if hasRecoveryToken {
		return ServerInitializedWithRecovery
	}
	return ServerInitialized
}

func isServerInitialized(ctx context.Context, q *sqlcgen.Queries) (bool, error) {
	count, err := q.CountPasskeys(ctx)
	if err != nil {
		return false, fmt.Errorf("count passkeys: %w", err)
	}
	return count > 0, nil
}

// AuthTokenState represents the lifecycle state of an auth_tokens row.
type AuthTokenState uint8

const (
	AuthTokenActive AuthTokenState = iota + 1
	AuthTokenConsumed
	AuthTokenExpired
)

// ClassifyAuthToken classifies an auth_tokens row at nowMs using one
// centralized validity predicate.
func ClassifyAuthToken(tok sqlcgen.AuthToken, nowMs int64) AuthTokenState {
	if tok.UsedAt.Valid {
		return AuthTokenConsumed
	}
	if tok.ExpiresAt.Valid && tok.ExpiresAt.Int64 <= nowMs {
		return AuthTokenExpired
	}
	return AuthTokenActive
}

// SessionState represents the validity and step-up freshness of an owner session.
type SessionState uint8

const (
	SessionActiveStepUpFresh SessionState = iota + 1
	SessionActiveStepUpStale
	SessionIdleExpired
	SessionHardExpired
)

// ClassifySession classifies an owner session at nowMs. Hard expiry and idle
// expiry are always evaluated before step-up freshness.
func ClassifySession(sess sqlcgen.Session, nowMs int64) SessionState {
	if sess.ExpiresAt <= nowMs {
		return SessionHardExpired
	}
	if nowMs-sess.LastSeenAt > store.DefaultSessionIdleMax.Milliseconds() {
		return SessionIdleExpired
	}
	if nowMs-sess.CreatedAt <= stepUpMaxAge.Milliseconds() {
		return SessionActiveStepUpFresh
	}
	return SessionActiveStepUpStale
}
