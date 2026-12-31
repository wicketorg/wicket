package auth

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"uuid"

	"connectrpc.com/connect/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

var _ wicketv1connect.AuthServiceHandler = (*Service)(nil)

// GetAuthStatus reports whether the server needs first-run setup, whether a
// recovery token is active, and whether the caller has a valid session cookie.
func (s *Service) GetAuthStatus(
	ctx context.Context,
	_ *wicketv1.GetAuthStatusRequest,
) (*wicketv1.GetAuthStatusResponse, error) {
	passkeyCount, err := s.store.Reader().CountPasskeys(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "count passkeys: %v", err).WithCause(err)
	}

	var recoveryAvailable bool
	var authenticated bool

	if passkeyCount > 0 {
		recoveryAvailable, err = s.store.Reader().HasUnusedAuthToken(ctx, sqlcgen.HasUnusedAuthTokenParams{
			Kind:  TokenKindRecovery,
			NowMs: s.now().UnixMilli(),
		})
		if err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "check recovery token: %v", err).WithCause(err)
		}

		authenticated, err = s.validateSession(ctx, requestHeader(ctx))
		if err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "validate session: %v", err).WithCause(err)
		}
	}

	initState := ClassifyServerInitState(passkeyCount, recoveryAvailable)
	return &wicketv1.GetAuthStatusResponse{
		NeedsSetup:        initState == ServerUninitialized,
		RecoveryAvailable: initState == ServerInitializedWithRecovery,
		Authenticated:     authenticated,
	}, nil
}

// BeginSetup validates a bootstrap or recovery token and starts a WebAuthn
// passkey registration ceremony.
func (s *Service) BeginSetup(
	ctx context.Context,
	req *wicketv1.BeginSetupRequest,
) (*wicketv1.BeginSetupResponse, error) {
	rawToken := strings.TrimSpace(req.GetToken())
	if rawToken == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "token is required")
	}

	authToken, err := s.store.Reader().GetAuthTokenByHash(ctx, hashToken(rawToken))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeUnauthenticated, "invalid setup or recovery token")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup auth token: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	switch ClassifyAuthToken(authToken, nowMs) {
	case AuthTokenConsumed:
		s.cfg.Logger.Warn("rejected already-consumed auth token", "kind", authToken.Kind)
		return nil, connect.NewError(connect.CodeUnauthenticated, "token has already been used")
	case AuthTokenExpired:
		s.cfg.Logger.Warn("rejected expired auth token", "kind", authToken.Kind)
		return nil, connect.NewError(connect.CodeUnauthenticated, "token has expired")
	case AuthTokenActive:
	}

	initialized, err := isServerInitialized(ctx, s.store.Reader())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "check server initialization: %v", err).WithCause(err)
	}

	var kind challengeKind
	var displayName string

	switch authToken.Kind {
	case TokenKindSetup:
		if initialized {
			s.cfg.Logger.Warn("rejected setup ceremony on already-initialized server")
			return nil, connect.NewError(connect.CodeFailedPrecondition, "server is already initialized")
		}
		var nameErr error
		displayName, nameErr = nameutil.ValidateRequired(req.GetDisplayName(), "display name")
		if nameErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, nameErr.Error()).WithCause(nameErr)
		}
		kind = challengeSetup
	case TokenKindRecovery:
		if !initialized {
			s.cfg.Logger.Warn("rejected recovery ceremony on uninitialized server")
			return nil, connect.NewError(connect.CodeFailedPrecondition, "server is not initialized")
		}
		kind = challengeRecovery
		ident, identErr := s.store.Reader().GetServerIdentity(ctx)
		if identErr != nil && !errors.Is(identErr, sql.ErrNoRows) {
			return nil, connect.Errorf(connect.CodeInternal, "load server identity: %v", identErr).WithCause(identErr)
		}
		displayName = ident.DisplayName
	default:
		return nil, connect.Errorf(connect.CodeInternal, "unknown auth token kind: %s", authToken.Kind)
	}

	user := ownerUser{displayName: displayName}
	creation, sessionData, err := s.webauthn.BeginRegistration(
		user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "begin webauthn registration: %v", err).WithCause(err)
	}

	creationJSON, err := json.Marshal(creation)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal creation options: %v", err).WithCause(err)
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        kind,
		sessionData: sessionData,
		authTokenID: authToken.ID,
		displayName: displayName,
	})
	if err != nil {
		return nil, err
	}

	return &wicketv1.BeginSetupResponse{
		ChallengeId:         challengeID,
		CreationOptionsJson: creationJSON,
		IsRecovery:          kind == challengeRecovery,
	}, nil
}

// FinishSetup verifies the WebAuthn registration response, atomically consumes
// the bootstrap or recovery token, persists the new passkey (replacing all old
// passkeys and sessions during recovery), and sets a persistent session cookie.
func (s *Service) FinishSetup(
	ctx context.Context,
	req *wicketv1.FinishSetupRequest,
) (*wicketv1.FinishSetupResponse, error) {
	challengeID := strings.TrimSpace(req.GetChallengeId())
	if challengeID == "" || len(req.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "challenge_id and credential_json are required")
	}

	passkeyName, nameErr := nameutil.Validate(req.GetPasskeyName(), "passkey name")
	if nameErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, nameErr.Error()).WithCause(nameErr)
	}
	if passkeyName == "" {
		passkeyName = "Passkey"
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.GetCredentialJson())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "parse credential response: %v", err).WithCause(err)
	}

	entry, ok := s.challenges.consume(challengeID, challengeSetup, challengeRecovery)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid or expired setup challenge")
	}
	isRecovery := entry.kind == challengeRecovery

	user := ownerUser{displayName: entry.displayName}
	cred, err := s.webauthn.CreateCredential(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "verify registration credential: %v", err).WithCause(err)
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal credential: %v", err).WithCause(err)
	}

	sessionToken, sessionHash, err := generateToken()
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "generate session token: %v", err).WithCause(err)
	}

	now := s.now()
	nowMs := now.UnixMilli()
	expiresAt := now.Add(s.cfg.SessionTTL)
	expiresAtMs := expiresAt.UnixMilli()
	publicID := uuid.NewV7().String()

	var finalDisplayName string
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		consumed, consumeErr := q.ConsumeAuthToken(ctx, sqlcgen.ConsumeAuthTokenParams{
			ID:    entry.authTokenID,
			NowMs: nowMs,
		})
		if consumeErr != nil {
			return fmt.Errorf("consume auth token: %w", consumeErr)
		}
		if consumed == 0 {
			s.cfg.Logger.Warn("auth token consumption rejected in FinishSetup", "token_id", entry.authTokenID, "is_recovery", isRecovery)
			return connect.NewError(connect.CodeUnauthenticated, "token has already been used or expired")
		}

		if !isRecovery {
			initialized, initErr := isServerInitialized(ctx, q)
			if initErr != nil {
				return initErr
			}
			if initialized {
				s.cfg.Logger.Warn("rejected FinishSetup on already-initialized server")
				return connect.NewError(connect.CodeFailedPrecondition, "server is already initialized")
			}

			ident, upsertErr := q.UpsertServerIdentity(ctx, sqlcgen.UpsertServerIdentityParams{
				DisplayName:   entry.displayName,
				InitializedAt: sql.NullInt64{Int64: nowMs, Valid: true},
				CreatedAt:     nowMs,
				UpdatedAt:     nowMs,
			})
			if upsertErr != nil {
				return fmt.Errorf("upsert server identity: %w", upsertErr)
			}
			finalDisplayName = ident.DisplayName
		} else {
			ident, identErr := q.GetServerIdentity(ctx)
			switch {
			case identErr == nil:
				finalDisplayName = ident.DisplayName
			case errors.Is(identErr, sql.ErrNoRows):
				s.cfg.Logger.Warn("server_identity row missing during recovery; recreating singleton row")
				createdIdent, upsertErr := q.UpsertServerIdentity(ctx, sqlcgen.UpsertServerIdentityParams{
					DisplayName:   entry.displayName,
					InitializedAt: sql.NullInt64{Int64: nowMs, Valid: true},
					CreatedAt:     nowMs,
					UpdatedAt:     nowMs,
				})
				if upsertErr != nil {
					return fmt.Errorf("recreate server identity during recovery: %w", upsertErr)
				}
				finalDisplayName = createdIdent.DisplayName
			default:
				return fmt.Errorf("load server identity: %w", identErr)
			}

			if delErr := q.DeleteAllPasskeys(ctx); delErr != nil {
				return fmt.Errorf("delete old passkeys: %w", delErr)
			}
			if delErr := q.DeleteAllSessions(ctx); delErr != nil {
				return fmt.Errorf("delete old sessions: %w", delErr)
			}
		}

		if _, insertErr := q.InsertPasskey(ctx, sqlcgen.InsertPasskeyParams{
			PublicID:       publicID,
			Name:           passkeyName,
			CredentialID:   cred.ID,
			CredentialJson: credJSON,
			CreatedAt:      nowMs,
		}); insertErr != nil {
			return fmt.Errorf("insert passkey: %w", insertErr)
		}

		if _, sessErr := q.InsertSession(ctx, sqlcgen.InsertSessionParams{
			TokenHash:  sessionHash,
			CreatedAt:  nowMs,
			ExpiresAt:  expiresAtMs,
			LastSeenAt: nowMs,
		}); sessErr != nil {
			return fmt.Errorf("insert session: %w", sessErr)
		}

		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	if isRecovery {
		s.notifySessionChange()
	}
	s.setSessionCookie(responseHeader(ctx), sessionToken, expiresAt)
	return &wicketv1.FinishSetupResponse{
		DisplayName: finalDisplayName,
	}, nil
}

// BeginLogin starts a WebAuthn assertion ceremony against stored passkeys.
func (s *Service) BeginLogin(
	ctx context.Context,
	_ *wicketv1.BeginLoginRequest,
) (*wicketv1.BeginLoginResponse, error) {
	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if len(user.credentials) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "server is not initialized")
	}

	assertion, sessionData, err := s.webauthn.BeginLogin(user)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "begin webauthn login: %v", err).WithCause(err)
	}

	assertionJSON, err := json.Marshal(assertion)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal request options: %v", err).WithCause(err)
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        challengeLogin,
		sessionData: sessionData,
	})
	if err != nil {
		return nil, err
	}

	return &wicketv1.BeginLoginResponse{
		ChallengeId:        challengeID,
		RequestOptionsJson: assertionJSON,
	}, nil
}

// FinishLogin verifies a WebAuthn assertion response, updates the passkey's
// stored sign count and last_used_at timestamp, and issues a persistent session
// cookie.
func (s *Service) FinishLogin(
	ctx context.Context,
	req *wicketv1.FinishLoginRequest,
) (*wicketv1.FinishLoginResponse, error) {
	challengeID := strings.TrimSpace(req.GetChallengeId())
	if challengeID == "" || len(req.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "challenge_id and credential_json are required")
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.GetCredentialJson())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "parse assertion response: %v", err).WithCause(err)
	}

	entry, ok := s.challenges.consume(challengeID, challengeLogin)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid or expired login challenge")
	}

	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	if len(user.credentials) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "server is not initialized")
	}

	cred, err := s.webauthn.ValidateLogin(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.Errorf(connect.CodeUnauthenticated, "verify login assertion: %v", err).WithCause(err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, connect.NewError(connect.CodeUnauthenticated, "passkey authenticator clone detected")
	}

	updatedCredJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal updated credential: %v", err).WithCause(err)
	}

	sessionToken, sessionHash, err := generateToken()
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "generate session token: %v", err).WithCause(err)
	}

	now := s.now()
	nowMs := now.UnixMilli()
	expiresAt := now.Add(s.cfg.SessionTTL)
	expiresAtMs := expiresAt.UnixMilli()

	oldToken, hasOldSession := s.extractSessionToken(requestHeader(ctx))

	var displayName string
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if hasOldSession {
			if delErr := q.DeleteSessionByTokenHash(ctx, hashToken(oldToken)); delErr != nil {
				return fmt.Errorf("delete old session: %w", delErr)
			}
		}

		pk, pkErr := q.GetPasskeyByCredentialID(ctx, cred.ID)
		if pkErr != nil {
			if errors.Is(pkErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, "passkey no longer exists")
			}
			return fmt.Errorf("load passkey by credential id: %w", pkErr)
		}

		if updErr := q.UpdatePasskeyCredential(ctx, sqlcgen.UpdatePasskeyCredentialParams{
			CredentialJson: updatedCredJSON,
			LastUsedAt:     sql.NullInt64{Int64: nowMs, Valid: true},
			ID:             pk.ID,
		}); updErr != nil {
			return fmt.Errorf("update passkey credential: %w", updErr)
		}

		if _, sessErr := q.InsertSession(ctx, sqlcgen.InsertSessionParams{
			TokenHash:  sessionHash,
			CreatedAt:  nowMs,
			ExpiresAt:  expiresAtMs,
			LastSeenAt: nowMs,
		}); sessErr != nil {
			return fmt.Errorf("insert session: %w", sessErr)
		}

		ident, identErr := q.GetServerIdentity(ctx)
		if identErr != nil && !errors.Is(identErr, sql.ErrNoRows) {
			return fmt.Errorf("load server identity: %w", identErr)
		}
		displayName = ident.DisplayName
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	if hasOldSession {
		s.notifySessionChange()
	}
	s.setSessionCookie(responseHeader(ctx), sessionToken, expiresAt)
	return &wicketv1.FinishLoginResponse{
		DisplayName: displayName,
	}, nil
}

// Logout deletes the caller's session from SQLite (if present) and clears the
// session cookie.
func (s *Service) Logout(
	ctx context.Context,
	_ *wicketv1.LogoutRequest,
) (*wicketv1.LogoutResponse, error) {
	if token, ok := s.extractSessionToken(requestHeader(ctx)); ok {
		if err := s.store.Writer().DeleteSessionByTokenHash(ctx, hashToken(token)); err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "delete session: %v", err).WithCause(err)
		}
		s.notifySessionChange()
	}

	s.clearSessionCookie(responseHeader(ctx))
	return &wicketv1.LogoutResponse{}, nil
}

func (s *Service) loadOwnerUser(ctx context.Context) (ownerUser, error) {
	rows, err := s.store.Reader().ListPasskeys(ctx)
	if err != nil {
		return ownerUser{}, fmt.Errorf("list passkeys: %w", err)
	}

	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var cred webauthn.Credential
		if unmarshalErr := json.Unmarshal(row.CredentialJson, &cred); unmarshalErr != nil {
			return ownerUser{}, fmt.Errorf("unmarshal passkey %s: %w", row.PublicID, unmarshalErr)
		}
		creds = append(creds, cred)
	}

	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ownerUser{}, fmt.Errorf("load server identity: %w", err)
	}

	return ownerUser{
		displayName: ident.DisplayName,
		credentials: creds,
	}, nil
}
