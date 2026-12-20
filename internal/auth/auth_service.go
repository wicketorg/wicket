package auth

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"uuid"

	"connectrpc.com/connect"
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
	req *connect.Request[wicketv1.GetAuthStatusRequest],
) (*connect.Response[wicketv1.GetAuthStatusResponse], error) {
	passkeyCount, err := s.store.Reader().CountPasskeys(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("count passkeys: %w", err))
	}

	needsSetup := passkeyCount == 0
	var recoveryAvailable bool
	var authenticated bool

	if !needsSetup {
		recoveryAvailable, err = s.store.Reader().HasUnusedAuthToken(ctx, sqlcgen.HasUnusedAuthTokenParams{
			Kind:  TokenKindRecovery,
			NowMs: s.now().UnixMilli(),
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("check recovery token: %w", err))
		}

		authenticated, err = s.validateSession(ctx, req.Header())
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("validate session: %w", err))
		}
	}

	return connect.NewResponse(&wicketv1.GetAuthStatusResponse{
		NeedsSetup:        needsSetup,
		RecoveryAvailable: recoveryAvailable,
		Authenticated:     authenticated,
	}), nil
}

// BeginSetup validates a bootstrap or recovery token and starts a WebAuthn
// passkey registration ceremony.
func (s *Service) BeginSetup(
	ctx context.Context,
	req *connect.Request[wicketv1.BeginSetupRequest],
) (*connect.Response[wicketv1.BeginSetupResponse], error) {
	rawToken := strings.TrimSpace(req.Msg.GetToken())
	if rawToken == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("token is required"))
	}

	authToken, err := s.store.Reader().GetAuthTokenByHash(ctx, hashToken(rawToken))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid setup or recovery token"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup auth token: %w", err))
	}

	nowMs := s.now().UnixMilli()
	if authToken.UsedAt.Valid {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("token has already been used"))
	}
	if authToken.ExpiresAt.Valid && authToken.ExpiresAt.Int64 <= nowMs {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("token has expired"))
	}

	passkeyCount, err := s.store.Reader().CountPasskeys(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("count passkeys: %w", err))
	}

	var isRecovery bool
	var displayName string

	switch authToken.Kind {
	case TokenKindSetup:
		if passkeyCount > 0 {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("server is already initialized"))
		}
		var nameErr error
		displayName, nameErr = nameutil.ValidateRequired(req.Msg.GetDisplayName(), "display name")
		if nameErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, nameErr)
		}
	case TokenKindRecovery:
		if passkeyCount == 0 {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("server is not initialized"))
		}
		isRecovery = true
		ident, identErr := s.store.Reader().GetServerIdentity(ctx)
		if identErr != nil && !errors.Is(identErr, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("load server identity: %w", identErr))
		}
		displayName = ident.DisplayName
	default:
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("unknown auth token kind: %s", authToken.Kind))
	}

	user := ownerUser{displayName: displayName}
	creation, sessionData, err := s.webauthn.BeginRegistration(
		user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("begin webauthn registration: %w", err))
	}

	creationJSON, err := json.Marshal(creation)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal creation options: %w", err))
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        challengeSetup,
		sessionData: sessionData,
		authTokenID: authToken.ID,
		isRecovery:  isRecovery,
		displayName: displayName,
	})
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&wicketv1.BeginSetupResponse{
		ChallengeId:         challengeID,
		CreationOptionsJson: creationJSON,
		IsRecovery:          isRecovery,
	}), nil
}

// FinishSetup verifies the WebAuthn registration response, atomically consumes
// the bootstrap or recovery token, persists the new passkey (replacing all old
// passkeys and sessions during recovery), and sets a persistent session cookie.
func (s *Service) FinishSetup(
	ctx context.Context,
	req *connect.Request[wicketv1.FinishSetupRequest],
) (*connect.Response[wicketv1.FinishSetupResponse], error) {
	challengeID := strings.TrimSpace(req.Msg.GetChallengeId())
	if challengeID == "" || len(req.Msg.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("challenge_id and credential_json are required"))
	}

	entry, ok := s.challenges.consume(challengeID, challengeSetup)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid or expired setup challenge"))
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Msg.GetCredentialJson())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("parse credential response: %w", err))
	}

	user := ownerUser{displayName: entry.displayName}
	cred, err := s.webauthn.CreateCredential(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("verify registration credential: %w", err))
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal credential: %w", err))
	}

	passkeyName := strings.TrimSpace(req.Msg.GetPasskeyName())
	if passkeyName == "" {
		passkeyName = "Passkey"
	}

	sessionToken, sessionHash, err := generateToken()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("generate session token: %w", err))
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
			return connect.NewError(connect.CodeUnauthenticated, errors.New("token has already been used or expired"))
		}

		if !entry.isRecovery {
			count, countErr := q.CountPasskeys(ctx)
			if countErr != nil {
				return fmt.Errorf("count passkeys: %w", countErr)
			}
			if count > 0 {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("server is already initialized"))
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
			if identErr != nil && !errors.Is(identErr, sql.ErrNoRows) {
				return fmt.Errorf("load server identity: %w", identErr)
			}
			finalDisplayName = ident.DisplayName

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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := connect.NewResponse(&wicketv1.FinishSetupResponse{
		DisplayName: finalDisplayName,
	})
	s.setSessionCookie(resp.Header(), sessionToken, expiresAt)
	return resp, nil
}

// BeginLogin starts a WebAuthn assertion ceremony against stored passkeys.
func (s *Service) BeginLogin(
	ctx context.Context,
	_ *connect.Request[wicketv1.BeginLoginRequest],
) (*connect.Response[wicketv1.BeginLoginResponse], error) {
	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if len(user.credentials) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("server is not initialized"))
	}

	assertion, sessionData, err := s.webauthn.BeginLogin(user)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("begin webauthn login: %w", err))
	}

	assertionJSON, err := json.Marshal(assertion)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal request options: %w", err))
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        challengeLogin,
		sessionData: sessionData,
	})
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&wicketv1.BeginLoginResponse{
		ChallengeId:        challengeID,
		RequestOptionsJson: assertionJSON,
	}), nil
}

// FinishLogin verifies a WebAuthn assertion response, updates the passkey's
// stored sign count and last_used_at timestamp, and issues a persistent session
// cookie.
func (s *Service) FinishLogin(
	ctx context.Context,
	req *connect.Request[wicketv1.FinishLoginRequest],
) (*connect.Response[wicketv1.FinishLoginResponse], error) {
	challengeID := strings.TrimSpace(req.Msg.GetChallengeId())
	if challengeID == "" || len(req.Msg.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("challenge_id and credential_json are required"))
	}

	entry, ok := s.challenges.consume(challengeID, challengeLogin)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid or expired login challenge"))
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Msg.GetCredentialJson())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("parse assertion response: %w", err))
	}

	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if len(user.credentials) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("server is not initialized"))
	}

	cred, err := s.webauthn.ValidateLogin(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("verify login assertion: %w", err))
	}
	if cred.Authenticator.CloneWarning {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("passkey authenticator clone detected"))
	}

	updatedCredJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal updated credential: %w", err))
	}

	sessionToken, sessionHash, err := generateToken()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("generate session token: %w", err))
	}

	now := s.now()
	nowMs := now.UnixMilli()
	expiresAt := now.Add(s.cfg.SessionTTL)
	expiresAtMs := expiresAt.UnixMilli()

	var displayName string
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if oldToken, ok := s.extractSessionToken(req.Header()); ok {
			if delErr := q.DeleteSessionByTokenHash(ctx, hashToken(oldToken)); delErr != nil {
				return fmt.Errorf("delete old session: %w", delErr)
			}
		}

		pk, pkErr := q.GetPasskeyByCredentialID(ctx, cred.ID)
		if pkErr != nil {
			if errors.Is(pkErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, errors.New("passkey no longer exists"))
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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := connect.NewResponse(&wicketv1.FinishLoginResponse{
		DisplayName: displayName,
	})
	s.setSessionCookie(resp.Header(), sessionToken, expiresAt)
	return resp, nil
}

// Logout deletes the caller's session from SQLite (if present) and clears the
// session cookie.
func (s *Service) Logout(
	ctx context.Context,
	req *connect.Request[wicketv1.LogoutRequest],
) (*connect.Response[wicketv1.LogoutResponse], error) {
	if token, ok := s.extractSessionToken(req.Header()); ok {
		if err := s.store.Writer().DeleteSessionByTokenHash(ctx, hashToken(token)); err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("delete session: %w", err))
		}
	}

	resp := connect.NewResponse(&wicketv1.LogoutResponse{})
	s.clearSessionCookie(resp.Header())
	return resp, nil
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
