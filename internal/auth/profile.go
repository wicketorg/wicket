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
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
	"github.com/wicketorg/wicket/internal/version"
)

// GetProfile returns the owner's display name, configured public URL,
// active server key ID (if initialized), and server version.
func (s *Service) GetProfile(
	ctx context.Context,
	_ *wicketv1.GetProfileRequest,
) (*wicketv1.GetProfileResponse, error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "load server identity: %v", err).WithCause(err)
	}

	var keyID string
	key, err := s.store.Reader().GetActiveServerKey(ctx)
	if err == nil {
		keyID = key.KeyID
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "load active server key: %v", err).WithCause(err)
	}

	ver, _, _ := version.Info()
	return &wicketv1.GetProfileResponse{
		DisplayName:   ident.DisplayName,
		PublicUrl:     s.publicURL,
		KeyId:         keyID,
		ServerVersion: ver,
	}, nil
}

// UpdateDisplayName updates the owner's display name.
func (s *Service) UpdateDisplayName(
	ctx context.Context,
	req *wicketv1.UpdateDisplayNameRequest,
) (*wicketv1.UpdateDisplayNameResponse, error) {
	displayName, err := nameutil.ValidateRequired(req.GetDisplayName(), "display name")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	var updated sqlcgen.ServerIdentity
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		initialized, initErr := isServerInitialized(ctx, q)
		if initErr != nil {
			return initErr
		}
		if !initialized {
			s.cfg.Logger.Warn("rejected UpdateDisplayName on uninitialized server")
			return connect.NewError(connect.CodeFailedPrecondition, "server is not initialized")
		}
		row, updErr := q.UpdateDisplayName(ctx, sqlcgen.UpdateDisplayNameParams{
			DisplayName: displayName,
			UpdatedAt:   nowMs,
		})
		if updErr != nil {
			if errors.Is(updErr, sql.ErrNoRows) {
				s.cfg.Logger.Warn("server_identity row missing on initialized server during UpdateDisplayName; recreating singleton row")
				created, upsertErr := q.UpsertServerIdentity(ctx, sqlcgen.UpsertServerIdentityParams{
					DisplayName:   displayName,
					InitializedAt: sql.NullInt64{Int64: nowMs, Valid: true},
					CreatedAt:     nowMs,
					UpdatedAt:     nowMs,
				})
				if upsertErr != nil {
					return fmt.Errorf("upsert server identity: %w", upsertErr)
				}
				updated = created
				return nil
			}
			return fmt.Errorf("update display name: %w", updErr)
		}
		updated = row
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.Errorf(connect.CodeInternal, "update display name: %v", err).WithCause(err)
	}

	return &wicketv1.UpdateDisplayNameResponse{
		DisplayName: updated.DisplayName,
	}, nil
}

// ListPasskeys returns all registered passkeys ordered by creation time.
func (s *Service) ListPasskeys(
	ctx context.Context,
	_ *wicketv1.ListPasskeysRequest,
) (*wicketv1.ListPasskeysResponse, error) {
	rows, err := s.store.Reader().ListPasskeys(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list passkeys: %v", err).WithCause(err)
	}

	passkeys := make([]*wicketv1.Passkey, 0, len(rows))
	for _, row := range rows {
		passkeys = append(passkeys, passkeyToProto(row))
	}

	return &wicketv1.ListPasskeysResponse{
		Passkeys: passkeys,
	}, nil
}

// BeginAddPasskey starts a WebAuthn registration ceremony to register an
// additional passkey for the owner, excluding existing credential IDs.
func (s *Service) BeginAddPasskey(
	ctx context.Context,
	_ *wicketv1.BeginAddPasskeyRequest,
) (*wicketv1.BeginAddPasskeyResponse, error) {
	if _, err := s.requireStepUp(ctx, requestHeader(ctx)); err != nil {
		return nil, err
	}

	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(user.credentials))
	for _, cred := range user.credentials {
		exclusions = append(exclusions, cred.Descriptor())
	}

	creation, sessionData, err := s.webauthn.BeginRegistration(
		user,
		webauthn.WithExclusions(exclusions),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "begin add passkey: %v", err).WithCause(err)
	}

	creationJSON, err := json.Marshal(creation)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal creation options: %v", err).WithCause(err)
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        challengeAddPasskey,
		sessionData: sessionData,
		displayName: user.displayName,
	})
	if err != nil {
		return nil, err
	}

	return &wicketv1.BeginAddPasskeyResponse{
		ChallengeId:         challengeID,
		CreationOptionsJson: creationJSON,
	}, nil
}

// FinishAddPasskey verifies the WebAuthn registration response, stores the
// newly added passkey, and deletes all other sessions.
func (s *Service) FinishAddPasskey(
	ctx context.Context,
	req *wicketv1.FinishAddPasskeyRequest,
) (*wicketv1.FinishAddPasskeyResponse, error) {
	sessionID, err := s.requireStepUp(ctx, requestHeader(ctx))
	if err != nil {
		return nil, err
	}

	challengeID := strings.TrimSpace(req.GetChallengeId())
	if challengeID == "" || len(req.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "challenge_id and credential_json are required")
	}

	name, nameErr := nameutil.Validate(req.GetName(), "passkey name")
	if nameErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, nameErr.Error()).WithCause(nameErr)
	}
	if name == "" {
		name = "Passkey"
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.GetCredentialJson())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "parse credential response: %v", err).WithCause(err)
	}

	entry, ok := s.challenges.consume(challengeID, challengeAddPasskey)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid or expired add-passkey challenge")
	}

	user := ownerUser{displayName: entry.displayName}
	cred, err := s.webauthn.CreateCredential(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "verify passkey credential: %v", err).WithCause(err)
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal credential: %v", err).WithCause(err)
	}

	var row sqlcgen.Passkey
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, lookupErr := q.GetPasskeyByCredentialID(ctx, cred.ID); lookupErr == nil {
			return connect.NewError(connect.CodeAlreadyExists, "passkey is already registered")
		} else if !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("check existing passkey: %w", lookupErr)
		}

		var insertErr error
		row, insertErr = q.InsertPasskey(ctx, sqlcgen.InsertPasskeyParams{
			PublicID:       uuid.NewV7().String(),
			Name:           name,
			CredentialID:   cred.ID,
			CredentialJson: credJSON,
			CreatedAt:      s.now().UnixMilli(),
		})
		if insertErr != nil {
			return fmt.Errorf("insert passkey: %w", insertErr)
		}
		if delErr := q.DeleteOtherSessions(ctx, sessionID); delErr != nil {
			return fmt.Errorf("delete other sessions: %w", delErr)
		}
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.notifySessionChange()
	return &wicketv1.FinishAddPasskeyResponse{
		Passkey: passkeyToProto(row),
	}, nil
}

// DeletePasskey atomically deletes a passkey by public ID, refusing deletion
// when it is the last remaining passkey, and deletes all other sessions.
func (s *Service) DeletePasskey(
	ctx context.Context,
	req *wicketv1.DeletePasskeyRequest,
) (*wicketv1.DeletePasskeyResponse, error) {
	sessionID, err := s.requireStepUp(ctx, requestHeader(ctx))
	if err != nil {
		return nil, err
	}

	id := strings.TrimSpace(req.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "passkey id is required")
	}

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, lookupErr := q.GetPasskeyByPublicID(ctx, id); lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "passkey not found")
			}
			return fmt.Errorf("lookup passkey: %w", lookupErr)
		}

		count, countErr := q.CountPasskeys(ctx)
		if countErr != nil {
			return fmt.Errorf("count passkeys: %w", countErr)
		}
		if count <= 1 {
			return connect.NewError(connect.CodeFailedPrecondition, "cannot delete the last remaining passkey")
		}

		rows, delErr := q.DeletePasskeyByPublicID(ctx, id)
		if delErr != nil {
			return fmt.Errorf("delete passkey: %w", delErr)
		}
		if rows == 0 {
			return connect.NewError(connect.CodeNotFound, "passkey not found")
		}
		if delErr := q.DeleteOtherSessions(ctx, sessionID); delErr != nil {
			return fmt.Errorf("delete other sessions: %w", delErr)
		}
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.notifySessionChange()
	return &wicketv1.DeletePasskeyResponse{}, nil
}

// SignOutEverywhere deletes all sessions except the caller's.
func (s *Service) SignOutEverywhere(
	ctx context.Context,
	_ *wicketv1.SignOutEverywhereRequest,
) (*wicketv1.SignOutEverywhereResponse, error) {
	sessionID, err := s.requireStepUp(ctx, requestHeader(ctx))
	if err != nil {
		return nil, err
	}
	if err = s.store.Writer().DeleteOtherSessions(ctx, sessionID); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "delete other sessions: %v", err).WithCause(err)
	}
	s.notifySessionChange()
	return &wicketv1.SignOutEverywhereResponse{}, nil
}

func passkeyToProto(row sqlcgen.Passkey) *wicketv1.Passkey {
	return &wicketv1.Passkey{
		Id:               row.PublicID,
		Name:             row.Name,
		CreatedAtUnixMs:  row.CreatedAt,
		LastUsedAtUnixMs: row.LastUsedAt.Int64,
	}
}
