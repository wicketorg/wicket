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
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// GetProfile returns the owner's display name, configured public URL, and
// active server key ID (if initialized).
func (s *Service) GetProfile(
	ctx context.Context,
	_ *connect.Request[wicketv1.GetProfileRequest],
) (*connect.Response[wicketv1.GetProfileResponse], error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("load server identity: %w", err))
	}

	var keyID string
	key, err := s.store.Reader().GetActiveServerKey(ctx)
	if err == nil {
		keyID = key.KeyID
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("load active server key: %w", err))
	}

	return connect.NewResponse(&wicketv1.GetProfileResponse{
		DisplayName: ident.DisplayName,
		PublicUrl:   s.publicURL,
		KeyId:       keyID,
	}), nil
}

// UpdateDisplayName updates the owner's display name.
func (s *Service) UpdateDisplayName(
	ctx context.Context,
	req *connect.Request[wicketv1.UpdateDisplayNameRequest],
) (*connect.Response[wicketv1.UpdateDisplayNameResponse], error) {
	displayName, err := nameutil.ValidateRequired(req.Msg.GetDisplayName(), "display name")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	updated, err := s.store.Writer().UpdateDisplayName(ctx, sqlcgen.UpdateDisplayNameParams{
		DisplayName: displayName,
		UpdatedAt:   s.now().UnixMilli(),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("server is not initialized"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("update display name: %w", err))
	}

	return connect.NewResponse(&wicketv1.UpdateDisplayNameResponse{
		DisplayName: updated.DisplayName,
	}), nil
}

// ListPasskeys returns all registered passkeys ordered by creation time.
func (s *Service) ListPasskeys(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListPasskeysRequest],
) (*connect.Response[wicketv1.ListPasskeysResponse], error) {
	rows, err := s.store.Reader().ListPasskeys(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list passkeys: %w", err))
	}

	passkeys := make([]*wicketv1.Passkey, 0, len(rows))
	for _, row := range rows {
		passkeys = append(passkeys, passkeyToProto(row))
	}

	return connect.NewResponse(&wicketv1.ListPasskeysResponse{
		Passkeys: passkeys,
	}), nil
}

// BeginAddPasskey starts a WebAuthn registration ceremony to register an
// additional passkey for the owner, excluding existing credential IDs.
func (s *Service) BeginAddPasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.BeginAddPasskeyRequest],
) (*connect.Response[wicketv1.BeginAddPasskeyResponse], error) {
	if _, err := s.requireStepUp(ctx, req.Header()); err != nil {
		return nil, err
	}

	user, err := s.loadOwnerUser(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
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
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("begin add passkey: %w", err))
	}

	creationJSON, err := json.Marshal(creation)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal creation options: %w", err))
	}

	challengeID, err := s.challenges.put(ctx, challengeEntry{
		kind:        challengeAddPasskey,
		sessionData: sessionData,
		displayName: user.displayName,
	})
	if err != nil {
		return nil, err
	}

	return connect.NewResponse(&wicketv1.BeginAddPasskeyResponse{
		ChallengeId:         challengeID,
		CreationOptionsJson: creationJSON,
	}), nil
}

// FinishAddPasskey verifies the WebAuthn registration response, stores the
// newly added passkey, and deletes all other sessions.
func (s *Service) FinishAddPasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.FinishAddPasskeyRequest],
) (*connect.Response[wicketv1.FinishAddPasskeyResponse], error) {
	sessionID, err := s.requireStepUp(ctx, req.Header())
	if err != nil {
		return nil, err
	}

	challengeID := strings.TrimSpace(req.Msg.GetChallengeId())
	if challengeID == "" || len(req.Msg.GetCredentialJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("challenge_id and credential_json are required"))
	}

	entry, ok := s.challenges.consume(challengeID, challengeAddPasskey)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid or expired add-passkey challenge"))
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Msg.GetCredentialJson())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("parse credential response: %w", err))
	}

	user := ownerUser{displayName: entry.displayName}
	cred, err := s.webauthn.CreateCredential(user, *entry.sessionData, parsed)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("verify passkey credential: %w", err))
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal credential: %w", err))
	}

	name := strings.TrimSpace(req.Msg.GetName())
	if name == "" {
		name = "Passkey"
	}

	var row sqlcgen.Passkey
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, lookupErr := q.GetPasskeyByCredentialID(ctx, cred.ID); lookupErr == nil {
			return connect.NewError(connect.CodeAlreadyExists, errors.New("passkey is already registered"))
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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&wicketv1.FinishAddPasskeyResponse{
		Passkey: passkeyToProto(row),
	}), nil
}

// DeletePasskey atomically deletes a passkey by public ID, refusing deletion
// when it is the last remaining passkey, and deletes all other sessions.
func (s *Service) DeletePasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.DeletePasskeyRequest],
) (*connect.Response[wicketv1.DeletePasskeyResponse], error) {
	sessionID, err := s.requireStepUp(ctx, req.Header())
	if err != nil {
		return nil, err
	}

	id := strings.TrimSpace(req.Msg.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("passkey id is required"))
	}

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, lookupErr := q.GetPasskeyByPublicID(ctx, id); lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("passkey not found"))
			}
			return fmt.Errorf("lookup passkey: %w", lookupErr)
		}

		count, countErr := q.CountPasskeys(ctx)
		if countErr != nil {
			return fmt.Errorf("count passkeys: %w", countErr)
		}
		if count <= 1 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("cannot delete the last remaining passkey"))
		}

		rows, delErr := q.DeletePasskeyByPublicID(ctx, id)
		if delErr != nil {
			return fmt.Errorf("delete passkey: %w", delErr)
		}
		if rows == 0 {
			return connect.NewError(connect.CodeNotFound, errors.New("passkey not found"))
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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&wicketv1.DeletePasskeyResponse{}), nil
}

// SignOutEverywhere deletes all sessions except the caller's.
func (s *Service) SignOutEverywhere(
	ctx context.Context,
	req *connect.Request[wicketv1.SignOutEverywhereRequest],
) (*connect.Response[wicketv1.SignOutEverywhereResponse], error) {
	sessionID, err := s.requireStepUp(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if err = s.store.Writer().DeleteOtherSessions(ctx, sessionID); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("delete other sessions: %w", err))
	}
	return connect.NewResponse(&wicketv1.SignOutEverywhereResponse{}), nil
}

func passkeyToProto(row sqlcgen.Passkey) *wicketv1.Passkey {
	return &wicketv1.Passkey{
		Id:               row.PublicID,
		Name:             row.Name,
		CreatedAtUnixMs:  row.CreatedAt,
		LastUsedAtUnixMs: row.LastUsedAt.Int64,
	}
}
