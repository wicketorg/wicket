package peer

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ResignOwnerE2EEBindingFunc re-signs the owner's E2EE identity binding under
// a newly rotated server signing key. Returning (nil, nil) indicates no owner
// E2EE identity exists yet.
type ResignOwnerE2EEBindingFunc func(ctx context.Context, suiteID, keyID string, privKey []byte, existingBindingProto []byte) (*wicketv1.OwnerE2EEBinding, error)

// GetOwnerE2EEBindingFunc returns the server's current OwnerE2EEBinding for
// GetServerKey responses. Returning (nil, nil) indicates none exists yet.
type GetOwnerE2EEBindingFunc func(ctx context.Context) (*wicketv1.OwnerE2EEBinding, error)

// ControlOutboxWaker wakes the control_outbox worker after enqueueing tasks.
type ControlOutboxWaker interface {
	Wake()
}

// RotateServerKeyOptions configures RotateServerKey.
type RotateServerKeyOptions struct {
	Registry       *peercrypto.Registry
	Now            func() time.Time
	Logger         *slog.Logger
	ResignBinding  ResignOwnerE2EEBindingFunc
	Waker          ControlOutboxWaker
	MaxRetryWindow time.Duration
}

// RotateServerKeyResult summarizes a completed server signing-key rotation.
type RotateServerKeyResult struct {
	OldKeyID          string
	NewKeyID          string
	RotatedAtUnixMs   int64
	NotifiedPeerCount int32
}

// ErrRotationConflict is returned when the active server key changed
// concurrently while preparing a rotation.
var ErrRotationConflict = errors.New("active server key changed concurrently")

// RotateServerKey generates a new server signing key K2, dual-signs a
// KeyRotationStatement (K1 + K2), optionally re-signs OwnerE2EEBinding,
// encrypts K2 and per-peer control_outbox payloads outside BEGIN IMMEDIATE,
// and atomically retires K1, activates K2, records the rotation statement, and
// enqueues 'rotate_key' for all peers (contacts and group-only peers).
func RotateServerKey(
	ctx context.Context,
	st *store.Store,
	opts RotateServerKeyOptions,
) (RotateServerKeyResult, error) {
	if st == nil {
		return RotateServerKeyResult{}, errors.New("store is required")
	}
	reg := opts.Registry
	if reg == nil {
		reg = peercrypto.DefaultRegistry()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	maxRetryWindow := opts.MaxRetryWindow
	if maxRetryWindow <= 0 {
		maxRetryWindow = controloutbox.DefaultMaxRetryWindow
	}

	// All key lookup decryption, key generation, signing, and payload encryption
	// run strictly outside BEGIN IMMEDIATE.
	oldRow, err := st.Reader().GetActiveServerKey(ctx)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("load active server key: %w", err)
	}
	oldKey, err := st.DecryptServerKey(oldRow)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("decrypt active server key: %w", err)
	}

	suite, err := reg.Get(oldKey.SuiteID)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("resolve server signing suite: %w", err)
	}
	newPub, newPriv, err := suite.GenerateKey()
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("generate new server keypair: %w", err)
	}
	newKeyID := peercrypto.KeyID(oldKey.SuiteID, newPub)
	nowMs := nowFn().UnixMilli()

	stmt, err := peercrypto.SignKeyRotationStatement(
		reg,
		oldKey.SuiteID,
		oldKey.KeyID,
		oldKey.PrivateKey,
		newPub,
		newPriv,
		nowMs,
	)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("sign key rotation statement: %w", err)
	}

	var reSignedBinding *wicketv1.OwnerE2EEBinding
	var prevBindingProto []byte
	var newBindingProto []byte
	if opts.ResignBinding != nil {
		vaultRow, vaultErr := st.Reader().GetOwnerKeyVault(ctx)
		switch {
		case vaultErr == nil:
			prevBindingProto = vaultRow.IdentityBindingProto
		case errors.Is(vaultErr, sql.ErrNoRows):
			// Leave prevBindingProto empty; still invoke hook so callers that
			// manage bindings externally can supply a re-signed binding.
		default:
			return RotateServerKeyResult{}, fmt.Errorf("load owner key vault: %w", vaultErr)
		}
		reSignedBinding, err = opts.ResignBinding(ctx, oldKey.SuiteID, newKeyID, newPriv, prevBindingProto)
		if err != nil {
			return RotateServerKeyResult{}, fmt.Errorf("re-sign owner E2EE binding: %w", err)
		}
		if reSignedBinding != nil {
			newBindingProto, err = proto.Marshal(reSignedBinding)
			if err != nil {
				return RotateServerKeyResult{}, fmt.Errorf("marshal re-signed owner E2EE binding: %w", err)
			}
		}
	}

	stmtProto, err := proto.Marshal(stmt)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("marshal key rotation statement: %w", err)
	}
	newPrivCT, newPrivNonce, err := st.EncryptServerPrivateKey(newKeyID, newPriv)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("encrypt new server private key: %w", err)
	}

	reqBytes, err := proto.Marshal(&wicketv1.RotateKeyRequest{
		Statement:       stmt,
		ReSignedBinding: reSignedBinding,
	})
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("marshal RotateKeyRequest: %w", err)
	}

	peers, err := st.Reader().ListPeers(ctx)
	if err != nil {
		return RotateServerKeyResult{}, fmt.Errorf("list peers for rotate_key fan-out: %w", err)
	}
	encByPeerID := make(map[int64]controloutbox.EncryptedPayload, len(peers))
	for _, p := range peers {
		enc, encErr := controloutbox.EncryptPayload(st, controloutbox.RPCTypeRotateKey, p.ID, newKeyID, reqBytes)
		if encErr != nil {
			return RotateServerKeyResult{}, fmt.Errorf("encrypt rotate_key payload for peer %d: %w", p.ID, encErr)
		}
		encByPeerID[p.ID] = enc
	}

	var notifiedCount int32
	txErr := st.WithTx(ctx, func(q *sqlcgen.Queries) error {
		cur, curErr := q.GetActiveServerKey(ctx)
		if curErr != nil {
			return fmt.Errorf("reload active server key: %w", curErr)
		}
		if cur.ID != oldKey.ID {
			return ErrRotationConflict
		}
		retiredRows, retireErr := q.RetireServerKey(ctx, sqlcgen.RetireServerKeyParams{
			RetiredAt: sql.NullInt64{Int64: nowMs, Valid: true},
			ID:        oldKey.ID,
		})
		if retireErr != nil {
			return fmt.Errorf("retire old server key: %w", retireErr)
		}
		if retiredRows != 1 {
			logger.Warn("server key retirement rejected: key no longer active", "key_id", oldKey.KeyID)
			return ErrRotationConflict
		}
		if _, insErr := q.InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
			SuiteID:              oldKey.SuiteID,
			KeyID:                newKeyID,
			PublicKey:            newPub,
			PrivateKeyCiphertext: newPrivCT,
			PrivateKeyNonce:      newPrivNonce,
			IsActive:             1,
			CreatedAt:            nowMs,
		}); insErr != nil {
			return fmt.Errorf("insert new server key: %w", insErr)
		}
		if _, rotErr := q.InsertServerKeyRotation(ctx, sqlcgen.InsertServerKeyRotationParams{
			OldKeyID:       oldKey.KeyID,
			NewKeyID:       newKeyID,
			StatementProto: stmtProto,
			CreatedAt:      nowMs,
		}); rotErr != nil {
			return fmt.Errorf("insert server key rotation record: %w", rotErr)
		}
		if _, revErr := q.RevokePendingInvites(ctx, sqlcgen.RevokePendingInvitesParams{
			RevokedAt: nowMs,
			ExpiresAt: nowMs,
		}); revErr != nil {
			return fmt.Errorf("revoke pending invites on key rotation: %w", revErr)
		}
		if opts.ResignBinding != nil {
			if len(prevBindingProto) > 0 {
				if len(newBindingProto) > 0 {
					rows, updErr := q.UpdateOwnerKeyVaultBindingIfMatches(ctx, sqlcgen.UpdateOwnerKeyVaultBindingIfMatchesParams{
						IdentityBindingProto:   newBindingProto,
						UpdatedAt:              nowMs,
						IdentityBindingProto_2: prevBindingProto,
					})
					if updErr != nil {
						return fmt.Errorf("update owner E2EE binding: %w", updErr)
					}
					if rows != 1 {
						return ErrRotationConflict
					}
				}
			} else {
				if _, vaultCheckErr := q.GetOwnerKeyVault(ctx); vaultCheckErr == nil {
					return ErrRotationConflict
				} else if !errors.Is(vaultCheckErr, sql.ErrNoRows) {
					return fmt.Errorf("verify owner key vault absence: %w", vaultCheckErr)
				}
			}
		}

		txPeers, listErr := q.ListPeers(ctx)
		if listErr != nil {
			return fmt.Errorf("list peers in rotate_key tx: %w", listErr)
		}
		for _, p := range txPeers {
			enc, ok := encByPeerID[p.ID]
			if !ok {
				return ErrRotationConflict
			}
			if _, enqErr := controloutbox.EnqueueEncryptedTx(
				ctx,
				q,
				controloutbox.RPCTypeRotateKey,
				p.ID,
				newKeyID,
				enc,
				nowMs,
				maxRetryWindow,
			); enqErr != nil {
				return fmt.Errorf("enqueue rotate_key for peer %d: %w", p.ID, enqErr)
			}
			notifiedCount++
		}
		return nil
	})
	if txErr != nil {
		return RotateServerKeyResult{}, txErr
	}

	if opts.Waker != nil && notifiedCount > 0 {
		opts.Waker.Wake()
	}
	logger.Info("rotate_key_triggered",
		"old_key_id", oldKey.KeyID,
		"new_key_id", newKeyID,
		"notified_peer_count", notifiedCount,
	)

	return RotateServerKeyResult{
		OldKeyID:          oldKey.KeyID,
		NewKeyID:          newKeyID,
		RotatedAtUnixMs:   nowMs,
		NotifiedPeerCount: notifiedCount,
	}, nil
}

// RotateServerKey implements ClientService.RotateServerKey. It requires a
// recent passkey step-up authentication.
func (s *Service) RotateServerKey(
	ctx context.Context,
	_ *wicketv1.RotateServerKeyRequest,
) (*wicketv1.RotateServerKeyResponse, error) {
	if s.requireStepUp == nil {
		return nil, connect.NewError(connect.CodePermissionDenied, "step-up required")
	}
	if err := s.requireStepUp(ctx); err != nil {
		return nil, err
	}

	res, err := RotateServerKey(ctx, s.store, RotateServerKeyOptions{
		Registry:       s.registry,
		Now:            s.now,
		Logger:         s.logger,
		ResignBinding:  s.resignOwnerE2EEBinding,
		Waker:          s.controlOutboxWaker,
		MaxRetryWindow: s.controlOutboxMaxRetryWindow(),
	})
	if err != nil {
		if errors.Is(err, ErrRotationConflict) {
			return nil, connect.NewError(connect.CodeAborted, "server key was rotated concurrently; please try again")
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return nil, connect.Errorf(connect.CodeInternal, "rotate server key: %v", err).WithCause(err)
	}

	return &wicketv1.RotateServerKeyResponse{
		KeyId:             res.NewKeyID,
		RotatedAtUnixMs:   res.RotatedAtUnixMs,
		NotifiedPeerCount: res.NotifiedPeerCount,
	}, nil
}

type rotateKeyResolution struct {
	peerID       int64
	peerPublicID string
	peerBaseURL  string // populated when resolved via catch-up; decrypted from oldKeyRow otherwise
	oldKeyRow    sqlcgen.GetPeerWithKeyByKeyIDRow
	newKeyID     string
	stmt         *wicketv1.KeyRotationStatement
	blocked      bool
	limiterKey   string
}

// RotateKey implements PeerService.RotateKey. It authenticates the rotation
// statement against the peer's currently pinned key, pins the new key, starts
// the 7-day grace period on the old key, emits a quiet verified DM notice if a
// DM conversation exists, and returns a signed RotateKeyResponse.
func (s *Service) RotateKey(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, "missing sender envelope authentication")
	}
	if !s.IsOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, "request is for another server")
	}

	var rotReq wicketv1.RotateKeyRequest
	var resolved rotateKeyResolution

	verifyErr := s.coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		&rotReq,
		func() ([]byte, error) {
			stmt := rotReq.GetStatement()
			if stmt == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, "rotation statement is required")
			}
			row, lookupErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, stmt.GetOldKeyId())
			switch {
			case lookupErr == nil:
				if row.SuiteID != stmt.GetSuiteId() {
					return nil, connect.NewError(connect.CodeUnauthenticated, "rotation statement suite mismatch")
				}
				derivedNew, stmtErr := peercrypto.VerifyKeyRotationStatement(s.registry, stmt, row.SuiteID, row.PublicKey)
				if stmtErr != nil {
					return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid key rotation statement: %v", stmtErr).WithCause(stmtErr)
				}
				if binding := rotReq.GetReSignedBinding(); binding != nil {
					if bindErr := peercrypto.VerifyOwnerE2EEBinding(s.registry, stmt.GetSuiteId(), stmt.GetNewPublicKey(), binding); bindErr != nil {
						return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid re-signed owner E2EE binding: %v", bindErr).WithCause(bindErr)
					}
				}

				switch {
				case subtle.ConstantTimeCompare([]byte(env.GetKeyId()), []byte(derivedNew)) == 1:
					if row.SuiteID != env.GetSuiteId() {
						return nil, connect.NewError(connect.CodeUnauthenticated, "envelope suite mismatch")
					}
					resolved = rotateKeyResolution{
						peerID:       row.PeerID,
						peerPublicID: row.PeerPublicID,
						oldKeyRow:    row,
						newKeyID:     derivedNew,
						stmt:         stmt,
						blocked:      row.IsBlocked != 0,
						limiterKey:   row.KeyID,
					}
					return stmt.GetNewPublicKey(), nil
				case subtle.ConstantTimeCompare([]byte(env.GetKeyId()), []byte(row.KeyID)) == 1:
					if row.SuiteID != env.GetSuiteId() {
						return nil, connect.NewError(connect.CodeUnauthenticated, "envelope suite mismatch")
					}
					if !peertransport.IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: row.ValidUntil}, s.now().UnixMilli()) {
						return nil, connect.NewError(connect.CodeUnauthenticated, "sender key has expired after rotation")
					}
					resolved = rotateKeyResolution{
						peerID:       row.PeerID,
						peerPublicID: row.PeerPublicID,
						oldKeyRow:    row,
						newKeyID:     derivedNew,
						stmt:         stmt,
						blocked:      row.IsBlocked != 0,
						limiterKey:   row.KeyID,
					}
					return row.PublicKey, nil
				default:
					// Rapid double-rotation (e.g. K1 -> K2 task signed by newer K3):
					// resolve env.KeyId via peer_keys or active-key-anchored GetServerKey catch-up
					// using only the pinned peer's stored base_url (never unauthenticated sender_base_url).
					peerURL, decErr := s.store.DecryptPeerBaseURL(row.BaseUrlBlindIndex, row.BaseUrlCiphertext, row.BaseUrlNonce)
					if decErr != nil {
						return nil, connect.Errorf(connect.CodeInternal, "decrypt peer base_url: %v", decErr).WithCause(decErr)
					}
					vp, blocked, catchErr := s.peerAuth.ResolvePeerKeyForRotation(ctx, row.PeerID, peerURL, env.GetKeyId(), env.GetSuiteId())
					if catchErr != nil {
						if cErr, ok := errors.AsType[*connect.Error](catchErr); ok {
							switch cErr.Code() {
							case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeCanceled, connect.CodeResourceExhausted, connect.CodeInternal:
								return nil, catchErr
							case connect.CodeUnknown, connect.CodeInvalidArgument, connect.CodeNotFound, connect.CodeAlreadyExists,
								connect.CodePermissionDenied, connect.CodeFailedPrecondition, connect.CodeAborted,
								connect.CodeOutOfRange, connect.CodeUnimplemented, connect.CodeDataLoss, connect.CodeUnauthenticated:
								// Permanent rejection: map to PermissionDenied below.
							}
						}
						return nil, connect.NewError(connect.CodePermissionDenied, "envelope key_id does not match rotation statement").WithCause(catchErr)
					}
					resolved = rotateKeyResolution{
						peerID:       row.PeerID,
						peerPublicID: row.PeerPublicID,
						peerBaseURL:  vp.BaseURL,
						oldKeyRow:    row,
						newKeyID:     derivedNew,
						stmt:         stmt,
						blocked:      blocked || row.IsBlocked != 0,
						limiterKey:   row.KeyID,
					}
					return vp.PublicKey, nil
				}

			case errors.Is(lookupErr, sql.ErrNoRows):
				// Out-of-order rapid double-rotation (e.g. K2 -> K3 arrives before K1 -> K2):
				// look up the peer by sender_base_url and catch up the chain from its active key.
				if env.GetSenderBaseUrl() == "" {
					return nil, connect.NewError(connect.CodeUnauthenticated, "unknown old sender key")
				}
				normURL, normErr := peerclient.NormalizeBaseURL(env.GetSenderBaseUrl())
				if normErr != nil {
					return nil, connect.NewError(connect.CodeUnauthenticated, "unknown old sender key")
				}
				peerRow, pErr := s.store.Reader().GetPeerByBaseURLBlindIndex(ctx, s.store.PeerBaseURLBlindIndex(normURL))
				if pErr != nil {
					if errors.Is(pErr, sql.ErrNoRows) {
						return nil, connect.NewError(connect.CodeUnauthenticated, "unknown old sender key")
					}
					return nil, connect.Errorf(connect.CodeInternal, "lookup peer for rotation catch-up: %v", pErr).WithCause(pErr)
				}
				if cacheErr := s.peerAuth.CheckPreDialCache(normURL, env.GetKeyId()); cacheErr != nil {
					return nil, cacheErr
				}
				vp, blocked, catchErr := s.peerAuth.ResolvePeerKeyForRotation(ctx, peerRow.ID, normURL, env.GetKeyId(), env.GetSuiteId())
				if catchErr != nil {
					return nil, catchErr
				}
				// Verify stmt against the now-pinned old_key_id belonging to the same peer.
				caughtOld, oldLookupErr := s.store.Reader().GetPeerWithKeyByKeyID(ctx, stmt.GetOldKeyId())
				if oldLookupErr != nil || caughtOld.PeerID != peerRow.ID {
					return nil, connect.NewError(connect.CodeUnauthenticated, "unknown old sender key")
				}
				derivedNew, stmtErr := peercrypto.VerifyKeyRotationStatement(s.registry, stmt, caughtOld.SuiteID, caughtOld.PublicKey)
				if stmtErr != nil {
					return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid key rotation statement: %v", stmtErr).WithCause(stmtErr)
				}
				if binding := rotReq.GetReSignedBinding(); binding != nil {
					if bindErr := peercrypto.VerifyOwnerE2EEBinding(s.registry, stmt.GetSuiteId(), stmt.GetNewPublicKey(), binding); bindErr != nil {
						return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid re-signed owner E2EE binding: %v", bindErr).WithCause(bindErr)
					}
				}
				resolved = rotateKeyResolution{
					peerID:       peerRow.ID,
					peerPublicID: peerRow.PublicID,
					peerBaseURL:  vp.BaseURL,
					oldKeyRow:    caughtOld,
					newKeyID:     derivedNew,
					stmt:         stmt,
					blocked:      blocked || peerRow.IsBlocked != 0,
					limiterKey:   caughtOld.KeyID,
				}
				return vp.PublicKey, nil

			default:
				return nil, connect.Errorf(connect.CodeInternal, "lookup pinned peer key: %v", lookupErr).WithCause(lookupErr)
			}
		},
	)
	if verifyErr != nil {
		s.logger.Warn("rotate_key_fanout_result",
			"direction", "inbound",
			"outcome", "rejected",
			"error", peerclient.LocalErrorMessage(verifyErr),
		)
		if _, ok := errors.AsType[*connect.Error](verifyErr); ok {
			return nil, verifyErr
		}
		if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
			return nil, connect.NewError(connect.CodeInvalidArgument, "malformed rotate_key request")
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid rotate_key signature")
	}

	// Block and rate-limit checks run strictly AFTER signature verification so
	// unauthenticated forged requests cannot exhaust a peer's bucket.
	if resolved.blocked {
		return nil, connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(resolved.limiterKey, s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, "too many requests from this peer; wait a minute and try again")
	}

	// Decrypt peer base URL strictly outside BEGIN IMMEDIATE.
	peerBaseURL := resolved.peerBaseURL
	if peerBaseURL == "" {
		var decErr error
		peerBaseURL, decErr = s.store.DecryptPeerBaseURL(resolved.oldKeyRow.BaseUrlBlindIndex, resolved.oldKeyRow.BaseUrlCiphertext, resolved.oldKeyRow.BaseUrlNonce)
		if decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt peer base_url: %v", decErr).WithCause(decErr)
		}
	}

	nowMs := s.now().UnixMilli()
	hops := []peercrypto.VerifiedRotation{
		{
			SuiteID:         resolved.stmt.GetSuiteId(),
			OldKeyID:        resolved.oldKeyRow.KeyID,
			NewKeyID:        resolved.newKeyID,
			NewPublicKey:    resolved.stmt.GetNewPublicKey(),
			RotatedAtUnixMs: resolved.stmt.GetRotatedAtUnixMs(),
		},
	}

	var applyRes peertransport.ApplyVerifiedRotationResult
	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var err error
		applyRes, err = peertransport.ApplyVerifiedRotationTx(ctx, s.store, q, resolved.peerID, resolved.peerPublicID, hops, nowMs)
		return err
	})
	if txErr != nil {
		if errors.Is(txErr, peertransport.ErrRotationPeerConflict) {
			return nil, connect.NewError(connect.CodePermissionDenied, "new key is already pinned to a different peer")
		}
		if errors.Is(txErr, peertransport.ErrRotationOldKeyRetired) {
			return nil, connect.NewError(connect.CodePermissionDenied, "old key is retired or expired and cannot authorize a new rotation")
		}
		return nil, connect.Errorf(connect.CodeInternal, "apply key rotation: %v", txErr).WithCause(txErr)
	}
	if applyRes.BrokerEventID > 0 {
		s.store.Broker().Notify(applyRes.BrokerEventID)
	}

	s.logger.Info("rotate_key_fanout_result",
		"direction", "inbound",
		"outcome", "accepted",
		"peer_id", resolved.peerPublicID,
		"old_key_id", resolved.oldKeyRow.KeyID,
		"new_key_id", resolved.newKeyID,
		"newly_pinned", applyRes.NewlyPinned,
	)

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceRotateKeyProcedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash rotate_key request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		peerBaseURL,
		reqHash,
		&wicketv1.RotateKeyResponse{AcceptedAtUnixMs: nowMs},
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign rotate_key response: %v", err).WithCause(err)
	}
	return signedResp, nil
}

func (s *Service) deliverRotateKeyTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var rotReq wicketv1.RotateKeyRequest
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(dc.Payload, &rotReq); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal RotateKeyRequest: %w", err))
	}
	if rotReq.GetStatement() == nil {
		return controloutbox.Permanent(errors.New("RotateKeyRequest missing statement"))
	}

	var rotResp wicketv1.RotateKeyResponse
	err := s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceRotateKeyProcedure,
		&rotReq,
		&rotResp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.RotateKey(ctx, env)
		},
	)
	if err != nil {
		s.logger.Warn("rotate_key_fanout_result",
			"direction", "outbound",
			"outcome", "failed",
			"peer_id", dc.Peer.PublicID,
			"new_key_id", dc.Row.DedupeKey,
			"error", peerclient.LocalErrorMessage(err),
		)
		return err
	}
	s.logger.Info("rotate_key_fanout_result",
		"direction", "outbound",
		"outcome", "accepted",
		"peer_id", dc.Peer.PublicID,
		"new_key_id", dc.Row.DedupeKey,
	)
	return nil
}

func (s *Service) controlOutboxMaxRetryWindow() time.Duration {
	if s.controlOutbox != nil {
		return s.controlOutbox.MaxRetryWindow()
	}
	return controloutbox.DefaultMaxRetryWindow
}
