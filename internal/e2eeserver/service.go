// Package e2eeserver implements server-side E2EE ClientService and PeerService
// RPC handlers backed by SQLite, leaving internal/e2ee pure cryptography.
package e2eeserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/e2ee"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	x25519PubSize                  = 32
	mlkem768PubSize                = 1184
	ed25519PubSize                 = 32
	ed25519SigSize                 = 64
	aeadNonceSize                  = peercrypto.AEADNonceSize
	aeadTagSize                    = peercrypto.AEADTagSize
	maxOneTimePreKeyBatch          = 200
	maxTotalOneTimePreKeys         = int64(1000)
	pendingSKDistPageSize          = 64
	defaultLowPreKeyThreshold      = 10
	defaultLowPreKeyLogInterval    = 5 * time.Minute
	defaultOPKFetchCooldown        = 24 * time.Hour
	defaultSKDistReplayWindow      = store.DefaultAckedSKDistRetention - maxSKDistFutureSkew
	maxSKDistFutureSkew            = 5 * time.Minute
	maxOPKCooldownEntries          = 4096
	prfWrappedMasterKeySize        = aeadNonceSize + e2ee.MasterKeySize + aeadTagSize
	prfSaltSize                    = e2ee.MasterKeySize
	maxPRFCredentialIDSize         = 1024
	maxSessionIDLen                = 128
	maxDistributionIDLen           = 128
	maxPendingSKDistPerSenderGroup = int64(64)
	maxRatchetCiphertextBytes      = 128 * 1024
	maxVaultCiphertextBytes        = peercrypto.MaxVaultCiphertextBytes
	maxEncryptedNicknameBytes      = 1024

	preKeyTypeSigned  = "signed"
	preKeyTypeOneTime = "onetime"
)

// Config configures the E2EE server Service.
type Config struct {
	Store              *store.Store
	Registry           *peercrypto.Registry
	Coder              *peercrypto.EnvelopeCoder
	PeerClient         *peerclient.Client
	PeerAuth           *peertransport.Authenticator
	ControlOutbox      *controloutbox.Worker
	IsOwnAudience      peertransport.AudienceMatcher
	RequireStepUp      func(ctx context.Context) error
	LowPreKeyThreshold int
	Now                func() time.Time
	Logger             *slog.Logger
}

type stepUpVerification uint8

const (
	stepUpNotRequired stepUpVerification = iota
	stepUpVerified
)

type opkQuotaPhase uint8

const (
	opkQuotaClaimed opkQuotaPhase = iota
	opkQuotaCooldown
)

type opkQuotaEntry struct {
	phase opkQuotaPhase
	at    time.Time
}

// Service implements E2EE key-vault, pre-key bundle, CAS ratchet-state,
// message vault, sender-key distribution, and encrypted contact-name RPCs.
type Service struct {
	store              *store.Store
	registry           *peercrypto.Registry
	coder              *peercrypto.EnvelopeCoder
	peerClient         *peerclient.Client
	peerAuth           *peertransport.Authenticator
	controlOutbox      *controloutbox.Worker
	isOwnAudience      peertransport.AudienceMatcher
	requireStepUp      func(ctx context.Context) error
	lowPreKeyThreshold int
	skDistReplayWindow time.Duration
	now                func() time.Time
	logger             *slog.Logger

	opkMu            sync.Mutex
	opkQuota         map[int64]opkQuotaEntry
	lastLowPreKeyLog time.Time

	pairingMu       sync.Mutex
	pairingSessions map[string]*pairingSession
}

// NewService constructs an E2EE server Service and registers the outbound
// deliver_sender_key_distribution handler when cfg.ControlOutbox is set.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("store is required")
	}
	if cfg.PeerAuth == nil {
		return nil, errors.New("peer authenticator is required")
	}
	if cfg.IsOwnAudience == nil {
		return nil, errors.New("IsOwnAudience is required")
	}
	reg := cfg.Registry
	if reg == nil {
		reg = peercrypto.DefaultRegistry()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(reg),
			peercrypto.WithClock(nowFn),
		)
	}
	pc := cfg.PeerClient
	if pc == nil {
		pc = peerclient.New(peerclient.Config{})
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	threshold := cfg.LowPreKeyThreshold
	if threshold <= 0 {
		threshold = defaultLowPreKeyThreshold
	}

	s := &Service{
		store:              cfg.Store,
		registry:           reg,
		coder:              coder,
		peerClient:         pc,
		peerAuth:           cfg.PeerAuth,
		controlOutbox:      cfg.ControlOutbox,
		isOwnAudience:      cfg.IsOwnAudience,
		requireStepUp:      cfg.RequireStepUp,
		lowPreKeyThreshold: threshold,
		skDistReplayWindow: defaultSKDistReplayWindow,
		now:                nowFn,
		logger:             logger,
		opkQuota:           make(map[int64]opkQuotaEntry),
		pairingSessions:    make(map[string]*pairingSession),
	}
	if s.controlOutbox != nil {
		s.controlOutbox.Register(controloutbox.RPCTypeDeliverSenderKeyDistribution, controloutbox.Handler{
			RequiresPeerKey:    true,
			Deliver:            s.deliverSenderKeyDistributionTask,
			OnPermanentFailure: s.logSKDistPermanentFailure,
		})
	}
	return s, nil
}

// GetOwnerE2EEBindingFunc returns a hook that loads the current signed
// OwnerE2EEBinding from owner_key_vault for GetServerKey responses.
func GetOwnerE2EEBindingFunc(st *store.Store) func(ctx context.Context) (*wicketv1.OwnerE2EEBinding, error) {
	return func(ctx context.Context) (*wicketv1.OwnerE2EEBinding, error) {
		row, err := st.Reader().GetOwnerKeyVault(ctx)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, fmt.Errorf("load owner key vault: %w", err)
		}
		var binding wicketv1.OwnerE2EEBinding
		if err = proto.Unmarshal(row.IdentityBindingProto, &binding); err != nil {
			return nil, fmt.Errorf("unmarshal owner E2EE binding: %w", err)
		}
		return &binding, nil
	}
}

// ResignOwnerE2EEBindingFunc returns a hook that re-signs the provided
// OwnerE2EEBinding proto under a newly rotated server signing key.
func ResignOwnerE2EEBindingFunc(
	reg *peercrypto.Registry,
) func(ctx context.Context, suiteID, keyID string, privKey []byte, existingBindingProto []byte) (*wicketv1.OwnerE2EEBinding, error) {
	return func(_ context.Context, suiteID, keyID string, privKey []byte, existingBindingProto []byte) (*wicketv1.OwnerE2EEBinding, error) {
		if len(existingBindingProto) == 0 {
			return nil, nil
		}
		var existing wicketv1.OwnerE2EEBinding
		if err := proto.Unmarshal(existingBindingProto, &existing); err != nil {
			return nil, fmt.Errorf("unmarshal owner E2EE binding: %w", err)
		}
		signed, err := peercrypto.SignOwnerE2EEBinding(reg, suiteID, keyID, privKey, &wicketv1.OwnerE2EEBinding{
			IdentityX25519Pub:   existing.GetIdentityX25519Pub(),
			IdentityMlkem768Pub: existing.GetIdentityMlkem768Pub(),
			IdentityEd25519Pub:  existing.GetIdentityEd25519Pub(),
		})
		if err != nil {
			return nil, err
		}
		return signed, nil
	}
}

// PutKeyVault validates the owner E2EE identity public keys, signs
// OwnerE2EEBinding with the active server signing key outside BEGIN IMMEDIATE,
// and upserts owner_key_vault.
func (s *Service) PutKeyVault(
	ctx context.Context,
	req *wicketv1.PutKeyVaultRequest,
) (*wicketv1.PutKeyVaultResponse, error) {
	if len(req.GetIdentityX25519Pub()) != x25519PubSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "identity_x25519_pub must be %d bytes", x25519PubSize)
	}
	if len(req.GetIdentityMlkem768Pub()) != mlkem768PubSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "identity_mlkem768_pub must be %d bytes", mlkem768PubSize)
	}
	if len(req.GetIdentityEd25519Pub()) != ed25519PubSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "identity_ed25519_pub must be %d bytes", ed25519PubSize)
	}
	prfWrapped := nilIfEmpty(req.GetPrfWrappedMasterKey())
	prfSalt := nilIfEmpty(req.GetPrfSalt())
	prfCredID := nilIfEmpty(req.GetPrfCredentialId())
	if err := validatePRFVaultFields(prfWrapped, prfSalt, prfCredID); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}

	stepUpState := stepUpNotRequired
	if existingPre, preErr := s.store.Reader().GetOwnerKeyVault(ctx); preErr == nil {
		if prfFieldsChanged(existingPre, prfWrapped, prfSalt, prfCredID) {
			if stepErr := s.checkStepUp(ctx); stepErr != nil {
				return nil, stepErr
			}
			stepUpState = stepUpVerified
		}
	} else if !errors.Is(preErr, sql.ErrNoRows) {
		return nil, connect.Errorf(connect.CodeInternal, "load existing owner key vault: %v", preErr).WithCause(preErr)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	binding, err := peercrypto.SignOwnerE2EEBinding(s.registry, localKey.SuiteID, localKey.KeyID, localKey.PrivateKey, &wicketv1.OwnerE2EEBinding{
		IdentityX25519Pub:   req.GetIdentityX25519Pub(),
		IdentityMlkem768Pub: req.GetIdentityMlkem768Pub(),
		IdentityEd25519Pub:  req.GetIdentityEd25519Pub(),
	})
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign owner E2EE binding: %v", err).WithCause(err)
	}
	bindingProto, err := proto.Marshal(binding)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal owner E2EE binding: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	var saved sqlcgen.OwnerKeyVault
	finalBinding := binding
	if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		cur, curErr := q.GetActiveServerKey(ctx)
		if curErr != nil {
			if errors.Is(curErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
			}
			return fmt.Errorf("reload active server key: %w", curErr)
		}
		if cur.ID != localKey.ID {
			return connect.NewError(connect.CodeAborted, "server signing key rotated concurrently; retry")
		}
		existing, getErr := q.GetOwnerKeyVault(ctx)
		switch {
		case errors.Is(getErr, sql.ErrNoRows):
			// Clear any orphaned prekeys before initializing a new vault.
			if delErr := q.DeleteAllOwnerPreKeys(ctx); delErr != nil {
				return fmt.Errorf("clear stale owner prekeys: %w", delErr)
			}
			inserted, insErr := q.InsertOwnerKeyVaultIfAbsent(ctx, sqlcgen.InsertOwnerKeyVaultIfAbsentParams{
				IdentityBindingProto: bindingProto,
				PrfWrappedMasterKey:  prfWrapped,
				PrfSalt:              prfSalt,
				PrfCredentialID:      prfCredID,
				UpdatedAt:            nowMs,
			})
			if insErr != nil {
				return insErr
			}
			if inserted == 0 {
				return connect.NewError(connect.CodeFailedPrecondition, "owner key vault already exists")
			}
			saved.UpdatedAt = nowMs
			return nil
		case getErr != nil:
			return fmt.Errorf("load existing owner key vault: %w", getErr)
		default:
			var existingBinding wicketv1.OwnerE2EEBinding
			if uErr := proto.Unmarshal(existing.IdentityBindingProto, &existingBinding); uErr != nil {
				return fmt.Errorf("unmarshal existing owner E2EE binding: %w", uErr)
			}
			if !sameOwnerIdentity(&existingBinding, binding) {
				s.logWarn("owner_key_vault_identity_mismatch_rejected")
				return connect.NewError(connect.CodeFailedPrecondition, "owner key vault already exists with different identity keys")
			}
			if prfFieldsChanged(existing, prfWrapped, prfSalt, prfCredID) && stepUpState != stepUpVerified {
				if stepErr := s.checkStepUp(ctx); stepErr != nil {
					return stepErr
				}
			}
			updBindingProto := existing.IdentityBindingProto
			finalBinding = &existingBinding
			if existingBinding.GetSigningKeyId() != localKey.KeyID {
				updBindingProto = bindingProto
				finalBinding = binding
			}
			var updErr error
			saved, updErr = q.UpdateOwnerKeyVaultPRF(ctx, sqlcgen.UpdateOwnerKeyVaultPRFParams{
				IdentityBindingProto:         updBindingProto,
				PrfWrappedMasterKey:          prfWrapped,
				PrfSalt:                      prfSalt,
				PrfCredentialID:              prfCredID,
				UpdatedAt:                    nowMs,
				ExpectedIdentityBindingProto: existing.IdentityBindingProto,
			})
			if errors.Is(updErr, sql.ErrNoRows) {
				s.logWarn("owner_key_vault_cas_conflict")
				return connect.NewError(connect.CodeAborted, "owner key vault changed concurrently; retry")
			}
			return updErr
		}
	}); txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "save owner key vault: %v", txErr).WithCause(txErr)
	}

	return &wicketv1.PutKeyVaultResponse{
		IdentityBinding: finalBinding,
		UpdatedAtUnixMs: saved.UpdatedAt,
	}, nil
}

// GetKeyVault returns the owner's stored E2EE binding and optional PRF-wrapped
// Master Key metadata.
func (s *Service) GetKeyVault(
	ctx context.Context,
	_ *wicketv1.GetKeyVaultRequest,
) (*wicketv1.GetKeyVaultResponse, error) {
	row, err := s.store.Reader().GetOwnerKeyVault(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &wicketv1.GetKeyVaultResponse{Exists: false}, nil
		}
		return nil, connect.Errorf(connect.CodeInternal, "load owner key vault: %v", err).WithCause(err)
	}
	var binding wicketv1.OwnerE2EEBinding
	if err = proto.Unmarshal(row.IdentityBindingProto, &binding); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "unmarshal owner E2EE binding: %v", err).WithCause(err)
	}
	return &wicketv1.GetKeyVaultResponse{
		Exists:              true,
		IdentityBinding:     &binding,
		PrfWrappedMasterKey: row.PrfWrappedMasterKey,
		PrfSalt:             row.PrfSalt,
		PrfCredentialId:     row.PrfCredentialID,
		UpdatedAtUnixMs:     row.UpdatedAt,
	}, nil
}

// UploadPreKeyBundle validates signed_prekey_sig against the owner's registered
// Ed25519 identity key outside BEGIN IMMEDIATE, replaces the active signed
// prekey, and appends a bounded batch of one-time prekeys.
func (s *Service) UploadPreKeyBundle(
	ctx context.Context,
	req *wicketv1.UploadPreKeyBundleRequest,
) (*wicketv1.UploadPreKeyBundleResponse, error) {
	spkX25519 := req.GetSignedPrekeyX25519Pub()
	spkMLKEM := req.GetSignedPrekeyMlkem768Pub()
	spkSig := req.GetSignedPrekeySig()
	if len(spkX25519) != x25519PubSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "signed_prekey_x25519_pub must be %d bytes", x25519PubSize)
	}
	if len(spkMLKEM) != mlkem768PubSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "signed_prekey_mlkem768_pub must be %d bytes", mlkem768PubSize)
	}
	if len(spkSig) != ed25519SigSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "signed_prekey_sig must be %d bytes", ed25519SigSize)
	}
	opks := req.GetOnetimePrekeys()
	if len(opks) > maxOneTimePreKeyBatch {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "onetime_prekeys batch exceeds limit of %d", maxOneTimePreKeyBatch)
	}

	vaultRow, err := s.store.Reader().GetOwnerKeyVault(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, "owner key vault must be initialized before uploading prekeys")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load owner key vault: %v", err).WithCause(err)
	}
	var binding wicketv1.OwnerE2EEBinding
	if err = proto.Unmarshal(vaultRow.IdentityBindingProto, &binding); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "unmarshal owner E2EE binding: %v", err).WithCause(err)
	}
	if err = e2ee.VerifyPreKeyTranscript(binding.GetIdentityEd25519Pub(), spkX25519, spkMLKEM, spkSig); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid signed_prekey_sig").WithCause(err)
	}

	signedBlob, err := proto.Marshal(&wicketv1.PreKeyBundle{
		SignedPrekeyX25519Pub:   spkX25519,
		SignedPrekeyMlkem768Pub: spkMLKEM,
		SignedPrekeySig:         spkSig,
	})
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal signed prekey: %v", err).WithCause(err)
	}

	type preparedOPK struct {
		id     int64
		blob   []byte
		opkSig []byte
	}
	prepared := make([]preparedOPK, 0, len(opks))
	for _, opk := range opks {
		if opk == nil || opk.GetPrekeyId() == 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, "onetime prekey must have a non-zero prekey_id")
		}
		if len(opk.GetX25519Pub()) != x25519PubSize || len(opk.GetMlkem768Pub()) != mlkem768PubSize {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "onetime prekey %d has invalid public key lengths", opk.GetPrekeyId())
		}
		opkSig := opk.GetOpkSig()
		if len(opkSig) != ed25519SigSize {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "onetime prekey %d opk_sig must be %d bytes", opk.GetPrekeyId(), ed25519SigSize)
		}
		if vErr := e2ee.VerifyOneTimePreKey(binding.GetIdentityEd25519Pub(), opk.GetPrekeyId(), opk.GetX25519Pub(), opk.GetMlkem768Pub(), opkSig); vErr != nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "invalid onetime prekey %d opk_sig", opk.GetPrekeyId()).WithCause(vErr)
		}
		// Store opk_sig exclusively in the opk_sig column (single source of truth).
		blob, mErr := proto.Marshal(&wicketv1.OneTimePreKey{
			PrekeyId:    opk.GetPrekeyId(),
			X25519Pub:   opk.GetX25519Pub(),
			Mlkem768Pub: opk.GetMlkem768Pub(),
		})
		if mErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "marshal onetime prekey: %v", mErr).WithCause(mErr)
		}
		prepared = append(prepared, preparedOPK{
			id:     int64(opk.GetPrekeyId()),
			blob:   blob,
			opkSig: opkSig,
		})
	}

	nowMs := s.now().UnixMilli()
	var available int64
	if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if delErr := q.DeleteSignedPreKeys(ctx); delErr != nil {
			return delErr
		}
		if _, insErr := q.InsertOwnerPreKey(ctx, sqlcgen.InsertOwnerPreKeyParams{
			KeyType:      preKeyTypeSigned,
			PrekeyID:     0,
			PublicBundle: signedBlob,
			OpkSig:       []byte{},
			CreatedAt:    nowMs,
		}); insErr != nil {
			return insErr
		}
		for _, opk := range prepared {
			if _, insErr := q.InsertOwnerOneTimePreKey(ctx, sqlcgen.InsertOwnerOneTimePreKeyParams{
				PrekeyID:     opk.id,
				PublicBundle: opk.blob,
				OpkSig:       opk.opkSig,
				CreatedAt:    nowMs,
			}); insErr != nil {
				return insErr
			}
		}
		var countErr error
		available, countErr = q.CountAvailableOneTimePreKeys(ctx)
		if countErr != nil {
			return countErr
		}
		if len(prepared) > 0 && available > maxTotalOneTimePreKeys {
			return connect.Errorf(
				connect.CodeResourceExhausted,
				"total unconsumed one-time prekeys would exceed cap of %d",
				maxTotalOneTimePreKeys,
			)
		}
		return nil
	}); txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "store prekey bundle: %v", txErr).WithCause(txErr)
	}

	return &wicketv1.UploadPreKeyBundleResponse{
		AvailableOnetimePrekeys: int32(min(available, int64(1<<31-1))), //nolint:gosec // clamped to int32 max
	}, nil
}

// FetchPreKeyBundle implements PeerService.FetchPreKeyBundle. It authenticates
// the requesting peer, returns the owner's binding + signed prekey, and
// atomically consumes one unconsumed one-time prekey if available.
func (s *Service) FetchPreKeyBundle(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	var req wicketv1.FetchPreKeyBundleRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		peertransport.VerifyOptions{AllowPendingPromotion: true},
		&req,
	)
	if err != nil {
		return nil, err
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	now := s.now()
	nowMs := now.UnixMilli()
	allowOPK := s.tryClaimOPKQuota(sender.PeerID, now)
	quotaCommitted := false
	if allowOPK {
		defer func() {
			if !quotaCommitted {
				s.releaseOPKQuota(sender.PeerID, now)
			}
		}()
	}
	var vaultRow sqlcgen.OwnerKeyVault
	var signedRow sqlcgen.OwnerPrekey
	var opkRow sqlcgen.OwnerPrekey
	var hasOPK bool
	var remaining int64

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}
		var loadErr error
		vaultRow, loadErr = q.GetOwnerKeyVault(ctx)
		if loadErr != nil {
			if errors.Is(loadErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, "peer E2EE identity is not initialized")
			}
			return fmt.Errorf("load owner key vault: %w", loadErr)
		}
		signedRow, loadErr = q.GetActiveSignedPreKey(ctx)
		if loadErr != nil {
			if errors.Is(loadErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, "peer prekey bundle is not initialized")
			}
			return fmt.Errorf("load signed prekey: %w", loadErr)
		}
		if allowOPK {
			var popErr error
			opkRow, popErr = q.PopOneTimePreKey(ctx, sql.NullInt64{Int64: nowMs, Valid: true})
			if popErr == nil {
				hasOPK = true
			} else if !errors.Is(popErr, sql.ErrNoRows) {
				return fmt.Errorf("consume onetime prekey: %w", popErr)
			}
		}
		remaining, loadErr = q.CountAvailableOneTimePreKeys(ctx)
		return loadErr
	})
	if txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "fetch prekey bundle: %v", txErr).WithCause(txErr)
	}
	if allowOPK && hasOPK {
		s.commitOPKQuota(sender.PeerID, now)
		quotaCommitted = true
	}

	if remaining < int64(s.lowPreKeyThreshold) && s.shouldLogLowPreKey(now) {
		s.logger.Warn("prekey_pool_low",
			"available_onetime_prekeys", remaining,
			"threshold", s.lowPreKeyThreshold,
		)
	}

	var binding wicketv1.OwnerE2EEBinding
	if err = proto.Unmarshal(vaultRow.IdentityBindingProto, &binding); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "unmarshal owner E2EE binding: %v", err).WithCause(err)
	}
	var signedBundle wicketv1.PreKeyBundle
	if err = proto.Unmarshal(signedRow.PublicBundle, &signedBundle); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "unmarshal signed prekey: %v", err).WithCause(err)
	}

	bundle := &wicketv1.PreKeyBundle{
		IdentityBinding:         &binding,
		SignedPrekeyX25519Pub:   signedBundle.GetSignedPrekeyX25519Pub(),
		SignedPrekeyMlkem768Pub: signedBundle.GetSignedPrekeyMlkem768Pub(),
		SignedPrekeySig:         signedBundle.GetSignedPrekeySig(),
	}
	if hasOPK {
		var opk wicketv1.OneTimePreKey
		if err = proto.Unmarshal(opkRow.PublicBundle, &opk); err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "unmarshal onetime prekey: %v", err).WithCause(err)
		}
		bundle.OnetimePrekeyId = opk.GetPrekeyId()
		bundle.OnetimePrekeyX25519Pub = opk.GetX25519Pub()
		bundle.OnetimePrekeyMlkem768Pub = opk.GetMlkem768Pub()
		bundle.OnetimePrekeySig = opkRow.OpkSig
	}

	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceFetchPreKeyBundleProcedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash FetchPreKeyBundle request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		sender.BaseURL,
		reqHash,
		&wicketv1.FetchPreKeyBundleResponse{Bundle: bundle},
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign FetchPreKeyBundle response: %v", err).WithCause(err)
	}
	return signedResp, nil
}

// FetchPeerPreKeyBundle implements ClientService.FetchPeerPreKeyBundle by
// dialing the peer's PeerService.FetchPreKeyBundle using SignedPeerCallWithResolver.
func (s *Service) FetchPeerPreKeyBundle(
	ctx context.Context,
	req *wicketv1.FetchPeerPreKeyBundleRequest,
) (*wicketv1.FetchPeerPreKeyBundleResponse, error) {
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "peer_id is required")
	}

	peerRow, err := s.store.Reader().GetPeerByPublicID(ctx, peerPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "peer not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load peer: %v", err).WithCause(err)
	}
	peerKey, err := peertransport.ResolveActivePeerKey(ctx, s.store.Reader(), peerRow.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, "peer has no pinned signing key")
		}
		return nil, connect.Errorf(connect.CodeInternal, "resolve peer key: %v", err).WithCause(err)
	}
	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	peerBaseURL, err := s.store.DecryptPeerBaseURL(peerRow.BaseUrlBlindIndex, peerRow.BaseUrlCiphertext, peerRow.BaseUrlNonce)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt peer base_url: %v", err).WithCause(err)
	}

	var resp wicketv1.FetchPreKeyBundleResponse
	callErr := peertransport.SignedPeerCallWithResolver(
		ctx,
		s.peerClient,
		s.coder,
		s.isOwnAudience,
		peerBaseURL,
		peerKey,
		localKey,
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		&wicketv1.FetchPreKeyBundleRequest{},
		&resp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.FetchPreKeyBundle(ctx, env)
		},
		s.peerAuth.ResolveResponseKey,
	)
	if callErr != nil {
		s.logger.Warn("fetch_peer_prekey_bundle_failed",
			"peer_id", peerPublicID,
			"error", peerclient.LocalErrorMessage(callErr),
		)
		if cErr, ok := errors.AsType[*connect.Error](callErr); ok {
			return nil, cErr
		}
		return nil, connect.NewError(connect.CodeUnavailable, peerclient.LocalErrorMessage(callErr)).WithCause(callErr)
	}
	bundle := resp.GetBundle()
	if bundle == nil {
		return nil, connect.NewError(connect.CodeInternal, "peer returned empty prekey bundle")
	}
	if err = s.verifyPeerOwnerE2EEBinding(ctx, peerRow.ID, bundle.GetIdentityBinding()); err != nil {
		return nil, err
	}
	return &wicketv1.FetchPeerPreKeyBundleResponse{
		Bundle: bundle,
	}, nil
}

func (s *Service) verifyPeerOwnerE2EEBinding(ctx context.Context, peerID int64, binding *wicketv1.OwnerE2EEBinding) error {
	if binding == nil {
		return connect.NewError(connect.CodeFailedPrecondition, "peer prekey bundle is missing identity_binding")
	}
	signingKeyID := binding.GetSigningKeyId()
	if signingKeyID == "" {
		return connect.NewError(connect.CodeUnauthenticated, "peer identity_binding is missing signing_key_id")
	}
	pinnedKeys, err := s.store.Reader().ListPeerKeysByPeerID(ctx, peerID)
	if err != nil {
		return connect.Errorf(connect.CodeInternal, "list peer keys: %v", err).WithCause(err)
	}
	var matched sqlcgen.PeerKey
	found := false
	for _, k := range pinnedKeys {
		if k.KeyID == signingKeyID {
			matched = k
			found = true
			break
		}
	}
	if !found {
		return connect.NewError(connect.CodeUnauthenticated, "peer identity_binding signing_key_id does not match a pinned peer key")
	}
	if !peertransport.IsPeerKeyValid(matched, s.now().UnixMilli()) {
		return connect.NewError(connect.CodeUnauthenticated, "peer identity_binding signing key has expired after rotation")
	}
	if err = peercrypto.VerifyOwnerE2EEBinding(s.registry, matched.SuiteID, matched.PublicKey, binding); err != nil {
		return connect.NewError(connect.CodeUnauthenticated, "invalid peer identity_binding signature").WithCause(err)
	}
	return nil
}

// GetRatchetState returns the encrypted Double Ratchet or Sender Key state for session_id.
func (s *Service) GetRatchetState(
	ctx context.Context,
	req *wicketv1.GetRatchetStateRequest,
) (*wicketv1.GetRatchetStateResponse, error) {
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" || len(sessionID) > maxSessionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "session_id must be 1..%d bytes", maxSessionIDLen)
	}
	row, err := s.store.Reader().GetRatchetState(ctx, sessionID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &wicketv1.GetRatchetStateResponse{Exists: false}, nil
		}
		return nil, connect.Errorf(connect.CodeInternal, "load ratchet state: %v", err).WithCause(err)
	}
	return &wicketv1.GetRatchetStateResponse{
		Exists:          true,
		Version:         row.Version,
		Ciphertext:      row.Ciphertext,
		Nonce:           row.Nonce,
		UpdatedAtUnixMs: row.UpdatedAt,
	}, nil
}

var (
	// ErrRatchetStateNotFound is returned when PutRatchetState targets a non-existent
	// session_id with expected_version > 0.
	ErrRatchetStateNotFound = errors.New("ratchet state not found")

	// ErrRatchetStateConflict is returned when PutRatchetState hits a CAS version
	// mismatch (duplicate create at expected_version == 0 or stale expected_version > 0).
	ErrRatchetStateConflict = errors.New("ratchet state version conflict")
)

// RatchetOwnerKind identifies the cascade-delete owner category for a ratchet_states row.
type RatchetOwnerKind uint8

const (
	RatchetOwnerUnlinked RatchetOwnerKind = iota
	RatchetOwnerPeer
	RatchetOwnerConversation
)

type ratchetOwner struct {
	kind RatchetOwnerKind
	id   int64
}

func (o ratchetOwner) sqlColumns() (convID, peerID sql.NullInt64) {
	switch o.kind {
	case RatchetOwnerPeer:
		return sql.NullInt64{}, sql.NullInt64{Int64: o.id, Valid: true}
	case RatchetOwnerConversation:
		return sql.NullInt64{Int64: o.id, Valid: true}, sql.NullInt64{}
	case RatchetOwnerUnlinked:
		return sql.NullInt64{}, sql.NullInt64{}
	default:
		return sql.NullInt64{}, sql.NullInt64{}
	}
}

// resolveRatchetStateOwner links non-pin ratchet_states rows to their owning
// conversation or peer so removing a contact or group cascades stale session
// state automatically. Peer identity pins ("peer-pin:*") and owner-level rows
// ("owner-prekeys") remain unlinked so TOFU pin continuity is preserved.
func resolveRatchetStateOwner(
	ctx context.Context,
	q *sqlcgen.Queries,
	sessionID string,
) (ratchetOwner, error) {
	if peerPublicID, ok := strings.CutPrefix(sessionID, "dm:"); ok && peerPublicID != "" {
		peerRow, err := q.GetPeerByPublicID(ctx, peerPublicID)
		if errors.Is(err, sql.ErrNoRows) {
			return ratchetOwner{kind: RatchetOwnerUnlinked}, nil
		}
		if err != nil {
			return ratchetOwner{}, fmt.Errorf("lookup peer for ratchet state: %w", err)
		}
		return ratchetOwner{kind: RatchetOwnerPeer, id: peerRow.ID}, nil
	}

	var groupPublicID string
	switch {
	case strings.HasPrefix(sessionID, "group-meta:"):
		groupPublicID = strings.TrimPrefix(sessionID, "group-meta:")
	case strings.HasPrefix(sessionID, "group-sk-self:"):
		groupPublicID = strings.TrimPrefix(sessionID, "group-sk-self:")
	case strings.HasPrefix(sessionID, "group-sk-peer:"):
		rest := strings.TrimPrefix(sessionID, "group-sk-peer:")
		groupPublicID, _, _ = strings.Cut(rest, ":")
	}
	if groupPublicID != "" {
		convRow, err := q.GetConversationByPublicID(ctx, groupPublicID)
		if errors.Is(err, sql.ErrNoRows) {
			return ratchetOwner{kind: RatchetOwnerUnlinked}, nil
		}
		if err != nil {
			return ratchetOwner{}, fmt.Errorf("lookup conversation for ratchet state: %w", err)
		}
		return ratchetOwner{kind: RatchetOwnerConversation, id: convRow.ID}, nil
	}

	return ratchetOwner{kind: RatchetOwnerUnlinked}, nil
}

// PutRatchetState atomically creates (expected_version == 0) or updates
// (expected_version > 0) encrypted ratchet state with optimistic CAS.
func (s *Service) PutRatchetState(
	ctx context.Context,
	req *wicketv1.PutRatchetStateRequest,
) (*wicketv1.PutRatchetStateResponse, error) {
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" || len(sessionID) > maxSessionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "session_id must be 1..%d bytes", maxSessionIDLen)
	}
	expected := req.GetExpectedVersion()
	if expected < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "expected_version must be non-negative")
	}
	if len(req.GetNonce()) != aeadNonceSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "nonce must be %d bytes", aeadNonceSize)
	}
	if len(req.GetCiphertext()) < aeadTagSize || len(req.GetCiphertext()) > maxRatchetCiphertextBytes {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "ciphertext must be %d..%d bytes", aeadTagSize, maxRatchetCiphertextBytes)
	}

	nowMs := s.now().UnixMilli()
	var newVersion int64
	var casErr error

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		owner, ownerErr := resolveRatchetStateOwner(ctx, q, sessionID)
		if ownerErr != nil {
			return ownerErr
		}
		convID, peerID := owner.sqlColumns()

		if expected == 0 {
			rows, insErr := q.InsertRatchetState(ctx, sqlcgen.InsertRatchetStateParams{
				SessionID:      sessionID,
				Ciphertext:     req.GetCiphertext(),
				Nonce:          req.GetNonce(),
				UpdatedAt:      nowMs,
				ConversationID: convID,
				PeerID:         peerID,
			})
			if insErr != nil {
				return insErr
			}
			if rows == 0 {
				casErr = ErrRatchetStateConflict
				return nil
			}
			newVersion = 1
			return nil
		}

		rows, updErr := q.UpdateRatchetStateCAS(ctx, sqlcgen.UpdateRatchetStateCASParams{
			Ciphertext:     req.GetCiphertext(),
			Nonce:          req.GetNonce(),
			UpdatedAt:      nowMs,
			ConversationID: convID,
			PeerID:         peerID,
			SessionID:      sessionID,
			Version:        expected,
		})
		if updErr != nil {
			return updErr
		}
		if rows == 0 {
			if _, lookupErr := q.GetRatchetState(ctx, sessionID); errors.Is(lookupErr, sql.ErrNoRows) {
				casErr = ErrRatchetStateNotFound
				return nil
			} else if lookupErr != nil {
				return lookupErr
			}
			casErr = ErrRatchetStateConflict
			return nil
		}
		newVersion = expected + 1
		return nil
	})
	if txErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "put ratchet state: %v", txErr).WithCause(txErr)
	}
	if errors.Is(casErr, ErrRatchetStateNotFound) {
		s.logger.Warn("ratchet_state_not_found_total",
			"session_id", sessionID,
			"expected_version", expected,
		)
		return nil, connect.NewError(connect.CodeNotFound, "ratchet state not found").WithCause(ErrRatchetStateNotFound)
	}
	if errors.Is(casErr, ErrRatchetStateConflict) {
		s.logger.Warn("ratchet_cas_conflict_total",
			"session_id", sessionID,
			"expected_version", expected,
		)
		return nil, connect.NewError(connect.CodeFailedPrecondition, "ratchet state version conflict; reload and retry").WithCause(ErrRatchetStateConflict)
	}

	return &wicketv1.PutRatchetStateResponse{
		Version: newVersion,
	}, nil
}

// SaveMessageVaultCiphertext stores the Owner Master Key encrypted History Vault
// ciphertext for an existing message on this server.
func (s *Service) SaveMessageVaultCiphertext(
	ctx context.Context,
	req *wicketv1.SaveMessageVaultCiphertextRequest,
) (*wicketv1.SaveMessageVaultCiphertextResponse, error) {
	convPublicID := strings.TrimSpace(req.GetConversationId())
	if convPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
	}
	msgID := strings.TrimSpace(req.GetMessageId())
	if msgID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "message_id is required")
	}
	if len(req.GetVaultNonce()) != aeadNonceSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "vault_nonce must be %d bytes", aeadNonceSize)
	}
	if len(req.GetVaultCiphertext()) < aeadTagSize || len(req.GetVaultCiphertext()) > maxVaultCiphertextBytes {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "vault_ciphertext must be %d..%d bytes", aeadTagSize, maxVaultCiphertextBytes)
	}

	nowMs := s.now().UnixMilli()
	var updated int64
	var alreadyVaulted bool
	if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, convErr := q.GetConversationByPublicID(ctx, convPublicID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "conversation not found")
			}
			return fmt.Errorf("lookup conversation: %w", convErr)
		}
		var updErr error
		updated, updErr = q.UpdateMessageVaultCiphertext(ctx, sqlcgen.UpdateMessageVaultCiphertextParams{
			VaultNonce:      req.GetVaultNonce(),
			VaultCiphertext: req.GetVaultCiphertext(),
			UpdatedAt:       nowMs,
			ConversationID:  conv.ID,
			PublicID:        msgID,
		})
		if updErr != nil {
			return updErr
		}
		if updated == 0 {
			existing, getErr := q.GetMessageByConversationAndPublicID(ctx, sqlcgen.GetMessageByConversationAndPublicIDParams{
				ConversationID: conv.ID,
				PublicID:       msgID,
			})
			if getErr != nil {
				if errors.Is(getErr, sql.ErrNoRows) {
					return connect.NewError(connect.CodeNotFound, "message not found")
				}
				return fmt.Errorf("lookup message for vault backfill: %w", getErr)
			}
			if existing.IsSystem != 0 {
				s.logWarn("message_vault_backfill_rejected",
					"reason", "system_message",
					"conversation_id", convPublicID,
					"message_id", msgID,
				)
				return connect.NewError(connect.CodeFailedPrecondition, "system messages cannot store vault ciphertext")
			}
			alreadyVaulted = true
		}
		return nil
	}); txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "save message vault ciphertext: %v", txErr).WithCause(txErr)
	}
	if alreadyVaulted {
		s.logWarn("message_vault_backfill_already_exists",
			"conversation_id", convPublicID,
			"message_id", msgID,
		)
	}
	return &wicketv1.SaveMessageVaultCiphertextResponse{}, nil
}

// SendSenderKeyDistribution queues a pairwise sk-dist-v1 payload for delivery
// to a group member via control_outbox.
func (s *Service) SendSenderKeyDistribution(
	ctx context.Context,
	req *wicketv1.SendSenderKeyDistributionRequest,
) (*wicketv1.SendSenderKeyDistributionResponse, error) {
	groupID := strings.TrimSpace(req.GetGroupId())
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if groupID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "group_id and peer_id are required")
	}
	distributionID := strings.TrimSpace(req.GetDistributionId())
	if distributionID == "" {
		distributionID = uuid.NewV7().String()
	}
	if len(distributionID) > maxDistributionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "distribution_id must be at most %d bytes", maxDistributionIDLen)
	}
	if err := validateSKDistPayload(req.GetPayload()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}

	nowMs := s.now().UnixMilli()
	rpcBytes, err := proto.Marshal(&wicketv1.DeliverSenderKeyDistributionRequest{
		GroupId:        groupID,
		DistributionId: distributionID,
		Payload:        req.GetPayload(),
		SentAtUnixMs:   nowMs,
	})
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal sender key distribution: %v", err).WithCause(err)
	}
	peerRowPre, pPreErr := s.store.Reader().GetPeerByPublicID(ctx, peerPublicID)
	if pPreErr != nil {
		if errors.Is(pPreErr, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "peer not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load peer: %v", pPreErr).WithCause(pPreErr)
	}
	// Encrypt payload strictly outside BEGIN IMMEDIATE.
	enc, err := controloutbox.EncryptPayload(s.store, controloutbox.RPCTypeDeliverSenderKeyDistribution, peerRowPre.ID, distributionID, rpcBytes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt sender key distribution outbox payload: %v", err).WithCause(err)
	}

	maxRetryWindow := controloutbox.DefaultMaxRetryWindow
	if s.controlOutbox != nil {
		maxRetryWindow = s.controlOutbox.MaxRetryWindow()
	}

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, convErr := q.GetConversationByPublicID(ctx, groupID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "group conversation not found")
			}
			return fmt.Errorf("lookup group conversation: %w", convErr)
		}
		if conv.Kind != "group" {
			return connect.NewError(connect.CodeInvalidArgument, "conversation is not a group")
		}
		if conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, "you are no longer a member of this group")
		}
		peerRow, pErr := q.GetPeerByPublicID(ctx, peerPublicID)
		if pErr != nil {
			if errors.Is(pErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "peer not found")
			}
			return fmt.Errorf("lookup peer: %w", pErr)
		}
		isMember, memErr := q.IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         peerRow.ID,
		})
		if memErr != nil {
			return fmt.Errorf("check group membership: %w", memErr)
		}
		if !isMember {
			return connect.NewError(connect.CodeFailedPrecondition, "peer is not an active member of this group")
		}
		_, enqErr := controloutbox.EnqueueEncryptedTx(
			ctx,
			q,
			controloutbox.RPCTypeDeliverSenderKeyDistribution,
			peerRow.ID,
			distributionID,
			enc,
			nowMs,
			maxRetryWindow,
		)
		return enqErr
	})
	if txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "enqueue sender key distribution: %v", txErr).WithCause(txErr)
	}

	if s.controlOutbox != nil {
		s.controlOutbox.Wake()
	}

	return &wicketv1.SendSenderKeyDistributionResponse{
		DistributionId: distributionID,
		SentAtUnixMs:   nowMs,
	}, nil
}

// DeliverSenderKeyDistribution implements PeerService.DeliverSenderKeyDistribution.
// It persists opaque pairwise sk-dist-v1 payloads idempotently on distribution_id
// and emits SenderKeyDistributionReceived to live subscribers.
func (s *Service) DeliverSenderKeyDistribution(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	var req wicketv1.DeliverSenderKeyDistributionRequest
	sender, err := s.peerAuth.Verify(
		ctx,
		env,
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peertransport.VerifyOptions{AllowPendingPromotion: true},
		&req,
	)
	if err != nil {
		return nil, err
	}

	groupID := strings.TrimSpace(req.GetGroupId())
	distributionID := strings.TrimSpace(req.GetDistributionId())
	if groupID == "" || distributionID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "group_id and distribution_id are required")
	}
	if len(distributionID) > maxDistributionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "distribution_id must be at most %d bytes", maxDistributionIDLen)
	}
	if valErr := validateSKDistPayload(req.GetPayload()); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, valErr.Error())
	}

	payloadProto, err := proto.Marshal(req.GetPayload())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal payload: %v", err).WithCause(err)
	}
	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	sentAtMs := req.GetSentAtUnixMs()
	if sentAtMs <= 0 || nowMs-sentAtMs >= s.skDistReplayWindow.Milliseconds() || sentAtMs-nowMs > maxSKDistFutureSkew.Milliseconds() {
		s.logWarn("sender_key_distribution_stale_rejected",
			"group_id", groupID,
			"distribution_id", distributionID,
			"sent_at_unix_ms", sentAtMs,
			"now_unix_ms", nowMs,
		)
		return nil, connect.NewError(connect.CodeFailedPrecondition, "sender key distribution is outside the replay window")
	}
	acceptedAtMs := nowMs
	var eventID int64

	txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		activeKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
			}
			return fmt.Errorf("verify sender key in tx: %w", keyErr)
		}
		if activeKey.IsBlocked != 0 {
			return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}

		conv, convErr := q.GetConversationByPublicID(ctx, groupID)
		if convErr != nil {
			if errors.Is(convErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodePermissionDenied, "group conversation not found")
			}
			return fmt.Errorf("lookup group conversation: %w", convErr)
		}
		if conv.Kind != "group" {
			return connect.NewError(connect.CodePermissionDenied, "conversation is not a group")
		}
		if conv.LeftAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, "this server is no longer a member of the group")
		}
		isMember, memErr := q.IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
			ConversationID: conv.ID,
			PeerID:         activeKey.PeerID,
		})
		if memErr != nil {
			return fmt.Errorf("check group membership: %w", memErr)
		}
		if !isMember {
			return connect.NewError(connect.CodePermissionDenied, "sender is not an active member of this group")
		}

		existing, getErr := q.GetPendingSenderKeyDistribution(ctx, distributionID)
		switch {
		case getErr == nil:
			if existing.SenderPeerID != activeKey.PeerID || existing.GroupID != groupID {
				return connect.NewError(connect.CodePermissionDenied, "distribution_id belongs to a different sender or group")
			}
			acceptedAtMs = existing.CreatedAt
			return nil
		case !errors.Is(getErr, sql.ErrNoRows):
			return fmt.Errorf("load existing sender key distribution: %w", getErr)
		}

		unackedCount, countErr := q.CountUnackedPendingSenderKeyDistributionsBySenderGroup(ctx, sqlcgen.CountUnackedPendingSenderKeyDistributionsBySenderGroupParams{
			SenderPeerID: activeKey.PeerID,
			GroupID:      groupID,
		})
		if countErr != nil {
			return fmt.Errorf("count unacked sender key distributions: %w", countErr)
		}
		if unackedCount >= maxPendingSKDistPerSenderGroup {
			return connect.NewError(connect.CodeResourceExhausted, "too many unacknowledged sender key distributions for this sender and group")
		}

		inserted, insErr := q.InsertPendingSenderKeyDistribution(ctx, sqlcgen.InsertPendingSenderKeyDistributionParams{
			DistributionID: distributionID,
			GroupID:        groupID,
			SenderPeerID:   activeKey.PeerID,
			SenderKeyID:    env.GetKeyId(),
			PayloadProto:   payloadProto,
			CreatedAt:      nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert pending sender key distribution: %w", insErr)
		}
		if inserted == 0 {
			return nil
		}

		distProto := &wicketv1.PendingSenderKeyDistribution{
			DistributionId:  distributionID,
			GroupId:         groupID,
			SenderPeerId:    activeKey.PeerPublicID,
			SenderKeyId:     env.GetKeyId(),
			Payload:         req.GetPayload(),
			CreatedAtUnixMs: nowMs,
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.SenderKeyDistributionReceived(distProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		return nil
	})
	if txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "deliver sender key distribution: %v", txErr).WithCause(txErr)
	}

	if eventID > 0 {
		s.store.Broker().Notify(eventID)
	}

	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash DeliverSenderKeyDistribution request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		sender.BaseURL,
		reqHash,
		&wicketv1.DeliverSenderKeyDistributionResponse{AcceptedAtUnixMs: acceptedAtMs},
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign DeliverSenderKeyDistribution response: %v", err).WithCause(err)
	}
	return signedResp, nil
}

// ListPendingSenderKeyDistributions returns unacknowledged sk-dist-v1 payloads
// for offline browser catch-up, paginated by (created_at_unix_ms, distribution_id).
func (s *Service) ListPendingSenderKeyDistributions(
	ctx context.Context,
	req *wicketv1.ListPendingSenderKeyDistributionsRequest,
) (*wicketv1.ListPendingSenderKeyDistributionsResponse, error) {
	afterDistID := strings.TrimSpace(req.GetAfterDistributionId())
	if len(afterDistID) > maxDistributionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "after_distribution_id must be at most %d bytes", maxDistributionIDLen)
	}
	rows, err := s.store.Reader().ListUnackedPendingSenderKeyDistributions(ctx, sqlcgen.ListUnackedPendingSenderKeyDistributionsParams{
		AfterDistributionID: afterDistID,
		AfterCreatedAt:      req.GetAfterCreatedAtUnixMs(),
		PageLimit:           pendingSKDistPageSize + 1,
	})
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list pending sender key distributions: %v", err).WithCause(err)
	}
	hasMore := false
	if len(rows) > pendingSKDistPageSize {
		hasMore = true
		rows = rows[:pendingSKDistPageSize]
	}
	out := make([]*wicketv1.PendingSenderKeyDistribution, 0, len(rows))
	for _, r := range rows {
		var payload wicketv1.EncryptedPayload
		if err = proto.Unmarshal(r.PayloadProto, &payload); err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "unmarshal pending sender key distribution %s: %v", r.DistributionID, err).WithCause(err)
		}
		out = append(out, &wicketv1.PendingSenderKeyDistribution{
			DistributionId:  r.DistributionID,
			GroupId:         r.GroupID,
			SenderPeerId:    r.SenderPeerPublicID,
			SenderKeyId:     r.SenderKeyID,
			Payload:         &payload,
			CreatedAtUnixMs: r.CreatedAt,
		})
	}
	return &wicketv1.ListPendingSenderKeyDistributionsResponse{
		Distributions: out,
		HasMore:       hasMore,
	}, nil
}

// AckSenderKeyDistribution marks a pending sender key distribution as acknowledged.
func (s *Service) AckSenderKeyDistribution(
	ctx context.Context,
	req *wicketv1.AckSenderKeyDistributionRequest,
) (*wicketv1.AckSenderKeyDistributionResponse, error) {
	distID := strings.TrimSpace(req.GetDistributionId())
	if distID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "distribution_id is required")
	}
	nowMs := s.now().UnixMilli()
	var repeatAckedAt int64
	var isRepeatAck bool
	if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		updated, updErr := q.AckPendingSenderKeyDistribution(ctx, sqlcgen.AckPendingSenderKeyDistributionParams{
			AckedAt:        nowMs,
			DistributionID: distID,
		})
		if updErr != nil {
			return updErr
		}
		if updated > 0 {
			return nil
		}
		existing, getErr := q.GetPendingSenderKeyDistribution(ctx, distID)
		if getErr != nil {
			if errors.Is(getErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "sender key distribution not found")
			}
			return fmt.Errorf("lookup pending sender key distribution: %w", getErr)
		}
		isRepeatAck = true
		repeatAckedAt = existing.AckedAt.Int64
		return nil
	}); txErr != nil {
		if _, ok := errors.AsType[*connect.Error](txErr); ok {
			return nil, txErr
		}
		return nil, connect.Errorf(connect.CodeInternal, "ack sender key distribution: %v", txErr).WithCause(txErr)
	}
	if isRepeatAck {
		s.logWarn("sender_key_distribution_repeat_ack",
			"distribution_id", distID,
			"acked_at_unix_ms", repeatAckedAt,
		)
	}
	return &wicketv1.AckSenderKeyDistributionResponse{}, nil
}

// UpdateEncryptedContactName persists the Owner Master Key encrypted local
// nickname for a linked contact.
func (s *Service) UpdateEncryptedContactName(
	ctx context.Context,
	req *wicketv1.UpdateEncryptedContactNameRequest,
) (*wicketv1.UpdateEncryptedContactNameResponse, error) {
	contactID := strings.TrimSpace(req.GetContactId())
	if contactID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "contact_id is required")
	}
	enc := req.GetEncryptedNickname()
	if len(enc) > maxEncryptedNicknameBytes {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "encrypted_nickname exceeds %d bytes", maxEncryptedNicknameBytes)
	}
	if len(enc) > 0 && len(enc) < aeadNonceSize+aeadTagSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "encrypted_nickname must be empty or at least %d bytes", aeadNonceSize+aeadTagSize)
	}

	nowMs := s.now().UnixMilli()
	var updated int64
	if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var updErr error
		updated, updErr = q.UpdatePeerEncryptedNickname(ctx, sqlcgen.UpdatePeerEncryptedNicknameParams{
			EncryptedNickname: enc,
			UpdatedAt:         nowMs,
			PublicID:          contactID,
		})
		return updErr
	}); txErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "update encrypted contact name: %v", txErr).WithCause(txErr)
	}
	if updated == 0 {
		return nil, connect.NewError(connect.CodeNotFound, "contact not found")
	}
	return &wicketv1.UpdateEncryptedContactNameResponse{}, nil
}

func (s *Service) deliverSenderKeyDistributionTask(ctx context.Context, dc controloutbox.DeliveryContext) error {
	var req wicketv1.DeliverSenderKeyDistributionRequest
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(dc.Payload, &req); err != nil {
		return controloutbox.Permanent(fmt.Errorf("unmarshal DeliverSenderKeyDistributionRequest: %w", err))
	}
	if valErr := validateSKDistPayload(req.GetPayload()); valErr != nil {
		return controloutbox.Permanent(valErr)
	}
	conv, convErr := s.store.Reader().GetConversationByPublicID(ctx, req.GetGroupId())
	if convErr != nil {
		if errors.Is(convErr, sql.ErrNoRows) {
			s.logWarn("sender_key_distribution_dropped_total",
				"reason", "group_missing",
				"group_id", req.GetGroupId(),
				"peer_id", dc.Peer.ID,
				"distribution_id", req.GetDistributionId(),
			)
			return nil
		}
		return fmt.Errorf("lookup group conversation for sender key distribution: %w", convErr)
	}
	if conv.Kind != "group" || conv.LeftAt.Valid {
		reason := "left_group"
		if conv.Kind != "group" {
			reason = "not_a_group"
		}
		s.logWarn("sender_key_distribution_dropped_total",
			"reason", reason,
			"group_id", req.GetGroupId(),
			"peer_id", dc.Peer.ID,
			"distribution_id", req.GetDistributionId(),
		)
		return nil
	}
	isMember, memErr := s.store.Reader().IsConversationMember(ctx, sqlcgen.IsConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         dc.Peer.ID,
	})
	if memErr != nil {
		return fmt.Errorf("check group membership for sender key distribution: %w", memErr)
	}
	if !isMember {
		s.logWarn("sender_key_distribution_dropped_total",
			"reason", "target_not_member",
			"group_id", req.GetGroupId(),
			"peer_id", dc.Peer.ID,
			"distribution_id", req.GetDistributionId(),
		)
		return nil
	}
	var resp wicketv1.DeliverSenderKeyDistributionResponse
	return s.controlOutbox.SignedPeerCall(
		ctx,
		dc,
		wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
		&req,
		&resp,
		func(client wicketv1connect.PeerServiceClient, env *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
			return client.DeliverSenderKeyDistribution(ctx, env)
		},
	)
}

func (s *Service) logWarn(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

func (s *Service) logSKDistPermanentFailure(_ context.Context, row sqlcgen.ControlOutbox, errMsg string) {
	s.logger.Warn("sender_key_distribution_permanent_failure_total",
		"outbox_id", row.ID,
		"peer_id", row.PeerID,
		"distribution_id", row.DedupeKey,
		"error", errMsg,
	)
}

func (s *Service) loadActiveServerKey(ctx context.Context) (store.ServerKey, error) {
	row, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "load active server key: %v", err).WithCause(err)
	}
	key, decErr := s.store.DecryptServerKey(row)
	if decErr != nil {
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "decrypt active server key: %v", decErr).WithCause(decErr)
	}
	return key, nil
}

func validateSKDistPayload(p *wicketv1.EncryptedPayload) error {
	return peercrypto.ValidateEncryptedPayload(p, peercrypto.CipherSuiteSKDist)
}

func validatePRFVaultFields(wrapped, salt, credID []byte) error {
	if len(wrapped) == 0 && len(salt) == 0 && len(credID) == 0 {
		return nil
	}
	if len(wrapped) != prfWrappedMasterKeySize {
		return fmt.Errorf("prf_wrapped_master_key must be empty or %d bytes", prfWrappedMasterKeySize)
	}
	if len(salt) != prfSaltSize {
		return fmt.Errorf("prf_salt must be empty or %d bytes", prfSaltSize)
	}
	if len(credID) == 0 || len(credID) > maxPRFCredentialIDSize {
		return fmt.Errorf("prf_credential_id must be 1..%d bytes", maxPRFCredentialIDSize)
	}
	return nil
}

func (s *Service) checkStepUp(ctx context.Context) error {
	if s.requireStepUp == nil {
		return connect.NewError(connect.CodePermissionDenied, "step-up required")
	}
	return s.requireStepUp(ctx)
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func prfFieldsChanged(existing sqlcgen.OwnerKeyVault, wrapped, salt, credID []byte) bool {
	return !bytes.Equal(existing.PrfWrappedMasterKey, wrapped) ||
		!bytes.Equal(existing.PrfSalt, salt) ||
		!bytes.Equal(existing.PrfCredentialID, credID)
}

func sameOwnerIdentity(a, b *wicketv1.OwnerE2EEBinding) bool {
	return subtle.ConstantTimeCompare(a.GetIdentityX25519Pub(), b.GetIdentityX25519Pub()) == 1 &&
		subtle.ConstantTimeCompare(a.GetIdentityMlkem768Pub(), b.GetIdentityMlkem768Pub()) == 1 &&
		subtle.ConstantTimeCompare(a.GetIdentityEd25519Pub(), b.GetIdentityEd25519Pub()) == 1
}

func (s *Service) tryClaimOPKQuota(peerID int64, now time.Time) bool {
	s.opkMu.Lock()
	defer s.opkMu.Unlock()

	if entry, ok := s.opkQuota[peerID]; ok {
		if entry.phase == opkQuotaClaimed || now.Sub(entry.at) < defaultOPKFetchCooldown {
			return false
		}
	}
	for id, entry := range s.opkQuota {
		if entry.phase == opkQuotaCooldown && now.Sub(entry.at) >= defaultOPKFetchCooldown {
			delete(s.opkQuota, id)
		}
	}
	if _, exists := s.opkQuota[peerID]; !exists && len(s.opkQuota) >= maxOPKCooldownEntries {
		var oldestID int64
		var oldestTS time.Time
		first := true
		for id, entry := range s.opkQuota {
			if entry.phase == opkQuotaClaimed {
				continue
			}
			if first || entry.at.Before(oldestTS) {
				oldestID = id
				oldestTS = entry.at
				first = false
			}
		}
		if !first {
			delete(s.opkQuota, oldestID)
		}
	}
	s.opkQuota[peerID] = opkQuotaEntry{
		phase: opkQuotaClaimed,
		at:    now,
	}
	return true
}

func (s *Service) commitOPKQuota(peerID int64, claimedAt time.Time) {
	s.opkMu.Lock()
	defer s.opkMu.Unlock()
	if entry, ok := s.opkQuota[peerID]; ok && entry.phase == opkQuotaClaimed && entry.at.Equal(claimedAt) {
		s.opkQuota[peerID] = opkQuotaEntry{
			phase: opkQuotaCooldown,
			at:    claimedAt,
		}
	}
}

func (s *Service) releaseOPKQuota(peerID int64, claimedAt time.Time) {
	s.opkMu.Lock()
	defer s.opkMu.Unlock()
	if entry, ok := s.opkQuota[peerID]; ok && entry.phase == opkQuotaClaimed && entry.at.Equal(claimedAt) {
		delete(s.opkQuota, peerID)
	}
}

func (s *Service) shouldLogLowPreKey(now time.Time) bool {
	s.opkMu.Lock()
	defer s.opkMu.Unlock()
	if !s.lastLowPreKeyLog.IsZero() && now.Sub(s.lastLowPreKeyLog) < defaultLowPreKeyLogInterval {
		return false
	}
	s.lastLowPreKeyLog = now
	return true
}
