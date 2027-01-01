package peer

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	defaultInviteTTL     = 24 * time.Hour
	inviteTokenByteCount = 32
	maxInviteLabelLen    = 120
	maxSupportedSuites   = 16
	maxSuiteIDLen        = 64

	// serverKeyCallbackTimeout is shorter than the joiner's AcceptInvite timeout
	// (peerclient.DefaultTimeout), so the joiner gets the host's error.
	serverKeyCallbackTimeout = 5 * time.Second
)

// Fixed identity refusal messages. mapOutboundPeerError passes them through, and
// the web UI capitalizes them to the Experience text.
const (
	msgContactKeyChanged   = "contact key changed; remove the contact and link again"
	msgContactAtOtherURL   = "already a contact at another URL"
	msgServerKeyUnverified = "could not verify the contact's server key"
)

var (
	errFingerprintMismatch = errors.New("host public key fingerprint mismatch")
	errSuiteMismatch       = errors.New("envelope suite_id does not match payload suite_id")
)

// Config configures the peer invite and contact Service.
type Config struct {
	// PublicURL is this server's canonical HTTPS external origin.
	PublicURL string

	// InviteTTL controls how long newly created invites remain valid. Defaults to 24h.
	InviteTTL time.Duration

	// Registry provides supported cryptographic suites. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Coder signs and verifies PeerService SignedEnvelopes. Defaults to a coder using Registry and Now.
	Coder *peercrypto.EnvelopeCoder

	// PeerClient performs outbound SSRF-checked HTTPS PeerService calls.
	PeerClient *peerclient.Client

	// PeerKeyLimiter optionally rate-limits verified peer requests by key_id.
	PeerKeyLimiter *edge.Limiter

	// PreDialLimiter optionally rate-limits outbound GetServerKey catch-up calls
	// triggered by out-of-order RotateKey requests.
	PreDialLimiter *edge.Limiter

	// PeerAuth optionally overrides the authenticator used for verified
	// GetServerKey catch-up on out-of-order RotateKey requests.
	PeerAuth *peertransport.Authenticator

	// IsOwnAudience optionally overrides normalized PublicURL audience matching.
	IsOwnAudience peertransport.AudienceMatcher

	// PendingPeerMaterializer optionally materializes matching group_pending_peers
	// rows into conversation_members when a peer is verified via 1-on-1 linking.
	PendingPeerMaterializer peertransport.PendingPeerMaterializer

	// ControlOutbox optionally registers the outbound rotate_key handler and
	// wakes the worker after ClientService.RotateServerKey.
	ControlOutbox *controloutbox.Worker

	// ControlOutboxWaker optionally overrides waking the control_outbox worker.
	ControlOutboxWaker ControlOutboxWaker

	// RequireStepUp gates sensitive RPCs such as RotateServerKey.
	RequireStepUp func(ctx context.Context) error

	// ResignOwnerE2EEBinding re-signs the owner E2EE identity binding on key
	// rotation (no-op when nil).
	ResignOwnerE2EEBinding ResignOwnerE2EEBindingFunc

	// GetOwnerE2EEBinding supplies the owner E2EE identity binding for
	// GetServerKey responses (no-op when nil).
	GetOwnerE2EEBinding GetOwnerE2EEBindingFunc

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	// Logger records failed GetServerKey callbacks. Defaults to slog.Default().
	Logger *slog.Logger
}

// Service implements invite management, peer invite handshakes (PeerService.AcceptInvite),
// server signing-key rotation, and contact management (ListContacts, RemoveContact).
type Service struct {
	store                  *store.Store
	publicURL              string
	isOwnAudience          peertransport.AudienceMatcher
	inviteTTL              time.Duration
	registry               *peercrypto.Registry
	coder                  *peercrypto.EnvelopeCoder
	peerClient             *peerclient.Client
	peerKeyLimiter         *edge.Limiter
	peerAuth               *peertransport.Authenticator
	now                    func() time.Time
	logger                 *slog.Logger
	pendingMaterializer    peertransport.PendingPeerMaterializer
	controlOutbox          *controloutbox.Worker
	controlOutboxWaker     ControlOutboxWaker
	requireStepUp          func(ctx context.Context) error
	resignOwnerE2EEBinding ResignOwnerE2EEBindingFunc
	getOwnerE2EEBinding    GetOwnerE2EEBindingFunc
}

// NewService constructs a peer Service backed by st.
func NewService(st *store.Store, cfg Config) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}

	publicURL, err := peerclient.NormalizeBaseURL(cfg.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("invalid public URL: %w", err)
	}

	inviteTTL := cfg.InviteTTL
	if inviteTTL <= 0 {
		inviteTTL = defaultInviteTTL
	}

	registry := cfg.Registry
	if registry == nil {
		registry = peercrypto.DefaultRegistry()
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(registry),
			peercrypto.WithClock(nowFn),
		)
	}

	pc := cfg.PeerClient
	if pc == nil {
		pc = peerclient.New(peerclient.Config{})
	}

	isOwnAudience := cfg.IsOwnAudience
	if isOwnAudience == nil {
		isOwnAudience = peertransport.NewAudienceMatcher(publicURL)
	}

	waker := cfg.ControlOutboxWaker
	if waker == nil && cfg.ControlOutbox != nil {
		waker = cfg.ControlOutbox
	}

	peerAuth := cfg.PeerAuth
	if peerAuth == nil {
		auth, authErr := peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
			Store:          st,
			Coder:          coder,
			Registry:       registry,
			PeerClient:     pc,
			PeerKeyLimiter: cfg.PeerKeyLimiter,
			PreDialLimiter: cfg.PreDialLimiter,
			IsOwnAudience:  isOwnAudience,
			Now:            nowFn,
			Logger:         cmp.Or(cfg.Logger, slog.Default()),
		})
		if authErr != nil {
			return nil, fmt.Errorf("initialize peer authenticator: %w", authErr)
		}
		peerAuth = auth
	}

	s := &Service{
		store:                  st,
		publicURL:              publicURL,
		isOwnAudience:          isOwnAudience,
		inviteTTL:              inviteTTL,
		registry:               registry,
		coder:                  coder,
		peerClient:             pc,
		peerKeyLimiter:         cfg.PeerKeyLimiter,
		peerAuth:               peerAuth,
		now:                    nowFn,
		logger:                 cmp.Or(cfg.Logger, slog.Default()),
		pendingMaterializer:    cfg.PendingPeerMaterializer,
		controlOutbox:          cfg.ControlOutbox,
		controlOutboxWaker:     waker,
		requireStepUp:          cfg.RequireStepUp,
		resignOwnerE2EEBinding: cfg.ResignOwnerE2EEBinding,
		getOwnerE2EEBinding:    cfg.GetOwnerE2EEBinding,
	}
	if s.controlOutbox != nil {
		s.controlOutbox.Register(controloutbox.RPCTypeRotateKey, controloutbox.Handler{
			RequiresPeerKey: true,
			Deliver:         s.deliverRotateKeyTask,
		})
	}
	return s, nil
}

// EnsureServerKeys idempotently ensures this server's local signing keypair exists.
func (s *Service) EnsureServerKeys(ctx context.Context) (store.ServerKey, error) {
	return EnsureServerKeys(ctx, s.store, s.registry, s.now)
}

// CreateInvite generates a single-use, 24-hour invite token, stores its SHA-256
// hash, and returns the canonical shareable URL and raw code.
func (s *Service) CreateInvite(
	ctx context.Context,
	req *wicketv1.CreateInviteRequest,
) (*wicketv1.CreateInviteResponse, error) {
	label := strings.TrimSpace(req.GetLabel())
	if utf8.RuneCountInString(label) > maxInviteLabelLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "invite label must be at most %d characters", maxInviteLabelLen)
	}

	key, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	token, tokenHash, err := generateInviteToken()
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "generate invite token: %v", err).WithCause(err)
	}

	inviteURL, err := peercrypto.FormatInviteURL(s.publicURL, token, key.KeyID)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "format invite URL: %v", err).WithCause(err)
	}
	inviteCode, err := peercrypto.FormatInviteCode(s.publicURL, token, key.KeyID)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "format invite code: %v", err).WithCause(err)
	}

	now := s.now()
	nowMs := now.UnixMilli()
	expiresAtMs := now.Add(s.inviteTTL).UnixMilli()

	invitePublicID := uuid.NewV7().String()
	labelCT, labelNonce, encErr := s.store.EncryptInviteLabel(invitePublicID, label)
	if encErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt invite label: %v", encErr).WithCause(encErr)
	}

	var row sqlcgen.Invite
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		cur, curErr := q.GetActiveServerKey(ctx)
		if curErr != nil {
			return fmt.Errorf("reload active server key: %w", curErr)
		}
		if cur.KeyID != key.KeyID {
			return connect.NewError(connect.CodeAborted, "server key was rotated concurrently; please try again")
		}
		var insErr error
		row, insErr = q.InsertInvite(ctx, sqlcgen.InsertInviteParams{
			PublicID:        invitePublicID,
			TokenHash:       tokenHash,
			LabelCiphertext: labelCT,
			LabelNonce:      labelNonce,
			CreatedAt:       nowMs,
			ExpiresAt:       expiresAtMs,
		})
		return insErr
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.Errorf(connect.CodeInternal, "insert invite: %v", err).WithCause(err)
	}

	invProto, invErr := s.inviteToProto(row)
	if invErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt invite label: %v", invErr).WithCause(invErr)
	}
	return &wicketv1.CreateInviteResponse{
		Invite:     invProto,
		InviteUrl:  inviteURL,
		InviteCode: inviteCode,
	}, nil
}

// ListInvites returns all pending (unused, unrevoked, unexpired) invites.
func (s *Service) ListInvites(
	ctx context.Context,
	_ *wicketv1.ListInvitesRequest,
) (*wicketv1.ListInvitesResponse, error) {
	rows, err := s.store.Reader().ListPendingInvites(ctx, s.now().UnixMilli())
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list pending invites: %v", err).WithCause(err)
	}

	invites := make([]*wicketv1.Invite, 0, len(rows))
	for _, row := range rows {
		invProto, invErr := s.inviteToProto(row)
		if invErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt invite label: %v", invErr).WithCause(invErr)
		}
		invites = append(invites, invProto)
	}

	return &wicketv1.ListInvitesResponse{
		Invites: invites,
	}, nil
}

// RevokeInvite marks an unused invite as revoked.
func (s *Service) RevokeInvite(
	ctx context.Context,
	req *wicketv1.RevokeInviteRequest,
) (*wicketv1.RevokeInviteResponse, error) {
	id := strings.TrimSpace(req.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite id is required")
	}

	nowMs := s.now().UnixMilli()
	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		rows, revokeErr := q.RevokeInviteByPublicID(ctx, sqlcgen.RevokeInviteByPublicIDParams{
			RevokedAt: nowMs,
			PublicID:  id,
			ExpiresAt: nowMs,
		})
		if revokeErr != nil {
			return fmt.Errorf("revoke invite: %w", revokeErr)
		}
		if rows > 0 {
			return nil
		}

		inv, lookupErr := q.GetInviteByPublicID(ctx, id)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "invite not found")
			}
			return fmt.Errorf("lookup invite: %w", lookupErr)
		}
		state := ClassifyInvite(inv, nowMs)
		s.logger.Warn("invite revoke transition rejected", "invite_id", id, "state", state)
		switch state {
		case InviteConsumed:
			return connect.NewError(connect.CodeFailedPrecondition, "invite has already been used")
		case InviteRevoked:
			return connect.NewError(connect.CodeFailedPrecondition, "invite has already been revoked")
		case InviteExpired:
			return connect.NewError(connect.CodeFailedPrecondition, "invite has expired")
		case InvitePending:
			return connect.NewError(connect.CodeNotFound, "invite not found")
		default:
			return connect.NewError(connect.CodeNotFound, "invite not found")
		}
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	return &wicketv1.RevokeInviteResponse{}, nil
}

// RedeemInvite parses a remote invite URL or raw code, exchanges signed keys
// with the remote server via PeerService.AcceptInvite, verifies the pinned
// fingerprint, upserts the remote peer and DM conversation, and emits ContactAdded.
func (s *Service) RedeemInvite(
	ctx context.Context,
	req *wicketv1.RedeemInviteRequest,
) (*wicketv1.RedeemInviteResponse, error) {
	parsed, err := peercrypto.ParseInvite(req.GetInvite())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "that invite link or code is not valid; check that you copied the full invite and try again")
	}

	targetBaseURL, err := peerclient.NormalizeBaseURL(parsed.BaseURL)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "that invite link or code does not have a valid HTTPS server address")
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	if targetBaseURL == s.publicURL || subtle.ConstantTimeCompare([]byte(parsed.Fingerprint), []byte(localKey.KeyID)) == 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "you cannot redeem your own invite")
	}

	if err = checkPeerNotBlockedByKeyOrURL(ctx, s.store, s.store.Reader(), targetBaseURL, parsed.Fingerprint); err != nil {
		return nil, toConnectError(err)
	}
	if err = checkPeerIdentity(ctx, s.store, s.store.Reader(), targetBaseURL, parsed.Fingerprint); err != nil {
		return nil, toConnectError(err)
	}

	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	acceptReq := &wicketv1.AcceptInviteRequest{
		Token:           parsed.Token,
		BaseUrl:         s.publicURL,
		DisplayName:     localDisplayName,
		SuiteId:         localKey.SuiteID,
		PublicKey:       localKey.PublicKey,
		SupportedSuites: s.registry.SupportedIDs(),
	}

	signedReq, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		targetBaseURL,
		nil,
		acceptReq,
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign invite request: %v", err).WithCause(err)
	}
	reqHash, err := peercrypto.RequestHash(signedReq, wicketv1connect.PeerServiceAcceptInviteProcedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash invite request: %v", err).WithCause(err)
	}

	remoteClient, err := s.peerClient.PeerServiceClient(targetBaseURL)
	if err != nil {
		return nil, mapOutboundPeerError(err)
	}

	rpcResp, err := remoteClient.AcceptInvite(ctx, signedReq)
	if err != nil {
		return nil, mapOutboundPeerError(err)
	}

	respEnv := rpcResp
	if subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(parsed.Fingerprint)) != 1 {
		return nil, connect.NewError(connect.CodePermissionDenied, "the remote server's identity key did not match the invite fingerprint")
	}

	if !s.IsOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return nil, connect.NewError(connect.CodePermissionDenied, "the remote server's response does not match this invite request; ask for a new invite")
	}

	var acceptResp wicketv1.AcceptInviteResponse
	verifyErr := s.coder.UnmarshalAndVerify(
		respEnv,
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionResponse,
		&acceptResp,
		func() ([]byte, error) {
			if acceptResp.GetSuiteId() != respEnv.GetSuiteId() {
				return nil, errSuiteMismatch
			}
			hostPubKey := acceptResp.GetPublicKey()
			if subtle.ConstantTimeCompare([]byte(peercrypto.KeyID(acceptResp.GetSuiteId(), hostPubKey)), []byte(parsed.Fingerprint)) != 1 {
				return nil, errFingerprintMismatch
			}
			return hostPubKey, nil
		},
	)
	if verifyErr != nil {
		if errors.Is(verifyErr, errFingerprintMismatch) || errors.Is(verifyErr, peercrypto.ErrKeyIDMismatch) {
			return nil, connect.NewError(connect.CodePermissionDenied, "the remote server's identity key did not match the invite fingerprint")
		}
		return nil, connect.NewError(connect.CodePermissionDenied, "could not verify the remote server's signed response")
	}

	respBaseURL, err := peerclient.NormalizeBaseURL(acceptResp.GetBaseUrl())
	if err != nil || respBaseURL != targetBaseURL {
		return nil, connect.NewError(connect.CodePermissionDenied, "the remote server's address did not match the invite")
	}

	hostDisplayName, err := validateRemoteDisplayName(acceptResp.GetDisplayName(), targetBaseURL)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, "the remote server sent an invalid display name")
	}
	hostSuites, err := validateSupportedSuites(acceptResp.GetSupportedSuites())
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, "the remote server sent an invalid supported_suites list")
	}

	hostKeyID := peercrypto.KeyID(acceptResp.GetSuiteId(), acceptResp.GetPublicKey())
	nowMs := s.now().UnixMilli()

	linkedParams, encErr := s.prepareLinkedPeerParams(targetBaseURL, hostDisplayName, acceptResp.GetSuiteId(), hostKeyID, acceptResp.GetPublicKey(), hostSuites, nowMs)
	if encErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt peer fields: %v", encErr).WithCause(encErr)
	}

	var contact *wicketv1.Contact
	var eventID int64
	var pendingEventIDs []int64
	wakeControl := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var upsertErr error
		contact, eventID, upsertErr = upsertLinkedPeerTx(ctx, s.store, q, linkedParams)
		if upsertErr != nil {
			return upsertErr
		}
		peerRow, lookupErr := q.GetPeerByPublicID(ctx, contact.GetId())
		if lookupErr != nil {
			return fmt.Errorf("reload linked peer: %w", lookupErr)
		}
		var matErr error
		pendingEventIDs, wakeControl, matErr = s.materializePendingPeersTx(ctx, q, peerRow.ID, hostKeyID, targetBaseURL, nowMs)
		return matErr
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.store.Broker().Notify(eventID)
	s.notifyPendingEvents(pendingEventIDs, wakeControl)

	return &wicketv1.RedeemInviteResponse{
		Contact:        contact,
		ConversationId: contact.GetConversationId(),
	}, nil
}

// AcceptInvite implements PeerService.AcceptInvite. It verifies the joiner's
// signed envelope, atomically consumes the invite token, upserts the joiner
// and DM conversation, emits ContactAdded, and returns a signed host response.
func (s *Service) AcceptInvite(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	env := req
	if !s.IsOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, "invite request is for another server")
	}

	var acceptReq wicketv1.AcceptInviteRequest
	if err := s.coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		&acceptReq,
		func() ([]byte, error) {
			if acceptReq.GetSuiteId() != env.GetSuiteId() {
				return nil, errSuiteMismatch
			}
			return acceptReq.GetPublicKey(), nil
		},
	); err != nil {
		if errors.Is(err, peercrypto.ErrInvalidEnvelope) || errors.Is(err, errSuiteMismatch) {
			return nil, connect.NewError(connect.CodeInvalidArgument, "malformed invite request")
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid signed invite request")
	}

	token := strings.TrimSpace(acceptReq.GetToken())
	if token == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite token is required")
	}

	joinerBaseURL, err := peerclient.NormalizeBaseURL(acceptReq.GetBaseUrl())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "joiner base_url must be a valid https URL")
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	joinerKeyID := peercrypto.KeyID(acceptReq.GetSuiteId(), acceptReq.GetPublicKey())
	if joinerBaseURL == s.publicURL || subtle.ConstantTimeCompare([]byte(joinerKeyID), []byte(localKey.KeyID)) == 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "you cannot redeem your own invite")
	}
	if err = checkPeerNotBlocked(ctx, s.store.Reader(), joinerKeyID); err != nil {
		return nil, toConnectError(err)
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(joinerKeyID, s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, "too many requests from this peer; wait a minute and try again")
	}

	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	joinerDisplayName, err := validateRemoteDisplayName(acceptReq.GetDisplayName(), joinerBaseURL)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}
	joinerSuites, err := validateSupportedSuites(acceptReq.GetSupportedSuites())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}

	tokenHash := hashInviteToken(token)
	nowMs := s.now().UnixMilli()

	// Check the invite before the GetServerKey call, so that only invite holders make this server call out.
	if _, err = lookupValidInvite(ctx, s.store.Reader(), tokenHash, nowMs); err != nil {
		return nil, toConnectError(err)
	}
	if err = checkPeerIdentity(ctx, s.store, s.store.Reader(), joinerBaseURL, joinerKeyID); err != nil {
		return nil, toConnectError(err)
	}
	if err = s.verifyServerKey(ctx, joinerBaseURL, env.GetSuiteId(), joinerKeyID); err != nil {
		return nil, err
	}

	linkedParams, encErr := s.prepareLinkedPeerParams(joinerBaseURL, joinerDisplayName, acceptReq.GetSuiteId(), joinerKeyID, acceptReq.GetPublicKey(), joinerSuites, nowMs)
	if encErr != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt peer fields: %v", encErr).WithCause(encErr)
	}

	var eventID int64
	var pendingEventIDs []int64
	wakeControl := false
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if blockErr := checkPeerNotBlocked(ctx, q, joinerKeyID); blockErr != nil {
			return blockErr
		}
		curKey, curKeyErr := q.GetActiveServerKey(ctx)
		if curKeyErr != nil {
			return fmt.Errorf("reload active server key: %w", curKeyErr)
		}
		if curKey.KeyID != localKey.KeyID {
			return connect.NewError(connect.CodeFailedPrecondition, "this invite has been revoked")
		}
		inv, lookupErr := lookupValidInvite(ctx, q, tokenHash, nowMs)
		if lookupErr != nil {
			return lookupErr
		}

		peerRow, upsertErr := upsertPeerAndKeyTx(ctx, q, linkedParams)
		if upsertErr != nil {
			return upsertErr
		}

		var matErr error
		pendingEventIDs, wakeControl, matErr = s.materializePendingPeersTx(ctx, q, peerRow.ID, joinerKeyID, joinerBaseURL, nowMs)
		if matErr != nil {
			return matErr
		}

		consumed, consumeErr := q.ConsumeInvite(ctx, sqlcgen.ConsumeInviteParams{
			ConsumedAt:       nowMs,
			ConsumedByPeerID: sql.NullInt64{Int64: peerRow.ID, Valid: true},
			ID:               inv.ID,
			ExpiresAt:        nowMs,
		})
		if consumeErr != nil {
			return fmt.Errorf("consume invite: %w", consumeErr)
		}
		if consumed == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, "this invite is no longer valid")
		}

		conv, convErr := ensureDMConversationTx(ctx, q, peerRow.ID, nowMs)
		if convErr != nil {
			return convErr
		}

		serverKeys, skErr := peertransport.LoadValidPeerServerKeys(ctx, q, peerRow.ID, nowMs)
		if skErr != nil {
			return fmt.Errorf("load peer keys: %w", skErr)
		}
		contact := &wicketv1.Contact{
			Id:              peerRow.PublicID,
			DisplayName:     linkedParams.displayName,
			BaseUrl:         linkedParams.baseURL,
			KeyId:           joinerKeyID,
			ConversationId:  conv.PublicID,
			CreatedAtUnixMs: peerRow.CreatedAt,
			PublicKey:       linkedParams.publicKey,
			SuiteId:         linkedParams.suiteID,
			ServerKeys:      serverKeys,
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.ContactAdded(contact), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.store.Broker().Notify(eventID)
	s.notifyPendingEvents(pendingEventIDs, wakeControl)

	acceptResp := &wicketv1.AcceptInviteResponse{
		BaseUrl:         s.publicURL,
		DisplayName:     localDisplayName,
		SuiteId:         localKey.SuiteID,
		PublicKey:       localKey.PublicKey,
		SupportedSuites: s.registry.SupportedIDs(),
	}

	reqHash, err := peercrypto.RequestHash(env, wicketv1connect.PeerServiceAcceptInviteProcedure)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "hash invite request: %v", err).WithCause(err)
	}
	signedResp, err := s.coder.SignMessage(
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionResponse,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		joinerBaseURL,
		reqHash,
		acceptResp,
	)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign invite response: %v", err).WithCause(err)
	}

	return signedResp, nil
}

// IsOwnAudience reports whether a signed envelope addressed to audience is for
// this server by delegating to the injected peertransport.AudienceMatcher.
// The audience is the base URL, not the key ID, so that a key rotation does
// not change it.
func (s *Service) IsOwnAudience(audience string) bool {
	return s.isOwnAudience(audience)
}

// GetServerKey implements PeerService.GetServerKey. It is unauthenticated and
// returns this server's active public key along with a proof-of-possession
// signature bound to the caller's 32-byte nonce and this server's base URL.
// There is no legacy unsigned fallback because a downgrade path reopens key spoofing.
func (s *Service) GetServerKey(
	ctx context.Context,
	req *wicketv1.GetServerKeyRequest,
) (*wicketv1.GetServerKeyResponse, error) {
	nonce := req.GetNonce()
	if len(nonce) != peercrypto.ServerKeyNonceSize {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "nonce must be %d bytes", peercrypto.ServerKeyNonceSize)
	}

	var keyRow sqlcgen.ServerKey
	var rotRows []sqlcgen.ServerKeyRotation
	if err := s.store.WithReadTx(ctx, func(q *sqlcgen.Queries) error {
		var readErr error
		keyRow, readErr = q.GetActiveServerKey(ctx)
		if readErr != nil {
			return readErr
		}
		rotRows, readErr = q.ListServerKeyRotations(ctx)
		return readErr
	}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return nil, connect.Errorf(connect.CodeInternal, "load server key snapshot: %v", err).WithCause(err)
	}
	key, err := s.store.DecryptServerKey(keyRow)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "decrypt active server key: %v", err).WithCause(err)
	}
	sig, err := peercrypto.SignServerKeyProof(s.registry, key.SuiteID, key.PrivateKey, s.publicURL, nonce)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign server key proof: %v", err).WithCause(err)
	}
	if len(rotRows) > peercrypto.MaxRotationChainLen {
		rotRows = rotRows[len(rotRows)-peercrypto.MaxRotationChainLen:]
	}
	chain := make([]*wicketv1.KeyRotationStatement, 0, len(rotRows))
	for _, row := range rotRows {
		var stmt wicketv1.KeyRotationStatement
		if unmErr := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(row.StatementProto, &stmt); unmErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "unmarshal rotation statement: %v", unmErr).WithCause(unmErr)
		}
		chain = append(chain, &stmt)
	}

	var binding *wicketv1.OwnerE2EEBinding
	if s.getOwnerE2EEBinding != nil {
		binding, err = s.getOwnerE2EEBinding(ctx)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "load owner E2EE binding: %v", err).WithCause(err)
		}
	}

	return &wicketv1.GetServerKeyResponse{
		SuiteId:          key.SuiteID,
		PublicKey:        key.PublicKey,
		BaseUrl:          s.publicURL,
		Signature:        sig,
		RotationChain:    chain,
		OwnerE2EeBinding: binding,
	}, nil
}

// verifyServerKey checks that baseURL serves the key with suiteID and keyID
// with a valid proof-of-possession signature bound to baseURL, so that a joiner
// cannot claim a URL or key that it does not control.
func (s *Service) verifyServerKey(ctx context.Context, baseURL, suiteID, keyID string) error {
	ctx, cancel := context.WithTimeout(ctx, serverKeyCallbackTimeout)
	defer cancel()

	verified, err := s.peerClient.FetchVerifiedServerKey(ctx, baseURL, keyID)
	if err == nil {
		if verified.SuiteID == suiteID {
			return nil
		}
		err = errors.New("served key suite does not match the signed invite request")
	}
	s.logger.Warn("could not verify joiner server key", "err", peerclient.LocalErrorMessage(err))
	return connect.NewError(connect.CodeFailedPrecondition, msgServerKeyUnverified)
}

// ListContacts returns all linked contacts along with their active key ID and DM conversation ID.
func (s *Service) ListContacts(
	ctx context.Context,
	_ *wicketv1.ListContactsRequest,
) (*wicketv1.ListContactsResponse, error) {
	rows, err := s.store.Reader().ListContacts(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list contacts: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	peerKeysByPeer, err := peertransport.LoadAllValidPeerServerKeys(ctx, s.store.Reader(), nowMs)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "load peer keys: %v", err).WithCause(err)
	}

	contacts := make([]*wicketv1.Contact, 0, len(rows))
	for _, row := range rows {
		displayName, decErr := s.store.DecryptPeerDisplayName(row.BaseUrlBlindIndex, row.DisplayNameCiphertext, row.DisplayNameNonce)
		if decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt contact display_name: %v", decErr).WithCause(decErr)
		}
		baseURL, decErr := s.store.DecryptPeerBaseURL(row.BaseUrlBlindIndex, row.BaseUrlCiphertext, row.BaseUrlNonce)
		if decErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "decrypt contact base_url: %v", decErr).WithCause(decErr)
		}
		contacts = append(contacts, &wicketv1.Contact{
			Id:                row.PublicID,
			DisplayName:       displayName,
			BaseUrl:           baseURL,
			KeyId:             row.KeyID,
			ConversationId:    row.ConversationID,
			CreatedAtUnixMs:   row.CreatedAt,
			EncryptedNickname: row.EncryptedNickname,
			PublicKey:         row.PublicKey,
			SuiteId:           row.SuiteID,
			ServerKeys:        peerKeysByPeer[row.ID],
		})
	}

	return &wicketv1.ListContactsResponse{
		Contacts: contacts,
	}, nil
}

// RemoveContact removes a 1-on-1 contact without notifying the remote peer.
// If the peer belongs to any group conversation (active or left), it deletes
// only the DM conversation and downgrades the peer to group-only (is_contact = 0)
// while preserving peer_keys; otherwise it deletes the peer, keys, and DM.
func (s *Service) RemoveContact(
	ctx context.Context,
	req *wicketv1.RemoveContactRequest,
) (*wicketv1.RemoveContactResponse, error) {
	id := strings.TrimSpace(req.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "contact id is required")
	}

	nowMs := s.now().UnixMilli()
	var eventID int64

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		peerRow, lookupErr := q.GetPeerByPublicID(ctx, id)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "contact not found")
			}
			return fmt.Errorf("lookup contact: %w", lookupErr)
		}
		if peerRow.IsContact == 0 {
			return connect.NewError(connect.CodeNotFound, "contact not found")
		}

		var convPublicID string
		conv, convErr := q.GetDMConversationByPeerID(ctx, peerRow.ID)
		if convErr == nil {
			convPublicID = conv.PublicID
		} else if !errors.Is(convErr, sql.ErrNoRows) {
			return fmt.Errorf("lookup DM conversation: %w", convErr)
		}

		if convErr == nil {
			if _, delConvErr := q.DeleteConversationByID(ctx, conv.ID); delConvErr != nil {
				return fmt.Errorf("delete DM conversation: %w", delConvErr)
			}
		}

		inGroup, groupErr := q.IsPeerInAnyGroupConversation(ctx, peerRow.ID)
		if groupErr != nil {
			return fmt.Errorf("check peer group membership: %w", groupErr)
		}

		if inGroup {
			if downgradeErr := q.DowngradePeerToGroupOnly(ctx, sqlcgen.DowngradePeerToGroupOnlyParams{
				UpdatedAt: nowMs,
				ID:        peerRow.ID,
			}); downgradeErr != nil {
				return fmt.Errorf("downgrade peer to group-only: %w", downgradeErr)
			}
		} else {
			if delKeysErr := q.DeletePeerKeysByPeerID(ctx, peerRow.ID); delKeysErr != nil {
				return fmt.Errorf("delete peer keys: %w", delKeysErr)
			}

			rows, delPeerErr := q.DeletePeerByID(ctx, peerRow.ID)
			if delPeerErr != nil {
				return fmt.Errorf("delete peer: %w", delPeerErr)
			}
			if rows == 0 {
				return connect.NewError(connect.CodeNotFound, "contact not found")
			}
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.ContactRemoved(peerRow.PublicID, convPublicID), nowMs)
		if evErr != nil {
			return evErr
		}
		eventID = ev.ID
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}

	s.store.Broker().Notify(eventID)

	return &wicketv1.RemoveContactResponse{}, nil
}

type linkedPeerParams struct {
	baseURL               string
	baseURLCiphertext     []byte
	baseURLNonce          []byte
	baseURLBlindIndex     []byte
	displayName           string
	displayNameCiphertext []byte
	displayNameNonce      []byte
	suiteID               string
	keyID                 string
	publicKey             []byte
	supportedSuites       []string
	nowMs                 int64
}

func (s *Service) prepareLinkedPeerParams(
	baseURL string,
	displayName string,
	suiteID string,
	keyID string,
	publicKey []byte,
	supportedSuites []string,
	nowMs int64,
) (linkedPeerParams, error) {
	urlCT, urlNonce, urlIdx, err := s.store.EncryptPeerBaseURL(baseURL)
	if err != nil {
		return linkedPeerParams{}, err
	}
	nameCT, nameNonce, err := s.store.EncryptPeerDisplayName(urlIdx, displayName)
	if err != nil {
		return linkedPeerParams{}, err
	}
	return linkedPeerParams{
		baseURL:               baseURL,
		baseURLCiphertext:     urlCT,
		baseURLNonce:          urlNonce,
		baseURLBlindIndex:     urlIdx,
		displayName:           displayName,
		displayNameCiphertext: nameCT,
		displayNameNonce:      nameNonce,
		suiteID:               suiteID,
		keyID:                 keyID,
		publicKey:             publicKey,
		supportedSuites:       supportedSuites,
		nowMs:                 nowMs,
	}, nil
}

func (s *Service) materializePendingPeersTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	keyID string,
	baseURL string,
	nowMs int64,
) ([]int64, bool, error) {
	if s.pendingMaterializer == nil {
		return nil, false, nil
	}
	return s.pendingMaterializer.MaterializePendingPeersTx(ctx, q, peerID, keyID, baseURL, nowMs)
}

func (s *Service) notifyPendingEvents(ids []int64, wake bool) {
	for _, id := range ids {
		s.store.Broker().Notify(id)
	}
	if wake && s.pendingMaterializer != nil {
		s.pendingMaterializer.Wake()
	}
}

func upsertLinkedPeerTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	p linkedPeerParams,
) (*wicketv1.Contact, int64, error) {
	peerRow, err := upsertPeerAndKeyTx(ctx, q, p)
	if err != nil {
		return nil, 0, err
	}

	conv, err := ensureDMConversationTx(ctx, q, peerRow.ID, p.nowMs)
	if err != nil {
		return nil, 0, err
	}

	serverKeys, skErr := peertransport.LoadValidPeerServerKeys(ctx, q, peerRow.ID, p.nowMs)
	if skErr != nil {
		return nil, 0, fmt.Errorf("load peer keys: %w", skErr)
	}
	contact := &wicketv1.Contact{
		Id:              peerRow.PublicID,
		DisplayName:     p.displayName,
		BaseUrl:         p.baseURL,
		KeyId:           p.keyID,
		ConversationId:  conv.PublicID,
		CreatedAtUnixMs: peerRow.CreatedAt,
		PublicKey:       p.publicKey,
		SuiteId:         p.suiteID,
		ServerKeys:      serverKeys,
	}

	ev, err := events.InsertTx(ctx, st, q, events.ContactAdded(contact), p.nowMs)
	if err != nil {
		return nil, 0, err
	}
	return contact, ev.ID, nil
}

func checkPeerNotBlocked(ctx context.Context, q *sqlcgen.Queries, keyID string) error {
	existing, err := q.GetPeerWithKeyByKeyID(ctx, keyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("lookup peer block status: %w", err)
	}
	if existing.IsBlocked != 0 {
		return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}
	return nil
}

func checkPeerNotBlockedByKeyOrURL(ctx context.Context, st *store.Store, q *sqlcgen.Queries, baseURL, keyID string) error {
	if err := checkPeerNotBlocked(ctx, q, keyID); err != nil {
		return err
	}
	peerRow, err := q.GetPeerByBaseURLBlindIndex(ctx, st.PeerBaseURLBlindIndex(baseURL))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("lookup peer block status by base URL: %w", err)
	}
	if peerRow.IsBlocked != 0 {
		return connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}
	return nil
}

// checkPeerIdentity refuses a new key for a known base URL and a known key at
// another base URL. The key is the peer identity; a pinned key is never replaced.
func checkPeerIdentity(ctx context.Context, st *store.Store, q *sqlcgen.Queries, baseURL, keyID string) error {
	blindIdx := st.PeerBaseURLBlindIndex(baseURL)
	return checkPeerIdentityWithBlindIndex(ctx, q, blindIdx, keyID)
}

func checkPeerIdentityWithBlindIndex(ctx context.Context, q *sqlcgen.Queries, blindIdx []byte, keyID string) error {
	peerRow, err := q.GetPeerByBaseURLBlindIndex(ctx, blindIdx)
	switch {
	case err == nil:
		keys, keysErr := q.ListPeerKeysByPeerID(ctx, peerRow.ID)
		if keysErr != nil {
			return fmt.Errorf("list peer keys: %w", keysErr)
		}
		if len(keys) > 0 && !slices.ContainsFunc(keys, func(k sqlcgen.PeerKey) bool { return k.KeyID == keyID }) {
			return connect.NewError(connect.CodeFailedPrecondition, msgContactKeyChanged)
		}
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("lookup peer by base URL: %w", err)
	}

	pinned, err := q.GetPeerWithKeyByKeyID(ctx, keyID)
	switch {
	case err == nil:
		if !bytes.Equal(pinned.BaseUrlBlindIndex, blindIdx) {
			return connect.NewError(connect.CodeFailedPrecondition, msgContactAtOtherURL)
		}
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("lookup peer by key ID: %w", err)
	}
	return nil
}

// InviteState represents the lifecycle state of a 1-on-1 contact invite.
type InviteState uint8

const (
	InvitePending InviteState = iota + 1
	InviteConsumed
	InviteRevoked
	InviteExpired
)

func (s InviteState) String() string {
	switch s {
	case InvitePending:
		return "pending"
	case InviteConsumed:
		return "consumed"
	case InviteRevoked:
		return "revoked"
	case InviteExpired:
		return "expired"
	default:
		return "unknown"
	}
}

// ClassifyInvite classifies an invites row at nowMs with consistent precedence:
// Consumed -> Revoked -> Expired -> Pending.
func ClassifyInvite(inv sqlcgen.Invite, nowMs int64) InviteState {
	if inv.ConsumedAt.Valid {
		return InviteConsumed
	}
	if inv.RevokedAt.Valid {
		return InviteRevoked
	}
	if inv.ExpiresAt <= nowMs {
		return InviteExpired
	}
	return InvitePending
}

func lookupValidInvite(ctx context.Context, q *sqlcgen.Queries, tokenHash []byte, nowMs int64) (sqlcgen.Invite, error) {
	inv, err := q.GetInviteByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Invite{}, connect.NewError(connect.CodeNotFound, "this invite was not found")
		}
		return sqlcgen.Invite{}, fmt.Errorf("lookup invite by token hash: %w", err)
	}
	switch ClassifyInvite(inv, nowMs) {
	case InviteConsumed:
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, "this invite has already been used")
	case InviteRevoked:
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, "this invite has been revoked")
	case InviteExpired:
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, "this invite has expired")
	case InvitePending:
		return inv, nil
	default:
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, "this invite is no longer valid")
	}
}

func toConnectError(err error) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}
	return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
}

func upsertPeerAndKeyTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	p linkedPeerParams,
) (sqlcgen.Peer, error) {
	if err := checkPeerIdentityWithBlindIndex(ctx, q, p.baseURLBlindIndex, p.keyID); err != nil {
		return sqlcgen.Peer{}, err
	}

	peerRow, err := q.UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     p.baseURLCiphertext,
		BaseUrlNonce:          p.baseURLNonce,
		BaseUrlBlindIndex:     p.baseURLBlindIndex,
		DisplayNameCiphertext: p.displayNameCiphertext,
		DisplayNameNonce:      p.displayNameNonce,
		SupportedSuites:       strings.Join(p.supportedSuites, ","),
		CreatedAt:             p.nowMs,
		UpdatedAt:             p.nowMs,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Peer{}, connect.NewError(connect.CodePermissionDenied, "peer is blocked")
		}
		return sqlcgen.Peer{}, fmt.Errorf("upsert peer: %w", err)
	}

	if _, keyErr := q.UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
		PeerID:    peerRow.ID,
		SuiteID:   p.suiteID,
		KeyID:     p.keyID,
		PublicKey: p.publicKey,
		CreatedAt: p.nowMs,
	}); keyErr != nil {
		return sqlcgen.Peer{}, fmt.Errorf("upsert peer key: %w", keyErr)
	}

	return peerRow, nil
}

func ensureDMConversationTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	nowMs int64,
) (sqlcgen.Conversation, error) {
	conv, err := q.GetDMConversationByPeerID(ctx, peerID)
	if err == nil {
		return conv, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.Conversation{}, fmt.Errorf("lookup DM conversation: %w", err)
	}

	conv, err = q.InsertConversation(ctx, sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		return sqlcgen.Conversation{}, fmt.Errorf("insert DM conversation: %w", err)
	}

	if err := q.InsertConversationMember(ctx, sqlcgen.InsertConversationMemberParams{
		ConversationID: conv.ID,
		PeerID:         peerID,
		CreatedAt:      nowMs,
	}); err != nil {
		return sqlcgen.Conversation{}, fmt.Errorf("insert DM conversation member: %w", err)
	}

	return conv, nil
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

func (s *Service) loadLocalDisplayName(ctx context.Context) (string, error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", connect.Errorf(connect.CodeInternal, "load server identity: %v", err).WithCause(err)
	}
	return fallbackDisplayName(ident.DisplayName, s.publicURL), nil
}

func fallbackDisplayName(displayName, baseURL string) string {
	trimmed := nameutil.Sanitize(displayName)
	if trimmed != "" {
		return trimmed
	}
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
		return u.Host
	}
	return baseURL
}

func validateRemoteDisplayName(displayName, baseURL string) (string, error) {
	clean, err := nameutil.Validate(displayName, "display_name")
	if err != nil {
		return "", err
	}
	return fallbackDisplayName(clean, baseURL), nil
}

func validateSupportedSuites(suites []string) ([]string, error) {
	if len(suites) > maxSupportedSuites {
		return nil, fmt.Errorf("supported_suites must contain at most %d entries", maxSupportedSuites)
	}
	validated := make([]string, 0, len(suites))
	for _, raw := range suites {
		if len(raw) == 0 || len(raw) > maxSuiteIDLen {
			return nil, errors.New("supported_suites contains an invalid suite ID")
		}
		for i := range len(raw) {
			c := raw[i]
			valid := (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '-' || c == '_' || c == '.'
			if !valid {
				return nil, errors.New("supported_suites contains an invalid suite ID")
			}
		}
		validated = append(validated, raw)
	}
	return validated, nil
}

func (s *Service) inviteToProto(row sqlcgen.Invite) (*wicketv1.Invite, error) {
	label, err := s.store.DecryptInviteLabel(row.PublicID, row.LabelCiphertext, row.LabelNonce)
	if err != nil {
		return nil, err
	}
	return &wicketv1.Invite{
		Id:              row.PublicID,
		Label:           label,
		CreatedAtUnixMs: row.CreatedAt,
		ExpiresAtUnixMs: row.ExpiresAt,
	}, nil
}

func hashInviteToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func generateInviteToken() (string, []byte, error) {
	buf := make([]byte, inviteTokenByteCount)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	return token, hashInviteToken(token), nil
}

func mapOutboundPeerError(err error) error {
	switch {
	case errors.Is(err, peerclient.ErrInsecureScheme):
		return connect.NewError(connect.CodeInvalidArgument, "peer servers must use HTTPS")
	case errors.Is(err, peerclient.ErrBlockedAddress):
		return connect.NewError(connect.CodePermissionDenied, "cannot connect to a private or local network address")
	case errors.Is(err, peerclient.ErrRedirectBlocked):
		return connect.NewError(connect.CodeUnavailable, "the remote server redirected the invite request, which is not allowed")
	case errors.Is(err, peerclient.ErrResponseTooLarge):
		return connect.NewError(connect.CodeUnavailable, "the remote server sent a response that was too large")
	}

	if cErr, ok := errors.AsType[*connect.Error](err); ok {
		lower := strings.ToLower(cErr.Message())
		switch cErr.Code() {
		case connect.CodeNotFound:
			return connect.NewError(connect.CodeNotFound, "this invite was not found on the remote server")
		case connect.CodeFailedPrecondition:
			switch msg := cErr.Message(); {
			case msg == msgContactKeyChanged, msg == msgContactAtOtherURL, msg == msgServerKeyUnverified:
				return connect.NewError(connect.CodeFailedPrecondition, msg)
			case strings.Contains(lower, "revoked"):
				return connect.NewError(connect.CodeFailedPrecondition, "this invite has been revoked")
			case strings.Contains(lower, "already been used"), strings.Contains(lower, "consumed"):
				return connect.NewError(connect.CodeFailedPrecondition, "this invite has already been used")
			case strings.Contains(lower, "expired"):
				return connect.NewError(connect.CodeFailedPrecondition, "this invite has expired")
			default:
				return connect.NewError(connect.CodeFailedPrecondition, "this invite is expired, revoked, or has already been used")
			}
		case connect.CodeInvalidArgument:
			if strings.Contains(lower, "own invite") {
				return connect.NewError(connect.CodeInvalidArgument, "you cannot redeem your own invite")
			}
			return connect.NewError(connect.CodeInvalidArgument, "the remote server rejected this invite request")
		case connect.CodeUnauthenticated:
			return connect.NewError(connect.CodeUnauthenticated, "could not authenticate with the remote server")
		case connect.CodePermissionDenied:
			return connect.NewError(connect.CodePermissionDenied, "the remote server denied this invite request")
		case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeUnknown,
			connect.CodeCanceled, connect.CodeInternal, connect.CodeResourceExhausted,
			connect.CodeAlreadyExists, connect.CodeAborted, connect.CodeOutOfRange,
			connect.CodeUnimplemented, connect.CodeDataLoss:
			return connect.NewError(connect.CodeUnavailable, "could not reach the remote Wicket server; check the address and try again")
		}
	}

	return connect.NewError(connect.CodeUnavailable, "could not reach the remote Wicket server; check the address and try again")
}
