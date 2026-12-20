package peer

import (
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
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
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

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	// Logger records failed GetServerKey callbacks. Defaults to slog.Default().
	Logger *slog.Logger
}

// PendingPeerMaterializer materializes matching group_pending_peers rows into
// conversation_members inside an active transaction when a peer is verified via
// 1-on-1 linking.
type PendingPeerMaterializer func(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	keyID string,
	baseURL string,
	nowMs int64,
) (brokerEventIDs []int64, wakeOutbox bool, err error)

// Service implements invite management, peer invite handshakes (PeerService.AcceptInvite),
// and contact management (ListContacts, RemoveContact).
type Service struct {
	store              *store.Store
	publicURL          string
	inviteTTL          time.Duration
	registry           *peercrypto.Registry
	coder              *peercrypto.EnvelopeCoder
	peerClient         *peerclient.Client
	peerKeyLimiter     *edge.Limiter
	now                func() time.Time
	logger             *slog.Logger
	materializePending PendingPeerMaterializer
	wakeControlOutbox  func()
}

// SetPendingPeerMaterializer registers hooks to materialize matching
// group_pending_peers rows when a peer is verified via 1-on-1 linking.
func (s *Service) SetPendingPeerMaterializer(fn PendingPeerMaterializer, wake func()) {
	s.materializePending = fn
	s.wakeControlOutbox = wake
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

	return &Service{
		store:          st,
		publicURL:      publicURL,
		inviteTTL:      inviteTTL,
		registry:       registry,
		coder:          coder,
		peerClient:     pc,
		peerKeyLimiter: cfg.PeerKeyLimiter,
		now:            nowFn,
		logger:         cmp.Or(cfg.Logger, slog.Default()),
	}, nil
}

// EnsureServerKeys idempotently ensures this server's local signing keypair exists.
func (s *Service) EnsureServerKeys(ctx context.Context) (sqlcgen.ServerKey, error) {
	return EnsureServerKeys(ctx, s.store, s.registry, s.now)
}

// CreateInvite generates a single-use, 24-hour invite token, stores its SHA-256
// hash, and returns the canonical shareable URL and raw code.
func (s *Service) CreateInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.CreateInviteRequest],
) (*connect.Response[wicketv1.CreateInviteResponse], error) {
	label := strings.TrimSpace(req.Msg.GetLabel())
	if utf8.RuneCountInString(label) > maxInviteLabelLen {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invite label must be at most %d characters", maxInviteLabelLen))
	}

	key, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	token, tokenHash, err := generateInviteToken()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("generate invite token: %w", err))
	}

	inviteURL, err := peercrypto.FormatInviteURL(s.publicURL, token, key.KeyID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("format invite URL: %w", err))
	}
	inviteCode, err := peercrypto.FormatInviteCode(s.publicURL, token, key.KeyID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("format invite code: %w", err))
	}

	now := s.now()
	nowMs := now.UnixMilli()
	expiresAtMs := now.Add(s.inviteTTL).UnixMilli()

	row, err := s.store.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:  uuid.NewV7().String(),
		TokenHash: tokenHash,
		Label:     label,
		CreatedAt: nowMs,
		ExpiresAt: expiresAtMs,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("insert invite: %w", err))
	}

	return connect.NewResponse(&wicketv1.CreateInviteResponse{
		Invite:     inviteToProto(row),
		InviteUrl:  inviteURL,
		InviteCode: inviteCode,
	}), nil
}

// ListInvites returns all pending (unused, unrevoked, unexpired) invites.
func (s *Service) ListInvites(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListInvitesRequest],
) (*connect.Response[wicketv1.ListInvitesResponse], error) {
	rows, err := s.store.Reader().ListPendingInvites(ctx, s.now().UnixMilli())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list pending invites: %w", err))
	}

	invites := make([]*wicketv1.Invite, 0, len(rows))
	for _, row := range rows {
		invites = append(invites, inviteToProto(row))
	}

	return connect.NewResponse(&wicketv1.ListInvitesResponse{
		Invites: invites,
	}), nil
}

// RevokeInvite marks an unused invite as revoked.
func (s *Service) RevokeInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.RevokeInviteRequest],
) (*connect.Response[wicketv1.RevokeInviteResponse], error) {
	id := strings.TrimSpace(req.Msg.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite id is required"))
	}

	nowMs := s.now().UnixMilli()
	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		rows, revokeErr := q.RevokeInviteByPublicID(ctx, sqlcgen.RevokeInviteByPublicIDParams{
			RevokedAt: sql.NullInt64{Int64: nowMs, Valid: true},
			PublicID:  id,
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
				return connect.NewError(connect.CodeNotFound, errors.New("invite not found"))
			}
			return fmt.Errorf("lookup invite: %w", lookupErr)
		}
		if inv.ConsumedAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite has already been used"))
		}
		if inv.RevokedAt.Valid {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("invite has already been revoked"))
		}
		return connect.NewError(connect.CodeNotFound, errors.New("invite not found"))
	})
	if err != nil {
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&wicketv1.RevokeInviteResponse{}), nil
}

// RedeemInvite parses a remote invite URL or raw code, exchanges signed keys
// with the remote server via PeerService.AcceptInvite, verifies the pinned
// fingerprint, upserts the remote peer and DM conversation, and emits ContactAdded.
func (s *Service) RedeemInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.RedeemInviteRequest],
) (*connect.Response[wicketv1.RedeemInviteResponse], error) {
	parsed, err := peercrypto.ParseInvite(req.Msg.GetInvite())
	if err != nil {
		return nil, connect.NewError(
			connect.CodeInvalidArgument,
			errors.New("that invite link or code is not valid; check that you copied the full invite and try again"),
		)
	}

	targetBaseURL, err := peerclient.NormalizeBaseURL(parsed.BaseURL)
	if err != nil {
		return nil, connect.NewError(
			connect.CodeInvalidArgument,
			errors.New("that invite link or code does not have a valid HTTPS server address"),
		)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	if targetBaseURL == s.publicURL || subtle.ConstantTimeCompare([]byte(parsed.Fingerprint), []byte(localKey.KeyID)) == 1 {
		return nil, connect.NewError(
			connect.CodeInvalidArgument,
			errors.New("you cannot redeem your own invite"),
		)
	}

	if err = checkPeerIdentity(ctx, s.store.Reader(), targetBaseURL, parsed.Fingerprint); err != nil {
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
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign invite request: %w", err))
	}
	reqHash, err := peercrypto.RequestHash(signedReq, wicketv1connect.PeerServiceAcceptInviteProcedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("hash invite request: %w", err))
	}

	remoteClient, err := s.peerClient.PeerServiceClient(targetBaseURL)
	if err != nil {
		return nil, mapOutboundPeerError(err)
	}

	rpcResp, err := remoteClient.AcceptInvite(ctx, connect.NewRequest(signedReq))
	if err != nil {
		return nil, mapOutboundPeerError(err)
	}

	respEnv := rpcResp.Msg
	if subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(parsed.Fingerprint)) != 1 {
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("the remote server's identity key did not match the invite fingerprint"),
		)
	}

	if !s.IsOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("the remote server's response does not match this invite request; ask for a new invite"),
		)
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
			return nil, connect.NewError(
				connect.CodePermissionDenied,
				errors.New("the remote server's identity key did not match the invite fingerprint"),
			)
		}
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("could not verify the remote server's signed response"),
		)
	}

	respBaseURL, err := peerclient.NormalizeBaseURL(acceptResp.GetBaseUrl())
	if err != nil || respBaseURL != targetBaseURL {
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("the remote server's address did not match the invite"),
		)
	}

	hostDisplayName, err := validateRemoteDisplayName(acceptResp.GetDisplayName(), targetBaseURL)
	if err != nil {
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("the remote server sent an invalid display name"),
		)
	}
	hostSuites, err := validateSupportedSuites(acceptResp.GetSupportedSuites())
	if err != nil {
		return nil, connect.NewError(
			connect.CodePermissionDenied,
			errors.New("the remote server sent an invalid supported_suites list"),
		)
	}

	hostKeyID := peercrypto.KeyID(acceptResp.GetSuiteId(), acceptResp.GetPublicKey())
	nowMs := s.now().UnixMilli()

	var contact *wicketv1.Contact
	var eventID int64
	var pendingEventIDs []int64
	wakeControl := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var upsertErr error
		contact, eventID, upsertErr = upsertLinkedPeerTx(ctx, q, linkedPeerParams{
			baseURL:         targetBaseURL,
			displayName:     hostDisplayName,
			suiteID:         acceptResp.GetSuiteId(),
			keyID:           hostKeyID,
			publicKey:       acceptResp.GetPublicKey(),
			supportedSuites: hostSuites,
			nowMs:           nowMs,
		})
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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	s.store.Broker().Notify(eventID)
	s.notifyPendingEvents(pendingEventIDs, wakeControl)

	return connect.NewResponse(&wicketv1.RedeemInviteResponse{
		Contact:        contact,
		ConversationId: contact.GetConversationId(),
	}), nil
}

// AcceptInvite implements PeerService.AcceptInvite. It verifies the joiner's
// signed envelope, atomically consumes the invite token, upserts the joiner
// and DM conversation, emits ContactAdded, and returns a signed host response.
func (s *Service) AcceptInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	env := req.Msg
	if !s.IsOwnAudience(env.GetAudience()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("invite request is for another server"))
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
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed invite request"))
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid signed invite request"))
	}

	token := strings.TrimSpace(acceptReq.GetToken())
	if token == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite token is required"))
	}

	joinerBaseURL, err := peerclient.NormalizeBaseURL(acceptReq.GetBaseUrl())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("joiner base_url must be a valid https URL"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	joinerKeyID := peercrypto.KeyID(acceptReq.GetSuiteId(), acceptReq.GetPublicKey())
	if joinerBaseURL == s.publicURL || subtle.ConstantTimeCompare([]byte(joinerKeyID), []byte(localKey.KeyID)) == 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("you cannot redeem your own invite"))
	}
	if err = checkPeerNotBlocked(ctx, s.store.Reader(), joinerKeyID); err != nil {
		return nil, toConnectError(err)
	}
	if s.peerKeyLimiter != nil && !s.peerKeyLimiter.Allow(joinerKeyID, s.now()) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests from this peer; wait a minute and try again"))
	}

	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	joinerDisplayName, err := validateRemoteDisplayName(acceptReq.GetDisplayName(), joinerBaseURL)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	joinerSuites, err := validateSupportedSuites(acceptReq.GetSupportedSuites())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	tokenHash := hashInviteToken(token)
	nowMs := s.now().UnixMilli()

	// Check the invite before the GetServerKey call, so that only invite holders make this server call out.
	if _, err = lookupValidInvite(ctx, s.store.Reader(), tokenHash, nowMs); err != nil {
		return nil, toConnectError(err)
	}
	if err = checkPeerIdentity(ctx, s.store.Reader(), joinerBaseURL, joinerKeyID); err != nil {
		return nil, toConnectError(err)
	}
	if err = s.verifyServerKey(ctx, joinerBaseURL, env.GetSuiteId(), joinerKeyID); err != nil {
		return nil, err
	}

	var eventID int64
	var pendingEventIDs []int64
	wakeControl := false
	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if blockErr := checkPeerNotBlocked(ctx, q, joinerKeyID); blockErr != nil {
			return blockErr
		}
		inv, lookupErr := lookupValidInvite(ctx, q, tokenHash, nowMs)
		if lookupErr != nil {
			return lookupErr
		}

		peerRow, upsertErr := upsertPeerAndKeyTx(ctx, q, linkedPeerParams{
			baseURL:         joinerBaseURL,
			displayName:     joinerDisplayName,
			suiteID:         acceptReq.GetSuiteId(),
			keyID:           joinerKeyID,
			publicKey:       acceptReq.GetPublicKey(),
			supportedSuites: joinerSuites,
			nowMs:           nowMs,
		})
		if upsertErr != nil {
			return upsertErr
		}

		var matErr error
		pendingEventIDs, wakeControl, matErr = s.materializePendingPeersTx(ctx, q, peerRow.ID, joinerKeyID, joinerBaseURL, nowMs)
		if matErr != nil {
			return matErr
		}

		consumed, consumeErr := q.ConsumeInvite(ctx, sqlcgen.ConsumeInviteParams{
			ConsumedAt:       sql.NullInt64{Int64: nowMs, Valid: true},
			ConsumedByPeerID: sql.NullInt64{Int64: peerRow.ID, Valid: true},
			ID:               inv.ID,
			ExpiresAt:        nowMs,
		})
		if consumeErr != nil {
			return fmt.Errorf("consume invite: %w", consumeErr)
		}
		if consumed == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite is no longer valid"))
		}

		conv, convErr := ensureDMConversationTx(ctx, q, peerRow.ID, nowMs)
		if convErr != nil {
			return convErr
		}

		contact := &wicketv1.Contact{
			Id:              peerRow.PublicID,
			DisplayName:     peerRow.DisplayName,
			BaseUrl:         peerRow.BaseUrl,
			KeyId:           joinerKeyID,
			ConversationId:  conv.PublicID,
			CreatedAtUnixMs: peerRow.CreatedAt,
		}
		ev, evErr := events.InsertTx(ctx, q, events.ContactAdded(contact), nowMs)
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
		return nil, connect.NewError(connect.CodeInternal, err)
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
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("hash invite request: %w", err))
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
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign invite response: %w", err))
	}

	return connect.NewResponse(signedResp), nil
}

// IsOwnAudience reports whether a signed envelope addressed to audience is for
// this server. It is the one place that decides this, so that a domain
// migration can accept previous URLs here. The audience is the base URL, not
// the key ID, so that a key rotation does not change it.
func (s *Service) IsOwnAudience(audience string) bool {
	return audience == s.publicURL
}

// GetServerKey implements PeerService.GetServerKey. It is unauthenticated and
// returns this server's active public key along with a proof-of-possession
// signature bound to the caller's 32-byte nonce and this server's base URL.
// There is no legacy unsigned fallback because a downgrade path reopens key spoofing.
func (s *Service) GetServerKey(
	ctx context.Context,
	req *connect.Request[wicketv1.GetServerKeyRequest],
) (*connect.Response[wicketv1.GetServerKeyResponse], error) {
	nonce := req.Msg.GetNonce()
	if len(nonce) != peercrypto.ServerKeyNonceSize {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("nonce must be %d bytes", peercrypto.ServerKeyNonceSize))
	}

	key, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	sig, err := peercrypto.SignServerKeyProof(s.registry, key.SuiteID, key.PrivateKey, s.publicURL, nonce)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign server key proof: %w", err))
	}
	return connect.NewResponse(&wicketv1.GetServerKeyResponse{
		SuiteId:   key.SuiteID,
		PublicKey: key.PublicKey,
		BaseUrl:   s.publicURL,
		Signature: sig,
	}), nil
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
	s.logger.Warn("could not verify joiner server key", "base_url", baseURL, "err", err)
	return connect.NewError(connect.CodeFailedPrecondition, errors.New(msgServerKeyUnverified))
}

// ListContacts returns all linked contacts along with their active key ID and DM conversation ID.
func (s *Service) ListContacts(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListContactsRequest],
) (*connect.Response[wicketv1.ListContactsResponse], error) {
	rows, err := s.store.Reader().ListContacts(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list contacts: %w", err))
	}

	contacts := make([]*wicketv1.Contact, 0, len(rows))
	for _, row := range rows {
		contacts = append(contacts, &wicketv1.Contact{
			Id:              row.PublicID,
			DisplayName:     row.DisplayName,
			BaseUrl:         row.BaseUrl,
			KeyId:           row.KeyID,
			ConversationId:  row.ConversationID,
			CreatedAtUnixMs: row.CreatedAt,
		})
	}

	return connect.NewResponse(&wicketv1.ListContactsResponse{
		Contacts: contacts,
	}), nil
}

// RemoveContact removes a 1-on-1 contact without notifying the remote peer.
// If the peer belongs to any group conversation (active or left), it deletes
// only the DM conversation and downgrades the peer to group-only (is_contact = 0)
// while preserving peer_keys; otherwise it deletes the peer, keys, and DM.
func (s *Service) RemoveContact(
	ctx context.Context,
	req *connect.Request[wicketv1.RemoveContactRequest],
) (*connect.Response[wicketv1.RemoveContactResponse], error) {
	id := strings.TrimSpace(req.Msg.GetId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("contact id is required"))
	}

	nowMs := s.now().UnixMilli()
	var eventID int64

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		peerRow, lookupErr := q.GetPeerByPublicID(ctx, id)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("contact not found"))
			}
			return fmt.Errorf("lookup contact: %w", lookupErr)
		}
		if peerRow.IsContact == 0 {
			return connect.NewError(connect.CodeNotFound, errors.New("contact not found"))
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
				return connect.NewError(connect.CodeNotFound, errors.New("contact not found"))
			}
		}

		ev, evErr := events.InsertTx(ctx, q, events.ContactRemoved(peerRow.PublicID, convPublicID), nowMs)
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
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	s.store.Broker().Notify(eventID)

	return connect.NewResponse(&wicketv1.RemoveContactResponse{}), nil
}

type linkedPeerParams struct {
	baseURL         string
	displayName     string
	suiteID         string
	keyID           string
	publicKey       []byte
	supportedSuites []string
	nowMs           int64
}

func (s *Service) materializePendingPeersTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	peerID int64,
	keyID string,
	baseURL string,
	nowMs int64,
) ([]int64, bool, error) {
	if s.materializePending == nil {
		return nil, false, nil
	}
	return s.materializePending(ctx, q, peerID, keyID, baseURL, nowMs)
}

func (s *Service) notifyPendingEvents(ids []int64, wake bool) {
	for _, id := range ids {
		s.store.Broker().Notify(id)
	}
	if wake && s.wakeControlOutbox != nil {
		s.wakeControlOutbox()
	}
}

func upsertLinkedPeerTx(
	ctx context.Context,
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

	contact := &wicketv1.Contact{
		Id:              peerRow.PublicID,
		DisplayName:     peerRow.DisplayName,
		BaseUrl:         peerRow.BaseUrl,
		KeyId:           p.keyID,
		ConversationId:  conv.PublicID,
		CreatedAtUnixMs: peerRow.CreatedAt,
	}

	ev, err := events.InsertTx(ctx, q, events.ContactAdded(contact), p.nowMs)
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
		return connect.NewError(connect.CodePermissionDenied, errors.New("peer is blocked"))
	}
	return nil
}

// checkPeerIdentity refuses a new key for a known base URL and a known key at
// another base URL. The key is the peer identity; a pinned key is never replaced.
func checkPeerIdentity(ctx context.Context, q *sqlcgen.Queries, baseURL, keyID string) error {
	peerRow, err := q.GetPeerByBaseURL(ctx, baseURL)
	switch {
	case err == nil:
		keys, keysErr := q.ListPeerKeysByPeerID(ctx, peerRow.ID)
		if keysErr != nil {
			return fmt.Errorf("list peer keys: %w", keysErr)
		}
		for _, k := range keys {
			if k.KeyID != keyID {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New(msgContactKeyChanged))
			}
		}
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("lookup peer by base URL: %w", err)
	}

	pinned, err := q.GetPeerWithKeyByKeyID(ctx, keyID)
	switch {
	case err == nil:
		if pinned.BaseUrl != baseURL {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New(msgContactAtOtherURL))
		}
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("lookup peer by key ID: %w", err)
	}
	return nil
}

func lookupValidInvite(ctx context.Context, q *sqlcgen.Queries, tokenHash []byte, nowMs int64) (sqlcgen.Invite, error) {
	inv, err := q.GetInviteByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Invite{}, connect.NewError(connect.CodeNotFound, errors.New("this invite was not found"))
		}
		return sqlcgen.Invite{}, fmt.Errorf("lookup invite by token hash: %w", err)
	}
	if inv.RevokedAt.Valid {
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has been revoked"))
	}
	if inv.ConsumedAt.Valid {
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has already been used"))
	}
	if inv.ExpiresAt <= nowMs {
		return sqlcgen.Invite{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has expired"))
	}
	return inv, nil
}

func toConnectError(err error) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}
	return connect.NewError(connect.CodeInternal, err)
}

func upsertPeerAndKeyTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	p linkedPeerParams,
) (sqlcgen.Peer, error) {
	if err := checkPeerIdentity(ctx, q, p.baseURL, p.keyID); err != nil {
		return sqlcgen.Peer{}, err
	}

	peerRow, err := q.UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:        uuid.NewV7().String(),
		BaseUrl:         p.baseURL,
		DisplayName:     p.displayName,
		SupportedSuites: strings.Join(p.supportedSuites, ","),
		CreatedAt:       p.nowMs,
		UpdatedAt:       p.nowMs,
	})
	if err != nil {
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

func (s *Service) loadActiveServerKey(ctx context.Context) (sqlcgen.ServerKey, error) {
	key, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("server signing key is not initialized"))
		}
		return sqlcgen.ServerKey{}, connect.NewError(connect.CodeInternal, fmt.Errorf("load active server key: %w", err))
	}
	return key, nil
}

func (s *Service) loadLocalDisplayName(ctx context.Context) (string, error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", connect.NewError(connect.CodeInternal, fmt.Errorf("load server identity: %w", err))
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

func inviteToProto(row sqlcgen.Invite) *wicketv1.Invite {
	return &wicketv1.Invite{
		Id:              row.PublicID,
		Label:           row.Label,
		CreatedAtUnixMs: row.CreatedAt,
		ExpiresAtUnixMs: row.ExpiresAt,
	}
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
		return connect.NewError(
			connect.CodeInvalidArgument,
			errors.New("peer servers must use HTTPS"),
		)
	case errors.Is(err, peerclient.ErrBlockedAddress):
		return connect.NewError(
			connect.CodePermissionDenied,
			errors.New("cannot connect to a private or local network address"),
		)
	case errors.Is(err, peerclient.ErrRedirectBlocked):
		return connect.NewError(
			connect.CodeUnavailable,
			errors.New("the remote server redirected the invite request, which is not allowed"),
		)
	case errors.Is(err, peerclient.ErrResponseTooLarge):
		return connect.NewError(
			connect.CodeUnavailable,
			errors.New("the remote server sent a response that was too large"),
		)
	}

	if cErr, ok := errors.AsType[*connect.Error](err); ok {
		lower := strings.ToLower(cErr.Message())
		switch cErr.Code() {
		case connect.CodeNotFound:
			return connect.NewError(
				connect.CodeNotFound,
				errors.New("this invite was not found on the remote server"),
			)
		case connect.CodeFailedPrecondition:
			switch msg := cErr.Message(); {
			case msg == msgContactKeyChanged, msg == msgContactAtOtherURL, msg == msgServerKeyUnverified:
				return connect.NewError(connect.CodeFailedPrecondition, errors.New(msg))
			case strings.Contains(lower, "revoked"):
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has been revoked"))
			case strings.Contains(lower, "already been used"), strings.Contains(lower, "consumed"):
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has already been used"))
			case strings.Contains(lower, "expired"):
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite has expired"))
			default:
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("this invite is expired, revoked, or has already been used"))
			}
		case connect.CodeInvalidArgument:
			if strings.Contains(lower, "own invite") {
				return connect.NewError(connect.CodeInvalidArgument, errors.New("you cannot redeem your own invite"))
			}
			return connect.NewError(
				connect.CodeInvalidArgument,
				errors.New("the remote server rejected this invite request"),
			)
		case connect.CodeUnauthenticated:
			return connect.NewError(
				connect.CodeUnauthenticated,
				errors.New("could not authenticate with the remote server"),
			)
		case connect.CodePermissionDenied:
			return connect.NewError(
				connect.CodePermissionDenied,
				errors.New("the remote server denied this invite request"),
			)
		case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeUnknown,
			connect.CodeCanceled, connect.CodeInternal, connect.CodeResourceExhausted,
			connect.CodeAlreadyExists, connect.CodeAborted, connect.CodeOutOfRange,
			connect.CodeUnimplemented, connect.CodeDataLoss:
			return connect.NewError(
				connect.CodeUnavailable,
				errors.New("could not reach the remote Wicket server; check the address and try again"),
			)
		}
	}

	return connect.NewError(
		connect.CodeUnavailable,
		errors.New("could not reach the remote Wicket server; check the address and try again"),
	)
}
